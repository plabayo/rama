//! UDP over whole IP packets. Create a [Stack], run its [Driver] alongside
//! the application and pass a bound [Socket] to any [crate::DatagramSocket]
//! consumer. The packet source decides which IP destinations are local.
//!
//! [Stack::bind] reserves a port inside this stack only. Route datagrams
//! exclusively to it, for example through a dedicated tunnel. The
//! `userspace_udp` example runs an echo exchange over a memory link.
//!
//! Use [crate::UdpSocket] for a host service and [capture::Capture::ancillary]
//! for receive metadata.
//!
//! One stack represents a single link. Explicit binds win over wildcards,
//! including when an explicit bind rejects a foreign peer. Port zero requests
//! an ephemeral port. No implicit fragmentation, retries or congestion control.
//! Receive overflow drops the new packet. Sends complete at bounded queue
//! admission. Generic sends support source IP, link scope and ECN. Marks,
//! segmentation, source port overrides and kernel timestamps are unavailable.
//! Use [Sender::send_with] for IP controls and [Sender::send_options] for
//! RFC 9868. Both endpoints must opt in via [SocketOptions::udp_options].
//! Set [TransportOptions::fragment] only for a peer known to support FRAG.
//! Ordinary sends retain the single-packet MTU limit.
//!
//! For IP fragmentation, enable [Stack::with_ip_reassembly] on the receiving
//! link. Call [Sender::send_ip_fragmented] for an individual message. IPv4
//! requires [SendOptions::dont_fragment] set to `Some(false)`. The sender
//! checks the path MTU and link capacity and queues all fragments together.
//! The wire checksum covers the original UDP datagram. Reassembly happens
//! before socket lookup, so incomplete packets never occupy a socket queue.
//!
//! The RFC 9868 receiver accepts 64 options through 512 bytes, excluding padding.
//! Each binding lazily retains up to 64 incomplete datagrams of at most
//! 64 fragments each. An IPv4 address or IPv6 /64 may hold eight sets. Each piece costs its
//! data length plus 64 bytes against a separate 1 MiB cap limited by
//! [Policy::receive_bytes]. Incomplete sets expire on the next fragment
//! after the shorter of [Policy::idle_timeout] and 120 seconds.
//!
//! [Socket::path] holds peer-specific feedback. Only the most recent UDP
//! header and original IP length are matched. Connected sockets also report
//! matching errors on receive. [Sender::reply] checks path freshness.
//!
//! Dropping the driver closes the stack and cancels outstanding I/O.

use crate::DatagramCapabilities;
use ahash::HashMap;
use parking_lot::Mutex;
use rama_core::extensions::Extensions;
use rama_net::{
    address::SocketAddress,
    ip::{
        TrafficClass,
        fragment::{Limits as FragmentLimits, Reassembler},
        io::{PacketCapabilities, PacketIoError, PacketReceiverOwned, PacketSenderOwned},
    },
};
use rama_utils::octets::mib;
use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    task::Waker,
    time::Duration,
};

pub mod capture;
mod driver;
#[cfg(test)]
pub(crate) mod fixtures;
mod fragment;
mod identification;
use identification::Identification;
mod path;
pub mod profile;
mod requirements;
pub use requirements::{ReceivePolicy, Required, Requirements};
mod socket;
pub mod wire;
pub use crate::owned::recv_owned_observed;
pub use driver::Driver;
pub use path::{
    Observation, ObservationSource, ObservedPath, OptionReport, Path, PathSummary, Surplus,
};
pub use socket::{SendReport, Sender, Socket, TransportOptions};

#[cfg(test)]
mod tests;

/// Limits are lazy. Receive and path limits apply per binding, transmit
/// limits per link, in addition to one in-flight packet batch.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Maximum simultaneous local bindings.
    pub max_sockets: usize,
    /// Active path summaries per binding. Evict the least recently used first.
    pub max_paths: usize,
    /// Inactivity before a path and its reply authorization expire.
    pub idle_timeout: Duration,
    /// Datagrams and errors per binding, including empty messages.
    pub receive_queue: usize,
    /// User data and retained option bytes per binding.
    pub receive_bytes: usize,
    /// Complete packets waiting for the link.
    pub send_queue: usize,
    /// Queued IP bytes including headers and surplus.
    pub send_bytes: usize,
    /// Scope of this packet link. A scoped address must agree with it.
    pub interface: Option<u32>,
    /// Source selection for wildcard binds when no packet override is given.
    pub source_ipv4: Option<std::net::Ipv4Addr>,
    /// IPv6 source for a wildcard bind without a packet override.
    pub source_ipv6: Option<std::net::Ipv6Addr>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_sockets: 65536,
            max_paths: 4096,
            idle_timeout: Duration::from_secs(120),
            receive_queue: 1024,
            receive_bytes: mib(2),
            send_queue: 4096,
            send_bytes: mib(8),
            interface: None,
            source_ipv4: None,
            source_ipv6: None,
        }
    }
}

/// Socket defaults and per-send overrides. Unset fields inherit the
/// socket value. Descriptor source and ECN take precedence over both.
#[derive(Clone, Copy, Debug, Default)]
pub struct SendOptions {
    /// Source for a wildcard bind. A specific binding constrains this choice.
    pub source: Option<IpAddr>,
    /// IPv4 TTL or IPv6 Hop Limit. Defaults to 64.
    pub hop_limit: Option<u8>,
    /// DSCP and ECN bits. Descriptor ECN replaces only the low two bits.
    pub traffic_class: Option<TrafficClass>,
    /// IPv4 DF, enabled by default. See [SendReport::forced_df].
    pub dont_fragment: Option<bool>,
    /// IPv4 ID. Automatically allocated for non-atomic packets when absent.
    pub identification: Option<u16>,
    /// IPv6 flow label in the low 20 bits.
    pub flow_label: Option<u32>,
    /// Outgoing checksum policy. IPv6 always requires a checksum.
    pub checksum: Option<wire::Checksum>,
    /// Complete IP packet size, including any surplus.
    pub max_packet_size: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SocketOptions {
    /// Filter receives and constrain sends to this endpoint.
    pub peer: Option<SocketAddr>,
    /// Defaults for this socket’s send handles.
    pub send: SendOptions,
    /// Incoming checksum policy, independent of transmit defaults.
    pub receive_checksum: wire::Checksum,
    /// Opt in to RFC 9868 option processing and UDP reassembly.
    pub udp_options: bool,
    /// Optional receive restrictions for option-aware sockets (§15).
    pub receive_policy: ReceivePolicy,
}

#[derive(Clone, Debug)]
pub struct Stack(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    policy: Policy,
    mtu: usize,
    capabilities: PacketCapabilities,
    reassembly: bool,
    rewrites_zero_ipv4_id: bool,
    entropy: fn() -> (u16, u16),
    state: Mutex<State>,
}

#[derive(Default, Debug)]
struct State {
    sockets: HashMap<SocketAddr, Binding>,
    ports: HashMap<(bool, u16), usize>,
    ids: Identification,
    ipv6_ids: Option<fragment::Ids>,
    fragment_ids: Option<fragment::Ids>,
    counters: Counters,
    generation: u64,
    outgoing: VecDeque<Vec<u8>>,
    bytes: usize,
    free: Vec<Vec<u8>>,
    driver: Option<Waker>,
    writers: HashMap<u64, Waker>,
    closed: bool,
}

#[derive(Debug)]
struct Binding {
    id: u64,
    // Send defaults live on the socket and its send handles only.
    peer: Option<SocketAddr>,
    receive_checksum: wire::Checksum,
    receive_policy: ReceivePolicy,
    udp_options: bool,
    reader: Option<Waker>,
    queue: VecDeque<Entry>,
    bytes: usize,
    paths: path::Paths,
    fragments: Option<Box<fragment::Cache>>,
    recycled: Vec<Vec<u8>>,
}

#[derive(Debug)]
enum Entry {
    Packet(Observation, Vec<u8>),
    Error(crate::DatagramError),
}

impl Stack {
    /// Effective packet limits of the receive and send endpoints.
    pub fn packet_capabilities(&self) -> PacketCapabilities {
        self.0.capabilities
    }

    /// Validate link capabilities and create one driver for this link.
    pub fn new<R: PacketReceiverOwned>(
        endpoint: R,
        policy: Policy,
    ) -> Result<(Self, Driver<R>), PacketIoError> {
        Self::with_entropy(endpoint, policy, rand::random)
    }

    fn with_entropy<R: PacketReceiverOwned>(
        endpoint: R,
        policy: Policy,
        entropy: fn() -> (u16, u16),
    ) -> Result<(Self, Driver<R>), PacketIoError> {
        Self::build(endpoint, policy, entropy, None)
    }

    /// Enable IP reassembly before UDP lookup on this dedicated link.
    /// Expired sets are silently dropped. Use the IP API for ICMP generation.
    pub fn with_ip_reassembly<R: PacketReceiverOwned>(
        endpoint: R,
        policy: Policy,
        limits: FragmentLimits,
    ) -> Result<(Self, Driver<R>), PacketIoError> {
        Self::build(endpoint, policy, rand::random, Some(limits))
    }

    fn build<R: PacketReceiverOwned>(
        endpoint: R,
        policy: Policy,
        entropy: fn() -> (u16, u16),
        limits: Option<FragmentLimits>,
    ) -> Result<(Self, Driver<R>), PacketIoError> {
        let caps = endpoint.capabilities_owned();
        if !(28..=65575).contains(&caps.max_packet_size)
            || caps.max_receive_batch == 0
            || caps.max_send_batch == 0
            || policy.max_paths == 0
            || policy.max_paths > u32::MAX as usize / 2
            || policy.max_sockets == 0
            || policy.send_queue == 0
            || policy.receive_queue == 0
            || policy.send_bytes < 28
            || policy.idle_timeout.is_zero()
            || policy.interface == Some(0)
        {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let sender = endpoint.create_sender_owned()?;
        let tx = sender.capabilities_owned();
        if tx.max_packet_size < 28 || tx.max_send_batch == 0 {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let stack = Self(Arc::new(Shared {
            policy,
            entropy,
            mtu: caps.max_packet_size.min(tx.max_packet_size),
            capabilities: {
                let mut limits = tx;
                limits.max_packet_size = caps.max_packet_size.min(tx.max_packet_size);
                limits.max_receive_batch = caps.max_receive_batch;
                limits
            },
            reassembly: limits.is_some(),
            rewrites_zero_ipv4_id: tx.rewrites_zero_ipv4_id,
            state: Mutex::default(),
        }));
        let driver = Driver {
            stack: stack.clone(),
            receiver: endpoint,
            fragments: limits.map(|l| Box::new(Reassembler::new(l))),
            sender,
        };
        Ok((stack, driver))
    }

    /// Snapshot of packet dispositions since construction.
    pub fn counters(&self) -> Counters {
        self.0.state.lock().counters
    }

    /// Bind one unconnected local endpoint. Use DatagramDemux for
    /// multiple associations sharing one local port.
    pub fn bind(&self, local: SocketAddr) -> io::Result<Socket> {
        self.bind_with(local, SocketOptions::default())
    }

    /// One registration per local endpoint. A specific address shadows
    /// the wildcard even for traffic rejected by its peer filter.
    pub fn bind_with(&self, local: SocketAddr, mut options: SocketOptions) -> io::Result<Socket> {
        let mut local = self.normalize(local)?;
        options.receive_policy.validate(options.udp_options)?;
        options.peer = options.peer.map(|peer| self.normalize(peer)).transpose()?;
        if options.peer.is_some_and(|p| {
            p.port() == 0 || p.ip().is_unspecified() || p.is_ipv4() != local.is_ipv4()
        }) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut state = self.0.state.lock();
        if state.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.sockets.len() >= self.0.policy.max_sockets {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        if local.port() == 0 {
            // An odd stride visits every member of the power-of-two
            // dynamic range. Never shadow an existing bind by accident.
            let (mut candidate, stride) = (self.0.entropy)();
            for _ in 0..16384 {
                let port = 49152 | candidate;
                if !state.ports.contains_key(&(local.is_ipv4(), port)) {
                    local.set_port(port);
                    break;
                }
                candidate = candidate.wrapping_add(stride | 1);
            }
            if local.port() == 0 {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        }
        if state.sockets.contains_key(&local) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        static NEXT_BINDING: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let id = NEXT_BINDING.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *state
            .ports
            .entry((local.is_ipv4(), local.port()))
            .or_default() += 1;
        state.sockets.insert(
            local,
            Binding {
                id,
                peer: options.peer,
                receive_checksum: options.receive_checksum,
                receive_policy: options.receive_policy,
                udp_options: options.udp_options,
                reader: None,
                queue: VecDeque::new(),
                bytes: 0,
                paths: path::Paths::default(),
                fragments: None,
                recycled: Vec::new(),
            },
        );
        Ok(Socket {
            extensions: Extensions::new(),
            transport: None,
            stack: self.clone(),
            local,
            id,
            options,
        })
    }

    fn normalize(&self, addr: SocketAddr) -> io::Result<SocketAddr> {
        let interface = self.0.policy.interface.unwrap_or_default();
        let addr = SocketAddress::from(addr);
        if (addr.scope_id() != 0 && addr.scope_id() != interface)
            || (addr.needs_interface_zone() && interface == 0)
            || matches!(addr.ip_addr(), IpAddr::V6(v) if v.to_ipv4_mapped().is_some())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(SocketAddress::new(addr.ip_addr(), addr.port())
            .with_interface_zone(interface)
            .into())
    }

    fn capabilities(
        &self,
        options: SocketOptions,
        transport: Option<&profile::Bound>,
    ) -> DatagramCapabilities {
        let mut mtu = self.0.mtu.min(self.0.policy.send_bytes);
        if let Some(binding) = transport {
            mtu = mtu
                .min(options.send.max_packet_size.unwrap_or(mtu))
                .saturating_sub(binding.overhead);
        }
        DatagramCapabilities {
            max_payload_ipv4: mtu.saturating_sub(28).min(crate::MAX_UDP_PAYLOAD_IPV4),
            max_payload_ipv6: mtu.saturating_sub(48).min(crate::MAX_UDP_PAYLOAD_IPV6),
            max_receive_payload: Some(if options.udp_options || self.0.reassembly {
                65527
            } else {
                self.0
                    .mtu
                    .saturating_sub(28)
                    .min(crate::MAX_UDP_PAYLOAD_IPV6)
            }),
            max_receive_batch: 64,
            max_send_batch: 64,
            may_fragment: options.send.dont_fragment == Some(false),
            send_ecn: transport.is_none_or(|t| t.ecn),
            receive_ecn: true,
            send_source_ip: true,
            receive_local_ip: true,
            receive_interface: self.0.policy.interface.is_some(),
            receive_truncation: true,
            ..DatagramCapabilities::portable()
        }
    }
}

fn wildcard(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(
        if addr.is_ipv4() {
            std::net::Ipv4Addr::UNSPECIFIED.into()
        } else {
            std::net::Ipv6Addr::UNSPECIFIED.into()
        },
        addr.port(),
    )
}

/// Saturating packet counters. Invalid IP envelopes never reach UDP.
#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    /// IP fragments dropped because reassembly was disabled or rejected them.
    pub rejected_fragments: u64,
    /// Invalid UDP headers, checksums or scope.
    pub malformed: u64,
    /// Packets rejected by an application option requirement.
    pub option_policy: u64,
    /// No binding accepts this tuple.
    pub unmatched: u64,
    /// ICMP feedback without sufficient matching evidence.
    pub unrelated_errors: u64,
    /// No free receive slot.
    pub queue_full: u64,
    /// Insufficient receive byte budget.
    pub bytes_full: u64,
}
