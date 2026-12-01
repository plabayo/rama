use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use rama_core::{Service, extensions::ExtensionsRef as _};
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr as _},
    socket::SocketOptions,
};
use rama_udp::{
    DatagramError, DatagramMetadata, DatagramSenderExt as _, DatagramSocket as _,
    DatagramSocketExt as _, SendDatagram, UdpPacketSocket, UdpSocketConfig, UdpSocketFactory,
};
use rama_utils::octets::kib;

use crate::{Datagram, UdpFlow, UdpFlowSender, tproxy::TransparentProxyFlowMeta};

/// What a handler's [`FlowAction::Passthrough`](super::FlowAction::Passthrough) does to a UDP
/// flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UdpPassthrough {
    /// Intercept the flow and relay its datagrams untouched through one egress socket that
    /// stands in for the app's socket. This is the default.
    ///
    /// Datagrams are accepted only from addresses the app has sent to on that flow.
    ///
    /// Such a flow counts toward the live-flow caps, holds one egress socket, and its
    /// datagrams cross the provider, so DNS and other passed-through UDP depend on the
    /// provider staying healthy.
    #[default]
    Relay,
    /// Decline the flow to the kernel.
    ///
    /// The kernel then replays the flow's buffered datagrams, which can panic it on some
    /// hardware and macOS versions; see
    /// [UDP flows: what refusing or closing does to the app](crate::tproxy#udp-flows-what-refusing-or-closing-does-to-the-app).
    Decline,
}

/// Datagrams the [`UdpPassthrough::Relay`] relay dropped, per cause.
///
/// Replies dropped on their way to the app are counted by the Apple provider's write pump.
#[derive(Clone, Copy, Debug, Default)]
pub struct UdpPassthroughDropCounts {
    /// App datagrams without a destination, on a flow without a remote endpoint to fall back to.
    pub no_destination: u64,
    /// App datagrams the egress socket refused to send.
    pub egress_send: u64,
    /// Network datagrams lost to an error report or a truncated receive on the egress socket.
    pub egress_receive: u64,
    /// Network datagrams from an address the app has not sent to on that flow.
    pub unsolicited: u64,
    /// Flows whose egress socket could not be bound, which ends the app's socket.
    pub egress_bind: u64,
}

#[derive(Debug, Default)]
struct DropCounters {
    no_destination: AtomicU64,
    egress_send: AtomicU64,
    egress_receive: AtomicU64,
    unsolicited: AtomicU64,
    egress_bind: AtomicU64,
}

/// Receive buffer of the egress socket: any UDP datagram.
const RECEIVE_BUFFER_BYTES: usize = kib(64);

/// Addresses one flow remembers sending to: far more than a resolver or an ICE agent uses,
/// about 110 KiB at the cap.
pub(super) const SOLICITED_PEERS: usize = 1024;

/// The addresses the app sent to on one flow, the least recently used forgotten first.
///
/// A multicast or broadcast send is answered from unicast addresses the app never named, so it
/// opens the flow to every source, as such a socket is.
#[derive(Debug, Default)]
pub(super) struct SolicitedPeers {
    last_send: BTreeMap<IpAddr, u64>,
    /// Sends in order; an entry is stale once its address was sent to again.
    order: VecDeque<(IpAddr, u64)>,
    sends: u64,
    any_source: bool,
}

impl SolicitedPeers {
    /// Note a send to `destination`, a canonical address.
    pub(super) fn record(&mut self, destination: IpAddr) {
        let group = match destination {
            IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_multicast(),
        };
        if group {
            self.any_source = true;
            return;
        }
        self.sends += 1;
        self.last_send.insert(destination, self.sends);
        self.order.push_back((destination, self.sends));
        while self.last_send.len() > SOLICITED_PEERS {
            let Some((ip, send)) = self.order.pop_front() else {
                break;
            };
            if self.last_send.get(&ip) == Some(&send) {
                self.last_send.remove(&ip);
            }
        }
        // repeated sends leave stale entries; drop them before they outgrow the live ones
        if self.order.len() >= 2 * SOLICITED_PEERS {
            let last_send = &self.last_send;
            self.order
                .retain(|(ip, send)| last_send.get(ip) == Some(send));
        }
    }

    /// Whether a datagram from `source`, a canonical address, may reach the app.
    pub(super) fn accepts(&self, source: IpAddr) -> bool {
        self.any_source || self.last_send.contains_key(&source)
    }
}

/// What the relay waits on next.
enum Event {
    App(Option<Datagram>),
    Network(Result<DatagramMetadata, DatagramError>),
}

/// The relay serving a UDP flow whose handler verdict is
/// [`FlowAction::Passthrough`](super::FlowAction::Passthrough).
///
/// One unconnected egress socket per flow mirrors the app's socket: each datagram goes to its
/// own destination from the same source port, and datagrams are accepted only from addresses
/// the app has sent to on that flow, from any port, each reaching the app as sent by its
/// source. On Apple platforms the socket is an IPv6 and an IPv4 socket on one port, so a flow
/// keeps its port across both families; it is bound to the app's interface when the app bound
/// its socket. Replies are handed to the flow as they arrive: the provider's write pump bounds
/// and counts what the app does not take in time.
#[derive(Debug, Clone, Default)]
pub(super) struct UdpPassthroughRelay {
    drops: Arc<DropCounters>,
}

impl UdpPassthroughRelay {
    /// Datagrams every flow of this relay dropped so far, per cause.
    pub(super) fn drop_counts(&self) -> UdpPassthroughDropCounts {
        UdpPassthroughDropCounts {
            no_destination: self.drops.no_destination.load(Ordering::Relaxed),
            egress_send: self.drops.egress_send.load(Ordering::Relaxed),
            egress_receive: self.drops.egress_receive.load(Ordering::Relaxed),
            unsolicited: self.drops.unsolicited.load(Ordering::Relaxed),
            egress_bind: self.drops.egress_bind.load(Ordering::Relaxed),
        }
    }

    async fn bind(interface_index: Option<NonZeroU32>) -> Result<UdpPacketSocket, DatagramError> {
        // a datagram addressed to a broadcast address reaches the flow only from an app that
        // chose to broadcast
        let options = SocketOptions {
            interface_index,
            broadcast: Some(true),
            ..SocketOptions::default_udp()
        };
        let dual_stack = SocketOptions {
            only_v6: Some(false),
            ..options.clone()
        };
        match UdpSocketFactory::new(UdpSocketConfig::new().with_socket_options(dual_stack))
            .bind(SocketAddress::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
            .await
        {
            Ok(socket) => Ok(socket),
            Err(error) => {
                // a host without IPv6 still relays IPv4
                tracing::debug!(%error, "udp passthrough relay: no ipv6 egress");
                UdpSocketFactory::new(UdpSocketConfig::new().with_socket_options(options))
                    .bind(SocketAddress::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                    .await
            }
        }
    }

    /// Relay both directions until the flow or the egress socket ends.
    async fn relay(
        &self,
        flow: &mut UdpFlow,
        egress: &mut UdpPacketSocket,
        fallback: Option<SocketAddress>,
    ) {
        let mut to_network = egress.create_sender();
        let mut to_app = UdpFlowSender::for_flow(flow);
        let mut solicited = SolicitedPeers::default();
        let mut buffer = vec![0; RECEIVE_BUFFER_BYTES];
        loop {
            tokio::task::consume_budget().await;
            let event = tokio::select! {
                datagram = flow.recv() => Event::App(datagram),
                received = egress.recv(&mut buffer) => Event::Network(received),
            };
            match event {
                Event::App(None) => return,
                Event::App(Some(datagram)) => {
                    let Some(destination) = datagram.peer.map(SocketAddress::from).or(fallback)
                    else {
                        self.drops.no_destination.fetch_add(1, Ordering::Relaxed);
                        tracing::trace!(
                            "udp passthrough relay: datagram without destination dropped"
                        );
                        continue;
                    };
                    let destination = destination.into_canonical_ip_addr();
                    solicited.record(destination.ip_addr);
                    match to_network
                        .send(SendDatagram::new(destination, &datagram.payload))
                        .await
                    {
                        Ok(()) => {}
                        Err(DatagramError::Closed) => return,
                        Err(error) => {
                            self.drops.egress_send.fetch_add(1, Ordering::Relaxed);
                            tracing::trace!(%error, %destination, "udp passthrough relay: send dropped");
                        }
                    }
                }
                Event::Network(Err(error)) if error.is_destination_unreachable() => {
                    self.drops.egress_receive.fetch_add(1, Ordering::Relaxed);
                }
                Event::Network(Err(error)) => {
                    tracing::debug!(%error, "udp passthrough relay: egress receive failed");
                    return;
                }
                Event::Network(Ok(metadata)) => {
                    if metadata.validate(buffer.len()).is_err() {
                        self.drops.egress_receive.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let peer = metadata.peer.into_canonical_ip_addr();
                    if !solicited.accepts(peer.ip_addr) {
                        let datagrams = u64::try_from(metadata.segment_count()).unwrap_or(u64::MAX);
                        self.drops
                            .unsolicited
                            .fetch_add(datagrams, Ordering::Relaxed);
                        tracing::trace!(%peer, "udp passthrough relay: unsolicited datagram dropped");
                        continue;
                    }
                    for payload in metadata.segments(&buffer[..metadata.len]) {
                        let reply = SendDatagram::new(to_app.app(), payload)
                            .with_source_ip(peer.ip_addr)
                            .with_source_port(peer.port)
                            .maybe_with_source_interface(metadata.interface_index);
                        if let Err(error) = to_app.send(reply).await {
                            tracing::trace!(%error, %peer, "udp passthrough relay: reply not attributable");
                        }
                    }
                }
            }
        }
    }
}

impl Service<UdpFlow> for UdpPassthroughRelay {
    type Output = ();
    type Error = Infallible;

    async fn serve(&self, mut flow: UdpFlow) -> Result<Self::Output, Self::Error> {
        let meta = flow.extensions().get_arc::<TransparentProxyFlowMeta>();
        let interface_index = meta
            .as_deref()
            .and_then(TransparentProxyFlowMeta::bound_interface_index);
        let fallback = meta
            .as_deref()
            .and_then(|meta| meta.remote_endpoint.as_ref())
            .and_then(|endpoint| {
                let ip = endpoint.host.try_as_ip().ok()?;
                Some(SocketAddress::from(SocketAddr::new(ip, endpoint.port)))
            });
        let mut egress = match Self::bind(interface_index).await {
            Ok(egress) => egress,
            Err(error) => {
                self.drops.egress_bind.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "udp passthrough relay: bind egress socket failed");
                return Ok(());
            }
        };
        self.relay(&mut flow, &mut egress, fallback).await;
        Ok(())
    }
}
