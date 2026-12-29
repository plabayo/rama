use super::{
    Entry, Observation, Path, PathSummary, SendOptions, SocketOptions, Stack, profile::Bound, wire,
};
use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram, meta::validate_slots,
};
use rama_core::{
    bytes::BufMut,
    extensions::{Extensions, ExtensionsRef},
};
use rama_net::{
    address::SocketAddress,
    ip::{IpPacket, fragment::Fragmenter, profile::Header as IpHeader},
    transport::replay::{Difference, Reason},
};
use std::{
    future::poll_fn,
    io::{self, IoSliceMut},
    net::SocketAddr,
    task::{Context, Poll},
};
use tokio::time::Instant;

#[derive(Debug, ExtensionsRef)]
pub struct Socket {
    pub(super) extensions: Extensions,
    pub(super) transport: Option<Bound>,
    pub(super) stack: Stack,
    pub(super) local: SocketAddr,
    pub(super) id: u64,
    pub(super) options: SocketOptions,
}

impl Drop for Socket {
    fn drop(&mut self) {
        let mut state = self.stack.0.state.lock();
        let removed = state.sockets.remove(&self.local);
        let port = (self.local.is_ipv4(), self.local.port());
        if let Some(n) = state.ports.get_mut(&port) {
            *n -= 1;
            if *n == 0 {
                state.ports.remove(&port);
            }
        }
        let writers = std::mem::take(&mut state.writers);
        drop(state);
        drop(removed);
        for w in writers.into_values() {
            w.wake();
        }
    }
}

impl rama_net::stream::Socket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.local.into())
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        self.options
            .peer
            .map(Into::into)
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

impl Socket {
    /// Look up the current path summary. A request-specific observation
    /// stays attached to its own receive slot across later updates.
    pub fn path(&self, path: Path) -> Option<PathSummary> {
        self.stack
            .0
            .state
            .lock()
            .sockets
            .get(&self.local)?
            .paths
            .get(path, &self.stack.0.policy, Instant::now())
            .copied()
    }

    /// The i-th observation describes precisely the i-th filled buffer.
    /// Truncation consumes the packet and leaves its full wire lengths intact.
    pub async fn recv_observed(
        &mut self,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<Observation>>],
    ) -> Result<usize, DatagramError> {
        validate_slots(buffers.len(), observations.len())?;
        poll_fn(|cx| self.receive(cx, buffers, metadata, Some(observations))).await
    }

    fn receive(
        &self,
        cx: &Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        mut observations: Option<&mut [Option<Box<Observation>>]>,
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), metadata.len())?;
        let mut state = self.stack.0.state.lock();
        let binding = state
            .sockets
            .get_mut(&self.local)
            .ok_or(DatagramError::Closed)?;
        let mut count = 0;
        for (buf, meta) in buffers.iter_mut().zip(metadata).take(64) {
            if count != 0 && matches!(binding.queue.front(), Some(Entry::Error(_))) {
                break;
            }
            match binding.queue.pop_front() {
                Some(Entry::Packet(observation, payload)) => {
                    binding.bytes -= payload.len()
                        + observation.ip_options.as_deref().map_or(0, <[u8]>::len)
                        + observation.options.len();
                    let len = buf.len().min(payload.len());
                    buf[..len].copy_from_slice(&payload[..len]);
                    *meta = DatagramMetadata {
                        peer: observation.path.peer.into(),
                        local: observation.path.local.into(),
                        len,
                        original_len: payload.len(),
                        truncated: len != payload.len(),
                        ecn: Some(crate::EcnCodepoint::from_bits(
                            observation.header.traffic_class,
                        )),
                        interface_index: observation.path.interface,
                        ..DatagramMetadata::empty()
                    };
                    if payload.capacity() <= 2048
                        && binding.recycled.len() < 32
                        && payload.capacity() != 0
                    {
                        binding.recycled.push(payload);
                    }
                    if let Some(obs) = &mut observations {
                        obs[count] = Some(Box::new(observation));
                    }
                    count += 1;
                }
                Some(Entry::Error(error)) => return Poll::Ready(Err(error)),
                None => break,
            }
        }
        if count == 0 {
            binding.reader = Some(cx.waker().clone());
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}

impl DatagramSocket for Socket {
    type Sender = Sender;

    fn create_sender(&self) -> Sender {
        let mut state = self.stack.0.state.lock();
        state.generation += 1;
        Sender {
            stack: self.stack.clone(),
            local: self.local,
            binding: self.id,
            id: state.generation,
            options: self.options,
            transport: self.transport.clone(),
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        self.receive(cx, buffers, metadata, None)
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        validate_slots(buffers.len(), observations.len())?;
        self.receive(cx, buffers, metadata, Some(observations))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.stack
            .capabilities(self.options, self.transport.as_ref())
    }
}

#[derive(Debug)]
pub struct Sender {
    transport: Option<Bound>,
    stack: Stack,
    local: SocketAddr,
    binding: u64,
    id: u64,
    options: SocketOptions,
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.stack.0.state.lock().writers.remove(&self.id);
    }
}

/// Effective choices after applying defaults, overrides and link/path limits.
#[derive(Debug, Clone, Copy)]
pub struct SendReport {
    pub header: wire::Header,
    /// Total IP bytes queued, including all fragment headers.
    pub packet_len: usize,
    /// Number of IP packets queued for this message.
    pub packets: usize,
    pub effective_mtu: usize,
    pub size_clamped: bool,
    /// DF was forced for UDP fragments or to avoid IPv4 ID reuse.
    pub forced_df: bool,
}

fn profile_error(field: &'static str, reason: Reason) -> DatagramError {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        Difference::new("udp", field, reason),
    )
    .into()
}

fn invalid() -> DatagramError {
    io::Error::from(io::ErrorKind::InvalidInput).into()
}

/// Per-message UDP options. A socket must opt in via [SocketOptions::udp_options].
/// No acknowledgments or fragmentation are enabled by default.
#[derive(Clone, Copy, Debug, Default)]
pub struct TransportOptions {
    /// Compute CRC32C over the original user data.
    pub apc: bool,
    /// Advertise a receiver size hint, independent of path MTU.
    pub mds: Option<u16>,
    /// Advertise the size and fragment count this endpoint accepts.
    pub mrds: Option<wire::Mrds>,
    /// An opaque REQ token chosen by the application.
    pub request: Option<u32>,
    /// Only the latest request received on this live path can be echoed.
    pub response: Option<u32>,
    /// Allow UDP fragmentation if the complete packet exceeds the path MTU.
    pub fragment: bool,
    /// Repeat MDS, MRDS, REQ and RES on each fragment instead of the
    /// original datagram. APC always applies to the complete payload.
    pub per_fragment: bool,
}

/// The path-dependent checks are repeated on wake. CRC32C and option
/// validation are performed once, before entering the send queue.
#[derive(Clone, Copy, Default)]
struct Outgoing<'a> {
    profile: Option<IpHeader>,
    strict: bool,
    generic: bool,
    ip_fragment: bool,
    bytes: &'a [u8],
    repeat: bool,
    mrds: Option<wire::Mrds>,
    response: Option<u32>,
}

impl TransportOptions {
    pub(crate) fn write<'a>(self, payload: &[u8], storage: &'a mut [u8; 28]) -> &'a [u8] {
        let mut out = &mut storage[..];
        if self.apc {
            out.put_slice(&[2, 6]);
            out.put_u32(wire::crc(payload));
        }
        if let Some(size) = self.mds {
            out.put_slice(&[4, 4]);
            out.put_u16(size);
        }
        if let Some(limit) = self.mrds {
            out.put_slice(&[5, 5]);
            out.put_u16(limit.size);
            out.put_u8(limit.segments);
        }
        for (kind, token) in [(6, self.request), (7, self.response)] {
            if let Some(token) = token {
                out.put_slice(&[kind, 6]);
                out.put_u32(token);
            }
        }
        let used = 28 - out.len();
        if used == 0 {
            return &[];
        }
        // Storage is zero-initialized, including the final EOL.
        &storage[..=used]
    }
}

impl Sender {
    /// Queue an entire logical datagram or wait without enqueuing any
    /// prefix. UDP fragments always use checksums and set IPv4 DF.
    pub async fn send_options(
        &mut self,
        datagram: &SendDatagram<'_>,
        ip: SendOptions,
        options: TransportOptions,
    ) -> Result<SendReport, DatagramError> {
        if !self.options.udp_options {
            return Err(invalid());
        }
        self.send_profile(datagram, ip, options, None, false).await
    }

    #[expect(
        clippy::needless_pass_by_ref_mut,
        reason = "one pending send per sender waker"
    )]
    pub(super) async fn send_profile(
        &mut self,
        datagram: &SendDatagram<'_>,
        ip: SendOptions,
        options: TransportOptions,
        profile: Option<IpHeader>,
        strict: bool,
    ) -> Result<SendReport, DatagramError> {
        poll_fn(|cx| self.poll_profile::<false>(cx, datagram, ip, options, profile, strict)).await
    }

    fn poll_profile<const GENERIC: bool>(
        &self,
        cx: &Context<'_>,
        datagram: &SendDatagram<'_>,
        ip: SendOptions,
        options: TransportOptions,
        profile: Option<IpHeader>,
        strict: bool,
    ) -> Poll<Result<SendReport, DatagramError>> {
        let mut storage = [0; 28];
        let raw = Outgoing {
            profile,
            strict,
            generic: GENERIC,
            ip_fragment: false,
            bytes: options.write(datagram.payload(), &mut storage),
            repeat: options.per_fragment,
            mrds: options.mrds,
            response: options.response,
        };
        if options.fragment {
            self.submit::<true, true>(cx, datagram, ip, raw, None)
        } else {
            self.submit::<false, true>(cx, datagram, ip, raw, None)
        }
    }

    /// Queue a datagram with typed overrides and raw RFC 9868 TLVs through EOL.
    /// The report describes the effective IP header and path limit.
    pub async fn send_with(
        &mut self,
        datagram: &SendDatagram<'_>,
        options: SendOptions,
        surplus: &[u8],
    ) -> Result<SendReport, DatagramError> {
        let report = wire::report(surplus, datagram.payload()).map_err(|_error| invalid())?;
        if report.apc_valid == Some(false) {
            return Err(invalid());
        }
        let raw = Outgoing {
            profile: None,
            strict: false,
            generic: false,
            ip_fragment: false,
            bytes: surplus,
            repeat: false,
            mrds: report.mrds,
            response: report.response,
        };
        poll_fn(|cx| self.submit::<false, true>(cx, datagram, options, raw, None)).await
    }

    /// Allow IP source fragmentation for this datagram only. IPv4 also
    /// requires explicit DF clearance. The complete fragment set must fit
    /// the send queue. Does not enable UDP options or RFC 9868 FRAG.
    ///
    /// Queue pressure suspends the send. An unavailable fragment ID returns
    /// [io::ErrorKind::AddrNotAvailable] immediately, including when an
    /// explicitly requested IPv4 ID is still reserved. Only ICMP quotations
    /// of the first fragment contain the UDP header needed for path feedback.
    pub async fn send_ip_fragmented(
        &mut self,
        datagram: &SendDatagram<'_>,
        options: SendOptions,
    ) -> Result<SendReport, DatagramError> {
        let raw = Outgoing {
            ip_fragment: true,
            ..Default::default()
        };
        poll_fn(|cx| self.submit::<false, true>(cx, datagram, options, raw, None)).await
    }

    /// Reply only while the observed path still belongs to this binding.
    pub async fn reply(
        &mut self,
        observation: &Observation,
        payload: &[u8],
    ) -> Result<SendReport, DatagramError> {
        let datagram = SendDatagram::new(observation.path.peer, payload);
        let options = SendOptions {
            source: Some(observation.path.local.ip()),
            ..Default::default()
        };
        poll_fn(|cx| {
            self.submit::<false, true>(
                cx,
                &datagram,
                options,
                Outgoing::default(),
                Some(observation),
            )
        })
        .await
    }

    fn submit<const FRAGMENT: bool, const EXTENDED: bool>(
        &self,
        cx: &Context<'_>,
        d: &SendDatagram<'_>,
        options: SendOptions,
        outgoing: Outgoing<'_>,
        reply: Option<&Observation>,
    ) -> Poll<Result<SendReport, DatagramError>> {
        let surplus = if EXTENDED { outgoing.bytes } else { &[] };
        // Explicit profile sends validate the actual option length below.
        // Generic senders advertise the worst case including alignment.
        let mut capabilities = if outgoing.generic {
            self.capabilities()
        } else {
            self.stack.capabilities(self.options, None)
        };
        if FRAGMENT || outgoing.ip_fragment {
            // UDP FRAG splits before IP encoding. IP fragmentation still
            // requires the original datagram to fit the IP length field.
            capabilities.max_payload_ipv4 = if FRAGMENT {
                crate::MAX_UDP_PAYLOAD_IPV6
            } else {
                crate::MAX_UDP_PAYLOAD_IPV4
            };
            capabilities.max_payload_ipv6 = crate::MAX_UDP_PAYLOAD_IPV6;
        }
        d.validate(capabilities)?;
        let policy = &self.stack.0.policy;
        let defaults = self.options.send;
        let peer = self.stack.normalize(d.destination().into())?;
        if self.options.peer.is_some_and(|p| p != peer) {
            return Poll::Ready(Err(DatagramError::ForeignDestination(d.destination())));
        }
        let src = d
            .source_ip()
            .or(options.source)
            .or(defaults.source)
            .or_else(|| (!self.local.ip().is_unspecified()).then_some(self.local.ip()))
            .or_else(|| {
                if self.local.is_ipv4() {
                    policy.source_ipv4.map(Into::into)
                } else {
                    policy.source_ipv6.map(Into::into)
                }
            })
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        if src.is_unspecified()
            || src.is_multicast()
            || peer.ip().is_unspecified()
            || peer.port() == 0
            || (!self.local.ip().is_unspecified() && self.local.ip() != src)
            || src.is_ipv4() != peer.is_ipv4()
            || self.local.is_ipv4() != peer.is_ipv4()
            || d.source_interface()
                .is_some_and(|i| Some(i) != policy.interface)
            || (!surplus.is_empty() && !self.options.udp_options)
        {
            return Poll::Ready(Err(invalid()));
        }
        let local = self
            .stack
            .normalize(SocketAddr::new(src, self.local.port()))?;
        let path = Path {
            local,
            peer,
            interface: policy.interface,
        };
        let class = options
            .traffic_class
            .or(defaults.traffic_class)
            .unwrap_or_default();

        let mut header = wire::Header {
            source: local,
            destination: peer,
            hop_limit: options.hop_limit.or(defaults.hop_limit).unwrap_or(64),
            traffic_class: d.ecn().map_or(class, |ecn| class.with_ecn(ecn)).bits(),
            ip: if local.is_ipv4() {
                wire::IpFields::V4 {
                    dont_fragment: options
                        .dont_fragment
                        .or(defaults.dont_fragment)
                        .unwrap_or(true),
                    identification: options
                        .identification
                        .or(defaults.identification)
                        .unwrap_or_default(),
                }
            } else {
                wire::IpFields::V6 {
                    flow_label: options
                        .flow_label
                        .or(defaults.flow_label)
                        .unwrap_or_default(),
                }
            },
        };
        if header.hop_limit == 0 {
            return Poll::Ready(Err(invalid()));
        }

        let checksum = options.checksum.or(defaults.checksum).unwrap_or_default();
        let payload = d.payload();
        let offset = if local.is_ipv4() { 20 } else { 40 };
        let overhead = offset
            + 8
            + wire::surplus_size(surplus, !payload.len().is_multiple_of(2))
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let packet_len = overhead + payload.len();
        if EXTENDED
            && outgoing.mrds.is_some_and(|m| {
                !super::fragment::can_advertise(m, local.is_ipv4(), policy.receive_bytes)
            })
        {
            return Poll::Ready(Err(invalid()));
        }

        let requested = options
            .max_packet_size
            .or(defaults.max_packet_size)
            .unwrap_or(self.stack.0.mtu);

        let mut guard = self.stack.0.state.lock();
        let state = &mut *guard;
        let now = Instant::now();
        let binding = state
            .sockets
            .get_mut(&self.local)
            .filter(|b| b.id == self.binding)
            .ok_or(DatagramError::Closed)?;
        let (slot, summary) = binding.paths.probe(&path, policy, now);
        if let Some(token) = outgoing.response
            && summary.and_then(|p| p.request) != Some(token)
        {
            return Poll::Ready(Err(invalid()));
        }
        if let Some(obs) = reply
            && (obs.source == super::ObservationSource::Capture
                || obs.binding != self.binding
                || obs.path != path
                || !summary.is_some_and(|p| p.generation == obs.generation))
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "expired UDP path",
            )
            .into()));
        }

        let mtu = requested
            .min(self.stack.0.mtu)
            .min(policy.send_bytes)
            .min(if local.is_ipv4() { 65535 } else { 65575 })
            .min(
                summary
                    .and_then(|p| p.mtu)
                    .map_or(usize::MAX, |m| m as usize),
            );

        // Generic transports use PayloadTooLarge for path MTU feedback.
        if outgoing.strict && !outgoing.generic && packet_len > mtu {
            return Poll::Ready(Err(profile_error("mtu", Reason::PathMtu)));
        }
        if let Some(profile) = outgoing.profile {
            match profile {
                IpHeader::V6 {
                    generate_label: true,
                } => {
                    let flow_label = summary.and_then(|s| s.flow_label).unwrap_or_else(|| {
                        let (hi, lo) = (self.stack.0.entropy)();
                        ((u32::from(hi & 15) << 16) | u32::from(lo)).max(1)
                    });
                    header.ip = wire::IpFields::V6 { flow_label };
                }
                IpHeader::V4 {
                    dont_fragment,
                    generate_id,
                } => {
                    let identification = if dont_fragment && generate_id {
                        (self.stack.0.entropy)().0.max(1)
                    } else {
                        0
                    };
                    header.ip = wire::IpFields::V4 {
                        dont_fragment,
                        identification,
                    };
                }
                IpHeader::V6 { .. } => (),
            }
        }
        if FRAGMENT && packet_len > mtu {
            let limit = summary
                .and_then(|p| p.mrds)
                .unwrap_or_else(|| wire::Mrds::minimum(local.is_ipv4()));
            let mut apc = [0; 7];
            let (original, per_fragment) =
                if !outgoing.repeat || surplus.len() == 7 && surplus.first() == Some(&2) {
                    (surplus, &[][..])
                } else if surplus.first() == Some(&2) {
                    // A separate EOL terminates the APC-only original area.
                    apc[..6].copy_from_slice(&surplus[..6]);
                    (&apc[..], &surplus[6..])
                } else {
                    (&[][..], surplus)
                };
            let plan = super::fragment::Plan::new(
                header,
                mtu,
                requested,
                path,
                limit,
                payload,
                (original, per_fragment),
            )?;
            let result = plan.queue(state, policy, self.local, now)?;
            let Some(report) = result else {
                state.writers.insert(self.id, cx.waker().clone());
                return Poll::Pending;
            };
            let wake = state.driver.take();
            drop(guard);
            if let Some(w) = wake {
                w.wake();
            }
            return Poll::Ready(Ok(report));
        }

        let split = outgoing.ip_fragment && packet_len > mtu;
        let (packets, wire_len) = if split {
            if local.is_ipv4()
                && self.stack.0.rewrites_zero_ipv4_id
                && options.identification.or(defaults.identification) == Some(0)
            {
                return Poll::Ready(Err(invalid()));
            }
            // UDP emits fixed base headers. Compute admission before reserving
            // an ID, allocating or copying data on a pending send.
            let prefix = if local.is_ipv4() { 20 } else { 48 };
            let stride = mtu.saturating_sub(prefix) & !7;
            if stride == 0
                || matches!(
                    header.ip,
                    wire::IpFields::V4 {
                        dont_fragment: true,
                        ..
                    }
                )
            {
                return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                    len: payload.len(),
                    max: mtu.saturating_sub(overhead),
                }));
            }

            let data = packet_len - offset;
            let count = 1 + data.saturating_sub(mtu - prefix).div_ceil(stride);
            (count, data + count * prefix)
        } else {
            (1, packet_len)
        };

        if (!split && packet_len > mtu)
            || packets > policy.send_queue
            || wire_len > policy.send_bytes
        {
            return Poll::Ready(Err(DatagramError::PayloadTooLarge {
                len: payload.len(),
                max: mtu.saturating_sub(overhead),
            }));
        }

        if packets > policy.send_queue - state.outgoing.len()
            || wire_len > policy.send_bytes - state.bytes
        {
            state.writers.insert(self.id, cx.waker().clone());
            return Poll::Pending;
        }

        let mut forced_df = false;
        if let wire::IpFields::V4 {
            dont_fragment,
            identification,
        } = &mut header.ip
            && !*dont_fragment
        {
            // On ID exhaustion only packets that already fit can fall back to DF.
            if let Some(id) = state.ids.reserve(
                src,
                peer.ip(),
                if outgoing.profile.is_some() {
                    None
                } else {
                    options.identification.or(defaults.identification)
                },
                now,
            ) {
                *identification = id;
            } else {
                if outgoing.strict {
                    return Poll::Ready(Err(profile_error("df", Reason::Endpoint)));
                }
                if split {
                    return Poll::Ready(Err(
                        io::Error::from(io::ErrorKind::AddrNotAvailable).into()
                    ));
                }
                *dont_fragment = true;
                forced_df = true;
            }
        }

        let ipv6_id = if split && local.is_ipv6() {
            state
                .ipv6_ids
                .get_or_insert_default()
                .take((src, peer.ip()), now)
                .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?
        } else {
            0
        };

        let mut bytes = if split {
            Vec::new()
        } else {
            state.free.pop().unwrap_or_default()
        };
        bytes.resize(packet_len, 0);
        header
            .encode(payload, surplus, checksum, &mut bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

        let mut quote = [0; 8];
        quote.copy_from_slice(&bytes[offset..offset + 8]);

        let mut quoted_len = packet_len;
        if split {
            let packet = IpPacket::parse(&bytes).map_err(io::Error::other)?;
            let mut plan = Fragmenter::new(packet, mtu, ipv6_id).map_err(io::Error::other)?;
            debug_assert_eq!((packets, wire_len), (plan.remaining(), plan.wire_len()));
            quoted_len = plan.next_len();

            let original = state.outgoing.len();
            while plan.next_len() != 0 {
                let mut buf = state.free.pop().unwrap_or_default();
                buf.resize(plan.next_len(), 0);
                if let Err(e) = plan.write_next(&mut buf) {
                    state.outgoing.truncate(original);
                    return Poll::Ready(Err(io::Error::other(e).into()));
                }
                state.outgoing.push_back(buf);
            }
        } else {
            state.outgoing.push_back(bytes);
        }

        let summary = binding.paths.touch_slot(slot, path, policy, now);
        if outgoing.profile
            == Some(IpHeader::V6 {
                generate_label: true,
            })
            && let wire::IpFields::V6 { flow_label } = header.ip
        {
            summary.flow_label = Some(flow_label);
        }
        summary.sent = summary.sent.saturating_add(1);
        summary.sent_bytes = summary.sent_bytes.saturating_add(payload.len() as u64);
        summary.quote = Some((quote, quoted_len as u32));
        state.bytes += wire_len;

        let wake = state.driver.take();
        drop(guard);
        if let Some(w) = wake {
            w.wake();
        }
        Poll::Ready(Ok(SendReport {
            header,
            packet_len: wire_len,
            packets,
            effective_mtu: mtu,
            forced_df,
            size_clamped: mtu < requested,
        }))
    }
}

impl DatagramSender for Sender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        d: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        if let Some(binding) = &self.transport {
            return self
                .poll_profile::<true>(
                    cx,
                    d,
                    self.options.send,
                    binding.options,
                    Some(binding.header),
                    binding.strict,
                )
                .map_ok(|report| binding.feedback.record(report));
        }
        self.submit::<false, false>(cx, d, SendOptions::default(), Outgoing::default(), None)
            .map_ok(|_| ())
    }

    fn capabilities(&self) -> DatagramCapabilities {
        self.stack
            .capabilities(self.options, self.transport.as_ref())
    }
}

impl Clone for Sender {
    fn clone(&self) -> Self {
        let mut state = self.stack.0.state.lock();
        state.generation += 1;
        Self {
            stack: self.stack.clone(),
            local: self.local,
            binding: self.binding,
            id: state.generation,
            options: self.options,
            transport: self.transport.clone(),
        }
    }
}
