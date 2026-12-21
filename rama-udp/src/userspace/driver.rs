use super::{
    Binding, Entry, Observation, ObservationSource, Path, Stack, State, Surplus, wildcard, wire,
};
use crate::DatagramError;
use rama_net::ip::{
    IpProtocol,
    dispatch::{Dispatcher, DropReason, Input},
    fragment::{DispatchError, Reassembler},
    icmp::IcmpErrorKind,
    io::{
        PacketIoError, PacketMetadata, PacketReceiverOwned, PacketReceiverOwnedExt,
        PacketSenderOwned, PacketSenderOwnedExt, ReceiveBatch,
    },
};
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    task::{Poll, Waker},
};
use tokio::time::Instant;

/// Single receiver for the link. Run within the caller's task or scope.
pub struct Driver<R: PacketReceiverOwned> {
    pub(super) stack: Stack,
    pub(super) receiver: R,
    pub(super) fragments: Option<Box<Reassembler>>,
    pub(super) sender: R::Sender,
}

impl<R: PacketReceiverOwned> Drop for Driver<R> {
    fn drop(&mut self) {
        let (writers, sockets) = {
            let mut state = self.stack.0.state.lock();
            state.closed = true;
            state.outgoing.clear();
            state.free.clear();
            state.driver = None;
            (
                std::mem::take(&mut state.writers),
                std::mem::take(&mut state.sockets),
            )
        };
        for w in writers
            .into_values()
            .chain(sockets.into_values().filter_map(|s| s.reader))
        {
            w.wake();
        }
    }
}

impl<R: PacketReceiverOwned + Send> Driver<R> {
    /// Receive and transmit independently, including while a peer is
    /// backpressured. Cancellation drops both owned operations.
    pub async fn run(mut self) -> Result<(), PacketIoError> {
        tokio::select! {
            result=receive(&self.stack,&mut self.receiver,self.fragments.as_deref_mut())=>result,
            result=transmit(&self.stack,&mut self.sender)=>result,
        }
    }
}

async fn receive<R: PacketReceiverOwned + Send>(
    stack: &Stack,
    receiver: &mut R,
    mut fragments: Option<&mut Reassembler>,
) -> Result<(), PacketIoError> {
    let origin = Instant::now();
    let caps = receiver.capabilities_owned();
    let mut buffers = ReceiveBatch::new(caps.max_receive_batch, caps.max_packet_size);
    let mut metadata = [PacketMetadata::default(); ReceiveBatch::LIMIT];
    let mut dispatcher = Dispatcher::default();
    let mut readers = Vec::with_capacity(caps.max_receive_batch.min(ReceiveBatch::LIMIT));
    loop {
        let (count, next) = {
            let width = buffers.width();
            let receive = receiver.recv_owned(buffers, &mut metadata[..width]);

            if let Some(cache) = fragments.as_deref_mut().filter(|c| c.deadline().is_some()) {
                // Retain the same owned receive across timer wakes.
                tokio::pin!(receive);
                loop {
                    let now = origin.elapsed();
                    for _ in 0..ReceiveBatch::LIMIT {
                        if cache.expire_one(now).is_none() {
                            break;
                        }
                    }

                    let Some(deadline) = cache.deadline() else {
                        break receive.await;
                    };

                    tokio::select! {
                        result=&mut receive=>break result,
                        _=tokio::time::sleep_until(origin+deadline)=>{}
                    }
                }
            } else {
                receive.await
            }
        };

        buffers = next;
        let count = count?;
        if count == 0 || count > buffers.width() {
            return Err(PacketIoError::MalformedPacket);
        }

        let packets = &buffers.as_mut()[..count];
        let now = fragments
            .as_ref()
            .map(|_| origin.elapsed())
            .unwrap_or_default();

        let mut dispatch = |packet: &[u8], pending: Option<&mut Vec<Waker>>| {
            let route = |protocol, input: Input<'_>| {
                (protocol == IpProtocol::UDP).then(|| {
                    stack.route(input, ObservationSource::PacketLink, |w| match pending {
                        Some(readers) => readers.push(w),
                        None => w.wake(),
                    })
                })
            };

            // Drops are local to this packet. Pending fragments and misses
            // for other protocols must not count as reassembly failures.
            let rejected = if let Some(cache) = &mut fragments {
                matches!(
                    cache.dispatch(0, now, &mut dispatcher, packet, route),
                    Err(DispatchError::Fragment(_))
                )
            } else {
                matches!(
                    dispatcher.dispatch(packet, route),
                    Err(DropReason::NeedsReassembly)
                )
            };

            if rejected {
                let mut state = stack.0.state.lock();
                let count = &mut state.counters.rejected_fragments;
                *count = count.saturating_add(1);
            }
        };

        if let [packet] = packets {
            if packet.len() != metadata[0].len {
                return Err(PacketIoError::MalformedPacket);
            }
            dispatch(packet, None);
        } else {
            // Publish each burst before waking readers. Otherwise a reader can
            // race the driver and repeatedly drain a partially filled queue.
            // Limit the delay for small queues on multithreaded runtimes.
            let width = stack.0.policy.receive_queue;
            for (burst, meta) in packets.chunks(width).zip(metadata.chunks(width)) {
                let pending = WakeReaders(&mut readers);
                for (packet, meta) in burst.iter().zip(meta) {
                    if packet.len() != meta.len {
                        return Err(PacketIoError::MalformedPacket);
                    }
                    dispatch(packet, Some(pending.0));
                }
            }
        }

        buffers.adjust(count);
        tokio::task::consume_budget().await;
    }
}

// A malformed later packet must not strand readers already removed
// from their bindings. The scratch space is reused by the next burst.
struct WakeReaders<'a>(&'a mut Vec<Waker>);

impl Drop for WakeReaders<'_> {
    fn drop(&mut self) {
        for reader in self.0.drain(..) {
            reader.wake();
        }
    }
}

async fn transmit<S: PacketSenderOwned>(
    stack: &Stack,
    sender: &mut S,
) -> Result<(), PacketIoError> {
    let limit = sender.capabilities_owned().max_send_batch.clamp(1, 64);
    let mut batch = Vec::with_capacity(limit);
    loop {
        poll_fn(|cx| {
            let mut state = stack.0.state.lock();
            if state.outgoing.is_empty() {
                state.driver = Some(cx.waker().clone());
                return Poll::Pending;
            }
            while batch.len() < limit
                && let Some(bytes) = state.outgoing.pop_front()
            {
                state.bytes -= bytes.len();
                batch.push(bytes);
            }
            // Only replace the writer map when a sender hit backpressure.
            // Constructing a fresh hash seed on every burst is unnecessary.
            if !state.writers.is_empty() {
                let writers = std::mem::take(&mut state.writers);
                drop(state);
                for waker in writers.into_values() {
                    waker.wake();
                }
            }
            Poll::Ready(())
        })
        .await;
        while !batch.is_empty() {
            let (sent, next) = sender.send_owned(batch).await;
            batch = next;
            let n = sent?;
            if n == 0 || n > batch.len() {
                return Err(PacketIoError::MalformedPacket);
            }
            let mut state = stack.0.state.lock();
            for buf in batch.drain(..n) {
                if state.free.len() < limit {
                    state.free.push(buf);
                }
            }
        }
        tokio::task::consume_budget().await;
    }
}

impl State {
    fn lookup(&mut self, path: Path) -> Option<&mut Binding> {
        let key = if self.sockets.contains_key(&path.local) {
            path.local
        } else {
            wildcard(path.local)
        };
        self.sockets
            .get_mut(&key)
            .filter(|b| b.peer.is_none_or(|p| p == path.peer))
    }
}

impl Stack {
    /// Route an input selected by the shared IP dispatcher. Returns false
    /// for malformed, unmatched or over-budget traffic.
    pub fn input(&self, input: Input<'_>) -> bool {
        self.route(input, ObservationSource::Dispatcher, Waker::wake)
    }

    fn route(&self, input: Input<'_>, source: ObservationSource, wake: impl FnOnce(Waker)) -> bool {
        let mut drop_reason = if matches!(input, Input::Error { .. }) {
            Rejection::Unrelated
        } else {
            Rejection::Malformed
        };
        let Some(Admission(waker)) = self.enqueue(input, source, &mut drop_reason) else {
            let mut state = self.0.state.lock();
            let count = match drop_reason {
                Rejection::Unrelated => &mut state.counters.unrelated_errors,
                Rejection::OptionPolicy => &mut state.counters.option_policy,
                Rejection::Malformed => &mut state.counters.malformed,
                Rejection::Unmatched => &mut state.counters.unmatched,
                Rejection::Queue => &mut state.counters.queue_full,
                Rejection::Bytes => &mut state.counters.bytes_full,
            };
            *count = count.saturating_add(1);
            return false;
        };
        if let Some(waker) = waker {
            wake(waker);
        }
        true
    }

    fn enqueue(
        &self,
        input: Input<'_>,
        source: ObservationSource,
        reason: &mut Rejection,
    ) -> Option<Admission> {
        let policy = &self.0.policy;
        let (local, peer, ports) = match input {
            Input::Packet { packet, payload } if packet.protocol() == Some(IpProtocol::UDP) => {
                let &[a, b, c, d, ..] = payload else {
                    return None;
                };
                (packet.destination(), packet.source(), [c, d, a, b])
            }
            Input::Error {
                envelope,
                quote,
                quoted_payload,
                ..
            } if quote.protocol == Some(IpProtocol::UDP)
                && envelope.destination() == quote.source =>
            {
                let &[a, b, c, d, ..] = quoted_payload else {
                    return None;
                };
                (quote.source, quote.destination, [a, b, c, d])
            }
            _ => return None,
        };
        let [a, b, c, d] = ports;
        let path = Path {
            local: self
                .normalize(SocketAddr::new(local, u16::from_be_bytes([a, b])))
                .ok()?,
            peer: self
                .normalize(SocketAddr::new(peer, u16::from_be_bytes([c, d])))
                .ok()?,
            interface: policy.interface,
        };
        // Validate checksum and IP/UDP bounds before taking the shared
        // binding lock. Socket-specific omission policy is enforced below.
        let parsed = if let Input::Packet { packet, .. } = input {
            let data = wire::Base::parse(packet, wire::Checksum::OmitIpv4).ok()?;
            *reason = Rejection::Unmatched;
            Some(data)
        } else {
            None
        };
        let mut state = self.0.state.lock();
        let binding = state.lookup(path)?;
        if binding.queue.len() >= policy.receive_queue
            && (parsed.is_some() || binding.peer.is_some())
        {
            *reason = Rejection::Queue;
            return None;
        }
        let now = Instant::now();
        let entry = match input {
            Input::Packet { packet, .. } => {
                *reason = Rejection::Malformed;
                let data = parsed?;
                if (data.checksum == 0 && binding.receive_checksum == wire::Checksum::Required)
                    || data.header.source.port() != path.peer.port()
                    || data.header.destination.port() != path.local.port()
                {
                    return None;
                }
                let (options, reassembled) = if data.surplus.is_empty() {
                    (Surplus::Absent, None)
                } else if binding.udp_options {
                    match binding.receive_options(&data, path, policy, now, reason)? {
                        Delivery::Ready(options, payload) => (options, payload),
                        Delivery::Buffered => return Some(Admission(None)),
                    }
                } else {
                    (Surplus::Disabled, None)
                };
                if let super::ReceivePolicy::Require { .. } = binding.receive_policy {
                    let report = match &options {
                        Surplus::Processed(report) => report.datagram,
                        _ => wire::Report::default(),
                    };
                    if !binding.receive_policy.accepts(report) {
                        *reason = Rejection::OptionPolicy;
                        return None;
                    }
                }
                let len = reassembled.as_ref().map_or(data.payload.len(), Vec::len);
                let (ip_options, next_header) = match packet {
                    rama_net::ip::IpPacket::V4(ip) => (Some(ip.options()), None),
                    rama_net::ip::IpPacket::V6(ip) => {
                        let n = ip.payload().len() - ip.upper_layer_payload()?.len();
                        (
                            (n <= 512).then(|| &ip.payload()[..n]),
                            Some(ip.next_header()),
                        )
                    }
                };
                let charge = len + ip_options.map_or(0, <[u8]>::len) + options.len();
                if charge > policy.receive_bytes - binding.bytes {
                    *reason = Rejection::Bytes;
                    return None;
                }
                binding.bytes += charge;
                let summary = binding.paths.touch(path, policy, now);
                summary.received = summary.received.saturating_add(1);
                summary.received_bytes = summary.received_bytes.saturating_add(len as u64);
                summary.last_header = Some(data.header);
                if let Surplus::Processed(report) = &options {
                    let effective = report.effective();
                    if let Some(limit) = effective.mrds
                        && limit.size >= wire::Mrds::minimum(path.local.is_ipv4()).size
                        && limit.segments >= 2
                    {
                        summary.mrds = Some(limit);
                    }
                    summary.request = effective.request.or(summary.request);
                }
                let observation = Observation {
                    source,
                    ip_options: ip_options.map(Into::into),
                    next_header,
                    header: data.header,
                    path,
                    packet_len: packet.as_bytes().len(),
                    udp_len: 8 + len,
                    checksum: data.checksum,
                    generation: summary.generation,
                    binding: binding.id,
                    options,
                };
                let payload = reassembled.unwrap_or_else(|| {
                    let mut payload = binding.recycled.pop().unwrap_or_default();
                    payload.clear();
                    payload.extend_from_slice(data.payload);
                    payload
                });
                Entry::Packet(observation, payload)
            }
            Input::Error {
                report,
                declared_len,
                quoted_payload,
                ..
            } => {
                let summary = binding.paths.matching(path, policy, now)?;
                let (header, length) = summary.quote?;
                if length as usize != declared_len || !quoted_payload.starts_with(&header) {
                    return None;
                }
                let error = match report.kind()? {
                    IcmpErrorKind::PacketTooBig { mtu } => {
                        if mtu >= length {
                            return None;
                        }
                        let floor = if local.is_ipv4() { 68 } else { 1280 };
                        if mtu < floor {
                            return None;
                        }
                        summary.mtu = Some(mtu);
                        size_error()
                    }
                    IcmpErrorKind::PortUnreachable => {
                        io::Error::from(io::ErrorKind::ConnectionRefused).into()
                    }
                    IcmpErrorKind::HostUnreachable | IcmpErrorKind::NoRoute => {
                        io::Error::from(io::ErrorKind::HostUnreachable).into()
                    }
                    _ => return None,
                };
                summary.quote = None;
                summary.last_error = report.kind();
                // One peer's feedback must never tear down a shared listener.
                if binding.peer.is_none() {
                    return Some(Admission(None));
                }
                Entry::Error(error)
            }
            _ => return None,
        };
        // A single queued entry is common for dedicated associations.
        // Avoid allocating several full observations for their first packet.
        if binding.queue.capacity() == 0 {
            binding.queue.reserve_exact(1);
        }
        binding.queue.push_back(entry);
        Some(Admission(binding.reader.take()))
    }
}

struct Admission(Option<Waker>);

enum Rejection {
    Malformed,
    OptionPolicy,
    Unmatched,
    Unrelated,
    Queue,
    Bytes,
}

fn size_error() -> DatagramError {
    #[cfg(unix)]
    let error = io::Error::from_raw_os_error(libc::EMSGSIZE);
    #[cfg(windows)]
    let error = io::Error::from_raw_os_error(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE);
    #[cfg(not(any(unix, windows)))]
    let error = io::Error::new(io::ErrorKind::InvalidData, "UDP packet exceeds path MTU");
    error.into()
}

enum Delivery {
    Buffered,
    Ready(Surplus, Option<Vec<u8>>),
}

impl Binding {
    // All surplus handling stays outside ordinary UDP admission. The
    // completed allocation becomes the receive buffer without a second copy.
    #[inline(never)]
    fn receive_options(
        &mut self,
        data: &wire::Base<'_>,
        path: Path,
        policy: &super::Policy,
        now: Instant,
        reason: &mut Rejection,
    ) -> Option<Delivery> {
        if self.receive_policy == super::ReceivePolicy::RejectSurplus {
            *reason = Rejection::OptionPolicy;
            return None;
        }
        let mut options =
            wire::decode_area(data.surplus, data.payload.len(), true, data.checksum == 0);
        let mut complete = None;
        if let wire::Options::Fragment(fragment) = options {
            if !self.receive_policy.accepts_fragment(fragment.report) {
                *reason = Rejection::OptionPolicy;
                return None;
            }
            let cache = self.fragments.get_or_insert_with(Default::default);
            complete = cache
                .accept(
                    path,
                    fragment,
                    now,
                    policy.idle_timeout,
                    policy.receive_bytes,
                )
                .ok()?;
            let Some(packet) = &complete else {
                return Some(Delivery::Buffered);
            };
            let (_, area) = packet.data.split_at(packet.payload_len);
            options = wire::decode_area(area, packet.payload_len, true, true);
        }
        let mut report = super::OptionReport {
            raw: Box::default(),
            datagram: wire::Report::default(),
            fragments: complete.as_ref().map(|packet| packet.report),
            discarded: None,
        };
        match options {
            wire::Options::Fragment(_)
            | wire::Options::Disabled
            | wire::Options::Discarded(wire::DiscardReason::Unsafe) => return None,
            wire::Options::Discarded(wire::DiscardReason::Fragment) if data.payload.is_empty() => {
                return None;
            }
            wire::Options::Discarded(reason) if complete.is_none() => {
                return Some(Delivery::Ready(Surplus::Discarded(reason), None));
            }
            wire::Options::Discarded(reason) => report.discarded = Some(reason),
            wire::Options::Present(bytes)
                if complete.is_none() && bytes.iter().all(|&b| b <= 1) =>
            {
                return Some(Delivery::Ready(Surplus::Present(bytes.into()), None));
            }
            wire::Options::Present(bytes) => {
                let payload = complete
                    .as_ref()
                    .map_or(data.payload, |packet| &packet.data[..packet.payload_len]);
                report.datagram = wire::report(bytes, payload).ok()?;
                report.raw = bytes.into();
            }
            wire::Options::Absent => {}
        }
        let payload = complete.map(|mut packet| {
            // RDOS may leave nearly an entire packet of padding. Do not
            // retain that capacity against a tiny application byte charge.
            packet.data.truncate(packet.payload_len);
            if packet.data.capacity() > packet.payload_len + 64 {
                packet.data.shrink_to_fit();
            }
            packet.data
        });
        Some(Delivery::Ready(
            Surplus::Processed(Box::new(report)),
            payload,
        ))
    }
}
