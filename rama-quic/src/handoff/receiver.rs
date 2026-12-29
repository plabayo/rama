//! Gate public receive batches and deliver the predecessor's private queue.
//! Senders use the public socket throughout replacement.

use super::{Inbox, Monitor, Owner, Phase, State, wire};
use crate::proxy::backend::destination;
use parking_lot::Mutex;
use rama_net::{address::SocketAddress, socket::core::SockRef, stream::Socket};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSocket, UdpPacketSender,
    UdpPacketSocket,
};
use std::{
    fmt,
    io::{self, IoSliceMut, Read as _},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, Interest, ReadBuf},
    time::{Instant, Sleep},
};

const REAP_INTERVAL: Duration = Duration::from_secs(1);

pub(super) struct Receiver {
    reader: Monitor,
    public: Option<UdpPacketSocket>,
    sender: UdpPacketSender,
    local: SocketAddress,
    receive: Inbox,
    state: Arc<Mutex<State>>,
    check: Option<Pin<Box<Sleep>>>,
    sparse: bool,
    rejected_frames: u64,
}

impl Receiver {
    pub(super) fn new(
        public: UdpPacketSocket,
        reader: Monitor,
        receive: Inbox,
        state: Arc<Mutex<State>>,
    ) -> io::Result<Self> {
        Ok(Self {
            reader,
            local: public.local_addr()?,
            sender: public.create_sender(),
            public: Some(public),
            receive,
            state,
            check: None,
            sparse: false,
            rejected_frames: 0,
        })
    }

    pub(super) fn poll_private(
        receive: &Inbox,
        rejected: &mut u64,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        ready!(receive.poll_recv_ready(cx))?;
        let socket = SockRef::from(receive);
        let mut count = 0;
        for _ in 0..buffers.len() {
            let mut header = [0; wire::HEADER];
            let buffer = &mut buffers[count];
            let mut spare = [0];
            let n = receive.try_io(Interest::READABLE, || {
                (&*socket).read_vectored(&mut [
                    IoSliceMut::new(&mut header),
                    IoSliceMut::new(buffer),
                    IoSliceMut::new(&mut spare),
                ])
            });
            match n {
                Ok(n) => {
                    if let Some(meta) = wire::decode_header(&header, n, buffer.len()) {
                        metadata[count] = meta;
                        count += 1;
                    } else {
                        *rejected += 1;
                    }
                }
                // Winsock discards the rest of an oversized UDP datagram.
                #[cfg(windows)]
                Err(e) if rama_udp::is_datagram_too_large(&e) => *rejected += 1,
                Err(e) if count > 0 || e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Poll::Ready(Err(e.into())),
            }
        }
        if count == 0 {
            // Re-arm readiness after WouldBlock or a batch of malformed frames.
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}

// The draining worker no longer has an inventory. Report malformed and
// oversized frames here, once, without logging on the receive path.
impl Drop for Receiver {
    fn drop(&mut self) {
        if self.rejected_frames != 0 {
            rama_core::telemetry::tracing::warn!(address = %self.local, rejected = self.rejected_frames, "invalid private QUIC frames");
        }
    }
}

impl fmt::Debug for Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receiver")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Socket for Receiver {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.local)
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Err(io::ErrorKind::NotConnected.into())
    }
}

impl DatagramSocket for Receiver {
    type Sender = UdpPacketSender;

    fn create_sender(&self) -> Self::Sender {
        self.sender.clone()
    }

    fn capabilities(&self) -> DatagramCapabilities {
        rama_udp::DatagramSender::capabilities(&self.sender)
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        if buffers.len() != metadata.len() {
            return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
                buffers: buffers.len(),
                metadata: metadata.len(),
            }));
        }
        if buffers.is_empty() {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        }

        // Serialize the transition with one batch of nonblocking work. No task waits
        // for the kernel, a peer or a connection lock while holding this guard.
        let mut state = self.state.lock();
        if state
            .reader
            .as_ref()
            .is_none_or(|w| !w.will_wake(cx.waker()))
        {
            state.reader = Some(cx.waker().clone());
        }
        match state.phase {
            Phase::Staged | Phase::Quiesced => return Poll::Pending,
            Phase::Draining => {
                // Commit is final. Release the public read registration while
                // the independent send handles continue to use the socket.
                self.public = None;
                // No data is sent on the lifetime stream. EOF means that
                // every copy of the active reader's end has closed. Release
                // the shared UDP bind instead of waiting out the drain.
                if Pin::new(&mut self.reader)
                    .poll_read(cx, &mut ReadBuf::new(&mut [0]))
                    .is_ready()
                {
                    if let Some(shutdown) = state.shutdown.take() {
                        shutdown.request();
                    }
                    return Poll::Pending;
                }
                return Self::poll_private(
                    &self.receive,
                    &mut self.rejected_frames,
                    cx,
                    buffers,
                    metadata,
                );
            }
            Phase::Active => {}
        }

        let Some(public) = self.public.as_mut() else {
            return Poll::Ready(Err(DatagramError::Closed));
        };
        if state.router.is_none() {
            return public.poll_recv(cx, buffers, metadata);
        }

        {
            let check = self
                .check
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(REAP_INTERVAL)));
            if check.as_mut().poll(cx).is_ready() {
                let now = Instant::now();
                let before = state.previous.len();
                let State {
                    previous, router, ..
                } = &mut *state;
                previous.retain(|route| {
                    let live = route.live(now);
                    if !live && let Some(router) = router {
                        router.retire(route.id);
                    }
                    live
                });
                state.stats.retired += (before - state.previous.len()) as u64;
                if state.previous.is_empty() {
                    state.router = None;
                    self.check = None;
                } else {
                    check.as_mut().reset(now + REAP_INTERVAL);
                    let _pending = check.as_mut().poll(cx);
                }
            }
        }
        state.poll_batch(
            cx,
            buffers,
            metadata,
            &mut self.sparse,
            |cx, buffers, metadata| public.poll_recv(cx, buffers, metadata),
        )
    }
}

impl State {
    #[inline]
    pub(super) fn poll_batch(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        sparse: &mut bool,
        mut recv: impl FnMut(
            &mut Context<'_>,
            &mut [IoSliceMut<'_>],
            &mut [DatagramMetadata],
        ) -> Poll<Result<usize, DatagramError>>,
    ) -> Poll<Result<usize, DatagramError>> {
        // Forwarded entries never reach the driver's work limiter. Allow
        // at most one batch of entries per poll, including coalesced ones.
        // Re-arm readiness inline after forwarding an isolated request so
        // the whole endpoint doesn't have to run again just for WouldBlock.
        let mut remaining = buffers.len();
        loop {
            // A single slot skips batch setup for the empty probe and the
            // next isolated request. A burst costs two single reads before
            // the next iteration returns to full batches.
            let slots = if *sparse { 1 } else { remaining };
            let count = ready!(recv(cx, &mut buffers[..slots], &mut metadata[..slots]))?;
            let kept = self.dispatch(&mut buffers[..count], &mut metadata[..count]);
            *sparse = count == 1 && remaining == buffers.len() && kept == 0;
            if kept != 0 {
                return Poll::Ready(Ok(kept));
            }
            remaining -= count;
            if remaining == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
    }

    // Compact the packets left for this endpoint without allocating or
    // reordering them. Only packets following a forwarded one need copying.
    pub(super) fn dispatch(
        &mut self,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> usize {
        let Some(router) = &mut self.router else {
            return buffers.len();
        };
        let mut kept = 0;
        for i in 0..buffers.len() {
            let mut meta = metadata[i];
            if meta.validate(buffers[i].len()).is_err() {
                self.stats.dropped += 1;
                continue;
            }

            // GRO groups by path, not CID. Different segments on the same
            // path can belong to different endpoints. A short segment can
            // only occur last, so removing whole segments preserves the
            // stride of those that stay. Leave an all-local group untouched.
            let buf = &mut buffers[i][..meta.len];
            let stride = meta.segment_size.map_or(meta.len.max(1), |size| size.get());
            let mut local = 0;
            for start in (0..buf.len()).step_by(stride) {
                let end = (start + stride).min(buf.len());
                let packet = &buf[start..end];
                if let Some((cid, _)) = destination(packet)
                    && let Some(owner @ Owner::Previous(_)) = router.lookup(cid)
                {
                    let Some(route) = self.previous.iter().find(|r| r.id == owner) else {
                        self.stats.dropped += 1;
                        continue;
                    };
                    // Preserve GRO across the private hop only if every
                    // segment matches the verified ID. Mixed groups take
                    // the per-datagram path.
                    if start == 0
                        && meta.segment_size.is_some()
                        && buf[end..]
                            .chunks(stride)
                            .all(|part| destination(part).is_some_and(|(other, _)| other == cid))
                    {
                        route.forward_group(&meta, buf, &mut self.stats);
                        break;
                    }
                    let mut single = meta;
                    single.segment_size = None;
                    if route.forward(&single, packet) {
                        self.stats.forwarded += 1;
                        self.stats.forwarded_frames += 1;
                    } else {
                        // Congestion or a crashed peer costs at most this packet.
                        self.stats.dropped += 1;
                    }
                } else {
                    if start != local {
                        buf.copy_within(start..end, local);
                    }
                    local += end - start;
                }
            }
            if local == 0 {
                continue;
            }
            if local != meta.len {
                meta.len = local;
                meta.original_len = local;
                if local <= stride {
                    meta.segment_size = None;
                }
            }
            if kept != i {
                let (out, input) = buffers.split_at_mut(i);
                if out[kept].len() < meta.len {
                    self.stats.dropped += 1;
                    continue;
                }
                out[kept][..meta.len].copy_from_slice(&input[0][..meta.len]);
            }
            metadata[kept] = meta;
            kept += 1;
        }
        kept
    }
}
