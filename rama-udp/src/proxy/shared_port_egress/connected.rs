use std::{
    future::Future as _,
    net::IpAddr,
    pin::Pin,
    sync::atomic::{AtomicBool, Ordering},
    task::{Wake, Waker},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::WaitForCancellationFutureOwned;

use super::*;
use crate::packet_socket::WeakPacketSender;

#[derive(Debug)]
pub(super) struct Config {
    pub(super) socket: UdpSocketConfig,
    pub(super) limit: NonZeroUsize,
}

#[derive(Debug)]
pub(super) struct Opener {
    local: SocketAddr,
    config: UdpSocketConfig,
    queue: mpsc::Sender<Reader>,
    ready: mpsc::UnboundedSender<Arc<ReadyLeg>>,
    permits: Arc<Semaphore>,
}

pub(super) struct Leg {
    sender: WeakPacketSender,
    stop: CancellationToken,
}

struct Reader {
    socket: UdpPacketSocket,
    peer: SocketAddr,
    ready: Arc<ReadyLeg>,
    waker: Waker,
    stop: Pin<Box<WaitForCancellationFutureOwned>>,
}

struct ReadyLeg {
    generation: u64,
    queued: AtomicBool,
    queue: mpsc::WeakUnboundedSender<Arc<Self>>,
    // A queued wake keeps its slot reserved even after the socket has retired.
    _permit: OwnedSemaphorePermit,
}

impl Wake for ReadyLeg {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        if !self.queued.swap(true, Ordering::AcqRel)
            && let Some(queue) = self.queue.upgrade()
        {
            // The permit and queued flag bound this queue to one entry per leg.
            let _queued = queue.send(self.clone());
        }
    }
}

pub(super) struct Readers {
    queue: mpsc::Receiver<Reader>,
    ready: mpsc::UnboundedReceiver<Arc<ReadyLeg>>,
    legs: HashMap<u64, Reader>,
}

pub(super) fn start(
    config: Option<Config>,
    local: SocketAddr,
) -> (Option<Opener>, Option<Readers>) {
    let Some(Config { socket, limit }) = config else {
        return (None, None);
    };
    let limit = limit.get().min(Semaphore::MAX_PERMITS);
    let (tx, rx) = mpsc::channel(limit);
    let (ready, pending) = mpsc::unbounded_channel();
    (
        Some(Opener {
            local,
            config: socket,
            queue: tx,
            ready,
            permits: Arc::new(Semaphore::new(limit)),
        }),
        Some(Readers {
            queue: rx,
            ready: pending,
            legs: HashMap::default(),
        }),
    )
}

impl Opener {
    pub(super) async fn open(
        &self,
        peer: SocketAddr,
        registration: &Registration<'_>,
    ) -> Option<Leg> {
        if peer.ip().is_multicast() || matches!(peer.ip(), IpAddr::V4(ip) if ip.is_broadcast()) {
            return None;
        }
        let permit = self.permits.clone().try_acquire_owned().ok()?;
        let socket = self.config.connect_bound(self.local, peer).await.ok()?;
        let sender = socket.connected_sender();
        let stop = CancellationToken::new();
        let ready = Arc::new(ReadyLeg {
            generation: registration.generation,
            queued: AtomicBool::new(false),
            queue: self.ready.downgrade(),
            _permit: permit,
        });
        self.queue
            .try_send(Reader {
                socket,
                peer,
                waker: Waker::from(ready.clone()),
                ready,
                stop: Box::pin(stop.clone().cancelled_owned()),
            })
            .ok()?;
        Some(Leg { sender, stop })
    }
}

impl Leg {
    pub(super) fn send(
        &self,
        peer: SocketAddr,
        metadata: &DatagramMetadata,
        payload: &[u8],
    ) -> bool {
        if self.stop.is_cancelled() {
            return false;
        }
        let mut accepted = false;
        for segment in metadata.segments(payload) {
            match self
                .sender
                .try_send(&SendDatagram::new(peer, segment), peer)
            {
                Ok(()) => accepted = true,
                Err(error)
                    if error.send_failure() == SendFailure::Socket
                        || error.is_destination_unreachable()
                        || matches!(&error, DatagramError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied) =>
                {
                    self.stop.cancel();
                    // Replaying the whole group after sending a prefix duplicates datagrams.
                    return accepted;
                }
                Err(error) if is_would_block(&error) => break,
                Err(_) => {}
            }
        }
        true
    }
}

impl Drop for Leg {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Readers {
    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        mut dispatch: impl FnMut(SocketAddr, u64, &DatagramMetadata, &[u8]),
    ) -> bool {
        let installed = if let Poll::Ready(Some(reader)) = self.queue.poll_recv(cx) {
            let generation = reader.ready.generation;
            reader.ready.wake_by_ref();
            self.legs.insert(generation, reader);
            true
        } else {
            false
        };
        let Poll::Ready(Some(ready)) = self.ready.poll_recv(cx) else {
            return installed;
        };
        ready.queued.store(false, Ordering::Release);
        let Some(reader) = self.legs.get_mut(&ready.generation) else {
            return true;
        };
        let mut cx = Context::from_waker(&reader.waker);
        if reader.stop.as_mut().poll(&mut cx).is_ready() {
            self.legs.remove(&ready.generation);
            return true;
        }

        let retire = with_scratch(1, |scratch| {
            let mut metadata = [DatagramMetadata::empty()];
            let mut peer = [reader.peer];
            match reader.socket.poll_recv_from(
                &mut cx,
                &mut [IoSliceMut::new(scratch)],
                &mut metadata,
                &mut peer,
            ) {
                Poll::Pending => false,
                Poll::Ready(Ok(1)) => {
                    if metadata[0].validate(scratch.len()).is_ok()
                        && scoped_peer(peer[0], metadata[0].interface_index) == reader.peer
                    {
                        dispatch(
                            reader.peer,
                            ready.generation,
                            &metadata[0],
                            &scratch[..metadata[0].len],
                        );
                    }
                    // More packets can already be queued. Give other ready legs a turn first.
                    ready.wake_by_ref();
                    false
                }
                Poll::Ready(Err(error)) if sys::is_datagram_receive_error(&error) => {
                    ready.wake_by_ref();
                    false
                }
                Poll::Ready(_) => true,
            }
        });
        if retire {
            // The weak sender falls back as soon as the reader releases the socket.
            self.legs.remove(&ready.generation);
        }
        true
    }
}
