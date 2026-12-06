use std::{future::Future as _, net::IpAddr, pin::Pin};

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
    permits: Arc<Semaphore>,
}

pub(super) struct Leg {
    sender: WeakPacketSender,
    stop: CancellationToken,
}

struct Reader {
    socket: UdpPacketSocket,
    peer: SocketAddr,
    generation: u64,
    stop: Pin<Box<WaitForCancellationFutureOwned>>,
    _permit: OwnedSemaphorePermit,
}

pub(super) struct Readers {
    queue: mpsc::Receiver<Reader>,
    legs: Vec<Reader>,
    next: usize,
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
    (
        Some(Opener {
            local,
            config: socket,
            queue: tx,
            permits: Arc::new(Semaphore::new(limit)),
        }),
        Some(Readers {
            queue: rx,
            legs: Vec::new(),
            next: 0,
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
        self.queue
            .try_send(Reader {
                socket,
                peer,
                generation: registration.generation,
                stop: Box::pin(stop.clone().cancelled_owned()),
                _permit: permit,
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
        scratch: &mut [u8],
        mut dispatch: impl FnMut(SocketAddr, u64, &DatagramMetadata, &[u8]),
    ) -> bool {
        if let Poll::Ready(Some(reader)) = self.queue.poll_recv(cx) {
            self.legs.push(reader);
            // Register for queued setup while some sockets may stay idle.
            cx.waker().wake_by_ref();
        }
        let mut remaining = self.legs.len();
        while remaining != 0 {
            remaining -= 1;
            self.next %= self.legs.len();
            let reader = &mut self.legs[self.next];
            if reader.stop.as_mut().poll(cx).is_ready() {
                self.legs.swap_remove(self.next);
                continue;
            }

            let mut metadata = [DatagramMetadata::empty()];
            let mut peer = [reader.peer];
            match reader.socket.poll_recv_from(
                cx,
                &mut [IoSliceMut::new(scratch)],
                &mut metadata,
                &mut peer,
            ) {
                Poll::Pending => self.next += 1,
                Poll::Ready(Ok(_)) => {
                    if metadata[0].validate(scratch.len()).is_ok()
                        && scoped_peer(peer[0], metadata[0].interface_index) == reader.peer
                    {
                        dispatch(
                            reader.peer,
                            reader.generation,
                            &metadata[0],
                            &scratch[..metadata[0].len],
                        );
                    }
                    self.next += 1;
                    return true;
                }
                Poll::Ready(Err(_)) => {
                    self.legs.swap_remove(self.next);
                    // The weak sender falls back as soon as the reader releases the socket.
                }
            }
        }
        false
    }
}
