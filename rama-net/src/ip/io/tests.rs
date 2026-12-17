use std::{
    error::Error,
    io::{self, IoSlice, IoSliceMut},
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use parking_lot::Mutex;
use tokio::time::timeout;

use super::{
    PacketIoError, PacketMetadata, PacketReceiver, PacketReceiverExt as _, PacketSender,
    PacketSenderExt as _,
    memory::{MemoryPacketEndpoint, MemoryPacketSender, linked_pair},
};

const MTU: usize = 64;

fn pair(capacity: usize) -> (MemoryPacketEndpoint, MemoryPacketEndpoint) {
    linked_pair(
        NonZeroUsize::new(capacity).unwrap(),
        NonZeroUsize::new(MTU).unwrap(),
    )
}

#[derive(Default)]
struct CountingWaker(AtomicUsize);

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker::default());
    (counter.clone(), Waker::from(counter))
}

fn recv_now<R: PacketReceiver>(
    receiver: &mut R,
    buffers: &mut [[u8; MTU]],
) -> Poll<Result<Vec<Vec<u8>>, PacketIoError>> {
    let mut metadata = vec![PacketMetadata::default(); buffers.len()];
    let mut slices: Vec<_> = buffers.iter_mut().map(|b| IoSliceMut::new(b)).collect();
    let mut cx = Context::from_waker(Waker::noop());
    receiver
        .poll_recv(&mut cx, &mut slices, &mut metadata)
        .map_ok(|n| {
            slices[..n]
                .iter()
                .zip(&metadata)
                .map(|(buffer, meta)| buffer[..meta.len].to_vec())
                .collect()
        })
}

fn send_with<S: PacketSender>(
    sender: &mut S,
    waker: &Waker,
    packets: &[&[u8]],
) -> Poll<Result<usize, PacketIoError>> {
    let slices: Vec<_> = packets.iter().map(|p| IoSlice::new(p)).collect();
    sender.poll_send(&mut Context::from_waker(waker), &slices)
}

#[tokio::test]
async fn packets_cross_in_order_and_in_both_directions() {
    let (left, mut right) = pair(4);
    let mut to_right = left.create_sender().unwrap();
    let mut to_left = right.create_sender().unwrap();
    let mut left = left;

    assert_eq!(
        to_right
            .send_batch(&[IoSlice::new(b"one"), IoSlice::new(b"two")])
            .await
            .unwrap(),
        2
    );
    to_left.send(b"back").await.unwrap();

    let mut buffers = [[0; MTU]; 4];
    let Poll::Ready(Ok(received)) = recv_now(&mut right, &mut buffers) else {
        panic!("packets were queued");
    };
    assert_eq!(received, [b"one".to_vec(), b"two".to_vec()]);

    let mut buffer = [0; MTU];
    let metadata = left.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"back");
}

#[test]
fn a_receive_fills_at_most_the_offered_slots_and_keeps_the_rest() {
    let (left, mut right) = pair(4);
    let mut sender = left.create_sender().unwrap();
    let waker = Waker::noop();
    assert!(matches!(
        send_with(&mut sender, waker, &[b"a", b"b", b"c"]),
        Poll::Ready(Ok(3))
    ));

    let mut one = [[0; MTU]; 1];
    assert!(matches!(recv_now(&mut right, &mut one), Poll::Ready(Ok(p)) if p == [b"a".to_vec()]));
    let mut four = [[0; MTU]; 4];
    assert!(
        matches!(recv_now(&mut right, &mut four), Poll::Ready(Ok(p)) if p == [b"b".to_vec(), b"c".to_vec()])
    );
}

#[test]
fn a_full_ring_accepts_a_prefix_then_wakes_every_blocked_sender_on_drain() {
    let (left, mut right) = pair(2);
    let mut first = left.create_sender().unwrap();
    let mut second = left.create_sender().unwrap();
    let (first_wakes, first_waker) = counting_waker();
    let (second_wakes, second_waker) = counting_waker();

    assert!(matches!(
        send_with(&mut first, &first_waker, &[b"1", b"2", b"3"]),
        Poll::Ready(Ok(2))
    ));
    assert!(send_with(&mut first, &first_waker, &[b"3"]).is_pending());
    assert!(send_with(&mut second, &second_waker, &[b"4"]).is_pending());
    // Re-polling with the same task does not take another sender's registration.
    assert!(send_with(&mut first, &first_waker, &[b"3"]).is_pending());

    let mut buffers = [[0; MTU]; 1];
    assert!(recv_now(&mut right, &mut buffers).is_ready());
    assert_eq!(first_wakes.0.load(Ordering::SeqCst), 1);
    assert_eq!(second_wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        send_with(&mut second, &second_waker, &[b"4"]),
        Poll::Ready(Ok(1))
    ));
}

#[test]
fn a_pending_receive_registers_and_consumes_nothing() {
    let (left, mut right) = pair(2);
    let (wakes, waker) = counting_waker();
    let mut buffer = [0; MTU];
    let mut metadata = [PacketMetadata::default()];
    let poll = right.poll_recv(
        &mut Context::from_waker(&waker),
        &mut [IoSliceMut::new(&mut buffer)],
        &mut metadata,
    );
    assert!(poll.is_pending());

    let mut sender = left.create_sender().unwrap();
    assert!(matches!(
        send_with(&mut sender, Waker::noop(), &[b"x"]),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    let mut buffers = [[0; MTU]; 1];
    assert!(
        matches!(recv_now(&mut right, &mut buffers), Poll::Ready(Ok(p)) if p == [b"x".to_vec()])
    );
}

#[test]
fn the_receiver_drains_then_reports_closed_once_every_writer_is_gone() {
    let (left, mut right) = pair(4);
    let mut sender = left.create_sender().unwrap();
    assert!(matches!(
        send_with(&mut sender, Waker::noop(), &[b"late"]),
        Poll::Ready(Ok(1))
    ));
    drop(left);

    // The surviving sender keeps the direction open.
    let mut buffers = [[0; MTU]; 1];
    assert!(recv_now(&mut right, &mut buffers).is_ready());
    assert!(recv_now(&mut right, &mut buffers).is_pending());

    let (wakes, waker) = counting_waker();
    let mut buffer = [0; MTU];
    assert!(
        right
            .poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut [PacketMetadata::default()],
            )
            .is_pending()
    );
    drop(sender);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        recv_now(&mut right, &mut buffers),
        Poll::Ready(Err(PacketIoError::Closed))
    ));
}

#[test]
fn sending_to_a_dropped_endpoint_fails_and_wakes_blocked_senders() {
    let (left, right) = pair(1);
    let mut sender = left.create_sender().unwrap();
    let (wakes, waker) = counting_waker();
    assert!(matches!(
        send_with(&mut sender, &waker, &[b"a"]),
        Poll::Ready(Ok(1))
    ));
    assert!(send_with(&mut sender, &waker, &[b"b"]).is_pending());
    drop(right);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        send_with(&mut sender, &waker, &[b"b"]),
        Poll::Ready(Err(PacketIoError::Closed))
    ));
}

#[test]
fn invalid_packets_fail_alone_or_end_the_accepted_prefix() {
    let (left, mut right) = pair(4);
    let mut sender = left.create_sender().unwrap();
    let waker = Waker::noop();
    let oversized = [0; MTU + 1];

    assert!(matches!(
        send_with(&mut sender, waker, &[&oversized]),
        Poll::Ready(Err(PacketIoError::PacketTooLarge { len, max: MTU })) if len == MTU + 1
    ));
    assert!(matches!(
        send_with(&mut sender, waker, &[b""]),
        Poll::Ready(Err(PacketIoError::MalformedPacket))
    ));
    assert!(matches!(
        send_with(&mut sender, waker, &[b"ok", &oversized]),
        Poll::Ready(Ok(1))
    ));
    assert!(matches!(
        send_with(&mut sender, waker, &[]),
        Poll::Ready(Ok(0))
    ));

    let mut buffers = [[0; MTU]; 4];
    assert!(
        matches!(recv_now(&mut right, &mut buffers), Poll::Ready(Ok(p)) if p == [b"ok".to_vec()])
    );
}

#[test]
fn receive_slots_are_checked_before_anything_is_consumed() {
    let (left, mut right) = pair(2);
    let mut sender = left.create_sender().unwrap();
    assert!(matches!(
        send_with(&mut sender, Waker::noop(), &[b"kept"]),
        Poll::Ready(Ok(1))
    ));
    let mut cx = Context::from_waker(Waker::noop());

    let mut small = [0; MTU - 1];
    assert!(matches!(
        right.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut small)], &mut [PacketMetadata::default()]),
        Poll::Ready(Err(PacketIoError::BufferTooSmall { len, required: MTU })) if len == MTU - 1
    ));
    let mut buffer = [0; MTU];
    assert!(matches!(
        right.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buffer)], &mut []),
        Poll::Ready(Err(PacketIoError::InvalidReceiveSlots {
            buffers: 1,
            metadata: 0
        }))
    ));
    assert!(matches!(
        right.poll_recv(&mut cx, &mut [], &mut []),
        Poll::Ready(Err(PacketIoError::InvalidReceiveSlots {
            buffers: 0,
            metadata: 0
        }))
    ));

    let mut buffers = [[0; MTU]; 1];
    assert!(
        matches!(recv_now(&mut right, &mut buffers), Poll::Ready(Ok(p)) if p == [b"kept".to_vec()])
    );
}

#[test]
fn ring_slots_wrap_and_keep_exact_lengths() {
    let (left, mut right) = pair(3);
    let mut sender = left.create_sender().unwrap();
    let waker = Waker::noop();
    let mut buffers = [[0; MTU]; 3];
    for round in 0..10_u8 {
        let long = [round; MTU];
        let short = [round];
        assert!(matches!(
            send_with(&mut sender, waker, &[&long, &short]),
            Poll::Ready(Ok(2))
        ));
        let Poll::Ready(Ok(received)) = recv_now(&mut right, &mut buffers) else {
            panic!("queued");
        };
        assert_eq!(received, [long.to_vec(), short.to_vec()]);
    }
}

#[test]
fn a_dropped_sender_frees_its_slot_for_a_new_sender() {
    let (left, mut right) = pair(1);
    let mut blocked = left.create_sender().unwrap();
    let (stale_wakes, stale) = counting_waker();
    assert!(matches!(
        send_with(&mut blocked, &stale, &[b"a"]),
        Poll::Ready(Ok(1))
    ));
    assert!(send_with(&mut blocked, &stale, &[b"b"]).is_pending());
    drop(blocked);

    let mut fresh = left.create_sender().unwrap();
    let (fresh_wakes, waker) = counting_waker();
    assert!(send_with(&mut fresh, &waker, &[b"c"]).is_pending());
    let mut buffers = [[0; MTU]; 1];
    assert!(recv_now(&mut right, &mut buffers).is_ready());
    assert_eq!(stale_wakes.0.load(Ordering::SeqCst), 0);
    assert_eq!(fresh_wakes.0.load(Ordering::SeqCst), 1);
}

#[test]
fn dropping_the_last_writer_wakes_a_pending_receiver() {
    let (left, mut right) = pair(2);
    let (wakes, waker) = counting_waker();
    let mut buffer = [0; MTU];
    assert!(
        right
            .poll_recv(
                &mut Context::from_waker(&waker),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut [PacketMetadata::default()],
            )
            .is_pending()
    );
    drop(left);
    assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
    let mut buffers = [[0; MTU]; 1];
    assert!(matches!(
        recv_now(&mut right, &mut buffers),
        Poll::Ready(Err(PacketIoError::Closed))
    ));
}

#[test]
fn io_errors_keep_their_cause() {
    let err = PacketIoError::from(io::Error::new(io::ErrorKind::BrokenPipe, "gone"));
    let source = err.source().expect("io cause");
    assert_eq!(source.to_string(), "gone");
    assert!(err.to_string().contains("gone"));
}

#[tokio::test]
async fn closing_one_direction_drains_it_while_the_other_keeps_flowing() {
    let (mut left, mut right) = pair(4);
    let mut to_right = left.create_sender().unwrap();
    let mut other_to_right = left.create_sender().unwrap();
    let mut to_left = right.create_sender().unwrap();

    to_right.send(b"last").await.unwrap();
    to_right.close().await.unwrap();
    assert!(matches!(
        other_to_right.send(b"late").await,
        Err(PacketIoError::Closed)
    ));

    let mut buffer = [0; MTU];
    let metadata = right.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"last");
    assert!(matches!(
        right.recv(&mut buffer).await,
        Err(PacketIoError::Closed)
    ));

    to_left.send(b"reverse").await.unwrap();
    let metadata = left.recv(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..metadata.len], b"reverse");
}

#[test]
fn closing_wakes_blocked_senders_and_a_pending_receiver() {
    let (left, mut right) = pair(1);
    let mut closer = left.create_sender().unwrap();
    let mut blocked = left.create_sender().unwrap();
    let (sender_wakes, sender_waker) = counting_waker();
    assert!(matches!(
        send_with(&mut blocked, &sender_waker, &[b"a", b"b"]),
        Poll::Ready(Ok(1))
    ));
    assert!(send_with(&mut blocked, &sender_waker, &[b"b"]).is_pending());

    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(closer.poll_close(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(sender_wakes.0.load(Ordering::SeqCst), 1);
    assert!(matches!(
        send_with(&mut blocked, &sender_waker, &[b"b"]),
        Poll::Ready(Err(PacketIoError::Closed))
    ));
    let mut buffers = [[0; MTU]; 1];
    assert!(
        matches!(recv_now(&mut right, &mut buffers), Poll::Ready(Ok(p)) if p == [b"a".to_vec()])
    );
    assert!(matches!(
        recv_now(&mut right, &mut buffers),
        Poll::Ready(Err(PacketIoError::Closed))
    ));

    let (mut reverse_rx, other) = (left, right);
    let mut reverse_tx = other.create_sender().unwrap();
    let (receiver_wakes, receiver_waker) = counting_waker();
    let mut buffer = [0; MTU];
    assert!(
        reverse_rx
            .poll_recv(
                &mut Context::from_waker(&receiver_waker),
                &mut [IoSliceMut::new(&mut buffer)],
                &mut [PacketMetadata::default()],
            )
            .is_pending()
    );
    assert!(matches!(
        reverse_tx.poll_close(&mut cx),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(receiver_wakes.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn one_descriptor_array_is_reused_across_batches_and_cancelled_receives() {
    let (left, mut right) = pair(4);
    let mut sender = left.create_sender().unwrap();
    let mut storage = [[0_u8; MTU]; 2];
    let [first, second] = &mut storage;
    let mut buffers = [IoSliceMut::new(first), IoSliceMut::new(second)];
    let mut metadata = [PacketMetadata::default(); 2];

    for round in 0..3_u8 {
        let cancelled = timeout(
            Duration::from_millis(1),
            right.recv_batch(&mut buffers, &mut metadata),
        )
        .await;
        assert!(cancelled.is_err(), "nothing was queued");

        sender
            .send_batch(&[IoSlice::new(&[round; 3]), IoSlice::new(&[round; 5])])
            .await
            .unwrap();
        let received = right.recv_batch(&mut buffers, &mut metadata).await.unwrap();
        assert_eq!(received, 2);
        assert_eq!(&buffers[0][..metadata[0].len], &[round; 3]);
        assert_eq!(&buffers[1][..metadata[1].len], &[round; 5]);
    }
}

#[test]
fn a_waker_may_drop_a_sender_of_the_ring_it_is_woken_from() {
    struct DropSenderOnWake(Mutex<Option<MemoryPacketSender>>);

    impl Wake for DropSenderOnWake {
        fn wake(self: Arc<Self>) {
            drop(self.0.lock().take());
        }
    }

    let (finished_tx, finished_rx) = mpsc::channel();
    thread::spawn(move || {
        let (left, mut right) = pair(1);
        let mut sender = left.create_sender().unwrap();
        let victim = Arc::new(DropSenderOnWake(Mutex::new(Some(
            left.create_sender().unwrap(),
        ))));
        let waker = Waker::from(victim.clone());
        let mut buffer = [0; MTU];
        assert!(
            right
                .poll_recv(
                    &mut Context::from_waker(&waker),
                    &mut [IoSliceMut::new(&mut buffer)],
                    &mut [PacketMetadata::default()],
                )
                .is_pending()
        );
        assert!(matches!(
            send_with(&mut sender, Waker::noop(), &[b"wake"]),
            Poll::Ready(Ok(1))
        ));
        assert!(victim.0.lock().is_none());
        finished_tx.send(()).unwrap();
    });
    finished_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("send completed without deadlocking on its own ring lock");
}
