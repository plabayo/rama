use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Barrier, mpsc as thread_channel},
    task::Waker,
    thread,
};

use crate::ReceiveTimestamp;
use rama_utils::octets::kib;

use super::*;
use crate::{
    DatagramSocketExt as _, EcnCodepoint,
    test_utils::{MemoryDatagramSender, MemoryDatagramSocket},
};

fn n(value: usize) -> NonZeroUsize {
    NonZeroUsize::new(value).unwrap()
}

fn setup(
    config: DatagramChannelConfig,
) -> (DatagramChannelSocket<MemoryDatagramSender>, DatagramIngress) {
    let (replies, peer) =
        MemoryDatagramSocket::pair(([127, 0, 0, 1], 443), ([192, 0, 2, 1], 8443), n(8));
    DatagramChannelSocket::new(
        replies.local_addr().unwrap(),
        peer.local_addr().unwrap(),
        replies.create_sender(),
        config,
    )
}

fn packet(len: usize) -> DatagramMetadata {
    DatagramMetadata {
        len,
        original_len: len,
        peer: ([192, 0, 2, 1], 8443).into(),
        local: ([203, 0, 113, 1], 4443).into(),
        ..DatagramMetadata::empty()
    }
}

fn poll(
    socket: &mut impl DatagramSocket,
    buffer: &mut [u8],
) -> Poll<Result<DatagramMetadata, DatagramError>> {
    let mut meta = DatagramMetadata::empty();
    socket
        .poll_recv(
            &mut Context::from_waker(Waker::noop()),
            &mut [IoSliceMut::new(buffer)],
            std::slice::from_mut(&mut meta),
        )
        .map(|result| result.map(|_| meta))
}

#[test]
fn a_channel_keeps_the_packet_local_distinct_from_its_bind() {
    let local: SocketAddress = "[ff05::1%3]:443".parse().unwrap();
    let peer = SocketAddress::local_ipv6(5000);
    let (socket, _) = MemoryDatagramSocket::pair(local, peer, n(2));
    let (mut channel, ingress) = DatagramChannelSocket::new(
        local,
        peer,
        socket.create_sender(),
        DatagramChannelConfig::new(n(2), n(64)),
    );
    let observed = DatagramMetadata {
        len: 1,
        original_len: 1,
        local: local.with_ipv6_scope_id(4),
        peer,
        ..DatagramMetadata::empty()
    };
    ingress.try_deliver_copy(observed, b"a").unwrap();
    let mut buffer = [0; 2];
    let Poll::Ready(Ok(received)) = poll(&mut channel, &mut buffer) else {
        panic!("channel should deliver the packet");
    };
    assert_eq!(received.local, observed.local);
    assert_eq!(channel.local_addr().unwrap(), local);
}

#[test]
fn ipv6_receive_preserves_observed_flow_information() {
    let local = SocketAddress::local_ipv6(443);
    let peer = SocketAddress::local_ipv6(5000);
    let SocketAddress::V6(mut native) = peer else {
        panic!("expected an IPv6 peer");
    };
    native.flow_info = 7;
    let (socket, _) = MemoryDatagramSocket::pair(local, peer, n(2));
    let (mut channel, ingress) = DatagramChannelSocket::new(
        local,
        native.into(),
        socket.create_sender(),
        DatagramChannelConfig::new(n(2), n(64)).with_receive_coalescing(NonZeroU8::new(2).unwrap()),
    );
    let mut explicit = native;
    explicit.flow_info = 9;
    for (peer, flow, payload) in [(peer, 0, b"a"), (explicit.into(), 9, b"b")] {
        ingress
            .try_deliver_copy(
                DatagramMetadata {
                    len: 1,
                    original_len: 1,
                    local,
                    peer,
                    ..DatagramMetadata::empty()
                },
                payload,
            )
            .unwrap();
        let Poll::Ready(Ok(received)) = poll(&mut channel, &mut [0; 2]) else {
            panic!("channel should deliver the packet");
        };
        assert_eq!(received.peer.flow_info(), flow);
    }
}

#[test]
fn channel_admission_rollback_and_close() {
    use DatagramIngressError::{Budget, Closed, Full, Invalid};

    let budget = SharedQueueBudget::new(n(8));
    let (mut socket, ingress) =
        setup(DatagramChannelConfig::new(n(2), n(6)).with_shared_budget(budget.clone()));
    let other = ingress.clone();
    let mut buffer = [0; 8];
    let never = || panic!("rejected before constructing the payload");

    assert_eq!(ingress.try_deliver(packet(7), never), Err(Budget));
    let held = budget.try_reserve(7).unwrap();
    assert_eq!(ingress.try_deliver(packet(2), never), Err(Budget));
    assert_eq!(budget.queued(), 7);
    drop(held);

    let mut wrong = packet(1);
    wrong.peer.set_port(wrong.peer.port() + 1);
    assert_eq!(ingress.try_deliver(wrong, never), Err(Invalid));
    let mut bad_native = packet(2);
    bad_native.segment_size = Some(n(1));
    assert_eq!(ingress.try_deliver(bad_native, never), Err(Invalid));
    assert_eq!(
        ingress.try_deliver_copy(packet(1), b"too long"),
        Err(Invalid)
    );
    assert_eq!(
        ingress.try_deliver(packet(3), || Bytes::from_static(b"no")),
        Err(Invalid)
    );
    catch_unwind(AssertUnwindSafe(|| ingress.try_deliver(packet(1), never))).unwrap_err();
    assert_eq!(budget.queued(), 0);

    let mut mapped = packet(6);
    mapped.peer = "[::ffff:192.0.2.1]:8443".parse().unwrap();
    let mut scoped_mapped = mapped;
    scoped_mapped.peer = "[::ffff:192.0.2.1%5]:8443".parse().unwrap();

    other.try_deliver_copy(mapped, b"mapped").unwrap();
    assert_eq!(ingress.try_deliver(packet(1), never), Err(Budget));
    ingress.try_deliver_copy(packet(0), b"").unwrap();
    assert_eq!(other.try_deliver(packet(0), never), Err(Full));
    assert_eq!(budget.queued(), 6);

    assert_eq!(
        poll(&mut socket, &mut buffer).map(Result::unwrap),
        Poll::Ready(mapped)
    );
    assert_eq!(&buffer[..6], b"mapped");
    assert_eq!(budget.queued(), 0);
    let Poll::Ready(Ok(empty)) = poll(&mut socket, &mut buffer) else {
        panic!("queued empty packet should be delivered");
    };
    assert_eq!(empty.len, 0);
    other.try_deliver_copy(scoped_mapped, b"mapped").unwrap();
    let received = poll(&mut socket, &mut buffer);
    let Poll::Ready(Ok(received)) = received else {
        panic!("queued mapped packet should be delivered");
    };
    assert!(received.peer.eq_exact(&scoped_mapped.peer));
    other.try_deliver_copy(packet(1), b"a").unwrap();
    drop(socket);
    assert_eq!(budget.queued(), 0);
    assert!(other.is_closed());
    assert_eq!(ingress.try_deliver(packet(1), never), Err(Closed));
}

#[test]
fn reservations_cover_usize_and_release_across_threads() {
    let budget = SharedQueueBudget::new(NonZeroUsize::MAX);
    let all = budget.try_reserve(usize::MAX).unwrap();
    let zero = budget.try_reserve(0).unwrap();
    assert!(budget.try_reserve(1).is_none());
    assert_eq!(budget.queued(), usize::MAX);
    thread::spawn(move || drop((all, zero))).join().unwrap();
    assert_eq!(budget.queued(), 0);
}

#[test]
fn local_reservations_support_full_width_limits() {
    let budget = LocalBudget::new(n(2), NonZeroUsize::MAX);
    budget.reserve(usize::MAX).unwrap();
    assert!(matches!(
        budget.reserve(1),
        Err(AdmissionError::AssociationBytes)
    ));
    budget.reserve(0).unwrap();
    assert!(matches!(budget.reserve(0), Err(AdmissionError::Full)));
    budget.release(2, usize::MAX);
    budget.reserve(usize::MAX).unwrap();
}

#[test]
fn in_flight_payload_does_not_hold_up_other_producers_or_the_consumer() {
    let budget = SharedQueueBudget::new(n(4));
    let (mut socket, ingress) =
        setup(DatagramChannelConfig::new(n(2), n(4)).with_shared_budget(budget.clone()));
    let other = ingress.clone();
    let (entered_tx, entered) = thread_channel::channel();
    let barrier = Arc::new(Barrier::new(2));
    let release = barrier.clone();
    let job = thread::spawn(move || {
        other.try_deliver(packet(2), || {
            entered_tx.send(()).unwrap();
            release.wait();
            Bytes::from_static(b"xx")
        })
    });
    entered.recv().unwrap();
    ingress.try_deliver_copy(packet(2), b"ok").unwrap();
    assert_eq!(
        ingress.try_deliver(packet(0), Bytes::new),
        Err(DatagramIngressError::Full)
    );
    let mut buffer = [0; 2];
    assert!(matches!(poll(&mut socket, &mut buffer), Poll::Ready(Ok(_))));
    assert_eq!(&buffer, b"ok");
    assert!(poll(&mut socket, &mut buffer).is_pending());

    drop(socket);
    assert!(ingress.is_closed());
    barrier.wait();
    assert_eq!(job.join().unwrap(), Ok(()));
    assert_eq!(budget.queued(), 0);
}

#[test]
fn cloned_producers_never_overcommit() {
    const WORKERS: usize = 8;
    for (slots, capacity, wanted) in [(7, 64, 7), (64, 10, 5)] {
        let budget = SharedQueueBudget::new(n(capacity));
        let (mut socket, ingress) = setup(
            DatagramChannelConfig::new(n(slots), n(capacity)).with_shared_budget(budget.clone()),
        );
        let mut buffer = [0; 2];
        thread::scope(|scope| {
            let jobs: Vec<_> = (0..WORKERS)
                .map(|id| {
                    let ingress = ingress.clone();
                    scope.spawn(move || {
                        (0..200)
                            .filter(|_| {
                                ingress
                                    .try_deliver_copy(packet(2), &[u8::try_from(id).unwrap(); 2])
                                    .is_ok()
                            })
                            .count()
                    })
                })
                .collect();
            assert_eq!(
                jobs.into_iter()
                    .map(|job| job.join().unwrap())
                    .sum::<usize>(),
                wanted
            );
        });
        assert_eq!(budget.queued(), wanted * 2);
        for _ in 0..wanted {
            assert!(matches!(poll(&mut socket, &mut buffer), Poll::Ready(Ok(_))));
            assert_eq!(buffer[0], buffer[1]);
        }
        assert!(poll(&mut socket, &mut buffer).is_pending());
        assert_eq!(budget.queued(), 0);
    }
}

#[tokio::test]
async fn the_last_ingress_wakes_and_closes_after_draining() {
    let (mut socket, ingress) = setup(DatagramChannelConfig::new(n(2), n(8)));
    let (waiting, mut waiting_rx) = oneshot::channel();
    let join = tokio::spawn(async move {
        let mut buffer = [0; 8];
        let first = socket.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..first.len], b"drain");
        waiting.send(()).unwrap();
        socket.recv(&mut buffer).await
    });
    let clone = ingress.clone();
    ingress.try_deliver_copy(packet(5), b"drain").unwrap();
    drop(ingress);
    (&mut waiting_rx).await.unwrap();
    drop(clone);
    assert!(matches!(join.await.unwrap(), Err(DatagramError::Closed)));
}

#[test]
fn truncation_and_batching_preserve_boundaries() {
    let receive = DatagramCapabilities {
        max_receive_batch: 3,
        max_receive_segments: 2,
        receive_local_ip: true,
        ..DatagramCapabilities::portable()
    };
    let (mut socket, ingress) =
        setup(DatagramChannelConfig::new(n(3), n(20)).with_receive_capabilities(receive));
    let mut native = packet(6);
    native.segment_size = Some(n(3));
    ingress.try_deliver_copy(native, b"abcdef").unwrap();
    ingress.try_deliver_copy(packet(0), b"").unwrap();
    ingress.try_deliver_copy(packet(4), b"last").unwrap();
    assert_eq!(socket.local_addr().unwrap().port(), 443);
    assert_ne!(socket.local_addr().unwrap(), native.local);
    let capabilities = socket.capabilities();
    assert_eq!(capabilities.max_receive_batch, 3);
    assert!(capabilities.receive_truncation);
    assert!(capabilities.receive_local_ip);

    let mut first = [0; 2];
    let mut empty = [];
    let mut last = [0; 4];
    let mut buffers = [
        IoSliceMut::new(&mut first),
        IoSliceMut::new(&mut empty),
        IoSliceMut::new(&mut last),
    ];
    let mut metas = [DatagramMetadata::empty(); 3];
    assert!(matches!(
        socket.poll_recv(
            &mut Context::from_waker(Waker::noop()),
            &mut buffers,
            &mut metas
        ),
        Poll::Ready(Ok(3))
    ));
    assert_eq!(
        metas[0],
        DatagramMetadata {
            len: 2,
            truncated: true,
            ..native
        }
    );
    assert_eq!(metas[1], packet(0));
    assert_eq!(metas[2], packet(4));
    assert_eq!(&first, b"ab");
    assert_eq!(&last, b"last");
}

#[test]
fn invalid_receive_slots_leave_the_queue_intact() {
    let (mut socket, ingress) = setup(DatagramChannelConfig::new(n(1), n(1)));
    ingress.try_deliver_copy(packet(1), b"x").unwrap();

    let mut cx = Context::from_waker(Waker::noop());
    let mut buffer = [0; 1];
    assert!(matches!(
        socket.poll_recv(&mut cx, &mut [], &mut []),
        Poll::Ready(Err(DatagramError::EmptyReceiveBatch)),
    ));
    assert!(matches!(
        socket.poll_recv(&mut cx, &mut [IoSliceMut::new(&mut buffer)], &mut []),
        Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
            buffers: 1,
            metadata: 0,
        })),
    ));
    assert_eq!(
        poll(&mut socket, &mut buffer).map(Result::unwrap),
        Poll::Ready(packet(1))
    );
    assert_eq!(buffer, *b"x");
}

#[test]
fn rejecting_truncation_preserves_a_ready_prefix_and_releases_the_rejected_entry() {
    let budget = SharedQueueBudget::new(n(3));
    let receive = DatagramCapabilities {
        max_receive_batch: 2,
        ..DatagramCapabilities::portable()
    };
    let (mut socket, ingress) = setup(
        DatagramChannelConfig::new(n(2), n(3))
            .with_shared_budget(budget.clone())
            .with_receive_capabilities(receive),
    );
    socket.reject_truncated();
    ingress.try_deliver_copy(packet(1), b"a").unwrap();
    ingress.try_deliver_copy(packet(2), b"bc").unwrap();

    let mut buffer = [0; 1];
    let mut tail = [0; 1];
    let mut metadata = [DatagramMetadata::empty(); 2];
    assert!(matches!(
        socket.poll_recv(
            &mut Context::from_waker(Waker::noop()),
            &mut [IoSliceMut::new(&mut buffer), IoSliceMut::new(&mut tail)],
            &mut metadata,
        ),
        Poll::Ready(Ok(1)),
    ));
    assert_eq!(buffer, *b"a");
    assert_eq!(metadata[0], packet(1));
    assert_eq!(budget.queued(), 2);

    assert!(matches!(
        poll(&mut socket, &mut buffer),
        Poll::Ready(Err(DatagramError::PayloadTooLarge { len: 2, max: 1 })),
    ));
    assert_eq!(budget.queued(), 0);
    ingress.try_deliver_copy(packet(3), b"new").unwrap();
    let mut buffer = [0; 3];
    assert_eq!(
        poll(&mut socket, &mut buffer).map(Result::unwrap),
        Poll::Ready(packet(3))
    );
    assert_eq!(buffer, *b"new");
}

#[test]
fn discard_counts_owned_entries_and_releases_budget() {
    let budget = SharedQueueBudget::new(n(8));
    let receive = DatagramCapabilities {
        max_receive_segments: 2,
        ..DatagramCapabilities::portable()
    };
    let (mut socket, ingress) = setup(
        DatagramChannelConfig::new(n(3), n(8))
            .with_shared_budget(budget.clone())
            .with_receive_capabilities(receive),
    );
    let mut cx = Context::from_waker(Waker::noop());
    assert!(socket.poll_discard(&mut cx, n(3)).is_pending());

    let native = DatagramMetadata {
        segment_size: Some(n(3)),
        ..packet(6)
    };
    let truncated = DatagramMetadata {
        original_len: 4,
        truncated: true,
        ..packet(2)
    };
    ingress.try_deliver_copy(native, b"abcdef").unwrap();
    ingress.try_deliver_copy(packet(0), b"").unwrap();
    ingress
        .deliver_validated(&truncated, None, None, || Bytes::from_static(b"gh"))
        .unwrap();
    assert_eq!(budget.queued(), 8);

    assert!(matches!(
        socket.poll_discard(&mut cx, n(2)),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(budget.queued(), 2);
    ingress.try_deliver_copy(native, b"ijklmn").unwrap();
    drop(ingress);
    assert!(matches!(
        socket.poll_discard(&mut cx, n(3)),
        Poll::Ready(Ok(2))
    ));
    assert_eq!(budget.queued(), 0);
    assert!(matches!(
        socket.poll_discard(&mut cx, n(1)),
        Poll::Ready(Err(DatagramError::Closed))
    ));
}

#[test]
fn lookahead_holds_its_slot_and_budget() {
    let budget = SharedQueueBudget::new(n(10));
    let mut config = DatagramChannelConfig::new(n(2), n(10));
    config
        .set_shared_budget(budget.clone())
        .set_receive_coalescing(NonZeroU8::new(4).unwrap());
    let (mut socket, ingress) = setup(config);
    ingress.try_deliver_copy(packet(3), b"one").unwrap();
    ingress.try_deliver_copy(packet(4), b"next").unwrap();
    let mut buffer = [0; 12];
    assert_eq!(
        poll(&mut socket, &mut buffer).map(Result::unwrap),
        Poll::Ready(packet(3))
    );
    assert_eq!(budget.queued(), 4);
    ingress.try_deliver_copy(packet(1), b"x").unwrap();
    assert_eq!(
        ingress.try_deliver(packet(0), Bytes::new),
        Err(DatagramIngressError::Full)
    );
    let Poll::Ready(Ok(meta)) = poll(&mut socket, &mut buffer) else {
        panic!("missing lookahead");
    };
    assert_eq!(meta.segment_size, Some(n(4)));
    assert_eq!(&buffer[..meta.len], b"nextx");
    assert_eq!(budget.queued(), 0);
}

#[test]
fn coalescing_keeps_distinct_local_addresses_marks_timestamps_and_peer_forms() {
    let first = packet(2);
    for next in [
        DatagramMetadata {
            local: ([203, 0, 113, 2], first.local.port()).into(),
            ..first
        },
        DatagramMetadata {
            mark: Some(0),
            ..first
        },
        DatagramMetadata {
            timestamp: Some(ReceiveTimestamp::UnixEpoch(std::time::Duration::from_secs(
                1,
            ))),
            ..first
        },
        DatagramMetadata {
            peer: "[::ffff:192.0.2.1]:8443".parse().unwrap(),
            ..first
        },
    ] {
        let (mut socket, ingress) = setup(
            DatagramChannelConfig::new(n(2), n(4))
                .with_receive_coalescing(NonZeroU8::new(2).unwrap()),
        );
        ingress.try_deliver_copy(first, b"ab").unwrap();
        ingress.try_deliver_copy(next, b"cd").unwrap();
        let mut buffer = [0; 4];
        assert_eq!(
            poll(&mut socket, &mut buffer).map(Result::unwrap),
            Poll::Ready(first)
        );
        assert_eq!(&buffer[..first.len], b"ab");
        assert_eq!(
            poll(&mut socket, &mut buffer).map(Result::unwrap),
            Poll::Ready(next)
        );
        assert_eq!(&buffer[..next.len], b"cd");
    }
}

#[test]
fn coalescing_releases_consumed_slots_when_a_payload_owner_panics() {
    struct Payload;

    impl AsRef<[u8]> for Payload {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Drop for Payload {
        fn drop(&mut self) {
            panic!("payload owner's destructor");
        }
    }

    let budget = SharedQueueBudget::new(n(2));
    let (mut socket, ingress) = setup(
        DatagramChannelConfig::new(n(2), n(2))
            .with_shared_budget(budget.clone())
            .with_receive_coalescing(NonZeroU8::new(4).unwrap()),
    );
    ingress.try_deliver_copy(packet(1), b"a").unwrap();
    ingress
        .try_deliver(packet(1), || Bytes::from_owner(Payload))
        .unwrap();
    let mut buffer = [0; 4];
    catch_unwind(AssertUnwindSafe(|| poll(&mut socket, &mut buffer))).unwrap_err();
    assert_eq!(budget.queued(), 0);

    ingress.try_deliver_copy(packet(1), b"b").unwrap();
    ingress.try_deliver_copy(packet(1), b"c").unwrap();
    let Poll::Ready(Ok(meta)) = poll(&mut socket, &mut buffer) else {
        panic!("missing replacement datagrams");
    };
    assert_eq!(meta.segment_count(), 2);
    assert_eq!(&buffer[..meta.len], b"bc");
}

#[test]
fn channel_coalescing_round_trip() {
    for case in 0..128 {
        let receive = DatagramCapabilities {
            max_receive_segments: 4,
            ..DatagramCapabilities::portable()
        };
        let (mut socket, ingress) = setup(
            DatagramChannelConfig::new(n(24), n(512))
                .with_receive_capabilities(receive)
                .with_receive_coalescing(NonZeroU8::new(4).unwrap()),
        );
        let mut expected = Vec::new();
        for index in 0..24 {
            let len: usize = (case + index * (case % 3)) % 8;
            let native = len >= 2 && (case + index) % 7 == 0;
            let meta = DatagramMetadata {
                segment_size: native.then(|| n(len.div_ceil(2))),
                ecn: (index % (case % 5 + 2) == 0).then_some(EcnCodepoint::Ect0),
                interface_index: (index % 9 == 0).then_some(5),
                original_destination: (index % 11 == 0).then_some(packet(len).local),
                ..packet(len)
            };
            let payload = vec![b'a' + u8::try_from(index).unwrap(); len];
            ingress.try_deliver_copy(meta, &payload).unwrap();
            expected.extend(meta.segments(&payload).map(|segment| {
                (
                    segment.to_vec(),
                    DatagramMetadata {
                        segment_size: None,
                        len: segment.len(),
                        original_len: segment.len(),
                        ..meta
                    },
                )
            }));
        }
        drop(ingress);
        let mut buffer = vec![0; 8 + case % 17];
        let mut actual = Vec::new();
        loop {
            let meta = match poll(&mut socket, &mut buffer) {
                Poll::Ready(Ok(meta)) => meta,
                Poll::Ready(Err(DatagramError::Closed)) => break,
                other => panic!("unexpected receive: {other:?}"),
            };
            meta.validate(buffer.len()).unwrap();
            assert!(meta.segment_count() <= 4);
            actual.extend(meta.segments(&buffer[..meta.len]).map(|segment| {
                (
                    segment.to_vec(),
                    DatagramMetadata {
                        segment_size: None,
                        len: segment.len(),
                        original_len: segment.len(),
                        ..meta
                    },
                )
            }));
        }
        assert_eq!(actual, expected, "case {case}");
    }
}

#[test]
fn slab_last_slice_and_pool_exhaustion() {
    struct Slab {
        bytes: Vec<u8>,
        _charge: QueueBudgetReservation,
    }

    impl AsRef<[u8]> for Slab {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }

    let bytes = vec![0x5a; kib(64)];
    let capacity = bytes.capacity();
    let backing = SharedQueueBudget::new(n(capacity));
    let slab = Bytes::from_owner(Slab {
        bytes,
        _charge: backing.try_reserve(capacity).unwrap(),
    });
    let head = slab.slice(..1);
    let tail = slab.slice(slab.len() - 1..);
    drop((slab, head));
    assert_eq!(backing.queued(), capacity);
    assert!(backing.try_reserve(capacity).is_none());
    let (mut socket, ingress) = setup(DatagramChannelConfig::new(n(2), n(8)));
    ingress.try_deliver_copy(packet(4), b"copy").unwrap();
    let mut buffer = [0; 8];
    assert!(matches!(poll(&mut socket, &mut buffer), Poll::Ready(Ok(_))));
    assert_eq!(&buffer[..4], b"copy");
    thread::spawn(move || {
        assert_eq!(&tail[..], b"Z");
        drop(tail);
    })
    .join()
    .unwrap();
    assert_eq!(backing.queued(), 0);
}

#[test]
fn send_capabilities_follow_the_sender() {
    let (reply, peer) =
        MemoryDatagramSocket::pair(([127, 0, 0, 1], 443), ([192, 0, 2, 1], 8443), n(8));
    let (socket, _ingress) = DatagramChannelSocket::new(
        reply.local_addr().unwrap(),
        peer.local_addr().unwrap(),
        reply.create_sender(),
        DatagramChannelConfig::new(n(8), n(128))
            .with_receive_coalescing(NonZeroU8::new(4).unwrap()),
    );
    reply.set_max_send_segments(n(8));
    assert_eq!(socket.capabilities().max_send_segments, 8);
    reply.set_max_send_segments(NonZeroUsize::MIN);
    assert_eq!(socket.capabilities().max_send_segments, 1);
    assert_eq!(socket.capabilities().max_receive_segments, 4);
    assert!(socket.capabilities().send_mark);
    assert!(!socket.capabilities().receive_mark);
}
