use super::*;
use crate::userspace::{Stack, StackLimits, TimeWait};
use rama_net::ip::io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(start_paused = true)]
async fn newer_timestamp_reopens_overlapping_sequence_space_after_wrap() {
    let (link, mut peer) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let policy = Policy {
        ack_delay: T::ZERO,
        ..Default::default()
    };
    let (stack, driver) = Stack::with_limits(
        link,
        policy,
        crate::userspace::StackLimits::for_close_capacity(1).unwrap(),
    )
    .unwrap();
    stack.set_test_isn(600);
    let task = tokio::spawn(driver.run());
    let mut buf = [0; 1500];
    let (mut old, _) = endpoints(
        true,
        Policy {
            timestamp_offset: Some(u32::MAX - 10),
            ..policy
        },
        policy,
    );
    let mut listener = stack.listen(old.peer_addr(), None).unwrap();
    tx.send(&send(&mut old, 0)).await.unwrap();
    let n = peer.recv(&mut buf).await.unwrap().len;
    deliver(&mut old, 1, &buf[..n]);
    tx.send(&send(&mut old, 2)).await.unwrap();
    let mut first = listener.accept().await.unwrap();

    assert_eq!(old.write(b"previous"), 8);
    let data = send(&mut old, 3);
    tx.send(&data).await.unwrap();
    let mut bytes = [0; 8];
    first.read_exact(&mut bytes).await.unwrap();
    let n = peer.recv(&mut buf).await.unwrap().len;
    deliver(&mut old, 4, &buf[..n]);
    first.shutdown().await.unwrap();
    let n = peer.recv(&mut buf).await.unwrap().len;
    deliver(&mut old, 5, &buf[..n]);
    old.shutdown();
    let fin = send(&mut old, 6);
    tx.send(&fin).await.unwrap();
    let n = peer.recv(&mut buf).await.unwrap().len;
    let floor = tcp(&buf[..n]).header.seq;
    assert_eq!(stack.time_wait_count(), 1);

    // A later sequence alone cannot override an older negotiated timestamp.
    let (mut stale, _) = endpoints(
        true,
        Policy {
            timestamp_offset: Some(u32::MAX - 6),
            ..policy
        },
        policy,
    );
    tx.send(&changed(&send(&mut stale, 0), |h| h.seq = 100))
        .await
        .unwrap();
    let (mut new, _) = endpoints(true, policy, policy);
    tx.send(&send(&mut new, 1)).await.unwrap();
    let n = peer.recv(&mut buf).await.unwrap().len;
    assert_eq!(tcp(&buf[..n]).header.seq, floor.wrapping_add(1));
    assert_eq!(stack.time_wait_count(), 1);
    deliver(&mut new, 2, &buf[..n]);
    tx.send(&send(&mut new, 3)).await.unwrap();
    let mut second = listener.accept().await.unwrap();
    assert_eq!(stack.time_wait_count(), 0);

    // Neither delayed bytes nor the old FIN may affect the new stream.
    tx.send(&data).await.unwrap();
    tx.send(&fin).await.unwrap();
    assert_eq!(new.write(b"new life!"), 9);
    tx.send(&send(&mut new, 4)).await.unwrap();
    let mut received = [0; 9];
    second.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"new life!");
    assert_eq!(stack.counters().time_wait_syn_drops, 1);
    assert_eq!(stack.counters().time_wait_reopens, 1);
    stack.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn reserve_survives_inbound_pressure() {
    let (x, y) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let limits = StackLimits {
        max_connections: 2,
        outbound_reserve: 1,
        time_wait: TimeWait::Short,
        passive_history_bytes: 0,
        ..Default::default()
    };
    let (a, ad) = Stack::with_limits(x, Policy::default(), limits).unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let left = "192.0.2.1:8080".parse().unwrap();
    let right = "192.0.2.2:8080".parse().unwrap();
    let mut l = a.listen(left, None).unwrap();
    let mut r = b.listen(right, None).unwrap();
    let _pair = tokio::try_join!(
        b.connect(([192, 0, 2, 2], 4000).into(), left, None),
        l.accept()
    )
    .unwrap();
    tokio::time::timeout(
        T::from_millis(10),
        b.connect(([192, 0, 2, 2], 4001).into(), left, None),
    )
    .await
    .unwrap_err();
    assert_eq!(a.counters().reserve_drops, 1);
    let (mut c, mut s) = tokio::try_join!(
        a.connect(([192, 0, 2, 1], 4002).into(), right, None),
        r.accept()
    )
    .unwrap();
    c.shutdown().await.unwrap();
    assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
    s.shutdown().await.unwrap();
    assert_eq!(c.read(&mut [0]).await.unwrap(), 0);
    assert_eq!(a.time_wait_count(), 1);
    tokio::time::advance(T::from_secs(59)).await;
    assert_eq!(a.time_wait_count(), 1);
    tokio::time::advance(T::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert_eq!(a.history_usage().time_wait_bytes, 0);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[test]
fn rejects_empty_or_unrepresentable_limits() {
    StackLimits::for_close_capacity(0).unwrap_err();
    StackLimits::for_close_capacity(usize::MAX).unwrap_err();
    for limits in [
        StackLimits {
            max_connections: 65_537,
            ..Default::default()
        },
        StackLimits {
            max_half_open: 0,
            ..Default::default()
        },
        StackLimits {
            time_wait_bytes: 1,
            ..Default::default()
        },
        StackLimits {
            outbound_reserve: 1,
            ..StackLimits::for_close_capacity(1).unwrap()
        },
        StackLimits {
            max_connections: 1,
            outbound_reserve: 1,
            ..Default::default()
        },
    ] {
        let (link, _peer) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
        let Err(e) = Stack::with_limits(link, Policy::default(), limits) else {
            panic!("unexpected limits {limits:?}")
        };
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }
}
