use super::*;
use crate::{
    fingerprint::{FingerprintError, P0f, TcpFingerprint},
    userspace::Handshake,
};

#[tokio::test]
async fn memory_driver_forwarding_and_extensions() {
    use crate::userspace::Stack;
    use rama_core::{
        Service,
        extensions::ExtensionsRef,
        io::{Bridge, PrefixedIo},
    };
    use rama_net::{
        client::ConnectorTarget, ip::io::memory::linked_pair, proxy::IoForwardService,
        stream::SocketInfo,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::timeout(T::from_secs(8), async {
        let (x, y) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
        let p = Policy {
            send_capacity: 1024,
            ..Default::default()
        };
        let (a, ad) = Stack::new(x, p).unwrap();
        let (b, bd) = Stack::new(y, p).unwrap();
        let ad = tokio::spawn(ad.run());
        let bd = tokio::spawn(bd.run());
        let src = "192.0.2.1:0".parse().unwrap();
        let dst = "192.0.2.2:8080".parse().unwrap();
        let mut listener = b.listen(dst, None).unwrap();
        let connector = a.connector(src, None);
        let req = rama_net::client::ConnectRequest::for_target(
            ConnectorTarget::Socket(dst.into()),
            Default::default(),
        );
        let (conn, ingress) = tokio::try_join!(
            async { connector.serve(req).await.map_err(std::io::Error::other) },
            listener.accept()
        )
        .unwrap();
        let client = conn.conn;
        let (mut other, egress) =
            tokio::try_join!(a.connect(src, dst, None), listener.accept()).unwrap();
        let info = ingress.extensions().get_ref::<SocketInfo>().unwrap();
        let peer = info.peer_addr();
        assert_eq!(info.local_addr(), Some(dst.into()));
        assert_eq!(
            client
                .extensions()
                .get_ref::<SocketInfo>()
                .unwrap()
                .local_addr(),
            Some(peer)
        );
        assert_eq!(
            ingress.extensions().get_ref::<ConnectorTarget>(),
            Some(&ConnectorTarget::Socket(dst.into()))
        );
        let original = Handshake::extract(&client).unwrap().clone();
        let mut client = PrefixedIo::new(tokio::io::empty(), client);
        assert_eq!(Handshake::extract(&client), Some(&original));
        let forward = tokio::spawn(async move {
            IoForwardService::default()
                .serve(Bridge::io(ingress, egress))
                .await
        });
        let data = vec![42; 8193];
        let mut received = vec![0; data.len()];
        let ((), _) = tokio::try_join!(
            async {
                client.write_all(&data).await?;
                client.flush().await
            },
            other.read_exact(&mut received)
        )
        .unwrap();
        assert_eq!(received, data);
        other.write_all(b"return").await.unwrap();
        other.shutdown().await.unwrap();
        let mut reply = Vec::new();
        client.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"return");
        assert_eq!(Handshake::extract(&client), Some(&original));
        client.shutdown().await.unwrap();
        forward.await.unwrap().unwrap();
        a.shutdown();
        b.shutdown();
        ad.await.unwrap().unwrap();
        bd.await.unwrap().unwrap();
        assert_eq!(a.flow_count() + b.flow_count(), 0);
    })
    .await
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn reserve_backlog_before_reply_and_cancel_pending_dials() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::AsyncReadExt;
    let (x, y) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, ad) = Stack::new(x, Policy::default()).unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let dst = "192.0.2.2:8080".parse().unwrap();
    let mut listener = b.listen_with_backlog(dst, None, 32).unwrap();
    let mut handles = Vec::new();
    for i in 0..40 {
        let a = a.clone();
        handles.push(tokio::spawn(async move {
            a.connect(([192, 0, 2, 1], 4000 + i).into(), dst, None)
                .await
                .unwrap()
        }));
    }
    for _ in 0..150 {
        tokio::task::yield_now().await
    }
    assert_eq!(handles.iter().filter(|h| h.is_finished()).count(), 32);
    assert_eq!(b.flow_count(), 32);
    assert_eq!(b.counters().refused, 8);
    let mut streams = Vec::new();
    for h in handles {
        if h.is_finished() {
            streams.push(h.await.unwrap())
        } else {
            h.abort();
            assert!(h.await.unwrap_err().is_cancelled());
        }
    }
    for _ in 0..10 {
        tokio::task::yield_now().await
    }
    assert_eq!(a.flow_count(), 32);
    let mut server = listener.accept().await.unwrap();
    for client in &mut streams {
        client.abort()
    }
    let err = server.read_u8().await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn closed_port_resets_before_first_retry() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    let (x, y) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, ad) = Stack::new(x, Policy::default()).unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let err = tokio::time::timeout(
        T::from_millis(100),
        a.connect(
            "[2001:db8::1]:0".parse().unwrap(),
            "[2001:db8::2]:80".parse().unwrap(),
            None,
        ),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
    assert_eq!(b.flow_count(), 0);
    assert_eq!(b.counters().no_listener, 1);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn reset_on_abort_extension_unread_drop_or_stack_shutdown() {
    use crate::userspace::Stack;
    use rama_core::{extensions::ExtensionsRef, io::AbortIo};
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for action in 0..3 {
        let (x, y) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
        let (a, ad) = Stack::new(x, Policy::default()).unwrap();
        let (b, bd) = Stack::new(y, Policy::default()).unwrap();
        let ad = tokio::spawn(ad.run());
        let bd = tokio::spawn(bd.run());
        let dst = "192.0.2.2:8080".parse().unwrap();
        let mut listener = b.listen(dst, None).unwrap();
        let (mut client, mut server) = tokio::try_join!(
            a.connect("192.0.2.1:0".parse().unwrap(), dst, None),
            listener.accept()
        )
        .unwrap();
        match action {
            0 => server.extensions().get_ref::<AbortIo>().unwrap().abort(),
            1 => {
                client.write_all(b"unread").await.unwrap();
                assert_eq!(server.read_u8().await.unwrap(), b'u');
                drop(server)
            }
            _ => b.shutdown(),
        }
        let err = tokio::time::timeout(T::from_millis(200), client.read_u8())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset);
        a.shutdown();
        b.shutdown();
        ad.await.unwrap().unwrap();
        bd.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn half_close_matches_loopback() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        net::{TcpListener, TcpStream},
    };

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        mut a: S,
        mut b: S,
    ) -> std::io::Result<()> {
        let client = async {
            a.write_all(&[7; 8193]).await?;
            a.shutdown().await?;
            let mut reply = Vec::new();
            a.read_to_end(&mut reply).await?;
            assert_eq!(reply, b"after EOF");
            Ok(())
        };
        let server = async {
            let mut bytes = Vec::new();
            b.read_to_end(&mut bytes).await?;
            assert_eq!(bytes, [7; 8193]);
            b.write_all(b"after EOF").await?;
            b.shutdown().await
        };
        tokio::try_join!(client, server)?;
        Ok(())
    }

    tokio::time::timeout(T::from_secs(8), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, (s, _)) = tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        exchange(c, s).await.unwrap();

        let (x, y) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
        let (a, ad) = Stack::new(x, Policy::default()).unwrap();
        let (b, bd) = Stack::new(y, Policy::default()).unwrap();
        let ad = tokio::spawn(ad.run());
        let bd = tokio::spawn(bd.run());
        let dst = "192.0.2.2:8080".parse().unwrap();
        let mut listener = b.listen(dst, None).unwrap();
        let (c, s) = tokio::try_join!(
            a.connect("192.0.2.1:0".parse().unwrap(), dst, None),
            listener.accept()
        )
        .unwrap();
        exchange(c, s).await.unwrap();
        a.shutdown();
        b.shutdown();
        ad.await.unwrap().unwrap();
        bd.await.unwrap().unwrap();
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn cached_defaults_do_not_bypass_override_checks() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use std::io::ErrorKind;

    let invalid = Policy {
        timestamp_tick: T::ZERO,
        ..Default::default()
    };
    let (a, b) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
    let Err(err) = Stack::new(a, invalid) else {
        panic!("accepted a zero timestamp tick")
    };
    assert_eq!(err.kind(), ErrorKind::InvalidInput);

    let (stack, _driver) = Stack::new(b, Policy::default()).unwrap();
    let src = "192.0.2.1:8080".parse().unwrap();
    let dst = "192.0.2.2:8080".parse().unwrap();
    for policy in [
        invalid,
        Policy {
            mtu: 1501,
            ..Default::default()
        },
    ] {
        assert_eq!(
            stack.listen(src, Some(policy)).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
        assert_eq!(
            stack
                .connect(src, dst, Some(policy))
                .await
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidInput
        );
    }
    assert_eq!(stack.flow_count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_table_progress_and_reused_slot_ignore_stale_stream_wakes() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(T::from_secs(10), async {
        let (x, y) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
        let limits = crate::userspace::StackLimits {
            max_connections: 4097,
            ..Default::default()
        };
        let (a, ad) = Stack::with_limits(x, Policy::default(), limits).unwrap();
        let (b, bd) = Stack::with_limits(y, Policy::default(), limits).unwrap();
        let ad = tokio::spawn(ad.run());
        let bd = tokio::spawn(bd.run());
        let dst = "192.0.2.2:8080".parse().unwrap();
        let mut listener = b.listen(dst, None).unwrap();
        let mut pairs = Vec::new();
        // Fill a second readiness page and then reuse its first slot.
        let ports = 4000..4000 + limits.max_connections as u16;
        let last = ports.end - 1;
        for port in ports {
            let src = ([192, 0, 2, 1], port).into();
            pairs.push(tokio::try_join!(a.connect(src, dst, None), listener.accept()).unwrap());
        }
        let (mut old, mut peer) = pairs.pop().unwrap();
        old.abort();
        assert_eq!(
            peer.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::ConnectionReset
        );
        while a.flow_count() != pairs.len() || b.flow_count() != pairs.len() {
            tokio::task::yield_now().await;
        }
        let src = ([192, 0, 2, 1], last).into();
        pairs.push(tokio::try_join!(a.connect(src, dst, None), listener.accept()).unwrap());
        drop((old, peer));

        // Queue more than a batch before reading. Every connection must
        // progress even with both directions sharing a two-packet link.
        for (i, (client, server)) in pairs.iter_mut().enumerate() {
            client.write_u16(i as u16).await.unwrap();
            server.write_u16(!i as u16).await.unwrap();
        }
        for (i, (client, server)) in pairs.iter_mut().enumerate().rev() {
            assert_eq!(client.read_u16().await.unwrap(), !i as u16);
            assert_eq!(server.read_u16().await.unwrap(), i as u16);
        }
        for stack in [&a, &b] {
            assert_eq!(stack.flow_count(), limits.max_connections);
            assert_eq!(stack.counters().stalled_deadlines, 0);
            assert_eq!(stack.counters().output_errors, 0);
        }

        a.shutdown();
        b.shutdown();
        ad.await.unwrap().unwrap();
        bd.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn blocked_acks_do_not_delay_reads_or_lose_the_reply() {
    use crate::userspace::Stack;
    use rama_net::ip::io::{
        PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair,
    };
    use std::{
        sync::Arc,
        task::{Context, Wake, Waker},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::Notify,
    };

    #[derive(Default)]
    struct ReadWake(Notify);

    impl Wake for ReadWake {
        fn wake(self: Arc<Self>) {
            self.0.notify_one();
        }
    }

    let (link, mut peer) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let policy = Policy {
        ack_delay: T::ZERO,
        ..Default::default()
    };
    let (stack, driver) = Stack::new(link, policy).unwrap();
    let (mut client, _) = endpoints(false, policy, policy);
    let mut listener = stack.listen(client.peer_addr(), None).unwrap();
    let task = tokio::spawn(driver.run());
    let mut tx = peer.create_sender().unwrap();
    let mut packet = [0; 1500];
    tx.send(&send(&mut client, 0)).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    deliver(&mut client, 1, &packet[..n]);
    tx.send(&send(&mut client, 2)).await.unwrap();
    let mut server = listener.accept().await.unwrap();

    // Leave the first ACK on the link and the second in the driver.
    // The third ACK is deferred. The fourth read must still complete
    // before the peer makes room.
    for i in 0..4u8 {
        // Register before sending. Wait for this specific waker so neither
        // a timer nor a link wake can accidentally complete the read.
        let wake = Arc::new(ReadWake::default());
        let waker = Waker::from(wake.clone());
        let mut read = std::pin::pin!(server.read_u8());
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert_eq!(client.write(&[i]), 1);
        tx.send(&send(&mut client, 3 + u64::from(i))).await.unwrap();
        tokio::time::timeout(T::from_millis(10), wake.0.notified())
            .await
            .unwrap_or_else(|_| panic!("missing reader wake for byte {i}"));
        assert_eq!(read.await.unwrap(), i);
    }
    server.write_u8(42).await.unwrap();

    tokio::time::timeout(T::from_millis(10), async {
        while client.events().readable == 0 {
            let n = peer.recv(&mut packet).await.unwrap().len;
            deliver(&mut client, 6, &packet[..n]);
        }
    })
    .await
    .unwrap();
    assert!(client.events().flushed);
    let mut reply = [0];
    assert_eq!(client.read(T::from_millis(7), &mut reply), 1);
    assert_eq!(reply, [42]);
    stack.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn half_open_timer_fires_and_listener_drop_cancels_the_retry() {
    use crate::userspace::Stack;
    use rama_net::ip::io::{
        PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair,
    };

    let (link, mut peer) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let (stack, driver) = Stack::new(link, Policy::default()).unwrap();
    let (mut client, _) = endpoints(false, Policy::default(), Policy::default());
    let listener = stack.listen(client.peer_addr(), None).unwrap();
    let task = tokio::spawn(driver.run());
    peer.create_sender()
        .unwrap()
        .send(&send(&mut client, 0))
        .await
        .unwrap();

    let mut packet = [0; 1500];
    // No application activity or input after the SYN. The timer alone
    // must wake the passive flow to retransmit its SYN-ACK.
    for _ in 0..2 {
        let n = peer.recv(&mut packet).await.unwrap().len;
        assert_eq!(tcp(&packet[..n]).header.flags, Flags::SYN | Flags::ACK);
    }
    drop(listener);
    let n = tokio::time::timeout(T::from_millis(10), peer.recv(&mut packet))
        .await
        .unwrap()
        .unwrap()
        .len;
    assert_eq!(tcp(&packet[..n]).header.flags, Flags::RST);
    assert_eq!(stack.flow_count(), 0);
    stack.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn passive_reopen_survives_wrap_and_more_than_a_full_table_of_closes() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (x, y) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, ad) = Stack::with_limits(
        x,
        Policy::default(),
        crate::userspace::StackLimits::for_close_capacity(300).unwrap(),
    )
    .unwrap();
    let (b, bd) = Stack::with_limits(
        y,
        Policy::default(),
        crate::userspace::StackLimits::for_close_capacity(301).unwrap(),
    )
    .unwrap();
    // Force the candidate ISN to trail the previous data on both sides.
    a.set_test_isn(u32::MAX - 2);
    b.set_test_isn(u32::MAX - 3);
    let dst = "192.0.2.2:8080".parse().unwrap();
    let mut listener = b.listen(dst, None).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());

    tokio::time::timeout(T::from_secs(10), async {
        // Reopen immediately, cycle through 300 ports, then exceed the
        // client's passive history limit with one new tuple.
        let ports = (4000..4300).cycle().take(400).chain([5000, 5000]);
        for (i, port) in (0u16..).zip([4000].into_iter().chain(ports)) {
            let src = ([192, 0, 2, 1], port).into();
            let (mut client, mut server) =
                tokio::try_join!(a.connect(src, dst, None), listener.accept()).unwrap();
            client.write_u32(u32::from(i)).await.unwrap();
            assert_eq!(server.read_u32().await.unwrap(), u32::from(i));
            server.write_u32(!u32::from(i)).await.unwrap();
            server.shutdown().await.unwrap();
            assert_eq!(client.read_u32().await.unwrap(), !u32::from(i));
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            while a.flow_count() != 0 || b.flow_count() != 0 {
                tokio::task::yield_now().await;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(a.time_wait_count(), 0);
    assert_eq!(b.time_wait_count(), 301);
    assert_eq!(a.counters().passive_evictions, 1);
    assert_eq!(b.counters().capacity_drops, 0);
    assert_eq!(b.counters().time_wait_syn_drops, 0);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn dropping_listener_resets_queued_streams() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::AsyncReadExt;

    let (x, y) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, ad) = Stack::new(x, Policy::default()).unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let dst = "192.0.2.2:8080".parse().unwrap();
    let listener = b.listen(dst, None).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let mut client = a
        .connect("192.0.2.1:0".parse().unwrap(), dst, None)
        .await
        .unwrap();
    tokio::task::yield_now().await;
    drop(listener);
    assert_eq!(
        client.read_u8().await.unwrap_err().kind(),
        std::io::ErrorKind::ConnectionReset
    );
    assert_eq!(b.flow_count(), 0);
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn time_wait_replies_to_duplicate_fin_and_rejects_an_old_syn() {
    use crate::userspace::Stack;
    use rama_net::ip::io::{
        PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair,
    };
    use tokio::io::AsyncWriteExt;

    let (link, mut peer) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let (stack, driver) = Stack::with_limits(
        link,
        Policy::default(),
        crate::userspace::StackLimits::for_close_capacity(1).unwrap(),
    )
    .unwrap();
    let task = tokio::spawn(driver.run());
    let (mut client, _) = endpoints(true, Policy::default(), Policy::default());
    let mut listener = stack.listen(client.peer_addr(), None).unwrap();
    let mut packet = [0; 1500];
    let syn = send(&mut client, 0);
    tx.send(&syn).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    deliver(&mut client, 1, &packet[..n]);
    tx.send(&send(&mut client, 2)).await.unwrap();
    let mut server = listener.accept().await.unwrap();
    server.shutdown().await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    deliver(&mut client, 3, &packet[..n]);
    client.shutdown();
    let fin = send(&mut client, 4);
    tx.send(&fin).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    let ack = packet[..n].to_vec();
    assert_eq!(tcp(&ack).header.flags, Flags::ACK);
    assert_eq!(stack.flow_count(), 0);

    // A full history still distinguishes an unavailable local tuple
    // from a new connection that could succeed after capacity frees up.
    drop(listener);
    let local = client.peer_addr();
    let mut remote = client.local_addr();
    let err = stack.connect(local, remote, None).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    remote.set_port(remote.port() + 1);
    let err = stack.connect(local, remote, None).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

    let _listener = stack.listen(local, None).unwrap();
    // Lose the final ACK. A duplicate FIN must restart the full wait,
    // even though the live flow has already released its scheduling slot.
    tokio::time::advance(T::from_secs(200)).await;
    tx.send(&syn).await.unwrap();
    tx.send(&fin).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    assert_eq!(&packet[..n], ack);
    assert_eq!(stack.counters().time_wait_syn_drops, 1);
    tokio::time::advance(T::from_secs(60)).await;
    tx.send(&fin).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    assert_eq!(&packet[..n], ack);

    // A real retransmission can advance TSval even when SEQ is unchanged.
    let retry = send(&mut client, 3000);
    tx.send(&retry).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    let stamp = |b: &[u8]| {
        crate::userspace::Offer::read(tcp(b).options)
            .timestamp
            .unwrap()
    };
    assert_eq!(stamp(&packet[..n]).1, stamp(&retry).0);
    assert_ne!(stamp(&ack).1, stamp(&retry).0);

    tokio::time::advance(T::from_secs(241)).await;
    tx.send(&syn).await.unwrap();
    let n = tokio::time::timeout(T::from_millis(10), peer.recv(&mut packet))
        .await
        .unwrap()
        .unwrap()
        .len;
    assert_eq!(tcp(&packet[..n]).header.flags, Flags::SYN | Flags::ACK);
    stack.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn driver_routes_only_matching_icmp_quotes_to_a_pending_dial() {
    use crate::userspace::Stack;
    use rama_net::ip::{
        icmp::{IcmpErrorKind, encode_icmp_error},
        io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair},
    };
    for v6 in [false, true] {
        let (link, mut peer) = linked_pair(4.try_into().unwrap(), 1500.try_into().unwrap());
        let mut tx = peer.create_sender().unwrap();
        let (stack, driver) = Stack::new(link, Policy::default()).unwrap();
        let task = tokio::spawn(driver.run());
        let (client, _) = endpoints(v6, Policy::default(), Policy::default());
        let dst = client.peer_addr();
        let mut dial = std::pin::pin!(stack.connect(client.local_addr(), dst, None));
        let mut packet = [0; 1500];
        let n = tokio::select! {
            result = &mut dial => panic!("early connect: {result:?}"),
            result = peer.recv(&mut packet) => result.unwrap().len,
        };
        let syn = &packet[..n];
        let wrong_port = changed(syn, |h| h.source += 1);
        let wrong_seq = changed(syn, |h| h.seq = h.seq.wrapping_sub(1));
        for quote in [&wrong_port[..], &wrong_seq[..], syn] {
            let mut out = [0; 1600];
            let n = encode_icmp_error(
                IpPacket::parse(quote).unwrap(),
                dst.ip(),
                IcmpErrorKind::PortUnreachable,
                &mut out,
            )
            .unwrap()
            .unwrap();
            tx.send(&out[..n]).await.unwrap();
            if quote != syn {
                tokio::time::timeout(T::from_millis(5), &mut dial)
                    .await
                    .unwrap_err();
            }
        }
        let err = tokio::time::timeout(T::from_millis(5), dial)
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::HostUnreachable);
        assert_eq!(stack.flow_count(), 0);
        stack.shutdown();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn admission_limits_are_independent_and_bad_packets_reserve_nothing() {
    use crate::userspace::Stack;
    use rama_net::ip::io::{
        PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair,
    };

    for (limit, accepted) in [(1, 1), (128, 64)] {
        // Leave space for every reset emitted by shutdown.
        let (link, mut peer) = linked_pair(64.try_into().unwrap(), 1500.try_into().unwrap());
        let mut tx = peer.create_sender().unwrap();
        let (stack, driver) = Stack::with_limits(
            link,
            Policy::default(),
            crate::userspace::StackLimits {
                max_half_open: 64,
                ..crate::userspace::StackLimits::for_close_capacity(limit).unwrap()
            },
        )
        .unwrap();
        let (mut client, _) = endpoints(false, Policy::default(), Policy::default());
        let dst = client.peer_addr();
        for backlog in [0, 65] {
            assert_eq!(
                stack
                    .listen_with_backlog(dst, None, backlog)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
        }
        let _listener = stack.listen_with_backlog(dst, None, 64).unwrap();
        assert_eq!(
            stack.listen(dst, None).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse
        );
        let task = tokio::spawn(driver.run());
        let syn = send(&mut client, 0);
        let mut bad = syn.clone();
        bad[36] ^= 1; // TCP checksum in an IPv4 packet without options.
        tx.send(&bad).await.unwrap();
        tx.send(&changed(&syn, |h| h.source = 0)).await.unwrap();
        let mut packet = [0; 1500];
        for i in 0..accepted {
            tx.send(&changed(&syn, |h| h.source += i)).await.unwrap();
            let n = peer.recv(&mut packet).await.unwrap().len;
            assert_eq!(
                tcp(&packet[..n]).header.destination,
                client.local_addr().port() + i
            );
        }
        tx.send(&changed(&syn, |h| h.source += accepted))
            .await
            .unwrap();
        tokio::time::timeout(T::from_millis(10), peer.recv(&mut packet))
            .await
            .unwrap_err();
        assert_eq!(stack.flow_count(), usize::from(accepted));
        let c = stack.counters();
        assert_eq!(c.invalid_tcp, 1);
        assert_eq!(c.capacity_drops, u64::from(limit == 1));
        assert_eq!(c.refused, u64::from(limit != 1));
        stack.shutdown();
        task.await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn reversed_ip_fragments_reach_tcp_once() {
    use crate::userspace::Stack;
    use rama_net::ip::{
        Ipv4Header,
        fragment::Fragmenter,
        io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for (src, dst) in [
        ("192.0.2.1:0", "192.0.2.2:7000"),
        ("[2001:db8::1]:0", "[2001:db8::2]:7000"),
    ] {
        let pair = || linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
        let (a, mut left) = pair();
        let (mut right, b) = pair();

        let (client, tx) = Stack::new(a, Policy::default()).unwrap();
        let (server, rx) = Stack::new(b, Policy::default()).unwrap();
        let rx = rx.with_ip_reassembly(Default::default());
        let dst = dst.parse().unwrap();
        let mut listener = server.listen(dst, None).unwrap();

        let mut to_client = left.create_sender().unwrap();
        let mut to_server = right.create_sender().unwrap();
        let mut count = 0u16;

        let forward = async {
            let mut buf = [0; 1500];
            loop {
                let n = left.recv(&mut buf).await.unwrap().len;
                // Split the IPv4 SYN as well. IPv6 requires its full TCP
                // header in fragment zero, so its empty SYN stays intact.
                let split_syn = dst.is_ipv4() && tcp(&buf[..n]).header.flags.contains(Flags::SYN);
                if n <= 256 && !split_syn {
                    to_server.send(&buf[..n]).await.unwrap();
                    continue;
                }

                // Model a peer originating a fragmentable IPv4 datagram.
                // The normal TCP sender always sets DF and segments by MSS.
                count += 1;
                let mut original = [0; 1500];
                let packet = match IpPacket::parse(&buf[..n]).unwrap() {
                    IpPacket::V4(p) => {
                        let n = Ipv4Header::new(p.source(), p.destination(), IpProtocol::TCP)
                            .with_identification(count)
                            .encode(&[], p.payload(), &mut original)
                            .unwrap();
                        IpPacket::parse(&original[..n]).unwrap()
                    }
                    p @ IpPacket::V6(_) => p,
                };

                let mtu = if split_syn { 36 } else { 256 };
                let mut plan = Fragmenter::new(packet, mtu, u32::from(count)).unwrap();
                let mut parts = Vec::new();
                while plan.remaining() > 0 {
                    let mut part = vec![0; plan.next_len()];
                    plan.write_next(&mut part).unwrap();
                    parts.push(part);
                }

                for part in parts.iter().rev() {
                    to_server.send(part).await.unwrap();
                }
            }
        };

        let reverse = async {
            let mut buf = [0; 1500];
            loop {
                let n = right.recv(&mut buf).await.unwrap().len;
                to_client.send(&buf[..n]).await.unwrap();
            }
        };

        let exchange = async {
            let (mut writer, mut reader) = tokio::try_join!(
                client.connect(src.parse().unwrap(), dst, None),
                listener.accept()
            )
            .unwrap();
            let handshake = Handshake::extract(&reader).unwrap();
            assert_eq!(handshake.peer.ip_reassembled, dst.is_ipv4());
            assert!(!handshake.local.ip_reassembled);
            let key = TcpFingerprint::compute_from_observation(&handshake.peer);
            if dst.is_ipv4() {
                assert_eq!(key.unwrap_err(), FingerprintError::Reassembled);
                assert_eq!(
                    P0f::compute_from_observation(&handshake.peer).unwrap_err(),
                    FingerprintError::Reassembled
                );
            } else {
                key.unwrap();
            }
            let data: Vec<_> = (0..3001).map(|i| (i % 251) as u8).collect();
            writer.write_all(&data).await.unwrap();
            let mut result = vec![0; data.len()];
            reader.read_exact(&mut result).await.unwrap();
            assert_eq!(result, data);
        };

        tokio::select! {
            r=tx.run()=>panic!("sender stopped {r:?}"),
            r=rx.run()=>panic!("receiver stopped {r:?}"),
            _ = forward => panic!("forward link stopped"),
            _ = reverse => panic!("reverse link stopped"),
            r=tokio::time::timeout(T::from_secs(5),exchange)=>r.unwrap(),
        }

        assert!(count > 0);
    }
}
