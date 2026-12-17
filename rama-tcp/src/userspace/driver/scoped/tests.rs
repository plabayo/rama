use super::*;
use crate::userspace::{Policy, Role, Stack, proto::Connection};
use rama_net::ip::io::{
    PacketReceiver, PacketSenderExt,
    memory::{MemoryPacketEndpoint, linked_pair},
};
use std::time::Duration;
use std::{
    future::poll_fn,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type LocalDriver = Driver<MemoryPacketEndpoint>;

fn pair() -> [(Stack, LocalDriver); 2] {
    let (a, b) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    [a, b].map(|link| Stack::new(link, Policy::default()).unwrap())
}

#[tokio::test(start_paused = true)]
async fn inline_exchange_yields_and_resumes_after_idle() {
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let mut listener = b.listen(dst, None).unwrap();
    let value = LocalDriver::run_until([ad, bd], async {
        let (mut client, mut server) = tokio::try_join!(
            a.connect(([192, 0, 2, 2], 4000).into(), dst, None),
            listener.accept()
        )?;
        for i in 0..128 {
            if i == 64 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            client.write_u32(i).await?;
            assert_eq!(server.read_u32().await?, i);
            server.write_u32(!i).await?;
            assert_eq!(client.read_u32().await?, !i);
        }
        client.shutdown().await?;
        assert_eq!(server.read(&mut [0]).await?, 0);
        server.shutdown().await?;
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok(42)
    })
    .await
    .unwrap();
    assert_eq!(value, 42);
    assert_eq!(a.flow_count() + b.flow_count(), 0);
}

#[tokio::test]
async fn idle_and_self_waking_work_are_bounded() {
    let [(a, driver), _peer] = pair();
    let polls = std::cell::Cell::new(0);
    {
        let work = poll_fn(|cx| {
            let count = polls.get() + 1;
            polls.set(count);
            if count > 1 {
                cx.waker().wake_by_ref();
            }
            Poll::<io::Result<()>>::Pending
        });
        let mut task = std::pin::pin!(LocalDriver::run_until([driver], work));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), 1);
        assert!(task.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.get(), 2 + MAX_REPOLLS);
    }
    assert_eq!(
        a.listen(([192, 0, 2, 1], 80).into(), None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}

#[tokio::test]
async fn moving_a_pending_exchange_replaces_the_parent_waker() {
    struct Flag(AtomicBool);

    impl Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    let [(_, driver), _peer] = pair();
    let (tx, rx) = tokio::sync::oneshot::channel::<u32>();
    let mut task = std::pin::pin!(LocalDriver::run_until([driver], async {
        rx.await.map_err(io::Error::other)
    }));
    let mut first = Context::from_waker(Waker::noop());
    assert!(task.as_mut().poll(&mut first).is_pending());

    let notified = Arc::new(Flag(AtomicBool::new(false)));
    let waker = Waker::from(notified.clone());
    let mut second = Context::from_waker(&waker);
    assert!(task.as_mut().poll(&mut second).is_pending());
    tx.send(7).unwrap();
    assert!(notified.0.load(Ordering::Acquire));
    assert!(matches!(
        task.as_mut().poll(&mut second),
        Poll::Ready(Ok(7))
    ));
}

#[tokio::test(start_paused = true)]
async fn clean_shutdown_retires_driver_without_cancelling_work() {
    let [(a, driver), _peer] = pair();
    a.shutdown();
    LocalDriver::run_until([driver], async {
        tokio::time::sleep(Duration::from_millis(5)).await;
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn returning_from_scope_finishes_queued_data_and_fin() {
    for mode in 0..4 {
        let [(a, ad), (b, bd)] = pair();
        let dst = ([192, 0, 2, 1], 443).into();
        let mut listener = b.listen(dst, None).unwrap();
        let peer = tokio::spawn(bd.run());
        let reader = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut data = Vec::new();
            stream.read_to_end(&mut data).await.unwrap();
            // Keep the peer write half open. Scope completion must not need
            // the peer's FIN, even with a one-packet link.
            (data, stream)
        });
        LocalDriver::run_until([ad], async {
            let mut stream = a.connect(([192, 0, 2, 2], 4000).into(), dst, None).await?;
            stream.write_all(&[17; 3000]).await?;
            match mode {
                1 => stream.flush().await?,
                2 => stream.shutdown().await?,
                3 => {
                    stream.shutdown().await?;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                _ => {}
            }
            Ok(())
        })
        .await
        .unwrap();
        let (data, _writer) = reader.await.unwrap();
        assert_eq!(data, [17; 3000]);
        peer.await.unwrap().unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn finish_times_out_when_the_peer_stops_polling() {
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let _listener = b.listen(dst, None).unwrap();
    let mut peer = std::pin::pin!(bd.run());
    let mut start = None;
    let result = LocalDriver::run_until([ad], async {
        let connect = a.connect(([192, 0, 2, 2], 4000).into(), dst, None);
        let mut stream = tokio::select! {
            result = connect => result?,
            result = &mut peer => panic!("early exit {result:?}"),
        };
        stream.write_all(&[17; 3000]).await?;
        start = Some(tokio::time::Instant::now());
        Ok(())
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.unwrap().elapsed(), FINISH_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn dropping_unread_data_sends_reset_before_exit() {
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let mut listener = b.listen(dst, None).unwrap();
    let peer = tokio::spawn(bd.run());
    let reader = tokio::spawn(async move {
        let mut stream = listener.accept().await.unwrap();
        stream.write_all(&[1, 2]).await.unwrap();
        stream.read_u8().await.unwrap_err().kind()
    });
    LocalDriver::run_until([ad], async {
        let mut stream = a.connect(([192, 0, 2, 2], 4000).into(), dst, None).await?;
        assert_eq!(stream.read_u8().await?, 1);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(reader.await.unwrap(), io::ErrorKind::ConnectionReset);
    peer.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn link_eof_cannot_acknowledge_queued_writes() {
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let _listener = b.listen(dst, None).unwrap();
    let result = LocalDriver::run_until([ad], async {
        let mut peer = std::pin::pin!(bd.run());
        let mut stream = tokio::select! {
            result = a.connect(([192, 0, 2, 2], 4000).into(), dst, None) => result?,
            result = &mut peer => panic!("early exit {result:?}"),
        };
        stream.write_all(&[17; 3000]).await?;
        // Dropping the peer here makes EOF ready at the same time as
        // the application's final write.
        Ok(())
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
}

#[tokio::test(start_paused = true)]
async fn rama_scope_cancellation_drains_writes_before_join() {
    use rama_core::{
        extensions::ExtensionsRef,
        graceful::{Cause, Scope, attach_scope, scope_context},
    };

    let scope = Scope::new();
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let mut listener = b.listen(dst, None).unwrap();
    let peer = rama_core::rt::spawn(bd.run());
    let owner = scope.clone();
    let (ready, started) = tokio::sync::oneshot::channel();
    let task = scope.spawn_task(LocalDriver::run_until([ad], async move {
        let mut stream = a.connect(([192, 0, 2, 2], 4000).into(), dst, None).await?;
        attach_scope(stream.extensions(), &owner);
        let context = scope_context(stream.extensions()).unwrap();
        ready.send(()).unwrap();
        context.cancelled().await;
        stream.write_all(&[23; 3000]).await
    }));
    let mut remote = listener.accept().await.unwrap();
    started.await.unwrap();
    scope.cancel(Cause::Owner);
    scope.join().await.unwrap();
    task.await.unwrap().unwrap().unwrap();
    let mut bytes = Vec::new();
    remote.read_to_end(&mut bytes).await.unwrap();
    assert_eq!(bytes, [23; 3000]);
    peer.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn rama_scope_abort_interrupts_stalled_finish() {
    use rama_core::graceful::{Cause, Scope};
    let scope = Scope::new();
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let _listener = b.listen(dst, None).unwrap();
    let local = a.clone();
    let (ready, started) = tokio::sync::oneshot::channel();
    let mut peer = std::pin::pin!(bd.run());
    let task = scope.spawn_task(LocalDriver::run_until([ad], async move {
        let mut stream = local
            .connect(([192, 0, 2, 2], 4000).into(), dst, None)
            .await?;
        stream.write_all(&[31; 3000]).await?;
        ready.send(()).unwrap();
        Ok(())
    }));
    tokio::select! {
        result = started => result.unwrap(),
        result = &mut peer => panic!("early exit {result:?}"),
    }
    let now = tokio::time::Instant::now();
    scope.abort(Cause::Owner);
    assert!(task.await.unwrap().is_none());
    assert_eq!(now.elapsed(), Duration::ZERO);
    assert_eq!(a.flow_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn half_closed_endpoint_acknowledges_peer_fin_during_scope_drain() {
    for (reverse, idle_pairs) in [(false, 0), (true, 0), (false, 16)] {
        let [(a, ad), (b, bd)] = pair();
        let dst = ([192, 0, 2, 1], 443).into();
        let mut listener = b.listen(dst, None).unwrap();
        let mut drivers = if reverse { vec![bd, ad] } else { vec![ad, bd] };
        if idle_pairs != 0 {
            // Exercise wake-driven polling of a larger group with idle
            // endpoints and one link that reaches EOF before scope exit.
            drivers.extend((0..idle_pairs).flat_map(|_| pair().map(|(_, driver)| driver)));
            let [(_, eof), _] = pair();
            drivers.push(eof);
        }
        let mut client = LocalDriver::run_until(drivers, async {
            let (mut client, mut server) = tokio::try_join!(
                a.connect(([192, 0, 2, 2], 4000).into(), dst, None),
                listener.accept()
            )?;
            client.shutdown().await?;
            assert_eq!(server.read(&mut [0]).await?, 0);
            // The one-packet link must drain several segments after the
            // client FIN has been acknowledged, followed by the server FIN.
            server.write_all(&[17; 4096]).await?;
            Ok(client)
        })
        .await
        .unwrap();
        let mut data = Vec::new();
        client.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, [17; 4096]);
    }
}

#[tokio::test]
async fn scoped_drain_does_not_wait_for_idle_input() {
    let (link, peer) = linked_pair(1024.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let (stack, driver) = Stack::new(link, Policy::default()).unwrap();
    for _ in 0..1024 {
        tx.send(&[0x45]).await.unwrap();
    }
    LocalDriver::run_until([driver], async { Ok(()) })
        .await
        .unwrap();
    assert!(stack.counters().malformed_ip < 1024);
}

#[tokio::test(start_paused = true)]
async fn unread_response_resets_the_in_scope_peer() {
    let [(a, ad), (b, bd)] = pair();
    let dst = ([192, 0, 2, 1], 443).into();
    let mut listener = b.listen(dst, None).unwrap();
    let result = LocalDriver::run_until([ad, bd], async {
        let (mut client, mut server) = tokio::try_join!(
            a.connect(([192, 0, 2, 2], 4000).into(), dst, None),
            listener.accept()
        )?;
        client.shutdown().await?;
        server.write_all(&[1, 2]).await?;
        assert_eq!(client.read_u8().await?, 1);
        Ok(())
    })
    .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn reply_queued_on_the_last_receive_turn_keeps_the_drain_pending() {
    let (link, peer) = linked_pair(1.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let (stack, driver) = Stack::new(link, Policy::default()).unwrap();
    let mut remote = Connection::new(
        ([192, 0, 2, 1], 4000).into(),
        ([192, 0, 2, 2], 443).into(),
        Policy::default(),
        Role::Active,
        123,
    )
    .unwrap();
    let mut syn = [0; 1500];
    let len = remote.transmit(Duration::ZERO, &mut syn).unwrap().unwrap();
    tx.send(&syn[..len]).await.unwrap();

    // A one-packet budget forces a yield after receiving the SYN, before
    // the next pump can send its closed-port reset.
    stack.finish();
    let mut drive = std::pin::pin!(driver.drive::<true>(1));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(drive.as_mut().poll(&mut cx).is_pending());
    let table = stack.table.lock();
    assert_eq!(table.replies.len(), 1);
    assert_eq!(table.drain, Drain::Pending);
}
