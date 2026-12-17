use super::*;
use crate::userspace::{Driver, Stack, StackLimits};
use rama_net::ip::io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(start_paused = true)]
async fn final_ack_releases_capacity_before_next_syn_in_batch() {
    let (link, mut peer) = linked_pair(8.try_into().unwrap(), 1500.try_into().unwrap());
    let mut tx = peer.create_sender().unwrap();
    let policy = Policy {
        ack_delay: T::ZERO,
        ..Default::default()
    };
    let limits = StackLimits {
        max_connections: 1,
        ..Default::default()
    };
    let (stack, driver) = Stack::with_limits(link, policy, limits).unwrap();
    let task = tokio::spawn(driver.run());
    let (mut client, _) = endpoints(false, policy, policy);
    let mut listener = stack.listen(client.peer_addr(), None).unwrap();
    let mut packet = [0; 1500];
    let syn = send(&mut client, 0);
    tx.send(&syn).await.unwrap();
    let n = peer.recv(&mut packet).await.unwrap().len;
    deliver(&mut client, 1, &packet[..n]);
    tx.send(&send(&mut client, 2)).await.unwrap();
    let mut server = listener.accept().await.unwrap();

    client.shutdown();
    tx.send(&send(&mut client, 3)).await.unwrap();
    assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    server.shutdown().await.unwrap();
    for ms in 4..=5 {
        let n = peer.recv(&mut packet).await.unwrap().len;
        deliver(&mut client, ms, &packet[..n]);
        if tcp(&packet[..n]).header.flags.contains(Flags::FIN) {
            break;
        }
    }
    // Both sends fit without yielding the current-thread runtime.
    tx.send(&send(&mut client, 6)).await.unwrap();
    tx.send(&changed(&syn, |h| h.source += 1)).await.unwrap();
    let n = tokio::time::timeout(T::from_millis(10), peer.recv(&mut packet))
        .await
        .unwrap()
        .unwrap()
        .len;
    assert_eq!(
        tcp(&packet[..n]).header.destination,
        client.local_addr().port() + 1
    );
    assert_eq!(stack.counters().capacity_drops, 0);
    assert_eq!(stack.history_usage().passive, 1);
    stack.shutdown();
    task.await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quiet_and_active_queues_keep_streams_and_shutdown_independent() {
    tokio::time::timeout(T::from_secs(10), async {
        let mut clients = Vec::new();
        let mut servers = Vec::new();
        let mut stacks = Vec::new();
        for _ in 0..2 {
            let (x, y) = linked_pair(2.try_into().unwrap(), 1500.try_into().unwrap());
            let (a, ad) = Stack::new(x, Policy::default()).unwrap();
            let (b, bd) = Stack::new(y, Policy::default()).unwrap();
            clients.push(ad);
            servers.push(bd);
            stacks.push((a, b));
        }
        let ad = tokio::spawn(Driver::run_group(clients));
        let bd = tokio::spawn(Driver::run_group(servers));
        let mut flows = Vec::new();
        for (i, (a, b)) in stacks.iter().enumerate() {
            let dst = ([192, 0, 2, i as u8 + 1], 80).into();
            let mut listener = b.listen(dst, None).unwrap();
            let pair = tokio::try_join!(
                a.connect(([192, 0, 2, 10], 4000).into(), dst, None),
                listener.accept()
            )
            .unwrap();
            flows.push(pair);
        }
        for (i, (mut client, mut server)) in flows.into_iter().enumerate() {
            for round in 0..2 {
                for n in 0..64 {
                    client.write_u16(n).await.unwrap();
                    assert_eq!(server.read_u16().await.unwrap(), n);
                    server.write_u16(!n).await.unwrap();
                    assert_eq!(client.read_u16().await.unwrap(), !n);
                }
                if round == 0 {
                    tokio::time::sleep(T::from_millis(600)).await;
                }
            }
            client.shutdown().await.unwrap();
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            server.shutdown().await.unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            let (a, b) = &stacks[i];
            while a.flow_count() + b.flow_count() != 0 {
                tokio::task::yield_now().await;
            }
            assert_eq!(a.time_wait_count(), 1);
            a.shutdown();
            b.shutdown();
        }
        ad.await.unwrap().unwrap();
        bd.await.unwrap().unwrap();
        for (client, server) in stacks {
            assert!(!client.is_queue_promoted());
            assert!(!server.is_queue_promoted());
        }
    })
    .await
    .unwrap()
}
