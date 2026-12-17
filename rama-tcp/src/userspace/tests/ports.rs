use super::*;

/// Exercises the complete ephemeral space through real connections and
/// TIME-WAIT records.
#[tokio::test(start_paused = true)]
async fn ephemeral_port_exhaustion_and_expiry() {
    use crate::userspace::Stack;
    use rama_net::ip::io::memory::linked_pair;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (x, y) = linked_pair(64.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, ad) = Stack::new(x, Policy::default()).unwrap();
    let (b, bd) = Stack::new(y, Policy::default()).unwrap();
    let ad = tokio::spawn(ad.run());
    let bd = tokio::spawn(bd.run());
    let dst: std::net::SocketAddr = "192.0.2.2:8080".parse().unwrap();
    let other: std::net::SocketAddr = "192.0.2.2:8081".parse().unwrap();
    let local: std::net::SocketAddr = "192.0.2.1:0".parse().unwrap();
    let mut listener = b.listen(dst, None).unwrap();
    let mut other_listener = b.listen(other, None).unwrap();

    async fn close_on_client(
        mut client: crate::userspace::Stream,
        mut server: crate::userspace::Stream,
    ) {
        client.shutdown().await.unwrap();
        assert_eq!(
            server.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        server.shutdown().await.unwrap();
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }

    for port in 49_152..65_535 {
        let explicit = std::net::SocketAddr::new(local.ip(), port);
        let (client, server) =
            tokio::try_join!(a.connect(explicit, dst, None), listener.accept()).unwrap();
        close_on_client(client, server).await;
        while a.flow_count() != 0 || b.flow_count() != 0 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(a.time_wait_count(), 16_383);

    // The only remaining ephemeral port must be found without a random miss.
    let (client, server) =
        tokio::try_join!(a.connect(local, dst, None), listener.accept()).unwrap();
    close_on_client(client, server).await;
    while a.flow_count() != 0 || b.flow_count() != 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(a.time_wait_count(), 16_384);

    assert_eq!(
        a.connect(local, dst, None).await.unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert_eq!(a.counters().port_exhaustions, 1);
    // Port occupancy is scoped to the destination tuple. The same local
    // ephemeral space remains available when dialing a different peer.
    let (client, server) =
        tokio::try_join!(a.connect(local, other, None), other_listener.accept()).unwrap();
    close_on_client(client, server).await;
    while a.flow_count() != 0 || b.flow_count() != 0 {
        tokio::task::yield_now().await;
    }
    assert_eq!(a.time_wait_count(), 16_385);

    tokio::time::advance(T::from_secs(241)).await;
    let (client, server) =
        tokio::try_join!(a.connect(local, dst, None), listener.accept()).unwrap();
    close_on_client(client, server).await;
    a.shutdown();
    b.shutdown();
    ad.await.unwrap().unwrap();
    bd.await.unwrap().unwrap();
}
