use super::*;

#[tokio::test]
async fn darwin_connected_cap_and_primary_fallback_in_both_families() {
    use crate::UdpSocketFactory;
    use rama_net::socket::SocketOptions;

    timeout(Duration::from_secs(8), async {
        for wildcard in ["0.0.0.0:0", "[::]:0"] {
            let options = SocketOptions {
                reuse_address: Some(true),
                reuse_port: Some(true),
                only_v6: Some(true),
                ..SocketOptions::default_udp()
            };
            let config = UdpSocketConfig::new().with_socket_options(options);
            let origin = UdpSocketFactory::new(config.clone())
                .bind(wildcard)
                .await
                .unwrap();
            let bind = if wildcard.starts_with('[') {
                "[::1]:0"
            } else {
                "127.0.0.1:0"
            };
            let server = UdpSocket::bind(bind).await.unwrap();
            let peer = server.local_addr().unwrap();
            let (replies, mut rx) = mpsc::unbounded_channel();
            let sender = App {
                pending: Arc::default(),
                replies,
            };
            let (opener, mut readers) = connected::start(
                Some(connected::Config {
                    socket: config.clone(),
                    limit: NonZeroUsize::MIN,
                }),
                origin.shared_port_addr().unwrap(),
            );
            let opener = opener.unwrap();
            let mut readers = readers.take().unwrap();
            let routes = Mutex::new(Routes::default());
            let app = SocketAddress::from(([127, 0, 0, 1], 23));
            let registration = Registration::new(&routes, peer, app, None);
            let leg = opener
                .open(peer, &registration)
                .expect("same-port connected socket");
            assert!(opener.open(peer, &registration).is_none());
            let metadata = DatagramMetadata {
                len: 1,
                original_len: 1,
                ..DatagramMetadata::empty()
            };
            assert!(leg.send(peer, &metadata, b"x"));
            let (_, source) = server.recv_from(&mut [0; 1]).await.unwrap();
            assert_eq!(source.port(), origin.local_addr().unwrap().port());
            server.send_to(b"x", source).await.unwrap();
            let mut bytes = [0; 1];
            poll_fn(|cx| {
                let mut delivered = false;
                let progressed = readers.poll(cx, |peer, observed, generation, stride, payload| {
                    dispatch(
                        &routes,
                        || None,
                        &mut sender.clone(),
                        observed,
                        Some((peer, generation)),
                        stride,
                        payload,
                    );
                    delivered = true;
                });
                if delivered {
                    Poll::Ready(())
                } else {
                    if progressed {
                        cx.waker().wake_by_ref();
                    }
                    Poll::Pending
                }
            })
            .await;
            assert_eq!(rx.recv().await.unwrap(), (app, peer, b"x".to_vec()));
            drop(leg);
            poll_fn(|cx| {
                readers.poll(cx, |_, _, _, _, _| panic!("unexpected reply"));
                Poll::Ready(())
            })
            .await;
            server.send_to(b"x", source).await.unwrap();
            let mut origin = origin;
            assert_eq!(
                origin.recv(&mut bytes).await.unwrap().peer,
                SocketAddress::from(peer)
            );
        }
    })
    .await
    .unwrap();
}
