use std::{
    net::{SocketAddr, SocketAddrV6},
    num::NonZeroUsize,
    sync::atomic::AtomicUsize,
    time::Duration,
};

use parking_lot::Mutex;
use rama_core::{bytes::Bytes, error::BoxError, graceful::WeakScope, service::service_fn};
use rama_udp::{
    DatagramDemux, DatagramSenderExt as _, DatagramSocketExt as _, DemuxBytes, DemuxConfig,
    DemuxedSocket,
};
use rama_utils::octets::kib;
use tokio::{
    sync::mpsc::{self, UnboundedReceiver},
    time::timeout,
};

use super::*;
use crate::{Datagram, tproxy::TransparentProxyFlowProtocol};
use rama_net::address::{Host, HostWithPort};

const LIMIT: Duration = Duration::from_secs(20);

/// A flow fed by `incoming`, whose writes back to the app land in the returned list, with
/// its read demands counted.
fn flow() -> (
    UdpFlow,
    mpsc::Sender<Datagram>,
    Arc<Mutex<Vec<Datagram>>>,
    Arc<AtomicUsize>,
) {
    let (incoming, receiver) = mpsc::channel(16);
    let written = Arc::new(Mutex::new(Vec::new()));
    let sink = written.clone();
    let demands = Arc::new(AtomicUsize::new(0));
    let demand = demands.clone();
    let flow = UdpFlow::new_with_io_demand(
        receiver,
        Arc::new(move |reply| {
            sink.lock().push(reply.into_owned());
            Ok(())
        }),
        Some(Arc::new(move || {
            demand.fetch_add(1, Ordering::SeqCst);
        })),
        None,
        None,
        None,
    );
    (flow, incoming, written, demands)
}

fn destination(last: u8, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, last)), port)
}

type Associations = UnboundedReceiver<DemuxedSocket<UdpFlowSender>>;

fn demux(socket: UdpFlowSocket) -> Associations {
    let (associations, received) = mpsc::unbounded_channel();
    let demux = DatagramDemux::new(
        socket,
        DemuxConfig {
            associations: rama_utils::macros::nonzero!(8),
            queue: rama_utils::macros::nonzero!(8),
            idle_timeout: Duration::from_secs(30),
            bytes: DemuxBytes::new(
                rama_utils::macros::nonzero!(2048),
                NonZeroUsize::new(kib(8)).unwrap(),
                NonZeroUsize::new(kib(64)).unwrap(),
            )
            .unwrap(),
        },
    );
    tokio::spawn(demux.serve(
        WeakScope::detached(),
        service_fn(move |association| {
            let associations = associations.clone();
            async move {
                associations.send(association).unwrap();
                Ok::<_, BoxError>(())
            }
        }),
    ));
    received
}

/// Every destination of one flow is an association of its own, and each one's replies reach
/// the app as sent by that destination: a second server on the same app socket does not end
/// the first.
#[tokio::test]
async fn each_destination_of_a_flow_is_its_own_association() {
    timeout(LIMIT, async {
        let (flow, incoming, written, _demands) = flow();
        let mut associations = demux(UdpFlowSocket::new(flow));
        let destinations = [
            destination(1, 443),
            destination(2, 443),
            destination(1, 8443),
        ];
        for destination in destinations {
            incoming
                .send(Datagram::new(Bytes::from_static(b"hello"), destination))
                .await
                .unwrap();
        }
        for destination in destinations {
            let mut association = associations.recv().await.unwrap();
            assert_eq!(
                association.local_addr().unwrap(),
                SocketAddress::from(destination)
            );
            let mut buffer = [0; 64];
            let metadata = association.recv(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..metadata.len], b"hello");
            let app = association.peer_addr().unwrap();
            association
                .create_sender()
                .send(SendDatagram::new(app, b"reply"))
                .await
                .unwrap();
        }
        let written = written.lock();
        let sent_by: Vec<_> = written.iter().map(|datagram| datagram.peer).collect();
        assert_eq!(sent_by, destinations.map(Some));
        assert!(written.iter().all(|datagram| datagram.payload == "reply"));
    })
    .await
    .unwrap();
}

/// A datagram without a destination cannot be attributed: it is dropped and counted, and the
/// next one is still delivered.
#[tokio::test]
async fn a_datagram_without_a_destination_is_dropped_and_counted() {
    timeout(LIMIT, async {
        let (flow, incoming, _written, _demands) = flow();
        let mut socket = UdpFlowSocket::new(flow);
        incoming
            .send(Datagram::without_peer(Bytes::from_static(b"lost")))
            .await
            .unwrap();
        incoming
            .send(Datagram::new(
                Bytes::from_static(b"kept"),
                destination(1, 443),
            ))
            .await
            .unwrap();
        let mut buffer = [0; 64];
        let metadata = socket.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"kept");
        assert_eq!(socket.dropped_without_destination(), 1);
    })
    .await
    .unwrap();
}

/// A datagram larger than the receive buffer is reported truncated, as a kernel socket does, and
/// costs only itself: a demux drops it as invalid and keeps serving the flow.
#[tokio::test]
async fn an_oversized_datagram_costs_only_itself() {
    timeout(LIMIT, async {
        let (first, incoming, _written, _demands) = flow();
        let mut socket = UdpFlowSocket::new(first);
        incoming
            .send(Datagram::new(
                Bytes::from_static(b"twelve bytes"),
                destination(1, 443),
            ))
            .await
            .unwrap();
        let mut small = [0; 4];
        let metadata = socket.recv(&mut small).await.unwrap();
        assert_eq!((metadata.len, metadata.original_len), (4, 12));

        let (second, incoming, _written, _demands) = flow();
        let mut associations = demux(UdpFlowSocket::new(second));
        incoming
            .send(Datagram::new(
                Bytes::from(vec![0; 4096]),
                destination(1, 443),
            ))
            .await
            .unwrap();
        incoming
            .send(Datagram::new(
                Bytes::from_static(b"small"),
                destination(2, 443),
            ))
            .await
            .unwrap();
        // The oversized datagram, received first, opened no association.
        let mut association = associations.recv().await.unwrap();
        assert_eq!(
            association.local_addr().unwrap(),
            SocketAddress::from(destination(2, 443))
        );
        let mut buffer = [0; 64];
        let metadata = association.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"small");
        associations.try_recv().unwrap_err();
    })
    .await
    .unwrap();
}

/// A reply reaches the app as sent by its destination whatever the families of the two: the
/// app endpoint labels the flow, and an IPv6 app socket gets an IPv4 source v4-mapped.
#[tokio::test]
async fn a_reply_crosses_families_as_the_app_addressed_it() {
    let v4 = destination(1, 443);
    let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let mapped: SocketAddr = "[::ffff:198.51.100.1]:443".parse().unwrap();
    let rows: [(&str, SocketAddr, SocketAddr); 7] = [
        ("0.0.0.0:0", v4, v4),
        ("0.0.0.0:0", v6, v6),
        ("192.0.2.10:5000", v4, v4),
        ("[2001:db8::10]:5000", v6, v6),
        ("[::]:5000", v6, v6),
        ("[::]:5000", v4, mapped),
        ("[2001:db8::10]:5000", mapped, mapped),
    ];
    for (app, source, sent_by) in rows {
        let app: SocketAddress = app.parse().unwrap();
        let (app_flow, _incoming, written, _demands) = flow();
        let socket = UdpFlowSocket::with_app(app_flow, app);
        // As a demuxed association sends: its canonical local address as the source.
        let source = SocketAddress::from(source).into_canonical_ip_addr();
        socket
            .create_sender()
            .send(
                SendDatagram::new(app, b"reply")
                    .with_source_ip(source.ip_addr())
                    .with_source_port(source.port()),
            )
            .await
            .unwrap_or_else(|error| panic!("app {app}, source {source}: {error}"));
        assert_eq!(
            written.lock()[0].peer,
            Some(sent_by),
            "app {app}, source {source}"
        );
    }
}

#[tokio::test]
async fn a_reply_keeps_its_source_address_across_families() {
    let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
    let v6: SocketAddr = "[::1]:443".parse().unwrap();
    let mapped: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
    for (app, source, expected) in [
        (SocketAddress::local_ipv6(5000), v4, mapped),
        (SocketAddress::local_ipv4(5000), v6, v6),
        (SocketAddress::local_ipv6(5000), mapped, mapped),
    ] {
        let (flow, _incoming, written, _demands) = flow();
        UdpFlowSocket::with_app(flow, app)
            .create_sender()
            .send(SendDatagram::new(app, b"reply").with_source_addr(source))
            .await
            .unwrap();
        assert_eq!(written.lock()[0].peer, Some(expected));
    }
}

#[tokio::test]
async fn the_public_sender_validates_reply_and_app_zones_independently() {
    let app: SocketAddress = "[fe80::a%3]:5000".parse().unwrap();
    let egress_peer: SocketAddress = "[fe80::b%4]:443".parse().unwrap();
    let (flow, _incoming, written, _demands) = flow();
    let mut sender = UdpFlowSocket::with_app(flow, app).create_sender();
    sender
        .send(SendDatagram::new(app, b"reply").with_source_addr(egress_peer.into_std()))
        .await
        .unwrap();
    for wrong in ["[fe80::a]:5000", "[fe80::a%4]:5000"] {
        let wrong: SocketAddress = wrong.parse().unwrap();
        let error = sender
            .send(SendDatagram::new(wrong, b"wrong link").with_source_addr(egress_peer.into_std()))
            .await
            .unwrap_err();
        assert!(matches!(error, DatagramError::ForeignDestination(address) if address == wrong));
    }
    let written = written.lock();
    assert_eq!(written.len(), 1);
    assert!(written.iter().all(
        |datagram| datagram.peer == Some(egress_peer.into_std()) && datagram.payload == "reply"
    ));
}

#[tokio::test]
async fn the_flow_socket_uses_its_initial_bound_interface() {
    let (flow, incoming, _, _) = flow();
    let flow_meta =
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp).with_is_bound(true);
    flow.extensions()
        .insert(flow_meta.clone().with_local_interface_index(3));
    let mut socket = UdpFlowSocket::new(flow);
    socket
        .extensions()
        .insert(flow_meta.with_local_interface_index(4));
    let destination: SocketAddr = "[fe80::1]:5353".parse().unwrap();
    incoming
        .send(Datagram::new(Bytes::from_static(b"query"), destination))
        .await
        .unwrap();

    let mut buffer = [0; 16];
    let metadata = socket.recv(&mut buffer).await.unwrap();
    assert_eq!(metadata.interface_index, Some(3));
    assert_eq!(
        metadata.local,
        SocketAddress::from_std(destination).with_interface_zone(3)
    );
}

#[tokio::test]
async fn a_bound_flow_accepts_a_reply_to_its_unzoned_link_local_app() {
    let (flow, _incoming, written, _demands) = flow();
    flow.extensions().insert(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp)
            .with_is_bound(true)
            .with_local_interface_index(3),
    );
    let app: SocketAddress = "[fe80::a%3]:5000".parse().unwrap();
    let unzoned: SocketAddress = "[fe80::a]:5000".parse().unwrap();
    let source: SocketAddr = "[fe80::b%3]:443".parse().unwrap();
    let mut sender = UdpFlowSocket::with_app(flow, app).create_sender();
    sender
        .send(SendDatagram::new(unzoned, b"reply").with_source_addr(source))
        .await
        .unwrap();
    assert_eq!(written.lock()[0].peer, Some(source));
    let other_link: SocketAddress = "[fe80::a%4]:5000".parse().unwrap();
    let error = sender
        .send(SendDatagram::new(other_link, b"wrong link").with_source_addr(source))
        .await
        .unwrap_err();
    assert!(matches!(error, DatagramError::ForeignDestination(_)));
}

#[tokio::test]
async fn a_multicast_zone_does_not_replace_the_app_interface() {
    let (flow, incoming, _, _) = flow();
    let app = "[fe80::a%3]:5000".parse().unwrap();
    let mut socket = UdpFlowSocket::with_app(flow, app);
    let destination: SocketAddr = "[ff05::123%7]:5353".parse().unwrap();
    incoming
        .send(Datagram::new(Bytes::from_static(b"query"), destination))
        .await
        .unwrap();

    let mut buffer = [0; 16];
    let metadata = socket.recv(&mut buffer).await.unwrap();
    assert!(!metadata.truncated);
    assert_eq!(&buffer[..metadata.len], b"query");
    assert_eq!(metadata.interface_index, None);
    assert_eq!(metadata.peer, app);
    assert_eq!(metadata.local, SocketAddress::from(destination));
    assert_eq!(metadata.original_destination, Some(destination.into()));
}

#[tokio::test]
async fn a_demuxed_reply_preserves_the_multicast_sources_own_zone_and_flow() {
    let (flow, incoming, written, _) = flow();
    let app = "[fe80::a%3]:5000".parse().unwrap();
    let mut associations = demux(UdpFlowSocket::with_app(flow, app));
    let mut source: SocketAddrV6 = "[ff05::123%7]:5353".parse().unwrap();
    source.set_flowinfo(123);
    incoming
        .send(Datagram::new(Bytes::from_static(b"query"), source.into()))
        .await
        .unwrap();

    let association = timeout(LIMIT, associations.recv()).await.unwrap().unwrap();
    association
        .create_sender()
        .send(SendDatagram::new(app, b"reply"))
        .await
        .unwrap();
    assert_eq!(written.lock()[0].peer, Some(source.into()));
}

/// Keep the native destination zone separate from the reported packet interface.
#[tokio::test]
async fn a_link_local_zone_survives_the_round_trip() {
    timeout(LIMIT, async {
        let (flow, incoming, written, _demands) = flow();
        let mut socket = UdpFlowSocket::with_app(flow, "[fe80::10]:5353".parse().unwrap());
        let app = socket.peer_addr().unwrap();
        let scoped: SocketAddr = "[fe80::1%4]:5353".parse().unwrap();
        let multicast: SocketAddr = "[ff02::fb%7]:5353".parse().unwrap();
        for destination in [scoped, multicast] {
            incoming
                .send(Datagram::new(Bytes::from_static(b"query"), destination))
                .await
                .unwrap();
            let mut buffer = [0; 64];
            let metadata = socket.recv(&mut buffer).await.unwrap();
            assert_eq!(metadata.interface_index, None, "{destination}");
            assert_eq!(metadata.local, SocketAddress::from(destination));
        }

        let mut sender = socket.create_sender();
        // (source, interface the reply names, sent by)
        let replies: [(&str, Option<u32>, SocketAddr); 3] = [
            ("fe80::1", Some(4), "[fe80::1%4]:5353".parse().unwrap()),
            ("fe80::99", Some(7), "[fe80::99%7]:5353".parse().unwrap()),
            // A global source has no zone, whatever the reply names.
            (
                "2001:db8::1",
                Some(4),
                "[2001:db8::1]:5353".parse().unwrap(),
            ),
        ];
        for (source, interface, _) in replies {
            sender
                .send(
                    SendDatagram::new(app, b"answer")
                        .with_source_ip(source.parse::<IpAddr>().unwrap())
                        .with_source_port(5353)
                        .maybe_with_source_interface(interface),
                )
                .await
                .unwrap();
        }
        let error = sender
            .send(
                SendDatagram::new(app, b"missing zone")
                    .with_source_addr("[fe80::1]:5353".parse().unwrap()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(error, DatagramError::Io(error) if error.kind() == io::ErrorKind::InvalidInput)
        );

        let sent_by: Vec<_> = written
            .lock()
            .iter()
            .map(|datagram| datagram.peer)
            .collect();
        let expected: Vec<_> = replies
            .iter()
            .map(|(_, _, sent_by)| Some(*sent_by))
            .collect();
        assert_eq!(sent_by, expected);
    })
    .await
    .unwrap();
}

/// A reply must name the destination it comes from, and go to the app only.
#[tokio::test]
async fn a_reply_names_its_source_and_goes_to_the_app() {
    timeout(LIMIT, async {
        let (flow, _incoming, written, _demands) = flow();
        let socket = UdpFlowSocket::new(flow);
        let app = socket.peer_addr().unwrap();
        let mut sender = socket.create_sender();
        assert!(matches!(
            sender.send(SendDatagram::new(app, b"anonymous")).await,
            Err(DatagramError::Io(_))
        ));
        let elsewhere = SocketAddress::from(destination(9, 9));
        assert!(matches!(
            sender
                .send(
                    SendDatagram::new(elsewhere, b"stray")
                        .with_source_ip(destination(1, 443).ip())
                        .with_source_port(443)
                )
                .await,
            Err(DatagramError::ForeignDestination(_))
        ));
        assert!(written.lock().is_empty());
    })
    .await
    .unwrap();
}

/// Each receive asks the kernel for one read, however often it is polled while waiting.
#[tokio::test]
async fn each_receive_asks_for_one_read() {
    timeout(LIMIT, async {
        let (flow, incoming, _written, demands) = flow();
        let mut socket = UdpFlowSocket::new(flow);
        let mut buffer = [0; 64];
        for _ in 0..3 {
            timeout(Duration::from_millis(10), socket.recv(&mut buffer))
                .await
                .unwrap_err();
        }
        assert_eq!(demands.load(Ordering::SeqCst), 1);
        incoming
            .send(Datagram::new(
                Bytes::from_static(b"one"),
                destination(1, 443),
            ))
            .await
            .unwrap();
        socket.recv(&mut buffer).await.unwrap();
        timeout(Duration::from_millis(10), socket.recv(&mut buffer))
            .await
            .unwrap_err();
        assert_eq!(demands.load(Ordering::SeqCst), 2);
    })
    .await
    .unwrap();
}

#[test]
fn link_local_and_non_global_multicast_sources_use_interface_zones() {
    for address in [
        "fe80::1", "febf::1", "ff01::1", "ff11::1", "ff02::fb", "ff12::fb", "ff32::1", "ff05::1",
    ] {
        let address = SocketAddress::new(address.parse().unwrap(), 0);
        assert!(address.is_scope_dependent(), "{address}");
    }
    for address in ["fe7f::1", "fec0::1", "ff0e::1", "2001:db8::1", "::1"] {
        let address = SocketAddress::new(address.parse().unwrap(), 0);
        assert!(!address.is_scope_dependent(), "{address}");
    }
}

/// Independent NE flows can feed one transport socket. A reply keeps its original server
/// identity and returns through the chosen flow; ending the old flow leaves the new one live.
#[tokio::test]
async fn grouped_ne_flows_preserve_reply_identity_after_the_old_flow_closes() {
    timeout(LIMIT, async {
        let destination: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let local = SocketAddress::from(destination);
        let (mut grouped, group) = rama_udp::DatagramSocketGroup::new(
            local,
            rama_udp::DatagramSocketGroupConfig {
                max_paths: rama_utils::macros::nonzero!(2),
                capabilities: rama_udp::DatagramCapabilities::portable(),
            },
        );
        let (first, input_a, written_a, _) = flow();
        let (second, input_b, written_b, _) = flow();
        let app_a = "127.0.0.1:32001".parse().unwrap();
        let app_b = "[::1]:32002".parse().unwrap();
        let mut associations_a = demux(UdpFlowSocket::with_app(first, app_a));
        let mut associations_b = demux(UdpFlowSocket::with_app(second, app_b));
        input_a
            .send(Datagram::new(Bytes::from_static(b"old-path"), destination))
            .await
            .unwrap();
        let attachment_a = group.attach(associations_a.recv().await.unwrap()).unwrap();
        let pump_a = tokio::spawn(attachment_a.run());
        let mut buffer = [0; 2048];
        assert_eq!(grouped.recv(&mut buffer).await.unwrap().peer, app_a);
        input_b
            .send(Datagram::new(Bytes::from_static(b"new-path"), destination))
            .await
            .unwrap();
        let attachment_b = group.attach(associations_b.recv().await.unwrap()).unwrap();
        let pump_b = tokio::spawn(attachment_b.run());
        assert_eq!(grouped.recv(&mut buffer).await.unwrap().peer, app_b);
        let mut sender = grouped.create_sender();
        sender
            .send(SendDatagram::new(app_a, b"old-reply"))
            .await
            .unwrap();
        sender
            .send(SendDatagram::new(app_b, b"new-reply"))
            .await
            .unwrap();
        assert_eq!(written_a.lock()[0].peer, Some(destination));
        assert_eq!(written_b.lock()[0].peer, Some(mapped));
        assert_eq!(written_a.lock()[0].payload, b"old-reply"[..]);
        assert_eq!(written_b.lock()[0].payload, b"new-reply"[..]);
        drop(input_a);
        // The group consumes transports directly: polling it observes the old flow closing.
        // No background receive pump owns a second payload buffer or competes for reads.
        tokio::select! {
            result = pump_a => { result.unwrap().unwrap_err(); }
            result = grouped.recv(&mut buffer) => panic!("no live path sent data: {result:?}"),
        }
        assert_eq!(group.path_count(), 1);
        input_b
            .send(Datagram::new(
                Bytes::from_static(b"still-live"),
                destination,
            ))
            .await
            .unwrap();
        let metadata = grouped.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"still-live");
        sender
            .send(SendDatagram::new(app_b, b"still-replies"))
            .await
            .unwrap();
        assert_eq!(written_b.lock()[1].peer, Some(mapped));
        assert_eq!(written_b.lock()[1].payload, b"still-replies"[..]);
        assert_eq!(written_a.lock().len(), 1);
        drop(grouped);
        pump_b.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

#[test]
fn the_socket_and_flow_metadata_agree_on_encoded_app_addresses() {
    let (flow, _, _, _) = flow();
    let endpoint = HostWithPort::new(Host::try_from("%31%32%37.0.0.1").unwrap(), 5000);
    flow.extensions().insert(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp)
            .with_local_endpoint(endpoint),
    );
    let socket = UdpFlowSocket::new(flow);
    assert_eq!(socket.peer_addr().unwrap(), SocketAddress::local_ipv4(5000));
}
