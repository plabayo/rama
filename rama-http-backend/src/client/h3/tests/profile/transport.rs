use super::*;
use rama_net::{
    ip::{
        IpFamily, TrafficClass,
        io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair},
        profile::{Header, IpProfile},
    },
    transport::{TransportProtocol, replay::Mode},
};
use rama_quic::client::QuicEndpointConnector;
use rama_quic_proto::profile::{ConnectionIdProfile, TransportLimits};
use rama_ua::profile::{
    capture::transport::{Opening, Provenance, Sender, TransportCapture, TransportKey},
    replay::connection::transport::{Applied, ConnectError, UdpConnector, WithTransport},
    selection::{
        database::transport::{Error as TransportError, Selection},
        variants::ConnectionSelection,
    },
};
use rama_udp::userspace::Stack;
use tokio::{
    sync::mpsc::{self, error::TryRecvError},
    time::timeout,
};

#[tokio::test]
async fn correlated_udp_tls_quic_and_http3() {
    timeout(Duration::from_secs(15), Box::pin(exchange()))
        .await
        .unwrap();
}

async fn exchange() {
    // Fix the CID length and disable random GREASE so the peer can compare
    // ordered parameter bytes across two independent QUIC handshakes.
    let profile = QuicProfile::standard()
        .with_connection_ids(
            ConnectionIdProfile::standard()
                .try_with_local_len(0)
                .unwrap(),
        )
        .with_transport_parameters(
            TransportParameterProfile::standard()
                .try_with_grease(GreaseParameter::None)
                .unwrap(),
        )
        .with_grease_quic_bit(false)
        .try_with_limits(TransportLimits {
            max_udp_payload_size: 1400,
            ..TransportLimits::standard()
        })
        .unwrap();

    let mut fixture = fixture_with_connections(profile, 1).await;
    fixture.capture.ciphers.reverse();
    let row = TransportCapture {
        key: TransportKey {
            os: "Linux".into(),
            release: "test".into(),
            build: "test".into(),
            sender: Sender::Client,
            family: IpFamily::V4,
            protocol: TransportProtocol::Udp,
            scenario: "h3".into(),
            path_class: "direct".into(),
            provenance: Provenance::Synthetic,
        },
        name: "test-h3".into(),
        ip: IpProfile {
            header: Header::V4 {
                dont_fragment: true,
                generate_id: true,
            },
            hop_limit: 47,
            traffic_class: TrafficClass::from_bits(0xb8),
        },
        trace: None,
        opening: Opening::Udp {
            checksum: true,
            apc: true,
            mds: Some(1400),
        },
    };
    let (context, draw) = selection::selected_transport(
        "native-h3",
        &fixture.capture,
        Some(&fixture.parameters),
        None,
        Some(&row),
    );
    let input = fixture.target();
    context.clone().publish(input.extensions());
    let link = || linked_pair(64.try_into().unwrap(), 1500.try_into().unwrap());
    let (left, mut outbound) = link();
    let (mut inbound, right) = link();
    let mut to_client = outbound.create_sender().unwrap();
    let mut to_server = inbound.create_sender().unwrap();
    let (sent, mut packets) = mpsc::channel(64);
    let forward = spawn(async move {
        let mut buf = [0; 1500];

        while let Ok(meta) = outbound.recv(&mut buf).await {
            let packet = &buf[..meta.len];
            sent.try_send(packet.to_vec()).unwrap();
            to_server.send(packet).await.unwrap();
        }
    });
    let reverse = spawn(async move {
        let mut buf = [0; 1500];
        while let Ok(meta) = inbound.recv(&mut buf).await {
            to_client.send(&buf[..meta.len]).await.unwrap();
        }
    });
    let (client, cd) = Stack::new(left, Default::default()).unwrap();
    let (peer, sd) = Stack::new(right, Default::default()).unwrap();
    let cd = spawn(cd.run());
    let sd = spawn(sd.run());
    let identity = ServerAuthData::new_self_signed_leaf(LeafCertRequest::default()).unwrap();
    let server_tls = TlsServerConfig::new()
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect())
        .with_server_auth(identity.clone());
    let mut config = ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap();
    config.set_capture(CaptureLimits::default());

    let socket = peer.bind(([127, 0, 0, 1], fixture.port).into()).unwrap();
    let server = Endpoint::build(WeakScope::detached())
        .with_server_config(config)
        .with_datagram_socket(socket)
        .unwrap();
    let accept = server.clone();
    let task = spawn(async move {
        let mut incoming = accept.accept().await.unwrap();
        let hello = incoming.client_hello().await.unwrap();
        let capture = TlsCapture::capture(
            ProfileCaptureCompleteness::Complete,
            TlsCaptureTransport::Quic,
            &hello,
            TlsCaptureLimits::default(),
        )
        .unwrap();
        let raw = transport_parameters_from_hello(&hello, &CaptureLimits::default()).unwrap();
        let parameters = OrderedProtocolCapture::capture(
            ProfileCaptureCompleteness::Complete,
            OrderNamespace::QuicParameter,
            raw.iter()
                .map(|parameter| (u64::from(parameter.id), parameter.value.as_slice())),
            OrderCaptureLimits::default(),
        )
        .unwrap();
        let connection = incoming.accept().unwrap().await.unwrap();

        let (mut http, driver) =
            h3_server::handshake(connection.clone(), Config::default()).unwrap();
        spawn(driver.run());
        let (request, response) = http.accept().await.unwrap().resolve().await.unwrap();
        assert!(
            request
                .uri()
                .path()
                .is_some_and(|path| path == "/profile-template")
        );
        assert_eq!(request.headers()["user-agent"], "Fixture/1.0 (Linux)");
        let settings = http.peer_settings().await.unwrap();
        let [setting, second] = settings.entries() else {
            panic!("unexpected settings {settings:?}")
        };
        assert_eq!((setting.id.value(), setting.value), (6, 64000));
        assert_eq!((second.id.value(), second.value), (1, 0));
        response
            .send_response(Response::new(Body::empty()))
            .await
            .unwrap();

        (capture, parameters, connection)
    });
    let tls = TlsClientConfig::new()
        .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
        .unwrap();

    let provider = fixture.connector.tls_provider().clone();
    let inner = ConnectionProfileCompiler::new(tls.clone(), provider.clone());
    let local = ([127, 0, 0, 2], 0).into();
    let udp = UdpConnector::new(client.clone(), local, 1500).with_options_supported(true);
    let selected = Selection::from_connection(&context.selected, &draw).unwrap();
    let explicit = Extensions::new();
    selected.clone().publish(&explicit).unwrap();
    for invalid in [
        udp.clone().with_options_supported(false),
        UdpConnector::new(client, local, 1200)
            .with_options_supported(true)
            .with_mode(Mode::BestEffort),
    ] {
        assert!(matches!(
            invalid.bind_quic(&explicit, Sender::Client),
            Err(ConnectError::Profile(TransportError::Policy(_)))
        ));
    }
    assert!(matches!(packets.try_recv(), Err(TryRecvError::Empty)));
    let caller = Extensions::new();
    caller.extend(input.extensions());
    let connector = Http3Connector::builder(WeakScope::detached())
        .with_endpoints(QuicEndpointConnector::new(udp, WeakScope::detached()))
        .with_tls_provider(provider)
        .with_tls_config(tls)
        .build_lazy()
        .unwrap();
    let transport = ProfileEmulateHttpConnectModifier::new(connector)
        .with_connection_compiler(WithTransport {
            inner,
            transport: row.key.clone(),
        })
        .serve(input)
        .await
        .unwrap()
        .conn;
    let applied = transport
        .connection
        .extensions()
        .get_ref::<Applied>()
        .unwrap();
    assert_eq!(applied.selection.variant(), &row);
    assert!(applied.report.differences.is_empty());
    let reuse = transport
        .connection
        .extensions()
        .get_ref::<ConnectionReuse>()
        .unwrap();
    assert!(reuse.matches(&caller));
    selected
        .override_udp(|policy| policy.ip.hop_limit += 1)
        .unwrap()
        .publish(&caller)
        .unwrap();
    assert!(!reuse.matches(&caller));
    let selection = transport
        .connection
        .extensions()
        .get_ref::<ConnectionSelection>()
        .unwrap();
    let headers = Default::default();
    let request = context
        .selected
        .request(
            selection,
            context.selected.flow(),
            &headers,
            context.seed,
            context.request_key,
        )
        .unwrap();
    let replay = request.replay_request(&headers).unwrap();
    request_with_headers(transport, replay.headers.unwrap()).await;
    let (capture, parameters, _) = task.await.unwrap();
    assert_eq!(capture, fixture.capture);
    assert_eq!(
        parameters
            .canonical(OrderCaptureLimits::default())
            .unwrap()
            .bytes,
        fixture
            .parameters
            .canonical(OrderCaptureLimits::default())
            .unwrap()
            .bytes
    );
    let mut count = 0;
    while let Ok(bytes) = packets.try_recv() {
        count += 1;
        assert_eq!(
            (bytes[0], bytes[1], bytes[8], bytes[9]),
            (0x45, 0xb8, 47, 17)
        );
        assert_ne!(&bytes[4..6], &[0, 0]);
        assert_eq!(&bytes[6..8], &[0x40, 0]);
        assert_ne!(&bytes[26..28], &[0, 0]);
        let length = usize::from(u16::from_be_bytes([bytes[24], bytes[25]]));
        if count == 1 {
            assert!(length >= 1208);
        }
        let start = 20 + length.next_multiple_of(2) + 2;
        assert_eq!(&bytes[start..start + 2], &[2, 6]);
        assert_eq!(&bytes[start + 6..], &[4, 4, 5, 120, 0]);
    }
    assert!(
        count >= 3,
        "expected Initial, handshake and application traffic"
    );
    for task in [forward, reverse] {
        task.abort();
    }
    cd.abort();
    sd.abort();
}
