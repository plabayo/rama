//! A CONNECT-UDP tunnel through a forward relay that speaks another HTTP version to the proxy.
use super::*;
use rama::{
    http::{
        header::HOST,
        layer::{
            remove_header::RemoveRequestHeaderLayer, rewrite_uri::RewriteUriLayer,
            upgrade::mitm::HttpUpgradeMitmRelayLayer, version_adapter::ResponseVersionAdapter,
        },
    },
    net::uri::{Uri, UriMatchReplaceOrigin},
    proxy::masque::connect_udp::mitm::ConnectUdpRelayRequestMatcher,
};

async fn cross_version_relay(proxy: SocketAddress, egress: Carrier) -> (SocketAddress, Tasks) {
    let scope = WeakScope::detached();
    let tls = TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable);

    // RequestVersionAdapater is part of the EasyHttpWebClient we build here
    let web = EasyHttpWebClient::connector_builder(scope.clone())
        .with_default_transport_connector()
        .with_quic_transport_config(masque_quic_transport())
        .with_default_dns_connector()
        .without_proxy_support()
        .with_tls_support_using_boringssl(tls)
        .with_quic_tls_provider(QuicTls::Boring.client())
        .with_default_http_connector()
        .with_default_connection_pool()
        .without_alt_svc()
        .build_client();

    // And ResponseVersionAdapter is part of the custom relay we build here
    let relay = HttpUpgradeMitmRelayLayer::new(
        scope.clone(),
        ConnectUdpRelayRequestMatcher::default_with_scope(scope.clone()),
    )
    .into_layer(ResponseVersionAdapter::new(web));

    let base: Uri = format!("https://{proxy}").parse().unwrap();
    let relay = Arc::new(
        (
            ErrorHandlerLayer::new(),
            RemoveRequestHeaderLayer::exact(HOST),
            RewriteUriLayer::new(UriMatchReplaceOrigin::new(
                base.scheme().unwrap().clone(),
                base.host_with_opt_port().unwrap(),
            )),
            // So RequestVersionAdapater use the egress version we configure
            AddInputExtensionLayer::new(TargetHttpVersion(egress.version())),
        )
            .into_layer(relay),
    );

    let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
    let tls = TlsServerConfig::new()
        .with_server_auth(auth.clone())
        .with_alpn(
            [ApplicationProtocol::HTTP_2, ApplicationProtocol::HTTP_11]
                .into_iter()
                .collect(),
        );
    let mut http = HttpServer::auto(scope.clone());
    http.h2_mut().set_enable_connect_protocol();
    let tcp = TlsAcceptorLayer::new(tls).into_layer(http.service(relay.clone()));

    let mut h3 = HttpServer::new_http3(scope.clone());
    h3.http3_mut().extended_connect = true;
    let mut transport = masque_quic_transport();
    h3.http3().configure_transport(&mut transport).unwrap();
    let tls = TlsServerConfig::new()
        .with_server_auth(auth)
        .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let mut config = QuicTls::Boring.server_config(&tls);
    config.set_transport_config(Arc::new(transport));

    let (listener, endpoint) = loop {
        let listener = TcpListener::bind_address("127.0.0.1:0", scope.clone())
            .await
            .unwrap();
        let address = SocketAddress::from(listener.local_addr().unwrap());
        match Endpoint::build(scope.clone())
            .with_server_config(config.clone())
            .bind_address(address)
            .await
        {
            Ok(endpoint) => break (listener, endpoint),
            Err(DatagramError::Io(error))
                if matches!(
                    error.kind(),
                    ErrorKind::AddrInUse | ErrorKind::PermissionDenied
                ) => {}
            Err(error) => panic!("{error}"),
        }
    };
    let address = SocketAddress::from(listener.local_addr().unwrap());
    let tcp_task = tokio::spawn(async move { listener.serve(tcp).await });
    let quic_task = tokio::spawn(endpoint.clone().serve(scope, h3.service(relay)));
    (
        address,
        Tasks::new(vec![tcp_task, quic_task], Some(endpoint)),
    )
}

#[tokio::test]
async fn connect_udp_relays_across_http_versions() {
    timeout(DEADLINE, async {
        let (target, _echo) = udp_echo().await;
        let large: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        for (ingress, egress) in [
            (Carrier::Http1, Carrier::Http2),
            (Carrier::Http1, Carrier::Http3Datagram),
            (Carrier::Http1, Carrier::Http3Capsule),
            (Carrier::Http2, Carrier::Http1),
            (Carrier::Http2, Carrier::Http3Datagram),
            (Carrier::Http2, Carrier::Http3Capsule),
            (Carrier::Http3Datagram, Carrier::Http1),
            (Carrier::Http3Datagram, Carrier::Http2),
        ] {
            let case = format!("{ingress:?} -> {egress:?}");
            let (proxy, proxy_tasks) = masque_proxy(
                None,
                DestinationScopePolicy::allow_private(),
                egress != Carrier::Http3Capsule,
            )
            .await;
            let (relay, _relay_tasks) = cross_version_relay(proxy, egress).await;
            let address = proxy_address(
                "https:///.well-known/masque/udp/{target_host}/{target_port}/",
                relay,
            );

            let mut socket =
                open_tunnel(WeakScope::detached(), &address, target, ingress.version())
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error:?}"));
            assert_carrier(&socket, ingress).await;
            echo(&mut socket, b"across versions").await;
            echo(&mut socket, &large).await;

            let stats = proxy_tasks.proxy.as_ref().unwrap();
            assert_eq!(stats.opened(), 1, "{case}: one tunnel at the proxy");
            let tcp = proxy_tasks.tcp_connections.load(Ordering::SeqCst);
            if egress.version() == Version::HTTP_3 {
                assert_eq!(tcp, 0, "{case}: the relay reached the proxy over QUIC");
            } else {
                assert!(tcp > 0, "{case}: the relay reached the proxy over TCP");
            }
        }
    })
    .await
    .expect("cross-version CONNECT-UDP deadline");
}
