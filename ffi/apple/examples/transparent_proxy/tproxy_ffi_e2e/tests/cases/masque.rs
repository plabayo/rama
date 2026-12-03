//! A client's own MASQUE session crosses the FFI transparent proxy on every carrier.
use crate::shared::{
    clients::UdpFfiSession,
    env::{AbortOnDrop, setup_env},
    ffi::{engine_with_udp_quic_ports, mitm_ca_pem},
    ingress::spawn_ingress_listener,
    servers::spawn_udp_echo,
};
use rama::{
    Layer as _, Service, ServiceInput,
    crypto::pki_types::{CertificateDer, pem::PemObject as _},
    extensions::ExtensionsRef as _,
    graceful::{Scope, WeakScope},
    http::{
        Body, Request, Version,
        body::util::BodyExt as _,
        client::{http_connect, masque_quic_transport},
        conn::TargetHttpVersion,
        core::h3::{client, connection::Config},
        datagram::HttpDatagramSession,
        io::upgrade::handle_upgrade,
        layer::error_handling::ErrorHandlerLayer,
        proto::ext::HttpDatagrams,
        server::HttpServer,
    },
    net::{
        address::{Domain, Host, ProxyAddress, ProxyPathTemplate, SocketAddress},
        tls::ApplicationProtocol,
    },
    proxy::masque::connect_udp::{
        ConnectUdpService, ConnectUdpSocket, ConnectUdpTarget, DestinationScopePolicy,
        connect_udp_request, session_config, validate_connect_udp_response,
    },
    quic::{ClientConfig, Endpoint, ServerConfig, tls::TlsOptions},
    tls::{
        boring::{
            client::{TlsConnectorData, tls_connect},
            server::TlsAcceptorLayer,
        },
        client::{ServerVerifyMode, TlsClientConfig},
        server::{ServerAuthData, TlsServerConfig},
    },
    udp::{ConnectedDatagramSender as _, ConnectedDatagrams as _},
};
use serial_test::serial;
use std::{net::SocketAddr, num::NonZeroU16, sync::Arc, time::Duration};
use tokio::time::timeout;

async fn proxy(
    version: Version,
    native: bool,
    path: Option<&ProxyPathTemplate>,
) -> (SocketAddr, AbortOnDrop, Option<Endpoint>) {
    let scope = WeakScope::detached();
    let service = Arc::new(
        ErrorHandlerLayer::new().into_layer(
            ConnectUdpService::try_new(scope.clone(), path)
                .unwrap()
                .with_policy(DestinationScopePolicy::allow_private()),
        ),
    );
    let tls = TlsServerConfig::new()
        .with_server_auth(ServerAuthData::new_generated(Default::default()).unwrap())
        .with_alpn(
            [
                ApplicationProtocol::HTTP_3,
                ApplicationProtocol::HTTP_2,
                ApplicationProtocol::HTTP_11,
            ]
            .into_iter()
            .collect(),
        );
    if version == Version::HTTP_3 {
        let mut h3 = HttpServer::new_http3(scope.clone());
        h3.http3_mut().extended_connect = true;
        if !native {
            h3.http3_mut().datagrams = None;
        }
        let mut transport = masque_quic_transport();
        h3.http3().configure_transport(&mut transport).unwrap();
        let mut config = ServerConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
        config.set_transport_config(Arc::new(transport));
        let endpoint = Endpoint::build(scope.clone())
            .with_server_config(config)
            .bind_address(SocketAddress::local_ipv4(0))
            .await
            .unwrap();
        let address = endpoint.local_addr().unwrap();
        let udp = tokio::spawn(endpoint.clone().serve(scope, h3.service(service)));
        return (address, AbortOnDrop(vec![udp]), Some(endpoint));
    }

    let listener = rama::tcp::server::TcpListener::bind_address("127.0.0.1:0", scope.clone())
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let mut http = HttpServer::auto(scope.clone());
    http.h2_mut().set_enable_connect_protocol();
    let tcp = TlsAcceptorLayer::new(tls).into_layer(http.service(service));
    let tcp = tokio::spawn(async move {
        listener.serve(tcp).await;
    });
    (address, AbortOnDrop(vec![tcp]), None)
}

#[tokio::test]
#[serial]
async fn ffi_contract_own_masque_session_on_every_carrier() {
    timeout(Duration::from_secs(120), async {
        drop(setup_env().await);
        let (origin, origin_task) = super::quic::spawn_h3_origin().await;
        let (echo_port, echo_task) = spawn_udp_echo().await;
        let echo = SocketAddr::new(origin.ip(), echo_port);
        let _origins = AbortOnDrop(vec![origin_task, echo_task]);
        let custom = "/relay?h={target_host}&p={target_port}";
        for (version, native, template) in [
            (Version::HTTP_11, false, None),
            (Version::HTTP_2, false, None),
            (Version::HTTP_3, false, None),
            (Version::HTTP_3, true, None),
            (Version::HTTP_11, false, Some(custom)),
            (Version::HTTP_2, false, Some(custom)),
            (Version::HTTP_3, false, Some(custom)),
            (Version::HTTP_3, true, Some(custom)),
        ] {
            let parser = template.map(|path| ProxyPathTemplate::try_new(path).unwrap());
            let (proxy, _tasks, server) = proxy(version, native, parser.as_ref()).await;
            let address: ProxyAddress = match template {
                Some(path) => format!("h3://localhost:{}{path}", proxy.port()),
                None => format!("h3+udp://localhost:{}", proxy.port()),
            }.parse().unwrap();

            for intercepted in [false, true] {
                let settings = serde_json::json!({ "exclude_domains": if intercepted {vec!["pass.test"]} else {vec!["localhost"]} });
                let engine = tokio::task::spawn_blocking(move || engine_with_udp_quic_ports(&[proxy.port()], settings)).await.unwrap();
                let ingress = spawn_ingress_listener(engine.clone(), proxy).await;
                for inner_name in [Some("localhost"), Some("pass.test"), None, Some("localhost")] {
                    let target_addr = if inner_name.is_some() { origin } else { echo };
                    let tls = if intercepted {
                        TlsClientConfig::new().try_with_server_trust_anchors([
                            CertificateDer::from_pem_slice(mitm_ca_pem().as_bytes()).unwrap()]).unwrap()
                    } else { TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable) };
                    let tls = tls.with_server_name(Domain::tld_localhost());
                    let target = ConnectUdpTarget::new(Host::from(target_addr.ip()), NonZeroU16::new(target_addr.port()).unwrap());
                    let request = connect_udp_request(&address, &target, version).unwrap();
                    request.extensions().insert(HttpDatagrams);
                    request.extensions().insert(TargetHttpVersion(version));
                    let mut outer_endpoint = None;
                    let mut outer_driver = None;
                    let response = if version == Version::HTTP_3 {
                        let endpoint = Endpoint::build(WeakScope::detached()).with_datagram_socket(
                            UdpFfiSession::new(engine.clone(), proxy).into_datagram_socket(proxy)).unwrap();
                        let tls = tls.with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
                        let mut config = ClientConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
                        config.set_transport_config(Arc::new(masque_quic_transport()));
                        let connection = endpoint.connect_with(config, proxy, "localhost").unwrap().await.unwrap();
                        let (mut client, driver) = client::handshake::<Body, _>(connection, Config::default(), WeakScope::detached()).unwrap();
                        outer_driver = Some(tokio::spawn(driver.run()));
                        outer_endpoint = Some(endpoint);
                        client.send_request(request).await.unwrap().map(Body::new)
                    } else {
                        let stream = tokio::net::TcpStream::connect(ingress.local_addr()).await.unwrap();
                        let tls = tls.with_alpn([if version == Version::HTTP_2 { ApplicationProtocol::HTTP_2 } else { ApplicationProtocol::HTTP_11 }].into_iter().collect());
                        let stream = tls_connect(ServiceInput::new(stream), Some(TlsConnectorData::try_from(&tls).unwrap())).await.unwrap();
                        let established = http_connect::<_, _, Body>(stream, request, WeakScope::detached()).await.unwrap();
                        established.conn.serve(established.input).await.unwrap()
                    };
                    validate_connect_udp_response(version, &response).unwrap();
                    let upgraded = handle_upgrade(&response).await.unwrap();
                    let socket = ConnectUdpSocket::from_client_session(&Scope::new(), HttpDatagramSession::with_config(upgraded, session_config()), target, Default::default());
                    if let Some(name) = inner_name {
                        assert_inner_http3(socket, name, intercepted && name == "localhost").await;
                    } else {
                        assert_plain_udp(socket).await;
                    }

                    if let Some(endpoint) = outer_endpoint { endpoint.close(0u32, b"done"); endpoint.shutdown().await; }
                    if let Some(driver) = outer_driver { driver.abort(); }
                }
                ingress.shutdown().await;
                timeout(Duration::from_secs(5), async {
                    while Arc::strong_count(&engine) > 1 { tokio::time::sleep(Duration::from_millis(10)).await; }
                }).await.expect("MASQUE flows release the engine");
                timeout(Duration::from_secs(5), tokio::task::spawn_blocking(move || drop(engine))).await.unwrap().unwrap();
            }
            if let Some(server) = server {
                server.close(0u32, b"done");
                server.shutdown().await;
            }
        }
    }).await.unwrap();
}

async fn assert_plain_udp(mut socket: ConnectUdpSocket) {
    socket
        .payload_sender()
        .send_payload(b"ordinary udp")
        .await
        .unwrap();
    let reply = socket.recv_payload().await.unwrap();
    assert_eq!(reply.as_ref(), b"ORDINARY UDP");
}

async fn assert_inner_http3(socket: ConnectUdpSocket, inner_name: &str, inspected: bool) {
    let inner = Endpoint::build(WeakScope::detached())
        .with_connected_datagrams(socket)
        .unwrap();
    let tls = if inspected {
        TlsClientConfig::new()
            .try_with_server_trust_anchors([CertificateDer::from_pem_slice(
                mitm_ca_pem().as_bytes(),
            )
            .unwrap()])
            .unwrap()
    } else {
        TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable)
    }
    .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
    let config = ClientConfig::try_from_rama_tls(&tls, TlsOptions::default()).unwrap();
    let connection = inner
        .connect_with(config, inner_name)
        .unwrap()
        .await
        .unwrap();
    assert!(
        connection
            .extensions()
            .self_get_ref::<rama::net::stream::SocketInfo>()
            .is_none()
    );
    let (mut client, driver) =
        client::handshake::<Body, _>(connection, Config::default(), WeakScope::detached()).unwrap();
    let driver = tokio::spawn(driver.run());
    let response = client
        .send_request(
            Request::get(format!("https://{inner_name}/"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response
            .headers()
            .get("x-rama-inner-relay")
            .map(|v| v.as_bytes()),
        inspected.then_some(&b"h3"[..]),
        "{inner_name}"
    );
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "origin",
        "{inner_name}"
    );
    drop(client);
    inner.close(0u32, b"done");
    inner.shutdown().await;
    driver.abort();
}
