use rama_core::extensions::{Egress, Extensions};
use rama_net::client::ConnectorTarget;
use rama_tls::client::TlsServerAuthentication;

use super::*;

#[tokio::test(start_paused = true)]
async fn connector_egress_binds_the_relay_to_the_verified_host_and_target_port() {
    use rama_net::{address::HostWithPort, client::ConnectRequest};
    use rama_quic::{
        client::{QuicConnector, SharedQuicEndpoint},
        tls::default_tls_provider,
    };
    use rama_tls::client::ServerVerifyMode;

    let providers = [
        default_tls_provider().unwrap(),
        #[cfg(feature = "boring")]
        Arc::new(rama_quic::tls::BoringTlsProvider::new()),
    ];
    for provider in providers {
        for verified in [true, false] {
            timeout(LIMIT, async {
                let (_browser_endpoint, _ingress_endpoint, browser, ingress) = hop().await;
                let identity =
                    ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
                let alpn = || [b"h3".as_slice().into()].into_iter().collect();
                let server_tls = TlsServerConfig::new()
                    .with_alpn(alpn())
                    .with_server_auth(identity.clone());
                let mut client_tls = TlsClientConfig::new()
                    .with_alpn(alpn())
                    .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
                    .unwrap();
                if !verified {
                    client_tls = client_tls.with_server_verify(ServerVerifyMode::Disable);
                }
                let origin_addr = SocketAddress::local_ipv4(8443);
                let (server_socket, client_socket) = MemoryDatagramSocket::pair(
                    origin_addr,
                    SocketAddress::local_ipv4(444),
                    NonZeroUsize::new(8).unwrap(),
                );
                let origin_endpoint = Endpoint::build(WeakScope::detached())
                    .with_server_config(
                        ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default())
                            .unwrap(),
                    )
                    .with_datagram_socket(server_socket)
                    .unwrap();
                let egress_endpoint = Endpoint::build(WeakScope::detached())
                    .with_datagram_socket(client_socket)
                    .unwrap();
                let connector = QuicConnector::new(
                    SharedQuicEndpoint::supplied(egress_endpoint, WeakScope::detached()),
                    client_tls,
                    provider.clone(),
                );
                let input = ConnectRequest::new("localhost:8443".parse::<HostWithPort>().unwrap());
                let target = ConnectorTarget::Authority(origin_addr.into());
                input.extensions().insert(target.clone());
                let (established, origin) = tokio::join!(connector.serve(input), async {
                    origin_endpoint.accept().await.unwrap().await.unwrap()
                });
                let established = established.unwrap();
                let request_target = established
                    .input
                    .extensions()
                    .self_get_arc::<ConnectorTarget>()
                    .unwrap();
                let egress = established.conn;
                let bound_target = egress
                    .extensions()
                    .self_get_arc::<ConnectorTarget>()
                    .unwrap();
                assert_eq!(*bound_target, target);
                assert!(Arc::ptr_eq(&bound_target, &request_target));

                let relay = Http3MitmRelay::new(WeakScope::detached())
                    .with_egress_bound_authority(true, false)
                    .with_ingress_config(ordinary_config())
                    .with_egress_config(ordinary_config());
                if !verified {
                    let error = relay
                        .serve(Bridge::quic(ingress, egress))
                        .await
                        .unwrap_err();
                    assert!(
                        error.to_string().contains("authenticated server identity"),
                        "{error}"
                    );
                    assert!(matches!(
                        origin.accept_uni().await,
                        Err(ConnectionError::ApplicationClosed(_))
                    ));
                    return;
                }
                let relay = spawn(async move { relay.serve(Bridge::quic(ingress, egress)).await });
                let (mut origin, origin_driver) =
                    server::handshake(origin, ordinary_config()).unwrap();
                let origin_driver = spawn(origin_driver.run());
                let (mut browser, browser_driver) =
                    client::handshake::<Body, _>(browser, ordinary_config(), WeakScope::detached())
                        .unwrap();
                let browser_driver = spawn(browser_driver.run());
                let requests = async {
                    for (uri, status) in [
                        ("https://localhost/", StatusCode::MISDIRECTED_REQUEST),
                        (
                            "https://other.example:8443/",
                            StatusCode::MISDIRECTED_REQUEST,
                        ),
                        ("https://localhost:8443/", StatusCode::OK),
                    ] {
                        let request = Request::builder()
                            .version(Version::HTTP_3)
                            .uri(uri)
                            .body(Body::empty())
                            .unwrap();
                        let response = browser.send_request(request).await.unwrap();
                        assert_eq!(response.status(), status, "{uri}");
                        response.into_body().collect().await.unwrap();
                    }
                };
                tokio::join!(requests, async {
                    let (request, response) =
                        origin.accept().await.unwrap().resolve().await.unwrap();
                    assert_eq!(request.uri().port().as_u16(), Some(8443));
                    response
                        .send_response(Response::new(Body::empty()))
                        .await
                        .unwrap();
                });
                browser_driver.abort();
                origin_driver.abort();
                relay.abort();
            })
            .await
            .unwrap();
        }
    }
}

#[tokio::test(start_paused = true)]
async fn egress_authority_fails_before_settings_without_own_verified_identity_and_port() {
    timeout(LIMIT, async {
        for case in [
            "missing",
            "inherited",
            "unverified",
            "zero-port",
            "missing-port",
        ] {
            let (_browser_endpoint, _ingress_endpoint, browser, ingress) = hop().await;
            let (_egress_endpoint, _origin_endpoint, egress, origin) = hop().await;
            let identity = || TlsServerAuthentication(Some("localhost".parse().unwrap()));
            let target = || ConnectorTarget::Authority("endpoint.invalid:443".parse().unwrap());
            match case {
                "inherited" => {
                    let inherited = Extensions::new();
                    inherited.insert(identity());
                    inherited.insert(target());
                    egress.extensions().insert(Egress(inherited));
                }
                "unverified" => {
                    egress.extensions().insert(TlsServerAuthentication(None));
                    egress.extensions().insert(target());
                }
                "zero-port" => {
                    egress.extensions().insert(identity());
                    egress
                        .extensions()
                        .insert(ConnectorTarget::Authority("localhost:0".parse().unwrap()));
                }
                "missing-port" => {
                    egress.extensions().insert(identity());
                }
                _ => {}
            }
            let error = Http3MitmRelay::new(WeakScope::detached())
                .with_egress_bound_authority(true, false)
                .serve(Bridge::quic(ingress, egress))
                .await
                .unwrap_err();
            let missing_port = matches!(case, "zero-port" | "missing-port");
            assert!(
                error.to_string().contains(if missing_port {
                    "logical target port"
                } else {
                    "authenticated server identity"
                }),
                "{case}: {error}"
            );
            for connection in [browser, origin] {
                assert!(
                    matches!(
                        connection.accept_uni().await,
                        Err(ConnectionError::ApplicationClosed(_))
                    ),
                    "{case}"
                );
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn explicit_host_binding_can_replace_egress_binding() {
    let relay = Http3MitmRelay::new(WeakScope::detached())
        .with_egress_bound_authority(true, false)
        .with_bound_authority(BoundAuthority::https_host(
            "localhost".parse().unwrap(),
            true,
        ));
    assert!(matches!(
        relay.authority,
        Some(AuthorityBinding::Explicit(_))
    ));
    relay
        .authority
        .unwrap()
        .resolve(&Extensions::new())
        .unwrap();
}
