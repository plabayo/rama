use rama_core::matcher::match_fn;
use rama_http::layer::upgrade::{
    HttpProxyConnectRelayServiceRequestMatcher, mitm::HttpUpgradeMitmRelayLayer,
};
use rama_net::client::ConnectorTarget;
use rama_tls::client::TlsServerAuthentication;

use super::*;

fn connect(target: &str) -> Request {
    Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_3)
        .uri(Uri::parse_authority_form(target).unwrap())
        .body(Body::empty())
        .unwrap()
}

fn get(uri: &str) -> Request {
    Request::builder()
        .version(Version::HTTP_3)
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

fn extended(uri: &str) -> Request {
    let mut request = get(uri);
    *request.method_mut() = Method::CONNECT;
    request.extensions().insert(Protocol::WEBSOCKET);
    request
}

#[tokio::test(start_paused = true)]
async fn bound_proxy_connect_keeps_the_fixed_upstream_and_web_authority() {
    proxy_connect_authority(false).await;
    proxy_connect_authority(true).await;
}

async fn proxy_connect_authority(derive_authority: bool) {
    timeout(LIMIT, async {
        let (browser_endpoint, ingress_endpoint, browser, ingress) = hop().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = hop().await;
        let config = Config {
            extended_connect: true,
            ..ordinary_config()
        };
        let (mut origin, origin_driver) = server::handshake(origin, config.clone()).unwrap();
        let origin_driver = spawn(origin_driver.run());
        let origin_task = spawn(async move {
            for (method, uri, protocol, status) in [
                (Method::CONNECT, "echo.invalid:443", None, StatusCode::OK),
                (
                    Method::CONNECT,
                    "refuse.invalid:443",
                    None,
                    StatusCode::FORBIDDEN,
                ),
                (Method::GET, "https://localhost/", None, StatusCode::OK),
                (
                    Method::CONNECT,
                    "https://localhost/chat",
                    Some(Protocol::WEBSOCKET),
                    StatusCode::FORBIDDEN,
                ),
            ] {
                let (request, response) = origin.accept().await.unwrap().resolve().await.unwrap();
                assert_eq!(request.method(), &method);
                assert_eq!(request.uri().to_string(), uri);
                assert_eq!(
                    request.extensions().get_ref::<Protocol>().cloned(),
                    protocol
                );
                assert_eq!(request.headers()["x-relay"], "checked");
                let upgrade = (method == Method::CONNECT && status.is_success())
                    .then(|| handle_upgrade(&request));
                response
                    .send_response(
                        Response::builder()
                            .status(status)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                if let Some(upgrade) = upgrade {
                    let mut io = upgrade.await.unwrap();
                    let mut input = Vec::new();
                    io.read_to_end(&mut input).await.unwrap();
                    assert_eq!(input, b"ping");
                    io.write_all(b"pong").await.unwrap();
                    io.shutdown().await.unwrap();
                }
            }
            origin.shutdown().unwrap();
            origin.drained().await.unwrap();
        });

        let scope = WeakScope::detached();
        let middleware_calls = Arc::new(AtomicUsize::new(0));
        let calls = middleware_calls.clone();
        let upgrade_calls = Arc::new(AtomicUsize::new(0));
        let selected = service_fn({
            let calls = upgrade_calls.clone();
            move |mut bridge: BridgeIo<Upgraded, Upgraded>| {
                assert_eq!(
                    bridge.ingress.extensions().get_ref::<ConnectorTarget>(),
                    Some(&ConnectorTarget::Authority(
                        "echo.invalid:443".parse().unwrap()
                    )),
                );
                calls.fetch_add(1, Ordering::Relaxed);
                async move {
                    tokio::io::copy_bidirectional(&mut bridge.ingress, &mut bridge.egress)
                        .await
                        .map(drop)
                }
            }
        });
        let policy = match_fn(|request: &Request| {
            request.uri().authority().unwrap().host().to_string() != "denied.invalid"
        });
        let relay = Http3MitmRelay::new(scope.clone());
        let relay = if derive_authority {
            egress
                .extensions()
                .insert(TlsServerAuthentication(Some("localhost".parse().unwrap())));
            egress.extensions().insert(ConnectorTarget::Authority(
                "physical-route.invalid:443".parse().unwrap(),
            ));
            relay.with_egress_bound_authority(policy, true)
        } else {
            relay.with_bound_authority(
                BoundAuthority::https("localhost:443".parse().unwrap(), policy)
                    .with_proxy_connect(),
            )
        };
        let relay = relay.with_http_middleware((
            HttpUpgradeMitmRelayLayer::new(
                scope.clone(),
                HttpProxyConnectRelayServiceRequestMatcher::new(selected),
            ),
            MapInputLayer::new(move |mut request: Request| {
                calls.fetch_add(1, Ordering::Relaxed);
                request
                    .headers_mut()
                    .insert("x-relay", HeaderValue::from_static("checked"));
                match request.headers().get("x-action").map(HeaderValue::as_bytes) {
                    Some(b"retarget") => {
                        *request.uri_mut() = Uri::parse_authority_form("moved.invalid:443").unwrap()
                    }
                    Some(b"to-web") => {
                        *request.method_mut() = Method::GET;
                        *request.uri_mut() = "https://localhost/".parse().unwrap();
                    }
                    Some(b"to-tunnel") => {
                        *request.method_mut() = Method::CONNECT;
                        *request.uri_mut() =
                            Uri::parse_authority_form("moved.invalid:443").unwrap();
                    }
                    _ => {}
                }
                request
            }),
        ));
        let relay_task = spawn(async move { relay.serve(Bridge::quic(ingress, egress)).await });
        let (mut browser, browser_driver) =
            client::handshake::<Body, _>(browser, config, scope).unwrap();
        let browser_driver = spawn(browser_driver.run());

        let mut retargeted = connect("echo.invalid:443");
        retargeted
            .headers_mut()
            .insert("x-action", HeaderValue::from_static("retarget"));
        let mut to_web = connect("echo.invalid:443");
        to_web
            .headers_mut()
            .insert("x-action", HeaderValue::from_static("to-web"));
        let mut to_tunnel = get("https://localhost/");
        to_tunnel
            .headers_mut()
            .insert("x-action", HeaderValue::from_static("to-tunnel"));
        for request in [
            connect("denied.invalid:443"),
            get("https://elsewhere.invalid/"),
            get("https://localhost:8443/"),
            extended("https://elsewhere.invalid/chat"),
            retargeted,
            to_web,
            to_tunnel,
        ] {
            let response = browser.send_request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
            response.into_body().collect().await.unwrap();
        }
        assert_eq!(middleware_calls.load(Ordering::Relaxed), 3);

        let response = browser
            .send_request(connect("echo.invalid:443"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut tunnel = handle_upgrade(&response).await.unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        tunnel.shutdown().await.unwrap();
        let mut output = Vec::new();
        tunnel.read_to_end(&mut output).await.unwrap();
        assert_eq!(output, b"pong");
        assert_eq!(upgrade_calls.load(Ordering::Relaxed), 1);

        for (request, status) in [
            (connect("refuse.invalid:443"), StatusCode::FORBIDDEN),
            (get("https://localhost/"), StatusCode::OK),
            (extended("https://localhost/chat"), StatusCode::FORBIDDEN),
        ] {
            let response = browser.send_request(request).await.unwrap();
            assert_eq!(response.status(), status);
            response.into_body().collect().await.unwrap();
        }
        assert_eq!(middleware_calls.load(Ordering::Relaxed), 7);
        origin_task.await.unwrap();
        relay_task.await.unwrap().unwrap();
        for endpoint in [
            &browser_endpoint,
            &ingress_endpoint,
            &egress_endpoint,
            &origin_endpoint,
        ] {
            endpoint.close(0u32, b"complete");
        }
        tokio::join!(
            browser_endpoint.shutdown(),
            ingress_endpoint.shutdown(),
            egress_endpoint.shutdown(),
            origin_endpoint.shutdown()
        );
        let _drivers = tokio::join!(browser_driver, origin_driver);
    })
    .await
    .unwrap();
}
