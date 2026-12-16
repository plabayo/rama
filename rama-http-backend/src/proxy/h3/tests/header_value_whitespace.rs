//! The HTTP/3 relay forwards outer SP and HTAB of field values as received, unless
//! configured otherwise.

use super::*;

/// A `Content-Security-Policy` as some origins send it: its last directive ends in `; `.
const CSP: &str = "default-src 'self'; script-src 'self'; ";

#[derive(Clone, Copy, Default)]
struct Case {
    relay: Option<HeaderValueWhitespacePolicy>,
    ingress_config: Option<HeaderValueWhitespacePolicy>,
    egress: Option<HeaderValueWhitespacePolicy>,
    plain_request: bool,
    plain_response: bool,
}

fn padded(headers: &mut HeaderMap) {
    headers.append("content-security-policy", HeaderValue::from_static(CSP));
    headers.append("x-near", HeaderValue::from_static("v"));
    headers.append("x-near", HeaderValue::from_static("v "));
    headers.append("x-lead", HeaderValue::from_static("\tlead"));
}

fn values<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a [u8]> {
    headers
        .get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

fn preserving() -> Config {
    Config {
        header_value_whitespace: HeaderValueWhitespacePolicy::PRESERVE,
        ..ordinary_config()
    }
}

/// Relay one request from a client to an origin, both keeping outer whitespace, and return
/// the response status and fields the client receives; the origin echoes what it received.
async fn relay_once(case: Case) -> (StatusCode, HeaderMap) {
    timeout(LIMIT, async {
        let (browser_endpoint, ingress_endpoint, browser, ingress) = hop().await;
        let (egress_endpoint, origin_endpoint, egress, origin) = hop().await;
        if let Some(policy) = case.egress {
            egress.extensions().insert(policy);
        }
        let (mut origin, origin_driver) = server::handshake(origin, preserving()).unwrap();
        let origin_driver = spawn(origin_driver.run());
        let serve = spawn(async move {
            while let Ok(accepted) = origin.accept().await {
                let Ok((request, response)) = accepted.resolve().await else {
                    continue;
                };
                let mut reply = Response::new(Body::empty());
                let headers = reply.headers_mut();
                for value in request.headers().get_all("x-near") {
                    headers.append("x-echo-near", value.clone());
                }
                if let Some(value) = request.headers().get("x-lead") {
                    headers.append("x-echo-lead", value.clone());
                }
                if !case.plain_response {
                    padded(headers);
                }
                _ = response.send_response(reply).await;
            }
        });
        let mut relay = Http3MitmRelay::new(WeakScope::detached());
        if let Some(policy) = case.relay {
            relay.set_header_value_whitespace(policy);
        }
        if let Some(policy) = case.ingress_config {
            relay.set_ingress_config(Config {
                header_value_whitespace: policy,
                ..Config::default()
            });
        }
        let relay = spawn(async move { relay.serve(Bridge::quic(ingress, egress)).await });
        let (mut browser, browser_driver) =
            client::handshake::<Body, _>(browser, preserving(), WeakScope::detached()).unwrap();
        let browser_driver = spawn(browser_driver.run());
        let mut request = Request::builder()
            .version(Version::HTTP_3)
            .uri("https://localhost/")
            .body(Body::empty())
            .unwrap();
        if !case.plain_request {
            padded(request.headers_mut());
        }
        let response = browser.send_request(request).await.unwrap();
        let received = (response.status(), response.headers().clone());
        serve.abort();
        relay.abort();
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
        received
    })
    .await
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn native_h3_mitm_relays_header_value_whitespace_as_received_by_default() {
    let (status, headers) = relay_once(Case::default()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(values(&headers, "x-echo-near"), [&b"v"[..], b"v "]);
    assert_eq!(values(&headers, "x-echo-lead"), [b"\tlead"]);
    assert_eq!(values(&headers, "x-near"), [&b"v"[..], b"v "]);
    assert_eq!(values(&headers, "x-lead"), [b"\tlead"]);
    assert_eq!(headers["content-security-policy"], CSP);
}

#[tokio::test(start_paused = true)]
async fn native_h3_mitm_strict_relay_rejects_header_value_whitespace_in_both_directions() {
    let strict = Case {
        relay: Some(HeaderValueWhitespacePolicy::STRICT),
        ..Case::default()
    };
    let (status, _) = relay_once(Case {
        plain_response: true,
        ..strict
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = relay_once(Case {
        plain_request: true,
        ..strict
    })
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
}

#[tokio::test(start_paused = true)]
async fn native_h3_mitm_explicit_hop_policies_take_precedence_over_the_relay() {
    let (status, _) = relay_once(Case {
        ingress_config: Some(HeaderValueWhitespacePolicy::STRICT),
        plain_response: true,
        ..Case::default()
    })
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = relay_once(Case {
        egress: Some(HeaderValueWhitespacePolicy::STRICT),
        plain_request: true,
        ..Case::default()
    })
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    // A strict ingress still relays a padded response, trimmed on its way to the client.
    let (status, headers) = relay_once(Case {
        ingress_config: Some(HeaderValueWhitespacePolicy::STRICT),
        plain_request: true,
        ..Case::default()
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(values(&headers, "x-near"), [&b"v"[..], b"v"]);
    let (status, headers) = relay_once(Case {
        relay: Some(HeaderValueWhitespacePolicy::STRICT),
        egress: Some(HeaderValueWhitespacePolicy::PRESERVE),
        plain_request: true,
        ..Case::default()
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    // The strict ingress trims what the preserving egress accepted.
    assert_eq!(values(&headers, "x-near"), [&b"v"[..], b"v"]);
}
