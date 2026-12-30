//! An HTTP/2 MITM relay forwards outer SP and HTAB of field values as received,
//! unless configured otherwise, on negotiated and inferred HTTP/2 connections.

#![expect(clippy::unwrap_used, reason = "test fixtures")]

use std::{convert::Infallible, sync::Arc, time::Duration};

use parking_lot::Mutex;

use rama_core::{
    Layer, Service, error::BoxError, extensions::ExtensionsRef, graceful::WeakScope, io::Bridge,
    layer::ArcLayer, service::service_fn,
};
use rama_http::{
    Body, HeaderMap, HeaderValue, Request, Response, StatusCode, Version,
    conn::{H2ServerContextParams, TargetHttpVersion},
    proto::HeaderValueWhitespacePolicy,
};
use rama_http_backend::{proxy::mitm::HttpMitmRelay, server::HttpServer};
use rama_http_core::client::conn::http2::Builder as ClientBuilder;
use rama_net::test_utils::client::MockSocket;
use rama_utils::octets::kib;
use tokio::time::timeout;

/// A `Content-Security-Policy` as some origins send it: its last directive ends in `; `.
const CSP: &str = "default-src 'self'; script-src 'self'; ";

#[derive(Clone, Copy, Debug)]
enum Mode {
    Eager,
    Inferred,
}

const MODES: [Mode; 2] = [Mode::Eager, Mode::Inferred];

#[derive(Clone, Copy)]
struct Case {
    mode: Mode,
    relay: Option<HeaderValueWhitespacePolicy>,
    ingress: Option<HeaderValueWhitespacePolicy>,
    egress: Option<HeaderValueWhitespacePolicy>,
    /// A client policy on the ingress IO, which its requests carry to the egress.
    ingress_client: Option<HeaderValueWhitespacePolicy>,
    padded_request: bool,
    padded_response: bool,
}

impl Case {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            relay: None,
            ingress: None,
            egress: None,
            ingress_client: None,
            padded_request: true,
            padded_response: true,
        }
    }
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

/// The outer whitespace policies the relay's HTTP middleware saw on its requests.
type Seen = Arc<Mutex<Vec<Option<HeaderValueWhitespacePolicy>>>>;

/// Relay middleware recording the policy each forwarded request carries.
#[derive(Clone)]
struct ObserveLayer(Seen);

impl<S> Layer<S> for ObserveLayer {
    type Service = Observe<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Observe {
            inner,
            seen: self.0.clone(),
        }
    }
}

#[derive(Clone, ExtensionsRef)]
struct Observe<S> {
    inner: S,
    seen: Seen,
}

impl<S> Service<Request> for Observe<S>
where
    S: Service<Request, Output = Response, Error: Into<BoxError>>,
{
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let policy = req
            .extensions()
            .get_ref::<HeaderValueWhitespacePolicy>()
            .copied();
        self.seen.lock().push(policy);
        self.inner.serve(req).await.map_err(Into::into)
    }
}

/// Relay one request from a client to an origin, both keeping outer whitespace, and
/// return the response the client receives. The origin echoes what it received.
async fn relay(case: Case) -> Response<rama_http_core::body::Incoming> {
    relay_observed(case, None).await
}

/// [`relay`], recording what the relay's HTTP middleware sees in `seen`, if any.
async fn relay_observed(
    case: Case,
    seen: Option<Seen>,
) -> Response<rama_http_core::body::Incoming> {
    timeout(Duration::from_secs(10), async move {
        let (client, ingress) = tokio::io::duplex(kib(64));
        let (egress, origin) = tokio::io::duplex(kib(64));
        let ingress = MockSocket::new(ingress);
        let egress = MockSocket::new(egress);
        if let Some(policy) = case.ingress {
            ingress.extensions().insert(H2ServerContextParams {
                header_value_whitespace: Some(policy),
                ..Default::default()
            });
        }
        if let Some(policy) = case.egress {
            egress.extensions().insert(policy);
        }
        if let Some(policy) = case.ingress_client {
            ingress.extensions().insert(policy);
        }
        if matches!(case.mode, Mode::Eager) {
            egress
                .extensions()
                .insert(TargetHttpVersion(Version::HTTP_2));
        }

        let origin = MockSocket::new(origin);
        origin.extensions().insert(H2ServerContextParams {
            header_value_whitespace: Some(HeaderValueWhitespacePolicy::PRESERVE),
            ..Default::default()
        });
        let origin_task = tokio::spawn(async move {
            HttpServer::new_h2(WeakScope::detached())
                .serve(
                    origin,
                    service_fn(move |request: Request| async move {
                        let mut response = Response::new(Body::empty());
                        let headers = response.headers_mut();
                        for value in request.headers().get_all("x-near") {
                            headers.append("x-echo-near", value.clone());
                        }
                        if let Some(value) = request.headers().get("x-lead") {
                            headers.append("x-echo-lead", value.clone());
                        }
                        if case.padded_response {
                            padded(headers);
                        }
                        Ok::<_, Infallible>(response)
                    }),
                )
                .await
        });
        let relay_task = tokio::spawn(async move {
            let mut relay = HttpMitmRelay::new(WeakScope::detached());
            if let Some(policy) = case.relay {
                relay.set_header_value_whitespace(policy);
            }
            match seen {
                Some(seen) => {
                    relay
                        .with_http_middleware((ObserveLayer(seen), ArcLayer::new()))
                        .serve(Bridge::io(ingress, egress))
                        .await
                }
                None => relay.serve(Bridge::io(ingress, egress)).await,
            }
        });
        let (mut sender, connection) = ClientBuilder::new(WeakScope::detached())
            .with_header_value_whitespace(HeaderValueWhitespacePolicy::PRESERVE)
            .handshake(MockSocket::new(client))
            .await
            .unwrap();
        let driver = tokio::spawn(connection);

        let mut request = Request::builder()
            .uri("https://origin.example/")
            .version(Version::HTTP_2)
            .body(Body::empty())
            .unwrap();
        if case.padded_request {
            padded(request.headers_mut());
        }
        let response = sender.send_request(request).await.unwrap();
        driver.abort();
        relay_task.abort();
        origin_task.abort();
        response
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn relays_header_value_whitespace_as_received_by_default() {
    for mode in MODES {
        let response = relay(Case::new(mode)).await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        let headers = response.headers();
        assert_eq!(
            values(headers, "x-echo-near"),
            [&b"v"[..], b"v "],
            "{mode:?}"
        );
        assert_eq!(values(headers, "x-echo-lead"), [b"\tlead"]);
        assert_eq!(values(headers, "x-near"), [&b"v"[..], b"v "]);
        assert_eq!(values(headers, "x-lead"), [b"\tlead"]);
        assert_eq!(headers["content-security-policy"], CSP);
    }
}

#[tokio::test]
async fn strict_relay_rejects_header_value_whitespace_in_both_directions() {
    for mode in MODES {
        let strict = Case {
            relay: Some(HeaderValueWhitespacePolicy::STRICT),
            ..Case::new(mode)
        };
        let response = relay(Case {
            padded_response: false,
            ..strict
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{mode:?}");
        let response = relay(Case {
            padded_request: false,
            ..strict
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{mode:?}");
        let response = relay(Case {
            padded_request: false,
            padded_response: false,
            ..strict
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
    }
}

#[tokio::test]
async fn explicit_leg_policies_take_precedence_over_the_relay() {
    for mode in MODES {
        let response = relay(Case {
            ingress: Some(HeaderValueWhitespacePolicy::STRICT),
            padded_response: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{mode:?}");
        let response = relay(Case {
            egress: Some(HeaderValueWhitespacePolicy::STRICT),
            padded_request: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{mode:?}");

        // One leg's policy stays with that leg: a strict ingress still relays a padded
        // response, trimmed on its way to the client.
        let response = relay(Case {
            ingress: Some(HeaderValueWhitespacePolicy::STRICT),
            padded_request: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        assert_eq!(values(response.headers(), "x-near"), [&b"v"[..], b"v"]);
        let response = relay(Case {
            relay: Some(HeaderValueWhitespacePolicy::STRICT),
            ingress: Some(HeaderValueWhitespacePolicy::PRESERVE),
            padded_request: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{mode:?}");

        // A strict relay keeps outer whitespace on connections configured to preserve it.
        let response = relay(Case {
            relay: Some(HeaderValueWhitespacePolicy::STRICT),
            ingress: Some(HeaderValueWhitespacePolicy::PRESERVE),
            egress: Some(HeaderValueWhitespacePolicy::PRESERVE),
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        assert_eq!(
            values(response.headers(), "x-echo-near"),
            [&b"v"[..], b"v "]
        );
        assert_eq!(response.headers()["content-security-policy"], CSP);
    }
}

#[tokio::test]
async fn the_egress_io_decides_over_a_policy_on_the_ingress_io() {
    for mode in MODES {
        let response = relay(Case {
            ingress_client: Some(HeaderValueWhitespacePolicy::PRESERVE),
            egress: Some(HeaderValueWhitespacePolicy::STRICT),
            padded_request: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::BAD_GATEWAY, "{mode:?}");
        let response = relay(Case {
            ingress_client: Some(HeaderValueWhitespacePolicy::STRICT),
            padded_request: false,
            ..Case::new(mode)
        })
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        assert_eq!(values(response.headers(), "x-near"), [&b"v"[..], b"v "]);
    }
}

/// Setting up the egress connection leaves the forwarded request as it was:
/// relay middleware sees what reached the request from the ingress, never the egress policy.
#[tokio::test]
async fn egress_setup_leaves_the_forwarded_request_unchanged() {
    for mode in MODES {
        let seen = Seen::default();
        let response = relay_observed(
            Case {
                ingress_client: Some(HeaderValueWhitespacePolicy::STRICT),
                egress: Some(HeaderValueWhitespacePolicy::PRESERVE),
                padded_request: false,
                ..Case::new(mode)
            },
            Some(seen.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK, "{mode:?}");
        assert_eq!(
            *seen.lock(),
            [Some(HeaderValueWhitespacePolicy::STRICT)],
            "{mode:?}"
        );
    }
}
