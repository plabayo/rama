//! A TCP door for HTTP/3-only origins: browsers start over TCP, so it hands out `Alt-Svc`
//! and reloads them onto QUIC; nothing else is served over TCP.

use std::{
    convert::Infallible,
    sync::{Arc, OnceLock},
    time::Duration,
};

use rama::{
    Layer, Service,
    error::{BoxError, ErrorContext as _},
    extensions::ExtensionsRef,
    graceful::WeakScope,
    http::{
        HeaderMap, HeaderValue, Request, Response, StatusCode,
        header::{COOKIE, REFRESH, SET_COOKIE},
        headers::{AltSvc, CacheControl, Connection, Cookie, HeaderMapExt as _, SecFetchMode},
        proto::h3::observation::{
            H3ObservationSnapshot, H3RequestObservation, InsertionFieldMatch,
        },
        protocols::html::*,
        server::HttpServer,
        service::web::response::IntoResponse,
    },
    layer::{ConsumeErrLayer, TimeoutLayer, layer_fn},
    net::{address::SocketAddress, tls::ApplicationProtocol, uri::Uri},
    serve::service::acme::TlsAlpn01ChallengeLayer,
    telemetry::tracing,
    tls::{boring::server::TlsAcceptorLayer, server::TlsServerConfig},
};

const STYLE_CSS: &str = include_str!("bootstrap.css");

/// Counts reloads already sent to a browser, so a client that keeps
/// using TCP gets an explanation instead of an endless reload.
const COOKIE_NAME: &str = "rama-h3-bootstrap";
/// Query marker on the reload, the loop guard for browsers that refuse the cookie.
const MARKER: &str = "h3-bootstrap";
const COOKIE_SET: [&str; 3] = [
    "rama-h3-bootstrap=1; Max-Age=60; Path=/; Secure; HttpOnly; SameSite=Lax",
    "rama-h3-bootstrap=2; Max-Age=60; Path=/; Secure; HttpOnly; SameSite=Lax",
    "rama-h3-bootstrap=3; Max-Age=60; Path=/; Secure; HttpOnly; SameSite=Lax",
];
const COOKIE_CLEAR: &str = "rama-h3-bootstrap=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Lax";
/// How long a TCP connection waits for its handshake: a browser that races QUIC against TCP
/// for a new connection then settles on QUIC, and the door only serves those that cannot.
const QUIC_HEAD_START: Duration = Duration::from_millis(300);

/// Answers every TCP request by advertising `alt_svc` and asking the browser to come back.
#[derive(Debug, Clone)]
pub(crate) struct Http3Bootstrap {
    alt_svc: AltSvc,
}

impl Http3Bootstrap {
    pub(crate) fn new(alt_svc: AltSvc) -> Self {
        Self { alt_svc }
    }

    fn respond(&self, request: &Request) -> Response {
        let retries = retry_count(request);
        // Only a navigation follows the reload, so a subresource leaves the retries alone.
        let navigation = request
            .headers()
            .typed_get::<SecFetchMode>()
            .is_none_or(|mode| mode == SecFetchMode::Navigate);
        let reload = (retries < 3).then(|| reload_target(request.uri(), retries + 1));
        let mut response = if reload.is_none() {
            page(
                "This browser did not switch to HTTP/3",
                (
                    p!("This origin is served over HTTP/3 (QUIC) only, and your browser kept connecting over TCP."),
                    p!("Your network may block UDP, or the browser may have HTTP/3 disabled. Reload to try again."),
                ),
                None,
            )
            .into_response()
        } else {
            page(
                "Switching to HTTP/3…",
                p!("This origin is served over HTTP/3 (QUIC) only. Your browser is being sent back over HTTP/3."),
                reload.clone(),
            )
            .into_response()
        };
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        headers.typed_insert(self.alt_svc.clone());
        headers.typed_insert(CacheControl::new().with_no_store());
        // The reload must open a new connection, the first one Alt-Svc can apply to.
        headers.typed_insert(Connection::close());
        if let Some(reload) = reload {
            headers.insert(REFRESH, reload);
        }
        if navigation {
            let cookie = COOKIE_SET
                .get(usize::from(retries))
                .copied()
                .unwrap_or(COOKIE_CLEAR);
            headers.insert(SET_COOKIE, HeaderValue::from_static(cookie));
        }
        response
    }
}

/// A malformed counter exhausts the retries; neither a cookie nor a marker can lower it.
fn retry_count(request: &Request) -> u8 {
    let parse = |value: &str| value.parse::<u8>().unwrap_or(3).min(3);
    let cookie = request.headers().typed_get::<Cookie>();
    let cookies = cookie
        .iter()
        .flat_map(|cookie| cookie.iter())
        .filter(|(name, _)| *name == COOKIE_NAME)
        .map(|(_, value)| parse(value));
    let markers = request
        .uri()
        .query()
        .into_iter()
        .flat_map(|query| query.pairs())
        .filter(|pair| pair.name_decoded() == MARKER)
        .map(|pair| pair.value_decoded().map_or(3, |value| parse(&value)));
    cookies.chain(markers).max().unwrap_or(0)
}

/// `Refresh` to the same path with the counter; a query-only reference cannot leave the origin.
fn reload_target(uri: &Uri, retry: u8) -> HeaderValue {
    let mut uri = uri.clone();
    uri.query_mut().remove(MARKER);
    uri.query_mut().push_pair(MARKER, retry.to_string());
    let delay = 1_u8 << (retry - 1);
    HeaderValue::try_from(format!("{delay}; url=?{}", uri.query_or_empty())).unwrap_or_else(
        |_error| match retry {
            1 => HeaderValue::from_static("1; url=?h3-bootstrap=1"),
            2 => HeaderValue::from_static("2; url=?h3-bootstrap=2"),
            _ => HeaderValue::from_static("4; url=?h3-bootstrap=3"),
        },
    )
}

/// Keeps the door's cookie and marker out of HTTP/3 handlers and captures, and clears the cookie.
///
/// Without a door in front (`None` bind) requests pass through untouched.
#[derive(Debug, Clone)]
pub(crate) struct Http3BootstrapCleanupLayer {
    door: Option<SocketAddress>,
}

impl Http3BootstrapCleanupLayer {
    pub(crate) fn new(door: Option<SocketAddress>) -> Self {
        Self { door }
    }
}

impl<S> Layer<S> for Http3BootstrapCleanupLayer {
    type Service = Http3BootstrapCleanup<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Http3BootstrapCleanup {
            inner,
            active: self.door.is_some(),
        }
    }
}

#[derive(Debug, Clone, ExtensionsRef)]
pub(crate) struct Http3BootstrapCleanup<S> {
    inner: S,
    active: bool,
}

impl<S, B> Service<Request<B>> for Http3BootstrapCleanup<S>
where
    B: Send + 'static,
    S: Service<Request<B>, Output: IntoResponse>,
{
    type Output = Response;
    type Error = S::Error;

    async fn serve(&self, mut request: Request<B>) -> Result<Self::Output, Self::Error> {
        if self.active && request.uri().contains_query_name(MARKER) {
            request.uri_mut().query_mut().remove(MARKER);
        }
        let cookie = self.active && strip_cookie(&mut request);
        let mut response = self.inner.serve(request).await?.into_response();
        if cookie {
            response
                .headers_mut()
                .append(SET_COOKIE, HeaderValue::from_static(COOKIE_CLEAR));
        }
        Ok(response)
    }
}

/// Remove the door's cookie pair; whole field lines leave the H3 observation too.
fn strip_cookie<B>(request: &mut Request<B>) -> bool {
    let carries = |value: &HeaderValue| {
        value
            .as_bytes()
            .split(|byte| *byte == b';')
            .any(|pair| cookie_name(pair) == COOKIE_NAME.as_bytes())
    };
    if !request.headers().get_all(COOKIE).iter().any(carries) {
        return false;
    }
    let original = std::mem::take(request.headers_mut());
    let count = original.len();
    let mut removed = Vec::new();
    // Distinct names always fit a map, unlike `count`, which also counts repeated values.
    let mut headers = HeaderMap::with_capacity(original.keys_len());
    for (index, (name, value)) in original.into_ordered_iter().enumerate() {
        if name != COOKIE || !carries(&value) {
            headers.append(name, value);
            continue;
        }
        let kept: Vec<&[u8]> = value
            .as_bytes()
            .split(|byte| *byte == b';')
            .filter(|pair| cookie_name(pair) != COOKIE_NAME.as_bytes())
            .map(<[u8]>::trim_ascii)
            .filter(|pair| !pair.is_empty())
            .collect();
        match HeaderValue::from_bytes(&kept.join(&b"; "[..])) {
            Ok(value) if !kept.is_empty() => {
                headers.append(name, value);
            }
            _ => removed.push(index),
        }
    }
    *request.headers_mut() = headers;
    if !removed.is_empty()
        && let Some(observed) = request.extensions().get_ref::<H3RequestObservation>()
        && let Some(observed) = without_fields(observed, count, &removed)
    {
        request.extensions().insert(observed);
    }
    true
}

fn cookie_name(pair: &[u8]) -> &[u8] {
    pair.split(|byte| *byte == b'=')
        .next()
        .unwrap_or_default()
        .trim_ascii()
}

/// The observation without the given regular fields, keeping QPACK insertions aligned.
fn without_fields(
    observed: &H3RequestObservation,
    headers: usize,
    removed: &[usize],
) -> Option<H3RequestObservation> {
    // Regular fields follow the pseudo-headers, one per header map entry.
    let pseudo = observed.fields.len().checked_sub(headers)?;
    let removed: Vec<usize> = removed.iter().map(|index| pseudo + index).collect();
    let mut observed = observed.clone();
    observed.fields = observed
        .fields
        .iter()
        .enumerate()
        .filter(|(index, _field)| !removed.contains(index))
        .map(|(_index, field)| *field)
        .collect();
    let stream_id = observed.stream_id;
    observed.connection = Arc::new(rebind(&observed.connection, stream_id, &removed));
    if let Some(first) = observed.first_request.get() {
        let first = Arc::new(rebind(first, stream_id, &removed));
        observed.first_request = Arc::new(OnceLock::from(first));
    }
    Some(observed)
}

fn rebind(
    snapshot: &H3ObservationSnapshot,
    stream_id: u64,
    removed: &[usize],
) -> H3ObservationSnapshot {
    let mut snapshot = snapshot.clone();
    if let Some(bindings) = snapshot
        .encoder_bindings
        .as_mut()
        .filter(|bindings| bindings.stream_id == stream_id)
    {
        for insertion in &mut bindings.insertions {
            if let InsertionFieldMatch::Unique { field_index } = insertion.field {
                insertion.field = if removed.contains(&field_index) {
                    InsertionFieldMatch::Absent
                } else {
                    InsertionFieldMatch::Unique {
                        field_index: field_index
                            - removed.iter().filter(|index| **index < field_index).count(),
                    }
                };
            }
        }
    }
    snapshot
}

impl Service<Request> for Http3Bootstrap {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, request: Request) -> Result<Self::Output, Self::Error> {
        Ok(self.respond(&request))
    }
}

/// Holds a connection for [`QUIC_HEAD_START`] before the inner service sees it.
#[derive(Debug, Clone)]
struct QuicHeadStart<S>(S);

impl<S, Input> Service<Input> for QuicHeadStart<S>
where
    S: Service<Input>,
    Input: Send + 'static,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        tokio::time::sleep(QUIC_HEAD_START).await;
        self.0.serve(input).await
    }
}

fn page(
    heading: &'static str,
    notice: impl IntoHtml,
    refresh: Option<HeaderValue>,
) -> impl IntoHtml + IntoResponse {
    let refresh = refresh.and_then(|value| value.to_str().ok().map(str::to_owned));
    html!(
        lang = "en",
        head!(
            meta!(charset = "UTF-8"),
            meta!(
                name = "viewport",
                content = "width=device-width, initial-scale=1.0"
            ),
            refresh.map(|content| meta!("http-equiv" = "refresh", content = content)),
            meta!(name = "robots", content = "none"),
            title!("ラマ | HTTP/3"),
            style!(PreEscaped(STYLE_CSS)),
        ),
        body!(main!(
            h1!(a!(href = "/", "ラマ"), " | ", heading),
            div!(class = "notice", notice),
            p!(
                class = "small",
                "Served by ",
                a!(href = "https://ramaproxy.org", "rama"),
                "."
            ),
        )),
    )
}

/// Serve the bootstrap door on `addr` with `tls`, over HTTP/1.1 so the connection can close.
pub(crate) async fn serve(
    scope: WeakScope,
    addr: SocketAddress,
    tls: TlsServerConfig,
    alt_svc: AltSvc,
) -> Result<(), BoxError> {
    let listener = crate::cmd::serve::startup::bind(addr, scope.clone())
        .await
        .context("bind HTTP/3 bootstrap TCP listener")?;
    let bound = listener
        .local_addr()
        .context("HTTP/3 bootstrap listener address")?;
    tracing::info!(
        network.local.address = %bound.ip(),
        network.local.port = bound.port(),
        "HTTP/3 bootstrap listening",
    );
    let service = (
        ConsumeErrLayer::trace_as(tracing::Level::DEBUG),
        // Bound the entire one-request bootstrap, including the ACME ClientHello.
        TimeoutLayer::new(Duration::from_secs(30)),
        TlsAlpn01ChallengeLayer::from_config(&tls),
        layer_fn(QuicHeadStart),
        // Only HTTP/1.1 can close the connection the reload must not reuse.
        TlsAcceptorLayer::new(tls.with_alpn([ApplicationProtocol::HTTP_11].into_iter().collect())),
    )
        .into_layer(HttpServer::new_http1(scope.clone()).service(Http3Bootstrap::new(alt_svc)));
    crate::cmd::serve::startup::defer_spawn(scope.try_hold()?, listener.serve(service))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use rama::{
        http::{
            Body,
            header::{CONNECTION, SEC_FETCH_MODE},
            proto::h3::observation::{
                FieldRepresentation, ObservedEncoderBindings, ObservedFieldRepresentation,
                ObservedInsertionBinding,
            },
        },
        service::service_fn,
    };
    use tokio::time::Instant;

    use super::*;

    fn bootstrap() -> Http3Bootstrap {
        Http3Bootstrap::new(super::super::alt_svc(443).unwrap())
    }

    #[test]
    fn a_first_visit_advertises_h3_and_reloads_on_a_new_connection() {
        let response = bootstrap().respond(&Request::new(Body::empty()));
        let headers = response.headers();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(headers.typed_get::<AltSvc>().is_some());
        assert_eq!(headers.get(REFRESH).unwrap(), "1; url=?h3-bootstrap=1");
        assert_eq!(headers.get(SET_COOKIE).unwrap(), COOKIE_SET[0]);
        assert_eq!(headers.get(CONNECTION).unwrap(), "close");
    }

    #[test]
    fn the_reload_keeps_the_query_and_stays_on_the_origin() {
        let request = Request::builder()
            .uri("https://example.test//evil.example/?a=1")
            .body(Body::empty())
            .unwrap();
        let response = bootstrap().respond(&request);
        assert_eq!(
            response.headers().get(REFRESH).unwrap(),
            "1; url=?a=1&h3-bootstrap=1"
        );
    }

    #[test]
    fn three_marked_reloads_back_over_tcp_without_cookies_get_the_fallback() {
        let request = Request::builder()
            .uri("https://example.test/report?h3-bootstrap=3")
            .body(Body::empty())
            .unwrap();
        let response = bootstrap().respond(&request);
        assert!(response.headers().get(REFRESH).is_none());
    }

    #[test]
    fn reloads_back_off_and_stop_with_or_without_cookies() {
        for cookies in [false, true] {
            let mut uri = "https://example.test/report?a=1".to_owned();
            let mut cookie = None;
            for (retry, delay) in [1, 2, 4].into_iter().enumerate() {
                let mut request = Request::builder().uri(uri.as_str());
                if let Some(cookie) = &cookie {
                    request = request.header(COOKIE, cookie);
                }
                let response = bootstrap().respond(&request.body(Body::empty()).unwrap());
                let refresh = response.headers().get(REFRESH).unwrap().to_str().unwrap();
                assert_eq!(
                    refresh,
                    format!("{delay}; url=?a=1&h3-bootstrap={}", retry + 1)
                );
                if cookies {
                    cookie = Some(
                        response
                            .headers()
                            .get(SET_COOKIE)
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .split(';')
                            .next()
                            .unwrap()
                            .to_owned(),
                    );
                } else {
                    uri = format!(
                        "https://example.test/report{}",
                        refresh.split_once("url=").unwrap().1
                    );
                }
            }
            let mut request = Request::builder().uri(uri);
            if let Some(cookie) = cookie {
                request = request.header(COOKIE, cookie);
            }
            let response = bootstrap().respond(&request.body(Body::empty()).unwrap());
            assert!(response.headers().get(REFRESH).is_none());
            assert_eq!(response.headers().get(SET_COOKIE).unwrap(), COOKIE_CLEAR);
        }
    }

    #[test]
    fn the_largest_counter_wins_and_invalid_counters_stop() {
        for marker in ["3", "", "bad", "256", "-1", "1&h3-bootstrap=3"] {
            let request = Request::builder()
                .uri(format!("https://example.test/report?h3-bootstrap={marker}"))
                .header(COOKIE, "rama-h3-bootstrap=1")
                .body(Body::empty())
                .unwrap();
            assert!(
                bootstrap()
                    .respond(&request)
                    .headers()
                    .get(REFRESH)
                    .is_none()
            );
        }
        let request = Request::builder()
            .uri("https://example.test/report?h3-bootstrap=1")
            .header(COOKIE, "rama-h3-bootstrap=2")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            bootstrap()
                .respond(&request)
                .headers()
                .get(REFRESH)
                .unwrap(),
            "4; url=?h3-bootstrap=3"
        );
    }

    async fn cleaned(active: bool, request: Request) -> (Request, Response) {
        let seen = Arc::new(parking_lot::Mutex::new(None));
        let inner = {
            let seen = seen.clone();
            rama::service::service_fn(move |request: Request| {
                let seen = seen.clone();
                async move {
                    *seen.lock() = Some(request);
                    Ok::<_, Infallible>(Response::new(Body::empty()))
                }
            })
        };
        let door = active.then(|| SocketAddress::local_ipv4(0));
        let response = Http3BootstrapCleanupLayer::new(door)
            .into_layer(inner)
            .serve(request)
            .await
            .unwrap();
        let request = seen.lock().take().unwrap();
        (request, response)
    }

    #[tokio::test]
    async fn h3_requests_lose_the_marker_and_cookie_pair_and_clear_it() {
        let request = Request::builder()
            .uri("https://example.test/report?h3-bootstrap=1&a=1")
            .header(COOKIE, "other=1; rama-h3-bootstrap=1")
            .body(Body::empty())
            .unwrap();
        let (seen, response) = cleaned(true, request).await;
        assert_eq!(seen.uri().query_or_empty(), "a=1");
        assert_eq!(seen.headers().get(COOKIE).unwrap(), "other=1");
        assert_eq!(response.headers().get(SET_COOKIE).unwrap(), COOKIE_CLEAR);

        let request = Request::builder()
            .uri("https://example.test/report?h3-bootstrap=1")
            .header(COOKIE, "rama-h3-bootstrap=1")
            .body(Body::empty())
            .unwrap();
        let (seen, response) = cleaned(false, request).await;
        assert_eq!(seen.uri().query_or_empty(), "h3-bootstrap=1");
        assert!(seen.headers().contains_key(COOKIE));
        assert!(response.headers().get(SET_COOKIE).is_none());
    }

    #[tokio::test]
    async fn more_repeated_values_than_a_map_has_room_for_names_do_not_panic() {
        let mut request = Request::builder()
            .uri("https://example.test/")
            .header(COOKIE, "other=1; rama-h3-bootstrap=1")
            .body(Body::empty())
            .unwrap();
        let repeated = 30_000;
        for _ in 0..repeated {
            request
                .headers_mut()
                .append("x-repeated", HeaderValue::from_static("1"));
        }
        let (seen, _response) = cleaned(true, request).await;
        assert_eq!(
            seen.headers().get_all("x-repeated").iter().count(),
            repeated
        );
        assert_eq!(seen.headers().get(COOKIE).unwrap(), "other=1");
    }

    #[tokio::test]
    async fn a_removed_cookie_line_leaves_the_h3_observation_aligned() {
        let representation = ObservedFieldRepresentation {
            representation: FieldRepresentation::StaticIndex,
            index: Some(1),
            name_huffman: false,
            value_huffman: false,
            never_index: false,
        };
        let marked = ObservedFieldRepresentation {
            index: Some(2),
            ..representation
        };
        let binding = |instruction_index, field_index| ObservedInsertionBinding {
            instruction_index,
            insertion_index: instruction_index as u64,
            field: InsertionFieldMatch::Unique { field_index },
        };
        let snapshot = Arc::new(H3ObservationSnapshot {
            encoder_bindings: Some(ObservedEncoderBindings {
                stream_id: 0,
                insertions: vec![binding(0, 1), binding(1, 2), binding(2, 3)],
                complete: true,
            }),
            ..Default::default()
        });
        let request = Request::builder()
            .uri("https://example.test/")
            .header("accept", "*/*")
            .header(COOKIE, "rama-h3-bootstrap=1")
            .header("user-agent", "fixture")
            .body(Body::empty())
            .unwrap();
        // One pseudo-header, then one field per header map entry.
        request.extensions().insert(H3RequestObservation {
            stream_id: 0,
            connection: snapshot.clone(),
            first_request: Arc::new(OnceLock::from(snapshot)),
            fields: vec![representation, representation, marked, representation],
            fields_complete: true,
            priority: None,
        });
        let (seen, _response) = cleaned(true, request).await;
        assert!(!seen.headers().contains_key(COOKIE));
        let observed = seen.extensions().get_ref::<H3RequestObservation>().unwrap();
        assert_eq!(observed.fields.len(), 3);
        assert!(observed.fields.iter().all(|field| field.index == Some(1)));
        for snapshot in [&observed.connection, observed.first_request.get().unwrap()] {
            let fields: Vec<_> = snapshot
                .encoder_bindings
                .as_ref()
                .unwrap()
                .insertions
                .iter()
                .map(|insertion| insertion.field)
                .collect();
            assert_eq!(
                fields,
                [
                    InsertionFieldMatch::Unique { field_index: 1 },
                    InsertionFieldMatch::Absent,
                    InsertionFieldMatch::Unique { field_index: 2 },
                ]
            );
        }
    }

    #[test]
    fn a_browser_that_returns_over_tcp_three_times_gets_no_further_reload() {
        let mut request = Request::new(Body::empty());
        request.headers_mut().insert(
            COOKIE,
            HeaderValue::from_static("other=1; rama-h3-bootstrap=3"),
        );
        let response = bootstrap().respond(&request);
        let headers = response.headers();
        assert!(headers.get(REFRESH).is_none());
        assert_eq!(headers.get(SET_COOKIE).unwrap(), COOKIE_CLEAR);
        assert!(headers.typed_get::<AltSvc>().is_some());
    }

    #[test]
    fn a_subresource_leaves_the_retry_to_the_navigation() {
        let mut subresource = Request::new(Body::empty());
        subresource
            .headers_mut()
            .insert(SEC_FETCH_MODE, HeaderValue::from_static("no-cors"));
        let response = bootstrap().respond(&subresource);
        assert!(response.headers().get(SET_COOKIE).is_none());
        assert!(response.headers().typed_get::<AltSvc>().is_some());

        subresource
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_static("rama-h3-bootstrap=1"));
        let response = bootstrap().respond(&subresource);
        assert!(response.headers().get(SET_COOKIE).is_none());

        let mut navigation = Request::new(Body::empty());
        navigation
            .headers_mut()
            .insert(SEC_FETCH_MODE, HeaderValue::from_static("navigate"));
        let response = bootstrap().respond(&navigation);
        assert_eq!(response.headers().get(SET_COOKIE).unwrap(), COOKIE_SET[0]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_is_held_before_it_is_served() {
        let accepted = Instant::now();
        let door = QuicHeadStart(service_fn(async |()| Ok::<_, Infallible>(Instant::now())));
        let served = door.serve(()).await.unwrap();
        assert!(served.duration_since(accepted) >= QUIC_HEAD_START);
    }
}
