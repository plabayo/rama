use std::{
    convert::Infallible,
    sync::{Arc, OnceLock},
    time::Duration,
};

use rama::telemetry::tracing;
use rama::tls::KeyLogIntent;
use rama::tls::keylog::{
    KeyLogSink, KeyLogToggle, NoopKeyLogSink, RotatingFileKeyLogSink, RotationPeriod,
    ToggleableKeyLogSink,
};
use rama::{
    Layer, Service,
    bytes::Bytes,
    combinators::Either,
    error::{BoxError, ErrorContext as _},
    extensions::ExtensionsRef,
    graceful::WeakScope,
    http::{
        Request, Response,
        layer::{
            dpi_proxy_credential::DpiProxyCredentialExtractorLayer,
            map_response_body::MapResponseBodyLayer,
            set_header::{SetRequestHeaderLayer, SetResponseHeaderLayer},
            upgrade::{
                HttpProxyConnectRelayServiceRequestMatcher, mitm::HttpUpgradeMitmRelayLayer,
            },
        },
        matcher::DomainMatcher,
        proxy::mitm::HttpMitmRelay,
        ws::handshake::{
            matcher::HttpWebSocketRelayServiceRequestMatcher, mitm::WebSocketRelayService,
        },
    },
    io::{
        Bridge, BridgeIo, Io,
        peek::{PeekAction, PeekPolicy},
    },
    layer::{ArcLayer, ConsumeErrLayer, HijackLayer, MapOutput, MapOutputLayer},
    net::{
        address::Domain,
        apple::networkextension::{
            NwTcpStream, TcpFlow,
            tproxy::{PromoteLayer, TransparentProxyServiceContext},
        },
        http::server::HttpPeekRouter,
        proxy::IoForwardService,
    },
    proxy::socks5::{proxy::mitm::Socks5MitmRelayService, server::Socks5PeekRouter},
    service::MirrorService,
    tls::{boring::proxy::TlsMitmRelay, server::PeekTlsClientHelloService},
};

use crate::{
    concurrency::ConcurrencyReservation,
    demo_trace_traffic::DemoTraceTrafficLayer,
    state::{LiveSettings, SharedState},
    tls::mitm_relay_policy::TlsMitmRelayPolicyLayer,
};

const HIJACK_DOMAIN: Domain = Domain::from_static("mitm.ramaproxy.org");

/// Per-engine keylog intent in front of the process-wide sink. Runtime on/off
/// is a single AtomicBool flip via XPC — see `LiveSettings::tls_keylog_toggle`.
/// Each engine gets its own switch, starting OFF, so a handle held by another
/// engine cannot change it; nothing is persisted across sysext restarts.
fn engine_keylog(shared: &Arc<dyn KeyLogSink>) -> (KeyLogIntent, KeyLogToggle) {
    let gate = Arc::new(ToggleableKeyLogSink::new(shared.clone()));
    let toggle = gate.toggle();
    (KeyLogIntent::Custom(gate), toggle)
}

/// The keylog sink (and its writer thread) shared by every engine in this
/// process. Rotated files (hourly, 8 h retention) land in
/// `<storage_dir>/keylog/` (Wireshark: Preferences → Protocols → TLS →
/// (Pre)-Master-Secret log filename → pick the most recent file).
///
/// The process-wide TLS connector cache keeps keylog sinks alive past their
/// engine, so engines share one sink rather than retaining one per restart.
fn process_keylog_sink() -> Result<Arc<dyn KeyLogSink>, BoxError> {
    static SINK: OnceLock<Arc<dyn KeyLogSink>> = OnceLock::new();
    if let Some(sink) = SINK.get() {
        return Ok(sink.clone());
    }
    // A concurrent first engine may win; the losing sink is dropped here.
    let sink = new_keylog_sink()?;
    Ok(SINK.get_or_init(|| sink).clone())
}

fn new_keylog_sink() -> Result<Arc<dyn KeyLogSink>, BoxError> {
    if let Some(dir) = crate::utils::storage_dir() {
        let keylog_dir = dir.join("keylog");
        let rotating = RotatingFileKeyLogSink::try_open_with(
            &keylog_dir,
            "sslkeylog",
            RotationPeriod::HOURLY,
            Some(Duration::from_hours(8)),
        )
        .context("open rotating tls keylog sink")?;
        tracing::info!(
            dir = %keylog_dir.display(),
            "TLS keylog pipeline ready (OFF by default; toggle via XPC)",
        );
        Ok(Arc::new(rotating))
    } else {
        tracing::warn!(
            "TLS keylog: no storage_dir → Noop sink; toggle XPC route exists but writes \
                go nowhere",
        );
        Ok(Arc::new(NoopKeyLogSink))
    }
}

#[derive(Clone)]
pub(super) struct DemoTcpMitmService {
    state: SharedState,
}

impl DemoTcpMitmService {
    pub(super) async fn try_new(
        ctx: TransparentProxyServiceContext,
    ) -> Result<(Self, SharedState), BoxError> {
        let demo_config = crate::config::DemoProxyConfig::from_opaque_config(ctx.opaque_config())?;
        let (ca_crt, ca_key) = crate::tls::load_or_create_mitm_ca(
            demo_config.ca_cert_pem.as_deref(),
            demo_config.ca_key_pem.as_deref(),
        )?;
        let ca_crt_pem: Bytes = Bytes::from(ca_crt.to_pem().context("encode root ca cert to pem")?);

        let (tls_keylog_intent, tls_keylog_toggle) = engine_keylog(&process_keylog_sink()?);
        let mut tls_mitm_relay = TlsMitmRelay::new_cached_in_memory(ca_crt, ca_key);
        tls_mitm_relay.set_keylog_intent(tls_keylog_intent);
        let server_auth = crate::tls::server_auth::DemoServerAuth::new(&demo_config)?;
        tls_mitm_relay.set_egress_server_auth(server_auth.tcp());

        let initial_settings = LiveSettings {
            server_auth,
            html_badge_enabled: demo_config.html_badge_enabled,
            html_badge_label: demo_config.html_badge_label.clone(),
            exclude_domains: demo_config.exclude_domains,
            ca_crt_pem,
            tls_mitm_relay,
            tls_keylog_toggle,
        };
        let state: SharedState = Arc::new(arc_swap::ArcSwap::from_pointee(initial_settings));

        let service = Self {
            state: state.clone(),
        };

        Ok((service, state))
    }

    pub(super) fn new_intercept_service(
        &self,
        reservation: ConcurrencyReservation,
    ) -> TcpInterceptService {
        TcpInterceptService {
            mitm: self.clone(),
            reservation,
        }
    }

    fn new_bridge_service<Ingress, Egress>(
        &self,
        scope: WeakScope,
        within_connect_tunnel: bool,
    ) -> impl Service<BridgeIo<Ingress, Egress>, Output = (), Error = Infallible> + Clone
    where
        Ingress: Io + Unpin + ExtensionsRef,
        Egress: Io + Unpin + ExtensionsRef,
    {
        let settings = self.state.load_full();
        // A cancelled flow scope ends idle peeks, but a started protocol
        // message is never passed through unseen because the flow is closing.
        let peek_policy = PeekPolicy::FAIL_OPEN.with_cancelled_partial(PeekAction::Wait);

        let http_mitm_svc = HttpMitmRelay::new(scope.clone()).with_http_middleware(
            self.http_relay_middleware(scope.clone(), within_connect_tunnel, settings.clone()),
        );
        // `promote_passthrough` is ONLY safe on a raw kernel-flow ↔
        // NWConnection bridge — see `PromoteHandle`'s safety contract.
        // Inside TLS / HTTP MITM the bridge carries post-decryption
        // cleartext, but the underlying kernel flow + NWConnection
        // still carry mutually-undecryptable TLS bytes, so a cutover
        // there would forward garbage. Wrap the outer fallbacks
        // (non-TLS plain traffic, SNI-excluded TLS passthrough);
        // leave the inner fallback (post-TLS-MITM cleartext) as plain
        // `IoForwardService`.
        let plain_passthrough = MapOutput::new(IoForwardService::new(scope.clone()), drop);
        let promote_passthrough = PromoteLayer::new().into_layer(plain_passthrough.clone());

        let inner_http_router = HttpPeekRouter::new(http_mitm_svc.clone())
            .with_peek_policy(peek_policy)
            .with_fallback(plain_passthrough);
        let outer_http_router = HttpPeekRouter::new(http_mitm_svc)
            .with_peek_policy(peek_policy)
            .with_fallback(promote_passthrough.clone());

        let excluded_domains =
            crate::policy::DomainExclusionList::new(settings.exclude_domains.iter());
        let tls_mitm_relay_policy = TlsMitmRelayPolicyLayer::new(scope.clone())
            .with_excluded_domains(excluded_domains)
            .with_fallback(promote_passthrough);

        let app_mitm_layer = PeekTlsClientHelloService::new(
            (tls_mitm_relay_policy, settings.tls_mitm_relay.clone()).into_layer(inner_http_router),
        )
        .with_peek_policy(peek_policy)
        .with_fallback(outer_http_router);

        // Peekers judge what a server-first peer sends; the flow scope bounds the wait.
        if within_connect_tunnel {
            return Either::A(ConsumeErrLayer::trace_as_debug().into_layer(app_mitm_layer));
        }

        let socks5_mitm_relay = Socks5MitmRelayService::new(scope, app_mitm_layer.clone());
        let mitm_svc = Socks5PeekRouter::new(socks5_mitm_relay)
            .with_peek_policy(peek_policy)
            .with_fallback(app_mitm_layer);

        Either::B(ConsumeErrLayer::trace_as_debug().into_layer(mitm_svc))
    }

    #[allow(clippy::needless_pass_by_value)]
    fn http_relay_middleware<S>(
        &self,
        scope: WeakScope,
        within_connect_tunnel: bool,
        settings: Arc<LiveSettings>,
    ) -> impl Layer<S, Service: Service<Request, Output = Response, Error = BoxError> + Clone>
    + Send
    + Sync
    + 'static
    + Clone
    where
        S: Service<Request, Output = Response, Error = BoxError>,
    {
        let excluded_domains =
            crate::policy::DomainExclusionList::new(settings.exclude_domains.iter());
        let html_badge_layer = crate::http::html::HtmlBadgeLayer::new()
            .with_enabled(settings.html_badge_enabled)
            .with_badge_label(&settings.html_badge_label)
            .with_excluded_domains(excluded_domains);

        let nested_mitm = self.clone();
        let ca_crt_pem = settings.ca_crt_pem.clone();

        (
            MapResponseBodyLayer::new_boxed_streaming_body(),
            crate::http::html::response_layers(html_badge_layer),
            SetResponseHeaderLayer::if_not_present_typed(
                crate::http::headers::XRamaTransparentProxyObservedHeader::new(),
            ),
            DemoTraceTrafficLayer,
            SetRequestHeaderLayer::if_not_present_typed(
                crate::http::headers::XRamaTransparentProxyObservedHeader::new(),
            ),
            HttpUpgradeMitmRelayLayer::new(
                scope.clone(),
                (
                    rama::proxy::masque::connect_udp::mitm::ConnectUdpRelayRequestMatcher::new(
                        (
                            rama::layer::MapErrLayer::into_box_error(),
                            MapOutputLayer::new(drop),
                        )
                            .into_layer(
                                rama::proxy::masque::connect_udp::mitm::relay(scope.clone()),
                            ),
                    ),
                    HttpWebSocketRelayServiceRequestMatcher::new(WebSocketRelayService::new(
                        DemoTraceTrafficLayer.into_layer(MirrorService::new()),
                    )),
                    HttpProxyConnectRelayServiceRequestMatcher::new(if within_connect_tunnel {
                        // CONNECT tunnel inner stream — post-HTTP-decoding,
                        // NOT a raw kernel-flow bridge. Do not promote here;
                        // see `PromoteHandle`'s safety contract.
                        (ConsumeErrLayer::trace_as_debug(), MapOutputLayer::new(drop))
                            .into_layer(IoForwardService::new(scope))
                            .boxed()
                    } else {
                        nested_mitm.new_bridge_service(scope, true).boxed()
                    }),
                ),
            ),
            DpiProxyCredentialExtractorLayer::new(),
            HijackLayer::new(
                DomainMatcher::exact(HIJACK_DOMAIN),
                Arc::new(crate::http::hijack::new_service(ca_crt_pem)),
            ),
            ArcLayer::new(),
        )
    }
}

#[derive(Clone)]
pub(super) struct TcpInterceptService {
    mitm: DemoTcpMitmService,
    reservation: ConcurrencyReservation,
}

impl Service<BridgeIo<TcpFlow, NwTcpStream>> for TcpInterceptService {
    type Output = ();
    type Error = Infallible;

    async fn serve(
        &self,
        bridge: BridgeIo<TcpFlow, NwTcpStream>,
    ) -> Result<Self::Output, Self::Error> {
        let Bridge { ingress, egress } = bridge;

        // The egress NWConnection is already established by Swift — no TcpConnector needed.
        let permit = self.reservation.activate();
        ingress.extensions().insert(permit);

        let flow_scope = ingress.scope().cloned().unwrap_or_default();
        let mitm_svc = self.mitm.new_bridge_service(flow_scope, false);

        mitm_svc.serve(Bridge { ingress, egress }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::utils::octets::{kib, mib};
    use rama::{ServiceInput, crypto::cert::boring::generate_certificate_authority_x509};
    use std::sync::RwLock;
    use tokio::{
        io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, duplex},
        sync::oneshot,
    };

    #[derive(Debug, Default, Clone)]
    struct CaptureSink(Arc<RwLock<Vec<String>>>);

    impl KeyLogSink for CaptureSink {
        fn write_line(&self, line: &str) {
            self.0.write().unwrap().push(line.to_owned());
        }

        fn acquire(&self) {}

        fn release(&self) {}
    }

    fn write(intent: &KeyLogIntent, line: &str) {
        let KeyLogIntent::Custom(sink) = intent else {
            panic!("custom keylog intent");
        };
        sink.write_line(line);
    }

    #[test]
    fn process_keylog_sink_is_shared_by_every_engine() {
        let first = process_keylog_sink().unwrap();
        let second = process_keylog_sink().unwrap();
        assert!(Arc::ptr_eq(&first, &second), "one sink, one writer thread");
    }

    #[test]
    fn engine_keylog_switches_are_independent_over_one_shared_sink() {
        let lines = CaptureSink::default();
        let shared: Arc<dyn KeyLogSink> = Arc::new(lines.clone());

        let (old_intent, old_toggle) = engine_keylog(&shared);
        old_toggle.enable();
        let (new_intent, new_toggle) = engine_keylog(&shared);
        assert!(!new_toggle.is_enabled(), "a new engine starts off");
        assert!(
            old_toggle.is_enabled(),
            "starting a new engine leaves the old one on"
        );

        write(&old_intent, "old-on");
        write(&new_intent, "new-off");
        assert_eq!(*lines.0.read().unwrap(), ["old-on"]);

        old_toggle.disable();
        old_toggle.enable();
        assert!(
            !new_toggle.is_enabled(),
            "the old handle cannot switch the new engine"
        );

        new_toggle.enable();
        old_toggle.disable();
        assert!(
            new_toggle.is_enabled(),
            "the old handle cannot switch the new engine off"
        );
        write(&old_intent, "old-off");
        write(&new_intent, "new-on");
        assert_eq!(*lines.0.read().unwrap(), ["old-on", "new-on"]);
    }

    #[tokio::test]
    async fn http_response_drains_after_client_write_half_close() {
        // Build the real application router without reading or changing the system keychain.
        let (cert, key) = generate_certificate_authority_x509(&Default::default()).unwrap();
        let settings = LiveSettings {
            server_auth: crate::tls::server_auth::DemoServerAuth::new(&Default::default()).unwrap(),
            html_badge_enabled: false,
            html_badge_label: String::new(),
            exclude_domains: Vec::new(),
            ca_crt_pem: cert.to_pem().unwrap().into(),
            tls_mitm_relay: TlsMitmRelay::new_cached_in_memory(cert, key),
            tls_keylog_toggle: ToggleableKeyLogSink::new(NoopKeyLogSink).toggle(),
        };
        let mitm = DemoTcpMitmService {
            state: Arc::new(arc_swap::ArcSwap::from_pointee(settings)),
        };

        for within_connect_tunnel in [false, true] {
            for body_len in [kib(64), mib(1)] {
                for eager_buffered in [false, true] {
                    tokio::time::timeout(Duration::from_secs(10), async {
                        let body: Vec<u8> = (0..body_len).map(|i| (i % 251) as u8).collect();
                        let request_headers = format!(
                            "POST /octet-stream HTTP/1.1\r\nHost: upstream.test\r\n\
                             Content-Type: application/octet-stream\r\n\
                             Content-Length: {body_len}\r\nConnection: close\r\n\r\n"
                        );
                        // Streaming exercises backpressure; eager buffering puts the complete
                        // request and FIN before the router's very first poll.
                        let ingress_capacity = if eager_buffered {
                            request_headers.len() + body.len() + 1
                        } else {
                            4096
                        };
                        let (mut client, ingress) = duplex(ingress_capacity);
                        let (egress, origin) = duplex(4096);
                        let relay =
                            mitm.new_bridge_service(WeakScope::detached(), within_connect_tunnel);
                        let (write_closed, after_write_close) = oneshot::channel();
                        let (responding, response_started) = oneshot::channel();

                        if eager_buffered {
                            client.write_all(request_headers.as_bytes()).await.unwrap();
                            client.write_all(&body).await.unwrap();
                            client.shutdown().await.unwrap();
                        }
                        let client_exchange = async {
                            if !eager_buffered {
                                client.write_all(request_headers.as_bytes()).await.unwrap();
                                client.write_all(&body).await.unwrap();
                                client.shutdown().await.unwrap();
                            }
                            write_closed.send(()).unwrap();
                            if !eager_buffered {
                                response_started.await.unwrap();
                                // Exercise backpressure while response bytes are waiting to drain.
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                            let mut response = Vec::new();
                            client.read_to_end(&mut response).await.unwrap();
                            let boundary = response
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .expect("complete response headers");
                            let headers = std::str::from_utf8(&response[..boundary]).unwrap();
                            assert!(headers.starts_with("HTTP/1.1 200 OK\r\n"), "{headers}");
                            assert!(
                                headers
                                    .to_ascii_lowercase()
                                    .contains("x-rama-tproxy-observed:")
                            );
                            assert_eq!(&response[boundary + 4..], body.as_slice());
                        };
                        let origin_exchange = async {
                            // A separately framed upstream, independent of HTTP server EOF defaults.
                            let mut origin = BufReader::new(origin);
                            let mut headers = String::new();
                            loop {
                                let start = headers.len();
                                assert_ne!(origin.read_line(&mut headers).await.unwrap(), 0);
                                if &headers[start..] == "\r\n" {
                                    break;
                                }
                            }
                            assert!(headers.starts_with("POST /octet-stream HTTP/1.1\r\n"));
                            assert!(
                                headers
                                    .to_ascii_lowercase()
                                    .contains(&format!("content-length: {body_len}\r\n"))
                            );
                            let mut received = vec![0; body_len];
                            origin.read_exact(&mut received).await.unwrap();
                            assert_eq!(received, body);
                            after_write_close.await.unwrap();
                            // The response is deliberately unavailable until after the client's FIN.
                            if !eager_buffered {
                                responding.send(()).unwrap();
                            }
                            let headers = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                                 Content-Length: {body_len}\r\nConnection: close\r\n\r\n"
                            );
                            origin.write_all(headers.as_bytes()).await.unwrap();
                            origin.write_all(&received).await.unwrap();
                            origin.shutdown().await.unwrap();
                        };
                        let (result, (), ()) = tokio::join!(
                            relay.serve(Bridge::io(
                                ServiceInput::new(ingress),
                                ServiceInput::new(egress)
                            )),
                            client_exchange,
                            origin_exchange,
                        );
                        result.unwrap();
                    })
                    .await
                    .expect("HTTP half-close exchange and relay must finish");
                }
            }
        }
    }
}
