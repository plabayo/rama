#![expect(
    clippy::allow_attributes,
    reason = "feature-gated dead_code: variants used by some build configs but not others"
)]

use std::{sync::Arc, time::Duration};

use rama::{
    error::{BoxError, ErrorContext},
    extensions::Extensions,
    http::{
        self, HeaderMap,
        conn::LocalH2Settings,
        core::{
            h2::frame::EarlyFrameCapture,
            h3::observation::{FirstRequestObservation, H3Observer},
        },
        fingerprint::{AkamaiH2, Ja4H},
        headers::{HeaderMapExt as _, SecFetchMode, SecPurpose},
        proto::{
            h2::PseudoHeaderOrder,
            h3::observation::{H3ObservationSnapshot, H3RequestObservation, SettingsStatus},
        },
        request::HttpRequestParts,
    },
    net::{
        AuthorityInputExt, Protocol, ProtocolInputExt,
        address::{
            HostWithPort,
            ip::geo::{IpGeoDb, IpGeoInfo},
        },
        forwarded::ForwardedClientExt as _,
        stream::SocketInfo,
    },
    quic::{
        QuicConnectionInfo,
        proto::{
            Version as QuicVersion,
            capture::{CaptureCompleteness, QuicObservation},
        },
    },
    telemetry::tracing,
    tls::{
        ExtensionId,
        client::{ClientHello, ClientHelloExtension, ECHClientHello},
        fingerprint::{Ja3, Ja4, PeetPrint},
        server::ServerClientHellos,
    },
    ua::{UserAgent, profile::model::http::Http2Settings},
};
use serde::Serialize;
use tokio::time::Instant;

use super::State;

#[derive(Debug, Clone, Default, Serialize)]
#[allow(
    dead_code,
    reason = "deserialize-only fields kept for schema compatibility"
)]
pub(super) enum ResourceType {
    #[default]
    Document,
    Xhr,
    Form,
}

impl std::fmt::Display for ResourceType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Document => write!(f, "document"),
            Self::Xhr => write!(f, "xhr"),
            Self::Form => write!(f, "form"),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
#[allow(
    dead_code,
    reason = "deserialize-only fields kept for schema compatibility"
)]
pub(super) enum Initiator {
    #[default]
    Navigator,
    Fetch,
    XMLHttpRequest,
    Form,
    Ws,
}

impl std::fmt::Display for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Navigator => write!(f, "navigator"),
            Self::Fetch => write!(f, "fetch"),
            Self::XMLHttpRequest => write!(f, "xmlhttprequest"),
            Self::Form => write!(f, "form"),
            Self::Ws => write!(f, "ws"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct DataSource {
    pub(super) name: String,
    pub(super) version: String,
}

impl Default for DataSource {
    fn default() -> Self {
        Self {
            name: rama::utils::info::NAME.to_owned(),
            version: rama::utils::info::VERSION.to_owned(),
        }
    }
}

#[derive(Debug, Default, Clone, Serialize)]
pub(super) struct UserAgentInfo {
    pub(super) user_agent: String,
    pub(super) kind: Option<String>,
    pub(super) version: Option<usize>,
    pub(super) platform: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct RequestInfo {
    pub(super) version: String,
    pub(super) scheme: String,
    pub(super) authority: String,
    pub(super) method: String,
    pub(super) fetch_mode: SecFetchMode,
    pub(super) purpose: Option<SecPurpose>,
    pub(super) resource_type: ResourceType,
    pub(super) initiator: Initiator,
    pub(super) path: String,
    pub(super) uri: String,
    pub(super) peer_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) geo: Option<IpGeoInfo>,
}

pub(super) async fn get_user_agent_info(extensions: &Extensions) -> UserAgentInfo {
    extensions
        .get_ref()
        .map(|ua: &UserAgent| UserAgentInfo {
            user_agent: ua.header_str().to_owned(),
            kind: ua.info().map(|info| info.kind.to_string()),
            version: ua.info().and_then(|info| info.version),
            platform: ua.platform().map(|v| v.to_string()),
        })
        .unwrap_or_default()
}

pub(super) async fn get_request_info<R>(
    fetch_mode: SecFetchMode,
    resource_type: ResourceType,
    initiator: Initiator,
    req: &R,
    geo_db: Option<&IpGeoDb>,
) -> Result<RequestInfo, BoxError>
where
    R: HttpRequestParts + AuthorityInputExt + ProtocolInputExt,
{
    let authority = req
        .authority()
        .context("get or compose request authority")?;
    let protocol = req.protocol().unwrap_or(&Protocol::HTTP);
    let mut uri = req.uri().clone();
    let rama::net::address::HostWithOptPort { host, port } =
        authority.clone().without_default_port_for(Some(protocol));
    uri.set_scheme(protocol.clone())
        .set_host(host)
        .set_port(port);

    let client_ip = rama::net::client_ip::client_ip(&req);
    let geo = geo_db.and_then(|db| client_ip.and_then(|ip| db.resolve(ip)));

    Ok(RequestInfo {
        version: format!("{:?}", req.version()),
        scheme: protocol.to_string(),
        authority: authority.to_string(),
        method: req.method().as_str().to_owned(),
        fetch_mode: req.headers().typed_get().unwrap_or(fetch_mode),
        purpose: req.headers().typed_get(),
        resource_type,
        initiator,
        path: req.uri().path_or_root().into_owned(),
        uri: uri.to_string(),
        peer_addr: req
            .forwarded_client_socket_addr()
            .map(|addr| addr.to_string())
            .or_else(|| req.forwarded_client_ip().map(|ip| ip.to_string()))
            .or_else(|| {
                SocketInfo::ingress(req.extensions()).map(|v| {
                    let peer = v.peer_addr();
                    HostWithPort::new(peer.ip_addr().into(), peer.port()).to_string()
                })
            }),
        geo,
    })
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Ja4HInfo {
    pub(super) hash: String,
    pub(super) human_str: String,
}

pub(super) fn get_ja4h_info(req: &impl HttpRequestParts) -> Option<Ja4HInfo> {
    Ja4H::compute(req)
        .inspect_err(|err| tracing::error!("ja4h compute failure: {err:?}"))
        .ok()
        .map(|ja4h| Ja4HInfo {
            hash: format!("{ja4h}"),
            human_str: format!("{ja4h:?}"),
        })
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct AkamaiH2Info {
    pub(super) hash: String,
    pub(super) human_str: String,
}

pub(super) fn get_akamai_h2_info(ext: &Extensions) -> Option<AkamaiH2Info> {
    AkamaiH2::compute(ext)
        .inspect_err(|err| tracing::error!("akamai h2 compute failure: {err:?}"))
        .ok()
        .map(|akamai_h2| AkamaiH2Info {
            hash: format!("{akamai_h2}"),
            human_str: format!("{akamai_h2:?}"),
        })
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct HttpInfo {
    pub(super) headers: Vec<(String, String)>,
    pub(super) version: http::Version,
    pub(super) initiator: Initiator,
    pub(super) h2_settings: Option<H2Report>,
    pub(super) h3: Option<Http3Info>,
    pub(super) quic: Option<Arc<QuicObservation>>,
    pub(super) quic_connection: Option<QuicConnectionDetails>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct H2Report {
    #[serde(flatten)]
    pub(super) client: Http2Settings,
    pub(super) local_settings: Option<Arc<LocalH2Settings>>,
}

/// Negotiated facts are independent of whether first-flight capture is enabled.
#[derive(Debug, Clone, Copy, Serialize)]
pub(super) struct QuicConnectionDetails {
    pub(super) version: QuicVersion,
    pub(super) original_version: QuicVersion,
    pub(super) early_data_keys_enabled: bool,
    pub(super) handshake_mtu: u16,
    pub(super) handshake_rtt_us: u128,
}

/// FP waits for native publication while keeping the decoded request snapshot immutable.
#[derive(Debug, Clone)]
pub(super) struct Http3Info {
    pub(super) request: Arc<H3RequestObservation>,
    pub(super) connection: Arc<H3ObservationSnapshot>,
    pub(super) settings_status: SettingsStatus,
    pub(super) pseudo_headers: Option<PseudoHeaderOrder>,
}

impl Serialize for Http3Info {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.request
            .view(
                &self.connection,
                self.settings_status,
                self.pseudo_headers.as_ref(),
            )
            .serialize(serializer)
    }
}

pub(super) async fn http3_info(ext: &Extensions) -> Option<Http3Info> {
    let request = ext.get_arc::<H3RequestObservation>()?;
    let (connection, settings_status) = match ext.get_ref::<H3Observer>() {
        Some(observer) => match observer
            .first_request(Instant::now() + Duration::from_millis(250))
            .await
        {
            FirstRequestObservation::Ready(value) => (value, SettingsStatus::Received),
            FirstRequestObservation::TimedOut(value) => (value, SettingsStatus::TimedOut),
            FirstRequestObservation::Closed { snapshot, .. } => (snapshot, SettingsStatus::Closed),
        },
        None => (request.connection.clone(), SettingsStatus::Unavailable),
    };
    // The request handle outlives its weak observer, including after driver closure.
    let (connection, settings_status) = match request.first_request.get() {
        Some(published) => (published.clone(), SettingsStatus::Received),
        None => (connection, settings_status),
    };
    Some(Http3Info {
        request: request.clone(),
        settings_status: settings_status.for_snapshot(&connection),
        connection,
        pseudo_headers: ext.get_ref::<PseudoHeaderOrder>().cloned(),
    })
}

pub(super) async fn get_http_info_and_capture(
    state: &State,
    headers: HeaderMap,
    ext: &Extensions,
    http_version: http::Version,
    initiator: Initiator,
) -> Result<HttpInfo, BoxError> {
    let original_headers = headers;
    let h3 = if http_version == http::Version::HTTP_3 {
        http3_info(ext).await
    } else {
        None
    };
    let quic = ext.get_arc::<QuicObservation>();
    let quic_connection = ext
        .get_ref::<QuicConnectionInfo>()
        .map(|info| QuicConnectionDetails {
            version: info.version,
            original_version: info.original_version,
            early_data_keys_enabled: info.early_data_keys_enabled,
            handshake_mtu: info.handshake_mtu,
            handshake_rtt_us: info.handshake_rtt.as_micros(),
        });

    let h2_settings = match http_version {
        http::Version::HTTP_2 => Some(H2Report {
            local_settings: ext.get_arc(),
            client: Http2Settings {
                http_pseudo_headers: ext.get_ref::<PseudoHeaderOrder>().cloned(),
                early_frames: ext.get_ref::<EarlyFrameCapture>().cloned(),
            },
        }),
        _ => None,
    };

    if let Some(storage) = state.storage.as_ref() {
        storage.submit(ext, h3.as_ref());
    }

    let headers: Vec<_> = original_headers
        .into_ordered_iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                std::str::from_utf8(value.as_bytes())
                    .map(|s| s.to_owned())
                    .unwrap_or_else(|_| format!("0x{:x?}", value.as_bytes())),
            )
        })
        .collect();

    Ok(HttpInfo {
        headers,
        version: http_version,
        initiator,
        h2_settings,
        h3,
        quic,
        quic_connection,
    })
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TlsDisplayInfo {
    pub(super) transport: &'static str,
    pub(super) completeness: Option<CaptureCompleteness>,
    pub(super) ja4: Ja4DisplayInfo,
    pub(super) ja3: Ja3DisplayInfo,
    pub(super) peet: PeetDisplayInfo,
    pub(super) protocol_version: String,
    pub(super) cipher_suites: Vec<String>,
    pub(super) compression_algorithms: Vec<String>,
    pub(super) extensions: Vec<TlsDisplayInfoExtension>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Ja4DisplayInfo {
    pub(super) full: String,
    pub(super) hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct Ja3DisplayInfo {
    pub(super) full: String,
    pub(super) hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct PeetDisplayInfo {
    pub(super) full: String,
    pub(super) hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct TlsDisplayInfoExtension {
    pub(super) id: String,
    pub(super) data: Option<TlsDisplayInfoExtensionData>,
}

#[derive(Debug, Clone, Serialize)]
pub(super) enum TlsDisplayInfoExtensionData {
    Single(String),
    Multi(Vec<String>),
}

fn multi<T: ToString>(v: &[T]) -> Option<TlsDisplayInfoExtensionData> {
    Some(TlsDisplayInfoExtensionData::Multi(
        v.iter().map(|s| s.to_string()).collect(),
    ))
}

pub(super) fn tls_display_views(
    extensions: &Extensions,
    hellos: &ServerClientHellos<'_>,
) -> Result<(Option<TlsDisplayInfo>, Option<TlsDisplayInfo>), BoxError> {
    Ok((
        hellos
            .wire()
            .map(|hello| tls_display_info(extensions, hello))
            .transpose()?,
        hellos
            .ech_inner()
            .map(|hello| tls_display_info(extensions, hello))
            .transpose()?,
    ))
}

fn tls_display_info(
    extensions: &Extensions,
    hello: &ClientHello,
) -> Result<TlsDisplayInfo, BoxError> {
    // TLS fingerprint display distinguishes the QUIC and TCP ClientHello namespaces.
    let from_quic = hello
        .extensions()
        .iter()
        .any(|ext| ext.id() == ExtensionId::QUIC_TRANSPORT_PARAMETERS);
    let ja4 = Ja4::compute_from_client_hello(hello).context("ja4 compute")?;
    let ja3 = Ja3::compute_from_client_hello(hello).context("ja3 compute")?;
    let peet = PeetPrint::compute_from_client_hello(hello).context("peet print compute")?;

    Ok(TlsDisplayInfo {
        transport: if from_quic { "quic" } else { "tcp" },
        completeness: extensions
            .get_ref::<QuicObservation>()
            .map(|value| value.completeness),
        ja4: Ja4DisplayInfo {
            full: format!("{ja4:?}"),
            hash: format!("{ja4}"),
        },
        ja3: Ja3DisplayInfo {
            full: format!("{ja3}"),
            hash: format!("{ja3:x}"),
        },
        peet: PeetDisplayInfo {
            full: format!("{peet:?}"),
            hash: format!("{peet}"),
        },
        protocol_version: hello.protocol_version().to_string(),
        cipher_suites: hello
            .cipher_suites()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        compression_algorithms: hello
            .compression_algorithms()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>(),
        extensions: hello
            .extensions()
            .iter()
            .map(|extension| match extension {
                ClientHelloExtension::ServerName(server_name) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: server_name
                        .as_ref()
                        .map(|name| TlsDisplayInfoExtensionData::Single(name.to_string())),
                },
                ClientHelloExtension::SignatureAlgorithms(v)
                | ClientHelloExtension::DelegatedCredentials(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: multi(v),
                },
                ClientHelloExtension::SupportedVersions(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: multi(v),
                },
                ClientHelloExtension::ApplicationLayerProtocolNegotiation(v) => {
                    TlsDisplayInfoExtension {
                        id: extension.id().to_string(),
                        data: multi(v),
                    }
                }
                ClientHelloExtension::ApplicationSettings { protocols, .. } => {
                    TlsDisplayInfoExtension {
                        id: extension.id().to_string(),
                        data: multi(protocols),
                    }
                }
                ClientHelloExtension::SupportedGroups(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: multi(v),
                },
                ClientHelloExtension::ECPointFormats(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: multi(v),
                },
                ClientHelloExtension::CertificateCompression(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: multi(v),
                },
                ClientHelloExtension::RecordSizeLimit(v)
                | ClientHelloExtension::ServerPaddingRequest(v) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: Some(TlsDisplayInfoExtensionData::Single(v.to_string())),
                },
                ClientHelloExtension::EncryptedClientHello(ech) => TlsDisplayInfoExtension {
                    id: extension.id().to_string(),
                    data: match ech {
                        ECHClientHello::Outer(hello) => {
                            Some(TlsDisplayInfoExtensionData::Multi(vec![
                                hello.cipher_suite.to_string(),
                                hello.config_id.to_string(),
                                rama::utils::fmt::hex(&hello.enc)
                                    .with_prefix(true)
                                    .to_string(),
                                rama::utils::fmt::hex(&hello.payload)
                                    .with_prefix(true)
                                    .to_string(),
                            ]))
                        }
                        ECHClientHello::Inner => None,
                    },
                },
                ClientHelloExtension::Opaque { id, data } => TlsDisplayInfoExtension {
                    id: id.to_string(),
                    data: if data.is_empty() {
                        None
                    } else {
                        Some(TlsDisplayInfoExtensionData::Single(
                            rama::utils::fmt::hex(data).with_prefix(true).to_string(),
                        ))
                    },
                },
            })
            .collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod observation_tests {
    use std::{
        future::{Future as _, poll_fn},
        num::NonZeroUsize,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    use rama::{
        Service as _,
        bytes::BytesMut,
        extensions::{ExtensionsRef as _, Ingress},
        graceful::WeakScope,
        http::{
            Body, BodyExtractExt as _, Request, Version,
            core::h3::{
                connection::Config,
                qpack::{Encoder, EncoderConfig},
                server,
            },
            proto::h3::{FrameHeader, FrameType},
            service::web::response::IntoResponse as _,
        },
        net::address::SocketAddress,
        quic::{ClientConfig, Endpoint, ServerConfig, TransportConfig, tls::TlsOptions},
        rt::spawn,
        serve::service::echo::EchoServiceBuilder,
        tls::{
            client::TlsClientConfig,
            server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
        },
        udp::test_utils::MemoryDatagramSocket,
    };

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn observation_fp_waits_for_settings_and_echo_and_fp_report_ja4_quic() {
        tokio::time::timeout(Duration::from_secs(20), async {
            let identity =
                ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
            let server_tls = TlsServerConfig::new()
                .with_alpn([b"h3".as_slice().into()].into_iter().collect())
                .with_server_auth(identity.clone());
            let client_tls = TlsClientConfig::new()
                .with_alpn([b"h3".as_slice().into()].into_iter().collect())
                .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
                .unwrap();
            let mut server_config =
                ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default()).unwrap();
            server_config.set_capture(Default::default());
            let mut client_config =
                ClientConfig::try_from_rama_tls(&client_tls, TlsOptions::default()).unwrap();
            let mut transport = TransportConfig::default();
            Config::default()
                .configure_transport(&mut transport)
                .unwrap();
            let transport = Arc::new(transport);
            server_config.set_transport_config(transport.clone());
            client_config.set_transport_config(transport);
            let (server_socket, client_socket) = MemoryDatagramSocket::pair(
                SocketAddress::local_ipv4(443),
                SocketAddress::local_ipv4(444),
                NonZeroUsize::MIN,
            );
            let server_endpoint = Endpoint::build(WeakScope::detached())
                .with_server_config(server_config)
                .with_datagram_socket(server_socket)
                .unwrap();
            let client_endpoint = Endpoint::build(WeakScope::detached())
                .with_datagram_socket(client_socket)
                .unwrap();
            let accepting = spawn({
                let endpoint = server_endpoint.clone();
                async move { endpoint.accept().await.unwrap().await.unwrap() }
            });
            let client = client_endpoint
                .connect_with(
                    client_config,
                    server_endpoint.local_addr().unwrap(),
                    "localhost",
                )
                .unwrap()
                .await
                .unwrap();
            let connection = accepting.await.unwrap();
            let (mut server, driver) = server::handshake(
                connection.clone(),
                Config {
                    observation: Some(Default::default()),
                    ..Config::default()
                },
            )
            .unwrap();
            let driver = spawn(driver.run());
            let (mut send, _receive) = client.open_bi().await.unwrap();
            let mut encoder = Encoder::before_peer_settings(EncoderConfig::default());
            let section = encoder
                .encode(
                    u64::from(send.id()),
                    [
                        (":method", "GET"),
                        (":scheme", "https"),
                        (":authority", "localhost"),
                        (":path", "/"),
                    ],
                )
                .unwrap();
            let mut wire = BytesMut::new();
            FrameHeader::new(FrameType::HEADERS, section.len() as u64)
                .encode(&mut wire)
                .unwrap();
            wire.extend_from_slice(&section);
            send.write_all(&wire).await.unwrap();
            send.finish().unwrap();
            let (request, _response) = server.accept().await.unwrap().resolve().await.unwrap();
            request
                .extensions()
                .insert(Ingress(connection.extensions().clone()));
            let ext = request.extensions().clone();
            let timed_out = http3_info(&ext).await.unwrap();
            assert!(matches!(
                timed_out.settings_status,
                SettingsStatus::TimedOut
            ));
            let mut waiting = pin!(http3_info(&ext));
            assert!(
                poll_fn(|_| Poll::Ready(
                    waiting
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                ))
                .await
            );
            let mut control = client.open_uni().await.unwrap();
            control.write_all(&[0, 4, 0]).await.unwrap();
            let captured = waiting.await.unwrap();
            assert!(matches!(captured.settings_status, SettingsStatus::Received));
            assert!(captured.connection.completeness.settings);
            assert!(captured.request.connection.settings.is_none());
            let http = get_http_info_and_capture(
                &State {
                    data_source: Default::default(),
                    probe_http3: false,
                    storage: None,
                    storage_auth: None,
                    geo_db: None,
                    sites: None,
                },
                HeaderMap::new(),
                &ext,
                Version::HTTP_3,
                Initiator::Fetch,
            )
            .await
            .unwrap();
            let negotiated = http.quic_connection.unwrap();
            let native = connection
                .extensions()
                .get_ref::<QuicConnectionInfo>()
                .unwrap();
            assert_eq!(negotiated.version, native.version);
            assert_eq!(negotiated.original_version, native.original_version);
            let (tls, _) =
                tls_display_views(&ext, &ServerClientHellos::from_extensions(&ext)).unwrap();
            let tls = tls.unwrap();
            assert!(tls.ja4.hash.starts_with('q'), "{}", tls.ja4.hash);
            let echo_request = Request::builder()
                .uri("https://localhost/")
                .version(Version::HTTP_3)
                .body(Body::empty())
                .unwrap();
            echo_request.extensions().insert(Ingress(ext.clone()));
            let response = EchoServiceBuilder::new()
                .build_http(WeakScope::detached())
                .serve(echo_request)
                .await
                .unwrap()
                .into_response();
            let json: serde_json::Value = response.try_into_json().await.unwrap();
            assert_eq!(
                json["quic_connection"]["version"]["raw"],
                format!("0x{:08x}", native.version.as_u32())
            );
            assert_eq!(
                json["quic_connection"]["original_version"]["raw"],
                format!("0x{:08x}", native.original_version.as_u32())
            );
            assert!(
                json["tls"]["ja4"]["hash"]
                    .as_str()
                    .unwrap()
                    .starts_with('q')
            );
            let retained = ext.clone();
            let published = captured.request.first_request.get().unwrap().clone();
            drop(request);
            drop(_response);
            drop(server);
            client.close(0u32, b"test complete");
            driver.await.unwrap().unwrap();
            assert!(matches!(
                retained
                    .get_ref::<H3Observer>()
                    .unwrap()
                    .first_request(Instant::now())
                    .await,
                FirstRequestObservation::Closed { .. }
            ));
            let after_close = http3_info(&retained).await.unwrap();
            assert!(Arc::ptr_eq(&published, &after_close.connection));
            assert!(matches!(
                after_close.settings_status,
                SettingsStatus::Received
            ));

            let without_observer = Extensions::new();
            without_observer.insert((*captured.request).clone());
            let after_close = http3_info(&without_observer).await.unwrap();
            assert!(Arc::ptr_eq(&published, &after_close.connection));
            assert!(matches!(
                after_close.settings_status,
                SettingsStatus::Received
            ));
            tokio::join!(client_endpoint.shutdown(), server_endpoint.shutdown());
        })
        .await
        .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use rama::extensions::ExtensionsRef as _;

    use rama::{
        net::tls::ServerName,
        tls::{CipherSuite, CompressionAlgorithm, ProtocolVersion},
    };

    use super::*;

    #[tokio::test]
    async fn fingerprint_report_omits_the_server_local_client_zone() {
        let request = http::Request::builder()
            .uri("http://example.test/")
            .body(())
            .unwrap();
        request
            .extensions()
            .insert(SocketInfo::new(None, "[fe80::1%3]:1234".parse().unwrap()));
        let report = get_request_info(
            SecFetchMode::Navigate,
            ResourceType::Document,
            Initiator::Navigator,
            &request,
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.peer_addr.as_deref(), Some("[fe80::1]:1234"));
    }

    #[test]
    fn an_ip_literal_server_name_is_displayed_as_its_address() {
        let hello = ClientHello::new(
            ProtocolVersion::TLSv1_2,
            vec![CipherSuite::from(0x1301)],
            vec![CompressionAlgorithm::from(0)],
            vec![ClientHelloExtension::ServerName(Some(ServerName::from(
                IpAddr::from([10, 20, 30, 40]),
            )))],
        );
        let info = tls_display_info(&Extensions::new(), &hello).unwrap();
        assert!(matches!(
            &info.extensions[0].data,
            Some(TlsDisplayInfoExtensionData::Single(ip)) if ip == "10.20.30.40"
        ));
    }
}
