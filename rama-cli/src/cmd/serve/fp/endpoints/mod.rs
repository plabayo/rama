mod http3;
mod report;
mod tls;
mod websocket;

use std::{sync::LazyLock, time::SystemTime};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use itertools::Itertools as _;
use rama::{
    crypto::digest::sha256_slices,
    error::BoxError,
    extensions::ExtensionsRef,
    graceful::{Cause, scope_context},
    http::{
        BodyExtractExt, Response, StatusCode,
        headers::{
            ContentSecurityPolicy, ContentType, HashAlgorithm, SecFetchMode, SourceList,
            all_client_hints,
        },
        proto::h2,
        protocols::html::*,
        request::Parts,
        service::web::{
            extract::{Body, Path, Query, State as StateParam},
            response::{self, AppendHeaders, ErrorResponse, IntoResponse, Json},
        },
        ws::handshake::server::ServerWebSocket,
    },
    net::{
        AuthorityInputExt as _, Protocol,
        address::{Host, ip::geo::IpGeoInfo},
    },
    quic::QuicHandshakeParameters,
    telemetry::tracing,
    tls::server::NegotiatedTlsInfo,
    tls::server::ServerClientHellos,
    ua::profile::model::{http::Http2Settings, js::JsProfileWebApis, ua::UserAgentSourceInfo},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    State, StorageAuthorized,
    data::{
        DataSource, Initiator, RequestInfo, ResourceType, TlsDisplayInfo,
        TlsDisplayInfoExtensionData, UserAgentInfo, get_http_info_and_capture, get_ja4h_info,
        get_request_info, get_user_agent_info, tls_display_views,
    },
    sites::SiteGrant,
};

//------------------------------------------
// endpoints: navigations
//------------------------------------------

pub(super) async fn get_consent() -> impl IntoResponse {
    (
        // Two fixed, short-lived values let the next navigation reveal cookie
        // field splitting. Profile capture records ownership and field counts,
        // never these cookie values or a per-visitor identifier.
        AppendHeaders([
            ("Set-Cookie", "rama-fp=ready; Max-Age=60; path=/"),
            (
                "Set-Cookie",
                "rama-fp-layout=1; Max-Age=60; path=/; SameSite=Lax",
            ),
        ]),
        page("Fingerprint Consent", (), consent_body()),
    )
}

fn consent_body() -> impl IntoHtml {
    div!(
        class = "consent",
        div!(
            class = "controls",
            a!(class = "button", href = "/report", "Get Fingerprint Report"),
        ),
        div!(
            class = "section",
            p!(
                "This fingerprinting service is available using the following links:",
                ul!(
                    li!(
                        a!(
                            href = "http://fp.ramaproxy.org:80",
                            "http://fp.ramaproxy.org"
                        ),
                        ": auto HTTP, plain-text",
                    ),
                    li!(
                        a!(
                            href = "https://fp.ramaproxy.org:443",
                            "https://fp.ramaproxy.org"
                        ),
                        ": auto HTTP, TLS",
                    ),
                    li!(
                        a!(
                            href = "http://h1.fp.ramaproxy.org:80",
                            "http://h1.fp.ramaproxy.org"
                        ),
                        ": HTTP/1.1 and below only, plain-text",
                    ),
                    li!(
                        a!(
                            href = "https://h1.fp.ramaproxy.org:443",
                            "https://h1.fp.ramaproxy.org"
                        ),
                        ": HTTP/1.1 and below only, TLS",
                    ),
                    li!(
                        a!(
                            href = "https://h2.fp.ramaproxy.org:443",
                            "https://h2.fp.ramaproxy.org"
                        ),
                        ": HTTP/2 only, TLS",
                    ),
                    li!(
                        a!(
                            href = "https://h3.fp.ramaproxy.org:443",
                            "https://h3.fp.ramaproxy.org"
                        ),
                        ": HTTP/3 only, TLS",
                    ),
                ),
            ),
            p!(
                "You can also make use of the echo service for developers at:",
                ul!(
                    li!(
                        a!(
                            href = "http://echo.ramaproxy.org:80",
                            "http://echo.ramaproxy.org"
                        ),
                        ": echo service, plain-text (incl. WS support)",
                    ),
                    li!(
                        a!(
                            href = "https://echo.ramaproxy.org:443",
                            "https://echo.ramaproxy.org"
                        ),
                        ": echo service, TLS and HTTP/3 (incl. WSS support)",
                    ),
                ),
            ),
            p!(
                "Need to lookup your IP Address in html/txt/json:",
                ul!(
                    li!(
                        a!(
                            href = "https://ipv4.ramaproxy.org",
                            "https://ipv4.ramaproxy.org"
                        ),
                        ": return your public IPv4 address (also over HTTP/3)",
                    ),
                    li!(
                        a!(
                            href = "https://ipv6.ramaproxy.org",
                            "https://ipv6.ramaproxy.org"
                        ),
                        ": return your public IPv6 address",
                    ),
                ),
            ),
            p!(
                "We also have a small HTTP(S) test service:",
                ul!(
                    li!(
                        a!(
                            href = "http://http-test.ramaproxy.org:80",
                            "http://http-test.ramaproxy.org"
                        ),
                        ": http test service, plain-text",
                    ),
                    li!(
                        a!(
                            href = "https://http-test.ramaproxy.org:443",
                            "https://http-test.ramaproxy.org"
                        ),
                        ": https test service, TLS and HTTP/3",
                    ),
                ),
            ),
            p!(
                "You can learn more about rama in ",
                a!(href = "https://ramaproxy.org/book/", "the rama book"),
                ". And the source code for this service is available at ",
                a!(
                    href = "https://github.com/plabayo/rama",
                    "https://github.com/plabayo/rama"
                ),
                ".",
            ),
        ),
        div!(
            class = "small",
            p!(
                "By clicking on the button above, you agree that we will store \
                 fingerprint information about your network traffic. We are only \
                 interested in the HTTP and TLS traffic sent by you. This information \
                 will be stored in a database for later processing."
            ),
            p!(
                "Please note that we do not store IP information and we do not use \
                 third-party tracking cookies. However, it is possible that the \
                 telecom or hosting services used by you or us may track some \
                 personalized information, over which we have no control or desire. \
                 You can use utilities like the Unix `dig` command to analyze the \
                 traffic and determine what might be tracked."
            ),
            p!(
                "Hosting for this service is sponsored by ",
                a!(href = "https://fly.io", "fly.io"),
                "."
            ),
        ),
    )
}

#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub(super) struct ReportQuery {
    connection_only: Option<u8>,
    h3_probe: Option<serde::de::IgnoredAny>,
}

/// The ECH acceptance table, followed by the inner ClientHello's when ECH was accepted.
fn ech_tables(hellos: &ServerClientHellos<'_>, inner: Option<TlsDisplayInfo>) -> Vec<Table> {
    let mut tables = Vec::new();
    if let Some(accepted) = hellos.ech_accepted() {
        tables.push(Table {
            title: "Encrypted ClientHello".to_owned(),
            rows: vec![("Accepted".to_owned(), accepted.to_string())],
        });
    }
    if let Some(inner) = inner {
        let inner_tables: Vec<Table> = inner.into();
        tables.extend(inner_tables.into_iter().map(|mut table| {
            table.title = format!("ECH Inner — {}", table.title);
            table
        }));
    }
    tables
}

pub(super) async fn get_report(
    StateParam(mut state): StateParam<State>,
    Query(query): Query<ReportQuery>,
    parts: Parts,
) -> Result<Response, ErrorResponse> {
    // Script navigation is a protocol probe and a prefetch or prerender is
    // speculative: neither is the user-activated navigation sample.
    if query.h3_probe.is_some() || super::storage::is_speculative(&parts.headers) {
        state.storage = None;
    }
    let protocol = match parts.version {
        rama::http::Version::HTTP_3 => "h3",
        rama::http::Version::HTTP_2 => "h2",
        _ => "h1",
    };
    let connection_only = query.connection_only == Some(1);
    let ech_accepted = match ServerClientHellos::from_extensions(&parts.extensions).ech_accepted() {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    let site_probes = (!connection_only)
        .then(|| site_probes(&state, &parts))
        .flatten();
    let sections = report::sections(
        &state,
        parts,
        SecFetchMode::Navigate,
        ResourceType::Document,
        Initiator::Navigator,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    Ok((
        [("x-rama-protocol", protocol)],
        page(
            "Fingerprint Report",
            (
                (!connection_only).then(|| script!(src = "/assets/script.js")),
                meta!(name = "rama-ech-accepted", content = ech_accepted),
                meta!(
                    name = "rama-h3-probe",
                    content = if state.probe_http3 {
                        "enabled"
                    } else {
                        "disabled"
                    }
                ),
                site_probes.map(|content| meta!(name = "rama-fp-sites", content = content)),
            ),
            report_body(None::<&str>, sections),
        ),
    )
        .into_response())
}

/// The other hosts this page probes, as JSON for `script.js`; a probe host links to none.
fn site_probes(state: &State, parts: &Parts) -> Option<String> {
    let sites = state.sites.as_ref()?;
    let authority = parts.authority()?;
    if let Host::Name(domain) = &authority.host
        && sites.is_site_host(domain)
    {
        return None;
    }
    // Probe hosts exist in secure mode only, so this page is served over https.
    let page_origin = format!(
        "https://{}",
        authority.without_default_port_for(Some(&Protocol::HTTPS))
    );
    let authorized = parts.extensions.contains::<StorageAuthorized>();
    serde_json::to_string(&sites.probes(authorized, &page_origin, SystemTime::now())?).ok()
}

/// A navigation from a page on another host of this service.
pub(super) async fn get_landing(
    StateParam(mut state): StateParam<State>,
    parts: Parts,
) -> Result<Response, ErrorResponse> {
    if super::storage::is_speculative(&parts.headers) {
        state.storage = None;
    }
    get_http_info_and_capture(
        &state,
        parts.headers,
        &parts.extensions,
        parts.version,
        Initiator::Navigator,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;
    Ok(page(
        "Site Visit",
        (),
        div!(
            id = "landing",
            p!("This navigation came from another host of the fingerprinting service.")
        ),
    )
    .into_response())
}

/// Drains the connection that carried the request: it is answered, and the client's next
/// request to this host opens a new connection.
pub(super) async fn get_disconnect(parts: Parts) -> impl IntoResponse {
    if let Some(scope) = scope_context(&parts.extensions) {
        scope.cancel(Cause::Reason("the client asked for a new connection"));
    }
    // The page references nothing, so the browser's next request is its next navigation.
    html!(
        lang = "en",
        head!(
            meta!(charset = "UTF-8"),
            title!("ラマ | FP"),
            link!(rel = "icon", href = FAVICON_DATA_URL),
        ),
        body!(p!(
            id = "disconnect",
            "This connection takes no further requests."
        )),
    )
}

/// Browsers fire `load` on a frame whose navigation failed, so the frame confirms
/// itself to the page its site token names.
const FRAME_SCRIPT: &str = "const config = document.querySelector('meta[name=\"rama-fp-frame\"]');\n\
if (config) {\n\
  const { origin, version } = JSON.parse(config.content);\n\
  parent.postMessage({ type: \"rama-fp-frame\", version }, origin);\n\
}\n";

static FRAME_SCRIPT_HASH: LazyLock<String> =
    LazyLock::new(|| STANDARD.encode(sha256_slices([FRAME_SCRIPT.as_bytes()])));

/// A page another host of this service embeds.
pub(super) async fn get_frame(parts: Parts) -> impl IntoResponse {
    let confirmation = parts.extensions.get_ref::<SiteGrant>().map(|grant| {
        json!({ "origin": grant.origin, "version": format!("{:?}", parts.version) }).to_string()
    });
    (
        // X-Frame-Options cannot allow framing; a frame-ancestors directive overrides it.
        response::Headers::single(
            ContentSecurityPolicy::empty()
                .with_default_src(SourceList::none())
                .with_script_src(
                    SourceList::empty()
                        .with_hash(HashAlgorithm::Sha256, FRAME_SCRIPT_HASH.as_str()),
                )
                .with_frame_ancestors(SourceList::empty().with_scheme(Protocol::HTTPS)),
        ),
        html!(
            lang = "en",
            head!(
                meta!(charset = "UTF-8"),
                title!("ラマ | FP frame"),
                confirmation.map(|content| (
                    meta!(name = "rama-fp-frame", content = content),
                    script!(PreEscaped(FRAME_SCRIPT)),
                )),
            ),
            body!(p!("rama-fp frame probe")),
        ),
    )
}

fn h2_report(h2: super::data::H2Report) -> impl IntoHtml {
    let peer = h2.client.early_frames.as_ref().and_then(|frames| {
        frames.iter().find_map(|frame| match frame {
            h2::frame::EarlyFrame::Settings(settings) if !settings.flags.is_ack() => Some(settings),
            _ => None,
        })
    });
    let rows = |entries: &[h2::frame::Setting]| {
        entries
            .iter()
            .map(|setting| (setting.id.to_string(), setting.value.to_string()))
            .collect::<Vec<_>>()
    };
    let peer_rows = peer.map(|settings| {
        if let Some(wire) = settings.observation.as_deref() {
            let mut list = rows(&wire.entries);
            if !wire.complete {
                list.push(("Observation".to_owned(), "Partial".to_owned()));
            }
            list
        } else {
            let mut list: Vec<_> = settings
                .encoded_entries()
                .map(|s| (s.id.to_string(), s.value.to_string()))
                .collect();
            list.push(("Observation".to_owned(), "Decoded settings only".to_owned()));
            list
        }
    });
    let settings = |title: &str, values: Option<Vec<(String, String)>>| Table {
        title: title.to_owned(),
        rows: match values {
            Some(values) if values.is_empty() => {
                vec![("Settings".to_owned(), "Empty SETTINGS frame".to_owned())]
            }
            Some(values) => values,
            None => vec![("Observation".to_owned(), "Unavailable".to_owned())],
        },
    };
    let local = h2.local_settings.as_deref();
    let pair = render_tables(vec![
        settings("HTTP/2 SETTINGS — client advertised", peer_rows),
        settings(
            "HTTP/2 SETTINGS — server advertised",
            local.map(|s| rows(&s.0)),
        ),
    ]);
    let mut frames = Vec::new();
    extend_tables_with_h2_settings(h2.client, &mut frames);
    (
        local.and_then(|s| json_data_block("rama-h2-local-settings", s)),
        div!(class = "settings-pair", pair),
        render_tables(frames),
    )
}

fn extend_tables_with_h2_settings(h2_settings: Http2Settings, tables: &mut Vec<Table>) {
    if let Some(pseudo) = h2_settings.http_pseudo_headers {
        tables.push(Table {
            title: "H2 Pseudo Headers".to_owned(),
            rows: vec![("order".to_owned(), pseudo.iter().join(", "))],
        });
    }
    if let Some(priority) = h2_settings.headers_priority {
        tables.push(Table {
            title: "H2 HEADERS priority".to_owned(),
            rows: match priority {
                h2::ext::ReceivedHeadersPriority::OmittedAfterOptOut => {
                    vec![("priority".to_owned(), "omitted after opt-out".to_owned())]
                }
                h2::ext::ReceivedHeadersPriority::Omitted => {
                    vec![("priority".to_owned(), "omitted".to_owned())]
                }
                h2::ext::ReceivedHeadersPriority::Signaled {
                    weight,
                    exclusive,
                    dependency,
                    after_opt_out,
                } => vec![
                    ("weight".to_owned(), (u16::from(weight) + 1).to_string()),
                    ("exclusive".to_owned(), exclusive.to_string()),
                    ("dependency".to_owned(), format!("{dependency:?}")),
                    ("after opt-out".to_owned(), after_opt_out.to_string()),
                ],
            },
        });
    }
    if let Some(early_frames) = &h2_settings.early_frames {
        for (index, early_frame) in early_frames.iter().enumerate() {
            tables.push(match early_frame {
                h2::frame::EarlyFrame::Priority(priority) => Table {
                    title: format!("H2 Early Frame #{} - priority", index + 1),
                    rows: vec![
                        (
                            "stream id".to_owned(),
                            u32::from(priority.stream_id).to_string(),
                        ),
                        (
                            "dependency id".to_owned(),
                            u32::from(priority.dependency.dependency_id).to_string(),
                        ),
                        (
                            "weight".to_owned(),
                            u32::from(priority.dependency.weight).to_string(),
                        ),
                        (
                            "is exclusive".to_owned(),
                            priority.dependency.is_exclusive.to_string(),
                        ),
                    ],
                },
                h2::frame::EarlyFrame::Settings(settings) => Table {
                    title: format!("H2 Early Frame #{} - settings", index + 1),
                    rows: {
                        let mut rows = Vec::with_capacity(9);
                        rows.push(("Flags".to_owned(), format!("{:?}", settings.flags)));
                        let order = settings.config.setting_order.clone().unwrap_or_default();
                        for setting_id in order {
                            match setting_id {
                                h2::frame::SettingId::HeaderTableSize => {
                                    if let Some(value) = settings.config.header_table_size {
                                        rows.push((
                                            "Header Table Size".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::EnablePush => {
                                    if let Some(value) = settings.config.enable_push.map(|v| v != 0)
                                    {
                                        rows.push(("Enable Push".to_owned(), value.to_string()));
                                    }
                                }
                                h2::frame::SettingId::MaxConcurrentStreams => {
                                    if let Some(value) = settings.config.max_concurrent_streams {
                                        rows.push((
                                            "Max Concurrent Streams".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::InitialWindowSize => {
                                    if let Some(value) = settings.config.initial_window_size {
                                        rows.push((
                                            "Initial Window Size".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::MaxFrameSize => {
                                    if let Some(value) = settings.config.max_frame_size {
                                        rows.push(("Max Frame Size".to_owned(), value.to_string()));
                                    }
                                }
                                h2::frame::SettingId::MaxHeaderListSize => {
                                    if let Some(value) = settings.config.max_header_list_size {
                                        rows.push((
                                            "Max Header List Size".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::EnableConnectProtocol => {
                                    if let Some(value) =
                                        settings.config.enable_connect_protocol.map(|v| v != 0)
                                    {
                                        rows.push((
                                            "Enable Connect Protocol".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::NoRfc7540Priorities => {
                                    if let Some(value) = settings.config.no_rfc7540_priorities {
                                        rows.push((
                                            "No RFC 7540 Priorities".to_owned(),
                                            value.to_string(),
                                        ));
                                    }
                                }
                                h2::frame::SettingId::Unknown(id) => {
                                    tracing::debug!(
                                        h2.settings.id = %id,
                                        "ignore unknown h2 setting",
                                    )
                                }
                            }
                        }

                        rows
                    },
                },
                h2::frame::EarlyFrame::WindowUpdate(window_update) => Table {
                    title: format!("H2 Early Frame #{} - windows update", index + 1),
                    rows: vec![
                        (
                            "stream id".to_owned(),
                            u32::from(window_update.stream_id).to_string(),
                        ),
                        (
                            "size increment".to_owned(),
                            window_update.size_increment.to_string(),
                        ),
                    ],
                },
            });
        }
    }
}

//------------------------------------------
// endpoints: XHR
//------------------------------------------

#[derive(Serialize, Deserialize)]
pub(super) struct APINumberParams {
    number: usize,
}

#[derive(Serialize, Deserialize)]
pub(super) struct APINumberRequest {
    number: usize,
    #[serde(alias = "sourceInfo")]
    source_info: Option<UserAgentSourceInfo>,
    #[serde(alias = "jsWebApis")]
    js_web_apis: Option<JsProfileWebApis>,
}

pub(super) async fn post_api_fetch_number(
    StateParam(state): StateParam<State>,
    Path(params): Path<APINumberParams>,
    parts: Parts,
    Body(body): Body,
) -> Result<Json<serde_json::Value>, ErrorResponse> {
    let ja4h = get_ja4h_info(&parts);

    let request_info = get_request_info(
        SecFetchMode::SameOrigin,
        ResourceType::Xhr,
        Initiator::Fetch,
        &parts,
        state.geo_db.as_deref(),
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    let user_agent_info = get_user_agent_info(parts.extensions()).await;

    let request: APINumberRequest = body
        .try_into_json()
        .await
        .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()).into_response())?;
    if let Some(storage) = state.storage.as_ref() {
        storage.capture_runtime(
            &parts.extensions,
            request.source_info.as_ref(),
            request.js_web_apis.as_ref(),
        );
    }

    let http_info = get_http_info_and_capture(
        &state,
        parts.headers,
        &parts.extensions,
        parts.version,
        Initiator::Fetch,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    let hellos = ServerClientHellos::from_extensions(&parts.extensions);
    let (tls_info, tls_inner_info) = tls_display_views(&parts.extensions, &hellos)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    Ok(Json(json!({
        "number": params.number,
        "body_number": request.number,
        "fp": {
            "user_agent_info": user_agent_info,
            "request_info": request_info,
            "tls_info": tls_info,
            "tls_negotiated": NegotiatedTlsInfo::from_extensions(&parts.extensions),
            "tls_inner_info": tls_inner_info,
            "ech_accepted": hellos.ech_accepted(),
            "quic": http_info.quic,
            "quic_connection": http_info.quic_connection,
            "quic_parameters": parts.extensions.get_ref::<QuicHandshakeParameters>(),
            "http_info": json!({
                "headers": http_info.headers,
                "version": http_info.version,
                "initiator": http_info.initiator,
                "h2": http_info.h2_settings,
                "h3": http_info.h3,
                "ja4h": ja4h,
            }),
            "js_web_apis": request.js_web_apis,
            "source_info": request.source_info,
        }
    })))
}

pub(super) async fn post_api_xml_http_request_number(
    StateParam(state): StateParam<State>,
    Path(params): Path<APINumberParams>,
    parts: Parts,
) -> Result<Json<serde_json::Value>, ErrorResponse> {
    let ja4h = get_ja4h_info(&parts);

    let request_info = get_request_info(
        SecFetchMode::SameOrigin,
        ResourceType::Xhr,
        Initiator::XMLHttpRequest,
        &parts,
        state.geo_db.as_deref(),
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    let user_agent_info = get_user_agent_info(&parts.extensions).await;

    let http_info = get_http_info_and_capture(
        &state,
        parts.headers,
        &parts.extensions,
        parts.version,
        Initiator::XMLHttpRequest,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    let hellos = ServerClientHellos::from_extensions(&parts.extensions);
    let (tls_info, tls_inner_info) = tls_display_views(&parts.extensions, &hellos)
        .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    Ok(Json(json!({
        "number": params.number,
        "fp": {
            "user_agent_info": user_agent_info,
            "request_info": request_info,
            "tls_info": tls_info,
            "tls_negotiated": NegotiatedTlsInfo::from_extensions(&parts.extensions),
            "tls_inner_info": tls_inner_info,
            "ech_accepted": hellos.ech_accepted(),
            "quic": http_info.quic,
            "quic_connection": http_info.quic_connection,
            "quic_parameters": parts.extensions.get_ref::<QuicHandshakeParameters>(),
            "http_info": json!({
                "headers": http_info.headers,
                "version": http_info.version,
                "initiator": http_info.initiator,
                "h2": http_info.h2_settings,
                "h3": http_info.h3,
                "ja4h": ja4h,
            }),
        }
    })))
}

//------------------------------------------
// endpoints: form
//------------------------------------------

pub(super) async fn form(
    StateParam(state): StateParam<State>,
    parts: Parts,
) -> Result<Response, ErrorResponse> {
    let show_form = parts.method == "POST";
    let sections = report::sections(
        &state,
        parts,
        SecFetchMode::SameOrigin,
        ResourceType::Form,
        Initiator::Form,
    )
    .await
    .map_err(|err| (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response())?;

    Ok(page(
        "Fingerprint Report » Form",
        (),
        report_body(Some(form_top(show_form)), sections),
    )
    .into_response())
}

fn form_top(show_form: bool) -> impl IntoHtml {
    (
        a!(href = "/report", "Back to the report"),
        if show_form {
            Some(div!(
                id = "input",
                form!(
                    method = "GET",
                    action = "/form",
                    input!(r#type = "hidden", name = "source", value = "web"),
                    label!(r#for = "turtles", "Do you like turtles?"),
                    select!(
                        id = "turtles",
                        name = "turtles",
                        option!(value = "yes", "Yes"),
                        option!(value = "no", "No"),
                        option!(value = "maybe", "Maybe"),
                    ),
                    button!(r#type = "submit", "Submit"),
                ),
            ))
        } else {
            None
        },
    )
}

//------------------------------------------
// endpoints: WS(S)
//------------------------------------------

pub(super) async fn ws_api(state: State, ws: ServerWebSocket) -> Result<(), BoxError> {
    tracing::debug!("ws api called");
    let ServerWebSocket {
        socket: ws,
        request: parts,
    } = ws;

    _ = get_http_info_and_capture(
        &state,
        parts.headers,
        &parts.extensions,
        parts.version,
        Initiator::Ws,
    )
    .await?;
    tracing::debug!("ws api: request observation submitted");

    websocket::exchange(ws, parts.version).await
}

//------------------------------------------
// endpoints: assets
//------------------------------------------

const STYLE_CSS: &str = include_str!("../../../../../assets/style.css");

pub(super) async fn get_assets_style() -> impl IntoResponse {
    (
        response::Headers::single(ContentType::css_utf8()),
        STYLE_CSS,
    )
}

const SCRIPT_JS: &str = include_str!("../../../../../assets/script.js");

pub(super) async fn get_assets_script() -> impl IntoResponse {
    (
        response::Headers::single(ContentType::javascript_utf8()),
        SCRIPT_JS,
    )
}

const LLAMA_SVG: &str = include_str!("../../../../../assets/llama.svg");

const BANNER_JPEG: &[u8] = include_bytes!("../../../../../assets/banner.jpeg");

pub(super) async fn get_assets_banner() -> impl IntoResponse {
    (response::Headers::single(ContentType::jpeg()), BANNER_JPEG)
}

/// Loading it from another host of this service records a script request.
const SITE_JS: &str = "// rama-fp site probe\n";

pub(super) async fn get_assets_site_script() -> impl IntoResponse {
    (
        response::Headers::single(ContentType::javascript_utf8()),
        SITE_JS,
    )
}

pub(super) async fn get_assets_llama() -> impl IntoResponse {
    (response::Headers::single(ContentType::svg()), LLAMA_SVG)
}

//------------------------------------------
// render utilities
//------------------------------------------

/// Inline SVG llama, served as a `data:` URL for the page favicon.
const FAVICON_DATA_URL: PreEscaped<&str> = PreEscaped(
    "data:image/svg+xml,<svg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%2210 0 100 100%22>\
     <text y=%22.90em%22 font-size=%2290%22>🦙</text></svg>",
);

/// Render the standard page chrome (head + body shell) with the given
/// per-page h1 title, optional extra `<head>` content, and body content.
///
/// All `IntoHtml` inputs are escaped automatically by virtue of the
/// `html!`-macro family. Static literals come through `PreEscaped`.
fn page<H, B>(
    h1_title: &'static str,
    extra_head: H,
    body_content: B,
) -> impl IntoHtml + IntoResponse
where
    H: IntoHtml,
    B: IntoHtml,
{
    html!(
        lang = "en",
        head!(
            meta!(charset = "UTF-8"),
            meta!(
                name = "viewport",
                content = "width=device-width, initial-scale=1.0"
            ),
            title!("ラマ | FP"),
            link!(rel = "icon", href = FAVICON_DATA_URL),
            meta!(
                name = "description",
                content = "rama proxy fingerprinting service"
            ),
            meta!(name = "robots", content = "none"),
            link!(rel = "canonical", href = "https://ramaproxy.org/"),
            meta!(property = "og:title", content = "ramaproxy.org"),
            meta!(property = "og:locale", content = "en_US"),
            meta!(property = "og:type", content = "website"),
            meta!(
                property = "og:description",
                content = "rama proxy fingerprinting service"
            ),
            meta!(property = "og:url", content = "https://ramaproxy.org/"),
            meta!(property = "og:site_name", content = "ramaproxy.org"),
            meta!(
                property = "og:image",
                content =
                    "https://raw.githubusercontent.com/plabayo/rama/main/docs/img/rama_banner.jpeg"
            ),
            meta!(
                "http-equiv" = "Accept-CH",
                // advertise every spelling each hint answers to (Sec-CH-* + any
                // legacy bare alias), matching the `Accept-CH` response header
                content = join_display(
                    all_client_hints().flat_map(|h| h.header_name_strs().iter().copied()),
                    ", ",
                )
            ),
            link!(
                rel = "stylesheet",
                r#type = "text/css",
                href = "/assets/style.css"
            ),
            extra_head,
        ),
        body!(main!(
            h1!(
                a!(
                    href = "/",
                    title = "rama-fp home",
                    // Same-origin so the capture service records the image subresource.
                    img!(src = "/assets/llama.svg", alt = ""),
                    span!(class = "wordmark", "rama-fp"),
                    span!(lang = "ja", "ラマ"),
                ),
                span!(class = "page-title", h1_title),
            ),
            div!(id = "content", body_content),
            // `#input` is populated dynamically by `script.js`; we keep it
            // present-but-hidden so the JS' `getElementById("input")` lookup
            // works on every page.
            div!(id = "input", hidden? = true),
            div!(
                id = "banner",
                a!(
                    href = "https://ramaproxy.org",
                    title = "rama proxy website",
                    img!(src = "/assets/banner.jpeg", alt = "rama banner"),
                ),
            ),
        )),
    )
}

/// Embed a JSON value without allowing a string to close the script element.
fn json_data_block<T: Serialize>(id: &'static str, value: &T) -> Option<impl IntoHtml + use<T>> {
    let json = serde_json::to_string(value).ok()?;
    Some(script!(
        r#type = "application/json",
        id = id,
        PreEscaped(json.replace('<', "\\u003c")),
    ))
}

/// Wraps optional top-of-content (e.g. the form's back-link + submit form)
/// and the rendered fingerprint tables inside the standard `report`
/// container.
fn report_body(top: Option<impl IntoHtml>, sections: impl IntoHtml) -> impl IntoHtml {
    (top, div!(class = "report", sections))
}

/// Repeat the column heading visually when comparison rows stack on small screens.
fn comparison_cell(label: &'static str, value: impl IntoHtml) -> impl IntoHtml {
    td!(
        span!(class = "comparison-label", "aria-hidden" = "true", label),
        value
    )
}

/// Render a list of [`Table`]s as a flat sequence of `<h2>` + `<table>`
/// pairs. All user-supplied table titles, keys, and values are emitted
/// through the `html!`-macro escape pipeline.
fn render_tables(tables: Vec<Table>) -> impl IntoHtml {
    tables
        .into_iter()
        .map(|t| {
            div!(
                class = "report-table",
                h2!(t.title),
                table!(render_table_rows(t.rows))
            )
        })
        .collect::<Vec<_>>()
}

fn render_table_rows(rows: Vec<(String, String)>) -> impl IntoHtml {
    rows.into_iter()
        .map(|(key, value)| tr!(td!(class = "key", key), td!(code!(value))))
        .collect::<Vec<_>>()
}

impl From<TlsDisplayInfo> for Vec<Table> {
    fn from(info: TlsDisplayInfo) -> Self {
        let mut vec = Self::with_capacity(info.extensions.len() + 3);
        vec.push(Table {
            title: "Ja4".to_owned(),
            rows: vec![
                ("TLS Client Fingerprint".to_owned(), info.ja4.hash),
                ("Raw (Debug) String".to_owned(), info.ja4.full),
            ],
        });
        vec.push(Table {
            title: "Peetprint".to_owned(),
            rows: vec![
                ("hash".to_owned(), info.peet.hash),
                ("full".to_owned(), info.peet.full),
            ],
        });
        vec.push(Table {
            title: "Ja3".to_owned(),
            rows: vec![
                ("hash".to_owned(), info.ja3.hash),
                ("full".to_owned(), info.ja3.full),
            ],
        });
        vec.push(Table {
            title: "TLS Client Hello — Header".to_owned(),
            rows: vec![
                ("Version".to_owned(), info.protocol_version),
                ("Cipher Suites".to_owned(), info.cipher_suites.join(", ")),
                (
                    "Compression Algorithms".to_owned(),
                    info.compression_algorithms.join(", "),
                ),
            ],
        });
        for extension in info.extensions {
            let mut rows = vec![("ID".to_owned(), extension.id)];
            if let Some(data) = extension.data {
                rows.push((
                    "Data".to_owned(),
                    match data {
                        TlsDisplayInfoExtensionData::Single(s) => s,
                        TlsDisplayInfoExtensionData::Multi(v) => v.join(", "),
                    },
                ));
            }
            vec.push(Table {
                title: "TLS Client Hello — Extension".to_owned(),
                rows,
            });
        }
        vec
    }
}

impl From<UserAgentInfo> for Table {
    fn from(info: UserAgentInfo) -> Self {
        Self {
            title: "User Agent Info".to_owned(),
            rows: vec![
                ("User Agent".to_owned(), info.user_agent),
                ("Kind".to_owned(), info.kind.unwrap_or_default()),
                (
                    "Version".to_owned(),
                    info.version.map(|v| v.to_string()).unwrap_or_default(),
                ),
                ("Platform".to_owned(), info.platform.unwrap_or_default()),
            ],
        }
    }
}

impl From<RequestInfo> for Table {
    fn from(info: RequestInfo) -> Self {
        Self {
            title: "Request Info".to_owned(),
            rows: vec![
                ("Version".to_owned(), info.version),
                ("Method".to_owned(), info.method),
                ("Scheme".to_owned(), info.scheme),
                ("Authority".to_owned(), info.authority),
                ("Path".to_owned(), info.path),
                ("Fetch Mode".to_owned(), info.fetch_mode.to_string()),
                (
                    "Purpose".to_owned(),
                    info.purpose
                        .map(|purpose| purpose.to_string())
                        .unwrap_or_default(),
                ),
                ("Resource Type".to_owned(), info.resource_type.to_string()),
                ("Initiator".to_owned(), info.initiator.to_string()),
                (
                    "Socket Address".to_owned(),
                    info.peer_addr.unwrap_or_default(),
                ),
            ],
        }
    }
}

/// Render the merged geolocation, with each source's view in a popover that
/// shows inline where the Popover API is missing. Attribution is carried in
/// the `x-geo-attribution` header.
fn geo_report(info: &IpGeoInfo) -> impl IntoHtml + use<> {
    let rows = |loc: &rama::net::address::ip::geo::GeoLocation| {
        rama::serve::service::geo::geo_location_rows(loc)
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Vec<_>>()
    };
    let merged = Table {
        title: format!("Geolocation ({})", info.ip),
        rows: rows(&info.location),
    };
    let sources = info
        .by_source
        .iter()
        .map(|source| Table {
            title: source.label.to_string(),
            rows: rows(&source.location),
        })
        .collect::<Vec<_>>();
    let count = sources.len();
    (
        render_tables(vec![merged]),
        (count > 0).then(|| {
            (
                button!(
                    r#type = "button",
                    class = "geo-sources-toggle",
                    popovertarget = "geo-sources",
                    if count == 1 {
                        "View source".to_owned()
                    } else {
                        format!("Compare {count} sources")
                    }
                ),
                div!(
                    id = "geo-sources",
                    class = "geo-sources",
                    popover? = true,
                    "aria-labelledby" = "geo-sources-title",
                    header!(
                        h2!(id = "geo-sources-title", "Geolocation per source"),
                        button!(
                            r#type = "button",
                            popovertarget = "geo-sources",
                            popovertargetaction = "hide",
                            "Close"
                        )
                    ),
                    div!(class = "geo-source-tables", render_tables(sources))
                ),
            )
        }),
    )
}

impl From<DataSource> for Table {
    fn from(data_source: DataSource) -> Self {
        Self {
            title: "Data Source".to_owned(),
            rows: vec![
                ("Name".to_owned(), data_source.name),
                ("Version".to_owned(), data_source.version),
            ],
        }
    }
}

#[derive(Debug, Clone)]
struct Table {
    title: String,
    rows: Vec<(String, String)>,
}

#[cfg(test)]
mod tests {
    use rama::{
        Service,
        bytes::Bytes,
        http::{
            Request, Version,
            body::{Frame, util::BodyExt as _},
            header::{CONTENT_SECURITY_POLICY, SET_COOKIE},
            service::web::Router,
        },
        net::address::{
            Domain,
            ip::geo::{GeoLocation, IpGeoSourceResult},
        },
        quic::{QuicConnectionInfo, proto::Version as QuicVersion},
    };

    use super::{super::sites::Sites, *};

    fn geo_info(sources: &[&str]) -> IpGeoInfo {
        let location = GeoLocation {
            city: Some("Ghent".into()),
            ..Default::default()
        };
        IpGeoInfo {
            ip: [78, 20, 25, 223].into(),
            location: location.clone(),
            by_source: sources
                .iter()
                .map(|label| IpGeoSourceResult {
                    label: (*label).into(),
                    location: location.clone(),
                })
                .collect(),
        }
    }

    #[test]
    fn geo_report_keeps_sources_out_of_the_summary() {
        let out = geo_report(&geo_info(&["geolite2", "dbip"])).into_string();
        let (summary, sources) = out.split_once(r#"<div id="geo-sources""#).unwrap();
        assert_eq!(summary.matches(r#"class="report-table""#).count(), 1);
        assert!(summary.contains(r#"popovertarget="geo-sources""#));
        assert!(summary.contains("Compare 2 sources"));
        assert!(sources.contains("popover"));
        assert!(sources.contains(r#"popovertargetaction="hide""#));
        assert_eq!(sources.matches(r#"class="report-table""#).count(), 2);
        assert!(sources.contains("geolite2") && sources.contains("dbip"));
    }

    #[test]
    fn geo_report_without_sources_has_no_popover() {
        let out = geo_report(&geo_info(&[])).into_string();
        assert_eq!(out.matches(r#"class="report-table""#).count(), 1);
        assert!(!out.contains("popover"));
    }

    #[tokio::test]
    async fn consent_sets_two_distinct_short_lived_cookie_layout_probes() {
        let response = get_consent().await.into_response();
        let cookies: Vec<_> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(
            cookies,
            [
                "rama-fp=ready; Max-Age=60; path=/",
                "rama-fp-layout=1; Max-Age=60; path=/; SameSite=Lax",
            ]
        );
    }

    #[tokio::test]
    async fn fetch_endpoint_extracts_parts_and_body_without_json_content_type() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_post("/api/fetch/number/{number}", post_api_fetch_number);

        let response = service
            .serve(
                Request::post("/api/fetch/number/42")
                    .header("host", "example.com")
                    .header("content-type", "text/plain;charset=UTF-8")
                    .header("x-rama-test", "preserved")
                    .body(r#"{"number": 7}"#.into())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let payload: serde_json::Value = response.try_into_json().await.unwrap();
        assert_eq!(payload["number"], 42);
        assert_eq!(payload["body_number"], 7);
        assert_eq!(
            payload.pointer("/fp/request_info/uri").unwrap(),
            "http://example.com/api/fetch/number/42"
        );
        assert!(payload["fp"]["http_info"]["ja4h"].is_object());
        assert!(
            payload["fp"]["http_info"]["headers"]
                .as_array()
                .unwrap()
                .contains(&json!(["x-rama-test", "preserved"]))
        );
    }

    #[tokio::test]
    async fn observation_fetch_and_xhr_display_their_stored_initiator() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_post("/fetch/{number}", post_api_fetch_number)
        .with_post("/xhr/{number}", post_api_xml_http_request_number);
        for (path, expected) in [("/fetch/1", "Fetch"), ("/xhr/1", "XMLHttpRequest")] {
            let response = service
                .serve(
                    Request::post(path)
                        .header("host", "example.com")
                        .body(r#"{"number":1}"#.into())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let payload: serde_json::Value = response.try_into_json().await.unwrap();
            assert_eq!(payload["fp"]["request_info"]["initiator"], expected);
            assert_eq!(payload["fp"]["http_info"]["initiator"], expected);
        }
    }

    #[tokio::test]
    async fn fetch_and_xhr_report_negotiated_quic_without_capture() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_post("/fetch/{number}", post_api_fetch_number)
        .with_post("/xhr/{number}", post_api_xml_http_request_number);
        for path in ["/fetch/1", "/xhr/1"] {
            let request = Request::post(path)
                .version(rama::http::Version::HTTP_3)
                .header("host", "example.com")
                .body(r#"{"number":1}"#.into())
                .unwrap();
            request.extensions().insert(QuicConnectionInfo {
                version: QuicVersion::V2,
                original_version: QuicVersion::V1,
                early_data_keys_enabled: false,
                handshake_rtt: std::time::Duration::from_millis(10),
                handshake_mtu: 1200,
            });
            let response = service.serve(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let payload: serde_json::Value = response.try_into_json().await.unwrap();
            assert_eq!(
                payload["fp"]["quic_connection"],
                json!({
                    "version": QuicVersion::V2.as_u32(),
                    "original_version": QuicVersion::V1.as_u32(),
                    "early_data_keys_enabled": false, "handshake_mtu": 1200, "handshake_rtt_us": 10000,
                })
            );
            assert!(payload["fp"]["quic"].is_null());
        }
    }

    #[tokio::test]
    async fn negotiated_tls_matches_in_api_and_html_reports() {
        use rama::{
            net::tls::ApplicationProtocol,
            tls::{
                CertificateCompressionAlgorithm, CipherSuite, CompressionAlgorithm,
                ProtocolVersion, SecureTransport, SignatureScheme, SupportedGroup,
                client::{
                    ClientHello, ClientHelloExtension, NegotiatedTlsAlgorithms,
                    NegotiatedTlsParameters,
                },
                server::publish_server_client_hellos,
            },
        };

        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_post("/fetch/{number}", post_api_fetch_number)
        .with_post("/xhr/{number}", post_api_xml_http_request_number)
        .with_get("/report", get_report)
        .with_post("/form", form);

        let expected = json!({
            "protocol_version": "TLSv1_3 (0x0304)", "alpn": "Unknown (<test>)",
            "cipher_suite": "TLS13_AES_128_GCM_SHA256 (0x1301)",
            "key_exchange_group": "X25519 (0x001d)", "key_exchange_kind": "classical",
            "resumed": false, "certificate_compression": "Brotli (0x0002)",
            "client_signature_scheme": "ED25519 (0x0807)",
        });
        let hello = |groups| {
            ClientHello::new(
                ProtocolVersion::TLSv1_2,
                vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                vec![CompressionAlgorithm::Null],
                vec![
                    ClientHelloExtension::SupportedVersions(vec![ProtocolVersion::TLSv1_3]),
                    ClientHelloExtension::SupportedGroups(groups),
                    ClientHelloExtension::CertificateCompression(vec![
                        CertificateCompressionAlgorithm::Zlib,
                        CertificateCompressionAlgorithm::Brotli,
                    ]),
                ],
            )
        };

        for path in ["/fetch/1", "/xhr/1", "/report", "/form"] {
            let html = matches!(path, "/report" | "/form");
            let request = (if path == "/report" {
                Request::get(path)
            } else {
                Request::post(path)
            })
            .header("host", "example.com")
            .body(r#"{"number":1}"#.into())
            .unwrap();
            request.extensions().insert(NegotiatedTlsParameters {
                protocol_version: ProtocolVersion::TLSv1_3,
                application_layer_protocol: Some(ApplicationProtocol::from(b"<test>")),
                peer_certificate_chain: None,
                server_name: None,
                resumed: Some(false),
                algorithms: NegotiatedTlsAlgorithms {
                    cipher_suite: Some(CipherSuite::TLS13_AES_128_GCM_SHA256),
                    key_exchange_group: Some(SupportedGroup::X25519),
                    peer_signature_scheme: Some(SignatureScheme::ED25519),
                    certificate_compression: Some(CertificateCompressionAlgorithm::Brotli),
                },
                server_hello: None,
            });
            if html {
                request
                    .extensions()
                    .insert(SecureTransport::with_client_hello(hello(vec![
                        SupportedGroup::SECP384R1,
                    ])));
                publish_server_client_hellos(
                    request.extensions(),
                    Some(true),
                    Some(hello(vec![
                        SupportedGroup::X25519MLKEM768,
                        SupportedGroup::X25519,
                    ])),
                );
            }
            let response = service.serve(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            if html {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let page = std::str::from_utf8(&body).unwrap();
                let block = page
                    .split_once(r#"id="rama-tls-negotiated">"#)
                    .unwrap()
                    .1
                    .split_once("</script>")
                    .unwrap()
                    .0;
                assert!(!block.contains('<'));
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(block).unwrap(),
                    expected
                );
                let table = page
                    .split_once("TLS negotiated on this connection</h2>")
                    .unwrap()
                    .1
                    .split_once("</table>")
                    .unwrap()
                    .0;
                assert!(table.contains("X25519MLKEM768 (0x11ec), X25519 (0x001d)"));
                assert!(!table.contains("SECP384R1"));
                assert!(table.contains("Classical"));
                assert!(table.contains("Zlib (0x0001), Brotli (0x0002)"));
                assert!(table.contains("Unknown (&lt;test&gt;)"));
            } else {
                let payload: serde_json::Value = response.try_into_json().await.unwrap();
                assert!(payload["fp"]["tls_info"].is_null());
                assert_eq!(payload["fp"]["tls_negotiated"], expected);
            }
        }
    }

    #[tokio::test]
    async fn unavailable_storage_does_not_fail_reports_or_protocol_probes() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: true,
            storage: Some(super::super::storage::Storage::unavailable()),
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_get("/report", get_report);
        for (path, expected) in [
            ("/report", StatusCode::OK),
            ("/report?h3_probe=1", StatusCode::OK),
            ("/report?other=1&h3_probe=1", StatusCode::OK),
            ("/report?h3%5Fprobe", StatusCode::OK),
            ("/report?connection_only=invalid", StatusCode::BAD_REQUEST),
            (
                "/report?connection_only=1&connection_only=0",
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = service
                .serve(
                    Request::get(path)
                        .header("host", "example.com")
                        .header("user-agent", "capture-regression/1")
                        .body(Default::default())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
    }

    #[tokio::test]
    async fn only_reports_on_the_primary_host_advertise_the_site_hosts() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: Some("secret".to_owned()),
            geo_db: None,
            sites: Sites::try_new(
                Some(Domain::from_static("fp.ss.example.org")),
                Some(Domain::from_static("fp.xss.example.com")),
                Some("secret"),
            )
            .unwrap(),
        })
        .with_get("/report", get_report);
        for (host, path, advertised, scripts) in [
            ("fp.example.org", "/report", true, true),
            ("fp.ss.example.org", "/report", false, true),
            ("fp.xss.example.com", "/report", false, true),
            ("fp.example.org", "/report?connection_only=1", false, false),
            (
                "fp.example.org",
                "/report?connection%5Fonly=%31",
                false,
                false,
            ),
            ("fp.example.org", "/report?connection_only=0", true, true),
            ("fp.example.org", "/report?h3_probe", true, true),
        ] {
            let response = service
                .serve(
                    Request::get(path)
                        .header("host", host)
                        .header("user-agent", "site-probe-regression/1")
                        .body(Default::default())
                        .unwrap(),
                )
                .await
                .unwrap();
            let html = response.into_body().collect().await.unwrap().to_bytes();
            let html = std::str::from_utf8(&html).unwrap();
            assert_eq!(html.contains("/assets/script.js"), scripts, "{path}");
            assert!(html.contains(r#"name="rama-ech-accepted""#));
            assert_eq!(
                html.contains(r#"name="rama-fp-sites""#),
                advertised,
                "{host}"
            );
            for origin in ["https://fp.ss.example.org", "https://fp.xss.example.com"] {
                assert_eq!(html.contains(origin), advertised, "{host} {origin}");
            }
        }
    }

    async fn frame_page(grant: Option<SiteGrant>) -> (String, String) {
        let (parts, ()) = Request::builder()
            .version(Version::HTTP_2)
            .body(())
            .unwrap()
            .into_parts();
        if let Some(grant) = grant {
            parts.extensions.insert(grant);
        }
        let response = get_frame(parts).await.into_response();
        let policy = response.headers()[CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_owned();
        let html = response.into_body().collect().await.unwrap().to_bytes();
        (policy, String::from_utf8(html.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn the_frame_page_is_embeddable_by_secure_pages_only() {
        let (policy, _) = frame_page(None).await;
        assert!(policy.contains("frame-ancestors https:"), "{policy}");
        assert!(policy.contains("default-src 'none'"), "{policy}");
    }

    #[tokio::test]
    async fn the_frame_confirms_its_protocol_to_the_granted_page_only() {
        let (_, html) = frame_page(None).await;
        assert!(!html.contains("<script"), "{html}");

        let grant = SiteGrant {
            authorized: false,
            origin: "https://h2.fp.example.org".into(),
        };
        let (policy, html) = frame_page(Some(grant)).await;
        let script = html
            .split_once("<script>")
            .and_then(|(_, rest)| rest.split_once("</script>"))
            .map(|(script, _)| script)
            .unwrap_or_else(|| panic!("{html}"));
        let hash = STANDARD.encode(sha256_slices([script.as_bytes()]));
        assert!(
            policy.contains(&format!("script-src 'sha256-{hash}'")),
            "{policy}"
        );
        assert!(script.contains("parent.postMessage"), "{script}");
        assert!(
            html.contains(r#"content="{&quot;origin&quot;:&quot;https://h2.fp.example.org&quot;,&quot;version&quot;:&quot;HTTP/2.0&quot;}""#),
            "{html}"
        );
    }

    #[tokio::test]
    async fn xhr_and_form_consume_uploads_before_responding() {
        let service = Router::new_with_state(State {
            data_source: DataSource::default(),
            probe_http3: false,
            storage: None,
            storage_auth: None,
            geo_db: None,
            sites: None,
        })
        .with_endpoint_layer((
            rama::http::layer::drain_request_body::DrainRequestBodyLayer::new(),
            rama::http::service::web::router::DefaultEndpointLayer::default(),
        ))
        .with_post("/xhr/{number}", post_api_xml_http_request_number)
        .with_post("/form", form);
        for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
            for path in ["/xhr/1", "/form"] {
                let body =
                    rama::http::Body::from_frame_stream(rama::stream::iter([
                        Err::<Frame<Bytes>, _>(std::io::Error::other("broken upload")),
                    ]));
                let response = service
                    .serve(
                        Request::post(path)
                            .version(version)
                            .header("host", "localhost")
                            .body(body)
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
            }
        }
    }

    /// Header values, table titles, and table row keys/values all flow into
    /// HTML via the `html!`-macro pipeline, which escapes `<`, `>`, `&`,
    /// `"`, and `'`. Verifies an attacker controlling any of these cannot
    /// break out of the surrounding text node into executable JS.
    #[test]
    fn render_tables_escapes_text_content_xss_payloads() {
        let tables = vec![Table {
            title: "<script>alert('title')</script>".to_owned(),
            rows: vec![
                (
                    "<img src=x onerror=alert(1)>".to_owned(),
                    "value & co".to_owned(),
                ),
                (
                    "key with \"quote\"".to_owned(),
                    "</code><script>alert('val')</script>".to_owned(),
                ),
            ],
        }];

        let out = render_tables(tables).into_string();

        // No live tags should appear from user input.
        assert!(!out.contains("<script>"));
        assert!(!out.contains("<img"));
        // The escaped forms must be present.
        assert!(out.contains("&lt;script&gt;"));
        assert!(out.contains("&lt;img"));
        assert!(out.contains("&amp;"));
        assert!(out.contains("&quot;"));
    }

    /// The fingerprint page wraps tables inside a `<div class="report">` and
    /// is served from the `/report` endpoint via `page(...)`. This check
    /// pins the surrounding structure so a regression in either the chrome
    /// or the table rendering surfaces immediately.
    #[test]
    fn report_body_wraps_tables_in_report_div() {
        let tables = vec![Table {
            title: "T".to_owned(),
            rows: vec![("k".to_owned(), "v".to_owned())],
        }];
        let out = report_body(None::<&str>, render_tables(tables)).into_string();
        assert!(out.contains(r#"<div class="report">"#));
        assert!(out.contains("<h2>T</h2>"));
        assert!(out.contains(r#"<tr><td class="key">k</td><td><code>v</code></td></tr>"#));
    }

    /// Unicode (the 🦙 emoji and friends) must pass through the escape
    /// pipeline unchanged — only `<>&"'` are rewritten.
    #[test]
    fn render_tables_unicode_passes_through() {
        let tables = vec![Table {
            title: "🦙".to_owned(),
            rows: vec![("世界".to_owned(), "🕵️".to_owned())],
        }];
        let out = render_tables(tables).into_string();
        assert!(out.contains("🦙"));
        assert!(out.contains("世界"));
        assert!(out.contains("🕵️"));
    }

    /// Sanity check that `page(...)` produces a valid HTML5 document with
    /// the per-page h1 title and that the body content slot receives the
    /// supplied content.
    #[test]
    fn page_emits_doctype_and_renders_h1_title() {
        let out = page("My Title", (), p!("body")).into_string();
        assert!(out.starts_with("<!DOCTYPE html><html lang=\"en\">"));
        assert!(out.contains("<title>ラマ | FP</title>"));
        assert!(out.contains("My Title"));
        assert!(out.contains(r#"<div id="content"><p>body</p></div>"#));
        assert!(out.contains(r#"<div id="input" hidden></div>"#));
    }

    /// h1 titles are static (compile-time `&'static str`) and so cannot be
    /// attacker-supplied — but verify any future change that funnels
    /// untrusted titles into `page(...)` would still be escaped.
    #[test]
    fn page_escapes_dynamic_title_slot() {
        let evil = "<script>alert(1)</script>";
        // page takes `&'static str` so we leak — only for the test.
        let leaked: &'static str = Box::leak(evil.to_owned().into_boxed_str());
        let out = page(leaked, (), ()).into_string();
        assert!(!out.contains("<script>alert(1)</script>"));
        assert!(out.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }

    /// The form-top fragment toggles a visible submission form when the
    /// caller signals a POST request. Verify both rendered shapes.
    #[test]
    fn form_top_includes_form_when_post() {
        let out = form_top(true).into_string();
        assert!(out.contains(r#"<a href="/report""#));
        assert!(out.contains(r#"<form method="GET" action="/form">"#));
        assert!(out.contains(r#"<select id="turtles" name="turtles">"#));

        let out_get = form_top(false).into_string();
        assert!(out_get.contains(r#"<a href="/report""#));
        assert!(!out_get.contains("<form"));
        assert!(!out_get.contains("<select"));
    }
}
