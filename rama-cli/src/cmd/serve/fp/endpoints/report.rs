//! Server-rendered navigation and form reports share the same connection view.

use rama::{
    cli::service::wire_names::quic_version_name,
    combinators::Either,
    error::BoxError,
    http::{Version, headers::SecFetchMode, protocols::html::*, request::Parts},
    net::{client_ip::client_ip, stream::SocketInfo},
    quic::QuicHandshakeParameters,
    tls::{ProtocolVersion, client::NegotiatedTlsParameters},
};

use super::{
    super::data::{
        Initiator, ResourceType, get_akamai_h2_info, get_http_info_and_capture, get_ja4h_info,
        get_request_info, get_user_agent_info,
    },
    State, Table, geo_report, h2_report, http3, render_table_rows, render_tables, tls,
};

pub(super) async fn sections(
    state: &State,
    parts: Parts,
    fetch_mode: SecFetchMode,
    resource: ResourceType,
    initiator: Initiator,
) -> Result<impl IntoHtml + use<>, BoxError> {
    let ja4h = get_ja4h_info(&parts);
    let mut request = get_request_info(
        fetch_mode,
        resource,
        initiator.clone(),
        &parts,
        state.geo_db.as_deref(),
    )
    .await?;
    let ua = get_user_agent_info(&parts.extensions).await;
    let http = get_http_info_and_capture(
        state,
        parts.headers,
        &parts.extensions,
        parts.version,
        initiator,
    )
    .await?;
    let h3 = parts.version == Version::HTTP_3;
    let application = match parts.version {
        Version::HTTP_2 => "HTTP/2".to_owned(),
        Version::HTTP_3 => "HTTP/3".to_owned(),
        _ => request.version.clone(),
    };
    let tls = tls::report(&parts.extensions)?;
    let tls_label = parts
        .extensions
        .get_ref::<NegotiatedTlsParameters>()
        .map(|p| match p.protocol_version {
            ProtocolVersion::TLSv1_3 => "TLS 1.3".to_owned(),
            ProtocolVersion::TLSv1_2 => "TLS 1.2".to_owned(),
            ProtocolVersion::TLSv1_1 => "TLS 1.1".to_owned(),
            ProtocolVersion::TLSv1_0 => "TLS 1.0".to_owned(),
            other => other.to_string(),
        });
    let transport = match http.quic_connection.as_ref() {
        Some(q) => format!(
            "QUIC {} / UDP",
            quic_version_name(q.version).label(u32::from(q.version).into())
        ),
        None if h3 => "QUIC / UDP".to_owned(),
        None => "TCP".to_owned(),
    };
    let client_ip = client_ip(&parts.extensions);
    let network = SocketInfo::ingress(&parts.extensions).map(|s| {
        if s.peer_addr().ip_addr.is_ipv4() {
            "IPv4"
        } else {
            "IPv6"
        }
    });
    let client_address = request.peer_addr.clone();
    let geo = request.geo.take();
    let location = match &geo {
        Some(info) => Either::A(geo_report(info)),
        None => Either::B(render_tables(vec![Table {
            title: "Location".to_owned(),
            rows: vec![(
                "Geolocation".to_owned(),
                match client_ip {
                    Some(ip) if ip.is_loopback() => "Loopback address",
                    _ if state.geo_db.is_none() => "No geolocation data source configured",
                    _ => "Unavailable",
                }
                .to_owned(),
            )],
        }])),
    };
    let geo_comment = rama::cli::service::geo::geo_attribution_html_comment(
        &state
            .geo_db
            .as_ref()
            .map(|db| db.attributions().collect::<Vec<_>>())
            .unwrap_or_default(),
    )
    .map(PreEscaped);

    let overview = header!(
        class = "connection-overview",
        div!(
            class = "endpoints",
            div!(
                small!("User agent · Client"),
                strong!(
                    ua.kind.clone().unwrap_or_else(|| "Unidentified".to_owned()),
                    ua.version.map(|n| format!(" {n}"))
                ),
                ua.platform.clone().map(|s| span!(s)),
                client_ip.map(|ip| endpoint_address("Reported client IP", ip.to_string()))
            ),
            div!(
                small!("Server"),
                strong!(
                    class = "server-identity",
                    rama::http::headers::Server::default().to_string()
                ),
                endpoint_address(
                    "Request authority",
                    request
                        .authority
                        .split_inclusive(['.', ':'])
                        .map(|part| (part.to_owned(), wbr!()))
                        .collect::<Vec<_>>()
                )
            )
        ),
        dl!(
            class = "connection-stack",
            "aria-label" = "Connection stack",
            stack_item("Application", application.clone()),
            tls_label.map(|v| stack_item(if h3 { "QUIC handshake" } else { "Security" }, v)),
            stack_item("Transport", transport.clone()),
            network.map(|v| stack_item("Network", v))
        ),
        p!(
            class = "request-line",
            code!(request.method.clone(), " ", request.path.clone())
        ),
    );
    let transport_kind = if h3 { "QUIC" } else { "TCP" };
    let links = nav!(
        class = "report-index",
        "aria-label" = "Report sections",
        a!(href = "#report-context", "Context"),
        a!(href = "#report-http", "HTTP"),
        tls.is_some().then(|| a!(href = "#report-tls", "TLS")),
        a!(href = "#report-transport", transport_kind),
        client_ip.map(|_| a!(href = "#report-network", "IP")),
        a!(href = "#report-source", "Source"),
    );
    let context = section(
        "report-context",
        "Connection context",
        "Request, user agent & location",
        div!(
            class = "context-grid",
            render_tables(vec![request.into(), ua.into()]),
            div!(class = "geo-tables", location)
        ),
    );

    let h3_data = http3::http3_observation_data(http.h3.as_ref());
    let h2 = http.h2_settings.map(h2_report);
    let headers = div!(
        class = "report-table",
        h2!("Http Headers"),
        table!(id = "request-headers", render_table_rows(http.headers))
    );
    let mut fingerprints = Vec::new();
    if let Some(fp) = ja4h {
        fingerprints.push(Table {
            title: "Ja4H".to_owned(),
            rows: vec![
                ("HTTP Client Fingerprint".to_owned(), fp.hash),
                ("Raw (Debug) String".to_owned(), fp.human_str),
            ],
        });
    }
    if parts.version == Version::HTTP_2
        && let Some(fp) = get_akamai_h2_info(&parts.extensions)
    {
        fingerprints.push(Table {
            title: "Akamai h2".to_owned(),
            rows: vec![
                ("Akamai h2 Client Fingerprint".to_owned(), fp.hash),
                ("Raw (Debug) String".to_owned(), fp.human_str),
            ],
        });
    }
    let application = section(
        "report-http",
        "L7 · Application",
        application,
        (
            h2,
            h3_data,
            h3.then(|| http3::http3_report(http.h3.as_ref())),
            headers,
            render_tables(fingerprints),
        ),
    );
    let security = tls.map(|view| {
        section(
            "report-tls",
            if h3 {
                "Security · Inside QUIC"
            } else {
                "Security · Over TCP"
            },
            "TLS handshake",
            view,
        )
    });
    let transport = section(
        "report-transport",
        "L4 · Transport",
        transport,
        (
            parts
                .extensions
                .get_ref::<QuicHandshakeParameters>()
                .map(http3::quic_parameters_report),
            render_tables(http3::quic_tables(
                http.quic.as_deref(),
                http.quic_connection.as_ref(),
            )),
            (!h3).then(|| {
                render_tables(vec![Table {
                    title: "TCP connection".to_owned(),
                    rows: vec![(
                        "Reported client address".to_owned(),
                        client_address.unwrap_or_else(|| "Unavailable".to_owned()),
                    )],
                }])
            }),
        ),
    );
    let network = client_ip.map(|ip| {
        section(
            "report-network",
            "L3 · Network",
            network.unwrap_or("IP"),
            render_tables(vec![Table {
                title: "IP address".to_owned(),
                rows: vec![("Reported client IP".to_owned(), ip.to_string())],
            }]),
        )
    });
    let source = section(
        "report-source",
        "Report metadata",
        "Source & observations",
        render_tables(vec![state.data_source.clone().into()]),
    );
    Ok((
        geo_comment,
        overview,
        links,
        context,
        application,
        security,
        transport,
        network,
        source,
    ))
}

fn endpoint_address(label: &'static str, value: impl IntoHtml) -> impl IntoHtml {
    p!(class = "endpoint-address", small!(label), code!(value))
}

fn stack_item(label: &'static str, value: impl IntoHtml) -> impl IntoHtml {
    div!(dt!(label), dd!(value))
}

fn section(
    id: &'static str,
    layer: &'static str,
    title: impl IntoHtml,
    content: impl IntoHtml,
) -> impl IntoHtml {
    section!(
        id = id,
        class = "report-section",
        header!(
            p!(class = "layer-name", layer),
            h2!(class = "section-title", title)
        ),
        content
    )
}
