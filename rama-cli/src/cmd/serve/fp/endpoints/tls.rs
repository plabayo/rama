use itertools::Itertools as _;
use rama::{
    cli::service::tls::NegotiatedTlsInfo,
    error::BoxError,
    extensions::Extensions,
    http::protocols::html::*,
    tls::{
        client::{ClientHello, ClientHelloExtension},
        server::ServerClientHellos,
    },
};

use super::{
    Table, comparison_cell, ech_tables, json_data_block, render_tables, tls_display_views,
};

const OFFERED: &str = "Client offered";
const SELECTED: &str = "Used on this connection";

pub(super) fn report(ext: &Extensions) -> Result<Option<impl IntoHtml + use<>>, BoxError> {
    let hellos = ServerClientHellos::from_extensions(ext);
    let (wire, inner) = tls_display_views(ext, &hellos)?;
    let negotiated = NegotiatedTlsInfo::from_extensions(ext).map(|info| {
        (
            json_data_block("rama-tls-negotiated", &info),
            comparison(info, hellos.effective()),
        )
    });
    let wire_tables: Vec<Table> = wire.map(Into::into).unwrap_or_default();
    let ech_tables = ech_tables(&hellos, inner);
    let observed = negotiated.is_some() || !wire_tables.is_empty() || !ech_tables.is_empty();
    Ok(observed.then_some((
        negotiated,
        render_tables(wire_tables),
        render_tables(ech_tables),
    )))
}

fn comparison(info: NegotiatedTlsInfo, hello: Option<&ClientHello>) -> impl IntoHtml + use<> {
    let versions = hello.map(|hello| match hello.supported_versions() {
        Some(versions) => versions.iter().join(", "),
        None => format!("{} (legacy version)", hello.protocol_version()),
    });
    let groups = hello
        .and_then(ClientHello::ext_supported_groups)
        .map(|v| v.iter().join(", "));
    let protocols = hello
        .and_then(ClientHello::ext_alpn)
        .map(|v| v.iter().join(", "));
    let cipher_offers = hello.map(|hello| {
        let suites = hello.cipher_suites();
        details!(
            open? = true,
            summary!(suites.len(), " offered"),
            code!(suites.iter().join(", "))
        )
    });
    let group = info.key_exchange_group.map(|group| {
        (
            code!(group),
            info.key_exchange_kind
                .map(|kind| small!(class = "kx-kind", kind.to_string())),
        )
    });

    section!(
        class = "protocol-comparison",
        h2!("TLS negotiated on this connection"),
        table!(
            thead!(tr!(
                th!(scope = "col", "Parameter"),
                th!(scope = "col", OFFERED),
                th!(scope = "col", SELECTED)
            )),
            tbody!(
                row("TLS version", versions, Some(info.protocol_version)),
                row("Key exchange group", groups, group),
                row("Cipher suite", cipher_offers, info.cipher_suite),
                row("ALPN", protocols, info.alpn),
                info.resumed.map(|resumed| row(
                    "Session",
                    None::<&str>,
                    Some(if resumed { "Resumed" } else { "Full handshake" })
                )),
                info.certificate_compression.map(|value| row(
                    "Server certificate compression",
                    hello.and_then(|hello| hello.extensions().iter().find_map(|extension| {
                        match extension {
                            ClientHelloExtension::CertificateCompression(algorithms) => {
                                Some(algorithms.iter().join(", "))
                            }
                            _ => None,
                        }
                    })),
                    Some(value)
                )),
                info.client_signature_scheme.map(|value| row(
                    "Client handshake signature",
                    None::<&str>,
                    Some(value)
                )),
            ),
        ),
    )
}

fn row(
    label: &'static str,
    offered: Option<impl IntoHtml>,
    selected: Option<impl IntoHtml>,
) -> impl IntoHtml {
    let no_offer = offered.is_none().then_some("—");
    let unavailable = selected.is_none().then_some("Unavailable");
    tr!(
        th!(scope = "row", label),
        comparison_cell(OFFERED, (offered, no_offer)),
        comparison_cell(SELECTED, (selected, unavailable))
    )
}
