use super::super::{PrecedingSegment, SendCommand, file::HarStream};
use rama::http::convert::http_file::{Encoder, request_from_har};
use rama::utils::octets::mib;
use rama::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::ExtensionsRef as _,
    http::{
        Request, Response, StatusCode, body::util::BodyExt as _, convert::curl,
        header::PROXY_AUTHORIZATION, proxy::PlaintextHttpProxyMode,
        service::web::response::IntoResponse as _,
    },
    net::{ProtocolInputExt as _, client::ProxyRoute},
    service::MirrorService,
    ua::layer::emulate::ProfileEmulateRelayRequestModifier,
};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt as _;

use super::writer::Writer;

#[derive(Debug, Clone)]
pub(super) struct RequestWriter {
    pub(super) writer: Writer,
    pub(super) format: Export,
}

#[derive(Debug, Clone)]
pub(super) enum Export {
    Curl {
        proxy_tunnel: bool,
        forward_proxy_auth: bool,
    },
    HttpFile {
        sensitive: bool,
        sidecars: Option<PathBuf>,
    },
}

async fn write_http_file(
    writer: &Writer,
    parts: rama::http::request::Parts,
    mut body: rama::http::Body,
    sensitive: bool,
    sidecars: Option<&Path>,
) -> Result<(), BoxError> {
    let mut out = Encoder::new(Vec::new()).with_sensitive_headers(sensitive);

    let mut bytes = Vec::new();
    let mut external = None;

    while let Some(frame) = body.frame().await {
        let data = frame?
            .into_data()
            .map_err(|_err| std::io::Error::other("HTTP files cannot represent trailers"))?;

        if data.is_empty() {
            continue;
        }

        if let Some(output) = sidecars {
            if external.is_none() {
                let (name, file) = writer.sidecar(output)?;
                out.write_external(&parts, &name)?;
                external = Some(tokio::fs::File::from_std(file));
            }
            if let Some(f) = &mut external {
                f.write_all(&data).await?;
            }
        } else {
            if bytes.len() + data.len() > mib(32) {
                return Err(std::io::Error::other(
                    "use --http-write-body-files for bodies over 32 MiB",
                )
                .into());
            }
            bytes.extend_from_slice(&data);
        }
    }

    if let Some(mut f) = external {
        f.flush().await?
    } else {
        out.write_request(&parts, &bytes).context(
            "inline HTTP export failed, use --http-write-body-files -o requests.http for ambiguous bodies",
        )?
    }
    writer.write_bytes(&out.into_inner()).await?;

    Ok(())
}

impl Service<Request> for RequestWriter {
    type Error = BoxError;
    type Output = Response;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let last = !req.extensions().contains::<PrecedingSegment>();

        // No connection is opened; the request replays against a drawn connection variant.
        let req = ProfileEmulateRelayRequestModifier::new(MirrorService::new())
            .serve(req)
            .await
            .context("rama: (request-writer) emulate UA")?;

        let (mut parts, body) = req.into_parts();
        let (proxy_tunnel, forward_proxy_auth) = match &self.format {
            Export::Curl {
                proxy_tunnel,
                forward_proxy_auth,
            } => (*proxy_tunnel, *forward_proxy_auth),
            Export::HttpFile {
                sensitive,
                sidecars,
            } => {
                write_http_file(&self.writer, parts, body, *sensitive, sidecars.as_deref()).await?;
                if last {
                    self.writer.commit();
                }

                return Ok(StatusCode::OK.into_response());
            }
        };
        let selected_proxy = parts
            .extensions()
            .get_ref::<ProxyRoute>()
            .and_then(ProxyRoute::proxy_address)
            .filter(|proxy| proxy.protocol.is_http());
        let proxy_mode = if proxy_tunnel {
            PlaintextHttpProxyMode::Tunnel
        } else {
            PlaintextHttpProxyMode::Forward
        };
        let is_forward_proxy =
            proxy_mode.should_forward(parts.target_protocol()) && selected_proxy.is_some();
        let configured_forward_credential = is_forward_proxy
            && forward_proxy_auth
            && selected_proxy.is_some_and(|proxy| proxy.credential.is_some());

        // Mirror the live client's credential boundary. A regular request
        // header can authenticate an established forward proxy, but it must
        // never be replayed to a direct, SOCKS, or CONNECT-tunneled origin.
        // A configured forward credential also wins over a manual value.
        if !is_forward_proxy || configured_forward_credential {
            parts.headers.remove(PROXY_AUTHORIZATION);
        }

        if is_forward_proxy
            && !forward_proxy_auth
            && let Some(ProxyRoute::Proxy(mut proxy)) =
                parts.extensions().get_ref::<ProxyRoute>().cloned()
        {
            proxy.credential = None;
            parts.extensions().insert(ProxyRoute::Proxy(proxy));
        }

        let payload = body
            .collect()
            .await
            .context("rama: (curl-writer) collect req payload")?
            .to_bytes();
        let compatibility = curl::CurlScriptCompatibility::native();
        let curl_cmd = curl::try_cmd_string_for_request_parts_and_payload_with_options(
            &parts,
            &payload,
            curl::CurlExportOptions::default()
                .with_proxy_tunnel(proxy_tunnel)
                .with_script_compatibility(compatibility),
            &curl::CurlScriptPayloadMode::Inline,
        )
        .context("rama: (curl-writer) create curl command")?;

        self.writer
            .write_bytes(curl_cmd.as_bytes())
            .await
            .context("rama: write curl command")?;

        Ok(StatusCode::OK.into_response())
    }
}

/// Convert only captured fields, bypassing send's transport defaults. Report
/// each unsupported entry without retaining a list proportional to the input.
pub(in crate::cmd::send::http) async fn export_har(
    cfg: &SendCommand,
    mut input: HarStream,
) -> Result<(), BoxError> {
    let writer = super::writer::try_new(cfg).await?;
    let mut encoder = Encoder::new(Vec::new()).with_sensitive_headers(cfg.file.preserve_sensitive);
    let mut written = 0usize;
    let mut failed = 0usize;
    while let Some((index, har)) = input.next().await? {
        let request = match request_from_har(&har) {
            Ok(request) => request,
            Err(error) => {
                eprintln!(
                    "{}",
                    error
                        .context("convert HAR entry")
                        .context_field("entry", index)
                );
                failed += 1;
                continue;
            }
        };
        let body = request.body();
        encoder.get_mut().clear();
        let mut external = None;
        let result = if cfg.file.http_write_body_files && !body.is_empty() {
            let output = cfg.output.as_deref().context("missing output file")?;
            let (name, file) = writer.sidecar(output)?;
            external = Some(file);
            encoder.write_external(&request, &name)
        } else if body.len() > mib(32) {
            Err(std::io::Error::other("body exceeds 32 MiB"))
        } else {
            encoder.write_request(&request, body)
        };

        if let Err(error) = result {
            eprintln!(
                "{}",
                error
                    .context("encode HAR entry")
                    .context_field("entry", index)
            );
            failed += 1;
            continue;
        }
        if let Some(file) = external {
            let mut file = tokio::fs::File::from_std(file);
            file.write_all(body).await?;
            file.flush().await?;
        }
        writer.write_chunk(encoder.get_mut()).await?;
        written += 1;
    }
    writer.flush().await?;
    if failed > 0 {
        return Err(BoxError::from_static_str("HAR export incomplete, use --select to narrow the selection or --http-write-body-files for binary or ambiguous bodies")
            .context_field("failed", failed));
    }
    if written == 0 {
        return Err(BoxError::from_static_str("no HAR requests selected"));
    }
    writer.commit();
    Ok(())
}
