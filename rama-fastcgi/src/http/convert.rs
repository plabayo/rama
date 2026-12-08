//! Conversion helpers between HTTP and FastCGI types.
//!
//! Emits the de-facto FastCGI parameter set that nginx / Apache / php-fpm
//! expect — see `specifications/nginx_fastcgi_params.md` for the curated
//! contract. Bodies stream through (no buffering) in both directions on the
//! request side; the response side currently collects stdout into a bounded
//! buffer (capped by
//! [`ClientOptions::max_stdout_bytes`][crate::client::ClientOptions::max_stdout_bytes]).

use memchr::memchr_iter;
use rama_core::{
    bytes::{Bytes, BytesMut},
    error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::ExtensionsRef,
    futures::TryStreamExt,
    telemetry::tracing,
};
use rama_http_types::{
    Body, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version,
    header::{
        self,
        hop_by_hop::{remove_hop_by_hop_request_headers, remove_hop_by_hop_response_headers},
    },
};
use rama_net::{AuthorityInputExt as _, Protocol, ProtocolInputExt as _, stream::SocketInfo};
use rama_utils::bytes::trim_ows;
use tokio_util::io::{ReaderStream, StreamReader};

use crate::{
    body::FastCgiBody,
    client::{ClientError, FastCgiClientRequest, FastCgiClientResponse},
    http::env::FastCgiHttpEnv,
    proto::cgi,
    server::{FastCgiRequest, FastCgiResponse},
};

// ─────────────────────────────────────────────────────────────────────────
// Header sets
// ─────────────────────────────────────────────────────────────────────────

static PROXY: HeaderName = HeaderName::from_static("proxy");
static DEDICATED_CGI_HEADERS: &[&HeaderName] = &[
    &header::HOST,
    &header::CONTENT_TYPE,
    &header::CONTENT_LENGTH,
];

// ─────────────────────────────────────────────────────────────────────────
// Outbound: HTTP request → FastCGI client request
// ─────────────────────────────────────────────────────────────────────────

/// Translate a `Version` to its CGI `SERVER_PROTOCOL` string.
///
/// Errors on unsupported / unknown versions rather than silently
/// down-casting — a backend deserves a clear `HTTP/x.y` mapping.
fn version_to_protocol(v: Version) -> Result<&'static str, BoxError> {
    match v {
        Version::HTTP_10 => Ok("HTTP/1.0"),
        Version::HTTP_11 => Ok("HTTP/1.1"),
        Version::HTTP_2 => Ok("HTTP/2"),
        Version::HTTP_3 => Ok("HTTP/3"),
        other => Err(BoxError::from_static_str(
            "fastcgi: unsupported HTTP version (cannot map to SERVER_PROTOCOL)",
        )
        .context_debug_field("version", other)),
    }
}

/// Server-side info derived from the request: host, port, transport scheme.
/// Always exists; falls back to localhost+default-port when no context can
/// be inferred.
struct ServerInfo {
    host: String,
    port: String,
    is_https: bool,
}

/// Derive server info from the request's resolved authority and protocol
/// (which already do the heavy lifting of URI / Forwarded / SNI /
/// Host-header resolution). Falls back to localhost only when no authority can
/// be resolved.
fn derive_server_info(
    authority: Option<&rama_net::address::HostWithOptPort>,
    protocol: Option<&Protocol>,
) -> ServerInfo {
    let is_https = protocol.map(Protocol::is_secure).unwrap_or(false);
    let scheme = if is_https {
        Protocol::HTTPS
    } else {
        Protocol::HTTP
    };
    let default_port = scheme.default_port().unwrap_or(80);

    let (host, port) = if let Some(authority) = authority {
        let host = authority.host.to_string();
        let port = authority
            .port
            .as_u16()
            .or_else(|| protocol.and_then(|p| p.default_port()))
            .unwrap_or(default_port);
        (host, port)
    } else {
        tracing::debug!(
            "fastcgi: no authority could be derived from the request, falling back to localhost"
        );
        ("localhost".to_owned(), default_port)
    };

    ServerInfo {
        host,
        port: port.to_string(),
        is_https,
    }
}

/// Map a header name into its `HTTP_*` CGI form (uppercase, `-` → `_`).
fn http_star_name(name: &HeaderName) -> String {
    let n = name.as_str();
    let mut out = String::with_capacity(5 + n.len());
    out.push_str("HTTP_");
    for ch in n.chars() {
        out.push(if ch == '-' {
            '_'
        } else {
            ch.to_ascii_uppercase()
        });
    }
    out
}

/// Every line of `name` as one value: RFC 3875 §4.1.18 rewrites repeated fields so, joining
/// cookie pieces as `; ` (RFC 9113 §8.2.3) and others as `, ` (RFC 9110 §5.3).
fn combined_field_value(headers: &HeaderMap, name: &HeaderName) -> Bytes {
    let separator = HeaderValue::from_static(if name == header::COOKIE { "; " } else { ", " });
    HeaderValue::join(headers.get_all(name), &separator)
        .map(Bytes::from)
        .unwrap_or_default()
}

fn io_error(e: BoxError) -> std::io::Error {
    std::io::Error::other(e)
}

/// Build a [`FastCgiClientRequest`] from an HTTP request **without** buffering
/// the body. The request body is plumbed through as a [`FastCgiBody`] backed
/// by the original [`Body`] stream.
///
/// CGI-environment defaults can be overridden by attaching a
/// [`FastCgiHttpEnv`] to the request's extensions before this is called.
pub(super) async fn http_request_to_fastcgi(
    req: Request,
) -> Result<FastCgiClientRequest, BoxError> {
    let peer = SocketInfo::ingress(req.extensions()).map(|info| info.address_pair());
    let env = req
        .extensions()
        .get_ref::<FastCgiHttpEnv>()
        .cloned()
        .unwrap_or_default();
    let authority = req.authority();
    let app_protocol = req.protocol().cloned();

    let (mut parts, body) = req.into_parts();
    remove_hop_by_hop_request_headers(&mut parts.headers);

    let protocol = version_to_protocol(parts.version)
        .context("fastcgi: build SERVER_PROTOCOL from HTTP version")?;

    let method = parts.method.as_str().to_owned();
    let path = parts.uri.path_or_root();
    let query = parts.uri.query_or_empty();
    let request_uri = parts.uri.request_target().into_owned();

    let server = derive_server_info(authority.as_ref(), app_protocol.as_ref());
    let scheme = if server.is_https {
        Protocol::HTTPS_SCHEME
    } else {
        Protocol::HTTP_SCHEME
    };

    let content_length_header = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let gateway_interface = env
        .gateway_interface
        .unwrap_or(cgi::GATEWAY_INTERFACE_CGI_1_1);
    let redirect_status = env.redirect_status.unwrap_or(cgi::REDIRECT_STATUS_OK);

    let mut params: Vec<(Bytes, Bytes)> = Vec::with_capacity(24);

    macro_rules! param {
        ($name:expr, $value:expr) => {{
            let value = $value;
            let value = ::std::convert::AsRef::<str>::as_ref(&value);
            params.push(($name, Bytes::copy_from_slice(value.as_bytes())));
        }};
    }

    // ── Required CGI/1.1 variables (RFC 3875 §4) ─────────────────────────
    params.push((cgi::GATEWAY_INTERFACE, gateway_interface));
    param!(cgi::SERVER_PROTOCOL, protocol);
    param!(cgi::REQUEST_METHOD, method);

    // ── Script / path split. The default policy treats the entire URL
    //    path as SCRIPT_NAME with empty PATH_INFO; this matches modern
    //    framework routing. Sites that need traditional script-file/extra
    //    path splitting should layer a router on top of this connector.
    param!(cgi::SCRIPT_NAME, path.clone());
    params.push((cgi::PATH_INFO, Bytes::new()));
    param!(cgi::QUERY_STRING, query);

    // ── nginx de-facto variables ─────────────────────────────────────────
    param!(cgi::REQUEST_URI, request_uri);
    param!(cgi::DOCUMENT_URI, path);
    param!(cgi::REQUEST_SCHEME, scheme);
    if server.is_https {
        params.push((cgi::HTTPS, cgi::HTTPS_ON));
    }
    // Required by php-fpm (with cgi.force_redirect=1, the default).
    params.push((cgi::REDIRECT_STATUS, redirect_status));

    if let Some(server_software) = env.server_software {
        params.push((cgi::SERVER_SOFTWARE, server_software));
    }

    param!(cgi::SERVER_NAME, server.host);
    param!(cgi::SERVER_PORT, server.port);

    if let Some(peer) = peer {
        param!(cgi::REMOTE_ADDR, peer.peer_address.ip_addr().to_string());
        param!(cgi::REMOTE_PORT, peer.peer_address.port().to_string());
        if let Some(local) = peer.local_address {
            param!(cgi::SERVER_ADDR, local.ip_addr().to_string());
        }
    }

    // CONTENT_LENGTH always emitted (matches nginx; php-fpm depends on it
    // for `$_POST` parsing). Falls back to "0" when the upstream client
    // used chunked encoding — `php://input` still works because FastCGI
    // STDIN EOS terminates the body stream correctly.
    param!(
        cgi::CONTENT_LENGTH,
        content_length_header.unwrap_or_else(|| "0".to_owned())
    );

    // As sent, so the application judges the type as any server would, not as a lenient reading.
    if parts.headers.contains_key(header::CONTENT_TYPE) {
        params.push((
            cgi::CONTENT_TYPE,
            combined_field_value(&parts.headers, &header::CONTENT_TYPE),
        ));
    }

    // ── HTTP_* header mapping (RFC 3875 §4.1.18): one variable per field ──
    for name in parts.headers.keys() {
        // As Apache: other names could shadow a variable; `HTTP_PROXY` sets a proxy (httpoxy).
        if DEDICATED_CGI_HEADERS.contains(&name)
            || name == PROXY
            || !name
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            continue;
        }
        params.push((
            Bytes::from(http_star_name(name)),
            combined_field_value(&parts.headers, name),
        ));
    }

    // ── Body: stream into FastCgiBody (no .collect) ─────────────────────
    let body_stream = body.into_data_stream().map_err(io_error);
    let body_reader = StreamReader::new(body_stream);
    let stdin = FastCgiBody::from_reader(body_reader);

    Ok(FastCgiClientRequest::new(params).with_stdin(stdin))
}

// ─────────────────────────────────────────────────────────────────────────
// Inbound: FastCGI client response → HTTP response
// ─────────────────────────────────────────────────────────────────────────

/// Parse a `Status: NNN [reason]` value into a `StatusCode`.
fn parse_cgi_status(raw_value: &[u8]) -> Option<StatusCode> {
    let s = std::str::from_utf8(raw_value).ok()?;
    let code_str = s.split(' ').next()?;
    let n = code_str.parse::<u16>().ok()?;
    StatusCode::from_u16(n).ok()
}

fn validate_response_status(status: StatusCode) -> Result<(), BoxError> {
    if status == StatusCode::SWITCHING_PROTOCOLS {
        return Err(
            BoxError::from_static_str("fastcgi: protocol switching is unsupported")
                .context_field("status", status),
        );
    }
    Ok(())
}

/// Parse a [`FastCgiClientResponse`] (CGI stdout) into an HTTP [`Response`].
pub(super) fn fastcgi_response_to_http(
    resp: FastCgiClientResponse,
    method: &Method,
) -> Result<Response, BoxError> {
    let FastCgiClientResponse {
        stdout,
        stderr,
        app_status,
    } = resp;
    let failed = app_status != 0;
    let application_failure = || ClientError::application_failed(app_status, stderr.clone());
    let (header_bytes, body_bytes) = match split_cgi_response(&stdout) {
        Some(parts) => parts,
        None if failed => return Err(application_failure().into()),
        None => (&stdout[..], &[][..]),
    };

    let mut status = None;
    let mut headers = HeaderMap::new();
    let mut content_length_matches = true;

    for line in header_bytes.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some(sep) = line.iter().position(|&b| b == b':') else {
            tracing::debug!(
                line = %String::from_utf8_lossy(line),
                "fastcgi: dropping malformed CGI response header (no ':' separator)"
            );
            continue;
        };
        let raw_name = &line[..sep];
        let raw_value = &line[sep + 1..];
        if raw_name.eq_ignore_ascii_case(b"Content-Length") {
            content_length_matches &= raw_value.split(|&b| b == b',').all(|value| {
                let value = trim_ows(value);
                value.iter().all(u8::is_ascii_digit)
                    && str::from_utf8(value).ok().and_then(|v| v.parse().ok())
                        == Some(body_bytes.len())
            });
        }
        let raw_value = raw_value.trim_ascii();
        if raw_name.eq_ignore_ascii_case(b"Status") {
            match parse_cgi_status(raw_value) {
                Some(parsed) => status = Some(parsed),
                None => {
                    tracing::debug!(
                        value = %String::from_utf8_lossy(raw_value),
                        "fastcgi: dropping invalid Status header"
                    );
                }
            }
            continue;
        }
        let Ok(header_name) = HeaderName::from_bytes(raw_name) else {
            tracing::debug!(
                header.name = %String::from_utf8_lossy(raw_name),
                "fastcgi: dropping response header with invalid name"
            );
            continue;
        };
        let Ok(header_value) = HeaderValue::from_bytes(raw_value) else {
            tracing::debug!(
                header.name = %header_name,
                header.value = %String::from_utf8_lossy(raw_value),
                "fastcgi: dropping response header with invalid value"
            );
            continue;
        };
        headers.try_append(header_name, header_value)?;
    }

    remove_hop_by_hop_response_headers(&mut headers);
    // Local redirects also go to the client because the bridge cannot re-dispatch requests.
    let status = status.unwrap_or_else(|| {
        if headers.contains_key(header::LOCATION) {
            StatusCode::FOUND
        } else {
            StatusCode::OK
        }
    });
    if let Err(error) = validate_response_status(status) {
        return Err(if failed {
            application_failure().into()
        } else {
            error
        });
    }
    if !content_length_matches
        && method != Method::HEAD
        && !status.is_informational()
        && !matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        return Err(application_failure().into());
    }

    let mut response = Response::new(Body::from(stdout.slice_ref(body_bytes)));
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    if !stderr.is_empty() {
        tracing::debug!(
            stderr.bytes = stderr.len(),
            stderr.body = %String::from_utf8_lossy(&stderr),
            "fastcgi: backend wrote to STDERR"
        );
    }
    Ok(response)
}

// ─────────────────────────────────────────────────────────────────────────
// Inbound: FastCGI server request → HTTP request
// ─────────────────────────────────────────────────────────────────────────

/// Parse a CGI `SERVER_PROTOCOL` value into a `Version`. Returns `Err` on an
/// unrecognised value (instead of silently downgrading), and logs at debug
/// when defaulting because the variable was absent entirely.
fn parse_server_protocol(value: Option<&str>) -> Result<Version, BoxError> {
    match value {
        Some("HTTP/1.0") => Ok(Version::HTTP_10),
        Some("HTTP/1.1") => Ok(Version::HTTP_11),
        Some("HTTP/2" | "HTTP/2.0") => Ok(Version::HTTP_2),
        Some("HTTP/3" | "HTTP/3.0") => Ok(Version::HTTP_3),
        Some(other) => Err(
            BoxError::from_static_str("fastcgi: unsupported SERVER_PROTOCOL value")
                .context_str_field("value", other),
        ),
        None => {
            tracing::debug!("fastcgi: SERVER_PROTOCOL missing, defaulting to HTTP/1.1");
            Ok(Version::HTTP_11)
        }
    }
}

/// Read a UTF-8 param by name. Returns `None` if absent or non-UTF8.
fn param_str<'a>(params: &'a [(Bytes, Bytes)], name: &[u8]) -> Option<&'a str> {
    params
        .iter()
        .find(|(n, _)| n.as_ref() == name)
        .and_then(|(_, v)| std::str::from_utf8(v).ok())
}

fn param_bytes<'a>(params: &'a [(Bytes, Bytes)], name: &[u8]) -> Option<&'a [u8]> {
    params
        .iter()
        .find(|(n, _)| n.as_ref() == name)
        .map(|(_, v)| v.as_ref())
}

/// Reconstruct an HTTP [`Request`] from FastCGI CGI environment variables,
/// streaming the FastCGI `stdin` directly into the HTTP body.
pub(super) async fn fastcgi_request_to_http(req: FastCgiRequest) -> Result<Request, BoxError> {
    let FastCgiRequest { params, stdin, .. } = req;

    let method: Method = if let Some(m) = param_str(&params, b"REQUEST_METHOD") {
        m.parse().context("fastcgi: parse REQUEST_METHOD")?
    } else {
        tracing::debug!("fastcgi: REQUEST_METHOD missing, defaulting to GET");
        Method::GET
    };

    // Prefer REQUEST_URI (raw URI as the web server received it) when present
    // — it round-trips path + query precisely, avoiding script/path-info
    // reconstruction ambiguity.
    let uri_str: String = if let Some(req_uri) = param_str(&params, b"REQUEST_URI") {
        req_uri.to_owned()
    } else {
        tracing::debug!(
            "fastcgi: REQUEST_URI absent, reconstructing URI from SCRIPT_NAME + PATH_INFO + QUERY_STRING"
        );
        let script_name = param_str(&params, b"SCRIPT_NAME").unwrap_or("/");
        let path_info = param_str(&params, b"PATH_INFO").unwrap_or("");
        let query = param_str(&params, b"QUERY_STRING").unwrap_or("");
        if query.is_empty() {
            format!("{script_name}{path_info}")
        } else {
            format!("{script_name}{path_info}?{query}")
        }
    };

    let version =
        parse_server_protocol(param_str(&params, b"SERVER_PROTOCOL")).context("fastcgi")?;

    let mut builder = Request::builder()
        .method(method)
        .uri(uri_str)
        .version(version);

    let mut have_host = false;

    for (name, value) in &params {
        let Ok(name_str) = std::str::from_utf8(name) else {
            continue;
        };
        if let Some(suffix) = name_str.strip_prefix("HTTP_") {
            let mut header_name = String::with_capacity(suffix.len());
            for ch in suffix.chars() {
                header_name.push(if ch == '_' {
                    '-'
                } else {
                    ch.to_ascii_lowercase()
                });
            }
            let Ok(hname) = HeaderName::from_bytes(header_name.as_bytes()) else {
                tracing::debug!(
                    cgi.name = %name_str,
                    "fastcgi: dropping HTTP_* param with invalid header name"
                );
                continue;
            };
            let Ok(hval) = HeaderValue::from_bytes(value) else {
                tracing::debug!(
                    header.name = %hname,
                    "fastcgi: dropping HTTP_* param with invalid header value"
                );
                continue;
            };
            if hname == header::HOST {
                have_host = true;
            }
            builder = builder.header(hname, hval);
        } else if name_str.eq_ignore_ascii_case("CONTENT_TYPE") {
            if let Ok(hval) = HeaderValue::from_bytes(value) {
                builder = builder.header(header::CONTENT_TYPE, hval);
            } else {
                tracing::debug!("fastcgi: dropping CONTENT_TYPE with invalid header value");
            }
        } else if name_str.eq_ignore_ascii_case("CONTENT_LENGTH")
            && let Ok(hval) = HeaderValue::from_bytes(value)
        {
            builder = builder.header(header::CONTENT_LENGTH, hval);
        }
    }

    // Only synthesise Host from SERVER_NAME / SERVER_PORT when HTTP_HOST was
    // not already supplied — otherwise we'd inject a duplicate.
    if !have_host && let Some(name_bytes) = param_bytes(&params, b"SERVER_NAME") {
        let host = match param_str(&params, b"SERVER_PORT")
            .filter(|&p| p != "80" && p != "443" && !p.is_empty())
        {
            Some(port) => {
                let mut h = BytesMut::with_capacity(name_bytes.len() + 1 + port.len());
                h.extend_from_slice(name_bytes);
                h.extend_from_slice(b":");
                h.extend_from_slice(port.as_bytes());
                h.freeze()
            }
            None => Bytes::copy_from_slice(name_bytes),
        };
        match HeaderValue::from_maybe_shared(host.clone()) {
            Ok(hval) => builder = builder.header(header::HOST, hval),
            Err(err) => tracing::debug!(
                ?err,
                host = %String::from_utf8_lossy(&host),
                "fastcgi: synthesised Host header is not a valid HeaderValue, dropping"
            ),
        }
    }

    if let Some(headers) = builder.headers_mut() {
        remove_hop_by_hop_request_headers(headers);
    }

    // Stream FastCgiBody → http Body without collecting.
    let stream = ReaderStream::new(stdin);
    builder.body(Body::from_stream(stream)).map_err(Into::into)
}

// ─────────────────────────────────────────────────────────────────────────
// Outbound: HTTP response → FastCGI server response (stdout serialization)
// ─────────────────────────────────────────────────────────────────────────

/// Serialize an HTTP [`Response`] to CGI stdout format, streaming the body
/// through as a [`FastCgiBody`] (no buffering).
pub(super) async fn http_response_to_fastcgi(resp: Response) -> Result<FastCgiResponse, BoxError> {
    validate_response_status(resp.status())?;
    let (mut parts, body) = resp.into_parts();
    remove_hop_by_hop_response_headers(&mut parts.headers);
    parts.headers.remove("status");

    let status = parts.status;
    let reason = status.canonical_reason().unwrap_or("Unknown");

    // Build headers prefix in memory (always small).
    let mut header_buf = BytesMut::new();
    header_buf.extend_from_slice(b"Status: ");
    header_buf.extend_from_slice(status.as_str().as_bytes());
    header_buf.extend_from_slice(b" ");
    header_buf.extend_from_slice(reason.as_bytes());
    header_buf.extend_from_slice(b"\r\n");

    for (name, value) in &parts.headers {
        header_buf.extend_from_slice(name.as_str().as_bytes());
        header_buf.extend_from_slice(b": ");
        header_buf.extend_from_slice(value.as_bytes());
        header_buf.extend_from_slice(b"\r\n");
    }
    header_buf.extend_from_slice(b"\r\n");

    // Chain header buffer with the streaming body.
    let header_reader = std::io::Cursor::new(header_buf.freeze());
    let body_stream = body.into_data_stream().map_err(io_error);
    let body_reader = StreamReader::new(body_stream);
    let chained = tokio::io::AsyncReadExt::chain(header_reader, body_reader);

    Ok(FastCgiResponse::new(FastCgiBody::from_reader(chained)))
}

// ─────────────────────────────────────────────────────────────────────────
// Header/body split for CGI stdout
// ─────────────────────────────────────────────────────────────────────────

fn split_cgi_response(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut start = 0;
    for end in memchr_iter(b'\n', data) {
        if matches!(&data[start..end], b"" | b"\r") {
            return Some((&data[..start], &data[end + 1..]));
        }
        start = end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::bytes::Bytes;
    use rama_core::extensions::{Egress, Extensions, Ingress};
    use rama_http_types::body::BodyExtractExt as _;
    use tokio::io::AsyncReadExt as _;

    #[test]
    fn test_split_cgi_response_crlf() {
        let (h, b) = split_cgi_response(b"Status: 200 OK\r\nFoo: bar\r\n\r\nhello").unwrap();
        assert_eq!(h, b"Status: 200 OK\r\nFoo: bar\r\n");
        assert_eq!(b, b"hello");
    }

    #[test]
    fn test_split_cgi_response_lf() {
        let (h, b) = split_cgi_response(b"Content-Type: text/plain\n\nhello").unwrap();
        assert_eq!(h, b"Content-Type: text/plain\n");
        assert_eq!(b, b"hello");
    }

    fn backend_response(stdout: &'static [u8], app_status: u32) -> FastCgiClientResponse {
        FastCgiClientResponse {
            stdout: Bytes::from_static(stdout),
            stderr: Bytes::from_static(b"script diagnostic"),
            app_status,
        }
    }

    #[test]
    fn empty_stdout_is_an_application_failure_only_on_nonzero_exit() {
        let error = fastcgi_response_to_http(backend_response(b"", 7), &Method::GET).unwrap_err();
        let error = error.downcast_ref::<ClientError>().unwrap();
        assert_eq!(error.app_status(), Some(7));
        assert_eq!(error.stderr(), b"script diagnostic");

        let response = fastcgi_response_to_http(backend_response(b"", 0), &Method::GET).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn unterminated_headers_are_accepted_only_on_zero_exit() {
        let stdout = b"Content-Type: text/plain\r\n";
        let error =
            fastcgi_response_to_http(backend_response(stdout, 7), &Method::GET).unwrap_err();
        let error = error.downcast_ref::<ClientError>().unwrap();
        assert_eq!(error.app_status(), Some(7));
        assert_eq!(error.stderr(), b"script diagnostic");

        let response = fastcgi_response_to_http(backend_response(stdout, 0), &Method::GET).unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/plain");
        assert!(response.try_into_string().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn complete_headers_preserve_status_and_body_on_any_exit() {
        let cases: &[(&[u8], StatusCode, &str)] = &[
            (
                b"Status: 300 Multiple Choices\r\nContent-Type: text/html\r\n\r\nchoices",
                StatusCode::MULTIPLE_CHOICES,
                "choices",
            ),
            (b"X-Trace: yes\r\n\r\npartial", StatusCode::OK, "partial"),
            (b"\r\nbody", StatusCode::OK, "body"),
            (
                b"Status: 418 I'm a teapot\n\nhi\r\n\r\nthere",
                StatusCode::IM_A_TEAPOT,
                "hi\r\n\r\nthere",
            ),
        ];
        for app_status in [0, 7] {
            for &(stdout, status, body) in cases {
                let response =
                    fastcgi_response_to_http(backend_response(stdout, app_status), &Method::GET)
                        .unwrap();
                assert_eq!(response.status(), status);
                assert_eq!(response.try_into_string().await.unwrap(), body);
            }
        }
    }

    #[tokio::test]
    async fn matching_content_length_preserves_the_body_on_any_exit() {
        let stdout = b"Content-Length: 2, 02\r\ncontent-length: 2\r\n\r\nhi";
        for app_status in [0, 7] {
            let response =
                fastcgi_response_to_http(backend_response(stdout, app_status), &Method::GET)
                    .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.try_into_string().await.unwrap(), "hi");
        }
    }

    #[test]
    fn invalid_or_mismatched_content_length_reports_application_failure_on_any_exit() {
        let cases: &[&[u8]] = &[
            b"Content-Length: 3\r\n\r\nhi",
            b"Content-Length: 1\r\n\r\nhi",
            b"Content-Length: 2\r\ncontent-length: 3\r\n\r\nhi",
            b"Content-Length: 2, 3\r\n\r\nhi",
            b"Content-Length: +2\r\n\r\nhi",
            b"Content-Length: 2\0\r\n\r\nhi",
            b"Connection: content-length\r\nContent-Length: 3\r\n\r\nhi",
        ];
        for app_status in [0, 7] {
            for &stdout in cases {
                let error =
                    fastcgi_response_to_http(backend_response(stdout, app_status), &Method::GET)
                        .unwrap_err();
                let error = error.downcast_ref::<ClientError>().unwrap();
                assert_eq!(error.app_status(), Some(app_status));
                assert_eq!(error.stderr(), b"script diagnostic");
            }
        }
    }

    #[test]
    fn bodyless_statuses_do_not_require_the_declared_body_length() {
        let cases: &[(&[u8], StatusCode)] = &[
            (
                b"Status: 103 Early Hints\r\nContent-Length: 9\r\n\r\n",
                StatusCode::EARLY_HINTS,
            ),
            (
                b"Status: 204 No Content\r\nContent-Length: 9\r\n\r\n",
                StatusCode::NO_CONTENT,
            ),
            (
                b"Status: 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
                StatusCode::NOT_MODIFIED,
            ),
        ];
        for app_status in [0, 7] {
            for &(stdout, status) in cases {
                let response =
                    fastcgi_response_to_http(backend_response(stdout, app_status), &Method::GET)
                        .unwrap();
                assert_eq!(response.status(), status);
                assert_eq!(response.headers()[header::CONTENT_LENGTH], "9");
            }
        }
    }

    #[test]
    fn location_defaults_to_found_on_any_exit() {
        let cases: &[(&[u8], StatusCode, &str)] = &[
            (b"Location: /next\r\n\r\n", StatusCode::FOUND, "/next"),
            (
                b"Location: https://example.test/next\r\n\r\n",
                StatusCode::FOUND,
                "https://example.test/next",
            ),
            (
                b"Status: 302 Found\r\nLocation: https://example.test/next\r\n\r\n",
                StatusCode::FOUND,
                "https://example.test/next",
            ),
            (
                b"Status: 307\r\nLocation: /next\r\n\r\n",
                StatusCode::TEMPORARY_REDIRECT,
                "/next",
            ),
        ];
        for app_status in [0, 7] {
            for &(stdout, status, location) in cases {
                let response =
                    fastcgi_response_to_http(backend_response(stdout, app_status), &Method::GET)
                        .unwrap();
                assert_eq!(response.status(), status);
                assert_eq!(response.headers()[header::LOCATION], location);
            }
        }
    }

    #[test]
    fn test_fastcgi_response_to_http_defaults_to_200() {
        let stdout = b"Content-Type: text/plain\r\n\r\nhello";
        let resp = fastcgi_response_to_http(
            FastCgiClientResponse {
                stdout: Bytes::from_static(stdout),
                stderr: Bytes::new(),
                app_status: 0,
            },
            &Method::GET,
        )
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn test_fastcgi_response_to_http_drops_invalid_header_name() {
        // A space in the header name is invalid; HeaderName::from_bytes rejects it.
        let stdout = b"Bad Header: value\r\nGood-Header: ok\r\n\r\n";
        let resp = fastcgi_response_to_http(
            FastCgiClientResponse {
                stdout: Bytes::from_static(stdout),
                stderr: Bytes::new(),
                app_status: 0,
            },
            &Method::GET,
        )
        .unwrap();
        assert!(resp.headers().get("good-header").is_some());
    }

    #[test]
    fn test_parse_cgi_status_handles_reason_phrase_or_bare_code() {
        assert_eq!(parse_cgi_status(b"200 OK"), Some(StatusCode::OK));
        assert_eq!(parse_cgi_status(b"201"), Some(StatusCode::CREATED));
        assert_eq!(parse_cgi_status(b""), None);
        assert_eq!(parse_cgi_status(b"not a number"), None);
        assert_eq!(parse_cgi_status(b"9999"), None);
    }

    #[test]
    fn test_version_to_protocol_rejects_unknown() {
        assert_eq!(version_to_protocol(Version::HTTP_11).unwrap(), "HTTP/1.1");
        assert_eq!(version_to_protocol(Version::HTTP_10).unwrap(), "HTTP/1.0");
        assert_eq!(version_to_protocol(Version::HTTP_2).unwrap(), "HTTP/2");
        // HTTP_09 is a valid Version variant but we don't support it.
        version_to_protocol(Version::HTTP_09).unwrap_err();
    }

    #[test]
    fn test_parse_server_protocol_errors_on_unknown() {
        assert_eq!(
            parse_server_protocol(Some("HTTP/1.1")).unwrap(),
            Version::HTTP_11
        );
        assert_eq!(
            parse_server_protocol(Some("HTTP/2.0")).unwrap(),
            Version::HTTP_2
        );
        parse_server_protocol(Some("SPDY/3")).unwrap_err();
        // Absent → debug-log + default to HTTP/1.1 (legitimate behaviour).
        assert_eq!(parse_server_protocol(None).unwrap(), Version::HTTP_11);
    }

    #[tokio::test]
    async fn test_fastcgi_request_to_http_no_duplicate_host() {
        let params: Vec<(Bytes, Bytes)> = vec![
            (
                Bytes::from_static(b"REQUEST_METHOD"),
                Bytes::from_static(b"GET"),
            ),
            (Bytes::from_static(b"REQUEST_URI"), Bytes::from_static(b"/")),
            (
                Bytes::from_static(b"SERVER_NAME"),
                Bytes::from_static(b"example.com"),
            ),
            (
                Bytes::from_static(b"SERVER_PORT"),
                Bytes::from_static(b"443"),
            ),
            (
                Bytes::from_static(b"HTTP_HOST"),
                Bytes::from_static(b"explicit.example"),
            ),
        ];
        let req = FastCgiRequest {
            request_id: 1,
            role: crate::proto::Role::Responder,
            keep_conn: false,
            params,
            stdin: FastCgiBody::empty(),
            data: FastCgiBody::empty(),
        };
        let http_req = fastcgi_request_to_http(req).await.unwrap();
        let host_count = http_req.headers().get_all("host").iter().count();
        assert_eq!(host_count, 1, "must not duplicate Host header");
        assert_eq!(http_req.headers().get("host").unwrap(), "explicit.example");
    }

    #[tokio::test]
    async fn test_http_request_to_fastcgi_emits_required_vars() {
        let req = Request::builder()
            .method("POST")
            .uri("http://example.com/path?q=1")
            .header("host", "example.com")
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let find = |k: &[u8]| -> Option<Bytes> {
            fcgi.params
                .iter()
                .find(|(n, _)| n.as_ref() == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(find(b"REQUEST_METHOD").as_deref(), Some(b"POST".as_ref()));
        assert_eq!(
            find(b"GATEWAY_INTERFACE").as_deref(),
            Some(b"CGI/1.1".as_ref())
        );
        assert_eq!(find(b"SCRIPT_NAME").as_deref(), Some(b"/path".as_ref()));
        assert_eq!(find(b"DOCUMENT_URI").as_deref(), Some(b"/path".as_ref()));
        assert_eq!(find(b"REQUEST_URI").as_deref(), Some(b"/path?q=1".as_ref()));
        assert_eq!(find(b"QUERY_STRING").as_deref(), Some(b"q=1".as_ref()));
        assert_eq!(find(b"REDIRECT_STATUS").as_deref(), Some(b"200".as_ref()));
        assert_eq!(
            find(b"CONTENT_TYPE").as_deref(),
            Some(b"application/json".as_ref())
        );
        assert_eq!(
            find(b"SERVER_NAME").as_deref(),
            Some(b"example.com".as_ref())
        );
        // Host should NOT be forwarded as HTTP_HOST.
        assert!(find(b"HTTP_HOST").is_none());
    }

    /// `Content-Type` passes as sent, its lines combined: never a type the application did not
    /// receive, such as `application/json` out of what the CORS safelist judged `text/plain`.
    #[tokio::test]
    async fn test_content_type_var_is_the_value_as_sent() {
        for (lines, expected) in [
            (
                &["Application/JSON; charset=UTF-8"][..],
                Some("Application/JSON; charset=UTF-8"),
            ),
            (
                &["text/plain;,application/json"],
                Some("text/plain;,application/json"),
            ),
            (
                &["text/plain", "application/json"],
                Some("text/plain, application/json"),
            ),
            (&[], None),
        ] {
            let mut req = Request::builder().method("POST").uri("http://example.com/");
            for line in lines {
                req = req.header("content-type", *line);
            }
            let fcgi = http_request_to_fastcgi(req.body(Body::from("{}")).unwrap())
                .await
                .unwrap();
            let content_type = fcgi
                .params
                .iter()
                .find(|(name, _)| name.as_ref() == b"CONTENT_TYPE")
                .map(|(_, value)| value.clone());
            assert_eq!(
                content_type.as_deref(),
                expected.map(str::as_bytes),
                "{lines:?}"
            );
        }
    }

    /// RFC 3875 §4.1.18: one variable per field, its lines combined.
    #[tokio::test]
    async fn repeated_fields_become_one_variable() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .header("x-real-ip", "203.0.113.5")
            .header("x-real-ip", "198.51.100.7")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(Body::empty())
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let values = |name: &[u8]| -> Vec<Bytes> {
            fcgi.params
                .iter()
                .filter(|(n, _)| n.as_ref() == name)
                .map(|(_, v)| v.clone())
                .collect()
        };
        assert_eq!(
            values(b"HTTP_X_REAL_IP"),
            [Bytes::from_static(b"203.0.113.5, 198.51.100.7")]
        );
        assert_eq!(values(b"HTTP_COOKIE"), [Bytes::from_static(b"a=1; b=2")]);
    }

    #[tokio::test]
    async fn only_end_to_end_request_fields_become_cgi_variables() {
        let req = Request::builder()
            .uri("http://example.com/")
            .header("connection", "keep-alive, X-Local-A")
            .header("connection", "X-Local-B, Early-Data")
            .header("x-local-a", "a")
            .header("x-local-b", "b")
            .header("early-data", "1")
            .header("x-end-to-end", "c")
            .body(Body::empty())
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();

        assert!(param_bytes(&fcgi.params, b"HTTP_CONNECTION").is_none());
        assert!(param_bytes(&fcgi.params, b"HTTP_X_LOCAL_A").is_none());
        assert!(param_bytes(&fcgi.params, b"HTTP_X_LOCAL_B").is_none());
        assert_eq!(param_str(&fcgi.params, b"HTTP_X_END_TO_END"), Some("c"));
        assert_eq!(param_str(&fcgi.params, b"HTTP_EARLY_DATA"), Some("1"));
    }

    #[test]
    fn only_end_to_end_cgi_response_fields_become_http_headers() {
        let response = fastcgi_response_to_http(
            FastCgiClientResponse {
                stdout: Bytes::from_static(
                    b"Connection: x-local\r\nX-Local: a\r\nX-End-To-End: b\r\n\r\n",
                ),
                stderr: Bytes::new(),
                app_status: 0,
            },
            &Method::GET,
        )
        .unwrap();
        assert!(!response.headers().contains_key(header::CONNECTION));
        assert!(!response.headers().contains_key("x-local"));
        assert_eq!(response.headers()["x-end-to-end"], "b");
    }

    #[tokio::test]
    async fn http_service_protocol_switch_is_rejected() {
        let response = Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .body(Body::empty())
            .unwrap();

        http_response_to_fastcgi(response).await.unwrap_err();
    }

    #[tokio::test]
    async fn http_response_serializes_only_the_cgi_status() {
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("Status", "101 Switching Protocols")
            .header("status", "404 Not Found")
            .body(Body::empty())
            .unwrap();

        let mut response = http_response_to_fastcgi(response).await.unwrap();
        let mut stdout = Vec::new();
        response.stdout.read_to_end(&mut stdout).await.unwrap();

        assert_eq!(stdout, b"Status: 200 OK\r\n\r\n");
    }

    /// No field may shadow another's variable or set a CGI application's proxy (httpoxy).
    #[tokio::test]
    async fn fields_that_would_collide_are_not_passed() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .header("x-real-ip", "203.0.113.5")
            .header("x_real_ip", "198.51.100.7")
            .header("x-real.ip", "198.51.100.8")
            .header("proxy", "http://attacker.test")
            .body(Body::empty())
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let values = |name: &[u8]| -> Vec<Bytes> {
            fcgi.params
                .iter()
                .filter(|(n, _)| n.as_ref() == name)
                .map(|(_, v)| v.clone())
                .collect()
        };
        assert_eq!(
            values(b"HTTP_X_REAL_IP"),
            [Bytes::from_static(b"203.0.113.5")]
        );
        // PHP reads `HTTP_X_REAL.IP` as `HTTP_X_REAL_IP`.
        assert!(values(b"HTTP_X_REAL.IP").is_empty());
        assert!(values(b"HTTP_PROXY").is_empty());
    }

    #[tokio::test]
    async fn the_remote_addr_is_the_ingress_peer() {
        let req = Request::builder()
            .uri("http://example.com/")
            .body(Body::empty())
            .unwrap();
        let ingress = Extensions::new();
        ingress.insert(SocketInfo::new(None, "203.0.113.5:1000".parse().unwrap()));
        req.extensions().insert(Ingress(ingress));
        let egress = Extensions::new();
        egress.insert(SocketInfo::new(None, "198.51.100.7:9000".parse().unwrap()));
        req.extensions().insert(Egress(egress));
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let remote_addr = fcgi
            .params
            .iter()
            .find(|(name, _)| name.as_ref() == b"REMOTE_ADDR")
            .map(|(_, value)| value.clone());
        assert_eq!(remote_addr.as_deref(), Some(b"203.0.113.5".as_ref()));
    }

    #[tokio::test]
    async fn test_http_request_to_fastcgi_keeps_uri_components_encoded() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/path%20with?q=a%2Bb")
            .body(Body::empty())
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let find = |k: &[u8]| -> Option<Bytes> {
            fcgi.params
                .iter()
                .find(|(n, _)| n.as_ref() == k)
                .map(|(_, v)| v.clone())
        };

        assert_eq!(
            find(b"SCRIPT_NAME").as_deref(),
            Some(b"/path%20with".as_ref())
        );
        assert_eq!(
            find(b"DOCUMENT_URI").as_deref(),
            Some(b"/path%20with".as_ref())
        );
        assert_eq!(
            find(b"REQUEST_URI").as_deref(),
            Some(b"/path%20with?q=a%2Bb".as_ref())
        );
        assert_eq!(find(b"QUERY_STRING").as_deref(), Some(b"q=a%2Bb".as_ref()));
    }

    #[tokio::test]
    async fn test_http_request_to_fastcgi_env_override_honored() {
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .header("host", "example.com")
            .body(Body::empty())
            .unwrap();
        req.extensions().insert(
            FastCgiHttpEnv::new()
                .with_redirect_status("403")
                .with_gateway_interface("CGI/1.0")
                .with_server_software("custom/1.0"),
        );
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let find = |k: &[u8]| -> Option<Bytes> {
            fcgi.params
                .iter()
                .find(|(n, _)| n.as_ref() == k)
                .map(|(_, v)| v.clone())
        };
        assert_eq!(find(b"REDIRECT_STATUS").as_deref(), Some(b"403".as_ref()));
        assert_eq!(
            find(b"GATEWAY_INTERFACE").as_deref(),
            Some(b"CGI/1.0".as_ref())
        );
        assert_eq!(
            find(b"SERVER_SOFTWARE").as_deref(),
            Some(b"custom/1.0".as_ref())
        );
    }

    #[tokio::test]
    async fn test_http_request_to_fastcgi_always_emits_content_length() {
        // GET without a body: CL=0.
        let req = Request::builder()
            .method("GET")
            .uri("http://example.com/")
            .header("host", "example.com")
            .body(Body::empty())
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let cl = fcgi
            .params
            .iter()
            .find(|(n, _)| n.as_ref() == b"CONTENT_LENGTH")
            .map(|(_, v)| v.clone());
        assert_eq!(cl.as_deref(), Some(b"0".as_ref()));

        // POST with explicit Content-Length: forwarded verbatim.
        let req = Request::builder()
            .method("POST")
            .uri("http://example.com/")
            .header("host", "example.com")
            .header("content-length", "9")
            .body(Body::from("name=rama"))
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let cl = fcgi
            .params
            .iter()
            .find(|(n, _)| n.as_ref() == b"CONTENT_LENGTH")
            .map(|(_, v)| v.clone());
        assert_eq!(cl.as_deref(), Some(b"9".as_ref()));

        // POST without Content-Length (simulated chunked): CL=0 fallback.
        let req = Request::builder()
            .method("POST")
            .uri("http://example.com/")
            .header("host", "example.com")
            .body(Body::from("anything"))
            .unwrap();
        let fcgi = http_request_to_fastcgi(req).await.unwrap();
        let cl = fcgi
            .params
            .iter()
            .find(|(n, _)| n.as_ref() == b"CONTENT_LENGTH")
            .map(|(_, v)| v.clone());
        assert_eq!(
            cl.as_deref(),
            Some(b"0".as_ref()),
            "CONTENT_LENGTH must be present (even =0) for POST without Content-Length header"
        );
    }
}
