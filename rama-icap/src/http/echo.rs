//! ICAP echo for diagnostics and interoperability tests.

use super::IncomingRequest as HttpIncomingRequest;
use crate::{
    codec::{Header, ResponseLine},
    message::BuildError,
    proto::{Method, MethodKind, Preview, ServiceTag, StatusCode, header},
    server::{IncomingRequest, OptionsResponse, OutgoingResponse, Server},
};
use rama_core::{
    Service,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
};
use rama_http_types::{
    Body, Request as HttpRequest, Response as HttpResponse, body::util::BodyExt as _,
};
use rama_utils::octets::kib_u64;

/// Echo REQMOD and RESPMOD messages after reading a bounded HTTP body.
/// The OPTIONS response advertises the same preview and concurrency policy.
/// The transport is responsible for enforcing the advertised connection limit.
#[derive(Clone, Copy, Debug)]
pub struct EchoService {
    /// Maximum preview bytes advertised to the ICAP client.
    pub preview: Preview,
    /// Number of seconds that a client may cache OPTIONS.
    pub options_ttl: u64,
    /// Advertised concurrency, if the transport limits connections.
    pub max_connections: Option<u64>,
    /// Maximum number of body bytes to buffer before sending a response.
    pub body_limit: usize,
}

impl Default for EchoService {
    fn default() -> Self {
        Self {
            preview: Preview::new(kib_u64(1)),
            options_ttl: 3600,
            max_connections: None,
            body_limit: super::DEFAULT_MAX_REPLAY_BYTES,
        }
    }
}

const SERVICE_TAG: ServiceTag = ServiceTag::from_static("rama-echo");

impl EchoService {
    /// Wrap this service in the ICAP connection driver.
    pub fn into_server(self) -> Result<Server<Self>, BuildError> {
        Server::new(self, SERVICE_TAG)
    }
}

impl Service<IncomingRequest> for EchoService {
    type Output = OutgoingResponse;
    type Error = BoxError;

    async fn serve(&self, request: IncomingRequest) -> Result<OutgoingResponse, BoxError> {
        let method = request.request().method();
        match method {
            MethodKind::Options => return options_response(*self),
            MethodKind::Extension => {
                return Ok(HttpIncomingRequest::from_icap(request)?
                    .respond_method_not_allowed(SERVICE_TAG)?);
            }
            MethodKind::Reqmod | MethodKind::Respmod => {}
        }

        let request = HttpIncomingRequest::from_icap(request)?;
        let line = ResponseLine::new(StatusCode::OK, b"OK")?;
        let service_tag = SERVICE_TAG.to_wire();
        let fields = [Header::new(header::ISTAG, service_tag.as_bytes())?];

        match method {
            MethodKind::Reqmod => {
                let (parts, body) = request.into_request()?.into_parts();
                let request =
                    HttpRequest::from_parts(parts, buffer_echo_body(body, self.body_limit).await?);
                Ok(OutgoingResponse::from_http_request(line, &fields, request)?)
            }
            MethodKind::Respmod => {
                let (parts, body) = request.into_response()?.into_parts();
                let response =
                    HttpResponse::from_parts(parts, buffer_echo_body(body, self.body_limit).await?);
                Ok(OutgoingResponse::from_http_response(
                    MethodKind::Respmod,
                    line,
                    &fields,
                    response,
                )?)
            }
            MethodKind::Options | MethodKind::Extension => Err(BoxError::from_static_str(
                "non-adaptation method reached ICAP echo response",
            )),
        }
    }
}

async fn buffer_echo_body(body: Body, limit: usize) -> Result<Body, BoxError> {
    // ICAP permits a final response before the request body is complete. An
    // echo response depends on every input byte, so finish reading the bounded
    // request before sending the final response head.
    let body = body
        .limited(limit)
        .collect()
        .await
        .context("buffer ICAP echo body")?;
    Ok(Body::new(body))
}

fn options_response(options: EchoService) -> Result<OutgoingResponse, BoxError> {
    let mut response = OptionsResponse::new(SERVICE_TAG, &[Method::Reqmod, Method::Respmod])
        .with_service("Rama ICAP echo service")
        .with_preview(options.preview)
        .with_transfer_preview_all(true)
        .with_options_ttl(options.options_ttl);
    if let Some(max_connections) = options.max_connections {
        response = response.with_max_connections(max_connections);
    }
    Ok(response.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::HeaderSlot;

    #[test]
    fn advertises_configured_limits() {
        let options = EchoService {
            preview: Preview::new(73),
            options_ttl: 20,
            max_connections: Some(5),
            ..Default::default()
        };
        let response = options_response(options).unwrap();
        let mut slots = [HeaderSlot::EMPTY; 16];
        let head = response.response().parse_head(&mut slots).unwrap();
        for (name, value) in [
            (header::PREVIEW, "73"),
            (header::OPTIONS_TTL, "20"),
            (header::MAX_CONNECTIONS, "5"),
        ] {
            assert_eq!(
                head.header(name).unwrap().as_bytes(),
                Some(value.as_bytes())
            );
        }
        assert_eq!(
            options.into_server().unwrap().service_tag(),
            br#""rama-echo""#
        );
    }

    #[tokio::test]
    async fn echo_body_limit_is_inclusive() {
        let body = buffer_echo_body(Body::from("abc"), 3).await.unwrap();
        assert_eq!(body.collect().await.unwrap().to_bytes(), "abc");
        buffer_echo_body(Body::from("abcd"), 3).await.unwrap_err();
    }
}
