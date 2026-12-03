use rama_core::matcher::Matcher;
use rama_net::{
    Protocol,
    address::{AuthorityRef, Host, HostWithOptPort, HostWithPort, OptPort},
};

use super::ValidateRequest;
use crate::{Body, Request, Response, StatusCode, header::HOST};

/// Validate every request against a trusted intercepted origin and its current
/// policy. Use with [`super::ValidateRequestHeaderLayer::custom`].
///
/// The authority comes from the interception decision, never from the first
/// request on a connection. URI authority and Host must both agree with it when
/// present. A mismatch, missing authority, or policy denial returns 421 before
/// the next service runs. This validator works with H1, H2, and H3 requests.
#[derive(Debug, Clone)]
pub struct BoundAuthority<P> {
    authority: HostWithOptPort,
    secure: bool,
    policy: P,
}

impl<P> BoundAuthority<P> {
    /// Bind an HTTPS origin, including its destination port.
    #[must_use]
    pub fn https(authority: HostWithPort, policy: P) -> Self {
        Self {
            authority: authority.canonicalize().into(),
            secure: true,
            policy,
        }
    }

    /// Bind an HTTPS host on an established transport whose destination port is
    /// unknown, such as a CONNECT-UDP association using a private URI template.
    /// The caller supplies the trusted host and owns the fixed upstream route.
    /// Each request must name that host. Its URI and Host header must agree on
    /// a nonzero port, defaulting to 443 when omitted. Use [`Self::https`] when
    /// the destination port is known.
    #[must_use]
    pub fn https_host(host: Host, policy: P) -> Self {
        Self {
            authority: HostWithOptPort::new(host.canonicalize()),
            secure: true,
            policy,
        }
    }

    /// Bind an HTTP origin, including its destination port.
    #[must_use]
    pub fn http(authority: HostWithPort, policy: P) -> Self {
        Self {
            authority: authority.canonicalize().into(),
            secure: false,
            policy,
        }
    }

    fn matched_port(&self, authority: AuthorityRef<'_>) -> Option<u16> {
        if authority.userinfo().is_some() || authority.host().canonicalize() != self.authority.host
        {
            return None;
        }
        let port = authority.port();
        let effective = port.as_u16().unwrap_or(if self.secure { 443 } else { 80 });
        match self.authority.port_u16() {
            Some(bound) => (effective == bound).then_some(effective),
            None => (!matches!(port, OptPort::Empty | OptPort::Set(0))).then_some(effective),
        }
    }

    fn matches_request<B>(&self, request: &Request<B>) -> bool {
        if let Some(scheme) = request.uri().scheme()
            && scheme
                != if self.secure {
                    &Protocol::HTTPS
                } else {
                    &Protocol::HTTP
                }
        {
            return false;
        }

        let mut hosts = request.headers().get_all(HOST).iter();
        let host = match hosts.next() {
            Some(value) => match AuthorityRef::parse_strict(value.as_bytes()) {
                Ok(host) => Some(host),
                Err(_) => return false,
            },
            None => None,
        };
        // Even equal duplicate Host fields are ambiguous routing input.
        if hosts.next().is_some() {
            return false;
        }
        let mut authorities = request.uri().authority().into_iter().chain(host);
        let Some(port) = authorities
            .next()
            .and_then(|authority| self.matched_port(authority))
        else {
            return false;
        };
        authorities.all(|authority| self.matched_port(authority) == Some(port))
    }
}

impl<B, P> ValidateRequest<B> for BoundAuthority<P>
where
    B: Send + 'static,
    P: Matcher<Request<B>>,
{
    type ResponseBody = Body;

    async fn validate(&self, request: Request<B>) -> Result<Request<B>, Response> {
        if self.matches_request(&request) && self.policy.matches(None, &request) {
            return Ok(request);
        }
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
        *response.version_mut() = request.version();
        Err(response)
    }
}

#[cfg(test)]
mod tests;
