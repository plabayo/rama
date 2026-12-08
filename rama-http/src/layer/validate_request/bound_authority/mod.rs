use rama_core::{
    extensions::{Extension, ExtensionsRef},
    matcher::Matcher,
};
use rama_http_types::proxy::is_req_http_proxy_connect;
use rama_net::{
    Protocol,
    address::{AuthorityRef, Host, HostRef, HostWithOptPort, HostWithPort, OptPort},
};

use super::ValidateRequest;
use crate::{Body, Request, Response, StatusCode, header::HOST};

/// Validate every request against a trusted intercepted origin and its current
/// policy. Use with [`super::ValidateRequestHeaderLayer::custom`].
///
/// The authority comes from the interception decision, never from the first
/// request on a connection. By default, URI authority and Host must both agree
/// with it when present. For a forward proxy, [`Self::with_proxy_connect`]
/// validates ordinary CONNECT against its declared tunnel destination. A
/// mismatch, missing authority, or policy denial returns 421 before the next
/// service runs. This validator works with H1, H2, and H3 requests.
#[derive(Debug, Clone)]
pub struct BoundAuthority<P> {
    authority: HostWithOptPort,
    secure: bool,
    policy: P,
    proxy_connect: ProxyConnect,
}

#[derive(Debug, Clone, Copy)]
enum ProxyConnect {
    Disabled,
    Admit,
    Recheck,
}

/// The authority admitted by [`BoundAuthority::with_proxy_connect`] for this request.
///
/// Look up this extension in request middleware to distinguish an accepted tunnel
/// destination from a request addressed to the bound origin. Retries may fork
/// the request's extensions. A child connection starts a fresh admission scope.
#[derive(Debug, PartialEq, Eq, Extension)]
#[extension(tags(http), scope(connection))]
pub struct AdmittedRequestAuthority {
    connect_target: Option<HostWithPort>,
}

impl AdmittedRequestAuthority {
    /// The validated destination of an ordinary CONNECT. Returns `None` for
    /// requests addressed to the bound origin, including Extended CONNECT.
    #[must_use]
    pub fn connect_target(&self) -> Option<&HostWithPort> {
        self.connect_target.as_ref()
    }
}

impl<P> BoundAuthority<P> {
    /// Bind an HTTPS origin, including its destination port.
    #[must_use]
    pub fn https(authority: HostWithPort, policy: P) -> Self {
        Self {
            authority: authority.canonicalize().into(),
            secure: true,
            policy,
            proxy_connect: ProxyConnect::Disabled,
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
            proxy_connect: ProxyConnect::Disabled,
        }
    }

    /// Bind an HTTP origin, including its destination port.
    #[must_use]
    pub fn http(authority: HostWithPort, policy: P) -> Self {
        Self {
            authority: authority.canonicalize().into(),
            secure: false,
            policy,
            proxy_connect: ProxyConnect::Disabled,
        }
    }

    /// Allow ordinary forward-proxy CONNECT to name a separate tunnel destination.
    ///
    /// Use on a relay whose egress connection to the HTTP proxy is already
    /// established. CONNECT must carry an authority-form target with an explicit
    /// nonzero port. The policy matcher still sees the complete request.
    /// Extended CONNECT and other requests remain bound to the intercepted origin.
    /// On admission, the validator inserts [`AdmittedRequestAuthority`]. Middleware
    /// that rebuilds a request must retain or fork its extensions so the relay
    /// can recheck the admission before forwarding. Missing admission returns 421.
    #[must_use]
    pub fn with_proxy_connect(mut self) -> Self {
        self.proxy_connect = ProxyConnect::Admit;
        self
    }

    /// Build the check to run immediately before forwarding to the bound peer.
    ///
    /// When proxy CONNECT is enabled, this requires a matching admission from
    /// the ingress validator on the same request. Changing the CONNECT destination
    /// or switching between an origin request and ordinary CONNECT fails validation.
    /// Rama's HTTP/1, HTTP/2 and HTTP/3 MITM relays install both checks.
    #[must_use]
    pub fn for_forwarding(mut self) -> Self {
        if matches!(self.proxy_connect, ProxyConnect::Admit) {
            self.proxy_connect = ProxyConnect::Recheck;
        }
        self
    }

    fn admit<B>(&self, request: &Request<B>) -> Option<AdmittedRequestAuthority>
    where
        P: Matcher<Request<B>>,
    {
        let connect_target = if is_req_http_proxy_connect(request) {
            Some(proxy_connect_target(request)?)
        } else if self.matches_request(request) {
            None
        } else {
            return None;
        };
        self.policy
            .matches(None, request)
            .then_some(AdmittedRequestAuthority { connect_target })
    }

    fn matched_port(&self, authority: AuthorityRef<'_>) -> Option<u16> {
        if authority.userinfo().is_some() {
            return None;
        }
        let host = authority.host();
        let same_typed_host = match (host, self.authority.host.view()) {
            (HostRef::Name(left), HostRef::Name(right)) => left == right,
            (HostRef::Address(left), HostRef::Address(right)) => left == right,
            _ => false,
        };
        if !same_typed_host && host.canonicalize().view() != self.authority.host.view() {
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

        let Ok(host) = single_host(request) else {
            return false;
        };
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
        let admitted = match self.proxy_connect {
            ProxyConnect::Disabled => {
                self.matches_request(&request) && self.policy.matches(None, &request)
            }
            ProxyConnect::Admit => {
                if let Some(authority) = self.admit(&request) {
                    request.extensions().insert(authority);
                    true
                } else {
                    false
                }
            }
            ProxyConnect::Recheck => self.admit(&request).is_some_and(|authority| {
                request
                    .extensions()
                    .get_ref::<AdmittedRequestAuthority>()
                    .is_some_and(|admitted| *admitted == authority)
            }),
        };
        if admitted {
            return Ok(request);
        }
        let mut response = Response::new(Body::empty());
        *response.status_mut() = StatusCode::MISDIRECTED_REQUEST;
        *response.version_mut() = request.version();
        Err(response)
    }
}

// The CONNECT request-target has no scheme, path, query or fragment. An
// optional Host field repeats the same authority, including its port.
fn proxy_connect_target<B>(request: &Request<B>) -> Option<HostWithPort> {
    let uri = request.uri();
    if uri.scheme().is_some()
        || !uri.path()?.is_empty()
        || uri.query().is_some()
        || uri.fragment().is_some()
    {
        return None;
    }
    let authority = uri.authority()?;
    let port = authority.port().as_u16()?;
    if port == 0 || authority.host().is_empty() || authority.userinfo().is_some() {
        return None;
    }
    if let Some(host) = single_host(request).ok()?
        && (host.userinfo().is_some()
            || host.port() != authority.port()
            || host.host() != authority.host())
    {
        return None;
    }
    Some(HostWithPort::new(authority.host().canonicalize(), port))
}

// A missing Host is valid when the URI supplies the authority. Even equal
// duplicate Host fields are ambiguous routing input.
fn single_host<B>(request: &Request<B>) -> Result<Option<AuthorityRef<'_>>, ()> {
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = hosts
        .next()
        .map(|value| AuthorityRef::parse_strict(value.as_bytes()))
        .transpose()
        .map_err(|_invalid_host| ())?;
    if hosts.next().is_some() {
        return Err(());
    }
    Ok(host)
}

#[cfg(test)]
mod tests;
