//! Lazy DNS sources shared by discovery and transport connectors.
use super::{
    limit::{DnsTimeoutError, deadline_after},
    resolver::{DnsAddressResolver, HappyEyeballAddressResolverExt as _},
};
use rama_core::{
    error::{BoxError, ErrorExt as _},
    extensions::Extensions,
    futures::{Stream, StreamExt as _, async_stream::stream_fn, stream::BoxStream},
};
use rama_net::{
    address::{Domain, Host, SocketAddress},
    client::{AddressCandidates, ConnectorTargetStream, EndpointCandidates},
};
use rama_utils::macros::generate_set_and_with;
use std::{fmt, net::IpAddr, sync::Arc, time::Duration};
use tokio::time::Instant;

/// A lookup of a connection target's domain failed.
///
/// Consumers tell a failed lookup from a failed dial with
/// [`has_cause`](rama_core::error::CauseExt::has_cause), and a lookup that ran
/// out of time by the [`DnsTimeoutError`] it carries.
#[derive(Debug)]
pub struct DnsResolveError {
    domain: Domain,
    source: BoxError,
}

impl DnsResolveError {
    pub(crate) fn new(domain: Domain, source: BoxError) -> Self {
        Self { domain, source }
    }

    /// The domain whose lookup failed.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        &self.domain
    }
}

impl fmt::Display for DnsResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "dns lookup of {} failed: {}", self.domain, self.source)
    }
}

impl core::error::Error for DnsResolveError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(self.source.as_ref())
    }
}

/// Adapt a DNS resolver to the lazy [`EndpointCandidates`] transport contract.
///
/// Construction and cloning perform no DNS work. Each consumed stream resolves
/// using its current request policy; resolver caching remains the resolver's job.
/// Bind the source to a physical endpoint using `ConnectorTargetStream`.
/// No answer or hint limits are imposed; callers may supply a bounded resolver.
#[derive(Debug, Clone)]
pub struct DnsAddressSource<R> {
    resolver: R,
    domain: Domain,
    hints: Option<Arc<[IpAddr]>>,
    timeout: Option<Duration>,
}

impl<R> DnsAddressSource<R> {
    /// Store a resolver and domain without starting a lookup.
    pub fn new(resolver: R, domain: Domain) -> Self {
        Self {
            resolver,
            domain,
            hints: None,
            timeout: None,
        }
    }

    /// Return the domain this source resolves.
    #[must_use]
    #[inline]
    pub fn domain(&self) -> &Domain {
        &self.domain
    }

    generate_set_and_with! {
        /// Supply endpoint-specific hints for use while DNS has no ready address.
        /// Caller resolver overrides suppress hints. IP-family policy and address
        /// deduplication are applied by the shared happy-eyeballs resolver.
        pub fn hints(mut self, hints: impl Into<Arc<[IpAddr]>>) -> Self {
            self.hints = Some(hints.into());
            self
        }
    }

    generate_set_and_with! {
        /// Give every consumed stream this long to produce its candidates, counted
        /// from its first poll. What arrived before the deadline stays usable; the
        /// stream then ends with a [`DnsTimeoutError`] instead of waiting for the
        /// resolver, whose own per-lookup bounds are unaffected.
        pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
            self.timeout = timeout;
            self
        }
    }

    fn fail<T>(&self, result: Result<T, impl Into<BoxError>>) -> Result<T, BoxError> {
        result.map_err(|error| {
            DnsResolveError::new(self.domain.clone(), error.into()).into_box_error()
        })
    }
}

/// End `stream` with a [`DnsTimeoutError`] once `timeout` has passed since its first poll.
pub(super) fn within<'a, T: Send + 'a>(
    stream: impl Stream<Item = Result<T, BoxError>> + Send + 'a,
    timeout: Option<Duration>,
) -> BoxStream<'a, Result<T, BoxError>> {
    let Some(timeout) = timeout else {
        return stream.boxed();
    };
    stream_fn(async move |mut yielder| {
        let deadline = deadline_after(timeout);
        let mut stream = std::pin::pin!(stream);
        loop {
            // A ready candidate wins the race inside `timeout_at`, so the deadline is read
            // before the next one is asked for.
            let item = if Instant::now() >= deadline {
                None
            } else {
                match tokio::time::timeout_at(deadline, stream.next()).await {
                    Ok(Some(item)) => Some(item),
                    Ok(None) => return,
                    Err(_elapsed) => None,
                }
            };
            let Some(item) = item else {
                yielder
                    .yield_item(Err(DnsTimeoutError::new(timeout).into_box_error()))
                    .await;
                return;
            };
            yielder.yield_item(item).await;
        }
    })
    .boxed()
}

/// Holds the candidates of another source to a deadline of its own.
pub(super) struct BoundedCandidates {
    candidates: Arc<ConnectorTargetStream>,
    timeout: Duration,
}

impl BoundedCandidates {
    pub(super) const fn new(candidates: Arc<ConnectorTargetStream>, timeout: Duration) -> Self {
        Self {
            candidates,
            timeout,
        }
    }
}

impl EndpointCandidates for BoundedCandidates {
    fn domain(&self) -> &Domain {
        self.candidates.domain()
    }

    fn endpoints<'a>(
        &'a self,
        extensions: &'a Extensions,
        _: u16,
    ) -> BoxStream<'a, Result<SocketAddress, BoxError>> {
        within(self.candidates.endpoints(extensions), Some(self.timeout))
    }
}

impl<R: DnsAddressResolver> AddressCandidates for DnsAddressSource<R> {
    fn domain(&self) -> &Domain {
        &self.domain
    }

    fn stream<'a>(&'a self, extensions: &'a Extensions) -> BoxStream<'a, Result<IpAddr, BoxError>> {
        // Defer even resolver stream construction until the transport polls us.
        let stream = rama_core::futures::stream::once(async move {
            self.resolver
                .happy_eyeballs_resolver(Host::Name(self.domain.clone()))
                .with_extensions(extensions)
                .with_hints(self.hints.as_deref().unwrap_or_default())
                .lookup_ip()
                .map(|result| self.fail(result))
        })
        .flatten();
        within(stream, self.timeout)
    }
}

impl<R: DnsAddressResolver> EndpointCandidates for DnsAddressSource<R> {
    fn domain(&self) -> &Domain {
        &self.domain
    }

    fn endpoints<'a>(
        &'a self,
        extensions: &'a Extensions,
        port: u16,
    ) -> BoxStream<'a, Result<SocketAddress, BoxError>> {
        // Defer even resolver stream construction until the transport polls us.
        let stream = rama_core::futures::stream::once(async move {
            self.resolver
                .happy_eyeballs_resolver(Host::Name(self.domain.clone()))
                .with_extensions(extensions)
                .with_hints(self.hints.as_deref().unwrap_or_default())
                .lookup_endpoints(port)
                .map(|result| self.fail(result))
        })
        .flatten();
        within(stream, self.timeout)
    }
}

#[cfg(test)]
mod tests;
