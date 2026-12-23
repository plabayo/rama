use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::ExtensionsRef,
};
use rama_net::{
    ConnectorTargetInputExt,
    client::{
        ConnectionAttempt, ConnectionError, ConnectionErrorKind, ConnectorService, ConnectorTarget,
        ConnectorTargetStream, EstablishedClientConnection,
    },
    mode::{ConnectIpMode, DnsResolveIpMode},
};
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with};
use std::time::Duration;

use super::{
    DnsAddressSource, GlobalDnsResolver,
    address_source::BoundedCandidates,
    resolver::{DnsAddressResolver, DnsAddresssResolverOverwrite},
};

#[derive(Debug, Clone)]
/// A [`Layer`] which wraps a transport connector with DNS resolution.
///
/// The produced [`DnsConnector`] resolves a domain
/// [`ConnectorTargetInputExt::connector_target`] into a lazy, happy-eyeballs-
/// ordered stream of IP targets, puts it into the [`Extensions`](rama_core::extensions::Extensions) as a
/// [`ConnectorTargetStream`], and forwards the (untouched) input to the inner
/// transport connector, which then dials/races the candidate addresses.
pub struct DnsConnectorLayer<R = GlobalDnsResolver> {
    resolver: R,
    timeout: Option<Duration>,
}

impl DnsConnectorLayer {
    /// Create a new [`DnsConnectorLayer`] using the global DNS resolver.
    #[must_use]
    pub fn new() -> Self {
        Self {
            resolver: GlobalDnsResolver::new(),
            timeout: None,
        }
    }
}

impl Default for DnsConnectorLayer {
    fn default() -> Self {
        Self::new()
    }
}

impl<R> DnsConnectorLayer<R> {
    /// Create a new [`DnsConnectorLayer`] using the given DNS resolver.
    #[must_use]
    pub const fn with_resolver(resolver: R) -> Self {
        Self {
            resolver,
            timeout: None,
        }
    }

    generate_set_and_with! {
        /// See [`DnsConnector::with_timeout`].
        pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
            self.timeout = timeout;
            self
        }
    }
}

impl<S, R> Layer<S> for DnsConnectorLayer<R>
where
    R: DnsAddressResolver + Clone,
{
    type Service = DnsConnector<S, R>;

    fn layer(&self, inner: S) -> Self::Service {
        DnsConnector::with_resolver(inner, self.resolver.clone()).maybe_with_timeout(self.timeout)
    }

    fn into_layer(self, inner: S) -> Self::Service {
        DnsConnector::with_resolver(inner, self.resolver).maybe_with_timeout(self.timeout)
    }
}

#[derive(Debug, Clone, ExtensionsRef)]
/// A connector service that stamps a lazy DNS [`ConnectorTargetStream`] for a
/// domain target, then forwards the input to the inner transport connector.
pub struct DnsConnector<S, R = GlobalDnsResolver> {
    inner: S,
    resolver: R,
    timeout: Option<Duration>,
}

impl<S> DnsConnector<S> {
    /// Create a new [`DnsConnector`] using the global DNS resolver.
    #[must_use]
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            resolver: GlobalDnsResolver::new(),
            timeout: None,
        }
    }
}

impl<S, R> DnsConnector<S, R> {
    /// Create a new [`DnsConnector`] using the given DNS resolver.
    #[must_use]
    pub const fn with_resolver(inner: S, resolver: R) -> Self {
        Self {
            inner,
            resolver,
            timeout: None,
        }
    }

    generate_set_and_with! {
        /// Give the transport this long to get its candidates once it starts resolving,
        /// instead of leaving that to the resolver's own bounds alone.
        ///
        /// The deadline covers the whole lookup of one target, so a transport racing
        /// candidates keeps the ones that arrived in time. Past it the candidate stream
        /// ends with a [`DnsTimeoutError`](crate::client::DnsTimeoutError).
        pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
            self.timeout = timeout;
            self
        }
    }

    define_inner_service_accessors!();
}

impl<S, R, Input> Service<Input> for DnsConnector<S, R>
where
    S: ConnectorService<Input>,
    Input: ConnectorTargetInputExt + Send + 'static,
    R: DnsAddressResolver + Clone,
{
    type Output = EstablishedClientConnection<S::Connection, Input>;
    type Error = ConnectionError;

    async fn serve(&self, input: Input) -> Result<Self::Output, Self::Error> {
        let extensions = input.extensions();
        // Request-local DNS and address-family policy can change which peers are
        // reachable. Keep its outcomes out of shared discovery/backoff, including
        // IP literals. Include future request-level resolver controls here too.
        if extensions.contains::<DnsAddresssResolverOverwrite>()
            || extensions.contains::<ConnectIpMode>()
            || extensions.contains::<DnsResolveIpMode>()
        {
            extensions
                .get_ref_or_insert(ConnectionAttempt::new)
                .restrict_to_request_policy();
        }
        let target = input.connector_target().ok_or_else(|| {
            ConnectionError::local(
                BoxError::from_static_str("dns connector: connector target missing from input"),
                ConnectionErrorKind::InvalidInput,
            )
        })?;

        // Already an IP target: nothing to resolve, forward the input untouched.
        let target = match target {
            ConnectorTarget::Authority(authority) if !authority.is_ip() => authority,
            _ => return self.inner.connect(input).await,
        };

        // Keep an endpoint-matched upstream source. A request resolver overwrite
        // rebuilds it using the normal overwrite-first resolver path, without
        // discovery hints; the configured resolver remains its fallback.
        if !extensions.contains::<DnsAddresssResolverOverwrite>()
            && let Some(candidates) = extensions
                .get_arc::<ConnectorTargetStream>()
                .filter(|candidates| candidates.matches_target(&target))
        {
            if let Some(timeout) = self.timeout {
                extensions.insert(ConnectorTargetStream::new_endpoints(
                    target,
                    BoundedCandidates::new(candidates, timeout),
                ));
            }
            return self.inner.connect(input).await;
        }

        // Domain target: stamp a lazy candidate source for the transport to
        // resolve + dial, and forward the (untouched) input.
        let domain = target.host.clone().try_into_domain().map_err(|error| {
            ConnectionError::local(error, ConnectionErrorKind::InvalidInput)
                .context("dns connector: connector target host is not resolvable as a domain")
        })?;
        input
            .extensions()
            .insert(ConnectorTargetStream::new_endpoints(
                target,
                DnsAddressSource::new(self.resolver.clone(), domain)
                    .maybe_with_timeout(self.timeout),
            ));

        self.inner.connect(input).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::EmptyDnsResolver;
    use parking_lot::Mutex;
    use rama_core::error::CauseExt as _;
    use rama_core::extensions::{Extensions, ExtensionsRef};
    use rama_core::futures::{StreamExt as _, stream::BoxStream};
    use rama_net::client::ConnectorTarget;
    use rama_net::{
        AuthorityInputExt, Protocol, ProtocolInputExt,
        address::{Host, HostWithOptPort, HostWithPort},
        client::{ConnectionErrorDomain, ConnectionErrorKind},
    };
    use rama_net::{
        address::{Domain, SocketAddress},
        client::{AddressCandidates, EndpointCandidates},
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    use crate::client::DnsTimeoutError;

    #[derive(Debug, ExtensionsRef)]
    struct FakeInput {
        extensions: Extensions,
        authority: Option<HostWithPort>,
    }

    impl FakeInput {
        fn new(authority: HostWithPort) -> Self {
            Self {
                extensions: Extensions::new(),
                authority: Some(authority),
            }
        }

        fn without_authority() -> Self {
            Self {
                extensions: Extensions::new(),
                authority: None,
            }
        }
    }

    impl AuthorityInputExt for FakeInput {
        fn authority(&self) -> Option<HostWithOptPort> {
            self.authority.clone().map(Into::into)
        }
    }

    impl ProtocolInputExt for FakeInput {
        fn protocol(&self) -> Option<&Protocol> {
            Some(&Protocol::HTTPS)
        }
    }

    #[derive(Clone, Debug, ExtensionsRef)]
    struct TestConn {
        extensions: Extensions,
    }

    /// Inner connector that records whether it was called and whether a
    /// [`ConnectorTargetStream`] was present on the (forwarded) input.
    #[derive(Clone, Default)]
    struct RecordingInner {
        saw_candidate_stream: Arc<Mutex<Option<bool>>>,
    }

    impl Service<FakeInput> for RecordingInner {
        type Output = EstablishedClientConnection<TestConn, FakeInput>;
        type Error = BoxError;

        async fn serve(&self, input: FakeInput) -> Result<Self::Output, Self::Error> {
            *self.saw_candidate_stream.lock() = Some(
                input
                    .extensions()
                    .get_ref::<ConnectorTargetStream>()
                    .is_some(),
            );
            Ok(EstablishedClientConnection {
                input,
                conn: TestConn {
                    extensions: Extensions::new(),
                },
            })
        }
    }

    #[tokio::test]
    async fn stamps_candidate_stream_for_domain_target() {
        let inner = RecordingInner::default();
        let connector = DnsConnector::with_resolver(inner.clone(), EmptyDnsResolver::new());

        let input = FakeInput::new(HostWithPort::example_domain_https());
        let out = connector.serve(input).await.unwrap();

        // inner saw the stamped candidate source on the forwarded input...
        assert_eq!(*inner.saw_candidate_stream.lock(), Some(true));
        // ...and the input flowed through untouched (still carries it).
        assert!(
            out.input
                .extensions()
                .get_ref::<ConnectorTargetStream>()
                .is_some()
        );
        assert_eq!(
            out.input
                .extensions()
                .get_ref::<ConnectorTargetStream>()
                .unwrap()
                .domain(),
            &Domain::example()
        );
    }

    #[tokio::test]
    async fn missing_target_is_local_invalid_input() {
        let connector =
            DnsConnector::with_resolver(RecordingInner::default(), EmptyDnsResolver::new());

        let error = connector
            .serve(FakeInput::without_authority())
            .await
            .expect_err("missing connector target should fail");
        assert_eq!(error.domain(), ConnectionErrorDomain::Local);
        assert_eq!(error.kind(), ConnectionErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn forwards_ip_target_without_stamping() {
        let inner = RecordingInner::default();
        let connector = DnsConnector::with_resolver(inner.clone(), EmptyDnsResolver::new());

        let input = FakeInput::new(HostWithPort::new(
            Host::Address(std::net::Ipv4Addr::LOCALHOST.into()),
            443,
        ));
        let out = connector.serve(input).await.unwrap();

        // no resolution needed → no candidate stream stamped.
        assert_eq!(*inner.saw_candidate_stream.lock(), Some(false));
        assert!(
            out.input
                .extensions()
                .get_ref::<ConnectorTargetStream>()
                .is_none()
        );
    }
    struct FixedCandidates(Domain);

    impl AddressCandidates for FixedCandidates {
        fn domain(&self) -> &Domain {
            &self.0
        }
        fn stream<'a>(&'a self, _: &'a Extensions) -> BoxStream<'a, Result<IpAddr, BoxError>> {
            rama_core::futures::stream::iter([Ok(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))])
                .boxed()
        }
    }

    struct SlowCandidates(Domain);

    impl EndpointCandidates for SlowCandidates {
        fn domain(&self) -> &Domain {
            &self.0
        }

        fn endpoints<'a>(
            &'a self,
            _: &'a Extensions,
            port: u16,
        ) -> BoxStream<'a, Result<SocketAddress, BoxError>> {
            rama_core::futures::stream::once(async move {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(SocketAddress::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
            })
            .boxed()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_preinstalled_source_is_held_to_the_connector_timeout() {
        let target = HostWithPort::example_domain_https();
        let input = FakeInput::new(target.clone());
        input
            .extensions()
            .insert(ConnectorTargetStream::new_endpoints(
                target.clone(),
                SlowCandidates(Domain::example()),
            ));
        let connector =
            DnsConnector::with_resolver(RecordingInner::default(), EmptyDnsResolver::new())
                .with_timeout(Duration::from_secs(5));

        let result = connector.serve(input).await.unwrap();

        let installed = result
            .input
            .extensions()
            .get_arc::<ConnectorTargetStream>()
            .unwrap();
        let candidates: Vec<_> = installed
            .endpoints(result.input.extensions())
            .collect()
            .await;
        let [Err(error)] = candidates.as_slice() else {
            panic!("one timeout error, got {candidates:?}");
        };
        assert_eq!(
            error
                .find_cause::<DnsTimeoutError>()
                .map(DnsTimeoutError::timeout),
            Some(Duration::from_secs(5)),
        );
    }

    #[tokio::test]
    async fn preserves_matching_source_unless_target_or_caller_resolver_changes() {
        for override_resolver in [false, true] {
            for target in [
                HostWithPort::example_domain_https(),
                HostWithPort::example_domain_with_port(8443),
                HostWithPort::new(Host::Name(Domain::from_static("other.example")), 443),
            ] {
                let original = HostWithPort::example_domain_https();
                let input = FakeInput::new(original.clone());
                let source = Arc::new(ConnectorTargetStream::new(
                    original.clone(),
                    FixedCandidates(Domain::example()),
                ));
                input.extensions().insert_arc(source.clone());
                if override_resolver {
                    input
                        .extensions()
                        .insert(DnsAddresssResolverOverwrite::new(EmptyDnsResolver::new()));
                }
                input
                    .extensions()
                    .insert(ConnectorTarget::Authority(target.clone()));
                let connector =
                    DnsConnector::with_resolver(RecordingInner::default(), EmptyDnsResolver::new());
                let result = connector.serve(input).await.unwrap();
                let installed = result
                    .input
                    .extensions()
                    .get_arc::<ConnectorTargetStream>()
                    .unwrap();
                assert_eq!(installed.target(), &target);
                assert!(installed.matches_target(&target));
                assert_eq!(
                    Arc::ptr_eq(&source, &installed),
                    target == original && !override_resolver
                );
                // The empty resolver cannot supply this address: observing it proves
                // the preinstalled source survived the downstream DNS connector.
                let addresses: Vec<_> = installed.stream(result.input.extensions()).collect().await;
                if target == original && !override_resolver {
                    assert_eq!(addresses.len(), 1);
                    assert_eq!(
                        addresses.into_iter().next().unwrap().unwrap(),
                        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                    );
                } else {
                    assert!(addresses.is_empty());
                }
            }
        }
    }
}
