use crate::{
    address::{Domain, HostWithPort, SocketAddress},
    client::ConnectionError,
    transport::TransportProtocol,
};
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
};

use rama_core::{
    error::{BoxError, BoxErrorExt as _, ErrorExt as _, ErrorList},
    extensions::{Extension, Extensions},
    futures::{
        Stream, StreamExt as _,
        future::Either,
        stream::{BoxStream, FuturesUnordered},
    },
    telemetry::tracing,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Extension)]
#[extension(tags(net))]
/// Transport protocol a connector must use for the selected route.
///
/// Routing middleware can use this alongside [`ConnectorTarget`](crate::client::ConnectorTarget) when the
/// physical route's transport differs from the requested destination.
pub struct ConnectorTransportProtocol(pub TransportProtocol);

/// A lazily-resolved source of connection target [`IpAddr`]esses.
///
/// This is the abstraction boundary between resolving a target and
/// connecting to it. An upstream connector (e.g. the `rama-dns` address
/// resolver) stamps a [`ConnectorTargetStream`] into the [`Extensions`], and a
/// transport connector consumes it using the target's port.
pub trait AddressCandidates: Send + Sync + 'static {
    /// Return the domain these candidates resolve.
    ///
    /// Transport connectors use this correlation to avoid consuming stale
    /// candidates after routing middleware selects a different domain.
    fn domain(&self) -> &Domain;

    /// Stream the candidate [`IpAddr`]esses, in the order they should be
    /// attempted. The given [`Extensions`] carry per-request resolve config.
    fn stream<'a>(&'a self, extensions: &'a Extensions) -> BoxStream<'a, Result<IpAddr, BoxError>>;
}

/// A lazy source of native connection candidates. Candidate ports are ignored.
pub trait EndpointCandidates: Send + Sync + 'static {
    /// Return the domain these candidates resolve.
    fn domain(&self) -> &Domain;

    /// Stream candidates for the supplied port in connection-attempt order.
    fn endpoints<'a>(
        &'a self,
        extensions: &'a Extensions,
        port: u16,
    ) -> BoxStream<'a, Result<SocketAddress, BoxError>>;
}

enum CandidateSource {
    Ip(Box<dyn AddressCandidates>),
    Endpoint(Box<dyn EndpointCandidates>),
}

#[derive(Extension)]
#[extension(tags(net))]
/// [`Extensions`] carrier for lazy IP or native endpoint candidates.
pub struct ConnectorTargetStream {
    target: HostWithPort,
    candidates: CandidateSource,
}

impl ConnectorTargetStream {
    /// Bind an address source to the complete physical connection target.
    #[must_use]
    pub fn new(target: HostWithPort, candidates: impl AddressCandidates) -> Self {
        Self {
            target,
            candidates: CandidateSource::Ip(Box::new(candidates)),
        }
    }

    /// The endpoint these candidates were prepared for.
    pub fn target(&self) -> &HostWithPort {
        &self.target
    }

    /// Whether this source is valid for the current physical target.
    ///
    /// Check both the binding and source domain so a contradictory custom
    /// source cannot be dialed after a routing change.
    pub fn matches_target(&self, target: &HostWithPort) -> bool {
        &self.target == target
            && target
                .host
                .try_as_domain()
                .is_ok_and(|domain| domain.as_ref() == self.domain())
    }

    /// Bind a native address source to the complete physical connection target.
    #[must_use]
    pub fn new_endpoints(target: HostWithPort, candidates: impl EndpointCandidates) -> Self {
        Self {
            target,
            candidates: CandidateSource::Endpoint(Box::new(candidates)),
        }
    }

    /// Return the domain these candidates resolve.
    #[must_use]
    pub fn domain(&self) -> &Domain {
        match &self.candidates {
            CandidateSource::Ip(source) => source.domain(),
            CandidateSource::Endpoint(source) => source.domain(),
        }
    }

    /// Stream the candidate addresses (see [`AddressCandidates::stream`]).
    pub fn stream<'a>(
        &'a self,
        extensions: &'a Extensions,
    ) -> BoxStream<'a, Result<IpAddr, BoxError>> {
        match &self.candidates {
            CandidateSource::Ip(source) => source.stream(extensions),
            CandidateSource::Endpoint(source) => source
                .endpoints(extensions, self.target.port)
                .map(|result| result.map(|address| address.ip_addr()))
                .boxed(),
        }
    }

    /// Stream the candidates with their native fields intact.
    pub fn endpoints<'a>(
        &'a self,
        extensions: &'a Extensions,
    ) -> impl Stream<Item = Result<SocketAddress, BoxError>> + Send + 'a {
        match &self.candidates {
            CandidateSource::Ip(source) => Either::Left(
                source
                    .stream(extensions)
                    .map(|result| result.map(|ip| SocketAddress::new(ip, self.target.port))),
            ),
            CandidateSource::Endpoint(source) => {
                Either::Right(source.endpoints(extensions, self.target.port))
            }
        }
    }
}

impl core::fmt::Debug for ConnectorTargetStream {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectorTargetStream")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

/// A target's candidates ran out before one could be dialed.
///
/// A lookup that produced nothing ends here, so a consumer tells it from a dial that failed.
#[derive(Debug, Clone)]
pub struct NoConnectionCandidates {
    target: HostWithPort,
}

impl NoConnectionCandidates {
    /// The target that resolved to nothing usable.
    #[must_use]
    pub const fn new(target: HostWithPort) -> Self {
        Self { target }
    }

    /// The target that resolved to nothing usable.
    #[must_use]
    pub const fn target(&self) -> &HostWithPort {
        &self.target
    }
}

impl core::fmt::Display for NoConnectionCandidates {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "no connection candidates for {}", self.target)
    }
}

impl core::error::Error for NoConnectionCandidates {}

/// A named target was never resolved, so there is nothing to dial.
///
/// Either no resolver sits in front of the connector, or the candidates it got are for
/// another target. A lookup that ran but found nothing is [`NoConnectionCandidates`].
#[derive(Debug, Clone)]
pub struct UnresolvedTarget {
    target: HostWithPort,
}

impl UnresolvedTarget {
    /// The target that was never resolved.
    #[must_use]
    pub const fn new(target: HostWithPort) -> Self {
        Self { target }
    }

    /// The target that was never resolved.
    #[must_use]
    pub const fn target(&self) -> &HostWithPort {
        &self.target
    }
}

impl core::fmt::Display for UnresolvedTarget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "named target was not resolved: {}", self.target)
    }
}

impl core::error::Error for UnresolvedTarget {}

/// Race connection attempts over a stream of candidate [`SocketAddr`]esses.
///
/// Pulls candidates from `candidates` in order (e.g. happy-eyeballs order from a
/// [`ConnectorTargetStream`]), keeps up to `max_in_flight` dials racing
/// concurrently via `dial`, and returns the first successful connection together
/// with the address it connected to. If every candidate fails (to resolve or to
/// connect), every failure is returned in an [`ErrorList`], each dial failure
/// with its address as context. The last failure is the primary one, so the
/// error classifies as before: when that failure is classified (it carries a
/// [`ConnectionError`] or a timeout), the returned error is a [`ConnectionError`]
/// with that classification. A single unclassified failure is returned as itself.
pub async fn race_connect<S, C, F, Fut>(
    candidates: S,
    max_in_flight: usize,
    dial: F,
) -> Result<(SocketAddr, C), BoxError>
where
    S: Stream<Item = Result<SocketAddr, BoxError>>,
    F: Fn(SocketAddr) -> Fut + Sync,
    Fut: Future<Output = Result<C, BoxError>> + Send,
    C: Send,
{
    let max_in_flight = max_in_flight.max(1);

    let dial = &dial;
    let mut candidates = std::pin::pin!(candidates);
    let mut in_flight = FuturesUnordered::new();
    let mut candidates_done = false;
    let mut failures = Failures::default();

    enum Event<C> {
        Candidate(Option<Result<SocketAddr, BoxError>>),
        Dialed(Option<(SocketAddr, Result<C, BoxError>)>),
    }

    loop {
        if candidates_done && in_flight.is_empty() {
            break;
        }

        let event = if !candidates_done && in_flight.len() < max_in_flight {
            if in_flight.is_empty() {
                Event::Candidate(candidates.next().await)
            } else {
                tokio::select! {
                    candidate = candidates.next() => Event::Candidate(candidate),
                    dialed = in_flight.next() => Event::Dialed(dialed),
                }
            }
        } else {
            Event::Dialed(in_flight.next().await)
        };

        match event {
            Event::Candidate(Some(Ok(addr))) => {
                tracing::trace!(%addr, "race connect: dial candidate");
                in_flight.push(async move { (addr, dial(addr).await) });
            }
            Event::Candidate(Some(Err(err))) => {
                tracing::debug!(error = %err, "race connect: candidate failed");
                failures.push(None, err);
            }
            Event::Candidate(None) => {
                tracing::trace!(in_flight = in_flight.len(), "race connect: candidates done");
                candidates_done = true;
            }
            Event::Dialed(Some((addr, Ok(conn)))) => {
                tracing::trace!(%addr, "race connect: connected");
                return Ok((addr, conn));
            }
            Event::Dialed(Some((addr, Err(err)))) => {
                tracing::debug!(%addr, error = %err, "race connect: dial failed");
                failures.push(Some(addr), err);
            }
            Event::Dialed(None) => {}
        }
    }

    Err(failures.into_error())
}

/// Failures of a race, kept as they arrive and only wrapped once every
/// candidate failed, so a race that still succeeds pays for no more than storing them.
#[derive(Default)]
struct Failures {
    first: Option<(Option<SocketAddr>, BoxError)>,
    rest: Vec<(Option<SocketAddr>, BoxError)>,
}

impl Failures {
    fn push(&mut self, address: Option<SocketAddr>, error: BoxError) {
        if self.first.is_none() {
            self.first = Some((address, error));
        } else {
            self.rest.push((address, error));
        }
    }

    fn into_error(self) -> BoxError {
        let Self { first, rest } = self;
        let Some(first) = first else {
            return BoxError::from_static_str("race_connect: no connection candidates");
        };
        // Diagnostics deepen the chain: take the primary failure's classification
        // first, so a bounded walk finds what it found without them.
        let primary = rest.last().unwrap_or(&first);
        let classification = ConnectionError::classification_in_source_chain(primary.1.as_ref());
        let error = diagnostics(first, rest);
        match classification {
            Some(classification) => {
                Box::new(ConnectionError::with_classification(error, classification))
            }
            None => error,
        }
    }
}

fn with_address((address, error): (Option<SocketAddr>, BoxError)) -> BoxError {
    match address {
        Some(address) => error.context_field("address", address),
        None => error,
    }
}

/// Every failure, each dial failure with its address; the last one primary.
fn diagnostics(
    first: (Option<SocketAddr>, BoxError),
    rest: Vec<(Option<SocketAddr>, BoxError)>,
) -> BoxError {
    if rest.is_empty() {
        return with_address(first);
    }
    let mut errors = ErrorList::with_capacity(1 + rest.len());
    errors.push(with_address(first));
    let last = rest.len() - 1;
    for (idx, failure) in rest.into_iter().enumerate() {
        if idx == last {
            errors.push_primary(with_address(failure));
        } else {
            errors.push(with_address(failure));
        }
    }
    Box::new(errors)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rama_core::{error::CauseExt as _, futures::stream};

    use super::*;
    use crate::{
        address::SocketAddressV6,
        client::{ConnectionErrorKind, ConnectorTarget},
    };
    use std::borrow::Cow;

    #[test]
    fn a_connector_target_parses_ip_literals_as_sockets_and_names_as_authorities() {
        for (text, zone) in [
            ("127.0.0.1:443", 0),
            ("[2001:db8::1]:443", 0),
            ("[fe80::1%3]:443", 3),
        ] {
            let target: ConnectorTarget = text.parse().unwrap();
            let ConnectorTarget::Socket(address) = target else {
                panic!("{text} is a socket address");
            };
            assert_eq!(address.port(), 443);
            assert_eq!(address.scope_id(), zone, "{text}");
            assert_eq!(target.to_string(), text);
        }
        for text in ["example.com:443", "1e100.net:443", "localhost:8080"] {
            let target: ConnectorTarget = text.parse().unwrap();
            assert!(matches!(target, ConnectorTarget::Authority(_)), "{text}");
            assert_eq!(
                target.domain().unwrap().as_str(),
                text.split(':').next().unwrap()
            );
            assert!(target.ip_addr().is_none());
            assert!(target.socket_address().is_none());
            assert_eq!(target.to_string(), text);
        }
        let future: ConnectorTarget = "[v1.example]:443".parse().unwrap();
        assert!(matches!(future, ConnectorTarget::Authority(_)));
        assert_eq!(future.to_string(), "[v1.example]:443");
        for text in [
            "",
            "example.com",
            "[fe80::1%3]",
            "[fe80::1%]:443",
            "256.0.0.1:443x",
        ] {
            ConnectorTarget::try_from(text).unwrap_err();
        }
    }

    #[test]
    fn a_connector_target_answers_for_both_forms_without_matching_on_them() {
        let zoned: SocketAddress = "[fe80::1%3]:8443".parse().unwrap();
        let socket = ConnectorTarget::from(zoned);
        assert_eq!(socket.port(), 8443);
        assert_eq!(socket.ip_addr(), Some(zoned.ip_addr()));
        assert!(socket.domain().is_none());
        assert!(socket.socket_address().unwrap().eq_exact(&zoned));
        // The authority view names the IP and port; it has no place for a zone.
        assert_eq!(socket.as_authority().to_string(), "[fe80::1]:8443");
        assert_eq!(socket.host().to_string(), "fe80::1");
        assert!(matches!(socket.as_authority(), Cow::Owned(_)));

        let literal = ConnectorTarget::from(HostWithPort::local_ipv4(80));
        assert!(matches!(literal.as_authority(), Cow::Borrowed(_)));
        assert_eq!(
            literal.socket_address(),
            Some(SocketAddress::local_ipv4(80))
        );
        assert_eq!(literal.with_port(81).port(), 81);
        assert_eq!(socket.with_port(81).socket_address().unwrap().scope_id(), 3);

        let name = ConnectorTarget::from(HostWithPort::example_domain_https());
        assert_eq!(name.ip_addr(), None);
        assert_eq!(name.into_authority(), HostWithPort::example_domain_https());
    }

    #[test]
    fn the_canonical_form_identifies_one_endpoint_however_it_was_given() {
        let literal = ConnectorTarget::from(HostWithPort::local_ipv4(443));
        let socket = ConnectorTarget::from(SocketAddress::local_ipv4(443));
        let mapped: ConnectorTarget = "[::ffff:127.0.0.1]:443".parse().unwrap();
        let mapped_literal = ConnectorTarget::from(HostWithPort::from(
            "[::ffff:127.0.0.1]:443".parse::<SocketAddress>().unwrap(),
        ));
        assert_ne!(literal, socket);
        assert_eq!(literal.canonicalize(), socket);
        assert_eq!(mapped.canonicalize(), socket);
        assert_eq!(mapped_literal.clone().canonicalize(), socket);
        assert_eq!(mapped_literal.canonicalize().canonicalize(), socket);

        let on_link = |zone| {
            ConnectorTarget::from(SocketAddress::from(SocketAddressV6::new(
                "fe80::1".parse().unwrap(),
                443,
                0,
                zone,
            )))
        };
        assert_ne!(on_link(3).canonicalize(), on_link(4).canonicalize());
        let name = ConnectorTarget::from(HostWithPort::example_domain_https());
        assert_eq!(name.clone().canonicalize(), name);
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[tokio::test]
    async fn race_connect_returns_a_success_skipping_failures() {
        let candidates = stream::iter([addr(1), addr(2), addr(3)].map(Ok::<_, BoxError>));

        let (won, conn) = race_connect(candidates, 3, |a: SocketAddr| async move {
            if a.port() == 1 {
                Err(BoxError::from_static_str("refused"))
            } else {
                Ok::<_, BoxError>(a.port())
            }
        })
        .await
        .unwrap();
        assert_ne!(won.port(), 1);
        assert_eq!(conn, won.port());
    }

    #[derive(Debug)]
    struct Refused(u16);

    impl core::fmt::Display for Refused {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "refused {}", self.0)
        }
    }

    impl core::error::Error for Refused {}

    #[tokio::test]
    async fn race_connect_all_failures_keeps_every_failure_last_primary() {
        let candidates = stream::iter(
            [
                Ok(addr(1)),
                Err(BoxError::from_static_str("resolve failed")),
                Ok(addr(2)),
            ]
            .into_iter(),
        );
        // One at a time, so the failure order is the candidate order.
        let error = race_connect(candidates, 1, |a: SocketAddr| async move {
            Err::<u16, BoxError>(Refused(a.port()).into())
        })
        .await
        .unwrap_err();

        let list = error.downcast_ref::<ErrorList>().expect("several failures");
        let failures: Vec<_> = list.iter().map(ToString::to_string).collect();
        assert_eq!(
            failures,
            [
                r#"refused 1 | address="127.0.0.1:1""#,
                "resolve failed",
                r#"refused 2 | address="127.0.0.1:2""#,
            ]
        );
        assert_eq!(
            error.root_cause().downcast_ref::<Refused>().map(|e| e.0),
            Some(2),
            "the last failure is primary"
        );
    }

    #[tokio::test]
    async fn race_connect_failures_classify_by_the_last_failure() {
        let candidates = stream::iter([addr(1), addr(2)].map(Ok::<_, BoxError>));
        let error = race_connect(candidates, 1, |a: SocketAddr| async move {
            let kind = if a.port() == 1 {
                ConnectionErrorKind::Authentication
            } else {
                ConnectionErrorKind::Timeout
            };
            Err::<u16, BoxError>(ConnectionError::transport(Refused(a.port()), kind).into())
        })
        .await
        .unwrap_err();
        assert!(error.has_cause::<ErrorList>());
        assert_eq!(
            ConnectionError::from(error).kind(),
            ConnectionErrorKind::Timeout,
            "the primary path is the last failure, as when only that one was returned"
        );
    }

    #[derive(Debug)]
    struct Layer(BoxError);

    impl core::fmt::Display for Layer {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("layer")
        }
    }

    impl core::error::Error for Layer {
        fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
            Some(self.0.as_ref())
        }
    }

    /// A timeout under `layers` wrappers: at 63 the walk's 64th error is the timeout.
    fn deep_timeout(port: u16, layers: usize) -> BoxError {
        let mut error: BoxError =
            ConnectionError::transport(Refused(port), ConnectionErrorKind::Timeout).into();
        for _ in 0..layers {
            error = Box::new(Layer(error));
        }
        error
    }

    #[tokio::test]
    async fn race_connect_classification_survives_diagnostics_at_the_walk_bound() {
        assert_eq!(
            ConnectionError::from(deep_timeout(1, 63)).kind(),
            ConnectionErrorKind::Timeout,
            "the bound this test sits on"
        );
        for count in [1, 2] {
            let candidates = stream::iter((1..=count).map(|port| Ok::<_, BoxError>(addr(port))));
            let error = race_connect(candidates, 1, |a: SocketAddr| async move {
                Err::<u16, BoxError>(deep_timeout(a.port(), 63))
            })
            .await
            .unwrap_err();
            assert_eq!(
                ConnectionError::from(error).kind(),
                ConnectionErrorKind::Timeout,
                "{count} failures"
            );
        }
    }

    #[tokio::test]
    async fn race_connect_timeout_classification_survives_diagnostics_at_the_walk_bound() {
        async fn deep_elapsed(layers: usize) -> BoxError {
            let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
                .await
                .unwrap_err();
            let mut error: BoxError = elapsed.into();
            for _ in 0..layers {
                error = Box::new(Layer(error));
            }
            error
        }
        assert_eq!(
            ConnectionError::from(deep_elapsed(63).await).kind(),
            ConnectionErrorKind::Timeout
        );
        for count in [1, 2] {
            let candidates = stream::iter((1..=count).map(|port| Ok::<_, BoxError>(addr(port))));
            let error = race_connect(candidates, 1, |_a: SocketAddr| async move {
                Err::<u16, BoxError>(deep_elapsed(63).await)
            })
            .await
            .unwrap_err();
            assert_eq!(
                ConnectionError::from(error).kind(),
                ConnectionErrorKind::Timeout,
                "{count} failures"
            );
        }
    }

    #[tokio::test]
    async fn race_connect_single_failure_is_returned_as_itself() {
        let candidates = stream::iter([Ok::<_, BoxError>(addr(1))]);
        let error = race_connect(candidates, 3, |a: SocketAddr| async move {
            Err::<u16, BoxError>(Refused(a.port()).into())
        })
        .await
        .unwrap_err();
        assert!(!error.has_cause::<ErrorList>());
        assert!(error.has_cause::<Refused>());
    }

    #[tokio::test]
    async fn race_connect_without_candidates_says_so() {
        let error = race_connect(stream::empty(), 3, |_a: SocketAddr| async move {
            Ok::<u16, BoxError>(0)
        })
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "race_connect: no connection candidates");
    }
}
