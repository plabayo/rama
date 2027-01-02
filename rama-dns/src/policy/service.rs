use super::{
    DnsAddressSource, DnsDestination, DnsPolicy, DnsPolicyProvider, admission::admit,
    aliases::AliasChain, answer::Outcome, filter,
};
use crate::wire::{CompleteMessage, QueryBuilder, RecordType, ResponseCode, Section};
use core::{error::Error, fmt, net::IpAddr, num::NonZeroU8};
use rama_core::{
    Layer, Service, ServiceInput,
    bytes::Bytes,
    extensions::ExtensionsRef,
    graceful::{Scope, scope_context},
};
use rama_utils::macros::{define_inner_service_accessors, generate_set_and_with, nonzero};

/// A complete, unframed reply or a deliberate decision to send nothing.
#[derive(Clone, Eq, PartialEq)]
pub enum DnsResponse {
    /// Deliver these bytes to the caller.
    Reply(Bytes),
    /// Ignore an unsolicited response, unanswerable packet or protected transaction.
    NoResponse,
}

impl fmt::Debug for DnsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reply(bytes) => f.debug_struct("Reply").field("len", &bytes.len()).finish(),
            Self::NoResponse => f.write_str("NoResponse"),
        }
    }
}

/// Exchange failures stay separate from DNS response codes.
#[derive(Debug)]
#[non_exhaustive]
pub enum DnsPolicyError<E> {
    /// The caller stopped accepting work or aborted a running exchange.
    Cancelled,
    /// The exchange failed to produce a complete, matching reply.
    InvalidResponse,
    /// The underlying service failed.
    Upstream(E),
}

impl<E: fmt::Display> fmt::Display for DnsPolicyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => f.write_str("DNS request cancelled"),
            Self::InvalidResponse => f.write_str("invalid DNS exchange response"),
            Self::Upstream(error) => write!(f, "DNS exchange failed: {error}"),
        }
    }
}

impl<E: Error + 'static> Error for DnsPolicyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Upstream(error) => Some(error),
            _ => None,
        }
    }
}

/// A work budget for a mixed chain of canonical, subtree and service
/// aliases. RFC 9460 §2.4.2 leaves the nonzero limit to the resolver.
/// Each extra hop can cost a full packet scan and another exchange.
pub const DEFAULT_ALIAS_LIMIT: NonZeroU8 = nonzero!(16);

/// Wrap a DNS exchange with a fixed set of rules or a policy provider.
#[derive(Clone)]
pub struct DnsPolicyLayer<P> {
    provider: P,
    recursion_available: bool,
    alias_limit: NonZeroU8,
}

impl<P> fmt::Debug for DnsPolicyLayer<P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsPolicyLayer")
            .field("alias_limit", &self.alias_limit)
            .field("recursion_available", &self.recursion_available)
            .finish_non_exhaustive()
    }
}

impl<P> DnsPolicyLayer<P> {
    /// Select a policy for each lookup. Local replies do not advertise
    /// recursion unless enabled explicitly.
    #[must_use]
    pub fn new(provider: P) -> Self {
        Self {
            provider,
            recursion_available: false,
            alias_limit: DEFAULT_ALIAS_LIMIT,
        }
    }

    /// Select a policy synchronously from the admitted input. Use this
    /// constructor to infer the closure argument without a type annotation.
    #[must_use]
    pub fn with_fn<Q>(provider: P) -> Self
    where
        P: Fn(&ServiceInput<Bytes>) -> Q + Send + Sync + 'static,
        Q: DnsPolicy,
    {
        Self::new(provider)
    }

    generate_set_and_with! {
        /// Limit primary aliases across the lookup. Secondary redirects
        /// share another budget of this size per reply. Increase this
        /// for deeper upstream chains at the cost of more retained packets
        /// and work. A loop or an exhausted budget causes refusal.
        pub fn alias_limit(mut self, limit: NonZeroU8) -> Self {
            self.alias_limit = limit;
            self
        }
    }

    generate_set_and_with! {
        /// Advertise RA (recursion available) on local answers, probes
        /// and errors only if the upstream offers recursion. Defaults to false.
        pub fn recursion_available(mut self, enabled: bool) -> Self {
            self.recursion_available = enabled;
            self
        }
    }
}

/// A policy attached to an explicit upstream exchange.
#[derive(Clone, Debug, ExtensionsRef)]
pub struct DnsPolicyService<S, P> {
    inner: S,
    layer: DnsPolicyLayer<P>,
}

impl<S, P: DnsPolicyProvider<Packet> + Clone> Layer<S> for DnsPolicyLayer<P> {
    type Service = DnsPolicyService<S, P>;

    fn layer(&self, inner: S) -> Self::Service {
        self.clone().into_layer(inner)
    }

    fn into_layer(self, inner: S) -> Self::Service {
        DnsPolicyService { inner, layer: self }
    }
}

impl<S, P> DnsPolicyService<S, P> {
    define_inner_service_accessors!();
}

type Packet = ServiceInput<Bytes>;

impl<S: Service<Packet, Output = Bytes>, P: DnsPolicyProvider<Packet>> Service<Packet>
    for DnsPolicyService<S, P>
{
    type Output = DnsResponse;
    type Error = DnsPolicyError<S::Error>;

    async fn serve(&self, input: Packet) -> Result<DnsResponse, Self::Error> {
        self.run(input, Mode::Forward).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Forward,
    Resolve,
}

// Forwarding is only an option before dispatch. The caller of the
// service always gets a final reply or an explicit no-response result.
enum QueryAction {
    Forward,
    Reply(Bytes),
    NoResponse,
}

impl From<DnsResponse> for QueryAction {
    fn from(response: DnsResponse) -> Self {
        match response {
            DnsResponse::Reply(bytes) => Self::Reply(bytes),
            DnsResponse::NoResponse => Self::NoResponse,
        }
    }
}

impl<S: Service<Packet, Output = Bytes>, P: DnsPolicyProvider<Packet>> DnsPolicyService<S, P> {
    /// Follow alias-only answers for a resolver. The result belongs to
    /// the terminal query. Never relay it as the original client's answer.
    /// Fresh questions retain the identifier and recursion and checking
    /// flags. With EDNS (Extension Mechanisms for DNS), the advertised
    /// size is at least 512 bytes and only DO (DNSSEC OK) is carried over.
    /// No client options or transaction signatures are replayed.
    pub async fn resolve(
        &self,
        input: ServiceInput<Bytes>,
    ) -> Result<DnsResponse, DnsPolicyError<S::Error>> {
        self.run(input, Mode::Resolve).await
    }

    async fn run(
        &self,
        input: Packet,
        mode: Mode,
    ) -> Result<DnsResponse, DnsPolicyError<S::Error>> {
        let Some(context) = scope_context(&input.extensions) else {
            return self.exchange(input, mode, None).await;
        };
        let scope = context.into_scope().ok_or(DnsPolicyError::Cancelled)?;
        if scope.is_cancelled() {
            return Err(DnsPolicyError::Cancelled);
        }
        scope
            .run_until_aborted(self.exchange(input, mode, Some(&scope)))
            .await
            .ok_or(DnsPolicyError::Cancelled)?
    }

    async fn exchange(
        &self,
        input: Packet,
        mode: Mode,
        scope: Option<&Scope>,
    ) -> Result<DnsResponse, DnsPolicyError<S::Error>> {
        let mut request = match admit(&input.input, self.layer.recursion_available) {
            Ok(request) => request,
            Err(decision) => return Ok(decision),
        };
        let Some(question) = request.question() else {
            return Ok(DnsResponse::from_encoded_reply(
                request.probe_response(self.layer.recursion_available),
            ));
        };

        // A reload between exchanges must not splice two clients or
        // policy generations into one alias chain.
        let policy = self.layer.provider.policy_for(&input);
        if scope.is_some_and(Scope::is_cancelled) {
            return Err(DnsPolicyError::Cancelled);
        }
        let initial = policy.name_access(question.name());
        let mut chain = AliasChain::new(question, initial);
        let mut packet = input;

        loop {
            // A policy callback can cancel in this poll, before the
            // scope runner gets another turn.
            let action = self.query_action(&request, &chain, &policy);
            if scope.is_some_and(Scope::is_cancelled) {
                return Err(DnsPolicyError::Cancelled);
            }
            match action {
                QueryAction::Forward => {}
                QueryAction::Reply(bytes) => return Ok(DnsResponse::Reply(bytes)),
                QueryAction::NoResponse => return Ok(DnsResponse::NoResponse),
            }

            // Each resolver hop sees the original caller context. Inserting a
            // hop-local scope, route or connection must not affect siblings.
            let context = (mode == Mode::Resolve).then(|| {
                let child = packet.extensions.fork();
                core::mem::replace(&mut packet.extensions, child)
            });
            let bytes = self
                .inner
                .serve(packet)
                .await
                .map_err(DnsPolicyError::Upstream)?;

            // An immediately ready exchange can cancel the scope without
            // yielding back to run_until_aborted between alias hops.
            if scope.is_some_and(Scope::is_aborted) {
                return Err(DnsPolicyError::Cancelled);
            }
            let Some(response) = validate_response(&request, &bytes)? else {
                return Ok(DnsResponse::NoResponse);
            };

            let result = filter::apply(&policy, self.layer.alias_limit, &mut chain, &response);
            if scope.is_some_and(Scope::is_aborted) {
                return Err(DnsPolicyError::Cancelled);
            }
            let Ok(filtered) = result else {
                return Ok(DnsResponse::refuse(
                    &request,
                    self.layer.recursion_available,
                ));
            };
            let Some(extensions) = context.filter(|_| filtered.follow) else {
                return Ok(DnsResponse::Reply(filtered.bytes));
            };

            if response.has_transaction_signature() {
                return Ok(DnsResponse::NoResponse);
            }
            // A graceful shutdown drains this exchange but admits no new one.
            if scope.is_some_and(Scope::is_cancelled) {
                return Err(DnsPolicyError::Cancelled);
            }
            let input = follow_up(&request, &chain)?;
            request = CompleteMessage::parse_bytes(&input)
                .map_err(|_malformed| DnsPolicyError::InvalidResponse)?;
            packet = ServiceInput { input, extensions };
        }
    }

    fn query_action(
        &self,
        request: &CompleteMessage,
        chain: &AliasChain,
        policy: &P::Policy,
    ) -> QueryAction {
        let recursion = self.layer.recursion_available;
        let access = chain.access();
        let ty = chain.record_type();
        if access.denies(ty) {
            return DnsResponse::refuse(request, recursion).into();
        }

        match (ty, &access.v4, &access.v6) {
            (RecordType::A, Outcome::NoData, _) | (RecordType::AAAA, _, Outcome::NoData) => {
                let reply = request
                    .reply_with_answer_capacity(0)
                    .and_then(|builder| builder.with_recursion_available(recursion).encode());
                DnsResponse::from_encoded_reply(reply).into()
            }
            (RecordType::A, Outcome::Answer(answer), _) => {
                self.local_reply(request, chain, policy, answer.ttl, answer.addresses())
            }
            (RecordType::AAAA, _, Outcome::Answer(answer)) => {
                self.local_reply(request, chain, policy, answer.ttl, answer.addresses())
            }
            _ => QueryAction::Forward,
        }
    }

    fn local_reply(
        &self,
        request: &CompleteMessage,
        chain: &AliasChain,
        policy: &P::Policy,
        ttl: u32,
        addresses: impl ExactSizeIterator<Item = IpAddr>,
    ) -> QueryAction {
        let recursion = self.layer.recursion_available;
        let count = addresses.len();
        let mut allowed = addresses.filter(|&address| {
            let destination = DnsDestination::new(
                chain.origin(),
                chain.current(),
                chain.current(),
                address,
                DnsAddressSource::Local,
            )
            .on_paths(chain, &[]);
            chain.access().permits(policy, &destination)
        });

        // A local set is terminal, even when every member is denied.
        // Stream survivors into a fresh reply without a second collection.
        let Some(first) = allowed.next() else {
            return DnsResponse::refuse(request, recursion).into();
        };
        let reply = request
            .reply_with_answer_capacity(count)
            .and_then(|builder| {
                let mut reply = builder
                    .with_recursion_available(recursion)
                    .address(ttl, first)?;
                for address in allowed {
                    reply = reply.address(ttl, address)?;
                }
                reply.encode()
            });

        match reply {
            Ok(bytes) => QueryAction::Reply(bytes),
            Err(_) => DnsResponse::refuse(request, recursion).into(),
        }
    }
}

// A missing signature on a signed exchange must stay silent. A signature
// on an unsigned exchange is an invalid upstream response.
fn validate_response<E>(
    request: &CompleteMessage,
    bytes: &Bytes,
) -> Result<Option<CompleteMessage>, DnsPolicyError<E>> {
    let response = CompleteMessage::parse_bytes(bytes)
        .map_err(|_malformed| DnsPolicyError::InvalidResponse)?;
    if !matches_request(request, &response) {
        return Err(DnsPolicyError::InvalidResponse);
    }
    match (
        request.has_transaction_signature(),
        response.has_transaction_signature(),
    ) {
        (true, false) => Ok(None),
        (false, true) => Err(DnsPolicyError::InvalidResponse),
        _ => Ok(Some(response)),
    }
}

// A new transaction gets fresh options. Never replay a cookie or
// transaction signature from a different question.
fn follow_up<E>(request: &CompleteMessage, chain: &AliasChain) -> Result<Bytes, DnsPolicyError<E>> {
    let header = request.header();
    let mut query = QueryBuilder::new(header.id(), chain.current(), chain.record_type())
        .with_recursion_desired(header.is_recursion_desired())
        .with_checking_disabled(header.is_checking_disabled());
    if let Some(opt) = request.edns() {
        query.set_edns(opt.udp_payload_size(), opt.flags());
    }
    query
        .encode()
        .map_err(|_invalid_query| DnsPolicyError::InvalidResponse)
}

fn matches_request(request: &CompleteMessage, response: &CompleteMessage) -> bool {
    let header = response.header();
    if !header.is_response() || header.is_truncated() || header.id() != request.header().id() {
        return false;
    }

    // Some upstreams can only send a header on a protocol error. Such
    // replies carry no answer data and must already be correlated by the exchange.
    match response.question() {
        Some(_) => {
            response.section_bytes(Section::Question) == request.section_bytes(Section::Question)
        }
        None => {
            response.response_code().bits() != 0
                && response.header().response_code() != ResponseCode::NXDomain
                && response.answers().is_empty()
                && response.authority().is_empty()
                && response.additional().iter().all(|entry| {
                    entry.value().record_type() == RecordType::OPT
                        || entry.is_transaction_signature()
                })
        }
    }
}
