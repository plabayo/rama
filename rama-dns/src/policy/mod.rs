//! Address policy for complete, unframed DNS packets.
//!
//! [`DnsPolicyLayer`] wraps a caller-supplied exchange. The resulting
//! [`DnsPolicyService`] can answer locally, refuse a query or pass it to
//! the exchange and filter the reply. Both services receive
//! [`rama_core::ServiceInput<rama_core::bytes::Bytes>`]. The exchange owns
//! framing, retry after truncation and correlation. It returns one complete
//! reply with the caller's identifier and exact question spelling restored.
//!
//! Pass [`DnsRules`] or a shared `Arc<P>` implementing [`DnsPolicy`] to
//! [`DnsPolicyLayer::new`] for a fixed policy. For dynamic rules, pass a
//! [`DnsPolicyProvider`] or use [`DnsPolicyLayer::with_fn`] with a closure.
//! It receives the original input and can read a trusted client identity
//! or [`rama_net::stream::SocketInfo`] from its extensions. The service
//! selects the current [`DnsPolicy`] once per lookup. A reload
//! affects the next lookup, including a new lookup of a cached result.
//! Each resolver hop gets a fresh child of the original extensions.
//!
//! Use [`rama_core::graceful::attach_scope`] to supply a caller-owned
//! [`rama_core::graceful::Scope`]. Graceful cancellation drains the active
//! exchange and stops new work. A hard deadline or abort drops the
//! in-flight exchange. Use `Scope::with_hard_timeout` for one budget
//! across all hops. There are no detached tasks or implicit timeouts.
//! Parsing and editing are synchronous within a poll.
//!
//! # Requests and rules
//!
//! This service accepts ordinary Internet class queries, including unknown
//! record types. A questionless probe gets an empty success reply. Multiple
//! questions or duplicate options records get a format error. Unsupported
//! operations get a not-implemented response and zone transfers are refused.
//! Unassigned flags pass through on untouched queries and are ignored
//! when answering locally. Local replies never assert authority or
//! authenticity. Enable [`DnsPolicyLayer::with_recursion_available`] only
//! when the underlying route offers recursion.
//!
//! In [`DnsRules`], checks default to allow, with the first match winning
//! independently for each family and check. Use [`DnsRule::exact`] to allow
//! an exception before a broader [`DnsRule::suffix`] denial. A denied family
//! also loses its address hints on other query types. Unrelated owners
//! are evaluated on their own merits. IPv4-mapped IPv6 destinations
//! must pass both families' name restrictions. Use [`allows_destination`]
//! to repeat those checks before dialing or [`allows_service_target`] for
//! an origin and a distinct endpoint.
//!
//! [`DnsPolicy::name_access`] can refuse or answer before an exchange.
//! [`DnsPolicy::destination_action`] checks each permitted address in
//! context, including local replies and service hints. A destination
//! denial can further restrict a name. An allowance cannot undo a name
//! denial.
//!
//! A [local A rule](DnsRule::local_ipv4) answers an IPv4 question before
//! dispatch. For example, two configured IPv4 addresses produce one reply
//! with two A records and a shared time to live (TTL). A separate
//! [AAAA rule](DnsRule::local_ipv6) can use its own addresses and TTL.
//! Configure the entire set in one rule. Later rules for the same family
//! follow normal first-match precedence.
//!
//! Without a matching rule the other family still goes upstream. For an
//! IPv4-only local name, pair the A rule with [DnsRule::local_no_data]
//! for IPv6. AAAA then gets a successful empty answer (NODATA) without
//! an exchange. Other questions such as HTTPS and TXT may still go
//! upstream. For private names, route those questions carefully because
//! a cached name error (NXDOMAIN) can also hide the local A records.
//!
//! The service checks each candidate and refuses if none survive. When
//! the name appears in another reply, for example as an alias target,
//! the set restricts which addresses and hints may pass. Filtering never
//! inserts replacement addresses into an upstream packet.
//!
//! One alias hop redirects a name to another name. For example, a
//! canonical name (CNAME) record pointing from www.example to edge.example
//! requires the address to satisfy both names. A service binding can also
//! offer several independent targets. Each target inherits restrictions
//! from the names leading to it, even when its address occurs earlier
//! in the packet. Independent client lookups start with a fresh chain.
//!
//! [`rama_core::Service::serve`] forwards at most once. [`DnsPolicyService::resolve`]
//! is for a resolver following a chain, where the terminal question may
//! differ from the client's. The two paths share the same checks.
//!
//! # Bounds and failure behavior
//!
//! Unchanged packets share the original bytes. See [`crate::wire`] for
//! per-packet bounds. [`DnsPolicyLayer::with_alias_limit`] sets a nonzero budget
//! (default 16) for the primary chain across exchanges. Each hop can
//! retain a packet allocation. A second budget of the same size is
//! shared by all secondary redirects within one reply. Direct service
//! targets only need an entry per distinct name, bounded by the packet.
//! Loops, conflicting aliases and exhausted budgets cause refusal.
//! No DNS signatures are verified. A required unsafe
//! edit results in refusal or [`DnsResponse::NoResponse`] for a transaction
//! that would require signing.

mod access;
mod admission;
mod aliases;
mod answer;
mod destination;
mod filter;
mod provider;
mod rules;
mod service;

pub use access::DnsNameAccess;
pub use destination::{
    DnsAddressSource, DnsDestination, allows_destination, allows_service_target,
};
pub use provider::{DnsPolicy, DnsPolicyProvider};
pub use rules::{DnsRule, DnsRuleAction, DnsRules};
pub use service::{
    DEFAULT_ALIAS_LIMIT, DnsPolicyError, DnsPolicyLayer, DnsPolicyService, DnsResponse,
};

#[cfg(test)]
mod tests;
