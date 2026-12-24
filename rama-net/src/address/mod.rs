//! network address types and utilities
//!
//! This module provides the common language to work with
//! the different kind of formats that network addresses
//! come in, and are used as the building stone for
//! other parts of Rama that have to work with "addresses",
//! regardless if they are domains or IPs, or have ports explicitly
//! specified or not.

pub mod ip;

mod host;
#[doc(inline)]
pub use host::{Host, HostRef};

mod host_pattern;
#[doc(inline)]
pub use host_pattern::{HostPattern, TryIntoHostPattern};

mod uninterpreted_host;
#[doc(inline)]
pub use uninterpreted_host::{UninterpretedHost, UninterpretedHostRef};

pub mod domain;
#[doc(inline)]
pub use domain::{
    AsDomainRef, Domain, DomainBuilder, DomainLabelIter, DomainLabels, DomainRef, IntoDomain,
    Label, LabelError, PushError, SuffixIter,
};

pub use domain::{DomainPattern, TryIntoDomainPattern};

mod host_with_port;
#[doc(inline)]
pub use host_with_port::HostWithPort;

mod opt_port;
#[doc(inline)]
pub use opt_port::OptPort;

mod host_with_opt_port;
#[doc(inline)]
pub use host_with_opt_port::HostWithOptPort;

mod authority;
#[doc(inline)]
pub use authority::{Authority, AuthorityRef};

mod user_info;
#[doc(inline)]
pub use user_info::{UserInfo, UserInfoRef};

mod ipv6_addr_with_opt_zone;
#[doc(inline)]
pub use ipv6_addr_with_opt_zone::{Ipv6AddrWithOptZone, reject_named_zone};

mod socket_address;
#[doc(inline)]
pub use socket_address::{SocketAddress, SocketAddressV4, SocketAddressV6};

mod connector_target;
#[doc(inline)]
pub use connector_target::ConnectorTarget;

mod proxy;

pub(crate) mod parse_utils;

#[doc(inline)]
pub use proxy::{
    ProxyAddress, ProxyPathProtocolTemplate, ProxyPathTemplate, ProxyPathTemplateError,
    ProxyProtocol, ProxyProtocolKind,
};

mod domain_address;
#[doc(inline)]
pub use domain_address::DomainAddress;

// radix_trie (and its nibble_vec dep) require std
#[cfg(feature = "std")]
mod domain_trie;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
#[doc(inline)]
pub use domain_trie::{DomainMatch, DomainTrie, MatchKind};

#[cfg(feature = "std")]
mod set_file;

#[cfg(feature = "std")]
mod domain_set;

#[cfg(feature = "std")]
#[doc(inline)]
pub use domain_set::DomainSet;
