use crate::address::ip::{IpNetPolicy, IpNetSet, ipnet::IpNet};
use crate::address::{AsDomainRef, Domain, DomainSet};
use rama_core::io::WatchedFile;
use rama_core::{error::BoxError, graceful::WeakScope};
use rama_roto::{Library, Object, Prefix, Text};
use std::{net::IpAddr, path::PathBuf};

rama_roto::types! {
    fn register_sets {
        /// An IP network policy.
        #[rust = "rama::net::address::ip::IpNetPolicy"]
        type Networks = Networks;

        /// Exact domain names and wildcard subtrees.
        #[rust = "rama::net::address::DomainSet"]
        type Domains = Domains;
    }
}

pub struct Networks(pub IpNetPolicy, Option<PathBuf>);

pub enum Domains {
    Static(Box<DomainSet>, Option<PathBuf>),
    Live(WatchedFile<DomainSet>),
}

impl Domains {
    pub fn contains(&self, domain: impl AsDomainRef) -> bool {
        match self {
            Self::Static(set, _) => set.contains(domain),
            Self::Live(watch) => watch.with(|set| set.contains(domain)),
        }
    }
}

pub(super) fn register(
    lib: &mut Library,
    base: PathBuf,
    scope: Option<WeakScope>,
) -> Result<(), BoxError> {
    let errors = lib.diagnostics();
    register_sets(lib)?;
    let domain_scope = scope.clone();
    let domain_errors = errors.clone();
    let file_domain_errors = errors.clone();
    let watch_errors = errors.clone();
    let domain_base = base.clone();
    let inline_errors = errors.clone();
    let file_errors = errors.clone();

    rama_roto::module!(lib, net, super::NET_DOC, {
        /// Match exact names or wildcard subtrees including their apex.
        #[rust = "rama::net::address::DomainSet"]
        fn domains(names: Vec<String>) {
            let set = names
                .iter()
                .map(|name| name.parse::<Domain>())
                .collect::<Result<DomainSet, _>>()
                .unwrap_or_else(|err| {
                    domain_errors.error_at("domains", err.to_string());
                    DomainSet::default()
                });
            Object::new(Domains::Static(Box::new(set), None))
        }

        /// One domain per line. Blank lines and # comments are ignored.
        /// Trusted scripts can use absolute paths or paths relative to their directory.
        #[rust = "rama::net::address::DomainSet::from_file_sync"]
        fn domains_from_file(path: String) {
            let path = domain_base.join(path);
            let set = DomainSet::from_file_sync(&path).unwrap_or_else(|err| {
                file_domain_errors.error_at("domains_from_file", err.to_string());
                DomainSet::default()
            });
            Object::new(Domains::Static(Box::new(set), Some(path)))
        }

        /// Check one address against a single literal CIDR. Address families must match.
        #[rust = "rama::roto::Prefix::contains"]
        fn prefix_contains(prefix: Prefix, address: IpAddr) {
            prefix.contains(address)
        }

        /// Check whether an entire subnet is within a parent CIDR, including equality.
        #[rust = "rama::roto::Prefix::covers"]
        fn prefix_covers(parent: Prefix, subnet: Prefix) {
            parent.covers(subnet)
        }

        /// Compile inline IPv4 and IPv6 CIDRs.
        #[rust = "rama::net::address::ip::IpNetSet"]
        fn networks(prefixes: Vec<Prefix>) {
            if prefixes.is_empty() {
                inline_errors.error_at("networks", "networks requires at least one prefix");
            }
            let set = prefixes
                .into_iter()
                .map(|p| {
                    let (ip, len) = p.into_parts();
                    IpNet::new(ip, len)
                })
                .collect::<Result<IpNetSet, _>>()
                .unwrap_or_else(|e| {
                    inline_errors.error_at("networks", e.to_string());
                    IpNetSet::default()
                });
            Object::new(Networks(set.into(), None))
        }

        /// Read one IP or CIDR per line. Blank lines and # comments are ignored.
        /// Trusted scripts can use absolute paths or paths relative to their directory.
        #[rust = "rama::net::address::ip::IpNetSet::from_file_sync"]
        fn networks_from_file(path: String) {
            let path = base.join(path);
            let set = IpNetSet::from_file_sync(&path).unwrap_or_else(|e| {
                file_errors.error_at("networks_from_file", e.to_string());
                IpNetSet::default()
            });
            Object::new(Networks(set.into(), Some(path)))
        }
    })?;

    rama_roto::methods!(lib, Domains, {
        /// Check a DNS name. Invalid names never match.
        fn contains(set, name: Text) {
            name.parse::<Domain>().is_ok_and(|domain| set.contains(domain))
        }

        /// Apply valid snapshots on native file events.
        fn watch(set) {
            if let Domains::Static(_, Some(path)) = &*set {
                if let Some(scope) = &domain_scope {
                    match DomainSet::watch(path, scope.clone()) {
                        Ok(watch) => return Object::new(Domains::Live(watch)),
                        Err(err) => watch_errors.error_at("watch", err.to_string()),
                    }
                }
            } else {
                watch_errors.error_at("watch", "watch requires a file-backed domain set");
            }
            set
        }
    })?;

    rama_roto::methods!(lib, Networks, {
        /// Test membership.
        fn contains(s, ip: IpAddr) {
            s.0.contains(ip)
        }

        /// Exclude another set, including future updates.
        fn except(s, other: Object<Networks>) {
            Object::new(Networks(s.0.clone().except(other.0.clone()), None))
        }

        /// Follow native file events and retain the last valid snapshot.
        #[rust = "rama::net::address::ip::IpNetSet::watch"]
        fn watch(s) {
            if let Some(path) = &s.1 {
                let Some(scope) = &scope else {
                    return Object::new(Networks(s.0.clone(), None));
                };
                match IpNetSet::watch(path, scope.clone()) {
                    Ok(w) => return Object::new(Networks(w.into(), None)),
                    Err(e) => errors.error_at("watch", e.to_string()),
                }
            } else {
                errors.error_at("watch", "watch requires a file-backed network set")
            }
            s
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roto::register_snapshot;

    #[test]
    fn single_prefix_membership_and_subnets() -> Result<(), BoxError> {
        let mut library = Library::default();
        register_snapshot(&mut library, PathBuf::new())?;
        let mut program = library.compile_str(
            "prefix.roto",
            r#"
fn check() -> bool {
    net.prefix_contains(192.0.2.0/24, 192.0.2.255)
        && net.prefix_covers(192.0.2.0/24, 192.0.2.128/25)
        && net.prefix_covers(2001:db8::/32, 2001:db8::/32)
        && !net.prefix_contains(2001:db8::/32, 192.0.2.1)
        && !net.prefix_covers(192.0.2.128/25, 192.0.2.0/24)
}"#,
        )?;
        assert!(program.call::<bool>("check")?);
        Ok(())
    }
}
