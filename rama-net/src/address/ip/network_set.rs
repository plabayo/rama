use super::{ipnet::IpNet, parse_ip_net};
use rama_core::{error::BoxError, graceful::WeakScope, io::WatchedFile};
use std::{io, net::IpAddr, path::Path, str::FromStr, sync::Arc};

/// A set of [`IpNet`] prefixes with logarithmic, allocation-free membership checks.
/// IPv4-mapped addresses are treated as IPv4, including mapped prefixes
/// with a length of at least 96 bits. Use `0.0.0.0/0` for all IPv4,
/// including mapped IPs. `::/0` matches only native IPv6. Host bits are ignored.
#[derive(Clone, Debug, Default)]
pub struct IpNetSet(Arc<Index>);

#[derive(Debug, Default)]
struct Index {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

// Coalesce overlapping and adjacent inclusive ranges once. The request
// path only searches the relevant address family and never masks a CIDR.
fn compact<T: Copy + Ord>(ranges: &mut Vec<(T, T)>, next: impl Fn(T) -> T) {
    ranges.sort_unstable_by_key(|r| r.0);
    ranges.dedup_by(|current, previous| {
        if current.0 <= next(previous.1) {
            previous.1 = previous.1.max(current.1);
            true
        } else {
            false
        }
    });
    ranges.shrink_to_fit();
}

fn contains<T: Copy + Ord>(ranges: &[(T, T)], ip: T) -> bool {
    let i = ranges.partition_point(|r| r.0 <= ip);
    i > 0 && ip <= ranges[i - 1].1
}

impl FromIterator<IpNet> for IpNetSet {
    fn from_iter<I: IntoIterator<Item = IpNet>>(iter: I) -> Self {
        let mut index = Index::default();
        for net in iter {
            match net {
                IpNet::V4(v4) => index
                    .v4
                    .push((v4.network().to_bits(), v4.broadcast().to_bits())),
                IpNet::V6(v6) => {
                    let start = v6.network();
                    let end = v6.broadcast();
                    if let (Some(a), Some(b)) = (start.to_ipv4_mapped(), end.to_ipv4_mapped()) {
                        index.v4.push((a.to_bits(), b.to_bits()));
                    } else {
                        index.v6.push((start.to_bits(), end.to_bits()));
                    }
                }
            }
        }
        compact(&mut index.v4, |x| x.saturating_add(1));
        compact(&mut index.v6, |x| x.saturating_add(1));
        Self(Arc::new(index))
    }
}

/// One IP address or CIDR per line. Blank lines and comments starting
/// with '#' are ignored. Empty and invalid policies are rejected as a unit.
impl FromStr for IpNetSet {
    type Err = io::Error;

    fn from_str(s: &str) -> io::Result<Self> {
        let mut nets = Vec::new();
        for (i, line) in s.lines().enumerate() {
            let entry = line.split_once('#').map_or(line, |(s, _)| s).trim();
            if entry.is_empty() {
                continue;
            }
            nets.push(
                entry
                    .parse::<IpAddr>()
                    .map(IpNet::from)
                    .or_else(|_| parse_ip_net(entry))
                    .map_err(|_parse_error| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("line {}: invalid IP address or CIDR: {entry}", i + 1),
                        )
                    })?,
            );
        }
        if nets.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty network policy",
            ));
        }
        Ok(nets.into_iter().collect())
    }
}

impl IpNetSet {
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(ip) => contains(&self.0.v4, ip.to_bits()),
            IpAddr::V6(ip) => contains(&self.0.v6, ip.to_bits()),
        }
    }

    /// Subscribe to native file events. See [WatchedFile].
    pub fn watch(path: impl AsRef<Path>, scope: WeakScope) -> Result<WatchedFile<Self>, BoxError> {
        WatchedFile::open(path, scope, |s| Ok(s.parse()?))
    }
}

/// A network policy that can exclude static or watched sets. Cloning a
/// policy shares its snapshots and subscriptions.
#[derive(Clone)]
pub struct IpNetPolicy(Policy);

#[derive(Clone)]
enum Policy {
    Static(IpNetSet),
    Live(WatchedFile<IpNetSet>),
    Except(Arc<(IpNetPolicy, IpNetPolicy)>),
}

impl From<IpNetSet> for IpNetPolicy {
    fn from(value: IpNetSet) -> Self {
        Self(Policy::Static(value))
    }
}

impl From<WatchedFile<IpNetSet>> for IpNetPolicy {
    fn from(value: WatchedFile<IpNetSet>) -> Self {
        Self(Policy::Live(value))
    }
}

impl IpNetPolicy {
    /// Exclude all addresses matched by the second policy.
    #[must_use]
    pub fn except(self, other: impl Into<Self>) -> Self {
        Self(Policy::Except(Arc::new((self, other.into()))))
    }

    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match &self.0 {
            Policy::Static(set) => set.contains(ip),
            Policy::Live(set) => set.with(|v| v.contains(ip)),
            Policy::Except(pair) => pair.0.contains(ip) && !pair.1.contains(ip),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_set_every_prefix_and_boundary() {
        for addr in [
            "192.0.2.173",
            "2001:db8:fedc:ba98::77",
            "::ffff:192.0.2.173",
        ] {
            let addr: IpAddr = addr.parse().unwrap();
            let max = if addr.is_ipv4() { 32 } else { 128 };

            for len in 0..=max {
                let net = IpNet::new(addr, len).unwrap();
                let set: IpNetSet = [net, net].into_iter().collect();
                let mapped = addr.to_canonical().is_ipv4() && addr.is_ipv6();
                assert_eq!(set.contains(addr), !mapped || len >= 96, "{net}");

                for ip in [net.network(), net.broadcast()] {
                    let is_mapped = ip.is_ipv6() && ip.to_canonical().is_ipv4();
                    assert_eq!(set.contains(ip), !is_mapped || len >= 96, "{net}: {ip}");
                }

                if len > 0 {
                    let neighbor = match net.broadcast() {
                        IpAddr::V4(v) => {
                            std::net::Ipv4Addr::from(v.to_bits().wrapping_add(1)).into()
                        }
                        IpAddr::V6(v) => {
                            std::net::Ipv6Addr::from(v.to_bits().wrapping_add(1)).into()
                        }
                    };
                    assert!(!set.contains(neighbor), "{net}: {neighbor}");
                }
            }
        }
    }

    #[test]
    fn network_set_merges_and_preserves_gaps() {
        let set: IpNetSet = "10.0.0.4/30\n10.0.0.0/30\n10.0.0.2\n10.0.0.9\n255.255.255.255\n::1\nffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        assert_eq!(set.0.v4.len(), 3);
        assert_eq!(set.0.v6.len(), 2);

        for i in 0..=255 {
            let addr = std::net::Ipv4Addr::new(10, 0, 0, i);
            assert_eq!(set.contains(addr.into()), i < 8 || i == 9);
            assert_eq!(set.contains(addr.to_ipv6_mapped().into()), i < 8 || i == 9);
        }

        for invalid in [
            "",
            "  # comment",
            "1.2.3.4/33",
            "::/129",
            "1/08",
            "1.2.3.4\n::/x",
        ] {
            assert!(invalid.parse::<IpNetSet>().is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn network_set_exclusions() {
        let local: IpNetSet = "192.0.2.0/24".parse().unwrap();
        let blocked: IpNetSet = "192.0.2.12".parse().unwrap();
        let policy = IpNetPolicy::from(local).except(blocked);
        assert!(policy.contains("192.0.2.13".parse().unwrap()));
        assert!(!policy.contains("::ffff:192.0.2.12".parse().unwrap()));
        assert!(!policy.contains("203.0.113.1".parse().unwrap()));
    }

    #[test]
    fn network_set() {
        let set: IpNetSet = concat!(
            " # local\n192.0.2.128/25\r\n192.0.2.0/25 # office\n",
            "192.0.2.47\n2001:db8::/32\n::ffff:10.1.1.1\n",
        )
        .parse()
        .unwrap();
        for ip in ["192.0.2.0", "::ffff:192.0.2.255", "10.1.1.1", "2001:db8::1"] {
            assert!(set.contains(ip.parse().unwrap()))
        }
        for ip in ["192.0.3.0", "0.0.0.0", "::1", "2001:db9::"] {
            assert!(!set.contains(ip.parse().unwrap()))
        }
        assert!(
            "127.0.0.1\ninvalid"
                .parse::<IpNetSet>()
                .unwrap_err()
                .to_string()
                .contains("line 2")
        );
        "# empty".parse::<IpNetSet>().unwrap_err();
    }
}
