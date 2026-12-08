use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};

use rama_core::telemetry::tracing;
use rama_net::{
    address::{SocketAddress, ip::IntoCanonicalIpAddr},
    socket::{InterfaceAddress, interfaces},
};
use tokio::{sync::Notify, time::Instant};

const TTL: Duration = Duration::from_secs(5);

pub(super) struct HostAddresses {
    source: fn() -> io::Result<Vec<SocketAddress>>,
    cached: Option<(Instant, Arc<Snapshot>)>,
}

impl HostAddresses {
    #[inline(always)]
    pub(super) fn new() -> Self {
        Self {
            source: host_addresses,
            cached: None,
        }
    }

    #[cfg(test)]
    #[inline(always)]
    pub(super) fn with_source(source: fn() -> io::Result<Vec<SocketAddress>>) -> Self {
        Self {
            source,
            cached: None,
        }
    }

    pub(super) fn contains(&mut self, address: SocketAddress) -> Result<bool, Arc<Snapshot>> {
        let address = address.into_canonical_ip_addr();
        if address.ip_addr().is_unspecified() || address.ip_addr().is_loopback() {
            return Ok(true);
        }
        let address = address.with_port(0);
        let now = Instant::now();
        let (at, snapshot) = self
            .cached
            .get_or_insert_with(|| (now, Snapshot::start(self.source)));
        if let Some(contains) = snapshot.contains(address) {
            if now.duration_since(*at) < TTL {
                return Ok(contains);
            }
            *at = now;
            *snapshot = Snapshot::start(self.source);
        }
        Err(snapshot.clone())
    }
}

pub(super) struct Snapshot {
    addresses: OnceLock<Option<Vec<SocketAddress>>>,
    ready: Notify,
}

impl Snapshot {
    fn start(source: fn() -> io::Result<Vec<SocketAddress>>) -> Arc<Self> {
        let snapshot = Arc::new(Self {
            addresses: OnceLock::new(),
            ready: Notify::new(),
        });
        let result = snapshot.clone();
        tokio::spawn(async move {
            let addresses = match tokio::task::spawn_blocking(source).await {
                Ok(Ok(addresses)) => Some(
                    addresses
                        .into_iter()
                        .map(IntoCanonicalIpAddr::into_canonical_ip_addr)
                        .collect(),
                ),
                Ok(Err(error)) => {
                    tracing::debug!(%error, "host addresses unavailable: treating all as own");
                    None
                }
                Err(error) => {
                    tracing::debug!(%error, "host address refresh stopped: treating all as own");
                    None
                }
            };
            let _published = result.addresses.set(addresses);
            result.ready.notify_waiters();
        });
        snapshot
    }

    #[inline(always)]
    fn contains(&self, address: SocketAddress) -> Option<bool> {
        self.addresses
            .get()
            .map(|addresses| addresses.as_ref().is_none_or(|all| all.contains(&address)))
    }

    pub(super) async fn wait(&self, address: SocketAddress) -> bool {
        let notified = self.ready.notified();
        let address = address.into_canonical_ip_addr().with_port(0);
        if let Some(contains) = self.contains(address) {
            return contains;
        }
        notified.await;
        self.contains(address).unwrap_or(true)
    }
}

fn host_addresses() -> io::Result<Vec<SocketAddress>> {
    Ok(collect_host_addresses(interfaces()?.iter().map(
        |interface| (interface.is_up(), interface.index(), interface.addresses()),
    )))
}

fn collect_host_addresses<'a>(
    interfaces: impl IntoIterator<Item = (bool, Option<u32>, &'a [InterfaceAddress])>,
) -> Vec<SocketAddress> {
    let mut keys = Vec::new();
    for (up, index, addresses) in interfaces {
        if !up {
            continue;
        }
        for address in addresses {
            let key = SocketAddress::new(address.address(), 0)
                .with_interface_zone(address.scope_id().or(index).unwrap_or(0));
            if !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_addresses_exclude_down_interfaces() {
        let down = ["192.0.2.1/24".parse::<InterfaceAddress>().unwrap()];
        let up = ["fe80::1/64".parse::<InterfaceAddress>().unwrap()];
        let addresses = collect_host_addresses([
            (false, Some(3), down.as_slice()),
            (true, Some(4), up.as_slice()),
        ]);
        let host: SocketAddress = "[fe80::1%4]:0".parse().unwrap();
        assert_eq!(addresses, [host]);
    }

    #[tokio::test]
    async fn only_a_known_scope_constrains_local_host_membership() {
        let snapshot = Snapshot::start(|| Ok(vec!["[fe80::1%3]:0".parse().unwrap()]));
        assert!(!snapshot.wait("[fe80::1]:443".parse().unwrap()).await);
        assert!(snapshot.wait("[fe80::1%3]:443".parse().unwrap()).await);
        assert!(!snapshot.wait("[fe80::1%4]:443".parse().unwrap()).await);
        assert!(!snapshot.wait("[fe80::2]:443".parse().unwrap()).await);
    }
}
