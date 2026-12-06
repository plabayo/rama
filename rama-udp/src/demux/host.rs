use std::{
    io,
    net::IpAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use rama_core::telemetry::tracing;
use rama_net::{
    address::ip::{IntoCanonicalIpAddr, IpScopes},
    socket::local_addresses,
};
use tokio::{sync::Notify, time::Instant};

const TTL: Duration = Duration::from_secs(5);

pub(super) struct HostAddresses {
    source: fn() -> io::Result<Vec<IpAddr>>,
    cached: Option<(Instant, Arc<Snapshot>)>,
}

impl HostAddresses {
    #[inline(always)]
    pub(super) fn new() -> Self {
        Self {
            source: || local_addresses(IpScopes::all()),
            cached: None,
        }
    }

    #[cfg(test)]
    #[inline(always)]
    pub(super) fn with_source(source: fn() -> io::Result<Vec<IpAddr>>) -> Self {
        Self {
            source,
            cached: None,
        }
    }

    pub(super) fn contains(&mut self, ip: IpAddr) -> Result<bool, Arc<Snapshot>> {
        let ip = ip.into_canonical_ip_addr();
        if ip.is_unspecified() || ip.is_loopback() {
            return Ok(true);
        }
        let now = Instant::now();
        let (at, snapshot) = self
            .cached
            .get_or_insert_with(|| (now, Snapshot::start(self.source)));
        if let Some(contains) = snapshot.contains(ip) {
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
    addresses: OnceLock<Option<Vec<IpAddr>>>,
    ready: Notify,
}

impl Snapshot {
    fn start(source: fn() -> io::Result<Vec<IpAddr>>) -> Arc<Self> {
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
    fn contains(&self, ip: IpAddr) -> Option<bool> {
        self.addresses
            .get()
            .map(|addresses| addresses.as_ref().is_none_or(|all| all.contains(&ip)))
    }

    pub(super) async fn wait(&self, ip: IpAddr) -> bool {
        let notified = self.ready.notified();
        let ip = ip.into_canonical_ip_addr();
        if let Some(contains) = self.contains(ip) {
            return contains;
        }
        notified.await;
        self.contains(ip).unwrap_or(true)
    }
}
