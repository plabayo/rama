use super::Standalone;
use rama::{
    error::BoxError,
    net::address::{ProxyProtocolKind, SocketAddress},
    serve::service::roto::startup::{ClientIp, Discard, Echo},
};

/// Check for overlapping TCP and UDP sockets before starting a group of listeners.
#[derive(Default)]
pub(super) struct Binds {
    tcp: Vec<SocketAddress>,
    udp: Vec<SocketAddress>,
}

impl Binds {
    pub(super) fn add(&mut self, addr: SocketAddress, udp: bool) -> Result<(), BoxError> {
        let sockets = if udp { &mut self.udp } else { &mut self.tcp };
        if addr.port() != 0 && sockets.iter().any(|a| addr.overlaps(a)) {
            return Err(format!("overlapping bind {addr}").into());
        }
        sockets.push(addr);
        Ok(())
    }

    /// Register the sockets and report whether this service accepts TCP.
    pub(super) fn service(&mut self, service: &Standalone) -> Result<bool, BoxError> {
        let before = self.tcp.len();
        self.add_service(service)?;
        Ok(self.tcp.len() != before)
    }

    fn add_service(&mut self, service: &Standalone) -> Result<(), BoxError> {
        let (bind, versions, h3, extra) = match service {
            Standalone::Echo(c) => match c.service() {
                Echo::Udp { .. } => return self.add(c.address(), true),
                Echo::Tcp { .. } => return self.add(c.address(), false),
                Echo::Http { bind, .. } => (
                    c.address(),
                    bind.versions(),
                    bind.http3(),
                    bind.alternative(),
                ),
            },
            Standalone::Discard(c) => {
                return self.add(c.address(), matches!(c.service(), Discard::Udp { .. }));
            }
            Standalone::IpService(c) => match c.service() {
                ClientIp::Tcp { .. } => return self.add(c.address(), false),
                ClientIp::Http { bind, .. } => (c.address(), bind.versions(), bind.http3(), None),
            },
            Standalone::Fingerprint(c) => (c.bind(), c.http_version(), c.http3(), None),
            Standalone::HttpTest(c) => (c.bind(), c.http_version(), c.http3(), None),
            Standalone::Files(c) => return self.add(c.address(), false),
            Standalone::Icap(c) => return self.add(c.address(), false),
            Standalone::StunnelEntry(c) => return self.add(c.address(), false),
            Standalone::StunnelExit(c) => return self.add(c.address(), false),
            Standalone::Proxy(c) => {
                for (addr, protocols) in c.resolve_listeners() {
                    self.add(addr, false)?;
                    if protocols.contains(&ProxyProtocolKind::Masque) {
                        self.add(addr, true)?;
                    }
                }
                return Ok(());
            }
        };
        if versions.tcp().is_some() {
            self.add(bind, false)?;
        }
        if versions.http3_explicit() || h3.h3_bind().is_some() {
            self.add(h3.h3_bind().unwrap_or(bind), true)?;
        }
        for addr in [h3.h3_bootstrap_bind(), extra].into_iter().flatten() {
            self.add(addr, false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::serve::service::roto::startup::{DiscardMode, EchoMode};

    #[test]
    fn only_overlapping_nonzero_ports_on_the_same_transport_conflict() {
        let mut binds = Binds::default();
        let bind = SocketAddress::local_ipv4(8082);
        let echo = Standalone::Echo(
            EchoMode::Tcp
                .listener(bind, Default::default(), Default::default(), false, None)
                .unwrap(),
        );
        let discard =
            Standalone::Discard(DiscardMode::Udp.listener(bind, Default::default()).unwrap());
        assert!(binds.service(&echo).unwrap());
        assert!(!binds.service(&discard).unwrap());
        binds.service(&echo).unwrap_err();
        binds.service(&discard).unwrap_err();
        binds
            .add("0.0.0.0:8082".parse().unwrap(), false)
            .unwrap_err();
        for _ in 0..2 {
            binds.add(SocketAddress::local_ipv4(0), false).unwrap();
        }
    }
}
