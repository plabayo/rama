use std::{io::ErrorKind, net::IpAddr, ops::Range};

use rama_core::{
    bytes::{Bytes, BytesMut},
    error::{BoxError, ErrorExt},
    telemetry::tracing,
};
use rama_net::{
    address::{HostWithPort, SocketAddress, ip::IntoCanonicalIpAddr as _},
    socket::SocketOptions,
};

use rama_udp::{UdpSocket, is_datagram_too_large};

#[cfg(feature = "dns")]
use super::MaybeDnsResolver;
use crate::proto::udp::UdpHeader;

#[cfg(feature = "dns")]
use ::{
    rama_core::{error::ErrorContext, extensions::Extensions},
    rama_dns::client::resolver::DnsAddressResolver as _,
    rama_net::mode::DnsResolveIpMode,
};

#[derive(Debug)]
pub(super) struct UdpSocketRelay {
    client_address: SocketAddress,
    pinned_client_address: Option<SocketAddress>,
    unspecified_client_address_policy: UnspecifiedClientUdpAddressPolicy,
    tcp_peer: Option<SocketAddress>,

    north: UdpSocket,
    north_read_size: usize,
    south: UdpSocket,
    south_read_size: usize,

    // Both read buffers keep their full length; the ranges below mark the last payload.
    north_read_buf: Box<[u8]>,
    north_payload: Range<usize>,
    south_read_buf: Box<[u8]>,
    south_payload_len: usize,

    north_write_buf: BytesMut,

    #[cfg(feature = "dns")]
    dns_resolve_mode: DnsResolveIpMode,
    #[cfg(feature = "dns")]
    dns_resolver: MaybeDnsResolver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum UnspecifiedClientUdpAddressPolicy {
    #[default]
    /// Accept the first UDP packet only when it matches the TCP peer IP, if known,
    /// then pin to that packet's full UDP source address.
    ///
    /// IPv4-mapped TCP peers match the embedded IPv4 address.
    /// Without [`SocketInfo`] this degrades to [`Self::PinToFirstPacket`].
    ///
    /// [`SocketInfo`]: rama_net::stream::SocketInfo
    PinToTcpPeerIp,
    /// Accept the first UDP packet from any source, then pin to that packet's full
    /// UDP source address.
    PinToFirstPacket,
    /// Accept UDP packets from any source. Replies are sent to the most recent
    /// accepted source address.
    AnySource,
}

/// How a UDP ASSOCIATE relay treats a client UDP address the request declares.
///
/// An all-zero address is governed by [`UnspecifiedClientUdpAddressPolicy`] instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum DeclaredClientUdpAddressPolicy {
    #[default]
    /// Use the declared address as the client UDP address, whatever the TCP peer is.
    ///
    /// Clients behind NAT can declare an address that differs from their TCP peer
    /// address, at the cost that a client can name a third party as the target of
    /// the datagrams the relay sends back.
    Trust,
    /// Refuse the request unless the declared IP is the TCP peer IP.
    ///
    /// The relay then only sends datagrams back to the host that opened the TCP
    /// connection. IPv4-mapped addresses match their embedded IPv4 address.
    /// The request is refused without [`SocketInfo`].
    ///
    /// [`SocketInfo`]: rama_net::stream::SocketInfo
    RequireTcpPeerIp,
}

impl DeclaredClientUdpAddressPolicy {
    /// Whether a request declaring `declared` over a TCP connection from `tcp_peer_ip` is served.
    pub(super) fn accepts(self, declared: IpAddr, tcp_peer_ip: Option<IpAddr>) -> bool {
        match self {
            Self::Trust => true,
            Self::RequireTcpPeerIp => {
                declared.is_unspecified()
                    || tcp_peer_ip
                        .is_some_and(|peer| peer.to_canonical() == declared.to_canonical())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum UdpRelayState {
    ReadNorth(SocketAddress),
    ReadSouth(SocketAddress),
}

impl UdpSocketRelay {
    pub(super) fn new(
        client_address: SocketAddress,
        north: UdpSocket,
        north_read_buf_size: usize,
        south: UdpSocket,
        south_read_buf_size: usize,
    ) -> Self {
        Self {
            client_address,
            pinned_client_address: None,
            unspecified_client_address_policy: UnspecifiedClientUdpAddressPolicy::default(),
            tcp_peer: None,

            north,
            north_read_size: north_read_buf_size,
            north_read_buf: oversize_detecting_read_buf(north_read_buf_size),
            north_payload: 0..0,
            north_write_buf: BytesMut::new(),

            south,
            south_read_size: south_read_buf_size,
            south_read_buf: oversize_detecting_read_buf(south_read_buf_size),
            south_payload_len: 0,

            #[cfg(feature = "dns")]
            dns_resolve_mode: DnsResolveIpMode::default(),
            #[cfg(feature = "dns")]
            dns_resolver: Default::default(),
        }
    }

    pub(super) fn with_unspecified_client_address_policy(
        mut self,
        policy: UnspecifiedClientUdpAddressPolicy,
        tcp_peer: Option<SocketAddress>,
    ) -> Self {
        self.unspecified_client_address_policy = policy;
        self.tcp_peer = tcp_peer;
        self
    }

    pub(super) fn north_read_buf_slice(&self) -> &[u8] {
        &self.north_read_buf[self.north_payload.clone()]
    }

    pub(super) fn south_read_buf_slice(&self) -> &[u8] {
        &self.south_read_buf[..self.south_payload_len]
    }

    pub(super) async fn recv(&mut self) -> Result<Option<UdpRelayState>, BoxError> {
        self.north_payload = 0..0;
        self.south_payload_len = 0;

        tokio::select! {
            result = self.north.recv_from(&mut self.north_read_buf[..]) => {
                match result {
                    Ok((len, src)) => {
                        tracing::trace!(
                            "north socket: received packet (len = {len}; src = {src})",
                        );

                        if len > self.north_read_size {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "north socket: drop packet larger than the read buffer (len > {}; src = {src})",
                                self.north_read_size,
                            );
                            return Ok(None);
                        }

                        let src = SocketAddress::from(src);
                        if !self.north_source_allowed(src) {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "north socket: drop packet non-client packet (len = {len}; src = {src})",
                            );
                            return Ok(None);
                        }

                        let mut buf = &self.north_read_buf[..len];
                        // RFC 1928 §7 reserves the first two bytes as zero: anything else is
                        // not a datagram of this protocol, and must not pin its source.
                        if !buf.starts_with(&[0, 0]) {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "received north packet with non-zero reserved bytes: drop it",
                            );
                            return Ok(None);
                        }
                        let target_authority = match UdpHeader::read_from(&mut buf).await {
                            Ok(header) => {
                                if header.fragment_number != 0 {
                                    tracing::debug!(
                                        network.peer.address = %self.client_address.ip_addr(),
                                        network.peer.port = %self.client_address.port(),
                                        "received north packet with non-zero fragment number {}: drop it",
                                        header.fragment_number,
                                    );
                                    return Ok(None);
                                }
                                header.destination
                            }
                            Err(err) => {
                                tracing::debug!(
                                    network.peer.address = %self.client_address.ip_addr(),
                                    network.peer.port = %self.client_address.port(),
                                    "received invalid north packet: drop it: err = {err:?}",
                                );
                                return Ok(None);
                            }
                        };

                        let server_address = match self.authority_to_socket_address(target_authority).await {
                            Ok(address) => address,
                            Err(err) => {
                                tracing::debug!(
                                    network.peer.address = %self.client_address.ip_addr(),
                                    network.peer.port = %self.client_address.port(),
                                    "north packet's destination authority failed to (dns) resolve: {err:?}",
                                );
                                return Ok(None);
                            },
                        };

                        let offset = len - buf.len();

                        // Only a datagram the relay forwards selects the client source.
                        self.pin_north_source(src);

                        // the payload follows the header
                        self.north_payload = offset..len;

                        Ok(Some(UdpRelayState::ReadNorth(server_address)))
                    }

                    Err(err) if is_datagram_too_large(&err) => {
                        tracing::debug!(
                            "north socket: drop packet larger than the read buffer (> {})",
                            self.north_read_size,
                        );
                        Ok(None)
                    }

                    Err(err) if is_transient_udp_io_error(&err) => {
                        tracing::debug!("north socket: non-fatal error: retry again: {err:?}");
                        Ok(None)
                    }

                    Err(err) => {
                        Err(err.context("north socket: fatal error"))
                    }
                }
            }

            result = self.south.recv_from(&mut self.south_read_buf[..]) => {
                match result {
                    Ok((len, src)) => {
                        tracing::trace!(
                            "south socket: received packet (len = {len}; src = {src})",
                        );
                        if len > self.south_read_size {
                            tracing::debug!(
                                "south socket: drop packet larger than the read buffer (len > {}; src = {src})",
                                self.south_read_size,
                            );
                            return Ok(None);
                        }
                        self.south_payload_len = len;
                        Ok(Some(UdpRelayState::ReadSouth(src.into())))
                    }

                    Err(err) if is_datagram_too_large(&err) => {
                        tracing::debug!(
                            "south socket: drop packet larger than the read buffer (> {})",
                            self.south_read_size,
                        );
                        Ok(None)
                    }

                    Err(err) if is_transient_udp_io_error(&err) => {
                        tracing::debug!("south socket: non-fatal error: retry again: {err:?}");
                        Ok(None)
                    }

                    Err(err) => {
                        Err(err.context("south socket: fatal error"))
                    }
                }
            }
        }
    }

    #[expect(clippy::needless_pass_by_ref_mut)]
    pub(super) async fn send_to_south(
        &mut self,
        data: Option<Bytes>,
        server_address: SocketAddress,
    ) -> Result<(), BoxError> {
        let payload = if let Some(ref data) = data {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                server.address = %server_address.ip_addr(),
                server.port = %server_address.port(),
                "send packet south: data from input (len = {})",
                data.len()
            );
            // Data sent south stands in for a north datagram, so the north read size caps it.
            if data.len() > self.north_read_size {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    server.address = %server_address.ip_addr(),
                    server.port = %server_address.port(),
                    "drop packet south: length is too large for defined limit (len = {}; max len = {})",
                    data.len(),
                    self.north_read_size,
                );
                return Ok(());
            }
            data.as_ref()
        } else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                server.address = %server_address.ip_addr(),
                server.port = %server_address.port(),
                "send packet south: data from north socket (len = {})",
                self.north_read_buf_slice().len(),
            );
            self.north_read_buf_slice()
        };
        let server_address = SocketOptions::resolve_bound_socket_zone(&self.south, server_address)?;
        let result = self.south.send_to(payload, server_address.into_std()).await;

        match result {
            Ok(len) => {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    server.address = %server_address.ip_addr(),
                    server.port = %server_address.port(),
                    "send packet south: complete (len = {}; write len = {})",
                    self.north_read_buf_slice().len(),
                    len
                );
                Ok(())
            }

            Err(err) => match err.downcast::<std::io::Error>() {
                Ok(err) if is_transient_udp_io_error(&err) => {
                    tracing::debug!(
                        "south socket: write error: packet lost but relay continues: {err:?}"
                    );
                    Ok(())
                }
                Ok(err) => {
                    tracing::debug!(?err, "south socket: fatal I/O write error: {err:?}");
                    Err(err.context("south socket fatal I/O write error"))
                }
                Err(err) => {
                    tracing::debug!("south socket: fatal unknown write error: {err:?}");
                    Err(err.context("south socket fatal unknown write error"))
                }
            },
        }
    }

    pub(super) async fn send_to_north(
        &mut self,
        data: Option<Bytes>,
        server_address: SocketAddress,
    ) -> Result<(), BoxError> {
        let Some(client_address) = self.north_send_address() else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                server.address = %server_address.ip_addr(),
                server.port = %server_address.port(),
                "drop packet north: client UDP address is not known yet",
            );
            return Ok(());
        };

        let header = UdpHeader {
            fragment_number: 0,
            destination: server_address.into(),
        };

        self.north_write_buf.truncate(0);

        if let Some(data) = data {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                server.address = %server_address.ip_addr(),
                server.port = %server_address.port(),
                "send packet north: data from input (len = {})",
                data.len(),
            );

            // Data sent north stands in for a south datagram, so the south read size caps it.
            if data.len() > self.south_read_size {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    server.address = %server_address.ip_addr(),
                    server.port = %server_address.port(),
                    "drop packet north: length is too large for defined limit (len = {}; max len = {})",
                    data.len(),
                    self.south_read_size,
                );
                return Ok(());
            }

            header.write_to_buf(&mut self.north_write_buf)?;
            self.north_write_buf.extend_from_slice(&data);
        } else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                server.address = %server_address.ip_addr(),
                server.port = %server_address.port(),
                "send packet north: data from south socket (len = {})",
                self.south_payload_len,
            );
            header.write_to_buf(&mut self.north_write_buf)?;
            self.north_write_buf
                .extend_from_slice(&self.south_read_buf[..self.south_payload_len]);
        };

        let client_address = SocketOptions::resolve_bound_socket_zone(&self.north, client_address)?;
        match self
            .north
            .send_to(&self.north_write_buf, client_address.into_std())
            .await
        {
            Ok(len) => {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    server.address = %server_address.ip_addr(),
                    server.port = %server_address.port(),
                    "send packet north: complete (len = {}; write len = {})",
                    self.north_write_buf.len(),
                    len,
                );
                Ok(())
            }

            Err(err) => match err.downcast::<std::io::Error>() {
                Ok(err) if is_transient_udp_io_error(&err) => {
                    tracing::debug!(
                        "north socket: write error: packet lost but relay continues: {err:?}"
                    );
                    Ok(())
                }
                Ok(err) => {
                    tracing::debug!("north socket: fatal I/O write error: {err:?}");
                    Err(err.context("north socket fatal I/O write error"))
                }
                Err(err) => {
                    tracing::debug!("north socket: fatal unknown write error: {err:?}");
                    Err(err.context("north socket fatal unknown write error"))
                }
            },
        }
    }
}

impl UdpSocketRelay {
    fn north_source_allowed(&self, source: SocketAddress) -> bool {
        if !self.client_address.ip_addr().is_unspecified() {
            if self.client_address.port() != source.port() {
                return false;
            }
            if self.client_address.ip_addr().to_canonical() != source.ip_addr().to_canonical() {
                return false;
            }
            if !self.client_address.is_scope_dependent() {
                return true;
            }
            // The wire carries no zone: the control connection from that address names the link.
            let zone = self.client_address.interface_zone().or_else(|| {
                self.tcp_peer
                    .filter(|peer| peer.ip_addr() == self.client_address.ip_addr())
                    .and_then(|peer| peer.interface_zone())
            });
            return match zone {
                Some(zone) => source.scope_id() == zone,
                None => self.pinned_client_address.is_none_or(|pin| pin == source),
            };
        }
        let policy = self.unspecified_client_address_policy;
        if policy == UnspecifiedClientUdpAddressPolicy::AnySource {
            return true;
        }
        if policy == UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp
            && let Some(peer) = self.tcp_peer
            && peer.with_port(source.port()).into_canonical_ip_addr()
                != source.into_canonical_ip_addr()
        {
            return false;
        }
        self.pinned_client_address.is_none_or(|pin| pin == source)
    }

    /// Record an allowed `src` as the client source, once its datagram proved valid.
    fn pin_north_source(&mut self, src: SocketAddress) {
        if !self.client_address.ip_addr().is_unspecified() {
            // Replies go to the declared client in the form this socket reported it.
            self.pinned_client_address = Some(src);
            return;
        }
        match self.unspecified_client_address_policy {
            UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp
            | UnspecifiedClientUdpAddressPolicy::PinToFirstPacket => {
                self.pinned_client_address.get_or_insert(src);
            }
            UnspecifiedClientUdpAddressPolicy::AnySource => {
                self.pinned_client_address = Some(src);
            }
        }
    }

    fn north_send_address(&self) -> Option<SocketAddress> {
        self.pinned_client_address.or_else(|| {
            (!self.client_address.ip_addr().is_unspecified()).then_some(self.client_address)
        })
    }
}

/// A read buffer one byte larger than `size`, so a datagram over `size` shows as oversized
/// instead of being cut to fit.
fn oversize_detecting_read_buf(size: usize) -> Box<[u8]> {
    vec![0; size + 1].into_boxed_slice()
}

fn is_transient_udp_io_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionReset
            | ErrorKind::AddrNotAvailable
            | ErrorKind::PermissionDenied
    )
}

impl UdpSocketRelay {
    #[cfg(feature = "dns")]
    pub(super) fn with_dns_resolver(
        mut self,
        extensions: &Extensions,
        resolver: MaybeDnsResolver,
    ) -> Self {
        self.dns_resolver = resolver;
        if let Some(mode) = extensions.get_ref().copied() {
            self.dns_resolve_mode = mode;
        }
        self
    }

    pub(super) async fn authority_to_socket_address(
        &self,
        authority: HostWithPort,
    ) -> Result<SocketAddress, BoxError> {
        let HostWithPort { host, port } = authority;
        match host.try_as_ip() {
            Ok(ip) => Ok(SocketAddress::new(ip, port)),
            Err(err) => Ok(self
                .resolve_domain_host(host, err.into_box_error(), port)
                .await?),
        }
    }

    #[cfg(feature = "dns")]
    async fn resolve_domain_host(
        &self,
        host: rama_net::address::Host,
        source: BoxError,
        port: u16,
    ) -> Result<SocketAddress, BoxError> {
        let _ = source;

        let domain = host
            .try_into_domain()
            .context("host is not resolvable as a domain via SOCKS5 udp relay")?;
        let dns_resolver = self
            .dns_resolver
            .as_ref()
            .context("domain cannot be resolved: no dns resolver defined")?;

        match self.dns_resolve_mode {
            DnsResolveIpMode::SingleIpV4 => Ok((
                dns_resolver
                    .lookup_ipv4_rand(domain)
                    .await
                    .context("no ipv4 addresses found during DNS lookup")?
                    .context("ipv4 dns lookup")?,
                port,
            )
                .into()),
            DnsResolveIpMode::SingleIpV6 => dns_resolver
                .lookup_ipv6_rand(domain)
                .await
                .context("no ipv6 addresses found during DNS lookup")?
                .context("ipv6 dns lookup")
                .map(|addr| addr.into_socket_address(port)),
            DnsResolveIpMode::Dual | DnsResolveIpMode::DualPreferIpV4 => {
                crate::dns::race_resolve_dual(dns_resolver, domain, self.dns_resolve_mode)
                    .await
                    .context("receive resolved ip address")
                    .map(|addr| addr.with_port(port))
            }
        }
    }

    #[cfg(not(feature = "dns"))]
    async fn resolve_domain_host(
        &self,
        host: rama_net::address::Host,
        source: BoxError,
        _: u16,
    ) -> Result<SocketAddress, BoxError> {
        let _ = self;
        let _ = host;
        Err(source.context("domain cannot be resolved: rama-socks5 dns feature is disabled"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_net::address::SocketAddressV6;
    use std::{assert_matches, net::Ipv4Addr, time::Duration};

    // Regression for Bug 2: send_to_north(None) was calling BytesMut::resize() after
    // truncate(0), which filled the buffer with N zeros before appending header+data,
    // producing [zeros][header][data] instead of the correct [header][data].
    #[tokio::test]
    async fn test_send_to_north_none_produces_header_then_data_no_leading_zeros() {
        // client_socket receives north-bound packets
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr: std::net::SocketAddr = client.local_addr().unwrap();
        let client_socket_addr: SocketAddress = client_addr.into();

        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south_addr = south.local_addr().unwrap();

        // server sends raw payload to south socket (simulates south data)
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_socket_addr: SocketAddress = server_addr.into();

        let payload = b"regression bug2 payload";
        server.send_to(payload, south_addr).await.unwrap();

        let mut relay = UdpSocketRelay::new(client_socket_addr, north, 4096, south, 4096);

        // recv() reads south packet and stores raw payload in south_read_buf
        let state = relay.recv().await.unwrap().unwrap();
        assert_matches!(
            state,
            UdpRelayState::ReadSouth(addr) if addr == server_socket_addr,
            "expected ReadSouth from server address",
        );

        // send_to_north(None) should relay [socks5_header][payload] to client, no leading zeros
        relay.send_to_north(None, server_socket_addr).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.recv_from(&mut buf),
        )
        .await
        .expect("timed out waiting for north packet")
        .unwrap();
        let received = &buf[..n];

        let expected_header = UdpHeader {
            fragment_number: 0,
            destination: server_socket_addr.into(),
        };
        let mut expected = BytesMut::new();
        expected_header.write_to_buf(&mut expected).unwrap();
        expected.extend_from_slice(payload);

        assert_eq!(
            received,
            &expected[..],
            "send_to_north(None) must produce exactly [header][data]; \
             got {} bytes, expected {} bytes",
            received.len(),
            expected.len(),
        );
    }

    // Regression for Bug 3: when the client sends 0.0.0.0:0 in the UDP ASSOCIATE
    // request (RFC 1928 §7 allows this when the client doesn't know its address),
    // the relay accepts and pins the first valid UDP source instead of dropping
    // everything or accepting every later source.
    #[tokio::test]
    async fn test_recv_north_unspecified_client_addr_pins_first_source() {
        // client_address = 0.0.0.0:0 — the RFC 1928 §7 all-zeros sentinel
        let client_addr = SocketAddress::default_ipv4(0);

        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096);

        // Any sender (127.0.0.1:OS-assigned) sends a valid SOCKS5 UDP packet to north
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target: SocketAddress = SocketAddress::local_ipv4(9999);
        let header = UdpHeader {
            fragment_number: 0,
            destination: target.into(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(b"data");
        sender.send_to(&packet, north_addr).await.unwrap();

        let state = tokio::time::timeout(std::time::Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap()
            .expect("first packet must not be dropped when client_address is 0.0.0.0:0");

        assert_matches!(
            state,
            UdpRelayState::ReadNorth(_),
            "RFC 1928 §7: the first packet selects the client UDP source when client_address is 0.0.0.0:0",
        );

        let second_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        second_sender.send_to(&packet, north_addr).await.unwrap();
        let state = tokio::time::timeout(std::time::Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap();

        assert!(
            state.is_none(),
            "packets from a different UDP source must be dropped after the first source is pinned"
        );
    }

    #[tokio::test]
    async fn test_recv_north_unspecified_client_addr_any_source_policy() {
        let client_addr = SocketAddress::default_ipv4(0);

        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::AnySource,
                None,
            );

        let target: SocketAddress = SocketAddress::local_ipv4(9999);
        let header = UdpHeader {
            fragment_number: 0,
            destination: target.into(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(b"data");

        for _ in 0..2 {
            let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            sender.send_to(&packet, north_addr).await.unwrap();

            let state = tokio::time::timeout(std::time::Duration::from_millis(500), relay.recv())
                .await
                .expect("timed out")
                .unwrap();

            assert_matches!(
                state,
                Some(UdpRelayState::ReadNorth(_)),
                "AnySource policy must preserve the historical accept-any-source behavior",
            );
        }
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_rejects_other_ip() {
        let client_addr = SocketAddress::default_ipv4(0);
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                Some(([127, 0, 0, 2], 0).into()),
            );

        assert!(!relay.north_source_allowed(SocketAddress::local_ipv4(12345)));
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_accepts_and_pins_matching_ip() {
        let client_addr = SocketAddress::default_ipv4(0);
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                Some(SocketAddress::local_ipv4(0)),
            );

        // First packet from the matching TCP peer IP is accepted and pins the
        // full (ip, port) source.
        assert!(relay.north_source_allowed(SocketAddress::local_ipv4(40000)));
        relay.pin_north_source(SocketAddress::local_ipv4(40000));
        // A later packet from the same IP but a different port is rejected.
        assert!(!relay.north_source_allowed(SocketAddress::local_ipv4(40001)));
        // North-bound replies now target the pinned source.
        assert_eq!(
            relay.north_send_address(),
            Some(SocketAddress::local_ipv4(40000))
        );
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_canonicalizes_v4_mapped() {
        let client_addr = SocketAddress::default_ipv4(0);
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let v4_mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                Some((v4_mapped, 0).into()),
            );

        assert!(relay.north_source_allowed(SocketAddress::local_ipv4(40000)));
    }

    #[tokio::test]
    async fn both_pinning_modes_distinguish_zones_and_allow_flow_changes() {
        let ip = "fe80::2".parse().unwrap();
        let tcp_peer = SocketAddress::from(SocketAddressV6::new(ip, 443, 0, 3));
        let peer = |flow_info, scope_id| {
            SocketAddress::from(SocketAddressV6::new(ip, 5000, flow_info, scope_id))
        };
        for policy in [
            UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
            UnspecifiedClientUdpAddressPolicy::PinToFirstPacket,
        ] {
            let north = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let south = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut relay =
                UdpSocketRelay::new(SocketAddress::default_ipv6(0), north, 4096, south, 4096)
                    .with_unspecified_client_address_policy(policy, Some(tcp_peer));
            if policy == UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp {
                assert!(!relay.north_source_allowed(peer(7, 4)));
            }
            assert!(relay.north_source_allowed(peer(7, 3)));
            relay.pin_north_source(peer(7, 3));
            assert!(!relay.north_source_allowed(peer(8, 0)));
            assert!(relay.north_source_allowed(peer(8, 3)));
            relay.pin_north_source(peer(8, 3));
            assert!(!relay.north_source_allowed(peer(8, 4)));
            assert_eq!(
                relay.north_send_address().unwrap().into_std(),
                peer(7, 3).into_std()
            );
        }
    }

    #[tokio::test]
    async fn a_declared_link_local_client_is_held_to_its_control_link() {
        let ip = "fe80::2".parse().unwrap();
        let source = |scope_id| SocketAddress::from(SocketAddressV6::new(ip, 5000, 0, scope_id));
        let north = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocketRelay::new(source(0), north, 4096, south, 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToFirstPacket,
                Some(SocketAddress::from(SocketAddressV6::new(ip, 443, 0, 3))),
            );
        assert!(!relay.north_source_allowed(source(4)));
        assert!(relay.north_source_allowed(source(3)));
    }

    #[tokio::test]
    async fn test_send_to_north_dropped_when_unspecified_client_not_yet_pinned() {
        let client_addr = SocketAddress::default_ipv4(0);
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay = UdpSocketRelay::new(client_addr, north, 4096, south, 4096);

        // No north packet has pinned the client yet, so the reply target is unknown.
        assert_eq!(relay.north_send_address(), None);
        // Sending north in that state is a silent no-op (dropped), not an error.
        relay
            .send_to_north(
                Some(Bytes::from_static(b"data")),
                SocketAddress::local_ipv4(9999),
            )
            .await
            .unwrap();
        assert_eq!(relay.north_send_address(), None);
    }

    fn north_packet(payload: &[u8]) -> BytesMut {
        let header = UdpHeader {
            fragment_number: 0,
            destination: SocketAddress::local_ipv4(9999).into(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(payload);
        packet
    }

    async fn recv_one(relay: &mut UdpSocketRelay) -> Option<UdpRelayState> {
        tokio::time::timeout(Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap()
    }

    #[tokio::test]
    async fn test_recv_north_invalid_datagram_does_not_pin_its_source() {
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay =
            UdpSocketRelay::new(SocketAddress::default_ipv4(0), north, 4096, south, 4096);

        let mut fragment = north_packet(b"data");
        fragment[2] = 1;
        let mut reserved = north_packet(b"data");
        reserved[1] = 1;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for invalid in [&b"\xff"[..], &fragment[..], &reserved[..]] {
            stranger.send_to(invalid, north_addr).await.unwrap();
            assert!(recv_one(&mut relay).await.is_none());
            assert_eq!(relay.north_send_address(), None);
        }

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&north_packet(b"data"), north_addr)
            .await
            .unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadNorth(_))
        );
        assert_eq!(
            relay.north_send_address(),
            Some(client.local_addr().unwrap().into())
        );

        // The source that only sent invalid datagrams stays locked out once pinned.
        stranger
            .send_to(&north_packet(b"data"), north_addr)
            .await
            .unwrap();
        assert!(recv_one(&mut relay).await.is_none());
    }

    #[tokio::test]
    async fn test_recv_north_declared_mapped_address_matches_its_ipv4_source() {
        let north = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let declared =
            SocketAddress::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), client_addr.port()));
        let mut relay = UdpSocketRelay::new(declared, north, 4096, south, 4096);
        assert_eq!(relay.north_send_address(), Some(declared));

        client
            .send_to(&north_packet(b"data"), north_addr)
            .await
            .unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadNorth(_))
        );
        assert_eq!(relay.north_send_address(), Some(client_addr.into()));
    }

    #[tokio::test]
    async fn test_relay_larger_north_buffer_than_south() {
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south_addr = south.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            north,
            8192,
            south,
            1024,
        );
        let payload = vec![7u8; 4000];

        for _ in 0..2 {
            server.send_to(b"small", south_addr).await.unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadSouth(_))
            );
            client
                .send_to(&north_packet(&payload), north_addr)
                .await
                .unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadNorth(_))
            );
            assert_eq!(relay.north_read_buf_slice().len(), payload.len());
            assert_eq!(relay.north_read_buf_slice(), &payload[..]);
        }
    }

    #[tokio::test]
    async fn test_relay_larger_south_buffer_than_north() {
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south_addr = south.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            north,
            1024,
            south,
            8192,
        );
        let payload = vec![9u8; 4000];

        for _ in 0..2 {
            client
                .send_to(&north_packet(b"small"), north_addr)
                .await
                .unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadNorth(_))
            );
            server.send_to(&payload, south_addr).await.unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadSouth(_))
            );
            assert_eq!(relay.south_read_buf_slice().len(), payload.len());
            assert_eq!(relay.south_read_buf_slice(), &payload[..]);
        }
    }

    #[tokio::test]
    async fn test_relay_drops_datagrams_larger_than_the_read_buffer() {
        let north = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let north_addr = north.local_addr().unwrap();
        let south = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let south_addr = south.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            north,
            1024,
            south,
            1024,
        );

        server.send_to(&[1u8; 1025], south_addr).await.unwrap();
        assert!(recv_one(&mut relay).await.is_none());
        server.send_to(&[1u8; 1024], south_addr).await.unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadSouth(_))
        );

        let oversized = north_packet(&[2u8; 1024]);
        client.send_to(&oversized, north_addr).await.unwrap();
        assert!(recv_one(&mut relay).await.is_none());
        let fits = north_packet(&[2u8; 1014]);
        assert_eq!(fits.len(), 1024);
        client.send_to(&fits, north_addr).await.unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadNorth(_))
        );
    }

    #[test]
    fn test_declared_client_addr_policy_compares_with_tcp_peer_ip() {
        let v4 = IpAddr::from([192, 0, 2, 1]);
        let v4_mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        let other = IpAddr::from([192, 0, 2, 2]);
        let unspecified = IpAddr::from([0, 0, 0, 0]);

        for (declared, tcp_peer_ip, strict_accepts) in [
            (v4, Some(v4), true),
            (v4, Some(v4_mapped), true),
            (v4_mapped, Some(v4), true),
            (v4, Some(other), false),
            (v4, None, false),
            (unspecified, Some(other), true),
            (unspecified, None, true),
        ] {
            assert!(DeclaredClientUdpAddressPolicy::Trust.accepts(declared, tcp_peer_ip));
            assert_eq!(
                DeclaredClientUdpAddressPolicy::RequireTcpPeerIp.accepts(declared, tcp_peer_ip),
                strict_accepts,
                "declared: {declared}, tcp peer: {tcp_peer_ip:?}",
            );
        }
    }
}
