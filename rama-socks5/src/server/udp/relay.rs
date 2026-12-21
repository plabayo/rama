use std::{io::ErrorKind, net::IpAddr, num::NonZeroUsize, ops::Range};

use rama_core::{
    bytes::{Bytes, BytesMut},
    error::{BoxError, ErrorExt},
    telemetry::tracing,
};
use rama_net::{
    address::{HostWithPort, SocketAddress, ip::IntoCanonicalIpAddr as _},
    socket::SocketOptions,
};

use rama_udp::{DatagramError, SendFailure, UdpSocket, is_datagram_too_large};

use super::egress::{DatagramEgress, ReceivedDatagram};

use crate::proto::udp::{decode_datagram, encode_datagram};

#[derive(Debug)]
pub(super) struct UdpSocketRelay<E> {
    client_address: SocketAddress,
    pinned_client_address: Option<SocketAddress>,
    unspecified_client_address_policy: UnspecifiedClientUdpAddressPolicy,
    tcp_peer: Option<SocketAddress>,

    ingress: UdpSocket,
    ingress_read_size: usize,
    egress: E,
    egress_read_size: usize,

    // Both read buffers keep their full length; the ranges below mark the last payload.
    ingress_read_buf: Box<[u8]>,
    ingress_payload: Range<usize>,
    egress_read_buf: Box<[u8]>,
    egress_payload: Range<usize>,
    egress_group: Option<EgressGroup>,

    ingress_write_buf: BytesMut,
}

/// What is left of a coalesced receive, one datagram at a time.
#[derive(Debug)]
struct EgressGroup {
    destination: HostWithPort,
    segment_size: usize,
    end: usize,
    next: usize,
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
    /// Use the declared address as the client UDP address, whatever the TCP peer is.
    ///
    /// Clients behind NAT can declare an address that differs from their TCP peer
    /// address, at the cost that a client can name a third party as the target of
    /// the datagrams the relay sends back.
    Trust,
    #[default]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UdpRelayState {
    ReadIngress(HostWithPort),
    ReadEgress(HostWithPort),
}

impl<E: DatagramEgress> UdpSocketRelay<E> {
    pub(super) fn new(
        client_address: SocketAddress,
        ingress: UdpSocket,
        ingress_read_buf_size: usize,
        egress: E,
        egress_read_buf_size: usize,
    ) -> Self {
        Self {
            client_address,
            pinned_client_address: None,
            unspecified_client_address_policy: UnspecifiedClientUdpAddressPolicy::default(),
            tcp_peer: None,

            ingress,
            ingress_read_size: ingress_read_buf_size,
            ingress_read_buf: oversize_detecting_read_buf(ingress_read_buf_size),
            ingress_payload: 0..0,
            ingress_write_buf: BytesMut::new(),

            egress,
            egress_read_size: egress_read_buf_size,
            egress_read_buf: oversize_detecting_read_buf(egress_read_buf_size),
            egress_payload: 0..0,
            egress_group: None,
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

    pub(super) fn ingress_read_buf_slice(&self) -> &[u8] {
        &self.ingress_read_buf[self.ingress_payload.clone()]
    }

    pub(super) fn egress_read_buf_slice(&self) -> &[u8] {
        &self.egress_read_buf[self.egress_payload.clone()]
    }

    pub(super) async fn recv(&mut self) -> Result<Option<UdpRelayState>, BoxError> {
        self.ingress_payload = 0..0;
        self.egress_payload = 0..0;

        if let Some(state) = self.take_egress_datagram() {
            return Ok(Some(state));
        }

        tokio::select! {
            result = self.ingress.recv_from(&mut self.ingress_read_buf[..]) => {
                match result {
                    Ok((len, src)) => {
                        tracing::trace!(
                            "ingress socket: received packet (len = {len}; src = {src})",
                        );

                        if len > self.ingress_read_size {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "ingress socket: drop packet larger than the read buffer (len > {}; src = {src})",
                                self.ingress_read_size,
                            );
                            return Ok(None);
                        }

                        let src = SocketAddress::from(src);
                        if !self.ingress_source_allowed(src) {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "ingress socket: drop packet non-client packet (len = {len}; src = {src})",
                            );
                            return Ok(None);
                        }

                        let buf = &self.ingress_read_buf[..len];
                        // RFC 1928 §7 reserves the first two bytes as zero: anything else is
                        // not a datagram of this protocol, and must not pin its source.
                        if !buf.starts_with(&[0, 0]) {
                            tracing::debug!(
                                network.peer.address = %self.client_address.ip_addr(),
                                network.peer.port = %self.client_address.port(),
                                "received ingress packet with non-zero reserved bytes: drop it",
                            );
                            return Ok(None);
                        }
                        let (destination, offset) = match decode_datagram(buf) {
                            Ok(decoded) => decoded,
                            Err(err) => {
                                tracing::debug!(
                                    network.peer.address = %self.client_address.ip_addr(),
                                    network.peer.port = %self.client_address.port(),
                                    "received invalid ingress packet: drop it: err = {err:?}",
                                );
                                return Ok(None);
                            }
                        };

                        // Only a datagram the relay forwards selects the client source.
                        self.pin_ingress_source(src);

                        // the payload follows the header
                        self.ingress_payload = offset..len;

                        Ok(Some(UdpRelayState::ReadIngress(destination)))
                    }

                    Err(err) if is_datagram_too_large(&err) => {
                        tracing::debug!(
                            "ingress socket: drop packet larger than the read buffer (> {})",
                            self.ingress_read_size,
                        );
                        Ok(None)
                    }

                    Err(err) if is_transient_udp_io_error(&err) => {
                        tracing::debug!("ingress socket: non-fatal error: retry again: {err:?}");
                        Ok(None)
                    }

                    Err(err) => {
                        Err(err.context("ingress socket: fatal error"))
                    }
                }
            }

            result = self.egress.recv(&mut self.egress_read_buf[..]) => {
                match result {
                    Ok(ReceivedDatagram { destination, metadata }) => {
                        tracing::trace!(
                            len = metadata.len,
                            %destination,
                            "egress egress: received packet",
                        );
                        if metadata.truncated || metadata.len > self.egress_read_size {
                            tracing::debug!(
                                max_len = self.egress_read_size,
                                %destination,
                                "egress egress: drop packet larger than the read buffer",
                            );
                            return Ok(None);
                        }
                        self.egress_group = Some(EgressGroup {
                            destination,
                            segment_size: metadata
                                .segment_size
                                .map_or(metadata.len, NonZeroUsize::get)
                                .max(1),
                            end: metadata.len,
                            next: 0,
                        });
                        Ok(self.take_egress_datagram())
                    }

                    Err(DatagramError::Io(err)) if is_datagram_too_large(&err) => {
                        tracing::debug!(
                            max_len = self.egress_read_size,
                            "egress egress: drop packet larger than the read buffer",
                        );
                        Ok(None)
                    }

                    Err(DatagramError::Io(err)) if is_transient_udp_io_error(&err) => {
                        tracing::debug!(?err, "egress egress: non-fatal error: retry again");
                        Ok(None)
                    }

                    Err(err @ DatagramError::PayloadTooLarge { .. }) => {
                        tracing::debug!(?err, "egress egress: drop packet");
                        Ok(None)
                    }

                    Err(err) => {
                        Err(err.context("egress egress: fatal error"))
                    }
                }
            }
        }
    }

    fn take_egress_datagram(&mut self) -> Option<UdpRelayState> {
        let group = self.egress_group.as_mut()?;
        let start = group.next;
        let end = (start + group.segment_size).min(group.end);
        // An empty datagram is a datagram: it ends the group after one relay.
        group.next = end.max(start + 1);
        let destination = group.destination.clone();
        let finished = group.next >= group.end;
        self.egress_payload = start..end;
        if finished {
            self.egress_group = None;
        }
        Some(UdpRelayState::ReadEgress(destination))
    }

    pub(super) async fn send_to_egress(
        &mut self,
        data: Option<Bytes>,
        destination: HostWithPort,
    ) -> Result<(), BoxError> {
        let payload = if let Some(data) = &data {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                %destination,
                len = data.len(),
                "send packet egress: data from input",
            );
            // Data sent egress stands in for a ingress datagram, so the ingress read size caps it.
            if data.len() > self.ingress_read_size {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    %destination,
                    len = data.len(),
                    max_len = self.ingress_read_size,
                    "drop packet egress: length is too large for defined limit",
                );
                return Ok(());
            }
            &data[..]
        } else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                %destination,
                len = self.ingress_read_buf_slice().len(),
                "send packet egress: data from ingress socket",
            );
            &self.ingress_read_buf[self.ingress_payload.clone()]
        };
        match self.egress.send(&destination, payload).await {
            Ok(()) => {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    %destination,
                    len = payload.len(),
                    "send packet egress: complete",
                );
                Ok(())
            }

            Err(err) => match err.send_failure() {
                // One datagram or one destination is lost, the association is not.
                SendFailure::Datagram | SendFailure::TooLarge => {
                    tracing::debug!(
                        %destination,
                        ?err,
                        "egress egress: write error: packet lost but relay continues"
                    );
                    Ok(())
                }
                SendFailure::Descriptor | SendFailure::Socket => {
                    tracing::debug!(%destination, ?err, "egress egress: fatal write error");
                    Err(err.context("egress egress fatal write error"))
                }
            },
        }
    }

    pub(super) async fn send_to_ingress(
        &mut self,
        data: Option<Bytes>,
        destination: HostWithPort,
    ) -> Result<(), BoxError> {
        let Some(client_address) = self.ingress_send_address() else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                %destination,
                "drop packet ingress: client UDP address is not known yet",
            );
            return Ok(());
        };

        if let Some(data) = data {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                %destination,
                len = data.len(),
                "send packet ingress: data from input",
            );

            // Data sent ingress stands in for a egress datagram, so the egress read size caps it.
            if data.len() > self.egress_read_size {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    %destination,
                    len = data.len(),
                    max_len = self.egress_read_size,
                    "drop packet ingress: length is too large for defined limit",
                );
                return Ok(());
            }

            encode_datagram(&mut self.ingress_write_buf, destination, &data)?;
        } else {
            tracing::trace!(
                network.peer.address = %self.client_address.ip_addr(),
                network.peer.port = %self.client_address.port(),
                %destination,
                len = self.egress_payload.len(),
                "send packet ingress: data from egress egress",
            );
            let payload = self.egress_payload.clone();
            encode_datagram(
                &mut self.ingress_write_buf,
                destination,
                &self.egress_read_buf[payload],
            )?;
        };

        let client_address =
            SocketOptions::resolve_bound_socket_zone(&self.ingress, client_address)?;
        match self
            .ingress
            .send_to(&self.ingress_write_buf, client_address.into_std())
            .await
        {
            Ok(len) => {
                tracing::trace!(
                    network.peer.address = %self.client_address.ip_addr(),
                    network.peer.port = %self.client_address.port(),
                    "send packet ingress: complete (len = {}; write len = {})",
                    self.ingress_write_buf.len(),
                    len,
                );
                Ok(())
            }

            Err(err) => match err.downcast::<std::io::Error>() {
                Ok(err) if is_transient_udp_io_error(&err) => {
                    tracing::debug!(
                        "ingress socket: write error: packet lost but relay continues: {err:?}"
                    );
                    Ok(())
                }
                Ok(err) => {
                    tracing::debug!("ingress socket: fatal I/O write error: {err:?}");
                    Err(err.context("ingress socket fatal I/O write error"))
                }
                Err(err) => {
                    tracing::debug!("ingress socket: fatal unknown write error: {err:?}");
                    Err(err.context("ingress socket fatal unknown write error"))
                }
            },
        }
    }
}

impl<E> UdpSocketRelay<E> {
    fn ingress_source_allowed(&self, source: SocketAddress) -> bool {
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
    fn pin_ingress_source(&mut self, src: SocketAddress) {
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

    fn ingress_send_address(&self) -> Option<SocketAddress> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::udp::UdpHeader;
    use crate::server::udp::DirectDatagramEgress;
    use crate::server::udp::egress::{ConnectorDatagramEgress, DatagramEgressConfig};
    use crate::server::udp::test_egress::{MemoryEgress, PairConnector, direct_egress};
    use rama_core::extensions::Extensions;
    use rama_net::address::SocketAddressV6;
    use rama_net::{
        address::{Domain, Host},
        stream::Socket as _,
    };
    use rama_udp::{
        DatagramMetadata, DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _,
        SendDatagram, test_utils::MemoryDatagramSocket,
    };

    use std::{assert_matches, net::Ipv4Addr, time::Duration};

    type TestRelay = UdpSocketRelay<DirectDatagramEgress>;

    // Regression for Bug 2: send_to_ingress(None) was calling BytesMut::resize() after
    // truncate(0), which filled the buffer with N zeros before appending header+data,
    // producing [zeros][header][data] instead of the correct [header][data].
    #[tokio::test]
    async fn test_send_to_ingress_none_produces_header_then_data_no_leading_zeros() {
        // client_socket receives ingress-bound packets
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr: std::net::SocketAddr = client.local_addr().unwrap();
        let client_socket_addr: SocketAddress = client_addr.into();

        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr = egress.local_addr().unwrap();

        // server sends raw payload to egress socket (simulates egress data)
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_socket_addr: SocketAddress = server_addr.into();
        let server_destination = HostWithPort::from(server_socket_addr);

        let payload = b"regression bug2 payload";
        server.send_to(payload, egress_addr).await.unwrap();

        let mut relay = UdpSocketRelay::new(
            client_socket_addr,
            ingress,
            4096,
            direct_egress(egress),
            4096,
        );

        let state = relay.recv().await.unwrap().unwrap();
        assert_matches!(
            state,
            UdpRelayState::ReadEgress(ref destination) if *destination == server_destination,
            "expected ReadEgress from server address",
        );

        // send_to_ingress(None) should relay [socks5_header][payload] to client, no leading zeros
        relay
            .send_to_ingress(None, server_destination.clone())
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.recv_from(&mut buf),
        )
        .await
        .expect("timed out waiting for ingress packet")
        .unwrap();
        let received = &buf[..n];

        let expected_header = UdpHeader {
            fragment_number: 0,
            destination: server_destination,
        };
        let mut expected = BytesMut::new();
        expected_header.write_to_buf(&mut expected).unwrap();
        expected.extend_from_slice(payload);

        assert_eq!(
            received,
            &expected[..],
            "send_to_ingress(None) must produce exactly [header][data]; \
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
    async fn test_recv_ingress_unspecified_client_addr_pins_first_source() {
        // client_address = 0.0.0.0:0 — the RFC 1928 §7 all-zeros sentinel
        let client_addr = SocketAddress::default_ipv4(0);

        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay =
            UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096);

        // Any sender (127.0.0.1:OS-assigned) sends a valid SOCKS5 UDP packet to ingress
        let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target: SocketAddress = SocketAddress::local_ipv4(9999);
        let header = UdpHeader {
            fragment_number: 0,
            destination: target.into(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(b"data");
        sender.send_to(&packet, ingress_addr).await.unwrap();

        let state = tokio::time::timeout(std::time::Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap()
            .expect("first packet must not be dropped when client_address is 0.0.0.0:0");

        assert_matches!(
            state,
            UdpRelayState::ReadIngress(_),
            "RFC 1928 §7: the first packet selects the client UDP source when client_address is 0.0.0.0:0",
        );

        let second_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        second_sender.send_to(&packet, ingress_addr).await.unwrap();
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
    async fn test_recv_ingress_unspecified_client_addr_any_source_policy() {
        let client_addr = SocketAddress::default_ipv4(0);

        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay =
            UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096)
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
            sender.send_to(&packet, ingress_addr).await.unwrap();

            let state = tokio::time::timeout(std::time::Duration::from_millis(500), relay.recv())
                .await
                .expect("timed out")
                .unwrap();

            assert_matches!(
                state,
                Some(UdpRelayState::ReadIngress(_)),
                "AnySource policy must preserve the historical accept-any-source behavior",
            );
        }
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_rejects_other_ip() {
        let client_addr = SocketAddress::default_ipv4(0);
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let relay = UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                Some(([127, 0, 0, 2], 0).into()),
            );

        assert!(!relay.ingress_source_allowed(SocketAddress::local_ipv4(12345)));
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_accepts_and_pins_matching_ip() {
        let client_addr = SocketAddress::default_ipv4(0);
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay =
            UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096)
                .with_unspecified_client_address_policy(
                    UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                    Some(SocketAddress::local_ipv4(0)),
                );

        // First packet from the matching TCP peer IP is accepted and pins the
        // full (ip, port) source.
        assert!(relay.ingress_source_allowed(SocketAddress::local_ipv4(40000)));
        relay.pin_ingress_source(SocketAddress::local_ipv4(40000));
        // A later packet from the same IP but a different port is rejected.
        assert!(!relay.ingress_source_allowed(SocketAddress::local_ipv4(40001)));
        // Ingress-bound replies now target the pinned source.
        assert_eq!(
            relay.ingress_send_address(),
            Some(SocketAddress::local_ipv4(40000))
        );
    }

    #[tokio::test]
    async fn test_unspecified_client_addr_tcp_peer_ip_policy_canonicalizes_v4_mapped() {
        let client_addr = SocketAddress::default_ipv4(0);
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // A v4-mapped IPv6 TCP peer (as a dual-stack listener reports an IPv4
        // client) must match the plain IPv4 UDP source.
        let v4_mapped = Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped();
        let relay = UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp,
                Some((v4_mapped, 0).into()),
            );

        assert!(relay.ingress_source_allowed(SocketAddress::local_ipv4(40000)));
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
            let ingress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let egress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut relay = UdpSocketRelay::new(
                SocketAddress::default_ipv6(0),
                ingress,
                4096,
                direct_egress(egress),
                4096,
            )
            .with_unspecified_client_address_policy(policy, Some(tcp_peer));
            if policy == UnspecifiedClientUdpAddressPolicy::PinToTcpPeerIp {
                assert!(!relay.ingress_source_allowed(peer(7, 4)));
            }
            assert!(relay.ingress_source_allowed(peer(7, 3)));
            relay.pin_ingress_source(peer(7, 3));
            assert!(!relay.ingress_source_allowed(peer(8, 0)));
            assert!(relay.ingress_source_allowed(peer(8, 3)));
            relay.pin_ingress_source(peer(8, 3));
            assert!(!relay.ingress_source_allowed(peer(8, 4)));
            assert_eq!(
                relay.ingress_send_address().unwrap().into_std(),
                peer(7, 3).into_std()
            );
        }
    }

    #[tokio::test]
    async fn a_declared_link_local_client_is_held_to_its_control_link() {
        let ip = "fe80::2".parse().unwrap();
        let source = |scope_id| SocketAddress::from(SocketAddressV6::new(ip, 5000, 0, scope_id));
        let ingress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpSocketRelay::new(source(0), ingress, 4096, direct_egress(egress), 4096)
            .with_unspecified_client_address_policy(
                UnspecifiedClientUdpAddressPolicy::PinToFirstPacket,
                Some(SocketAddress::from(SocketAddressV6::new(ip, 443, 0, 3))),
            );
        assert!(!relay.ingress_source_allowed(source(4)));
        assert!(relay.ingress_source_allowed(source(3)));
    }

    #[tokio::test]
    async fn test_send_to_ingress_dropped_when_unspecified_client_not_yet_pinned() {
        let client_addr = SocketAddress::default_ipv4(0);
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay =
            UdpSocketRelay::new(client_addr, ingress, 4096, direct_egress(egress), 4096);

        // No ingress packet has pinned the client yet, so the reply target is unknown.
        assert_eq!(relay.ingress_send_address(), None);
        // Sending ingress in that state is a silent no-op (dropped), not an error.
        relay
            .send_to_ingress(
                Some(Bytes::from_static(b"data")),
                SocketAddress::local_ipv4(9999).into(),
            )
            .await
            .unwrap();
        assert_eq!(relay.ingress_send_address(), None);
    }

    fn ingress_packet(payload: &[u8]) -> BytesMut {
        let header = UdpHeader {
            fragment_number: 0,
            destination: SocketAddress::local_ipv4(9999).into(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(payload);
        packet
    }

    async fn recv_one(relay: &mut TestRelay) -> Option<UdpRelayState> {
        tokio::time::timeout(Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap()
    }

    #[tokio::test]
    async fn test_recv_ingress_invalid_datagram_does_not_pin_its_source() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            SocketAddress::default_ipv4(0),
            ingress,
            4096,
            direct_egress(egress),
            4096,
        );

        let mut fragment = ingress_packet(b"data");
        fragment[2] = 1;
        let mut reserved = ingress_packet(b"data");
        reserved[1] = 1;
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for invalid in [&b"\xff"[..], &fragment[..], &reserved[..]] {
            stranger.send_to(invalid, ingress_addr).await.unwrap();
            assert!(recv_one(&mut relay).await.is_none());
            assert_eq!(relay.ingress_send_address(), None);
        }

        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(&ingress_packet(b"data"), ingress_addr)
            .await
            .unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadIngress(_))
        );
        assert_eq!(
            relay.ingress_send_address(),
            Some(client.local_addr().unwrap().into())
        );

        // The source that only sent invalid datagrams stays locked out once pinned.
        stranger
            .send_to(&ingress_packet(b"data"), ingress_addr)
            .await
            .unwrap();
        assert!(recv_one(&mut relay).await.is_none());
    }

    #[tokio::test]
    async fn test_recv_ingress_declared_mapped_address_matches_its_ipv4_source() {
        let ingress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client.local_addr().unwrap();
        let declared = SocketAddress::new(
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            client_addr.port(),
        );
        let mut relay = UdpSocketRelay::new(declared, ingress, 4096, direct_egress(egress), 4096);
        assert_eq!(relay.ingress_send_address(), Some(declared));

        client
            .send_to(&ingress_packet(b"data"), ingress_addr)
            .await
            .unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadIngress(_))
        );
        assert_eq!(relay.ingress_send_address(), Some(client_addr.into()));
    }

    #[tokio::test]
    async fn test_relay_larger_ingress_buffer_than_egress() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr = egress.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            ingress,
            8192,
            direct_egress(egress),
            1024,
        );
        let payload = vec![7u8; 4000];

        for _ in 0..2 {
            server.send_to(b"small", egress_addr).await.unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadEgress(_))
            );
            client
                .send_to(&ingress_packet(&payload), ingress_addr)
                .await
                .unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadIngress(_))
            );
            assert_eq!(relay.ingress_read_buf_slice().len(), payload.len());
            assert_eq!(relay.ingress_read_buf_slice(), &payload[..]);
        }
    }

    #[tokio::test]
    async fn test_relay_larger_egress_buffer_than_ingress() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr = egress.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            ingress,
            1024,
            direct_egress(egress),
            8192,
        );
        let payload = vec![9u8; 4000];

        for _ in 0..2 {
            client
                .send_to(&ingress_packet(b"small"), ingress_addr)
                .await
                .unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadIngress(_))
            );
            server.send_to(&payload, egress_addr).await.unwrap();
            assert_matches!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadEgress(_))
            );
            assert_eq!(relay.egress_read_buf_slice().len(), payload.len());
            assert_eq!(relay.egress_read_buf_slice(), &payload[..]);
        }
    }

    #[tokio::test]
    async fn test_relay_drops_datagrams_larger_than_the_read_buffer() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr = egress.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            ingress,
            1024,
            direct_egress(egress),
            1024,
        );

        server.send_to(&[1u8; 1025], egress_addr).await.unwrap();
        assert!(recv_one(&mut relay).await.is_none());
        server.send_to(&[1u8; 1024], egress_addr).await.unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadEgress(_))
        );

        let oversized = ingress_packet(&[2u8; 1024]);
        client.send_to(&oversized, ingress_addr).await.unwrap();
        assert!(recv_one(&mut relay).await.is_none());
        let fits = ingress_packet(&[2u8; 1014]);
        assert_eq!(fits.len(), 1024);
        client.send_to(&fits, ingress_addr).await.unwrap();
        assert_matches!(
            recv_one(&mut relay).await,
            Some(UdpRelayState::ReadIngress(_))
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
            assert_eq!(
                DeclaredClientUdpAddressPolicy::default().accepts(declared, tcp_peer_ip),
                strict_accepts,
                "a declared address is only trusted when asked for: {declared}",
            );
        }
    }

    #[tokio::test]
    async fn test_relay_keeps_a_named_destination_for_the_egress_and_the_reply_header() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr: SocketAddress = client.local_addr().unwrap().into();

        let named = HostWithPort {
            host: Host::Name(Domain::from_static("example.com")),
            port: 53,
        };
        let connector = PairConnector::default();
        let mut relay = UdpSocketRelay::new(
            client_addr,
            ingress,
            4096,
            ConnectorDatagramEgress::new(
                connector.clone(),
                Extensions::new(),
                DatagramEgressConfig::default(),
            ),
            4096,
        );

        let header = UdpHeader {
            fragment_number: 0,
            destination: named.clone(),
        };
        let mut packet = BytesMut::new();
        header.write_to_buf(&mut packet).unwrap();
        packet.extend_from_slice(b"query");
        client.send_to(&packet, ingress_addr).await.unwrap();

        let state = recv_connector(&mut relay).await;
        assert_eq!(state, Some(UdpRelayState::ReadIngress(named.clone())));
        relay.send_to_egress(None, named.clone()).await.unwrap();
        assert_eq!(
            connector.targets(),
            vec![named.clone()],
            "the connector is asked for the name, not an address",
        );

        let mut end = connector.end_of(&named);
        let mut buffer = [0; 64];
        let metadata = end.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..metadata.len], b"query");

        end.create_sender()
            .send(SendDatagram::new(end.peer_addr().unwrap(), b"answer"))
            .await
            .unwrap();
        let state = recv_connector(&mut relay).await;
        assert_eq!(state, Some(UdpRelayState::ReadEgress(named.clone())));
        relay.send_to_ingress(None, named.clone()).await.unwrap();

        let (len, _) =
            tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buffer))
                .await
                .expect("timed out")
                .unwrap();
        let mut reply = &buffer[..len];
        let header = UdpHeader::read_from(&mut reply).await.unwrap();
        assert_eq!(
            header.destination, named,
            "the reply names the destination the client asked for",
        );
        assert_eq!(reply, b"answer");
    }

    async fn recv_connector(
        relay: &mut UdpSocketRelay<ConnectorDatagramEgress<PairConnector>>,
    ) -> Option<UdpRelayState> {
        tokio::time::timeout(Duration::from_millis(500), relay.recv())
            .await
            .expect("timed out")
            .unwrap()
    }

    #[tokio::test]
    async fn test_direct_egress_shows_every_destination_the_same_source() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let egress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let egress_addr: SocketAddress = egress.local_addr().unwrap().into();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut relay = UdpSocketRelay::new(
            client.local_addr().unwrap().into(),
            ingress,
            4096,
            direct_egress(egress),
            4096,
        );

        let mut buffer = [0; 64];
        for server in [&first, &second] {
            let destination = HostWithPort::from(SocketAddress::from(server.local_addr().unwrap()));
            let header = UdpHeader {
                fragment_number: 0,
                destination: destination.clone(),
            };
            let mut packet = BytesMut::new();
            header.write_to_buf(&mut packet).unwrap();
            packet.extend_from_slice(b"hello");
            client.send_to(&packet, ingress_addr).await.unwrap();

            assert_eq!(
                recv_one(&mut relay).await,
                Some(UdpRelayState::ReadIngress(destination.clone()))
            );
            relay.send_to_egress(None, destination).await.unwrap();

            let (len, from) =
                tokio::time::timeout(Duration::from_millis(500), server.recv_from(&mut buffer))
                    .await
                    .expect("timed out")
                    .unwrap();
            assert_eq!(&buffer[..len], b"hello");
            assert_eq!(
                SocketAddress::from(from),
                egress_addr,
                "both destinations see the same source port",
            );
        }
    }

    #[tokio::test]
    async fn test_relay_splits_a_coalesced_receive_into_its_datagrams() {
        let ingress = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr: SocketAddress = client.local_addr().unwrap().into();

        let (egress_socket, server) = MemoryDatagramSocket::pair(
            SocketAddress::local_ipv4(40000),
            SocketAddress::local_ipv4(9999),
            NonZeroUsize::new(4).unwrap(),
        );
        let server_destination = HostWithPort::from(SocketAddress::local_ipv4(9999));
        let mut metadata = DatagramMetadata::empty();
        metadata.peer = SocketAddress::local_ipv4(9999);
        metadata.local = SocketAddress::local_ipv4(40000);
        metadata.segment_size = NonZeroUsize::new(2);
        egress_socket
            .inject_received(b"aabbc".to_vec(), metadata)
            .unwrap();

        let mut relay = UdpSocketRelay::new(
            client_addr,
            ingress,
            4096,
            MemoryEgress::new(egress_socket),
            4096,
        );

        let mut buf = vec![0u8; 4096];
        for expected in [&b"aa"[..], &b"bb"[..], &b"c"[..]] {
            let state = tokio::time::timeout(Duration::from_millis(500), relay.recv())
                .await
                .expect("timed out")
                .unwrap();
            assert_matches!(
                state,
                Some(UdpRelayState::ReadEgress(ref destination)) if *destination == server_destination,
            );
            assert_eq!(relay.egress_read_buf_slice(), expected);
            relay
                .send_to_ingress(None, server_destination.clone())
                .await
                .unwrap();
            let (n, _) =
                tokio::time::timeout(Duration::from_millis(500), client.recv_from(&mut buf))
                    .await
                    .expect("timed out")
                    .unwrap();
            assert!(buf[..n].ends_with(expected));
        }
        drop(server);
    }
}
