//! Preserve the original client address when proxying UDP on a private hop.
//!
//! The [PROXY v2 specification](https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt)
//! defines DGRAM addresses for IPv4 (0x12) and IPv6 (0x22).
//!
//! # When to send a header
//!
//! - TCP writes one header when a connection opens, before the first byte
//!   of the application stream.
//! - UDP writes one header on **every forwarded datagram** on the private
//!   hop. This includes retransmissions, handshake packets and later data.
//!   The first datagram may arrive late or never arrive. A single socket can
//!   also carry datagrams from many clients in any order.
//! - A QUIC datagram can contain multiple QUIC packets. They share a single
//!   outer PROXY header. The public client never sees that header.
//!
//! The application chooses a reply mode once when wrapping the socket.
//! The table below describes the per-datagram cost of that choice.
//!
//! | Direction | Plain | Paired |
//! | --- | --- | --- |
//! | Edge to backend | One header | One header |
//! | Backend to edge | No header | One reversed header |
//!
//! Sending metadata just once over UDP would require separate reliable
//! registration and a way to identify each later datagram's association.
//!
//! # Choosing a reply format
//!
//! [ReplyMode::Plain] sends the original application bytes to the edge. Use it
//! when the edge can identify the client by other means, such as a dedicated
//! upstream socket per client or an application transaction identifier.
//! [ReplyMode::Paired] is opt-in for a shared upstream socket carrying opaque
//! traffic. Configure the same convention on the edge. There is no negotiation.
//!
//! # Paired forwarding
//!
//! A TCP stream needs a header once. Here each datagram must stand alone, even
//! after loss, reordering or a client port change. The edge sends one header
//! per datagram using [encode_proxy_v2_datagram]. [ProxyDatagramSocket] checks
//! the immediate peer and public destination, then presents only the payload
//! and original addresses to the application, such as a QUIC endpoint.
//!
//! | Private hop | Header source | Header destination |
//! | --- | --- | --- |
//! | Edge to backend | Client | Public listener |
//! | Backend to edge | Public listener | Client |
//!
//! **The second row is a Rama convention.** The PROXY specification does not
//! require a response header. Both ends must agree on this profile. Returning
//! the client address lets the edge demultiplex replies on one private socket
//! without allocating a socket per client. The backend always sends to the
//! configured edge. At the edge, check the sending backend before calling
//! [decode_proxy_v2_datagram] and check the public address before forwarding.
//! Restrict both sockets to trusted peers. Headers provide no authentication.
//!
//! Only PROXY commands with IPv4 or IPv6 addresses and no TLVs are accepted.
//! Each header costs 28 bytes for IPv4 or 52 for IPv6. On a 1500-byte IPv6 path, subtracting 40
//! bytes for IP, 8 for UDP and 52 for PROXY leaves 1400 bytes. Configure the
//! endpoint and path accordingly. Disable GRO once when creating the private
//! socket so each receive contains one envelope. The adapter
//! receives one datagram per poll and advertises neither GSO nor ECN forwarding.

use crate::protocol::v2::{Addresses, Command, Header, PROTOCOL_PREFIX, Protocol};
use rama_core::Layer;
use rama_net::{address::SocketAddress, stream::Socket};
use rama_udp::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram, proxy::DatagramRouter,
};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    task::{Context, Poll, ready},
};

/// Largest encapsulated UDP payload on a 1500-byte IPv6 path.
pub const MAX_PROXY_V2_DATAGRAM_SIZE: usize = 1452;

/// Budget for either family including the larger IPv6 envelope.
pub const MAX_INNER_UDP_PAYLOAD: usize = MAX_PROXY_V2_DATAGRAM_SIZE - 52;

/// Write a fixed, TLV-free envelope without allocating.
pub fn encode_proxy_v2_datagram<'a>(
    out: &'a mut [u8; MAX_PROXY_V2_DATAGRAM_SIZE],
    src: SocketAddr,
    dst: SocketAddr,
    data: &[u8],
) -> Result<&'a [u8], DatagramError> {
    if data.len() > MAX_INNER_UDP_PAYLOAD {
        return Err(DatagramError::PayloadTooLarge {
            len: data.len(),
            max: MAX_INNER_UDP_PAYLOAD,
        });
    }
    out[..12].copy_from_slice(PROTOCOL_PREFIX);
    let pos = match (src, dst) {
        (SocketAddr::V4(a), SocketAddr::V4(b)) => {
            out[12..16].copy_from_slice(&[0x21, 0x12, 0, 12]);
            out[16..20].copy_from_slice(&a.ip().octets());
            out[20..24].copy_from_slice(&b.ip().octets());
            24
        }
        (SocketAddr::V6(a), SocketAddr::V6(b)) => {
            out[12..16].copy_from_slice(&[0x21, 0x22, 0, 36]);
            out[16..32].copy_from_slice(&a.ip().octets());
            out[32..48].copy_from_slice(&b.ip().octets());
            48
        }
        _ => return Err(io::Error::from(io::ErrorKind::InvalidInput).into()),
    };
    out[pos..pos + 2].copy_from_slice(&src.port().to_be_bytes());
    out[pos + 2..pos + 4].copy_from_slice(&dst.port().to_be_bytes());
    let end = pos + 4 + data.len();
    out[pos + 4..end].copy_from_slice(data);
    Ok(&out[..end])
}

/// Decode a TLV-free PROXY v2 DGRAM after verifying the immediate peer.
pub fn decode_proxy_v2_datagram(frame: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let h = Header::try_from(frame).ok()?;
    if h.command != Command::Proxy || h.protocol != Protocol::Datagram || !h.tlv_bytes().is_empty()
    {
        return None;
    }
    let data = &frame[h.len()..];
    if data.len() > MAX_INNER_UDP_PAYLOAD {
        return None;
    }
    match h.addresses {
        Addresses::IPv4(a) => Some((
            SocketAddr::new(a.source_address.into(), a.source_port),
            SocketAddr::new(a.destination_address.into(), a.destination_port),
            data,
        )),
        Addresses::IPv6(a) => Some((
            SocketAddr::new(a.source_address.into(), a.source_port),
            SocketAddr::new(a.destination_address.into(), a.destination_port),
            data,
        )),
        _ => None,
    }
}

/// Wrap a [DatagramRouter] for a private hop using [ReplyMode::Paired].
/// Apply once per relay. The inner policy selects the destination and
/// authorizes reply peers. This layer supplies the return route from the
/// envelope, replacing the inner return path. Use plain, unsegmented sends.
#[derive(Debug, Clone, Copy, Default)]
pub struct PairedProxyV2Layer;

impl<R: DatagramRouter> Layer<R> for PairedProxyV2Layer {
    type Service = PairedProxyV2Router<R>;

    fn layer(&self, inner: R) -> Self::Service {
        PairedProxyV2Router {
            inner,
            scratch: Box::new([0; MAX_PROXY_V2_DATAGRAM_SIZE]),
        }
    }
}

/// Ingress counterpart to [ProxyDatagramSocket] in [ReplyMode::Paired].
/// Construct with [PairedProxyV2Layer]. The relay checks the immediate
/// peer with [DatagramRouter::accepts_reply] before decoding the envelope.
#[derive(Debug)]
pub struct PairedProxyV2Router<R> {
    inner: R,
    scratch: Box<[u8; MAX_PROXY_V2_DATAGRAM_SIZE]>,
}

impl<S> PairedProxyV2Router<S> {
    rama_utils::macros::define_inner_service_accessors!();

    /// Update the routing policy between forwarding runs.
    #[inline(always)]
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<R: DatagramRouter> DatagramRouter for PairedProxyV2Router<R> {
    #[inline(always)]
    fn max_ingress_payload(&self, meta: &DatagramMetadata) -> usize {
        self.inner
            .max_ingress_payload(meta)
            .min(MAX_INNER_UDP_PAYLOAD)
    }

    #[inline(always)]
    fn max_egress_payload(&self, _: &DatagramMetadata) -> usize {
        MAX_PROXY_V2_DATAGRAM_SIZE
    }

    fn to_egress<'a>(
        &'a mut self,
        client: SocketAddress,
        listener: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        if payload.len() > MAX_INNER_UDP_PAYLOAD {
            return None;
        }
        let packet = self.inner.to_egress(client, listener, payload)?;
        if !packet.options().is_empty() {
            return None;
        }
        let frame = encode_proxy_v2_datagram(
            &mut self.scratch,
            client.into_std(),
            listener.into_std(),
            packet.payload(),
        )
        .ok()?;
        Some(SendDatagram::new(packet.destination(), frame))
    }

    #[inline(always)]
    fn accepts_reply(&self, peer: SocketAddress) -> bool {
        self.inner.accepts_reply(peer)
    }

    fn to_ingress<'a>(
        &'a mut self,
        _: SocketAddress,
        listener: SocketAddress,
        frame: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        let (source, client, payload) = decode_proxy_v2_datagram(frame)?;
        (listener == source).then(|| SendDatagram::new(client, payload))
    }
}

/// How a [ProxyDatagramSocket] sends responses to its configured edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyMode {
    /// Return the unmodified payload. The edge already knows the return route.
    Plain,
    /// Prepend a PROXY v2 header from the public listener to the client.
    Paired,
}

/// A private backend socket presenting the public listener to the endpoint.
/// Configure the underlying socket without receive coalescing.
#[derive(Debug)]
pub struct ProxyDatagramSocket<S> {
    inner: S,
    edge: SocketAddress,
    public: SocketAddress,
    replies: ReplyMode,
    scratch: Box<[u8; MAX_PROXY_V2_DATAGRAM_SIZE]>,
}

impl<S> ProxyDatagramSocket<S> {
    pub fn new(inner: S, edge: SocketAddress, public: SocketAddress, replies: ReplyMode) -> Self {
        Self {
            inner,
            edge,
            public,
            replies,
            scratch: Box::new([0; MAX_PROXY_V2_DATAGRAM_SIZE]),
        }
    }
}

impl<S: DatagramSocket> Socket for ProxyDatagramSocket<S> {
    fn local_addr(&self) -> io::Result<SocketAddress> {
        Ok(self.public)
    }

    fn peer_addr(&self) -> io::Result<SocketAddress> {
        Err(io::ErrorKind::NotConnected.into())
    }
}

fn caps() -> DatagramCapabilities {
    let mut c = DatagramCapabilities::portable();
    c.max_payload_ipv4 = MAX_INNER_UDP_PAYLOAD;
    c.max_payload_ipv6 = MAX_INNER_UDP_PAYLOAD;
    c
}

impl<S: DatagramSocket> DatagramSocket for ProxyDatagramSocket<S> {
    type Sender = ProxyDatagramSocket<S::Sender>;

    fn create_sender(&self) -> Self::Sender {
        ProxyDatagramSocket::new(
            self.inner.create_sender(),
            self.edge,
            self.public,
            self.replies,
        )
    }

    fn capabilities(&self) -> DatagramCapabilities {
        caps()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        if buffers.len() != meta.len() {
            return Poll::Ready(Err(DatagramError::ReceiveSlotMismatch {
                buffers: buffers.len(),
                metadata: meta.len(),
            }));
        }
        if buffers.is_empty() {
            return Poll::Ready(Err(DatagramError::EmptyReceiveBatch));
        }
        for _ in 0..32 {
            let mut m = [DatagramMetadata::empty()];
            ready!(self.inner.poll_recv(
                cx,
                &mut [IoSliceMut::new(&mut self.scratch[..])],
                &mut m
            ))?;
            let m = m[0];
            if m.peer != self.edge || m.truncated || m.segment_size.is_some() {
                continue;
            }
            let Some((src, dst, data)) = decode_proxy_v2_datagram(&self.scratch[..m.len]) else {
                continue;
            };
            if dst != self.public.into_std() {
                continue;
            }
            let n = data.len().min(buffers[0].len());
            buffers[0][..n].copy_from_slice(&data[..n]);
            let mut item = DatagramMetadata::empty();
            item.peer = src.into();
            item.local = self.public;
            item.len = n;
            item.original_len = data.len();
            item.truncated = n < data.len();
            meta[0] = item;
            return Poll::Ready(Ok(1));
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<S: DatagramSender> DatagramSender for ProxyDatagramSocket<S> {
    fn capabilities(&self) -> DatagramCapabilities {
        caps()
    }

    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        d: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        d.validate(caps())?;
        let data = match self.replies {
            ReplyMode::Plain => d.payload(),
            ReplyMode::Paired => encode_proxy_v2_datagram(
                &mut self.scratch,
                self.public.into_std(),
                d.destination().into_std(),
                d.payload(),
            )?,
        };
        self.inner
            .poll_send(cx, &SendDatagram::new(self.edge, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paired_ingress_requires_the_exact_public_listener() {
        struct Route(SocketAddress, usize);

        impl DatagramRouter for Route {
            #[inline(always)]
            fn max_ingress_payload(&self, _: &DatagramMetadata) -> usize {
                self.1
            }

            #[inline(always)]
            fn max_egress_payload(&self, _: &DatagramMetadata) -> usize {
                MAX_PROXY_V2_DATAGRAM_SIZE
            }

            fn to_ingress<'a>(
                &'a mut self,
                _: SocketAddress,
                _: SocketAddress,
                _: &'a [u8],
            ) -> Option<SendDatagram<'a>> {
                panic!("paired framing supplies the return route")
            }

            fn to_egress<'a>(
                &'a mut self,
                _: SocketAddress,
                _: SocketAddress,
                payload: &'a [u8],
            ) -> Option<SendDatagram<'a>> {
                Some(SendDatagram::new(self.0, payload))
            }

            fn accepts_reply(&self, peer: SocketAddress) -> bool {
                peer == self.0
            }
        }

        let public = SocketAddress::local_ipv4(443);
        let backend = SocketAddress::local_ipv4(444);
        let client = SocketAddress::local_ipv4(1234);
        let mut router = PairedProxyV2Layer.into_layer(Route(backend, usize::MAX));
        let mut meta = DatagramMetadata::empty();
        meta.peer = client;
        assert_eq!(router.max_ingress_payload(&meta), MAX_INNER_UDP_PAYLOAD);
        router.get_mut().1 = 1200;
        assert_eq!(router.max_ingress_payload(&meta), 1200);
        meta.peer = backend;
        assert_eq!(router.max_egress_payload(&meta), MAX_PROXY_V2_DATAGRAM_SIZE);
        assert!(router.accepts_reply(backend));
        assert!(!router.accepts_reply(client));
        let request = router.to_egress(client, public, b"hello").unwrap();
        assert_eq!(request.destination(), backend);
        assert_eq!(
            decode_proxy_v2_datagram(request.payload()),
            Some((client.into_std(), public.into_std(), b"hello".as_slice()))
        );
        let mut scratch = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
        let reply =
            encode_proxy_v2_datagram(&mut scratch, public.into_std(), client.into_std(), b"reply")
                .unwrap();
        let packet = router.to_ingress(backend, public, reply).unwrap();
        assert_eq!(packet.destination(), client);
        assert_eq!(packet.payload(), b"reply");
        assert!(router.to_ingress(backend, backend, reply).is_none());
        assert!(router.to_ingress(backend, public, &reply[..12]).is_none());
    }

    #[test]
    fn wire() {
        let a = "127.0.0.1:80".parse().unwrap();
        let b = "192.168.1.1:443".parse().unwrap();
        let mut buf = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
        let fixture =
            b"\r\n\r\n\0\r\nQUIT\n\x21\x12\0\x0c\x7f\0\0\x01\xc0\xa8\x01\x01\0\x50\x01\xbb";
        assert_eq!(
            encode_proxy_v2_datagram(&mut buf, a, b, b"").unwrap(),
            fixture
        );
        assert_eq!(decode_proxy_v2_datagram(fixture), Some((a, b, &[][..])));
        for n in 0..fixture.len() {
            assert!(decode_proxy_v2_datagram(&fixture[..n]).is_none());
        }
        buf[13] = 0x11;
        assert!(decode_proxy_v2_datagram(&buf[..28]).is_none());
        let v6 = "[::1]:80".parse().unwrap();
        encode_proxy_v2_datagram(&mut buf, a, v6, b"").unwrap_err();
        let data = [1; MAX_INNER_UDP_PAYLOAD];
        assert_eq!(
            decode_proxy_v2_datagram(encode_proxy_v2_datagram(&mut buf, v6, v6, &data).unwrap()),
            Some((v6, v6, &data[..]))
        );
        encode_proxy_v2_datagram(&mut buf, v6, v6, &[0; MAX_INNER_UDP_PAYLOAD + 1]).unwrap_err();
    }

    #[tokio::test]
    async fn plain_replies_only_send_application_bytes_to_the_edge() {
        use rama_udp::{DatagramSenderExt as _, DatagramSocketExt as _, UdpSocketConfig};
        use tokio::net::UdpSocket;

        let local = SocketAddress::local_ipv4(0).into_std();
        let edge = UdpSocket::bind(local).await.unwrap();
        let private = UdpSocket::bind(local).await.unwrap();
        let addr = private.local_addr().unwrap();
        let public = SocketAddress::local_ipv4(443);
        let client = SocketAddress::local_ipv4(1234);
        let mut backend = ProxyDatagramSocket::new(
            UdpSocketConfig::new()
                .with_receive_gro(false)
                .wrap_tokio(private)
                .unwrap(),
            edge.local_addr().unwrap().into(),
            public,
            ReplyMode::Plain,
        );
        let mut buf = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
        let query =
            encode_proxy_v2_datagram(&mut buf, client.into_std(), public.into_std(), b"query")
                .unwrap();
        edge.send_to(query, addr).await.unwrap();
        let request = backend.recv(&mut buf).await.unwrap();
        assert_eq!(request.peer, client);
        assert_eq!(&buf[..request.len], b"query");
        let mut sender = backend.create_sender();
        sender
            .send_batch(&[SendDatagram::new(client.into_std(), b"answer")])
            .await
            .unwrap();
        let (n, peer) = edge.recv_from(&mut buf).await.unwrap();
        assert_eq!(peer, addr);
        assert_eq!(&buf[..n], b"answer");
    }

    #[tokio::test]
    async fn paired_return_path() {
        use rama_udp::{DatagramSenderExt as _, DatagramSocketExt as _, UdpSocketConfig};
        use tokio::net::UdpSocket;
        let edge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let private = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = private.local_addr().unwrap();
        let public = "[::1]:443".parse::<SocketAddr>().unwrap();
        let mut backend = ProxyDatagramSocket::new(
            UdpSocketConfig::new()
                .with_receive_gro(false)
                .wrap_tokio(private)
                .unwrap(),
            edge.local_addr().unwrap().into(),
            public.into(),
            ReplyMode::Paired,
        );
        let clients = ["[::1]:55".parse().unwrap(), "[::2]:55".parse().unwrap()];
        let mut scratch = [0; MAX_PROXY_V2_DATAGRAM_SIZE];
        let foreign = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        foreign
            .send_to(
                encode_proxy_v2_datagram(&mut scratch, clients[0], public, b"bad").unwrap(),
                addr,
            )
            .await
            .unwrap();
        for (i, client) in clients.iter().enumerate() {
            edge.send_to(
                encode_proxy_v2_datagram(&mut scratch, *client, public, &[i as u8]).unwrap(),
                addr,
            )
            .await
            .unwrap();
        }
        for (i, client) in clients.iter().enumerate() {
            let item = backend.recv(&mut scratch).await.unwrap();
            assert_eq!(
                (
                    item.peer.into_std(),
                    item.local.into_std(),
                    item.len,
                    scratch[0]
                ),
                (*client, public, 1, i as u8)
            );
        }
        let mut sender = backend.create_sender();
        assert_eq!(
            sender
                .send_batch(&[
                    SendDatagram::new(clients[1], b"two"),
                    SendDatagram::new(clients[0], b"")
                ])
                .await
                .unwrap(),
            2
        );
        for (client, data) in [(clients[1], &b"two"[..]), (clients[0], b"")] {
            let (n, peer) = edge.recv_from(&mut scratch).await.unwrap();
            assert_eq!(peer, addr);
            assert_eq!(
                decode_proxy_v2_datagram(&scratch[..n]),
                Some((public, client, data))
            );
        }
    }
}
