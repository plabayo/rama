use super::*;
use crate::budget::{DatagramRate, PrincipalBudget};
use rama_core::extensions::Extensions;
use rama_core::{ServiceInput, futures::poll, graceful::Cause};
use rama_http::{
    datagram::{DatagramTransport, NativeDatagramChannel, NativeRecvError, NativeSendReady},
    proto::capsule::CapsuleType,
};
use rama_net::address::SocketAddressV6;
use rama_net::client::pool::{ConnectionReuse, ConnectionReusePolicy, ReuseKey};
use rama_udp::{DatagramSenderExt as _, DatagramSocketExt as _};
use rama_utils::rate::Rate;
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{DuplexStream, ReadBuf},
    time::Instant,
};

type Io = ServiceInput<DuplexStream>;

const LOCAL: SocketAddress = SocketAddress::local_ipv4(4433);
const PEER: SocketAddress = SocketAddress::local_ipv4(443);

/// A socket on one end of an in-memory capsule carrier and a raw session on the other.
fn pair(config: ConnectUdpSocketConfig) -> (ConnectUdpSocket<Io>, HttpDatagramSession<Io>) {
    let (a, b) = tokio::io::duplex(kib(256));
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        config,
    );
    let peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    (socket, peer)
}

fn kib(n: usize) -> usize {
    n * 1024
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, rama_core::extensions::Extension)]
#[extension(scope(connection))]
struct CarrierAlpn(u8);

#[derive(Debug, Clone, Copy, PartialEq, Eq, rama_core::extensions::Extension)]
struct FlowTag(u32);

#[derive(Debug)]
struct AlwaysReusable;

impl ConnectionReusePolicy for AlwaysReusable {
    fn classifier(&self) -> ReuseKey {
        ReuseKey::of::<Self>()
    }

    fn connection_key(&self) -> Option<ReuseKey> {
        Some(ReuseKey::of::<Self>())
    }

    fn request_key(&self, _input: &Extensions) -> Option<ReuseKey> {
        Some(ReuseKey::of::<Self>())
    }
}

#[tokio::test]
async fn the_tunnel_is_nested_on_its_carrier() {
    let (a, _b) = tokio::io::duplex(kib(1));
    let carrier = ServiceInput::new(a);
    carrier.extensions().insert(CarrierAlpn(2));
    carrier.extensions().insert(FlowTag(7));
    carrier
        .extensions()
        .insert(ConnectionReuse::new(AlwaysReusable));

    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(carrier, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );

    assert_eq!(socket.extensions().get_ref::<FlowTag>(), Some(&FlowTag(7)));
    assert_eq!(socket.extensions().get_ref::<CarrierAlpn>(), None);
    let reuse = socket
        .extensions()
        .get_ref::<ConnectionReuse>()
        .expect("the default transfer carries the carrier's reuse requirements");
    assert!(!reuse.is_complete());
}

fn context0(payload: &[u8]) -> Bytes {
    let mut encoded = vec![0x00];
    encoded.extend_from_slice(payload);
    Bytes::from(encoded)
}

async fn recv(
    socket: &mut ConnectUdpSocket<Io>,
) -> Result<(Vec<u8>, DatagramMetadata), DatagramError> {
    let mut buffer = [0u8; 2048];
    let metadata = socket.recv(&mut buffer).await?;
    Ok((buffer[..metadata.len].to_vec(), metadata))
}

#[tokio::test]
async fn standalone_client_routes_by_association_and_keeps_hostname_metadata() {
    use crate::connect_udp::ConnectUdpTarget;
    use rama_net::stream::SocketInfo;
    use rama_udp::{ConnectedDatagramSender as _, ConnectedDatagrams as _};

    for (name, address) in [
        ("one.example", None),
        ("two.example", None),
        ("127.0.0.1", Some(PEER)),
        ("::ffff:127.0.0.1", Some(PEER)),
        (
            "2001:db8::1",
            Some(SocketAddress::from(SocketAddressV6::new(
                "2001:db8::1".parse().unwrap(),
                443,
                0,
                0,
            ))),
        ),
    ] {
        let target = ConnectUdpTarget::from_template_values(name, "443").unwrap();
        let (a, b) = tokio::io::duplex(128);
        let mut tunnel = ConnectUdpSocket::from_client_session(
            &Scope::new(),
            HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
            target.clone(),
            ConnectUdpSocketConfig::default(),
        );
        let mut proxy = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());

        assert_eq!(
            tunnel.extensions().self_get_ref::<ConnectUdpTarget>(),
            Some(&target)
        );
        assert!(tunnel.extensions().self_get_ref::<SocketInfo>().is_none());
        assert_eq!(
            tunnel.local_addr().unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        match address {
            Some(address) => assert!(tunnel.peer_addr().unwrap().eq_exact(&address)),
            None => assert_eq!(
                tunnel.peer_addr().unwrap_err().kind(),
                io::ErrorKind::AddrNotAvailable
            ),
        }
        let mut sender = tunnel.create_sender();
        let err = sender
            .send(SendDatagram::new(PEER, b"addressed"))
            .await
            .unwrap_err();
        assert!(matches!(err, DatagramError::Io(e) if e.kind() == io::ErrorKind::AddrNotAvailable));
        tunnel
            .payload_sender()
            .send_payload(name.as_bytes())
            .await
            .unwrap();
        let Some(SessionEvent::Datagram { payload, .. }) = proxy.recv().await.unwrap() else {
            panic!("expected UDP")
        };
        assert_eq!(payload, context0(name.as_bytes()));
        proxy.send_datagram(context0(b"")).await.unwrap();
        let err = tunnel.recv(&mut [0; 8]).await.unwrap_err();
        assert!(matches!(err, DatagramError::Io(e) if e.kind() == io::ErrorKind::AddrNotAvailable));
        assert!(tunnel.recv_payload().await.unwrap().is_empty());
    }
}

#[tokio::test(start_paused = true)]
async fn discard_drains_empty_and_nonempty_datagrams_from_a_dns_tunnel() {
    let target =
        crate::connect_udp::ConnectUdpTarget::from_template_values("origin.example", "443")
            .unwrap();
    let (a, b) = tokio::io::duplex(128);
    let mut tunnel = ConnectUdpSocket::from_client_session(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        target,
        ConnectUdpSocketConfig::default(),
    );
    let mut proxy = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    assert!(
        poll!(std::future::poll_fn(
            |cx| tunnel.poll_discard(cx, NonZeroUsize::MIN)
        ))
        .is_pending()
    );
    for bytes in [b"".as_slice(), b"payload"] {
        proxy.send_datagram(context0(bytes)).await.unwrap();
    }
    let count = rama_udp::proxy::drain_until_idle(
        tunnel,
        Duration::from_secs(1),
        &rama_core::graceful::WeakScope::detached(),
    )
    .await
    .unwrap();
    assert_eq!(count, 2);
}

#[tokio::test]
async fn handing_a_prefixed_tunnel_to_a_connector_preserves_its_complete_messages() {
    use rama_udp::{
        ConnectedDatagrams as _, DatagramTransport, PrefixedDatagramSocket, RetainedDatagram,
    };
    use std::num::NonZeroUsize;

    let (tunnel, mut peer) = pair(Default::default());
    let retained = |payload: &'static [u8], segment_size: Option<usize>, truncated| {
        let mut metadata = DatagramMetadata::empty();
        metadata.len = payload.len();
        metadata.original_len = payload.len();
        metadata.segment_size = segment_size.and_then(NonZeroUsize::new);
        metadata.truncated = truncated;
        RetainedDatagram {
            payload: Bytes::from_static(payload),
            metadata,
        }
    };
    let socket = PrefixedDatagramSocket::new(
        tunnel,
        [
            retained(b"abcde", Some(2), false),
            retained(b"x", None, true),
            retained(b"", None, false),
        ],
    );
    let DatagramTransport::Connected(mut messages) = socket.into_transport() else {
        panic!("wrapped tunnel lost its association");
    };
    peer.send_datagram(context0(b"live")).await.unwrap();
    for expected in [b"ab".as_slice(), b"cd", b"e"] {
        assert_eq!(messages.recv_payload().await.unwrap().as_ref(), expected);
    }
    assert!(
        matches!(messages.recv_payload().await, Err(DatagramError::Io(e)) if e.kind() == io::ErrorKind::InvalidData)
    );
    assert!(messages.recv_payload().await.unwrap().is_empty());
    assert_eq!(messages.recv_payload().await.unwrap().as_ref(), b"live");
}

#[tokio::test]
async fn payloads_travel_with_context_zero_both_ways() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"ping"))
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { payload, transport }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"ping"));
    assert_eq!(transport, DatagramTransport::Capsule);

    // Empty UDP payloads are data too.
    peer.send_datagram(context0(b"")).await.unwrap();
    peer.send_datagram(context0(b"pong")).await.unwrap();
    let (empty, _) = recv(&mut socket).await.unwrap();
    assert!(empty.is_empty());
    let (pong, metadata) = recv(&mut socket).await.unwrap();
    assert_eq!(pong, b"pong");
    assert_eq!(metadata.peer, PEER);
    assert_eq!(metadata.local, LOCAL);
    assert!(!metadata.truncated);
}

#[tokio::test]
async fn other_and_truncated_contexts_are_dropped() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    peer.send_datagram(Bytes::from_static(b"\x02other"))
        .await
        .unwrap();
    peer.send_datagram(Bytes::from_static(b"\x40"))
        .await
        .unwrap();
    // A non-minimal encoding of zero is still the UDP context.
    peer.send_datagram(Bytes::from_static(b"\x40\x00ok"))
        .await
        .unwrap();
    // The first payload delivered is the UDP context's: the other two were dropped.
    let (ok, _) = recv(&mut socket).await.unwrap();
    assert_eq!(ok, b"ok");
}

#[tokio::test]
async fn short_receive_buffers_report_truncation() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    peer.send_datagram(context0(b"0123456789")).await.unwrap();
    let mut buffer = [0u8; 4];
    let metadata = socket.recv(&mut buffer).await.unwrap();
    assert!(metadata.truncated);
    assert_eq!(metadata.len, 4);
    assert_eq!(metadata.original_len, 10);
}

#[tokio::test]
async fn oversized_context_zero_payloads_abort_the_stream() {
    // Within the capsule decoder's limit, and above it (only the prefix is seen).
    for len in [MAX_UDP_PAYLOAD + 1, kib(70)] {
        let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
        peer.send_capsule(CapsuleType::DATAGRAM, context0(&vec![7; len]))
            .await
            .unwrap();
        assert!(recv(&mut socket).await.is_err(), "{len}");
        assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Failed));
        // Dropping the aborted carrier ends the in-memory stream for the peer.
        assert!(!matches!(peer.recv().await, Ok(Some(_))), "{len}");
    }
}

#[tokio::test]
async fn oversized_payloads_of_other_contexts_are_skipped() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    let mut other = vec![0x02];
    other.extend(std::iter::repeat_n(7u8, kib(70)));
    peer.send_capsule(CapsuleType::DATAGRAM, Bytes::from(other))
        .await
        .unwrap();
    peer.send_datagram(context0(b"after")).await.unwrap();
    let (after, _) = recv(&mut socket).await.unwrap();
    assert_eq!(after, b"after");
}

#[tokio::test]
async fn sends_are_bound_to_the_peer_and_the_udp_limit() {
    let (socket, _peer) = pair(ConnectUdpSocketConfig::default());
    let mut sender = socket.create_sender();
    let foreign = SocketAddress::local_ipv4(9);
    assert!(matches!(
        sender.send(SendDatagram::new(foreign, b"x")).await,
        Err(DatagramError::ForeignDestination(address)) if address == foreign
    ));
    assert!(matches!(
        sender
            .send(SendDatagram::new(PEER, b"x").with_mark(0))
            .await,
        Err(DatagramError::Unsupported(
            rama_udp::DatagramFeature::SendMark
        ))
    ));
    assert!(matches!(
        sender
            .send(SendDatagram::new(PEER, b"abcd").with_segment_size(NonZeroUsize::new(2).unwrap()))
            .await,
        Err(DatagramError::TooManySegments { count: 2, max: 1 })
    ));
    let too_large = vec![0; MAX_UDP_PAYLOAD + 1];
    assert!(matches!(
        sender.send(SendDatagram::new(PEER, &too_large)).await,
        Err(DatagramError::PayloadTooLarge { max, .. }) if max == MAX_UDP_PAYLOAD
    ));
    assert_eq!(socket.max_payload(), MAX_UDP_PAYLOAD);
    assert!(!socket.capabilities().send_ecn);
    assert!(socket.capabilities().may_fragment);
}

#[tokio::test]
async fn a_finished_peer_closes_the_socket() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    peer.close().await.unwrap();
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Closed));
}

#[tokio::test(start_paused = true)]
async fn an_idle_tunnel_closes_at_the_local_bound() {
    let config = ConnectUdpSocketConfig::default().with_idle_timeout(Duration::from_secs(120));
    let (mut socket, _peer) = pair(config);
    let received = tokio::spawn(async move {
        let result = recv(&mut socket).await;
        (result.map(drop), socket.close_reason())
    });
    tokio::time::sleep(Duration::from_secs(121)).await;
    let (result, reason) = received.await.unwrap();
    assert!(matches!(result, Err(DatagramError::Closed)));
    assert_eq!(reason, Some(ConnectUdpClose::Idle));
}

#[tokio::test(start_paused = true)]
async fn forwarded_payloads_keep_the_tunnel_open() {
    let config = ConnectUdpSocketConfig::default().with_idle_timeout(Duration::from_secs(120));
    let (mut socket, mut peer) = pair(config);
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(60)).await;
        peer.send_datagram(context0(b"tick")).await.unwrap();
        let (tick, _) = recv(&mut socket).await.unwrap();
        assert_eq!(tick, b"tick");
    }
    assert_eq!(socket.close_reason(), None);
}

#[tokio::test(start_paused = true)]
async fn dropped_datagrams_do_not_count_as_progress() {
    let config = ConnectUdpSocketConfig::default().with_idle_timeout(Duration::from_secs(120));
    let (mut socket, mut peer) = pair(config);
    let received = tokio::spawn(async move {
        let result = recv(&mut socket).await;
        (result.map(drop), socket.close_reason())
    });
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_secs(40)).await;
        // Unknown contexts are dropped: the tunnel still idles out.
        _ = peer.send_datagram(Bytes::from_static(b"\x02x")).await;
    }
    let (result, reason) = received.await.unwrap();
    assert!(result.is_err());
    assert_eq!(reason, Some(ConnectUdpClose::Idle));
}

#[tokio::test]
async fn fixed_tunnel_checks_destination_identity_and_accepts_source_hints() {
    let (a, b) = tokio::io::duplex(kib(64));
    let local: SocketAddress = "[fe80::1%3]:4433".parse().unwrap();
    let peer: SocketAddress = "[fe80::2%3]:443".parse().unwrap();
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        local,
        peer,
        ConnectUdpSocketConfig::default(),
    );
    let mut other = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    let mut sender = socket.create_sender();
    let incomplete = SocketAddress::new(peer.ip_addr(), peer.port());
    let conflict = incomplete.with_interface_zone(4);
    let error = sender
        .send(SendDatagram::new(incomplete, b"missing zone"))
        .await
        .unwrap_err();
    assert!(matches!(error, DatagramError::ForeignDestination(address) if address == incomplete));
    let error = sender
        .send(SendDatagram::new(conflict, b"wrong peer"))
        .await
        .unwrap_err();
    assert!(matches!(error, DatagramError::ForeignDestination(address) if address == conflict));
    sender
        .send(
            SendDatagram::new(peer, b"valid")
                .with_source_interface(4)
                .with_source_port(local.port() + 1),
        )
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { payload, .. }) = other.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"valid"));
}

#[tokio::test]
async fn v4_mapped_addresses_are_reported_and_accepted_as_ipv4() {
    let (a, b) = tokio::io::duplex(kib(64));
    let mapped: SocketAddress = "[::ffff:127.0.0.1]:443".parse().unwrap();
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        mapped,
        ConnectUdpSocketConfig::default(),
    );
    let mut peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    assert_eq!(socket.peer_addr().unwrap(), PEER);
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"canonical"))
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"canonical"));
}

/// A socket whose carrier holds a few bytes only, so its queue fills while the peer is idle.
fn narrow_pair() -> (ConnectUdpSocket<Io>, HttpDatagramSession<Io>) {
    let (a, b) = tokio::io::duplex(16);
    let config = ConnectUdpSocketConfig::default().with_queue(NonZeroUsize::MIN);
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        config,
    );
    let peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    (socket, peer)
}

/// Send until a send stays pending: the carrier and the queue are full.
async fn fill(sender: &mut ConnectUdpSender) -> usize {
    let payload = [1u8; 64];
    let mut sent = 0;
    loop {
        let send = sender.send(SendDatagram::new(PEER, &payload));
        if tokio::time::timeout(Duration::from_millis(50), send)
            .await
            .is_err()
        {
            return sent;
        }
        sent += 1;
    }
}

#[tokio::test]
async fn a_full_queue_applies_backpressure_until_drained() {
    let (socket, mut peer) = narrow_pair();
    let mut sender = socket.create_sender();
    let accepted = fill(&mut sender).await;
    assert!(accepted >= 1, "the queue takes at least one payload");

    // An independent handle is held back too, and woken by the drain on its own.
    let mut other = socket.create_sender();
    let blocked = tokio::spawn(async move {
        other
            .send(SendDatagram::new(PEER, b"after the drain"))
            .await
            .map(|()| other)
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!blocked.is_finished());

    let mut delivered = Vec::new();
    while delivered.last().map(Bytes::as_ref) != Some(&context0(b"after the drain")[..]) {
        let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
            panic!("no datagram");
        };
        delivered.push(payload);
    }
    blocked.await.unwrap().unwrap();
    // Every accepted payload arrives once, in order, before the one sent after the drain;
    // the send cancelled by `fill` neither arrived nor was duplicated.
    assert_eq!(delivered.len(), accepted + 1);
    assert!(
        delivered[..accepted]
            .iter()
            .all(|payload| *payload == context0(&[1; 64]))
    );
}

#[tokio::test]
async fn closing_wakes_blocked_senders_with_closed() {
    let (socket, peer) = narrow_pair();
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    let blocked = tokio::spawn(async move { sender.send(SendDatagram::new(PEER, b"never")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!blocked.is_finished());
    drop(peer);
    let result = tokio::time::timeout(Duration::from_secs(5), blocked)
        .await
        .expect("the blocked sender is woken")
        .unwrap();
    assert!(matches!(result, Err(DatagramError::Closed)), "{result:?}");
}

/// Receive on the raw peer until the stream ends or fails.
async fn until_the_stream_ends(peer: &mut HttpDatagramSession<Io>) {
    while let Ok(Some(_)) = peer.recv().await {}
}

#[tokio::test(start_paused = true)]
async fn a_carrier_that_stops_taking_data_idles_out_and_is_released() {
    // The peer never reads: the carrier fills and the pump's send stalls.
    let (mut socket, mut peer) = narrow_pair();
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    let blocked = tokio::spawn(async move { sender.send(SendDatagram::new(PEER, b"stuck")).await });
    let started = Instant::now();
    let received = tokio::time::timeout(Duration::from_secs(150), recv(&mut socket))
        .await
        .expect("the idle bound ends a stalled send");
    assert!(matches!(received, Err(DatagramError::Closed)));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert!(started.elapsed() <= Duration::from_secs(121));
    assert!(matches!(blocked.await.unwrap(), Err(DatagramError::Closed)));
    // The graceful close cannot finish either: after its grace the carrier is dropped.
    tokio::time::timeout(Duration::from_secs(10), until_the_stream_ends(&mut peer))
        .await
        .expect("the carrier is released");
}

#[tokio::test(start_paused = true)]
async fn inbound_payloads_extend_the_deadline_of_a_stalled_carrier() {
    let (mut socket, mut peer) = narrow_pair();
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_secs(60)).await;
        // The peer still sends, it only stopped reading.
        peer.send_datagram(context0(b"inbound")).await.unwrap();
        let (inbound, _) = recv(&mut socket).await.unwrap();
        assert_eq!(inbound, b"inbound");
    }
    assert_eq!(socket.close_reason(), None);
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
}

#[tokio::test(start_paused = true)]
async fn a_peer_fin_wakes_a_sender_blocked_on_a_stalled_carrier() {
    let (mut socket, peer) = narrow_pair();
    let (mut peer_sender, mut peer_receiver) = peer.split();
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    let blocked = tokio::spawn(async move { sender.send(SendDatagram::new(PEER, b"stuck")).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!blocked.is_finished());
    // The peer finishes its direction but keeps (and never drains) the other one.
    peer_sender.close().await.unwrap();
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Closed));
    let woken = tokio::time::timeout(Duration::from_secs(1), blocked)
        .await
        .expect("the blocked sender is woken by the close")
        .unwrap();
    assert!(matches!(woken, Err(DatagramError::Closed)));
    tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = peer_receiver.recv().await {}
    })
    .await
    .expect("the carrier is released within the grace");
}

/// A native carrier that is permanently full and never signals room.
struct FullNative;

impl NativeDatagramChannel for FullNative {
    fn max_payload_size(&self) -> Option<usize> {
        Some(1200)
    }

    fn send(&self, _payload: Bytes, _policy: NativeSendPolicy) -> Result<(), NativeSendError> {
        Err(NativeSendError::Full)
    }

    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::new(std::future::pending())
    }

    fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        Poll::Pending
    }

    fn dropped(&self) -> u64 {
        0
    }
}

/// A native carrier which carries datagrams up to its size and never delivers one.
struct Roomy(usize);

impl NativeDatagramChannel for Roomy {
    fn max_payload_size(&self) -> Option<usize> {
        Some(self.0)
    }

    fn send(&self, _payload: Bytes, _policy: NativeSendPolicy) -> Result<(), NativeSendError> {
        Ok(())
    }

    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::new(std::future::pending())
    }

    fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        Poll::Pending
    }

    fn dropped(&self) -> u64 {
        0
    }
}

#[tokio::test]
async fn the_return_direction_fits_the_packets_the_proxy_sends() {
    for (proxy_packet_size, max_receive_payload) in [(None, 1231), (Some(1350), 1301)] {
        let (a, _b) = tokio::io::duplex(kib(64));
        let a = ServiceInput::new(a);
        a.extensions().insert(NativeDatagrams::new(Roomy(1400)));
        let socket = ConnectUdpSocket::new(
            &Scope::new(),
            HttpDatagramSession::with_config(a, session_config()),
            LOCAL,
            PEER,
            ConnectUdpSocketConfig::default().maybe_with_proxy_packet_size(proxy_packet_size),
        );
        assert_eq!(
            socket.capabilities().max_receive_payload,
            Some(max_receive_payload),
            "{proxy_packet_size:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_permanently_full_native_carrier_idles_out() {
    let (a, _b) = tokio::io::duplex(kib(64));
    let a = ServiceInput::new(a);
    a.extensions().insert(NativeDatagrams::new(FullNative));
    let mut socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(a, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default().with_queue(NonZeroUsize::MIN),
    );
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    let blocked = tokio::spawn(async move { sender.send(SendDatagram::new(PEER, b"stuck")).await });
    let received = tokio::time::timeout(Duration::from_secs(150), recv(&mut socket))
        .await
        .expect("the idle bound ends a native wait");
    assert!(matches!(received, Err(DatagramError::Closed)));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert!(matches!(blocked.await.unwrap(), Err(DatagramError::Closed)));
}

/// A carrier that never takes a byte, reporting when it is dropped.
struct Stuck(Arc<AtomicBool>);

impl Drop for Stuck {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl AsyncRead for Stuck {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for Stuck {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn a_stalled_close_releases_the_carrier_after_its_grace() {
    let dropped = Arc::new(AtomicBool::new(false));
    // Held for the whole test: only an abort can release the carrier.
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(
            ServiceInput::new(Stuck(dropped.clone())),
            session_config(),
        ),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"never written"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(121)).await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert!(!dropped.load(Ordering::Acquire), "the close gets its grace");
    tokio::time::sleep(CLOSE_GRACE).await;
    assert!(
        dropped.load(Ordering::Acquire),
        "then the carrier is dropped"
    );
}

/// A socket over a carrier that never writes, whose pump waits on its stalled close.
async fn stalled_close(
    scope: &Scope,
    grace: Duration,
) -> (ConnectUdpSocket<ServiceInput<Stuck>>, Arc<AtomicBool>) {
    let dropped = Arc::new(AtomicBool::new(false));
    let idle = Duration::from_secs(10);
    let socket = ConnectUdpSocket::new(
        scope,
        HttpDatagramSession::with_config(
            ServiceInput::new(Stuck(dropped.clone())),
            session_config(),
        ),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default()
            .with_idle_timeout(idle)
            .with_close_grace(grace),
    );
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"never written"))
        .await
        .unwrap();
    tokio::time::sleep(idle).await;
    while socket.close_reason().is_none() {
        tokio::task::yield_now().await;
    }
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    (socket, dropped)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_close_is_released_at_the_configured_grace() {
    let (most, rest) = (Duration::from_secs(29), Duration::from_secs(1));
    let scope = Scope::new();
    let (_socket, dropped) = stalled_close(&scope, most + rest).await;
    tokio::time::sleep(most).await;
    assert!(!dropped.load(Ordering::Acquire), "the close gets its grace");
    tokio::time::sleep(rest).await;
    released(&dropped).await;
    assert!(!scope.is_cancelled(), "the grace ends the close alone");
}

#[tokio::test(start_paused = true)]
async fn the_hard_phase_releases_a_stalled_close_before_its_grace() {
    let scope = Scope::new();
    let (_socket, dropped) = stalled_close(&scope, Duration::from_hours(1)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!dropped.load(Ordering::Acquire));
    let start = Instant::now();
    scope.abort(Cause::Owner);
    released(&dropped).await;
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// Let the pump run until it dropped its carrier, without moving the paused clock.
async fn released(dropped: &AtomicBool) {
    for _ in 0..64 {
        if dropped.load(Ordering::Acquire) {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the carrier is still held");
}

/// A native carrier with a payload limit the test changes.
#[derive(Clone, Default)]
struct ShrinkingNative(Arc<AtomicUsize>);

impl NativeDatagramChannel for ShrinkingNative {
    fn max_payload_size(&self) -> Option<usize> {
        Some(self.0.load(Ordering::Relaxed))
    }

    fn send(&self, payload: Bytes, _policy: NativeSendPolicy) -> Result<(), NativeSendError> {
        let max = self.0.load(Ordering::Relaxed);
        if payload.len() > max {
            return Err(NativeSendError::TooLarge { max });
        }
        Ok(())
    }

    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::now()
    }

    fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        Poll::Pending
    }

    fn dropped(&self) -> u64 {
        0
    }
}

#[tokio::test]
async fn a_limit_below_the_owners_minimum_fails_typed_and_closes() {
    let native = ShrinkingNative::default();
    native.0.store(1301, Ordering::Relaxed);
    let (a, _b) = tokio::io::duplex(kib(64));
    let a = ServiceInput::new(a);
    a.extensions().insert(NativeDatagrams::new(native.clone()));
    let mut socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(a, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default().with_min_payload(1200),
    );
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, &[1; 1200]))
        .await
        .unwrap();
    assert_eq!(socket.max_payload(), 1300);

    // The outer path shrank: one byte of Context ID leaves 1199 for UDP.
    native.0.store(1200, Ordering::Relaxed);
    let error = sender
        .send(SendDatagram::new(PEER, &[1; 1000]))
        .await
        .unwrap_err();
    let DatagramError::Io(error) = error else {
        panic!("{error:?}");
    };
    assert_eq!(
        error
            .get_ref()
            .and_then(|error| error.downcast_ref::<ConnectUdpCapacityError>()),
        Some(&ConnectUdpCapacityError {
            max_payload: 1199,
            min_payload: 1200,
        })
    );
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Capacity));
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
}

#[tokio::test]
async fn without_a_minimum_a_small_limit_only_drops_large_payloads() {
    let native = ShrinkingNative::default();
    native.0.store(600, Ordering::Relaxed);
    let (a, _b) = tokio::io::duplex(kib(64));
    let a = ServiceInput::new(a);
    a.extensions().insert(NativeDatagrams::new(native));
    let socket = ConnectUdpSocket::new(
        &Scope::new(),
        HttpDatagramSession::with_config(a, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, &[1; 500]))
        .await
        .unwrap();
    assert!(matches!(
        sender.send(SendDatagram::new(PEER, &[1; 700])).await,
        Err(DatagramError::PayloadTooLarge { max: 599, .. })
    ));
    assert_eq!(socket.close_reason(), None);
}

#[tokio::test(start_paused = true)]
async fn a_week_of_sparse_traffic_and_connection_churn_releases_every_owner() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    let owner = Arc::downgrade(&socket.shared);
    for minute in 0..(7 * 24 * 60) {
        tokio::time::advance(Duration::from_secs(60)).await;
        peer.send_datagram(context0(&[(minute % 256) as u8]))
            .await
            .unwrap();
        assert_eq!(recv(&mut socket).await.unwrap().0, [(minute % 256) as u8]);
        assert_eq!(socket.close_reason(), None);
    }
    drop(socket);
    drop(peer);
    tokio::time::sleep(CLOSE_GRACE + Duration::from_secs(1)).await;
    assert!(
        owner.upgrade().is_none(),
        "long-lived socket retained a task/owner"
    );

    for _ in 0..256 {
        let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
        let owner = Arc::downgrade(&socket.shared);
        peer.send_datagram(context0(b"last")).await.unwrap();
        peer.close().await.unwrap();
        assert_eq!(recv(&mut socket).await.unwrap().0, b"last");
        assert!(matches!(
            recv(&mut socket).await,
            Err(DatagramError::Closed)
        ));
        drop(socket);
        drop(peer);
        tokio::time::sleep(CLOSE_GRACE + Duration::from_secs(1)).await;
        assert!(
            owner.upgrade().is_none(),
            "closed association retained an owner"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_failed_destination_keeps_the_shorter_idle_deadline() {
    let idle = Duration::from_millis(50);
    let (socket, peer) = pair(ConnectUdpSocketConfig::default().with_idle_timeout(idle));
    drop(peer);
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, b"reply"))
        .await
        .unwrap();
    tokio::task::yield_now().await;
    assert!(matches!(
        sender.send(SendDatagram::new(PEER, b"later")).await,
        Err(DatagramError::Closed)
    ));
    assert_eq!(socket.close_reason(), None);
    tokio::time::sleep(idle).await;
    tokio::task::yield_now().await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
}

#[tokio::test(start_paused = true)]
async fn a_failed_destination_stops_draining_when_its_receiver_is_dropped() {
    for drop_before_send_fails in [false, true] {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let shutdown = Scope::new().with_signal(async move {
            _ = stopped.await;
        });
        let (a, peer) = tokio::io::duplex(kib(256));
        let socket = ConnectUdpSocket::new(
            &shutdown,
            HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
            LOCAL,
            PEER,
            ConnectUdpSocketConfig::default(),
        );
        let mut sender = socket.create_sender();
        drop(peer);
        sender
            .send(SendDatagram::new(PEER, b"reply"))
            .await
            .unwrap();
        if !drop_before_send_fails {
            sender.tx.closed().await;
            assert_eq!(
                socket.close_reason(),
                None,
                "a live receiver may still drain"
            );
        }
        drop(socket);
        // The remaining sender is already unusable. With no receiver, there is no
        // input left to drain and no reason to keep the graceful task alive.
        let started = Instant::now();
        stop.send(()).unwrap();
        shutdown.join().await.expect("graceful shutdown");
        assert_eq!(
            Instant::now(),
            started,
            "receiver dropped before send failed: {drop_before_send_fails}"
        );
        assert!(matches!(
            sender.send(SendDatagram::new(PEER, b"later")).await,
            Err(DatagramError::Closed)
        ));
    }
}

#[tokio::test]
async fn a_sender_outliving_its_socket_preserves_queued_and_new_output() {
    let (socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, b"queued"))
        .await
        .unwrap();
    drop(socket);
    sender
        .send(SendDatagram::new(PEER, b"after receiver dropped"))
        .await
        .unwrap();
    for expected in [b"queued".as_slice(), b"after receiver dropped".as_slice()] {
        let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
            panic!("sender outliving the socket lost its output");
        };
        assert_eq!(payload, context0(expected));
    }
    drop(sender);
    assert!(peer.recv().await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn discarded_contexts_yield_before_reaching_a_later_udp_payload() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    for _ in 0..64 {
        peer.send_datagram(Bytes::from_static(b"\x02ignored"))
            .await
            .unwrap();
    }
    peer.send_datagram(context0(b"after")).await.unwrap();
    // Start a fresh executor turn so the carrier's own cooperative budget cannot
    // stand in for the socket's bound on immediately available skipped contexts.
    tokio::task::yield_now().await;
    let mut receiving = pin!(recv(&mut socket));
    assert!(poll!(receiving.as_mut()).is_pending());
    assert_eq!(receiving.await.unwrap().0, b"after");
}

#[tokio::test(start_paused = true)]
async fn discarded_contexts_yield_and_do_not_extend_the_idle_deadline() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    for _ in 0..128 {
        peer.send_datagram(Bytes::from_static(b"\x02ignored"))
            .await
            .unwrap();
    }
    let mut buffer = [0; 64];
    let mut receiving = pin!(socket.recv(&mut buffer));
    assert!(poll!(receiving.as_mut()).is_pending());
    let started = Instant::now();
    assert!(matches!(receiving.await, Err(DatagramError::Closed)));
    assert_eq!(started.elapsed(), Duration::from_mins(2));
}

/// As [`pair`], the socket's traffic charged to `budget`.
fn budget_pair(budget: TunnelBudget) -> (ConnectUdpSocket<Io>, HttpDatagramSession<Io>) {
    let (a, b) = tokio::io::duplex(kib(256));
    let socket = ConnectUdpSocket::with_accounting(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
        TunnelAccounting {
            budget: Some(budget),
            ..Default::default()
        },
    );
    let peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    (socket, peer)
}

/// `packets` per second with that burst, and room for plenty of bytes.
fn packets(packets: u64) -> DatagramRate {
    DatagramRate::new(Rate::per_sec(packets), Rate::per_sec(kib(1024) as u64))
}

/// Let the socket read, and so charge, everything sent to it so far; none of it arrives.
async fn drain(socket: &mut ConnectUdpSocket<Io>) {
    let read = tokio::time::timeout(Duration::from_millis(10), recv(socket)).await;
    assert!(read.is_err(), "{read:?}");
}

/// The peer receives nothing more: what the tunnel refused never reaches the carrier.
async fn nothing_more(peer: &mut HttpDatagramSession<Io>) {
    let next = tokio::time::timeout(Duration::from_millis(100), peer.recv()).await;
    assert!(next.is_err(), "{next:?}");
}

/// Anything sent to the target answers it, so it receives beyond the first-reply allowance.
async fn answer(socket: &ConnectUdpSocket<Io>, peer: &mut HttpDatagramSession<Io>) {
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"hello"))
        .await
        .unwrap();
    assert!(matches!(
        peer.recv().await.unwrap(),
        Some(SessionEvent::Datagram { .. })
    ));
}

#[tokio::test]
async fn every_datagram_from_the_client_is_counted_once() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    peer.send_datagram(context0(b"a")).await.unwrap();
    peer.send_datagram(Bytes::from_static(b"\x02other"))
        .await
        .unwrap();
    peer.send_datagram(Bytes::from_static(b"\x40"))
        .await
        .unwrap();
    peer.send_datagram(context0(b"")).await.unwrap();
    let mut oversized = vec![0x02];
    oversized.extend(std::iter::repeat_n(7u8, kib(70)));
    peer.send_capsule(CapsuleType::DATAGRAM, Bytes::from(oversized))
        .await
        .unwrap();
    peer.send_datagram(context0(b"end")).await.unwrap();
    for expected in [&b"a"[..], b"", b"end"] {
        assert_eq!(recv(&mut socket).await.unwrap().0, expected);
    }
    let stats = socket.stats();
    assert_eq!(
        (stats.received, stats.capsule, stats.native),
        (6, 6, 0),
        "{stats:?}"
    );
    assert_eq!(stats.forwarded, 3);
    assert_eq!(stats.dropped_unknown_context, 2);
    assert_eq!(stats.dropped_oversize, 1);
}

#[tokio::test(start_paused = true)]
async fn discarded_datagrams_spend_the_clients_budget_too() {
    let (mut socket, mut peer) = budget_pair(TunnelBudget::new().with_to_target(packets(3)));
    answer(&socket, &mut peer).await;
    // Three datagrams for an unknown context spend the burst of three; the payload after
    // them is dropped as well, and only the one after the refill arrives.
    for _ in 0..3 {
        peer.send_datagram(Bytes::from_static(b"\x02x"))
            .await
            .unwrap();
    }
    peer.send_datagram(context0(b"late")).await.unwrap();
    drain(&mut socket).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    peer.send_datagram(context0(b"next")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"next");
    let stats = socket.stats();
    assert_eq!(stats.dropped_unknown_context, 3, "{stats:?}");
    assert_eq!(stats.dropped_rate_limited, 1);
    assert_eq!(stats.forwarded, 1);
}

#[tokio::test(start_paused = true)]
async fn empty_datagrams_cost_the_minimum_charge() {
    let bytes = DatagramRate::new(Rate::per_sec(1000), Rate::per_sec(128));
    let (mut socket, mut peer) = budget_pair(
        TunnelBudget::new()
            .with_to_target(bytes)
            .with_min_charge(64),
    );
    answer(&socket, &mut peer).await;
    for _ in 0..3 {
        peer.send_datagram(context0(b"")).await.unwrap();
    }
    peer.send_datagram(context0(b"!")).await.unwrap();
    for _ in 0..2 {
        assert!(recv(&mut socket).await.unwrap().0.is_empty());
    }
    drain(&mut socket).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    peer.send_datagram(context0(b"after")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"after");
    let stats = socket.stats();
    assert_eq!(stats.dropped_rate_limited, 2, "{stats:?}");
}

#[tokio::test(start_paused = true)]
async fn the_quota_counts_both_directions() {
    let (mut socket, mut peer) =
        budget_pair(TunnelBudget::new().with_quota(200).with_min_charge(64));
    // 64 for the answer, 64 from the client: 128 of 200.
    answer(&socket, &mut peer).await;
    peer.send_datagram(context0(b"one")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"one");
    // 192 fits, 256 does not.
    let mut sender = socket.create_sender();
    sender.send(SendDatagram::new(PEER, b"a")).await.unwrap();
    sender.send(SendDatagram::new(PEER, b"b")).await.unwrap();
    peer.send_datagram(context0(b"two")).await.unwrap();
    let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"a"));
    drain(&mut socket).await;
    nothing_more(&mut peer).await;
    let stats = socket.stats();
    assert_eq!(stats.returned, 2, "{stats:?}");
    assert_eq!(stats.returned_dropped_over_quota, 1);
    assert_eq!(stats.dropped_over_quota, 1);
}

#[tokio::test]
async fn a_target_that_never_answers_gets_the_allowance_only() {
    let (mut socket, mut peer) =
        budget_pair(TunnelBudget::new().with_unanswered(2, kib(64) as u64));
    for n in 0..4u8 {
        peer.send_datagram(context0(&[n])).await.unwrap();
    }
    peer.send_datagram(context0(b"marker")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, [0]);
    assert_eq!(recv(&mut socket).await.unwrap().0, [1]);
    drain(&mut socket).await;
    // Once the target answers, everything flows again.
    answer(&socket, &mut peer).await;
    peer.send_datagram(context0(b"after")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"after");
    let stats = socket.stats();
    assert_eq!(stats.dropped_unanswered, 3, "{stats:?}");
    assert_eq!(stats.forwarded, 3);
}

#[tokio::test(start_paused = true)]
async fn an_exhausted_budget_still_aborts_an_oversized_payload() {
    let (mut socket, mut peer) = budget_pair(TunnelBudget::new().with_to_target(packets(1)));
    answer(&socket, &mut peer).await;
    peer.send_datagram(context0(b"spent")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"spent");
    peer.send_capsule(
        CapsuleType::DATAGRAM,
        context0(&vec![7; MAX_UDP_PAYLOAD + 1]),
    )
    .await
    .unwrap();
    recv(&mut socket).await.unwrap_err();
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Failed));
}

#[tokio::test(start_paused = true)]
async fn the_clients_rate_drops_what_the_target_sends_beyond_it() {
    let (socket, mut peer) = budget_pair(TunnelBudget::new().with_to_client(packets(2)));
    let mut sender = socket.create_sender();
    for payload in [&b"1"[..], b"2", b"3"] {
        sender.send(SendDatagram::new(PEER, payload)).await.unwrap();
    }
    sender.send(SendDatagram::new(PEER, b"4")).await.unwrap();
    for expected in [&b"1"[..], b"2"] {
        let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
            panic!("no datagram");
        };
        assert_eq!(payload, context0(expected));
    }
    nothing_more(&mut peer).await;
    let stats = socket.stats();
    assert_eq!(stats.returned, 2, "{stats:?}");
    assert_eq!(stats.returned_dropped_rate_limited, 2);
}

#[tokio::test]
async fn returned_datagrams_are_counted_without_a_budget() {
    let (socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"back"))
        .await
        .unwrap();
    assert!(matches!(
        peer.recv().await.unwrap(),
        Some(SessionEvent::Datagram { .. })
    ));
    assert_eq!(socket.stats().returned, 1);
}

#[tokio::test]
async fn the_oversized_payload_that_aborts_is_counted_dropped() {
    // Decoded whole, and streamed past the capsule decoder's limit.
    for len in [MAX_UDP_PAYLOAD + 1, kib(70)] {
        let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
        peer.send_capsule(CapsuleType::DATAGRAM, context0(&vec![7; len]))
            .await
            .unwrap();
        recv(&mut socket).await.unwrap_err();
        let stats = socket.stats();
        assert_eq!(
            (stats.received, stats.dropped_oversize, stats.forwarded),
            (1, 1, 0),
            "{len}: {stats:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn an_oversized_datagram_for_another_context_spends_the_budget() {
    // The declaration is charged one whole payload: exactly the quota.
    let (mut socket, mut peer) =
        budget_pair(TunnelBudget::new().with_quota(MAX_UDP_PAYLOAD as u64 + 1));
    let mut other = vec![0x02];
    other.extend(std::iter::repeat_n(7u8, kib(70)));
    peer.send_capsule(CapsuleType::DATAGRAM, Bytes::from(other))
        .await
        .unwrap();
    peer.send_datagram(context0(b"x")).await.unwrap();
    drain(&mut socket).await;
    let stats = socket.stats();
    assert_eq!(stats.dropped_oversize, 1, "{stats:?}");
    assert_eq!(stats.dropped_over_quota, 1);
    assert_eq!(stats.forwarded, 0);
}

#[tokio::test(start_paused = true)]
async fn the_quota_counts_only_what_the_rates_admitted() {
    // One packet of burst: the second datagram is refused by the rate, not charged to the quota.
    let (mut socket, mut peer) = budget_pair(
        TunnelBudget::new()
            .with_to_target(packets(1))
            .with_quota(192)
            .with_min_charge(64),
    );
    answer(&socket, &mut peer).await;
    peer.send_datagram(context0(b"one")).await.unwrap();
    peer.send_datagram(context0(b"two")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"one");
    drain(&mut socket).await;
    // 64 for the answer and 64 for "one": 64 of the quota is left for one more answer.
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"three"))
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"three"));
    let stats = socket.stats();
    assert_eq!(stats.dropped_rate_limited, 1, "{stats:?}");
    assert_eq!(stats.returned_dropped_over_quota, 0);
}

/// A socket charged to a principal's budget only, as a service with no tunnel budget runs it.
fn principal_pair(principal: PrincipalBudget) -> (ConnectUdpSocket<Io>, HttpDatagramSession<Io>) {
    let (a, b) = tokio::io::duplex(kib(256));
    let socket = ConnectUdpSocket::with_accounting(
        &Scope::new(),
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
        TunnelAccounting {
            principal: Some(Arc::new(principal.spend())),
            ..Default::default()
        },
    );
    let peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    (socket, peer)
}

#[tokio::test(start_paused = true)]
async fn a_principal_budget_alone_limits_a_tunnel() {
    // 64 bytes at least per datagram: two fit the quota, the third does not.
    let (socket, mut peer) =
        principal_pair(PrincipalBudget::new().with_quota(128, Duration::from_mins(1)));
    let mut sender = socket.create_sender();
    for payload in [&b"1"[..], b"2", b"3"] {
        sender.send(SendDatagram::new(PEER, payload)).await.unwrap();
    }
    for expected in [&b"1"[..], b"2"] {
        let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
            panic!("no datagram");
        };
        assert_eq!(payload, context0(expected));
    }
    nothing_more(&mut peer).await;
    let stats = socket.stats();
    assert_eq!(stats.returned, 2, "{stats:?}");
    assert_eq!(stats.returned_dropped_over_quota, 1);
}

#[tokio::test]
async fn bytes_count_what_moved_each_way() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    // What follows the Context ID counts, whatever the context; a truncated ID has nothing.
    peer.send_datagram(Bytes::from_static(b"\x02other"))
        .await
        .unwrap();
    peer.send_datagram(Bytes::from_static(b"\x40"))
        .await
        .unwrap();
    peer.send_datagram(context0(b"")).await.unwrap();
    peer.send_datagram(context0(b"ping")).await.unwrap();
    // A longer encoding of context 0 counts the same.
    peer.send_datagram(Bytes::from_static(b"\x40\x00ping"))
        .await
        .unwrap();
    assert!(recv(&mut socket).await.unwrap().0.is_empty());
    assert_eq!(recv(&mut socket).await.unwrap().0, b"ping");
    assert_eq!(recv(&mut socket).await.unwrap().0, b"ping");
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"pong!"))
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { .. }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    let stats = socket.stats();
    assert_eq!((stats.received, stats.received_bytes), (5, 5 + 4 + 4));
    assert_eq!((stats.forwarded, stats.forwarded_bytes), (3, 8));
    assert_eq!(stats.oversize_declared_bytes, 0);
    assert_eq!(stats.dropped_unknown_context, 2);
    assert_eq!((stats.returned, stats.returned_bytes), (1, 5));
    assert_eq!(stats.returned_dropped_bytes, 0);
}

#[tokio::test]
async fn an_oversized_capsule_counts_what_it_declared_apart_from_what_was_received() {
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default());
    // Above the capsule decoder's limit: only its prefix is decoded, the rest skipped.
    let mut oversized = vec![0x02];
    oversized.resize(kib(70), 7);
    peer.send_capsule(CapsuleType::DATAGRAM, Bytes::from(oversized))
        .await
        .unwrap();
    peer.send_datagram(context0(b"ok")).await.unwrap();
    assert_eq!(recv(&mut socket).await.unwrap().0, b"ok");
    let stats = socket.stats();
    assert_eq!(stats.dropped_oversize, 1, "{stats:?}");
    assert_eq!(stats.oversize_declared_bytes, kib(70) as u64 - 1);
    assert_eq!(
        stats.received_bytes, 2,
        "only the datagram received in full"
    );
    assert_eq!(stats.forwarded_bytes, 2);
}

/// A native carrier that reports room for 1300 bytes but takes none of that size.
struct RefusingNative;

impl NativeDatagramChannel for RefusingNative {
    fn max_payload_size(&self) -> Option<usize> {
        Some(1300)
    }

    fn send(&self, _payload: Bytes, _policy: NativeSendPolicy) -> Result<(), NativeSendError> {
        Err(NativeSendError::TooLarge { max: 100 })
    }

    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::now()
    }

    fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        Poll::Pending
    }

    fn dropped(&self) -> u64 {
        0
    }
}

fn native_socket(native: impl NativeDatagramChannel + 'static) -> ConnectUdpSocket<Io> {
    native_socket_in(&Scope::new(), native)
}

fn native_socket_in(
    scope: &Scope,
    native: impl NativeDatagramChannel + 'static,
) -> ConnectUdpSocket<Io> {
    let (a, _b) = tokio::io::duplex(kib(64));
    let a = ServiceInput::new(a);
    a.extensions().insert(NativeDatagrams::new(native));
    ConnectUdpSocket::new(
        scope,
        HttpDatagramSession::with_config(a, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    )
}

#[tokio::test]
async fn a_payload_the_carrier_refuses_as_too_large_is_never_returned() {
    let socket = native_socket(RefusingNative);
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, &[1; 500]))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while socket.stats().returned_dropped_too_large == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the pump takes the payload");
    let stats = socket.stats();
    assert_eq!(stats.returned, 0, "{stats:?}");
    assert_eq!(
        (stats.returned_bytes, stats.returned_dropped_bytes),
        (0, 500)
    );
    assert_eq!(socket.close_reason(), None);
}

#[tokio::test(start_paused = true)]
async fn payloads_waiting_or_queued_when_the_tunnel_ends_are_unsent() {
    let socket = native_socket(FullNative);
    let mut sender = socket.create_sender();
    // The first waits in the pump's send, the others in the queue behind it.
    for payload in [&b"never written"[..], b"queued", b"queued too"] {
        sender.send(SendDatagram::new(PEER, payload)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(121)).await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    let stats = socket.stats();
    assert_eq!(stats.returned, 0, "{stats:?}");
    assert_eq!(stats.returned_dropped_unsent, 3);
    assert_eq!(stats.returned_dropped_bytes, 13 + 6 + 10);
}

#[tokio::test(start_paused = true)]
async fn returned_dropped_bytes_add_up_over_every_reason() {
    // One rate-limited at the budget, one taken by the carrier.
    let (socket, mut peer) = budget_pair(TunnelBudget::new().with_to_client(packets(1)));
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, b"first"))
        .await
        .unwrap();
    sender
        .send(SendDatagram::new(PEER, b"second"))
        .await
        .unwrap();
    let Some(SessionEvent::Datagram { payload, .. }) = peer.recv().await.unwrap() else {
        panic!("no datagram");
    };
    assert_eq!(payload, context0(b"first"));
    nothing_more(&mut peer).await;
    let stats = socket.stats();
    assert_eq!((stats.returned, stats.returned_bytes), (1, 5), "{stats:?}");
    assert_eq!(stats.returned_dropped_rate_limited, 1);
    assert_eq!(stats.returned_dropped_bytes, 6);
}

#[tokio::test]
async fn the_hard_phase_wakes_a_sender_blocked_on_a_full_queue() {
    let scope = Scope::new();
    let (a, b) = tokio::io::duplex(16);
    let socket = ConnectUdpSocket::new(
        &scope,
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default().with_queue(std::num::NonZeroUsize::MIN),
    );
    let _peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    let mut sender = socket.create_sender();
    fill(&mut sender).await;
    let blocked = tokio::spawn(async move { sender.send(SendDatagram::new(PEER, b"never")).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!blocked.is_finished());

    scope.abort(Cause::Owner);
    drop(scope);
    let result = tokio::time::timeout(Duration::from_secs(1), blocked)
        .await
        .expect("the hard phase wakes an already blocked sender")
        .unwrap();
    assert!(matches!(result, Err(DatagramError::Closed)));
}

#[tokio::test]
async fn the_hard_phase_ends_a_retained_receive_half() {
    let scope = Scope::new();
    let (a, b) = tokio::io::duplex(16);
    let mut socket = ConnectUdpSocket::new(
        &scope,
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    let _peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    let received = tokio::spawn(async move { recv(&mut socket).await });
    tokio::time::sleep(Duration::from_millis(50)).await;

    scope.abort(Cause::Owner);
    drop(scope);
    let result = tokio::time::timeout(Duration::from_secs(1), received)
        .await
        .expect("the hard phase ends an independently retained receive half")
        .unwrap();
    assert!(matches!(result, Err(DatagramError::Closed)));
}

#[tokio::test(start_paused = true)]
async fn payloads_waiting_or_queued_at_the_hard_phase_are_unsent() {
    let scope = Scope::new();
    let socket = native_socket_in(&scope, FullNative);
    let mut sender = socket.create_sender();
    // The first waits in the pump's send, the others in the queue behind it.
    for payload in [&b"never written"[..], b"queued", b"queued too"] {
        sender.send(SendDatagram::new(PEER, payload)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    scope.abort(Cause::Owner);
    drop(scope);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Closed));
    let stats = socket.stats();
    assert_eq!(stats.returned, 0, "{stats:?}");
    assert_eq!(stats.returned_dropped_unsent, 3);
    assert_eq!(stats.returned_dropped_bytes, 13 + 6 + 10);
}

#[tokio::test]
async fn a_hard_phase_before_the_pump_first_runs_closes_the_tunnel() {
    let scope = Scope::new();
    let (a, b) = tokio::io::duplex(16);
    let mut socket = ConnectUdpSocket::new(
        &scope,
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    let _peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    // The current-thread runtime has not polled the pump yet.
    scope.abort(Cause::Owner);
    drop(scope);

    let result = tokio::time::timeout(Duration::from_secs(1), recv(&mut socket))
        .await
        .expect("a hard phase before the pump's first poll still ends the tunnel");
    assert!(matches!(result, Err(DatagramError::Closed)));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Closed));
}

#[tokio::test(start_paused = true)]
async fn the_hard_phase_ends_a_failed_destination_still_draining() {
    let scope = Scope::new();
    let (a, peer) = tokio::io::duplex(kib(256));
    let socket = ConnectUdpSocket::new(
        &scope,
        HttpDatagramSession::with_config(ServiceInput::new(a), session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    let mut sender = socket.create_sender();
    drop(peer);
    sender
        .send(SendDatagram::new(PEER, b"reply"))
        .await
        .unwrap();
    sender.tx.closed().await;
    assert_eq!(
        socket.close_reason(),
        None,
        "a live receiver may still drain"
    );

    scope.abort(Cause::Owner);
    drop(scope);
    // Well within the drain's grace: the hard phase does not wait it out.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Closed));
}

#[tokio::test(start_paused = true)]
async fn the_hard_phase_drops_a_carrier_still_in_its_close_grace() {
    let dropped = Arc::new(AtomicBool::new(false));
    let scope = Scope::new();
    let socket = ConnectUdpSocket::new(
        &scope,
        HttpDatagramSession::with_config(
            ServiceInput::new(Stuck(dropped.clone())),
            session_config(),
        ),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"never written"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(121)).await;
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert!(!dropped.load(Ordering::Acquire), "the close gets its grace");

    scope.abort(Cause::Owner);
    drop(scope);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        dropped.load(Ordering::Acquire),
        "the hard phase does not wait out the close grace"
    );
}

/// A native carrier whose send direction is closed while its receive direction stays open.
struct SendClosedNative;

impl NativeDatagramChannel for SendClosedNative {
    fn max_payload_size(&self) -> Option<usize> {
        Some(1200)
    }

    fn send(&self, _payload: Bytes, _policy: NativeSendPolicy) -> Result<(), NativeSendError> {
        Err(NativeSendError::Closed)
    }

    fn send_ready(&self) -> NativeSendReady {
        NativeSendReady::now()
    }

    fn poll_recv(&self, _cx: &mut Context<'_>) -> Poll<Result<Option<Bytes>, NativeRecvError>> {
        Poll::Pending
    }

    fn dropped(&self) -> u64 {
        0
    }
}

/// A socket whose destination closed on the first send, its receive direction left draining.
async fn draining_socket(scope: &Scope) -> (ConnectUdpSocket<Io>, HttpDatagramSession<Io>) {
    let (a, b) = tokio::io::duplex(kib(64));
    let a = ServiceInput::new(a);
    a.extensions()
        .insert(NativeDatagrams::new(SendClosedNative));
    let socket = ConnectUdpSocket::new(
        scope,
        HttpDatagramSession::with_config(a, session_config()),
        LOCAL,
        PEER,
        ConnectUdpSocketConfig::default(),
    );
    let peer = HttpDatagramSession::with_config(ServiceInput::new(b), session_config());
    let mut sender = socket.create_sender();
    sender
        .send(SendDatagram::new(PEER, b"destination closed"))
        .await
        .unwrap();
    sender.tx.closed().await;
    assert_eq!(
        socket.close_reason(),
        None,
        "the receive direction is draining"
    );
    (socket, peer)
}

#[tokio::test(start_paused = true)]
async fn the_hard_phase_wakes_a_receive_pending_in_the_drain() {
    let scope = Scope::new();
    let (mut socket, _peer) = draining_socket(&scope).await;
    let receiving = tokio::spawn(async move { recv(&mut socket).await });
    tokio::task::yield_now().await;
    assert!(!receiving.is_finished());

    scope.abort(Cause::Owner);
    let result = tokio::time::timeout(Duration::from_millis(100), receiving)
        .await
        .expect("the hard phase ends the drain, not its grace")
        .unwrap();
    assert!(matches!(result, Err(DatagramError::Closed)));
}

#[tokio::test(start_paused = true)]
async fn input_after_the_hard_phase_is_not_delivered_from_the_drain() {
    let scope = Scope::new();
    let (mut socket, mut peer) = draining_socket(&scope).await;
    scope.abort(Cause::Owner);
    tokio::task::yield_now().await;
    // The tunnel may already be gone: a refused send is as good as an undelivered one.
    _ = peer.send_datagram(context0(b"after the hard phase")).await;
    let result = recv(&mut socket).await;
    assert!(
        matches!(result, Err(DatagramError::Closed)),
        "input after the hard phase: {result:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn forwarding_just_before_the_idle_deadline_postpones_it() {
    let timeout = Duration::from_secs(120);
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default().with_idle_timeout(timeout));
    tokio::time::sleep(Duration::from_millis(119_999)).await;
    let forwarded = Instant::now();
    peer.send_datagram(context0(b"tick")).await.unwrap();
    let (tick, _) = recv(&mut socket).await.unwrap();
    assert_eq!(tick, b"tick");
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert_eq!(forwarded.elapsed(), timeout);
}

#[tokio::test(start_paused = true)]
async fn the_idle_deadline_follows_the_last_sent_payload_closely() {
    let timeout = Duration::from_millis(50);
    let (mut socket, mut peer) = pair(ConnectUdpSocketConfig::default().with_idle_timeout(timeout));
    let mut sender = socket.create_sender();
    let mut forwarded = Instant::now();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(20)).await;
        forwarded = Instant::now();
        sender.send(SendDatagram::new(PEER, b"tick")).await.unwrap();
        assert!(peer.recv().await.unwrap().is_some());
    }
    assert!(matches!(
        recv(&mut socket).await,
        Err(DatagramError::Closed)
    ));
    let idle = forwarded.elapsed();
    assert_eq!(socket.close_reason(), Some(ConnectUdpClose::Idle));
    assert!(idle >= timeout, "expired early: {idle:?}");
    assert!(
        idle < timeout + Duration::from_millis(100),
        "expired late: {idle:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_huge_idle_timeout_neither_panics_nor_expires() {
    let (mut socket, mut peer) =
        pair(ConnectUdpSocketConfig::default().with_idle_timeout(Duration::MAX));
    peer.send_datagram(context0(b"tick")).await.unwrap();
    recv(&mut socket).await.unwrap();
    socket
        .create_sender()
        .send(SendDatagram::new(PEER, b"tock"))
        .await
        .unwrap();
    assert!(peer.recv().await.unwrap().is_some());
    tokio::time::sleep(Duration::from_hours(24 * 365)).await;
    assert_eq!(socket.close_reason(), None);
}
