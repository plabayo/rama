//! A handler's UDP passthrough, relayed untouched by the engine.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    num::NonZeroU32,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use rama_core::error::BoxError;
use rama_net::address::{HostWithPort, SocketAddress, SocketAddressV6};

use super::common::*;
use crate::tproxy::engine::passthrough::{SOLICITED_PEERS, SolicitedPeers};
use crate::{
    Datagram,
    tproxy::{
        TransparentProxyConfig, TransparentProxyFlowMeta, TransparentProxyFlowProtocol, engine::*,
    },
};

const REPLY_TIMEOUT: Duration = Duration::from_secs(3);

/// Loopback peers on `count` ports, each answering every datagram with `prefix` and the
/// datagram, from its own port or, with `answer_from_other_port`, from another one.
struct EchoPeers {
    addrs: Vec<SocketAddr>,
    other_port: Option<SocketAddr>,
    sources: Arc<Mutex<Vec<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl EchoPeers {
    fn spawn(count: usize, prefix: &'static [u8], answer_from_other_port: bool) -> Self {
        Self::spawn_on(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            count,
            prefix,
            answer_from_other_port,
        )
    }

    fn spawn_on(
        ip: IpAddr,
        count: usize,
        prefix: &'static [u8],
        answer_from_other_port: bool,
    ) -> Self {
        let bind = || {
            let socket = UdpSocket::bind((ip, 0)).expect("bind echo peer");
            socket.set_nonblocking(true).expect("nonblocking echo peer");
            socket
        };
        let sockets: Vec<_> = (0..count).map(|_| bind()).collect();
        let addrs = sockets
            .iter()
            .map(|socket| socket.local_addr().expect("echo peer address"))
            .collect();
        let other = answer_from_other_port.then(bind);
        let other_port = other
            .as_ref()
            .map(|socket| socket.local_addr().expect("answering address"));
        let sources = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let sources = sources.clone();
            let stop = stop.clone();
            move || {
                let mut buf = [0u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    let mut idle = true;
                    for socket in &sockets {
                        if let Ok((n, source)) = socket.recv_from(&mut buf) {
                            idle = false;
                            sources.lock().push(source);
                            let mut reply = prefix.to_vec();
                            reply.extend_from_slice(&buf[..n]);
                            _ = other.as_ref().unwrap_or(socket).send_to(&reply, source);
                        }
                    }
                    if idle {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        });
        Self {
            addrs,
            other_port,
            sources,
            stop,
            thread: Some(thread),
        }
    }

    fn one(prefix: &'static [u8]) -> Self {
        Self::spawn(1, prefix, false)
    }

    fn addr(&self) -> SocketAddr {
        self.addrs[0]
    }

    /// The egress addresses the relay sent from so far.
    fn sources(&self) -> Vec<SocketAddr> {
        self.sources.lock().clone()
    }
}

impl Drop for EchoPeers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            _ = thread.join();
        }
    }
}

/// Whether a socket still holds `port`: a relay egress socket is bound without address reuse.
fn port_in_use(port: u16) -> bool {
    UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).is_err()
}

/// Wait for the egress socket on `port` to close.
fn assert_port_released(port: u16) {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    while port_in_use(port) {
        assert!(
            Instant::now() < deadline,
            "the relay kept its egress socket"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

type Replies = mpsc::Receiver<(Vec<u8>, Option<SocketAddr>)>;

struct RelayedFlow {
    session: TransparentProxyUdpSession,
    replies: Replies,
    closed: mpsc::Receiver<()>,
}

/// Open a UDP flow to `remote` and activate it; `None` unless the engine intercepted it.
fn open_flow<H: TransparentProxyHandler>(
    engine: &TransparentProxyEngine<H>,
    meta: TransparentProxyFlowMeta,
) -> Option<RelayedFlow> {
    let (reply_tx, replies) = mpsc::channel();
    let (closed_tx, closed) = mpsc::channel();
    let SessionFlowAction::Intercept(mut session) = engine.new_udp_session(
        meta,
        move |datagram: Datagram| _ = reply_tx.send((datagram.payload.to_vec(), datagram.peer)),
        |_| {},
        move || _ = closed_tx.send(()),
    ) else {
        return None;
    };
    session.activate();
    Some(RelayedFlow {
        session,
        replies,
        closed,
    })
}

fn udp_meta(flow_id: u64, remote: SocketAddr) -> TransparentProxyFlowMeta {
    let mut meta = TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp)
        .with_remote_endpoint(HostWithPort::from(remote));
    meta.flow_id = flow_id;
    meta
}

impl RelayedFlow {
    fn roundtrip(&mut self, payload: &[u8], destination: SocketAddr) -> (Vec<u8>, SocketAddr) {
        self.session.on_client_datagram(payload, Some(destination));
        let (reply, source) = self
            .replies
            .recv_timeout(REPLY_TIMEOUT)
            .expect("relayed reply");
        (reply, source.expect("a relayed reply names its source"))
    }
}

fn passthrough_engine() -> TransparentProxyEngine<TestHandler> {
    build_engine(TestHandler::passthrough())
}

/// The one source port the relay used for every datagram so far.
fn single_source_port(sources: &[SocketAddr]) -> u16 {
    let port = sources.first().expect("the relay sent a datagram").port();
    assert!(
        sources.iter().all(|source| source.port() == port),
        "one flow must keep one source port: {sources:?}"
    );
    port
}

#[test]
fn udp_handler_passthrough_relays_datagrams_untouched() {
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let mut flow = open_flow(&engine, udp_meta(0xFA55_0001, peer.addr()))
        .expect("a UDP passthrough is intercepted by the relay");

    let payload = [0u8, 1, 2, 0xFF, b'x'];
    assert_eq!(
        flow.roundtrip(&payload, peer.addr()),
        (payload.to_vec(), peer.addr())
    );
    assert_eq!(flow.roundtrip(&[], peer.addr()), (Vec::new(), peer.addr()));

    let drops = engine.udp_drop_counts().passthrough_relay;
    assert_eq!(
        (
            drops.no_destination,
            drops.egress_send,
            drops.egress_receive
        ),
        (0, 0, 0)
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_keeps_one_source_port_for_every_destination() {
    let peer_a = EchoPeers::one(b"A:");
    let peer_b = EchoPeers::one(b"B:");
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_0002, peer_a.addr())).expect("relayed passthrough");

    for _ in 0..2 {
        assert_eq!(
            flow.roundtrip(b"ping", peer_a.addr()),
            (b"A:ping".to_vec(), peer_a.addr())
        );
        assert_eq!(
            flow.roundtrip(b"ping", peer_b.addr()),
            (b"B:ping".to_vec(), peer_b.addr())
        );
    }
    assert_eq!(
        single_source_port(&peer_a.sources()),
        single_source_port(&peer_b.sources()),
        "both destinations must see the app's one source port"
    );

    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_keeps_one_source_port_across_address_families() {
    if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        eprintln!("skipping: no IPv6 loopback");
        return;
    }
    let v4 = EchoPeers::one(b"4:");
    let v6 = EchoPeers::spawn_on(IpAddr::V6(Ipv6Addr::LOCALHOST), 1, b"6:", false);
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_000C, v4.addr())).expect("relayed passthrough");
    assert_eq!(
        flow.roundtrip(b"x", v4.addr()),
        (b"4:x".to_vec(), v4.addr())
    );
    assert_eq!(
        flow.roundtrip(b"x", v6.addr()),
        (b"6:x".to_vec(), v6.addr())
    );
    assert_eq!(
        single_source_port(&v4.sources()),
        single_source_port(&v6.sources())
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_matches_a_v4_mapped_destination_to_its_v4_source() {
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_000E, peer.addr())).expect("relayed passthrough");
    let mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
        peer.addr().port(),
    );
    assert_eq!(
        flow.roundtrip(b"mapped", mapped),
        (b"mapped".to_vec(), peer.addr())
    );
    assert_eq!(engine.udp_drop_counts().passthrough_relay.unsolicited, 0);
    flow.session.on_client_close();
    engine.stop(0);
}

fn ipv6_loopback() -> bool {
    UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

/// Wait until the relay counted `expected` unsolicited datagrams.
fn await_unsolicited<H: TransparentProxyHandler>(
    engine: &TransparentProxyEngine<H>,
    expected: u64,
) {
    let deadline = Instant::now() + REPLY_TIMEOUT;
    while engine.udp_drop_counts().passthrough_relay.unsolicited < expected {
        assert!(
            Instant::now() < deadline,
            "the unsolicited datagram was not counted"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A flow that has only talked to `::1`, and a stranger on `127.0.0.1` who knows its port.
fn flow_with_stranger(
    engine: &TransparentProxyEngine<TestHandler>,
    flow_id: u64,
) -> (RelayedFlow, EchoPeers, UdpSocket, SocketAddr) {
    let rendezvous = EchoPeers::spawn_on(IpAddr::V6(Ipv6Addr::LOCALHOST), 1, b"", false);
    let mut flow = open_flow(engine, udp_meta(flow_id, rendezvous.addr())).expect("relayed");
    flow.session.on_client_datagram(b"where am i", None);
    assert_eq!(
        flow.replies.recv_timeout(REPLY_TIMEOUT).unwrap(),
        (b"where am i".to_vec(), Some(rendezvous.addr()))
    );
    let egress = SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        single_source_port(&rendezvous.sources()),
    ));
    let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind stranger");
    stranger
        .set_read_timeout(Some(REPLY_TIMEOUT))
        .expect("stranger read timeout");
    (flow, rendezvous, stranger, egress)
}

#[test]
fn udp_relay_drops_a_peer_the_app_never_sent_to() {
    if !ipv6_loopback() {
        eprintln!("skipping: no IPv6 loopback");
        return;
    }
    let engine = passthrough_engine();
    let (mut flow, _rendezvous, stranger, egress) = flow_with_stranger(&engine, 0xFA55_0003);

    stranger.send_to(b"unasked", egress).expect("stranger send");
    await_unsolicited(&engine, 1);
    assert_eq!(
        flow.replies.try_recv().unwrap_err(),
        mpsc::TryRecvError::Empty
    );

    // once the app sent to the stranger's address, the stranger is answered
    let stranger_addr = stranger.local_addr().expect("stranger address");
    flow.session.on_client_datagram(b"hi", Some(stranger_addr));
    let mut buf = [0u8; 16];
    let (n, from) = stranger.recv_from(&mut buf).expect("the app's datagram");
    assert_eq!((&buf[..n], from.port()), (&b"hi"[..], egress.port()));
    stranger.send_to(b"hello", egress).expect("stranger send");
    assert_eq!(
        flow.replies
            .recv_timeout(REPLY_TIMEOUT)
            .expect("solicited reply"),
        (b"hello".to_vec(), Some(stranger_addr))
    );
    assert_eq!(engine.udp_drop_counts().passthrough_relay.unsolicited, 1);

    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_opens_to_every_source_after_a_multicast_send() {
    if !ipv6_loopback() {
        eprintln!("skipping: no IPv6 loopback");
        return;
    }
    let engine = passthrough_engine();
    let (mut flow, rendezvous, stranger, egress) = flow_with_stranger(&engine, 0xFA55_000D);
    stranger.send_to(b"before", egress).expect("stranger send");
    await_unsolicited(&engine, 1);

    // discovery: answers to a group send come from unicast addresses never named
    flow.session
        .on_client_datagram(b"query", Some(SocketAddr::from(([239, 255, 0, 1], 9))));
    // datagrams are relayed in order: this answer proves the group send was seen
    flow.roundtrip(b"sync", rendezvous.addr());
    stranger.send_to(b"after", egress).expect("stranger send");
    assert_eq!(
        flow.replies
            .recv_timeout(REPLY_TIMEOUT)
            .expect("answer to a group send"),
        (
            b"after".to_vec(),
            Some(stranger.local_addr().expect("stranger address"))
        )
    );

    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn solicited_peers_start_empty() {
    let peers = SolicitedPeers::default();
    assert!(!peers.accepts(SocketAddress::local_ipv4(0)));
}

fn nth_ip(n: usize) -> SocketAddress {
    let n = u32::try_from(n).expect("small index");
    SocketAddress::from((Ipv4Addr::from(0x0A00_0000 + n), 0))
}

#[test]
fn solicited_peers_forget_the_least_recently_sent_beyond_the_cap() {
    let mut peers = SolicitedPeers::default();
    for n in 0..=SOLICITED_PEERS {
        peers.record(nth_ip(n));
    }
    assert!(
        !peers.accepts(nth_ip(0)),
        "the oldest address is filtered again"
    );
    assert!(peers.accepts(nth_ip(1)));
    assert!(
        peers.accepts(nth_ip(SOLICITED_PEERS)),
        "the newest address works"
    );
}

#[test]
fn scoped_and_ordinary_peers_share_the_recency_limit() {
    let mut peers = SolicitedPeers::default();
    let scoped: SocketAddress = "[fe80::1%3]:53".parse().unwrap();
    peers.record(nth_ip(0));
    peers.record(scoped);
    for index in 1..SOLICITED_PEERS {
        peers.record(nth_ip(index));
    }
    assert!(peers.accepts(scoped));
    assert!(!peers.accepts(nth_ip(0)));
    peers.record(nth_ip(SOLICITED_PEERS));
    assert!(!peers.accepts(scoped));
    assert!(peers.accepts(nth_ip(1)));
    assert!(peers.accepts(nth_ip(SOLICITED_PEERS)));
}

#[test]
fn solicited_peers_keep_an_address_the_app_keeps_sending_to() {
    let mut peers = SolicitedPeers::default();
    let resolver = nth_ip(0);
    for n in 1..=4 * SOLICITED_PEERS {
        peers.record(nth_ip(n));
        if n % 64 == 0 {
            peers.record(resolver);
        }
    }
    assert!(
        peers.accepts(resolver),
        "a recent address must survive a spray"
    );
    assert!(!peers.accepts(nth_ip(1)));
    assert!(peers.accepts(nth_ip(4 * SOLICITED_PEERS)));
}

#[test]
fn solicited_peers_open_on_a_multicast_or_broadcast_send() {
    for group in [
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
        IpAddr::V4(Ipv4Addr::BROADCAST),
        IpAddr::V6("ff02::fb".parse().expect("multicast address")),
    ] {
        let mut peers = SolicitedPeers::default();
        peers.record(SocketAddress::new(group, 0));
        assert!(
            peers.accepts(SocketAddress::from(([192, 0, 2, 7], 53))),
            "{group}"
        );
    }
}

#[test]
fn solicited_link_local_peer_is_fixed_to_its_zone_across_ports() {
    let peer = SocketAddress::from(SocketAddressV6::new("fe80::1".parse().unwrap(), 53, 7, 3));
    let mut peers = SolicitedPeers::default();
    let ordinary = nth_ip(0);
    peers.record(ordinary);
    peers.record(peer);
    assert!(peers.accepts(ordinary.with_port(53)));
    assert!(peers.accepts(SocketAddress::from(SocketAddressV6::new(
        "fe80::1".parse().unwrap(),
        5353,
        8,
        3
    ))));
    assert!(!peers.accepts(SocketAddress::from(SocketAddressV6::new(
        "fe80::1".parse().unwrap(),
        5353,
        8,
        4
    ))));
}

#[test]
fn udp_relay_delivers_a_reply_from_another_port() {
    let server = EchoPeers::spawn(1, b"", true);
    let answering = server.other_port.expect("answering port");
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_0004, server.addr())).expect("relayed passthrough");
    assert_eq!(
        flow.roundtrip(b"query", server.addr()),
        (b"query".to_vec(), answering)
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_serves_many_destinations_from_one_socket() {
    const DESTINATIONS: usize = 200;
    let peers = EchoPeers::spawn(DESTINATIONS, b"", false);
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_0005, peers.addr())).expect("relayed passthrough");
    for (index, destination) in peers.addrs.clone().into_iter().enumerate() {
        let payload = index.to_be_bytes();
        assert_eq!(
            flow.roundtrip(&payload, destination),
            (payload.to_vec(), destination)
        );
    }
    let sources = peers.sources();
    assert_eq!(sources.len(), DESTINATIONS);
    single_source_port(&sources);
    let drops = engine.udp_drop_counts();
    assert_eq!(
        (
            drops.ingress_channel_full,
            drops.passthrough_relay.egress_send,
            drops.passthrough_relay.egress_receive
        ),
        (0, 0, 0)
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_sends_a_datagram_without_destination_to_the_flow_remote() {
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_0006, peer.addr())).expect("relayed passthrough");
    flow.session.on_client_datagram(b"connected", None);
    assert_eq!(
        flow.replies.recv_timeout(REPLY_TIMEOUT).expect("reply"),
        (b"connected".to_vec(), Some(peer.addr()))
    );
    flow.session.on_client_close();
    engine.stop(0);
}

/// A handler that leaves `match_udp_flow` to the trait.
#[derive(Clone)]
struct DefaultUdpHandler;

impl TransparentProxyHandler for DefaultUdpHandler {
    fn transparent_proxy_config(&self) -> TransparentProxyConfig {
        TransparentProxyConfig::new()
    }
}

#[test]
fn default_handler_declines_tcp_and_relays_udp() {
    let peer = EchoPeers::one(b"");
    let engine = TransparentProxyEngineBuilder::new(|_| {
        std::future::ready(Ok::<_, BoxError>(DefaultUdpHandler))
    })
    .with_runtime_factory(TestRuntimeFactory)
    .build()
    .expect("build engine");
    assert!(matches!(
        engine.new_tcp_session(
            TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Tcp),
            |_| TcpDeliverStatus::Accepted,
            || {},
            || {},
        ),
        SessionFlowAction::Passthrough
    ));
    let mut flow =
        open_flow(&engine, udp_meta(0xFA55_0007, peer.addr())).expect("relayed default verdict");
    assert_eq!(
        flow.roundtrip(b"default", peer.addr()),
        (b"default".to_vec(), peer.addr())
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_explicit_decline_returns_socket_to_kernel() {
    let engine = TransparentProxyEngineBuilder::new(TestHandlerFactory(TestHandler {
        udp_matcher: Arc::new(|_| FlowAction::Decline),
        ..TestHandler::passthrough()
    }))
    .with_runtime_factory(TestRuntimeFactory)
    .build()
    .expect("build engine");
    let remote = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
    assert!(matches!(
        engine.new_udp_session(udp_meta(0xFA55_0008, remote), |_| {}, |_| {}, || {}),
        SessionFlowAction::Passthrough
    ));
    engine.stop(0);
}

#[test]
fn udp_relay_honours_the_app_bound_interface() {
    let lo0 = rama_net::socket::interfaces()
        .expect("list interfaces")
        .into_iter()
        .find(|iface| iface.name() == "lo0")
        .and_then(|iface| iface.index())
        .and_then(NonZeroU32::new)
        .expect("lo0 has an index");
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let mut meta = udp_meta(0xFA55_0009, peer.addr());
    meta.is_bound = Some(true);
    meta.local_interface_index = Some(lo0.get());
    let mut flow = open_flow(&engine, meta).expect("relayed passthrough");
    assert_eq!(
        flow.roundtrip(b"bound", peer.addr()),
        (b"bound".to_vec(), peer.addr())
    );
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_ends_with_engine_stop() {
    const FLOW_ID: u64 = 0xFA55_000A;
    install_close_capture();
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let budget = engine.udp_ingress_budget_for_test();
    let mut flow = open_flow(&engine, udp_meta(FLOW_ID, peer.addr())).expect("relayed passthrough");
    flow.roundtrip(b"live", peer.addr());
    let egress_port = single_source_port(&peer.sources());
    assert!(
        port_in_use(egress_port),
        "a live relay holds its egress socket"
    );

    engine.stop(0);
    flow.closed
        .recv_timeout(REPLY_TIMEOUT)
        .expect("engine stop closes the relayed flow");
    assert_eq!(flow_close_count(FLOW_ID), 1);
    assert_port_released(egress_port);
    assert_eq!(budget.snapshot().retained_bytes, 0);
    flow.session.on_client_close();
    assert!(flow.closed.try_recv().is_err(), "the flow closes once");
}

#[test]
fn udp_relay_ends_with_an_explicit_idle_timeout() {
    const FLOW_ID: u64 = 0xFA55_000B;
    install_close_capture();
    let peer = EchoPeers::one(b"");
    let engine = TransparentProxyEngineBuilder::new(TestHandlerFactory(TestHandler::passthrough()))
        .with_runtime_factory(TestRuntimeFactory)
        .with_udp_idle_timeout(Duration::from_millis(300))
        .build()
        .expect("build engine");
    let mut flow = open_flow(&engine, udp_meta(FLOW_ID, peer.addr())).expect("relayed passthrough");
    flow.roundtrip(b"before idle", peer.addr());
    let egress_port = single_source_port(&peer.sources());

    flow.closed
        .recv_timeout(REPLY_TIMEOUT)
        .expect("the idle timeout closes the relayed flow");
    assert_eq!(flow_close_reason(FLOW_ID).as_deref(), Some("idle_timeout"));
    assert_port_released(egress_port);
    flow.session.on_client_close();
    engine.stop(0);
}

#[test]
fn udp_relay_keeps_flows_apart() {
    let peer = EchoPeers::one(b"");
    let engine = passthrough_engine();
    let mut flows: Vec<_> = (0..4)
        .map(|index| {
            open_flow(&engine, udp_meta(0xFA55_0100 + index, peer.addr())).expect("relayed flow")
        })
        .collect();
    for (index, flow) in flows.iter_mut().enumerate() {
        let payload = [u8::try_from(index).expect("small index")];
        assert_eq!(
            flow.roundtrip(&payload, peer.addr()),
            (payload.to_vec(), peer.addr())
        );
    }
    for flow in &flows {
        assert!(
            flow.replies.try_recv().is_err(),
            "a reply reached another flow"
        );
    }
    let mut ports: Vec<_> = peer.sources().iter().map(SocketAddr::port).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(
        ports.len(),
        flows.len(),
        "each flow has its own egress port"
    );
    for mut flow in flows {
        flow.session.on_client_close();
    }
    engine.stop(0);
}
