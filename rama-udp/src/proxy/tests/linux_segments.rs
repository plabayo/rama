//! Real loopback sockets: a GRO read relayed as one GSO send
//! must still reach the origin as the datagrams the client sent.
//!
//! The origin has no `UDP_GRO`, so the kernel splits what it
//! gets: the check does not trust rama's own segmenting. Run
//! with `--nocapture` to see the segment count of each send.

use std::{
    io::IoSliceMut,
    net::SocketAddr,
    num::NonZeroUsize,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use parking_lot::Mutex;
use rama_core::{
    Service as _, error::BoxError, graceful::WeakScope, io::Bridge, service::service_fn,
};
use rama_net::{address::SocketAddress, stream::Socket};
use rama_utils::octets::kib;
use tokio::{sync::mpsc, task::JoinHandle, time::timeout};

use crate::{
    DatagramCapabilities, DatagramDemux, DatagramError, DatagramMetadata, DatagramSender,
    DatagramSenderExt as _, DatagramSocket, DatagramSocketExt as _, DemuxBytes, DemuxConfig,
    DemuxedSocket, SendDatagram, UdpPacketSender, UdpPacketSocket, UdpSocket,
    proxy::{DatagramForwardError, DatagramForwardService, EcnPolicy, PacketErrorPolicy, Peer},
};

const LIMIT: Duration = Duration::from_secs(10);
/// Long enough for a stray datagram to show up on loopback.
const QUIET: Duration = Duration::from_millis(250);

/// `(segment count, accepted)` of each relay send to the origin.
type Sends = Arc<Mutex<Vec<(usize, bool)>>>;

#[derive(Debug)]
struct Recorded {
    inner: UdpPacketSocket,
    sends: Sends,
}

#[derive(Debug)]
struct RecordedSender {
    inner: UdpPacketSender,
    sends: Sends,
}

impl Socket for Recorded {
    fn local_addr(&self) -> std::io::Result<SocketAddress> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> std::io::Result<SocketAddress> {
        self.inner.peer_addr()
    }
}

impl DatagramSocket for Recorded {
    type Sender = RecordedSender;
    fn create_sender(&self) -> Self::Sender {
        RecordedSender {
            inner: self.inner.create_sender(),
            sends: self.sends.clone(),
        }
    }
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        self.inner.poll_recv(cx, buffers, metadata)
    }
}

impl DatagramSender for RecordedSender {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        let sent = ready!(self.inner.poll_send(cx, datagram));
        self.sends
            .lock()
            .push((datagram.segment_count(), sent.is_ok()));
        Poll::Ready(sent)
    }
    fn capabilities(&self) -> DatagramCapabilities {
        self.inner.capabilities()
    }
}

async fn bind() -> UdpPacketSocket {
    UdpPacketSocket::bind(SocketAddress::local_ipv4(0))
        .await
        .unwrap()
}

fn service(buffer: usize) -> DatagramForwardService {
    DatagramForwardService::new(NonZeroUsize::new(buffer).unwrap(), EcnPolicy::Preserve)
}

/// Tagged so a misattributed or reordered datagram shows.
fn datagram(peer: u8, index: u8, len: usize) -> Vec<u8> {
    let mut bytes = vec![peer ^ index; len];
    if len >= 2 {
        bytes[0] = peer;
        bytes[1] = index;
    }
    bytes
}

/// Without GSO the group goes out as separate sends: boundaries
/// can still be checked, the segmented relay path cannot.
async fn send_group(
    offload: Offload,
    client: &UdpPacketSocket,
    to: SocketAddress,
    datagrams: &[Vec<u8>],
) {
    // A stride covering the whole payload is no segmented send.
    if !offload.segmented_send || datagrams.len() < 2 {
        return send_each(client, to, datagrams).await;
    }
    let stride = datagrams[0].len();
    assert!(datagrams.iter().all(|d| !d.is_empty() && d.len() <= stride));
    let payload = datagrams.concat();
    client
        .create_sender()
        .send(SendDatagram::new(to, &payload).with_segment_size(NonZeroUsize::new(stride).unwrap()))
        .await
        .unwrap();
}

async fn send_each(client: &UdpPacketSocket, to: SocketAddress, datagrams: &[Vec<u8>]) {
    let mut sender = client.create_sender();
    for datagram in datagrams {
        sender.send(SendDatagram::new(to, datagram)).await.unwrap();
    }
}

/// Waiting past `count` catches a duplicate or a late split.
async fn receive(origin: &UdpSocket, count: usize) -> Vec<(SocketAddr, Vec<u8>)> {
    let mut buffer = vec![0; kib(64)];
    let mut received = Vec::with_capacity(count);
    while received.len() < count {
        let (len, from) = timeout(LIMIT, origin.recv_from(&mut buffer))
            .await
            .unwrap_or_else(|_| panic!("only {} of {count} datagrams arrived", received.len()))
            .unwrap();
        received.push((from, buffer[..len].to_vec()));
    }
    if let Ok(extra) = timeout(QUIET, origin.recv_from(&mut buffer)).await {
        let (len, from) = extra.unwrap();
        panic!("an extra {len} byte datagram arrived from {from} after {received:?}");
    }
    received
}

fn payloads(received: Vec<(SocketAddr, Vec<u8>)>) -> Vec<Vec<u8>> {
    received.into_iter().map(|(_, payload)| payload).collect()
}

/// What this kernel offers on loopback. CI may run where GSO is
/// refused (old kernels, qemu-user): there the tests degrade to
/// boundary checks rather than fail on a missing precondition.
#[derive(Debug, Clone, Copy)]
struct Offload {
    segmented_send: bool,
    coalesced_read: bool,
}

impl Offload {
    const NONE: Self = Self {
        segmented_send: false,
        coalesced_read: false,
    };

    async fn probe() -> Self {
        let offload = Self::probe_kernel().await;
        if !offload.coalesced_read {
            eprintln!(
                "NOTE: no coalesced read ({offload:?}): the segmented \
                 relay path is NOT exercised, only boundaries are checked"
            );
        }
        offload
    }

    async fn probe_kernel() -> Self {
        let mut receiver = bind().await;
        let client = bind().await;
        if client.capabilities().max_send_segments == 1 {
            return Self::NONE;
        }
        let group = [vec![1; 1000], vec![2; 1000], vec![3; 10]];
        let payload = group.concat();
        let stride = NonZeroUsize::new(1000).unwrap();
        let to = receiver.local_addr().unwrap();
        let datagram = SendDatagram::new(to, &payload).with_segment_size(stride);
        if let Err(error) = client.create_sender().send(datagram).await {
            // Only a refusal that turns GSO off is an
            // environment gap; any other error is a failure.
            assert_eq!(client.capabilities().max_send_segments, 1, "{error}");
            return Self::NONE;
        }
        let mut buffer = vec![0; kib(64)];
        let metadata = timeout(LIMIT, receiver.recv(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        let coalesced_read = metadata.segment_size.is_some();
        if coalesced_read {
            let read: Vec<_> = metadata.segments(&buffer[..metadata.len]).collect();
            assert_eq!(read, group.each_ref().map(Vec::as_slice));
        }
        Self {
            segmented_send: true,
            coalesced_read,
        }
    }
}

/// Uncoalesced, only the datagram total says nothing was lost or
/// merged.
fn assert_sends(case: &str, coalesced: bool, sends: &Sends, expected: &[usize]) {
    let sends = std::mem::take(&mut *sends.lock());
    eprintln!("{case}: relay sends as (segments, accepted): {sends:?}");
    if coalesced {
        let expected: Vec<_> = expected.iter().map(|&count| (count, true)).collect();
        assert_eq!(sends, expected, "{case}");
    } else {
        assert!(sends.iter().all(|&(_, sent)| sent), "{case}");
        let total: usize = sends.iter().map(|&(count, _)| count).sum();
        assert_eq!(total, expected.iter().sum::<usize>(), "{case}");
    }
}

struct Relay {
    client: UdpPacketSocket,
    to_relay: SocketAddress,
    origin: UdpSocket,
    sends: Sends,
    forwarding: JoinHandle<Result<(), DatagramForwardError>>,
}

impl Relay {
    async fn start(service: DatagramForwardService) -> Self {
        let client = bind().await;
        let ingress = bind().await;
        let to_relay = ingress.local_addr().unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sends = Sends::default();
        let ingress = Peer {
            socket: ingress,
            address: client.local_addr().unwrap(),
            source_ip: None,
        };
        let egress = Peer {
            socket: Recorded {
                inner: bind().await,
                sends: sends.clone(),
            },
            address: origin.local_addr().unwrap().into(),
            source_ip: None,
        };
        let forwarding =
            tokio::spawn(async move { service.serve(Bridge::datagrams(ingress, egress)).await });
        Self {
            client,
            to_relay,
            origin,
            sends,
            forwarding,
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.forwarding.abort();
    }
}

#[tokio::test]
async fn a_short_last_datagram_ends_its_relayed_group() {
    timeout(Duration::from_secs(30), async {
        let offload = Offload::probe().await;
        let relay = Relay::start(service(kib(64))).await;
        let burst: Vec<_> = (0..6)
            .map(|index| datagram(1, index, if index == 5 { 300 } else { 1200 }))
            .collect();

        send_group(offload, &relay.client, relay.to_relay, &burst).await;
        assert_eq!(payloads(receive(&relay.origin, 6).await), burst);
        let case = "5x1200+300 as one GSO send";
        assert_sends(case, offload.coalesced_read, &relay.sends, &[6]);

        // Loopback has no GRO engine of its own: separate
        // sends should stay separate reads, but that is not
        // ours to pin.
        send_each(&relay.client, relay.to_relay, &burst).await;
        assert_eq!(payloads(receive(&relay.origin, 6).await), burst);
        let sends = std::mem::take(&mut *relay.sends.lock());
        eprintln!("5x1200+300 as separate sends: relay sends {sends:?}");
        assert!(sends.iter().all(|&(_, sent)| sent));
        assert_eq!(sends.iter().map(|&(count, _)| count).sum::<usize>(), 6);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn an_empty_datagram_between_groups_stays_one_empty_datagram() {
    timeout(Duration::from_secs(30), async {
        let offload = Offload::probe().await;
        let relay = Relay::start(service(kib(64))).await;
        let before: Vec<_> = (0..3).map(|index| datagram(2, index, 1000)).collect();
        let after = vec![
            datagram(2, 4, 1000),
            datagram(2, 5, 1000),
            datagram(2, 6, 10),
        ];

        send_group(offload, &relay.client, relay.to_relay, &before).await;
        send_each(&relay.client, relay.to_relay, &[vec![]]).await;
        send_group(offload, &relay.client, relay.to_relay, &after).await;
        let expected = [before.clone(), vec![vec![]], after].concat();
        assert_eq!(payloads(receive(&relay.origin, 7).await), expected);
        let case = "group, empty, group";
        assert_sends(case, offload.coalesced_read, &relay.sends, &[3, 1, 3]);

        let separate = [datagram(2, 7, 500), vec![], datagram(2, 8, 500)];
        send_each(&relay.client, relay.to_relay, &separate).await;
        assert_eq!(payloads(receive(&relay.origin, 3).await), separate);
        assert_sends(
            "500, empty, 500 sent separately",
            true,
            &relay.sends,
            &[1, 1, 1],
        );
    })
    .await
    .unwrap();
}

/// A shared ingress is only relayed per peer behind a demux, so
/// that is the setup a misattributed group would show up in.
#[tokio::test]
async fn interleaved_peers_on_one_listener_keep_their_own_datagrams() {
    timeout(Duration::from_secs(30), async {
        let offload = Offload::probe().await;
        let listener = bind().await;
        let listening = listener.local_addr().unwrap();
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_address: SocketAddress = origin.local_addr().unwrap().into();
        let (associations, mut opened) = mpsc::unbounded_channel();
        let demux = DatagramDemux::new(
            listener,
            DemuxConfig {
                associations: NonZeroUsize::new(4).unwrap(),
                queue: NonZeroUsize::new(64).unwrap(),
                idle_timeout: Duration::from_secs(30),
                bytes: DemuxBytes::new(
                    NonZeroUsize::new(kib(64)).unwrap(),
                    NonZeroUsize::new(kib(256)).unwrap(),
                    NonZeroUsize::new(kib(1024)).unwrap(),
                )
                .unwrap(),
            },
        );
        let forward = service(kib(64));
        let serving = tokio::spawn(demux.serve(
            WeakScope::detached(),
            service_fn(move |association: DemuxedSocket<UdpPacketSender>| {
                let associations = associations.clone();
                async move {
                    let client = association.peer_addr()?;
                    let egress = bind().await;
                    let sends = Sends::default();
                    associations
                        .send((egress.local_addr()?, client, sends.clone()))
                        .unwrap();
                    let ingress = Peer {
                        socket: association,
                        address: client,
                        source_ip: None,
                    };
                    let egress = Peer {
                        socket: Recorded {
                            inner: egress,
                            sends,
                        },
                        address: origin_address,
                        source_ip: None,
                    };
                    forward.serve(Bridge::datagrams(ingress, egress)).await?;
                    Ok::<_, BoxError>(())
                }
            }),
        ));

        let clients = [bind().await, bind().await];
        let mut sent: [Vec<Vec<u8>>; 2] = Default::default();
        for round in 0..4 {
            for (peer, client) in clients.iter().enumerate() {
                let tag = peer as u8 + 10;
                // Distinct strides: a cut at the other's shows.
                let (stride, count, last) = if peer == 0 {
                    (1100, 4, 700)
                } else {
                    (900, 3, 100)
                };
                let index = |i: usize| (round * 8 + i) as u8;
                let group: Vec<_> = (0..count)
                    .map(|i| datagram(tag, index(i), if i == count - 1 { last } else { stride }))
                    .collect();
                send_group(offload, client, listening, &group).await;
                sent[peer].extend(group);
                let single = datagram(tag, index(count), 64 + peer);
                send_each(client, listening, std::slice::from_ref(&single)).await;
                sent[peer].push(single);
            }
        }

        let received = receive(&origin, sent[0].len() + sent[1].len()).await;
        let mut associations = Vec::new();
        for _ in 0..2 {
            associations.push(timeout(LIMIT, opened.recv()).await.unwrap().unwrap());
        }
        assert!(opened.try_recv().is_err(), "one association per client");
        for (peer, client) in clients.iter().enumerate() {
            let client = client.local_addr().unwrap();
            let (egress, _, sends) = associations
                .iter()
                .find(|(_, of, _)| *of == client)
                .expect("an association for every client");
            let stream: Vec<_> = received
                .iter()
                .filter(|(from, _)| SocketAddress::from(*from) == *egress)
                .map(|(_, payload)| payload.clone())
                .collect();
            assert_eq!(
                stream, sent[peer],
                "peer {peer} stream intact and only its own"
            );
            let count = if peer == 0 { 4 } else { 3 };
            let expected = [count, 1].repeat(4);
            let case = format!("peer {peer} via demux");
            assert_sends(&case, offload.coalesced_read, sends, &expected);
        }
        serving.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_truncated_read_is_never_forwarded_in_part() {
    timeout(Duration::from_secs(30), async {
        let offload = Offload::probe().await;
        // Uncoalesced, these 1000 byte datagrams each fit the
        // buffer: only a GRO read makes the group truncated.
        let group: Vec<_> = (0..4).map(|index| datagram(3, index, 1000)).collect();
        let group = offload.coalesced_read.then_some(group);

        if let Some(group) = &group {
            // The relay relies on the kernel truncating a group
            // as a whole rather than splitting it at a boundary.
            let mut receiver = bind().await;
            let client = bind().await;
            send_group(offload, &client, receiver.local_addr().unwrap(), group).await;
            let mut small = vec![0; 2048];
            let metadata = timeout(LIMIT, receiver.recv(&mut small))
                .await
                .unwrap()
                .unwrap();
            eprintln!(
                "4x1000 group into 2048 bytes: len {}, original_len {}, \
                 segment_size {:?}, truncated {}",
                metadata.len, metadata.original_len, metadata.segment_size, metadata.truncated
            );
            assert!(metadata.truncated);
            assert!(metadata.validate(small.len()).is_err());
        }

        let fits: Vec<_> = (4..6).map(|index| datagram(3, index, 1000)).collect();
        let oversized = datagram(3, 9, 3000);
        let first = datagram(3, 20, 100);
        let last = datagram(3, 21, 100);

        let relay =
            Relay::start(service(2048).with_packet_errors(PacketErrorPolicy::DropPacketLocal))
                .await;
        if let Some(group) = &group {
            send_group(offload, &relay.client, relay.to_relay, group).await;
        }
        send_each(&relay.client, relay.to_relay, std::slice::from_ref(&first)).await;
        send_group(offload, &relay.client, relay.to_relay, &fits).await;
        send_each(
            &relay.client,
            relay.to_relay,
            &[oversized.clone(), last.clone()],
        )
        .await;
        let expected = [vec![first], fits, vec![last]].concat();
        assert_eq!(payloads(receive(&relay.origin, 4).await), expected);
        let case = "drop truncated";
        assert_sends(case, offload.coalesced_read, &relay.sends, &[1, 2, 1]);
        assert!(!relay.forwarding.is_finished());

        // The default policy ends forwarding before any send.
        for input in group.into_iter().chain([vec![oversized]]) {
            let mut relay = Relay::start(service(2048)).await;
            send_group(offload, &relay.client, relay.to_relay, &input).await;
            let result = timeout(LIMIT, &mut relay.forwarding)
                .await
                .unwrap()
                .unwrap();
            let case = format!("{} datagram(s): {result:?}", input.len());
            assert!(
                matches!(result, Err(DatagramForwardError::Truncated)),
                "{case}"
            );
            assert!(payloads(receive(&relay.origin, 0).await).is_empty());
            assert!(relay.sends.lock().is_empty(), "{case}");
        }
    })
    .await
    .unwrap();
}
