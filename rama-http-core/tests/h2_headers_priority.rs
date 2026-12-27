//! Observe request HEADERS on the wire, independently of Rama's decoder.
#![expect(clippy::unwrap_used, reason = "test fixtures")]

use rama_core::{
    Service, ServiceInput,
    bytes::Bytes,
    extensions::{Extensions, ExtensionsRef},
};
use rama_http::{
    HeaderMap, Request, Version,
    proto::h2::ext::{
        HeadersDependency, HeadersPriority, ObservedDependency, ReceivedHeadersPriority,
    },
};
use rama_http_core::h2::{Reason, client, frame::Settings, server};
use rama_net::client::pool::{ConnID, ConnectionResult, MultiplexPool, Pool};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};

type Sender = client::SendRequest<Bytes>;

fn request(priority: Option<HeadersPriority>) -> Request<()> {
    let request = Request::builder()
        .uri("https://example.test/")
        .version(Version::HTTP_2)
        .body(())
        .unwrap();
    if let Some(priority) = priority {
        request.extensions().insert(priority);
    }
    request
}

fn weighted(weight: u8) -> HeadersPriority {
    HeadersPriority::new(weight, true, HeadersDependency::ByWeight)
}

async fn connect(builder: client::Builder, settings: &[u8]) -> (Sender, DuplexStream) {
    let (io, mut peer) = duplex(256 * 1024);
    let (sender, connection) = builder.handshake(ServiceInput::new(io)).await.unwrap();
    tokio::spawn(connection);
    peer.write_all(&[0, 0, settings.len() as u8, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    peer.write_all(settings).await.unwrap();
    peer.read_exact(&mut [0; 24]).await.unwrap();
    sender.await_peer_initial_settings().await.unwrap();
    (sender, peer)
}

async fn read_frame(peer: &mut DuplexStream, kind: u8, id: u32) -> (u8, Vec<u8>) {
    loop {
        let mut head = [0; 9];
        peer.read_exact(&mut head).await.unwrap();
        let size = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; size as usize];
        peer.read_exact(&mut payload).await.unwrap();
        if matches!(head[3], 4 | 8) {
            continue;
        }
        assert_eq!(head[3], kind);
        assert_eq!(&head[5..], &id.to_be_bytes());
        return (head[4], payload);
    }
}

async fn check(peer: &mut DuplexStream, id: u32, parent: u32, weight: u8) {
    let (flags, payload) = read_frame(peer, 1, id).await;
    assert_eq!(flags, 0x25);
    assert_eq!(&payload[..4], &(parent | 0x8000_0000).to_be_bytes());
    assert_eq!(payload[4], weight);
}

async fn finish(peer: &mut DuplexStream, id: u32) {
    peer.write_all(&[0, 0, 1, 1, 5]).await.unwrap();
    peer.write_u32(id).await.unwrap();
    peer.write_u8(0x88).await.unwrap(); // indexed :status 200
}

#[tokio::test]
async fn live_parents_follow_wire_order_and_retire_before_handles_drop() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut client, mut peer) = connect(client::Builder::new(), &[]).await;
        let mut handles = Vec::new();
        // First four streams match Chrome 159.0.8154.112 with the document,
        // two fetches and the image all open.
        for (id, weight, parent) in [
            (1, 255, 0),
            (3, 219, 1),
            (5, 219, 3),
            (7, 146, 5),
            (9, 255, 1),
        ] {
            handles.push(
                client
                    .send_request(request(Some(weighted(weight))), true)
                    .unwrap(),
            );
            check(&mut peer, id, parent, weight).await;
        }
        // Remote reset of 5 exposes the previous member of its band.
        peer.write_all(&[0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 8])
            .await
            .unwrap();
        (&mut handles[2].0).await.unwrap_err();
        let canceled = client
            .send_request(request(Some(weighted(219))), true)
            .unwrap();
        check(&mut peer, 11, 3, 219).await;
        drop(canceled);
        read_frame(&mut peer, 3, 11).await;
        handles[1].1.send_reset(Reason::CANCEL);
        read_frame(&mut peer, 3, 3).await;
        finish(&mut peer, 9).await;
        let _response = (&mut handles[4].0).await.unwrap();
        let child = client
            .send_request(request(Some(weighted(219))), true)
            .unwrap();
        check(&mut peer, 13, 1, 219).await;
        drop(child);
        read_frame(&mut peer, 3, 13).await;
        finish(&mut peer, 1).await;
        let _response = (&mut handles[0].0).await.unwrap();
        let _last = client
            .send_request(request(Some(weighted(219))), true)
            .unwrap();
        check(&mut peer, 15, 0, 219).await; // 7 is less important
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn pending_headers_choose_after_the_parent_closes() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut client, mut peer) = connect(client::Builder::new(), &[0, 3, 0, 0, 0, 1]).await;
        let (first, _send) = client
            .send_request(request(Some(weighted(255))), true)
            .unwrap();
        check(&mut peer, 1, 0, 255).await;
        let _pending = client
            .send_request(request(Some(weighted(146))), true)
            .unwrap();
        finish(&mut peer, 1).await;
        first.await.unwrap();
        check(&mut peer, 3, 0, 146).await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn canceled_pending_headers_keep_the_prefix_but_never_become_a_parent() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for explicit in [false, true] {
            let (mut client, mut peer) = connect(client::Builder::new(), &[0, 3, 0, 0, 0, 1]).await;
            let (first, _send) = client
                .send_request(request(Some(weighted(255))), true)
                .unwrap();
            check(&mut peer, 1, 0, 255).await;
            let mut clone = client.clone();
            let (response, mut send) = clone
                .send_request(request(Some(weighted(219))), true)
                .unwrap();
            if explicit {
                send.send_reset(Reason::CANCEL);
            }
            drop((clone, response, send));
            finish(&mut peer, 1).await;
            first.await.unwrap();
            check(&mut peer, 3, 0, 219).await;
            read_frame(&mut peer, 3, 3).await;
            let _next = client
                .send_request(request(Some(weighted(146))), true)
                .unwrap();
            check(&mut peer, 5, 0, 146).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn queued_headers_observe_the_first_settings_at_write_time() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (io, mut peer) = duplex(16_384);
        let (mut sender, connection) = client::Builder::new()
            .with_initial_max_send_streams(0)
            .handshake::<_, Bytes>(ServiceInput::new(io))
            .await
            .unwrap();
        let _pending = sender
            .send_request(request(Some(weighted(255))), true)
            .unwrap();
        tokio::spawn(connection);
        peer.read_exact(&mut [0; 24]).await.unwrap();
        peer.write_all(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 1])
            .await
            .unwrap();
        assert_eq!(read_frame(&mut peer, 1, 1).await.0, 5);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn negotiated_priority_does_not_change_hpack_or_trailers() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut baseline = None;
        for (local, remote, enabled) in [
            (None, None, true),
            (None, Some(0), true),
            (None, Some(1), false),
            (Some(1), None, false),
        ] {
            let settings = remote.map(|v| [0, 9, 0, 0, 0, v]);
            let mut builder = client::Builder::new();
            if let Some(value) = local {
                builder.set_no_rfc7540_priorities(value);
            }
            let (mut client, mut peer) = connect(builder, settings.as_slice().as_flattened()).await;
            let root = HeadersPriority::new(15, false, HeadersDependency::Root);
            let mut profile = weighted(255);
            profile.send_when_locally_disabled = true;
            let mut persistent = profile;
            persistent.send_when_peer_disabled = true;
            let mut senders = vec![];
            for (id, priority) in [
                (1, None),
                (3, Some(root)),
                (5, Some(profile)),
                (7, Some(persistent)),
            ] {
                let (response, mut send) = client.send_request(request(priority), false).unwrap();
                let (flags, bytes) = read_frame(&mut peer, 1, id).await;
                let prefix: &[u8] = match id {
                    3 if enabled => &[0, 0, 0, 0, 15],
                    5 if remote != Some(1) => &[128, 0, 0, 0, 255],
                    7 if remote != Some(1) => &[128, 0, 0, 5, 255],
                    7 => &[128, 0, 0, 0, 255],
                    _ => &[],
                };
                assert_eq!(flags, if prefix.is_empty() { 4 } else { 0x24 });
                assert!(bytes.starts_with(prefix));
                senders.push((response, bytes[prefix.len()..].to_vec()));
                send.send_trailers(HeaderMap::new()).unwrap();
                assert_eq!(read_frame(&mut peer, 1, id).await, (5, vec![]));
            }
            let blocks: Vec<_> = senders.into_iter().map(|(_, block)| block).collect();
            assert_eq!(baseline.get_or_insert_with(|| blocks.clone()), &blocks);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn observe_only_signals_after_the_settings_ack_as_opted_out() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (mut client, io) = duplex(16_384);
        client
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .unwrap();
        client
            .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut settings = Settings::default();
        settings.config.no_rfc7540_priorities = Some(1);
        let mut server = server::Builder::new()
            .with_observe_early_frames(true)
            .with_initial_settings(settings.into())
            .handshake::<_, Bytes>(ServiceInput::new(io))
            .await
            .unwrap();
        let mut responses = Vec::new();
        for (stream, parent, dependency, after_opt_out) in [
            (1, 0, ObservedDependency::Unresolved, false),
            (3, 1, ObservedDependency::ByWeight, true),
            (5, 0, ObservedDependency::Root, true),
            (7, 0, ObservedDependency::Unresolved, true),
        ] {
            if stream == 3 {
                client
                    .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
            if stream == 7 {
                // Standalone PRIORITY on stream 5 invalidates the live weights.
                client
                    .write_all(&[0, 0, 5, 2, 0, 0, 0, 0, 5, 0, 0, 0, 0, 1])
                    .await
                    .unwrap();
            }
            // Exclusive dependency, then indexed GET, https, / and literal :authority.
            client
                .write_all(&[
                    0, 0, 11, 1, 0x25, 0, 0, 0, stream, 128, 0, 0, parent, 219, 0x82, 0x87, 0x84,
                    0x01, 1, b'a',
                ])
                .await
                .unwrap();
            let (req, reply) = server.accept().await.unwrap().unwrap();
            assert_eq!(
                req.extensions().get_ref::<ReceivedHeadersPriority>(),
                Some(&ReceivedHeadersPriority::Signaled {
                    weight: 219,
                    exclusive: true,
                    dependency,
                    after_opt_out
                })
            );
            responses.push(reply);
        }
    })
    .await
    .unwrap();
}

#[derive(ExtensionsRef)]
struct Upstream {
    sender: Sender,
    extensions: Extensions,
}

impl Service<Request<()>> for Upstream {
    type Output = (
        client::ResponseFuture,
        rama_http_core::h2::SendStream<Bytes>,
    );
    type Error = rama_http_core::h2::Error;

    async fn serve(&self, req: Request<()>) -> Result<Self::Output, Self::Error> {
        self.sender.clone().send_request(req, true)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Route(u8);
impl ConnID for Route {}

#[tokio::test]
async fn relay_recomputes_parents_on_each_upstream_connection() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let (io, ingress) = duplex(16_384);
        let (mut browser, driver) = client::Builder::new()
            .try_with_initial_stream_id(7)
            .unwrap()
            .handshake::<_, Bytes>(ServiceInput::new(io))
            .await
            .unwrap();
        tokio::spawn(driver);
        let mut relay = server::Builder::new()
            .with_observe_early_frames(true)
            .handshake::<_, Bytes>(ServiceInput::new(ingress))
            .await
            .unwrap();
        let _nav = browser
            .send_request(request(Some(weighted(255))), true)
            .unwrap();
        let _img = browser
            .send_request(request(Some(weighted(146))), true)
            .unwrap();
        let _first = relay.accept().await.unwrap().unwrap();
        let (req, reply) = relay.accept().await.unwrap().unwrap();
        assert_eq!(u32::from(reply.stream_id()), 9);
        let observed = req.extensions().get_ref::<ReceivedHeadersPriority>();
        // Stream 7 is the only live candidate on ingress.
        assert_eq!(
            observed,
            Some(&ReceivedHeadersPriority::Signaled {
                weight: 146,
                exclusive: true,
                dependency: ObservedDependency::ByWeight,
                after_opt_out: false,
            })
        );
        assert!(!req.extensions().contains::<HeadersPriority>());
        req.extensions().insert(weighted(146));
        let req = req.map(|_| ());
        let ((a, mut peer_a), (b, mut peer_b)) = tokio::join!(
            connect(client::Builder::new(), &[]),
            connect(client::Builder::new(), &[])
        );
        let pool = MultiplexPool::new();
        let ext = Extensions::new();
        for (route, sender) in [(Route(1), a), (Route(2), b)] {
            let ConnectionResult::CreatePermit(permit) =
                pool.get_conn(&route, &ext, None).await.unwrap()
            else {
                panic!("unexpected pool hit");
            };
            let upstream = Upstream {
                sender,
                extensions: Extensions::new(),
            };
            drop(pool.create(route, upstream, permit, &ext).await.unwrap());
        }
        let checkout = async |route| {
            let ConnectionResult::Connection(conn) =
                pool.get_conn(&Route(route), &ext, None).await.unwrap()
            else {
                panic!("missing connection");
            };
            conn
        };
        let first = checkout(1).await;
        let _parent = first.serve(request(Some(weighted(255)))).await.unwrap();
        check(&mut peer_a, 1, 0, 255).await;
        let (shared, replacement) = tokio::join!(checkout(1), checkout(2));
        let _child = shared.serve(req.clone()).await.unwrap();
        let _retry = replacement.serve(req).await.unwrap();
        tokio::join!(check(&mut peer_a, 3, 1, 146), check(&mut peer_b, 1, 0, 146));
    })
    .await
    .unwrap();
}

/// Batched multiplexed round trips. Run each with --ignored --nocapture
/// to compare process CPU time as well as elapsed time.
#[tokio::test]
#[ignore = "timing measurement"]
async fn concurrent_headers_disabled() {
    measure_headers(false).await;
}

#[tokio::test]
#[ignore = "timing measurement"]
async fn concurrent_headers_enabled() {
    measure_headers(true).await;
}

async fn measure_headers(enabled: bool) {
    for width in [100, 1000] {
        let (mut client, mut peer) = connect(client::Builder::new(), &[0, 3, 0, 0, 4, 0]).await;
        let mut next = 1;
        let mut samples = Vec::new();
        for _ in 0..7 {
            let start = Instant::now();
            for _ in 0..(10_000 / width) {
                let mut responses = Vec::with_capacity(width);
                for i in 0..width {
                    let priority = enabled.then(|| weighted([255, 219, 146][i % 3]));
                    responses.push(client.send_request(request(priority), true).unwrap());
                }
                for _ in 0..width {
                    let _ = read_frame(&mut peer, 1, next).await;
                    finish(&mut peer, next).await;
                    next += 2;
                }
                for (response, _) in responses {
                    response.await.unwrap();
                }
            }
            samples.push(start.elapsed().as_nanos() / 10_000);
        }
        samples.sort_unstable();
        eprintln!(
            "width={width} enabled={enabled} median={} ns/request",
            samples[3]
        );
    }
}
