use std::assert_matches;

use super::*;
use crate::proxy::{DatagramRouter, RoutedDatagrams};
use rama_core::graceful::{Cause, Scope, WeakScope};

const CLIENT: SocketAddress = SocketAddress::local_ipv4(1111);
const BACKEND: SocketAddress = SocketAddress::local_ipv4(2222);

struct Routes {
    ingress: usize,
    egress: usize,
}

impl DatagramRouter for Routes {
    #[inline(always)]
    fn max_ingress_payload(&self, meta: &DatagramMetadata) -> usize {
        match meta.interface_index {
            Some(1) => self.ingress / 2,
            _ => self.ingress,
        }
    }

    #[inline(always)]
    fn max_egress_payload(&self, _: &DatagramMetadata) -> usize {
        self.egress
    }

    fn to_egress<'a>(
        &'a mut self,
        peer: SocketAddress,
        _: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        (peer == CLIENT && payload != b"skip").then(|| SendDatagram::new(BACKEND, payload))
    }

    fn accepts_reply(&self, peer: SocketAddress) -> bool {
        peer == BACKEND
    }

    fn to_ingress<'a>(
        &'a mut self,
        _: SocketAddress,
        _: SocketAddress,
        payload: &'a [u8],
    ) -> Option<SendDatagram<'a>> {
        Some(SendDatagram::new(CLIENT, payload))
    }
}

#[tokio::test]
async fn filters_peers_splits_segments_and_aborts_during_drain() {
    let (mut input, mut client, mut backend) = sockets();
    let Bridge { ingress, egress } = &input.bridge;
    let mut meta = DatagramMetadata::empty();
    meta.peer = CLIENT;
    ingress.inject_received(vec![0; 9], meta).unwrap();
    meta.segment_size = NonZeroUsize::new(4);
    ingress.inject_received(b"skipgood".to_vec(), meta).unwrap();
    meta.segment_size = None;
    egress.inject_received(b"spoof".to_vec(), meta).unwrap();
    meta.peer = BACKEND;
    egress.inject_received(Vec::new(), meta).unwrap();

    let scope = Scope::new();
    scope.cancel(Cause::Reason("drain"));
    let relay = config(8)
        .with_ecn(EcnPolicy::Discard)
        .with_packet_errors(PacketErrorPolicy::DropPacketLocal);
    input.scope = scope.clone_weak();
    let task = tokio::spawn(async move { relay.serve(input).await });
    tokio::time::timeout(Duration::from_secs(2), async {
        let mut buf = [0; 16];
        let m = backend.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..m.len], b"good");
        assert_eq!(client.recv(&mut buf).await.unwrap().len, 0);
        scope.abort(Cause::Reason("stop"));
        task.await.unwrap().unwrap();
    })
    .await
    .unwrap();
}

type Input = RoutedDatagrams<MemoryDatagramSocket, MemoryDatagramSocket, Routes>;

fn sockets() -> (Input, MemoryDatagramSocket, MemoryDatagramSocket) {
    let capacity = NonZeroUsize::new(4).unwrap();
    let (ingress, client) =
        MemoryDatagramSocket::pair(SocketAddress::local_ipv4(80), CLIENT, capacity);
    let (egress, backend) =
        MemoryDatagramSocket::pair(SocketAddress::local_ipv4(81), BACKEND, capacity);
    (
        RoutedDatagrams {
            bridge: Bridge::datagrams(ingress, egress),
            router: Routes {
                ingress: 8,
                egress: 12,
            },
            scope: WeakScope::detached(),
        },
        client,
        backend,
    )
}

fn inject(socket: &MemoryDatagramSocket, peer: SocketAddress, data: &[u8]) {
    let mut meta = DatagramMetadata::empty();
    meta.peer = peer;
    meta.ecn = Some(EcnCodepoint::Ce);
    socket.inject_received(data.to_vec(), meta).unwrap();
}

#[tokio::test]
async fn ecn_policy_applies_in_both_directions() {
    for (policy, expected) in [
        (EcnPolicy::Preserve, EcnCodepoint::Ce),
        (EcnPolicy::Discard, EcnCodepoint::NotEct),
    ] {
        let (input, mut client, mut backend) = sockets();
        inject(&input.bridge.ingress, CLIENT, b"request");
        inject(&input.bridge.egress, BACKEND, b"reply");
        let service = config(8).with_ecn(policy);
        let mut relay = pin!(service.serve(input));
        assert!(poll!(&mut relay).is_pending());
        let mut buf = [0; 8];
        for (socket, data) in [
            (&mut client, b"reply".as_slice()),
            (&mut backend, b"request".as_slice()),
        ] {
            let meta = timeout(Duration::from_secs(1), socket.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(meta.ecn, Some(expected));
            assert_eq!(&buf[..meta.len], data);
        }
    }
}

#[tokio::test]
async fn missing_ecn_and_inconsistent_metadata_are_fatal_even_when_dropping_packets() {
    for invalid_length in [true, false] {
        let (input, _client, _backend) = sockets();
        let mut meta = DatagramMetadata::empty();
        meta.peer = CLIENT;
        if invalid_length {
            meta.original_len = 2;
        }
        input.bridge.ingress.inject_received(vec![0], meta).unwrap();
        let service = config(8).with_packet_errors(PacketErrorPolicy::DropPacketLocal);
        let error = timeout(Duration::from_secs(1), service.serve(input))
            .await
            .unwrap()
            .unwrap_err();
        assert!(matches!(
            (invalid_length, error),
            (true, DatagramForwardError::InvalidMetadata)
                | (false, DatagramForwardError::MissingEcn)
        ));
    }
}

#[tokio::test]
async fn receive_budget_and_router_limit_reject_oversized_packets_without_forwarding_prefixes() {
    for bytes in [8, 16] {
        for policy in [
            PacketErrorPolicy::FailAll,
            PacketErrorPolicy::DropPacketLocal,
        ] {
            let (input, _client, mut backend) = sockets();
            inject(&input.bridge.ingress, CLIENT, b"oversized");
            inject(&input.bridge.ingress, CLIENT, b"next");
            let service = config(bytes).with_packet_errors(policy);
            let mut relay = pin!(service.serve(input));
            match (bytes, policy, poll!(&mut relay)) {
                (
                    8,
                    PacketErrorPolicy::FailAll,
                    Poll::Ready(Err(DatagramForwardError::Truncated)),
                )
                | (
                    16,
                    PacketErrorPolicy::FailAll,
                    Poll::Ready(Err(DatagramForwardError::Datagram(
                        DatagramError::PayloadTooLarge { len: 9, max: 8 },
                    ))),
                ) => {}
                (_, PacketErrorPolicy::DropPacketLocal, Poll::Pending) => {
                    let mut buf = [0; 16];
                    let meta = timeout(Duration::from_secs(1), backend.recv(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                    assert_eq!(&buf[..meta.len], b"next");
                }
                outcome => panic!("unexpected relay result: {outcome:?}"),
            }
        }
    }
}

#[tokio::test]
async fn each_side_enforces_its_own_inclusive_receive_limit() {
    for (ingress, egress) in [(8, 12), (12, 8)] {
        let (mut input, mut client, mut backend) = sockets();
        input.router = Routes { ingress, egress };
        let payload = [1; 16];
        inject(&input.bridge.ingress, CLIENT, &payload[..ingress + 1]);
        inject(&input.bridge.ingress, CLIENT, &payload[..ingress]);
        inject(&input.bridge.egress, BACKEND, &payload[..egress + 1]);
        inject(&input.bridge.egress, BACKEND, &payload[..egress]);

        let service = config(16).with_packet_errors(PacketErrorPolicy::DropPacketLocal);
        let mut relay = pin!(service.serve(input));
        assert!(poll!(&mut relay).is_pending());

        let mut buf = [0; 16];
        let request = poll!(pin!(backend.recv(&mut buf)));
        assert_matches!(request, Poll::Ready(Ok(meta)) if meta.len == ingress);
        let reply = poll!(pin!(client.recv(&mut buf)));
        assert_matches!(reply, Poll::Ready(Ok(meta)) if meta.len == egress);
    }
}

#[tokio::test]
async fn same_peer_can_have_different_limits_on_two_interfaces() {
    let (input, _client, mut backend) = sockets();
    let mut meta = DatagramMetadata::empty();
    meta.peer = CLIENT;
    meta.ecn = Some(EcnCodepoint::NotEct);
    meta.interface_index = Some(1);
    input
        .bridge
        .ingress
        .inject_received(b"large".to_vec(), meta)
        .unwrap();
    // Two four-byte datagrams fit this interface even though their batch exceeds its limit.
    meta.segment_size = NonZeroUsize::new(4);
    input
        .bridge
        .ingress
        .inject_received(b"skipgood".to_vec(), meta)
        .unwrap();
    meta.segment_size = None;
    meta.interface_index = Some(2);
    input
        .bridge
        .ingress
        .inject_received(b"large".to_vec(), meta)
        .unwrap();

    let service = config(8).with_packet_errors(PacketErrorPolicy::DropPacketLocal);
    let mut relay = pin!(service.serve(input));
    assert!(poll!(&mut relay).is_pending());
    let mut buf = [0; 8];
    for expected in [b"good".as_slice(), b"large"] {
        let packet = poll!(pin!(backend.recv(&mut buf)));
        assert_matches!(packet, Poll::Ready(Ok(meta)) if &buf[..meta.len] == expected);
    }
}

#[tokio::test]
async fn shared_peer_failures_are_isolated_only_when_configured() {
    for (failure, receive, recoverable) in [
        (econnrefused as fn() -> DatagramError, false, true),
        (econnrefused, true, true),
        (emsgsize, false, true),
        (emsgsize, true, true),
        (payload_too_large, false, true),
        (enobufs, false, true),
        (|| DatagramError::Closed, false, false),
        (|| DatagramError::Closed, true, false),
        (|| DatagramError::EmptyReceiveBatch, false, false),
    ] {
        for policy in [
            PacketErrorPolicy::FailAll,
            PacketErrorPolicy::DropPacketLocal,
        ] {
            let (input, _client, mut backend) = sockets();
            let ingress = input.bridge.ingress.into_inner();
            if !receive {
                inject(&ingress, CLIENT, b"failed");
            }
            let ingress = ScriptedSocket {
                inner: ingress,
                receive_failure: receive.then_some(failure),
                failures: Arc::default(),
            };
            let egress = ScriptedSocket {
                inner: input.bridge.egress.into_inner(),
                receive_failure: None,
                failures: Arc::new(Mutex::new(
                    (!receive).then_some(failure).into_iter().collect(),
                )),
            };
            inject(&ingress.inner, CLIENT, b"next");
            let service = config(8).with_packet_errors(policy);
            let mut relay = pin!(service.serve(RoutedDatagrams {
                bridge: Bridge::datagrams(ingress, egress),
                router: input.router,
                scope: input.scope,
            }));
            let result = poll!(&mut relay);
            if policy == PacketErrorPolicy::DropPacketLocal && recoverable {
                assert!(result.is_pending());
                let mut buf = [0; 8];
                let meta = timeout(Duration::from_secs(1), backend.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..meta.len], b"next");
            } else {
                assert!(matches!(
                    result,
                    Poll::Ready(Err(DatagramForwardError::Datagram(_)))
                ));
            }
        }
    }
}

#[tokio::test]
async fn abort_interrupts_a_backpressured_send() {
    let (mut input, _client, _backend) = sockets();
    let scope = Scope::new();
    input.scope = scope.clone_weak();
    for _ in 0..4 {
        inject(&input.bridge.ingress, CLIENT, b"full");
    }
    let service = config(8);
    {
        let mut relay = pin!(service.forward_routed(&mut input));
        assert!(poll!(&mut relay).is_pending());
    }
    inject(&input.bridge.ingress, CLIENT, b"blocked");
    let mut relay = pin!(service.forward_routed(&mut input));
    assert!(poll!(&mut relay).is_pending());
    scope.abort(Cause::Reason("stop"));
    assert!(matches!(poll!(&mut relay), Poll::Ready(Ok(()))));
}
