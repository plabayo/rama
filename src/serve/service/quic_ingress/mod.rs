//! Forward QUIC to a small, fixed set of private Rama endpoints.
//!
//! Each endpoint must use paired PROXY v2 datagrams and the matching
//! [RoutedConnectionIdGenerator]. Restrict the private socket to trusted
//! endpoints. Keep addresses and keys stable through ingress replacement.
//! Established connections stay on the backend, including its TLS state.
//! Temporary pins for client-chosen Initial IDs expire on replacement, so
//! handshakes in progress may require a retry.

#[cfg(feature = "roto")]
pub mod roto;

use crate::{
    Layer,
    error::{BoxError, BoxErrorExt as _},
    graceful::WeakScope,
    io::Bridge,
    net::{
        address::SocketAddress,
        proxy::backend::{Backend, BackendId, BackendPool, ProbePolicy},
        stream::layer::{ThrottleConfig, ThrottleGates},
        transport::TransportProtocol::Udp,
    },
    proxy::haproxy::datagram,
    quic::proxy::backend::{QuicBackendRelay, QuicBackendRouter, RoutedConnectionIdGenerator},
    udp::{
        UdpSocket, UdpSocketConfig,
        proxy::{
            DatagramForwardService, EcnPolicy, PacketErrorPolicy, RateLimitedDatagramRouter,
            RoutedDatagrams,
        },
    },
};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

/// Static membership. New handshakes use round robin across all configured
/// endpoints. Server-issued IDs go directly to their issuing endpoint.
pub struct QuicIngress {
    limits: ThrottleConfig,
    backends: Vec<(SocketAddress, RoutedConnectionIdGenerator)>,
}

impl QuicIngress {
    /// Supply one independent random routing key per backend incarnation.
    pub fn new(backends: Vec<(SocketAddress, [u8; 32])>) -> Result<Self, BoxError> {
        if backends.is_empty() {
            return Err(BoxError::from_static_str(
                "expected at least one QUIC backend",
            ));
        }
        for (i, (addr, key)) in backends.iter().enumerate() {
            if !addr.is_concrete_endpoint()
                || backends[..i].iter().any(|(a, k)| a == addr || k == key)
            {
                return Err(BoxError::from_static_str(
                    "expected unique concrete QUIC backends and independent keys",
                ));
            }
        }
        Ok(Self {
            limits: ThrottleConfig::default(),
            backends: backends
                .into_iter()
                .map(|(addr, key)| (addr, RoutedConnectionIdGenerator::from_key(&key)))
                .collect(),
        })
    }

    /// Budget public datagrams per direction across the entire relay socket.
    /// A packet must fit the burst. Exhaustion drops packets without waiting.
    #[must_use]
    pub fn with_limits(mut self, limits: ThrottleConfig) -> Self {
        self.limits = limits;
        self
    }

    /// Restore routes before announcing readiness. Poll the returned future
    /// in a cancellable scope task to run the relay.
    pub async fn prepare(
        self,
        ingress: UdpSocket,
        egress: UdpSocket,
        scope: WeakScope,
    ) -> Result<impl Future<Output = Result<(), BoxError>> + Send + 'static, BoxError> {
        let config = UdpSocketConfig::new().with_receive_gro(false);
        let bridge = Bridge::datagrams(config.wrap_tokio(ingress)?, config.wrap_tokio(egress)?);
        let pool = Arc::new(BackendPool::new(
            NonZeroUsize::MIN,
            ProbePolicy {
                timeout: Duration::from_secs(1),
                successes: NonZeroUsize::MIN,
                failures: NonZeroUsize::MIN,
            },
        ));
        let identity = |i: usize| BackendId {
            backend: i as u64,
            incarnation: 1,
        };
        let members = self
            .backends
            .iter()
            .enumerate()
            .map(|(i, (addr, _))| Backend {
                id: identity(i),
                target: *addr,
                capabilities: vec![Udp],
            })
            .collect();
        pool.reconcile(1, members);
        let admission = pool.clone();
        let mut relay = QuicBackendRelay::new(
            QuicBackendRouter::new(8192, Duration::from_secs(30)),
            move |_| admission.select(Udp),
            |addr: &SocketAddress| *addr,
        );
        for (i, (addr, issuer)) in self.backends.into_iter().enumerate() {
            let id = identity(i);
            // Static membership asserts readiness. UDP has no connect probe.
            pool.probe(id, Udp, |target| async move { target == addr })
                .await;
            let lease = pool
                .select(Udp)
                .ok_or_else(|| BoxError::from_static_str("missing QUIC backend"))?;
            if lease.id != id || !relay.restore(lease, issuer) {
                return Err(BoxError::from_static_str("failed to restore QUIC backend"));
            }
        }
        let mut input = RoutedDatagrams {
            scope,
            bridge,
            router: RateLimitedDatagramRouter {
                router: datagram::PairedProxyV2Layer.into_layer(relay),
                gates: ThrottleGates::new(&self.limits),
            },
        };
        Ok(async move {
            DatagramForwardService::new(
                crate::utils::macros::nonzero!(datagram::MAX_PROXY_V2_DATAGRAM_SIZE),
                EcnPolicy::Discard,
            )
            .with_packet_errors(PacketErrorPolicy::DropPacketLocal)
            .forward_routed(&mut input)
            .await?;
            Ok(())
        })
    }
}
