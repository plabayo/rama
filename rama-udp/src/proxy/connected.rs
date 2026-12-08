//! Forward complete payloads when one or both transports are established associations.
use super::*;
use crate::{ConnectedDatagramSender, ConnectedDatagrams};
use rama_core::io::MessageIo;
use rama_net::address::ip::IntoCanonicalIpAddr as _;
use std::task::{Context, Poll};

/// The network side of a fixed-peer association still addresses every send.
#[derive(Debug)]
struct NetworkSender<S>(S, SocketAddress);

impl<S: DatagramSender> ConnectedDatagramSender for NetworkSender<S> {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        self.0.poll_send(cx, &SendDatagram::new(self.1, payload))
    }
}

impl DatagramForwardService {
    async fn relay_payloads(
        &self,
        upstream: impl Future<Output = Result<(), DatagramForwardError>>,
        downstream: impl Future<Output = Result<(), DatagramForwardError>>,
    ) -> Result<(), DatagramForwardError> {
        if self.ecn == EcnPolicy::Preserve {
            return Err(DatagramError::Unsupported(DatagramFeature::ReceiveEcn).into());
        }
        match try_join_with_drain(upstream, downstream, Some(self.close_timeout), || {
            DatagramError::Io(std::io::Error::new(
                ErrorKind::TimedOut,
                "datagram forwarding close timeout",
            ))
            .into()
        })
        .await
        {
            Ok(_) | Err(DatagramForwardError::Datagram(DatagramError::Closed)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn copy_to_association<S: DatagramSocket>(
        &self,
        source: &mut S,
        peer: SocketAddress,
        mut target: impl ConnectedDatagramSender,
    ) -> Result<(), DatagramForwardError> {
        let mut buffer = vec![0; self.buffer_bytes.get()];
        loop {
            tokio::task::consume_budget().await;
            let metadata = source.recv(&mut buffer).await?;
            match self.validate(&metadata, buffer.len(), peer) {
                Ok(()) => {}
                Err(DatagramForwardError::Truncated) if self.drop_truncated(peer) => continue,
                Err(error) => return Err(error),
            }
            for payload in metadata.segments(&buffer[..metadata.len]) {
                if !self.send_payload(&mut target, payload).await? {
                    return Ok(());
                }
            }
        }
    }

    async fn copy_association<S: ConnectedDatagrams>(
        &self,
        source: &mut S,
        mut target: impl ConnectedDatagramSender,
    ) -> Result<(), DatagramForwardError> {
        loop {
            tokio::task::consume_budget().await;
            let payload = source.recv_payload().await?;
            if !self.send_payload(&mut target, &payload).await? {
                return Ok(());
            }
        }
    }

    async fn send_payload(
        &self,
        target: &mut impl ConnectedDatagramSender,
        payload: &[u8],
    ) -> Result<bool, DatagramForwardError> {
        match target.send_payload(payload).await {
            Ok(()) => Ok(true),
            Err(DatagramError::Closed) => Ok(false),
            Err(error) if self.drop_send_error(&error, None) => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn network_and_association<N: DatagramSocket, C: ConnectedDatagrams>(
        &self,
        mut network: N,
        mut association: C,
    ) -> Result<(), DatagramForwardError> {
        let peer = network
            .peer_addr()
            .map_err(DatagramError::from)?
            .into_canonical_ip_addr();
        if !network.capabilities().receive_truncation {
            return Err(DatagramError::Unsupported(DatagramFeature::ReceiveTruncation).into());
        }

        let to_peer = NetworkSender(network.create_sender(), peer);
        let to_association = association.payload_sender();
        self.relay_payloads(
            self.copy_association(&mut association, to_peer),
            self.copy_to_association(&mut network, peer, to_association),
        )
        .await
    }
}

impl<A: ConnectedDatagrams, B: ConnectedDatagrams> Service<Bridge<MessageIo<A>, MessageIo<B>>>
    for DatagramForwardService
{
    type Output = ();
    type Error = DatagramForwardError;

    async fn serve(
        &self,
        mut bridge: Bridge<MessageIo<A>, MessageIo<B>>,
    ) -> Result<(), DatagramForwardError> {
        let upstream = bridge.egress.payload_sender();
        let downstream = bridge.ingress.payload_sender();
        self.relay_payloads(
            self.copy_association(&mut *bridge.ingress, upstream),
            self.copy_association(&mut *bridge.egress, downstream),
        )
        .await
    }
}
