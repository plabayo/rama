use std::{
    io::IoSliceMut,
    num::NonZeroUsize,
    task::{Context, Poll},
};

use rama_net::client::MaybeProxied;

use crate::{
    DatagramCapabilities, DatagramError, DatagramMetadata, DatagramSender, DatagramSocket,
    SendDatagram,
};

impl<A: DatagramSocket, B: DatagramSocket> DatagramSocket for MaybeProxied<A, B> {
    type Sender = MaybeProxied<A::Sender, B::Sender>;

    fn into_transport(self) -> crate::DatagramTransport<Self> {
        match self {
            Self::Direct { conn } => conn
                .into_transport()
                .map_network(|conn| Self::Direct { conn }),
            Self::Proxied { conn } => conn
                .into_transport()
                .map_network(|conn| Self::Proxied { conn }),
        }
    }

    fn create_sender(&self) -> Self::Sender {
        match self {
            Self::Direct { conn } => MaybeProxied::Direct {
                conn: conn.create_sender(),
            },
            Self::Proxied { conn } => MaybeProxied::Proxied {
                conn: conn.create_sender(),
            },
        }
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
    ) -> Poll<Result<usize, DatagramError>> {
        match self {
            Self::Direct { conn } => conn.poll_recv(cx, buffers, metadata),
            Self::Proxied { conn } => conn.poll_recv(cx, buffers, metadata),
        }
    }

    fn poll_recv_observed(
        &mut self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        metadata: &mut [DatagramMetadata],
        observations: &mut [Option<Box<crate::userspace::Observation>>],
    ) -> Poll<Result<usize, DatagramError>> {
        match self {
            Self::Direct { conn } => conn.poll_recv_observed(cx, buffers, metadata, observations),
            Self::Proxied { conn } => conn.poll_recv_observed(cx, buffers, metadata, observations),
        }
    }

    #[inline(always)]
    fn poll_discard(
        &mut self,
        cx: &mut Context<'_>,
        limit: NonZeroUsize,
    ) -> Poll<Result<usize, DatagramError>> {
        match self {
            Self::Direct { conn } => conn.poll_discard(cx, limit),
            Self::Proxied { conn } => conn.poll_discard(cx, limit),
        }
    }

    fn capabilities(&self) -> DatagramCapabilities {
        match self {
            Self::Direct { conn } => conn.capabilities(),
            Self::Proxied { conn } => conn.capabilities(),
        }
    }
}

impl<A: DatagramSender, B: DatagramSender> DatagramSender for MaybeProxied<A, B> {
    fn poll_send(
        &mut self,
        cx: &mut Context<'_>,
        datagram: &SendDatagram<'_>,
    ) -> Poll<Result<(), DatagramError>> {
        match self {
            Self::Direct { conn } => conn.poll_send(cx, datagram),
            Self::Proxied { conn } => conn.poll_send(cx, datagram),
        }
    }

    fn poll_send_batch(
        &mut self,
        cx: &mut Context<'_>,
        datagrams: &[SendDatagram<'_>],
    ) -> Poll<Result<usize, DatagramError>> {
        match self {
            Self::Direct { conn } => conn.poll_send_batch(cx, datagrams),
            Self::Proxied { conn } => conn.poll_send_batch(cx, datagrams),
        }
    }

    fn capabilities(&self) -> DatagramCapabilities {
        match self {
            Self::Direct { conn } => conn.capabilities(),
            Self::Proxied { conn } => conn.capabilities(),
        }
    }
}
