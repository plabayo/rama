use std::{
    io::{self, IoSlice},
    ops::{Deref, DerefMut},
    pin::Pin,
    task::{Context, Poll},
};

use pin_project_lite::pin_project;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

use super::{Io, PeekIoProvider};
use crate::{
    extensions::{Extensions, ExtensionsMut, ExtensionsRef},
    futures::{Sink, Stream, stream::FusedStream},
};

/// Two established sides joined by a relay.
///
/// The ingress side faces the client, the egress side faces the server. In a
/// peer to peer topology both sides are equal nodes and those names are only a
/// direction convention.
///
/// Each side carries a marker naming its kind: [`ByteIo`], [`QuicIo`],
/// [`MessageIo`] or [`DatagramIo`]. A [`Service`] can therefore serve several
/// side kinds, and mixes such as a byte ingress with a quic egress, without its
/// impls overlapping.
///
/// The leaf layer that establishes the second side is the one that wraps both
/// sides, with [`Self::io`], [`Self::quic`], [`Self::messages`] or
/// [`Self::datagrams`]. Layers in between pass the bridge on unchanged.
///
/// Markers are transparent: each one derefs to the value it wraps and forwards
/// the traits of its kind, so a side is used where its inner value was.
///
/// [`ExtensionsRef`] reads the ingress side, as a flow keeps moving from
/// ingress to egress until the relay starts to move data. Read the egress
/// extensions explicitly where you need them.
///
/// [`Service`]: crate::Service
#[derive(Debug, Clone)]
pub struct Bridge<Ingress, Egress> {
    /// The side facing the client.
    pub ingress: Ingress,
    /// The side facing the server.
    pub egress: Egress,
}

/// A [`Bridge`] between two byte streams.
pub type BridgeIo<Ingress, Egress> = Bridge<ByteIo<Ingress>, ByteIo<Egress>>;

impl<Ingress, Egress> Bridge<ByteIo<Ingress>, ByteIo<Egress>> {
    /// Bridge two byte streams, see [`ByteIo`].
    pub const fn io(ingress: Ingress, egress: Egress) -> Self {
        Self {
            ingress: ByteIo::new(ingress),
            egress: ByteIo::new(egress),
        }
    }
}

impl<Ingress, Egress> Bridge<QuicIo<Ingress>, QuicIo<Egress>> {
    /// Bridge two QUIC connections, see [`QuicIo`].
    pub const fn quic(ingress: Ingress, egress: Egress) -> Self {
        Self {
            ingress: QuicIo::new(ingress),
            egress: QuicIo::new(egress),
        }
    }
}

impl<Ingress, Egress> Bridge<MessageIo<Ingress>, MessageIo<Egress>> {
    /// Bridge two message transports, see [`MessageIo`].
    pub const fn messages(ingress: Ingress, egress: Egress) -> Self {
        Self {
            ingress: MessageIo::new(ingress),
            egress: MessageIo::new(egress),
        }
    }
}

impl<Ingress, Egress> Bridge<DatagramIo<Ingress>, DatagramIo<Egress>> {
    /// Bridge two datagram sockets, see [`DatagramIo`].
    pub const fn datagrams(ingress: Ingress, egress: Egress) -> Self {
        Self {
            ingress: DatagramIo::new(ingress),
            egress: DatagramIo::new(egress),
        }
    }
}

impl<Ingress: ExtensionsRef, Egress> ExtensionsRef for Bridge<Ingress, Egress> {
    #[inline(always)]
    fn extensions(&self) -> &Extensions {
        self.ingress.extensions()
    }
}

pin_project! {
    /// A [`Bridge`] side carrying a byte stream: tcp, tls, an upgraded http
    /// connection, anything that is [`Io`].
    ///
    /// Transparent: it is itself [`Io`], derefs to the stream it wraps and
    /// forwards that stream's extensions.
    #[derive(Debug, Clone)]
    pub struct ByteIo<I> {
        #[pin]
        inner: I,
    }
}

/// A [`Bridge`] side carrying a QUIC connection.
///
/// A QUIC connection is neither a byte stream nor a single message transport:
/// it multiplexes streams and datagrams of its own. Transparent: it derefs to
/// the connection it wraps and forwards that connection's extensions.
#[derive(Debug, Clone)]
pub struct QuicIo<I> {
    inner: I,
}

pin_project! {
    /// A [`Bridge`] side carrying a transport of whole messages: a [`Stream`]
    /// and [`Sink`] of items rather than of bytes, such as a websocket message
    /// transport or a framed datagram socket.
    ///
    /// Relaying at this level lets ordinary layers decorate complete messages
    /// without entering a protocol runtime or decoding raw bytes themselves.
    ///
    /// Transparent: it is itself a [`Stream`] and [`Sink`], derefs to the
    /// transport it wraps and forwards that transport's extensions.
    #[derive(Debug, Clone)]
    pub struct MessageIo<I> {
        #[pin]
        inner: I,
    }
}

/// A [`Bridge`] side carrying a datagram socket.
///
/// Unlike a byte stream a datagram socket keeps message boundaries and carries
/// per-datagram metadata, so it is relayed datagram by datagram. Transparent:
/// it derefs to the socket it wraps and forwards that socket's extensions.
#[derive(Debug, Clone)]
pub struct DatagramIo<I> {
    inner: I,
}

macro_rules! transparent_side {
    ($name:ident) => {
        impl<I> $name<I> {
            /// Wrap `inner` as this bridge side.
            pub const fn new(inner: I) -> Self {
                Self { inner }
            }

            /// Replace the value this bridge side carries, keeping its kind.
            pub fn map_inner<U>(self, map: impl FnOnce(I) -> U) -> $name<U> {
                $name {
                    inner: map(self.inner),
                }
            }

            /// As [`Self::map_inner`], for a replacement that can fail.
            pub fn try_map_inner<U, E>(
                self,
                map: impl FnOnce(I) -> Result<U, E>,
            ) -> Result<$name<U>, E> {
                Ok($name {
                    inner: map(self.inner)?,
                })
            }

            /// Unwrap the value this bridge side carries.
            ///
            /// Prefer [`Self::map_inner`] to decorate a side in place: a marker
            /// is transparent, so the value it carries rarely has to leave it.
            pub fn into_inner(self) -> I {
                self.inner
            }
        }

        impl<I> Deref for $name<I> {
            type Target = I;

            #[inline(always)]
            fn deref(&self) -> &I {
                &self.inner
            }
        }

        impl<I> DerefMut for $name<I> {
            #[inline(always)]
            fn deref_mut(&mut self) -> &mut I {
                &mut self.inner
            }
        }

        impl<I: ExtensionsRef> ExtensionsRef for $name<I> {
            #[inline(always)]
            fn extensions(&self) -> &Extensions {
                self.inner.extensions()
            }
        }

        impl<I: ExtensionsMut> ExtensionsMut for $name<I> {
            #[inline(always)]
            fn extensions_mut(&mut self) -> &mut Extensions {
                self.inner.extensions_mut()
            }
        }
    };
}

transparent_side!(ByteIo);
transparent_side!(QuicIo);
transparent_side!(MessageIo);
transparent_side!(DatagramIo);

impl<I: AsyncRead> AsyncRead for ByteIo<I> {
    #[inline(always)]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().inner.poll_read(cx, buf)
    }
}

impl<I: AsyncWrite> AsyncWrite for ByteIo<I> {
    #[inline(always)]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    #[inline(always)]
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write_vectored(cx, bufs)
    }

    #[inline(always)]
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    #[inline(always)]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    #[inline(always)]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

impl<I: AsyncBufRead> AsyncBufRead for ByteIo<I> {
    #[inline(always)]
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        self.project().inner.poll_fill_buf(cx)
    }

    #[inline(always)]
    fn consume(self: Pin<&mut Self>, amt: usize) {
        self.project().inner.consume(amt);
    }
}

impl<I: Stream> Stream for MessageIo<I> {
    type Item = I::Item;

    #[inline(always)]
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.project().inner.poll_next(cx)
    }

    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl<I: FusedStream> FusedStream for MessageIo<I> {
    #[inline(always)]
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

impl<I: Sink<Item>, Item> Sink<Item> for MessageIo<I> {
    type Error = I::Error;

    #[inline(always)]
    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().inner.poll_ready(cx)
    }

    #[inline(always)]
    fn start_send(self: Pin<&mut Self>, item: Item) -> Result<(), Self::Error> {
        self.project().inner.start_send(item)
    }

    #[inline(always)]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().inner.poll_flush(cx)
    }

    #[inline(always)]
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().inner.poll_close(cx)
    }
}

impl<Ingress, Egress> PeekIoProvider for BridgeIo<Ingress, Egress>
where
    Ingress: Io,
    Egress: Io,
{
    type PeekIo = Ingress;
    type PeekEgressIo = Egress;
    type Mapped<PeekedIngress: Io, PeekedEgress: Io> = BridgeIo<PeekedIngress, PeekedEgress>;

    #[inline(always)]
    fn peek_ios_mut(&mut self) -> (&mut Self::PeekIo, Option<&mut Self::PeekEgressIo>) {
        (&mut self.ingress.inner, Some(&mut self.egress.inner))
    }

    #[inline(always)]
    fn map_peek_io<PeekedIngress, PeekedEgress, F, G>(
        self,
        map: F,
        map_egress: G,
    ) -> Self::Mapped<PeekedIngress, PeekedEgress>
    where
        PeekedIngress: Io,
        PeekedEgress: Io,
        F: FnOnce(Self::PeekIo) -> PeekedIngress,
        G: FnOnce(Self::PeekEgressIo) -> PeekedEgress,
    {
        Bridge::io(map(self.ingress.inner), map_egress(self.egress.inner))
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use tokio::io::duplex;

    use super::*;
    use crate::Service;

    struct Relay;

    impl<I: Io, E: Io> Service<Bridge<ByteIo<I>, ByteIo<E>>> for Relay {
        type Output = &'static str;
        type Error = Infallible;

        async fn serve(
            &self,
            _bridge: Bridge<ByteIo<I>, ByteIo<E>>,
        ) -> Result<Self::Output, Self::Error> {
            Ok("bytes to bytes")
        }
    }

    impl<I: Send + 'static, E: Io> Service<Bridge<QuicIo<I>, ByteIo<E>>> for Relay {
        type Output = &'static str;
        type Error = Infallible;

        async fn serve(
            &self,
            _bridge: Bridge<QuicIo<I>, ByteIo<E>>,
        ) -> Result<Self::Output, Self::Error> {
            Ok("quic to bytes")
        }
    }

    impl<I: Io, E: Send + 'static> Service<Bridge<ByteIo<I>, QuicIo<E>>> for Relay {
        type Output = &'static str;
        type Error = Infallible;

        async fn serve(
            &self,
            _bridge: Bridge<ByteIo<I>, QuicIo<E>>,
        ) -> Result<Self::Output, Self::Error> {
            Ok("bytes to quic")
        }
    }

    impl<I: Send + 'static, E: Send + 'static> Service<Bridge<QuicIo<I>, QuicIo<E>>> for Relay {
        type Output = &'static str;
        type Error = Infallible;

        async fn serve(
            &self,
            _bridge: Bridge<QuicIo<I>, QuicIo<E>>,
        ) -> Result<Self::Output, Self::Error> {
            Ok("quic to quic")
        }
    }

    #[tokio::test]
    async fn each_side_kind_pair_reaches_its_own_service_impl() {
        let (ingress, egress) = duplex(1);
        assert_eq!(
            Relay.serve(Bridge::io(ingress, egress)).await.unwrap(),
            "bytes to bytes"
        );

        let (_ingress, egress) = duplex(1);
        assert_eq!(
            Relay
                .serve(Bridge {
                    ingress: QuicIo::new(0_u8),
                    egress: ByteIo::new(egress)
                })
                .await
                .unwrap(),
            "quic to bytes"
        );

        let (ingress, _egress) = duplex(1);
        assert_eq!(
            Relay
                .serve(Bridge {
                    ingress: ByteIo::new(ingress),
                    egress: QuicIo::new(0_u8)
                })
                .await
                .unwrap(),
            "bytes to quic"
        );

        assert_eq!(
            Relay.serve(Bridge::quic(0_u8, 0_u8)).await.unwrap(),
            "quic to quic"
        );
    }
}
