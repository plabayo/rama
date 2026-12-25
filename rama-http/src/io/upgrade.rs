//! HTTP Upgrades.
//!
//! This module deals with managing [HTTP Upgrades][mdn] in rama_http_core. Since
//! several concepts in HTTP allow for first talking HTTP, and then converting
//! to a different protocol, this module conflates them into a single API.
//! Those include:
//!
//! - HTTP/1.1 Upgrades
//! - HTTP `CONNECT`
//!
//! You are responsible for any other pre-requisites to establish an upgrade,
//! such as sending the appropriate headers, methods, and status codes. You can
//! then use [`handle_upgrade`] to grab a `Future` which will resolve to the upgraded
//! connection object, or an error if the upgrade fails.
//!
//! [mdn]: https://developer.mozilla.org/en-US/docs/Web/HTTP/Protocol_upgrade_mechanism
//!
//! # Client
//!
//! Sending an HTTP upgrade from the client involves setting
//! either the appropriate method, if wanting to `CONNECT`, or headers such as
//! `Upgrade` and `Connection`, on the `http::Request`. Once receiving the
//! `http::Response` back, you must check for the specific information that the
//! upgrade is agreed upon by the server (such as a `101` status code), and then
//! get the `Future` from the `Response`.
//!
//! # Server
//!
//! Receiving upgrade requests in a server requires you to check the relevant
//! headers in a `Request`, and if an upgrade should be done, you then send the
//! corresponding headers in a response. Call [`handle_upgrade`] with the request
//! to obtain the future for the upgrade. A spawned task can await it while the
//! server sends the response.

use rama_core::error::BoxErrorExt as _;
use std::any::TypeId;
use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;

use rama_core::bytes::Bytes;
use rama_core::error::BoxError;
use rama_core::extensions::Extension;
use rama_core::extensions::Extensions;
use rama_core::extensions::ExtensionsRef;
use rama_core::io::Io;
use rama_core::io::rewind::Rewind;
use rama_core::telemetry::tracing::trace;
use rama_net::extensions::StreamTransformed;
use rama_utils::collections::smallvec::SmallVec;
use rama_utils::macros::generate_set_and_with;

/// An upgraded HTTP connection.
///
/// This type holds a trait object internally of the original IO that
/// was used to speak HTTP before the upgrade. It can be used directly
/// as a [`AsyncRead`] or [`AsyncWrite`] for convenience.
///
/// Alternatively, if the exact type is known, this can be deconstructed
/// into its parts.
#[derive(ExtensionsRef)]
pub struct Upgraded {
    io: Rewind<Box<dyn UpgradeIo>>,
    extensions: Extensions,
    _guards: Vec<OpaqueGuard>,
}

struct OpaqueGuard {
    _guard: Box<dyn Send + 'static>,
}

impl fmt::Debug for OpaqueGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpaqueGuard").finish_non_exhaustive()
    }
}

/// Abort a tunnel whose data stream is malformed, such as a Capsule Protocol violation
/// (RFC 9297 §3.3). HTTP/2 resets the stream with `PROTOCOL_ERROR` and HTTP/3 with
/// `H3_MESSAGE_ERROR`; without this extension a consumer closes the I/O instead.
///
/// Custom carriers publish it on their I/O's extensions. The callback must abort at once,
/// without waiting for a later write or drop, and both directions must fail afterwards.
/// Share it through [`Extensions::get_arc`]. It is connection scoped, so a connection
/// nested inside the tunnel never aborts the tunnel's own stream through it.
#[derive(Extension)]
#[extension(tags(http), scope(connection))]
pub struct OnMalformedMessage(Box<dyn Fn() + Send + Sync>);

impl OnMalformedMessage {
    /// Install transport-specific malformed-message handling.
    pub fn new(callback: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Box::new(callback))
    }

    /// Notify the transport. Repeated calls are harmless for built-in transports.
    pub fn call(&self) {
        (self.0)();
    }
}

impl fmt::Debug for OnMalformedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnMalformedMessage").finish_non_exhaustive()
    }
}

/// A future for a possible HTTP upgrade.
///
/// Only the first consumer to poll can receive the stream. Other clones
/// return an error while that consumer is active or after it completes.
/// Dropping an unfinished consumer releases the stream for another clone.
#[derive(Extension)]
#[extension(tags(http))]
pub struct OnUpgrade {
    rx: Arc<Mutex<UpgradeSlot>>,
    deliveries: Option<std::sync::Weak<Mutex<ResponseDeliveries>>>,
    claimed: Option<UpgradeReceiver>,
    waiting: bool,
}

impl Clone for OnUpgrade {
    fn clone(&self) -> Self {
        Self {
            rx: self.rx.clone(),
            deliveries: self.deliveries.clone(),
            claimed: None,
            waiting: false,
        }
    }
}

type UpgradeReceiver = oneshot::Receiver<Result<Upgraded, BoxError>>;
type UpgradeSender = oneshot::Sender<Result<Upgraded, BoxError>>;
type ResponseDeliveries = SmallVec<ResponseDelivery, 1>;

struct UpgradeSlot {
    receiver: Option<UpgradeReceiver>,
    waiters: usize,
}

impl UpgradeSlot {
    fn available(&self) -> bool {
        self.waiters == 0 && self.receiver.is_some()
    }

    fn take(&mut self) -> Option<UpgradeReceiver> {
        if self.available() {
            self.receiver.take()
        } else {
            None
        }
    }
}

struct ResponseDelivery {
    egress: std::sync::Weak<Mutex<UpgradeSlot>>,
    ingress: oneshot::Sender<UpgradeReceiver>,
}

/// The deconstructed parts of an [`Upgraded`] type.
///
/// Includes the original IO type, and a read buffer of bytes that the
/// HTTP state machine may have already read before completing an upgrade.
#[derive(Debug)]
#[non_exhaustive]
pub struct Parts<T> {
    /// The original IO object used before the upgrade.
    pub io: T,
    /// A buffer of bytes that have been read but not processed as HTTP.
    ///
    /// For instance, if the `Connection` is used for an HTTP upgrade request,
    /// it is possible the server sent back the first bytes of the new protocol
    /// along with the response upgrade.
    ///
    /// You will want to check for any existing bytes if you plan to continue
    /// communicating on the IO object.
    pub read_buf: Bytes,
    /// A read error the upgraded stream already hit on `io`.
    ///
    /// It follows `read_buf` and comes before any further
    /// read of `io`, which may not report it again (some
    /// sockets report a reset only once).
    pub read_err: Option<std::io::Error>,
    /// Extensions associated with this upgrade
    pub extensions: Extensions,
    /// Opaque resources whose lifetime is bound to the upgraded transport.
    _guards: Vec<OpaqueGuard>,
}

/// Get the pending HTTP upgrade from a request or response.
///
/// This reserves the stream against automatic relay pairing while the future
/// exists. Cloning an [`OnUpgrade`] does not reserve it. The first public
/// consumer to poll receives the stream exclusively until it completes or
/// is dropped. A relay decides ownership once on the final response.
pub fn handle_upgrade<T: ExtensionsRef>(
    msg: T,
) -> impl Future<Output = Result<Upgraded, BoxError>> + 'static {
    let handle = msg.extensions().get_ref::<OnUpgrade>().map(|upgrade| {
        let mut handle = upgrade.clone();
        handle.rx.lock().waiters += 1;
        handle.waiting = true;
        handle
    });
    async move {
        handle
            .ok_or_else(|| BoxError::from_static_str("no pending HTTP upgrade"))?
            .await
    }
}

/// The producer half of a pending HTTP upgrade, created with [`pending`].
pub struct Pending {
    tx: UpgradeSender,
}

/// Initiate an upgrade.
#[must_use]
pub fn pending() -> (Pending, OnUpgrade) {
    let (tx, rx) = oneshot::channel();
    (
        Pending { tx },
        OnUpgrade {
            rx: Arc::new(Mutex::new(UpgradeSlot {
                receiver: Some(rx),
                waiters: 0,
            })),
            deliveries: None,
            claimed: None,
            waiting: false,
        },
    )
}

pub(crate) struct UpgradeSelection {
    ingress: OnUpgrade,
    deliveries: Arc<Mutex<ResponseDeliveries>>,
}

impl UpgradeSelection {
    pub(crate) fn begin(extensions: &Extensions) -> Option<Self> {
        let mut ingress = extensions.self_get_ref::<OnUpgrade>()?.clone();
        let deliveries = Arc::new(Mutex::new(ResponseDeliveries::new()));
        ingress.deliveries = Some(Arc::downgrade(&deliveries));
        extensions.insert(ingress.clone());
        Some(Self {
            ingress,
            deliveries,
        })
    }

    pub(crate) fn finish(
        self,
        response: &Extensions,
    ) -> Option<impl Future<Output = Result<(Upgraded, Upgraded), BoxError>> + Send + 'static + use<>>
    {
        let egress = response.self_get_ref::<OnUpgrade>()?;
        let egress_identity = Arc::downgrade(&egress.rx);
        let chosen = {
            let mut candidates = self.deliveries.lock();
            candidates
                .iter()
                .position(|candidate| candidate.egress.ptr_eq(&egress_identity))
                .map(|index| candidates.swap_remove(index))
        };
        if let Some(chosen) = chosen {
            let ingress = self.ingress.rx.lock().take();
            if let Some(ingress) = ingress {
                _ = chosen.ingress.send(ingress);
            }
            return None;
        }
        self.ingress
            .take_pair(egress)
            .map(|(ingress, egress)| async move {
                tokio::try_join!(receive_upgrade(ingress), receive_upgrade(egress))
            })
    }
}

// ===== impl Upgraded =====

impl Upgraded {
    /// Create a new [`Upgraded`] from an IO stream and existing buffer.
    ///
    /// The [`Upgraded`] starts with a fork of the io [`Extensions`]: reads
    /// resolve through the io's chain — including the consumed HTTP
    /// connection's state such as its (typically broken)
    /// `ConnectionHealthWatcher` and its `MaxConcurrency` — but inserts land
    /// on the upgraded stream's own level. The fork is what lets a protocol
    /// handshake built on top install fresh per-connection state that shadows
    /// the consumed connection's (see `ConnectionHealthWatcher::install`)
    /// instead of mutating it; until such state is installed, lookups keep
    /// returning the inherited values. Message extensions are not copied by
    /// [`handle_upgrade`]: they can contain structural `Ingress` / `Egress`
    /// links back to this same io. A protocol-specific upgrade handler can
    /// explicitly transfer the typed message extensions it needs.
    pub fn new<T>(io: T, read_buf: Bytes) -> Self
    where
        T: Io + Unpin + ExtensionsRef,
    {
        let extensions = io.extensions().fork();
        extensions.insert(StreamTransformed {
            by: "rama-http::Upgraded",
        });
        Self {
            extensions,
            io: Rewind::new_buffered(Box::new(io), read_buf),
            _guards: Vec::new(),
        }
    }

    generate_set_and_with! {
        pub fn extensions(mut self, extensions: Extensions) -> Self {
            self.extensions = extensions;
            self
        }
    }

    /// Bind an opaque resource to the lifetime of this upgraded transport.
    ///
    /// The resource is retained when the transport is downcast into [`Parts`]
    /// and is released when the upgraded transport, or those parts, are
    /// dropped. This is useful for leases that must remain active for as long
    /// as the upgraded protocol is using the underlying connection.
    #[must_use]
    pub fn with_guard<G>(mut self, guard: G) -> Self
    where
        G: Send + 'static,
    {
        self._guards.push(OpaqueGuard {
            _guard: Box::new(guard),
        });
        self
    }

    /// Tries to downcast the internal trait object to the type passed.
    ///
    /// On success, returns the downcasted parts. Use
    /// [`Parts::read_buf`] first, then [`Parts::read_err`],
    /// before reading [`Parts::io`] again.
    ///
    /// # Errors
    ///
    /// On error, returns the `Upgraded` back.
    pub fn downcast<T: Io + Unpin>(self) -> Result<Parts<T>, Self> {
        let Self {
            io,
            extensions,
            _guards: guards,
        } = self;
        let (io, read_buf, read_err) = io.into_parts();
        match io.__downcast() {
            Ok(t) => Ok(Parts {
                io: *t,
                read_buf,
                read_err,
                extensions,
                _guards: guards,
            }),
            Err(io) => Err(Self {
                io: Rewind::from_parts(io, read_buf, read_err),
                extensions,
                _guards: guards,
            }),
        }
    }
}

// Private, with the single blanket impl below: coherence rules out any other
// impl (every implementor is `Io + Unpin`, which the blanket impl covers), and
// that impl keeps the default `__type_id`.
trait UpgradeIo: Io + Unpin {
    /// # Safety-usable invariant
    ///
    /// Returns `TypeId::of::<C>()` where `C` is the concrete type behind
    /// `self`, including when called through `dyn UpgradeIo`.
    fn __type_id(&self) -> TypeId {
        TypeId::of::<Self>()
    }
}

impl<T: Io + Unpin> UpgradeIo for T {}

impl dyn UpgradeIo {
    /// # Safety-usable invariant
    ///
    /// Returns true exactly when the concrete type behind `self` is `T`.
    fn __is<T: UpgradeIo>(&self) -> bool {
        // `__type_id` reports the concrete type (its safety-usable invariant),
        // and `TypeId`s are equal exactly for the same type.
        let t = TypeId::of::<T>();
        self.__type_id() == t
    }

    /// downcast a Box wrapped Type to a Box<T>
    /// implemented by raw pointer cast.
    fn __downcast<T: UpgradeIo>(self: Box<Self>) -> Result<Box<T>, Box<Self>> {
        if self.__is::<T>() {
            // Taken from `std::error::Error::downcast()`.
            let raw: *mut dyn UpgradeIo = Box::into_raw(self);
            // SAFETY: `Box::from_raw` requires a pointer from `Box::into_raw`
            // whose allocation has the layout of the target type. `raw` comes
            // from `Box::into_raw`, and `cast` keeps its data pointer. `__is`
            // returned true, so by its safety-usable invariant the concrete
            // type behind `raw` is `T`, and the allocation has `T`'s layout.
            // Postcondition: the returned `Box<T>` owns the allocation.
            Ok(unsafe { Box::from_raw(raw.cast()) })
        } else {
            Err(self)
        }
    }
}

#[warn(clippy::missing_trait_methods)]
impl AsyncRead for Upgraded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

#[warn(clippy::missing_trait_methods)]
impl AsyncWrite for Upgraded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
}

impl fmt::Debug for Upgraded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upgraded").finish()
    }
}

impl fmt::Debug for Pending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending").finish()
    }
}

// ===== impl OnUpgrade =====

impl OnUpgrade {
    /// Whether a consumer owns or has already consumed the stream.
    /// A pending public consumer releases its claim if dropped.
    #[must_use]
    pub fn has_handled_upgrade(&self) -> bool {
        self.rx.lock().receiver.is_none()
    }

    pub(crate) fn take_pair(&self, egress: &Self) -> Option<(UpgradeReceiver, UpgradeReceiver)> {
        self.with_pair(egress, |ingress, egress| {
            if !ingress.available() || !egress.available() {
                return None;
            }
            Some((ingress.take()?, egress.take()?))
        })
    }

    fn with_pair<T>(
        &self,
        egress: &Self,
        f: impl FnOnce(&mut UpgradeSlot, &mut UpgradeSlot) -> Option<T>,
    ) -> Option<T> {
        // Exclusive claim of both halves in a fixed lock order.
        match Arc::as_ptr(&self.rx).cmp(&Arc::as_ptr(&egress.rx)) {
            std::cmp::Ordering::Less => {
                let mut ingress = self.rx.lock();
                f(&mut ingress, &mut egress.rx.lock())
            }
            std::cmp::Ordering::Greater => {
                let mut egress = egress.rx.lock();
                f(&mut self.rx.lock(), &mut egress)
            }
            std::cmp::Ordering::Equal => None,
        }
    }

    pub(crate) fn response_delivery(&self) -> Option<&Self> {
        self.deliveries.as_ref().map(|_| self)
    }

    pub(crate) fn reserve_relay(
        &self,
        egress: &Self,
    ) -> Option<
        impl Future<Output = Result<Option<(Upgraded, Upgraded)>, BoxError>> + Send + 'static + use<>,
    > {
        let deliveries = self.deliveries.as_ref()?.upgrade()?;
        let rx = self.with_pair(egress, |ingress, egress| {
            if ingress.available() {
                egress.take()
            } else {
                None
            }
        })?;
        let (ingress, paired) = oneshot::channel();
        // The request selection owns the senders. Finishing the response releases unused
        // reservations even if middleware retained their response extensions.
        deliveries.lock().push(ResponseDelivery {
            egress: Arc::downgrade(&egress.rx),
            ingress,
        });
        Some(async move {
            let Ok(ingress) = paired.await else {
                return Ok(None);
            };
            tokio::try_join!(receive_upgrade(ingress), receive_upgrade(rx)).map(Some)
        })
    }
}

pub(crate) async fn receive_upgrade(rx: UpgradeReceiver) -> Result<Upgraded, BoxError> {
    rx.await.map_err(|_closed| {
        BoxError::from_static_str("OnUpgrade: cancelled while expecting upgrade")
    })?
}

impl Future for OnUpgrade {
    type Output = Result<Upgraded, BoxError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.claimed.is_none() {
            this.claimed = this.rx.lock().receiver.take();
        }
        let Some(rx) = this.claimed.as_mut() else {
            return Poll::Ready(Err(BoxError::from_static_str(
                "HTTP upgrade is already claimed or consumed",
            )));
        };
        let result = Pin::new(rx).poll(cx);
        if result.is_ready() {
            this.claimed = None;
        }
        result.map(|res| match res {
            Ok(Ok(upgraded)) => Ok(upgraded),
            Ok(Err(err)) => Err(err),
            Err(_oneshot_canceled) => Err(BoxError::from_static_str(
                "OnUpgrade: cancelled while expecting upgrade",
            )),
        })
    }
}

impl Drop for OnUpgrade {
    fn drop(&mut self) {
        let restore = self.claimed.is_some();
        if self.waiting || restore {
            let mut slot = self.rx.lock();
            if self.waiting {
                slot.waiters -= 1;
            }
            if restore {
                debug_assert!(slot.receiver.is_none());
                slot.receiver = self.claimed.take();
            }
        }
    }
}

impl fmt::Debug for OnUpgrade {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnUpgrade").finish_non_exhaustive()
    }
}

// ===== impl Pending =====

impl Pending {
    /// fulfill the pending upgrade with the given [`Upgraded`] stream.
    pub fn fulfill(self, upgraded: Upgraded) {
        trace!("pending upgrade fulfill");
        _ = self.tx.send(Ok(upgraded));
    }

    /// Don't fulfill the pending Upgrade, but instead signal that
    /// upgrades are handled manually.
    pub fn manual(self) {
        trace!("pending upgrade handled manually");
        _ = self.tx.send(Err(BoxError::from_static_str(
            "OnUpgrade: manual upgrade failed",
        )));
    }
}

#[cfg(test)]
mod tests {
    use rama_core::ServiceInput;
    use rama_core::extensions::Extension;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio_test::io::{Builder, Mock};

    use super::*;

    #[test]
    fn upgraded_downcast() {
        let io = Builder::default().build();
        let io = ServiceInput::new(io);
        let upgraded = Upgraded::new(io, Bytes::new());
        let upgraded = upgraded.downcast::<std::io::Cursor<Vec<u8>>>().unwrap_err();
        upgraded.downcast::<ServiceInput<Mock>>().unwrap();
    }

    #[test]
    fn upgraded_carries_stream_transformed_marker() {
        let io = ServiceInput::new(Builder::default().build());
        let upgraded = Upgraded::new(io, Bytes::new());
        let marker = upgraded
            .extensions()
            .get_ref::<StreamTransformed>()
            .expect("Upgraded::new must insert the StreamTransformed marker");
        assert_eq!(marker.by, "rama-http::Upgraded");
    }

    #[test]
    fn upgraded_guard_survives_downcast() {
        struct DropFlag(Arc<AtomicBool>);

        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let io = ServiceInput::new(Builder::default().build());
        let upgraded = Upgraded::new(io, Bytes::new()).with_guard(DropFlag(dropped.clone()));

        let upgraded = upgraded.downcast::<std::io::Cursor<Vec<u8>>>().unwrap_err();
        assert!(!dropped.load(Ordering::Acquire));

        let parts = upgraded.downcast::<ServiceInput<Mock>>().unwrap();
        assert!(!dropped.load(Ordering::Acquire));
        drop(parts);
        assert!(dropped.load(Ordering::Acquire));
    }

    /// Reads EOF right away and sends on every write it gets.
    struct WriteRecorder(tokio::sync::mpsc::UnboundedSender<Vec<u8>>);

    impl AsyncRead for WriteRecorder {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for WriteRecorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            _ = self.0.send(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn relay_sends_upgrade_leftover_with_ready_data() {
        use rama_core::{Service, io::Bridge};
        use rama_net::proxy::IoForwardService;
        use tokio::io::AsyncWriteExt;

        // bytes read past the head, then more already in flight
        let (mut client, proxy) = tokio::io::duplex(64);
        client.write_all(b"rest").await.unwrap();
        drop(client);
        let upgraded = Upgraded::new(ServiceInput::new(proxy), Bytes::from_static(b"head "));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        IoForwardService::default()
            .serve(Bridge::io(upgraded, ServiceInput::new(WriteRecorder(tx))))
            .await
            .unwrap();

        let mut writes = Vec::new();
        while let Ok(write) = rx.try_recv() {
            writes.push(write);
        }
        assert_eq!(writes, [b"head rest".to_vec()]);
    }

    /// An upgraded stream whose replay bytes were read, with
    /// the inner io's reset deferred past them.
    async fn upgraded_with_deferred_reset() -> Upgraded {
        use tokio::io::AsyncReadExt;

        let mock = Builder::new()
            .read_error(io::ErrorKind::ConnectionReset.into())
            .build();
        let mut upgraded = Upgraded::new(ServiceInput::new(mock), Bytes::from_static(b"ab"));
        let mut buf = [0u8; 16];
        let n = upgraded.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ab");
        upgraded
    }

    #[tokio::test]
    async fn failed_downcast_keeps_deferred_read_error() {
        use tokio::io::AsyncReadExt;

        let mut upgraded = upgraded_with_deferred_reset()
            .await
            .downcast::<std::io::Cursor<Vec<u8>>>()
            .unwrap_err();
        let mut buf = [0u8; 16];
        let err = upgraded.read(&mut buf).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(upgraded.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn failed_then_successful_downcast_carries_read_error() {
        let parts = upgraded_with_deferred_reset()
            .await
            .downcast::<std::io::Cursor<Vec<u8>>>()
            .unwrap_err()
            .downcast::<ServiceInput<Mock>>()
            .unwrap();
        assert!(parts.read_buf.is_empty());
        assert_eq!(
            parts.read_err.map(|err| err.kind()),
            Some(io::ErrorKind::ConnectionReset)
        );
    }

    #[tokio::test]
    async fn downcast_carries_deferred_read_error() {
        let parts = upgraded_with_deferred_reset()
            .await
            .downcast::<ServiceInput<Mock>>()
            .unwrap();
        assert!(parts.read_buf.is_empty());
        assert_eq!(
            parts.read_err.map(|err| err.kind()),
            Some(io::ErrorKind::ConnectionReset)
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq, Extension)]
    struct MessageExtension(&'static str);

    #[tokio::test]
    async fn handle_upgrade_keeps_message_extensions_out_of_transport() {
        let (pending, on_upgrade) = pending();
        let extensions = Extensions::new();
        extensions.insert(on_upgrade);
        extensions.insert(MessageExtension("middleware"));
        let io = ServiceInput::new(Builder::default().build());
        pending.fulfill(Upgraded::new(io, Bytes::new()));

        let upgraded = handle_upgrade(&extensions).await.unwrap();
        assert!(
            upgraded
                .extensions()
                .get_ref::<MessageExtension>()
                .is_none(),
            "message extensions may contain links back to the upgraded transport"
        );
    }
}

#[cfg(test)]
#[path = "upgrade_dispatch_tests.rs"]
mod upgrade_dispatch_tests;
