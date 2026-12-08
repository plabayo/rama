#[cfg(feature = "dial9")]
use rama_core::extensions::ExtensionsRef as _;
use rama_core::{
    error::{BoxError, ErrorContext},
    extensions::Extensions,
    telemetry::tracing,
};
#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
use rama_net::socket::DeviceName;
#[cfg(all(
    test,
    any(target_os = "android", target_os = "linux", target_vendor = "apple")
))]
use rama_net::socket::tcp::DEFAULT_NOTSENT_LOWAT;
use rama_net::{
    address::{HostWithPort, SocketAddress, ip::IntoCanonicalIpAddr as _},
    client::{ConnectionError, ConnectionErrorKind, ConnectorTarget},
    mode::ConnectIpMode,
    socket::SocketOptions,
    stream::Socket as _,
};
use rama_utils::macros::error::static_str_error;
use std::{net::SocketAddr, sync::Arc};

use crate::TcpStream;

/// Trait used internally by [`tcp_connect`] and the `TcpConnector`
/// to actually establish the [`TcpStream`]
pub trait TcpStreamConnector: Send + Sync + 'static {
    /// Type of error that can occurr when establishing the connection failed.
    type Error: Send + 'static;

    /// Connect to the target via the given [`SocketAddr`]ess to establish a [`TcpStream`].
    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<TcpStream, Self::Error>> + Send + '_;
}

impl TcpStreamConnector for () {
    type Error = std::io::Error;

    #[inline(always)]
    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        tcp_connect_with_socket_opts(&SocketOptions::default_tcp(), addr).await
    }
}

#[derive(Debug, Clone, Default)]
#[non_exhaustive]
/// a [`TcpStreamConnector`] implementation which
/// denies all incoming tcp connector requests with a [`TcpConnectDeniedError`].
pub struct DenyTcpStreamConnector;

impl DenyTcpStreamConnector {
    #[inline(always)]
    /// Create a new [`Default`] [`DenyTcpStreamConnector`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

static_str_error! {
    #[doc = "TCP connect denied"]
    pub struct TcpConnectDeniedError;
}

impl TcpStreamConnector for DenyTcpStreamConnector {
    type Error = TcpConnectDeniedError;

    async fn connect(&self, _: SocketAddr) -> Result<TcpStream, Self::Error> {
        Err(TcpConnectDeniedError)
    }
}

impl<T: TcpStreamConnector> TcpStreamConnector for Arc<T> {
    type Error = T::Error;

    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<TcpStream, Self::Error>> + Send + '_ {
        (**self).connect(addr)
    }
}

impl TcpStreamConnector for Arc<SocketOptions> {
    type Error = BoxError;

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        tcp_connect_with_socket_opts_async(self, addr).await
    }
}

impl TcpStreamConnector for SocketAddress {
    type Error = BoxError;

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        let bind_addr = *self;
        let opts = SocketOptions {
            address: Some(bind_addr),
            ..SocketOptions::default_tcp()
        };
        tcp_connect_with_socket_opts_async(&opts, addr).await
    }
}

#[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
#[cfg_attr(
    docsrs,
    doc(cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux")))
)]
impl TcpStreamConnector for DeviceName {
    type Error = BoxError;

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        let bind_interface = self.clone();
        tcp_connect_with_socket_opts_async(
            &SocketOptions {
                device: Some(bind_interface),
                ..SocketOptions::default_tcp()
            },
            addr,
        )
        .await
    }
}

#[inline(always)]
async fn tcp_connect_with_socket_opts_async(
    opts: &SocketOptions,
    addr: SocketAddr,
) -> Result<TcpStream, BoxError> {
    tcp_connect_with_socket_opts(opts, addr)
        .await
        .context("tcp connect with socket options")
        .context_field("address", addr)
}

async fn tcp_connect_with_socket_opts(
    opts: &SocketOptions,
    addr: SocketAddr,
) -> std::io::Result<TcpStream> {
    let (socket, addr) = opts.try_build_socket_for_peer(addr.into_canonical_ip_addr().into())?;
    socket.set_nonblocking(true)?;
    match socket.connect(&addr.into()) {
        Ok(()) => {}
        Err(err) if nonblocking_connect_in_progress(&err) => {}
        Err(err) => return Err(err),
    }
    let stream = TcpStream::try_from_connecting_socket(socket, Default::default()).await?;
    refuse_self_connect(&stream)?;
    Ok(stream)
}

/// A dial to a local port without a listener can be given that port as its source and
/// then complete against itself (TCP simultaneous open), reading back what it writes.
fn refuse_self_connect(stream: &TcpStream) -> std::io::Result<()> {
    match (stream.local_addr(), stream.peer_addr()) {
        (Ok(local), Ok(peer)) if local == peer => Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "tcp dial reached itself: nothing listens at the target address",
        )),
        _ => Ok(()),
    }
}

fn nonblocking_connect_in_progress(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::AlreadyExists
    ) || nonblocking_connect_in_progress_os(err)
}

#[cfg(target_family = "unix")]
fn nonblocking_connect_in_progress_os(err: &std::io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EINPROGRESS | libc::EALREADY))
}

#[cfg(not(target_family = "unix"))]
fn nonblocking_connect_in_progress_os(_err: &std::io::Error) -> bool {
    false
}

impl<ConnectFn, ConnectFnFut, ConnectFnErr> TcpStreamConnector for ConnectFn
where
    ConnectFn: Fn(SocketAddr) -> ConnectFnFut + Send + Sync + 'static,
    ConnectFnFut: Future<Output = Result<TcpStream, ConnectFnErr>> + Send + 'static,
    ConnectFnErr: Into<BoxError> + Send + 'static,
{
    type Error = ConnectFnErr;

    fn connect(
        &self,
        addr: SocketAddr,
    ) -> impl Future<Output = Result<TcpStream, Self::Error>> + Send + '_ {
        (self)(addr)
    }
}

macro_rules! impl_stream_connector_either {
    ($id:ident, $($param:ident),+ $(,)?) => {
        impl<$($param),+> TcpStreamConnector for ::rama_core::combinators::$id<$($param),+>
        where
            $(
                $param: TcpStreamConnector<Error: Into<BoxError>>,
            )+
        {
            type Error = BoxError;

            async fn connect(
                &self,
                addr: SocketAddr,
            ) -> Result<TcpStream, Self::Error> {
                match self {
                    $(
                        ::rama_core::combinators::$id::$param(s) => s.connect(addr).await.into_box_error(),
                    )+
                }
            }
        }
    };
}

::rama_core::combinators::impl_either!(impl_stream_connector_either);

#[inline]
/// Establish a [`TcpStream`] connection for the given [`HostWithPort`],
/// using the default settings and no custom state.
///
/// Use [`tcp_connect`] in case you want to customise any of these settings,
/// or use a [`rama_net::client::ConnectorService`] for even more advanced possibilities.
pub async fn default_tcp_connect(
    extensions: &Extensions,
    address: HostWithPort,
) -> Result<(TcpStream, SocketAddr), BoxError>
where
{
    tcp_connect(extensions, address, &()).await
}

/// Establish a [`TcpStream`] connection and return the dial address.
///
/// The host must be an IP address. Domain-name resolution belongs in
/// `rama-dns` connector middleware.
///
/// IPv4-mapped IPv6 targets are dialed as IPv4.
pub async fn tcp_connect<Connector>(
    extensions: &Extensions,
    target: impl Into<ConnectorTarget>,
    connector: &Connector,
) -> Result<(TcpStream, SocketAddr), BoxError>
where
    Connector: TcpStreamConnector<Error: Into<BoxError> + Send + 'static>,
{
    let target = target.into();
    let native = match target {
        ConnectorTarget::Socket(address) => Some(address),
        ConnectorTarget::Authority(_) => None,
    };
    let HostWithPort { host, port } = target.into_authority();

    let ip = host
        .try_as_ip()
        .context("tcp connector target host is not an IP address")?;
    let ip = extensions
        .get_ref::<ConnectIpMode>()
        .copied()
        .unwrap_or_default()
        .validate_ip(ip)
        .map_err(|error| ConnectionError::local(error, ConnectionErrorKind::InvalidInput))
        .context_field("host", host)
        .context_field("port", port)?;

    let addr = match native {
        Some(address) if ip.is_ipv6() => address.into_std(),
        _ => SocketAddr::from((ip, port)),
    };
    tracing::trace!(
        network.protocol.name = "tcp",
        network.peer.address = %ip,
        network.peer.port = port,
        "tcp connect attempt",
    );

    #[cfg(feature = "dial9")]
    let operation = rama_core::telemetry::dial9::Operation::new("tcp.connect");
    #[cfg(feature = "dial9")]
    operation.record_event_with(|context| crate::dial9::TcpConnectAttempt {
        timestamp_ns: rama_core::telemetry::dial9::core::clock_monotonic_ns(),
        flow_id: context.flow_id(),
        operation_id: context.operation_id(),
        remote_ip: rama_net::address::Host::Address(ip),
        remote_port: u32::from(port),
    });
    let connect = connector.connect(addr);
    #[cfg(feature = "dial9")]
    let result = operation.context().scope(connect).await;
    #[cfg(not(feature = "dial9"))]
    let result = connect.await;
    #[cfg(feature = "dial9")]
    {
        if let Ok(stream) = &result
            && operation.is_recorded()
        {
            stream.extensions().insert(operation.context());
        }
        operation.finish(if result.is_ok() {
            rama_core::telemetry::dial9::Outcome::Success
        } else {
            rama_core::telemetry::dial9::Outcome::Error
        });
    }
    let stream = result
        .into_box_error()
        .context("tcp connector failed to connect to IP address")?;
    Ok((stream, addr))
}

#[cfg(test)]
mod tests {
    use std::{
        convert::Infallible,
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6},
    };

    use super::*;
    use rama_core::{Service as _, error::CauseExt as _};
    use rama_net::{
        client::{AbortableConnectorService, ConnectRequest},
        mode::ConnectIpMode,
    };

    use crate::client::service::TcpConnector;

    #[tokio::test]
    async fn tcp_connect_dials_the_native_connector_target() {
        let native = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3));
        let extensions = Extensions::new();
        let connector = RecordingDenyConnector::default();
        Box::pin(tcp_connect(&extensions, native, &connector))
            .await
            .unwrap_err();
        assert_eq!(connector.recorded_addrs(), [native]);

        let request = ConnectRequest::for_target(native.into(), extensions.fork());
        let error =
            AbortableConnectorService::new(TcpConnector::new().with_connector(connector.clone()))
                .serve(request)
                .await
                .unwrap_err();
        assert!(error.has_cause::<TcpConnectDeniedError>());
        assert_eq!(connector.recorded_addrs(), [native, native]);
    }

    #[tokio::test]
    async fn tcp_connect_rejects_domain_target_before_dialing() {
        let ext = Extensions::new();
        tcp_connect(
            &ext,
            HostWithPort::example_domain_http(),
            &PanicTcpConnector,
        )
        .await
        .unwrap_err();
    }

    #[tokio::test]
    async fn test_default_tcp_connect_with_incompatible_connect_ip_mode_and_connector_return_dummy()
    {
        test_generic_err((Ipv4Addr::LOCALHOST, 443).into(), &PanicTcpConnector, {
            let ext = Extensions::new();
            ext.insert(ConnectIpMode::Ipv6);
            Some(ext)
        })
        .await;
        test_generic_err((Ipv6Addr::LOCALHOST, 443).into(), &PanicTcpConnector, {
            let ext = Extensions::new();
            ext.insert(ConnectIpMode::Ipv4);
            Some(ext)
        })
        .await;
    }

    async fn test_generic_err<Connector>(
        address: HostWithPort,
        connector: &Connector,
        extensions: Option<Extensions>,
    ) where
        Connector: TcpStreamConnector<Error: Into<BoxError> + Send + 'static>,
    {
        let extensions = extensions.unwrap_or_default();
        _ = tcp_connect(&extensions, address, connector)
            .await
            .unwrap_err();
    }

    #[derive(Debug, Clone)]
    struct PanicTcpConnector;

    impl TcpStreamConnector for PanicTcpConnector {
        type Error = Infallible;

        #[expect(
            clippy::unreachable,
            reason = "test fixture: this connector is wired up but the tested code path never invokes it"
        )]
        async fn connect(&self, _: SocketAddr) -> Result<TcpStream, Self::Error> {
            unreachable!()
        }
    }

    #[derive(Clone, Default)]
    struct RecordingDenyConnector {
        addrs: Arc<rama_utils::collections::AppendOnlyVec<SocketAddr>>,
    }

    impl RecordingDenyConnector {
        fn recorded_addrs(&self) -> Vec<SocketAddr> {
            self.addrs.iter().copied().collect()
        }
    }

    impl TcpStreamConnector for RecordingDenyConnector {
        type Error = TcpConnectDeniedError;

        async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
            self.addrs.push(addr);
            Err(TcpConnectDeniedError)
        }
    }

    #[tokio::test]
    async fn test_tcp_connect_canonicalizes_v4_mapped_ipv6_target() {
        // `::ffff:127.0.0.1` identifies IPv4 wire traffic (dual-stack
        // socket form, e.g. WFP redirect targets on Windows): the
        // connector must be asked to connect to the embedded IPv4
        // address, never to an (AF_INET6) v4-mapped one.
        let connector = RecordingDenyConnector::default();
        let ext = Extensions::new();
        let target: IpAddr = "::ffff:127.0.0.1".parse().unwrap();

        let result = tcp_connect(&ext, (target, 443), &connector).await;
        assert!(result.is_err(), "deny connector: connect must fail");

        assert_eq!(
            connector.recorded_addrs(),
            vec![SocketAddr::from(([127, 0, 0, 1], 443))]
        );
    }

    #[tokio::test]
    async fn test_tcp_connect_v4_mapped_ipv6_target_counts_as_ipv4_for_connect_ip_mode() {
        let target: IpAddr = "::ffff:127.0.0.1".parse().unwrap();

        // allowed under IPv4-only connect mode (it IS IPv4 traffic)...
        let connector = RecordingDenyConnector::default();
        let ext = Extensions::new();
        ext.insert(ConnectIpMode::Ipv4);
        let result = tcp_connect(&ext, (target, 443), &connector).await;
        assert!(result.is_err(), "deny connector: connect must fail");
        assert_eq!(
            connector.recorded_addrs(),
            vec![SocketAddr::from(([127, 0, 0, 1], 443))]
        );

        // ...and rejected under IPv6-only connect mode, without
        // ever reaching the connector.
        let ext = Extensions::new();
        ext.insert(ConnectIpMode::Ipv6);
        let result = tcp_connect(&ext, (target, 443), &PanicTcpConnector).await;
        assert!(
            result.is_err(),
            "v4-mapped target must be rejected in IPv6-only mode"
        );
    }
}

#[cfg(all(test, any(target_os = "windows", target_family = "unix")))]
mod unix_windows_tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use rama_core::error::error_chain;

    // The dial primitives canonicalize themselves, so even a raw
    // (resolver-bypassing) `TcpStreamConnector` call with a v4-mapped
    // target must dial the embedded IPv4 address.

    #[expect(
        clippy::unwrap_used,
        reason = "test helper: cfg(test) module, but clippy's allow-*-in-tests detection doesn't propagate through this generic test fn"
    )]
    async fn test_generic_connector_dials_v4_mapped_target_as_ipv4<C>(connector: C)
    where
        C: TcpStreamConnector<Error: std::fmt::Debug>,
    {
        use rama_net::stream::Socket as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let target: SocketAddr = format!("[::ffff:127.0.0.1]:{port}").parse().unwrap();
        let stream = connector.connect(target).await.unwrap();
        assert_eq!(
            stream.peer_addr().unwrap(),
            SocketAddress::from(([127, 0, 0, 1], port))
        );
    }

    #[tokio::test]
    async fn test_unit_connector_dials_v4_mapped_target_as_ipv4() {
        test_generic_connector_dials_v4_mapped_target_as_ipv4(()).await;
    }

    #[tokio::test]
    async fn test_socket_opts_connector_dials_v4_mapped_target_as_ipv4() {
        test_generic_connector_dials_v4_mapped_target_as_ipv4(Arc::new(
            SocketOptions::default_tcp(),
        ))
        .await;
    }

    /// Whether `TCP_NODELAY` is on for a stream `connector` dials to a local listener.
    #[expect(
        clippy::unwrap_used,
        reason = "test helper: cfg(test) module, but clippy's allow-*-in-tests detection doesn't propagate through this generic test fn"
    )]
    async fn connected_nodelay<C>(connector: C) -> bool
    where
        C: TcpStreamConnector<Error: std::fmt::Debug>,
    {
        use rama_net::socket::AsSocketRef as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = connector
            .connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        stream.as_socket_ref().tcp_nodelay().unwrap()
    }

    // With its source bound to the target address, a Linux dial connects to itself.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_dial_that_reaches_itself_is_refused() {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let source = SocketAddress::from(addr);
        let error = tokio::time::timeout(std::time::Duration::from_secs(10), source.connect(addr))
            .await
            .unwrap()
            .unwrap_err();
        let refused = error_chain(error.as_ref())
            .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
            .any(|cause| cause.kind() == std::io::ErrorKind::ConnectionRefused);
        assert!(refused, "{error:?}");
    }

    #[tokio::test]
    async fn test_unit_connector_sets_nodelay() {
        assert!(connected_nodelay(()).await);
    }

    #[tokio::test]
    async fn test_default_tcp_socket_options_set_nodelay() {
        assert!(connected_nodelay(Arc::new(SocketOptions::default_tcp())).await);
        assert!(connected_nodelay(SocketAddress::local_ipv4(0)).await);
    }

    #[cfg(any(target_os = "android", target_os = "linux", target_vendor = "apple"))]
    #[tokio::test]
    async fn test_default_connectors_set_the_notsent_lowat_default() {
        async fn connected_lowat<C>(connector: C) -> u32
        where
            C: TcpStreamConnector<Error: std::fmt::Debug>,
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let stream = connector
                .connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            rama_net::socket::tcp::tcp_notsent_lowat(&stream).unwrap()
        }

        assert_eq!(connected_lowat(()).await, DEFAULT_NOTSENT_LOWAT);
        assert_eq!(
            connected_lowat(Arc::new(SocketOptions::default_tcp())).await,
            DEFAULT_NOTSENT_LOWAT
        );
        assert_eq!(
            connected_lowat(SocketAddress::local_ipv4(0)).await,
            DEFAULT_NOTSENT_LOWAT
        );
    }

    #[tokio::test]
    async fn test_explicit_nodelay_socket_options_are_respected() {
        let with = |tcp_no_delay| {
            Arc::new(SocketOptions {
                tcp_no_delay,
                ..SocketOptions::default_tcp()
            })
        };
        assert!(!connected_nodelay(with(Some(false))).await);

        // `None` leaves the operating system default, which a plain dial reports.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let os_default = std::net::TcpStream::connect(listener.local_addr().unwrap())
            .unwrap()
            .nodelay()
            .unwrap();
        assert_eq!(connected_nodelay(with(None)).await, os_default);
    }
}
