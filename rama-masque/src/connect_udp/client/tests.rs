use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use parking_lot::Mutex;
use rama_core::service::service_fn;
use rama_http::Version;
use rama_net::{
    ConnectorTargetInputExt as _, TargetHttpVersionInputExt as _,
    address::{HostWithPort, ProxyPathTemplate, ProxyProtocol, SocketAddress, SocketAddressV6},
    client::{MaybeProxied, MaybeProxiedConnector, ProxiedRoute},
};
use rama_udp::test_utils::MemoryDatagramSocket;

use super::*;

fn no_proxy() -> impl ConnectorService<ConnectRequest, Connection = RefusingConnection> {
    service_fn(async |input: ConnectRequest| {
        Err::<EstablishedClientConnection<RefusingConnection, _>, _>(
            ConnectionError::local(
                BoxError::from_static_str("no tunnel may be opened"),
                ConnectionErrorKind::Unavailable,
            )
            .context_field("authority", input.authority),
        )
    })
}

#[derive(Debug, Clone, ExtensionsRef)]
struct RefusingConnection {
    extensions: Extensions,
}

impl Service<Request<ProxyRequestBody<Body>>> for RefusingConnection {
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, _: Request<ProxyRequestBody<Body>>) -> Result<Self::Output, Self::Error> {
        Err(BoxError::from_static_str("proxy connection refused"))
    }
}

fn counting_inner(
    connections: Arc<AtomicUsize>,
) -> impl ConnectorService<ConnectRequest, Connection = MemoryDatagramSocket> {
    service_fn(move |input: ConnectRequest| {
        let connections = connections.clone();
        async move {
            connections.fetch_add(1, Ordering::SeqCst);
            let (conn, _peer) = MemoryDatagramSocket::pair(
                SocketAddress::local_ipv4(4000),
                SocketAddress::local_ipv4(4001),
                NonZeroUsize::MIN,
            );
            Ok::<_, ConnectionError>(EstablishedClientConnection { input, conn })
        }
    })
}

fn request(target: &str, route: Option<&str>) -> ConnectRequest {
    let request = ConnectRequest::new(HostWithPort::try_from(target).unwrap());
    if let Some(proxy) = route {
        request
            .extensions
            .insert(ProxyRoute::Proxy(ProxyAddress::try_from(proxy).unwrap()));
    }
    request
}

fn maybe_tunneled(
    connections: Arc<AtomicUsize>,
) -> impl ConnectorService<
    ConnectRequest,
    Connection = MaybeProxied<MemoryDatagramSocket, ConnectUdpSocket>,
> {
    MaybeProxiedConnector::new(
        counting_inner(connections),
        HttpConnectUdpProxyConnector::new(no_proxy(), WeakScope::detached()),
        ProxiedRoute::new(),
    )
}

#[tokio::test]
async fn requests_without_a_masque_tunnel_go_to_the_inner_connector() {
    let connections = Arc::new(AtomicUsize::new(0));
    let connector = maybe_tunneled(connections.clone());
    let EstablishedClientConnection { conn, .. } = connector
        .connect(request("127.0.0.1:443", None))
        .await
        .unwrap();
    assert!(matches!(conn, MaybeProxied::Direct { .. }), "{conn:?}");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_route_to_any_other_proxy_is_refused_never_bypassed() {
    let connections = Arc::new(AtomicUsize::new(0));
    let connector = maybe_tunneled(connections.clone());
    for proxy in [
        "socks5://127.0.0.1:1080",
        "h3://127.0.0.1:443/ip/{target}/{ipproto}",
        "h3://127.0.0.1:443",
        "https://127.0.0.1:443",
    ] {
        let error = connector
            .connect(request("192.0.2.1:443", Some(proxy)))
            .await
            .unwrap_err();
        assert!(
            format!("{error:?}").contains("connect-udp proxies only"),
            "{proxy}: {error:?}"
        );
        assert_eq!(
            (error.domain(), error.kind()),
            (
                ConnectionErrorDomain::Local,
                ConnectionErrorKind::InvalidInput
            ),
            "{proxy}: {error:?}"
        );
    }
    assert_eq!(connections.load(Ordering::SeqCst), 0);
}

#[test]
fn the_tunnel_keeps_the_native_literal_out_of_the_uri() {
    let native = SocketAddress::from(SocketAddressV6::new("fe80::2".parse().unwrap(), 443, 7, 3));
    let input = ConnectRequest::for_target(native.into(), Extensions::new());
    let target = tunnel_target(&input).unwrap();
    assert!(
        target
            .socket_peer()
            .unwrap()
            .eq_exact(&SocketAddress::new(native.ip_addr(), native.port()))
    );
    let proxy = ProxyAddress::try_from("h3+udp://proxy.example:443").unwrap();
    let request = connect_udp_request(&proxy, &target, Version::HTTP_3).unwrap();
    assert_eq!(
        request.uri().to_string(),
        "https://proxy.example:443/.well-known/masque/udp/fe80%3A%3A2/443/",
    );
}

#[tokio::test]
async fn a_tunnel_to_port_zero_is_refused_before_the_proxy_is_asked() {
    let connector = HttpConnectUdpProxyConnector::new(no_proxy(), WeakScope::detached());
    let error = connector
        .serve(request("192.0.2.1:0", Some("h3+udp://127.0.0.1:443")))
        .await
        .unwrap_err();
    assert!(format!("{error:?}").contains("port is zero"), "{error:?}");
}

#[derive(Debug, Clone, ExtensionsRef)]
struct AnsweringConnection {
    extensions: Extensions,
    status: StatusCode,
}

impl Service<Request<ProxyRequestBody<Body>>> for AnsweringConnection {
    type Output = Response;
    type Error = BoxError;

    async fn serve(&self, _: Request<ProxyRequestBody<Body>>) -> Result<Self::Output, Self::Error> {
        let mut response = Response::new(Body::empty());
        *response.status_mut() = self.status;
        Ok(response)
    }
}

#[tokio::test]
async fn a_refusing_proxy_keeps_the_kind_of_its_refusal() {
    for (status, domain, kind) in [
        (
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            ConnectionErrorDomain::Transport,
            ConnectionErrorKind::Authentication,
        ),
        (
            StatusCode::FORBIDDEN,
            ConnectionErrorDomain::Transport,
            ConnectionErrorKind::Rejected,
        ),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            ConnectionErrorDomain::Transport,
            ConnectionErrorKind::Unavailable,
        ),
        (
            StatusCode::BAD_GATEWAY,
            ConnectionErrorDomain::Application,
            ConnectionErrorKind::Unavailable,
        ),
    ] {
        let proxy = service_fn(move |input: ConnectRequest| async move {
            Ok::<_, ConnectionError>(EstablishedClientConnection {
                input,
                conn: AnsweringConnection {
                    extensions: Extensions::new(),
                    status,
                },
            })
        });
        let connector = HttpConnectUdpProxyConnector::new(proxy, WeakScope::detached());

        let error = connector
            .serve(request(
                "example.com:443",
                Some("http+udp://proxy.example:8080"),
            ))
            .await
            .unwrap_err();

        assert_eq!((error.domain(), error.kind()), (domain, kind), "{status}");
    }
}

#[tokio::test]
async fn a_tunnel_asks_the_proxy_connector_for_the_proxy_in_its_own_version() {
    for version in [Version::HTTP_11, Version::HTTP_2, Version::HTTP_3] {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let proxy = service_fn({
            let seen = seen.clone();
            move |input: ConnectRequest| {
                seen.lock()
                    .push((input.connector_authority(), input.target_http_version()));
                async move {
                    Err::<EstablishedClientConnection<RefusingConnection, _>, _>(
                        ConnectionError::local(
                            BoxError::from_static_str("proxy unreachable"),
                            ConnectionErrorKind::Unavailable,
                        ),
                    )
                }
            }
        });
        let connector = HttpConnectUdpProxyConnector::new(proxy, WeakScope::detached());

        let input = request("example.com:443", None);
        input.extensions.insert(ProxyRoute::Proxy(ProxyAddress {
            protocol: ProxyProtocol::Http {
                version: Some(version),
                secure: true,
                path_template: Some(ProxyPathTemplate::connect_udp_default()),
            },
            ..ProxyAddress::try_from("h3+udp://proxy.example:443").unwrap()
        }));
        let error = connector.serve(input).await.unwrap_err();

        assert!(
            format!("{error:?}").contains("proxy unreachable"),
            "{version:?}: {error:?}"
        );
        assert_eq!(
            *seen.lock(),
            [(
                Some(HostWithPort::try_from("proxy.example:443").unwrap()),
                Some(version)
            )],
            "{version:?}"
        );
    }
}
