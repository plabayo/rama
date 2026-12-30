//! The CONNECT-UDP acceptance matrix: every case is one value per dimension, run by one
//! harness on loopback with Rama on every side. Curated rows run in PR CI, each as its own
//! test; the full cross product runs nightly.

use super::*;

/// Who speaks HTTP/3 to the origin, and how the tunnel is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Perspective {
    /// A Rama HTTP/3 client tunnels through the proxy itself.
    Direct,
    /// A Rama QUIC/H3 MITM terminates the client and egresses through the proxy.
    MitmEgress,
    /// A Rama QUIC relay forwards the client untouched through the proxy.
    RelayEgress,
}

/// How the client names the proxy, and the template the proxy serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyConfig {
    MasqueDefault,
    MasquePath,
    MasqueQuery,
    HttpsWellKnown,
    HttpsQueryExpansion,
}

impl ProxyConfig {
    /// Scheme and the client template after the authority.
    fn client(self) -> (&'static str, &'static str) {
        match self {
            Self::MasqueDefault => ("h3+udp", ""),
            Self::MasquePath => ("h3", "/proxy/{target_host}/{target_port}/"),
            Self::MasqueQuery => ("h3", "/masque?h={target_host}&p={target_port}"),
            Self::HttpsWellKnown => (
                "https",
                "/.well-known/masque/udp/{target_host}/{target_port}/",
            ),
            Self::HttpsQueryExpansion => ("https", "/masque{?target_host,target_port}"),
        }
    }

    fn server(self) -> Option<ProxyPathTemplate> {
        match self {
            Self::MasqueDefault | Self::HttpsWellKnown => None,
            Self::MasquePath | Self::MasqueQuery | Self::HttpsQueryExpansion => {
                Some(ProxyPathTemplate::try_new(self.client().1).unwrap())
            }
        }
    }
}

/// The credentials the client sends and the proxy expects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Credentials {
    None,
    Basic,
    BasicWithLabels,
    WrongPassword,
}

impl Credentials {
    fn userinfo(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Basic => "john:secret@",
            Self::BasicWithLabels => "john-country-be:secret@",
            Self::WrongPassword => "john:wrong@",
        }
    }

    fn proxy(self) -> ProxyAuth {
        match self {
            Self::None => ProxyAuth::Anonymous,
            Self::Basic | Self::WrongPassword => ProxyAuth::Basic,
            Self::BasicWithLabels => ProxyAuth::BasicWithLabels,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Ipv4,
    Ipv6,
    /// `localhost`, resolved by the proxy.
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Workload {
    GetSmall,
    /// 2 MiB streamed to the origin and echoed back.
    PostLarge,
    /// Eight requests at once on one inner connection.
    Parallel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Once,
    /// Ten handshake → exchange → shutdown runs, every tunnel released in between.
    TenRuns,
}

#[derive(Debug, Clone, Copy)]
struct Case {
    perspective: Perspective,
    quic: QuicTls,
    config: ProxyConfig,
    credentials: Credentials,
    carrier: Carrier,
    target: Target,
    workload: Workload,
    lifecycle: Lifecycle,
}

const BASE: Case = Case {
    perspective: Perspective::Direct,
    quic: QuicTls::Boring,
    config: ProxyConfig::MasqueDefault,
    credentials: Credentials::None,
    carrier: Carrier::Http3Datagram,
    target: Target::Ipv4,
    workload: Workload::GetSmall,
    lifecycle: Lifecycle::Once,
};

// A fixture drops its listeners but spawns detached connection drivers. Give every
// case its own runtime so those tasks and sockets cannot outlive the case in the
// full cross product. Multiple runs within a lifecycle still share the fixtures.
fn run(case: Case) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(120), run_case(case))
                .await
                .unwrap_or_else(|_elapsed| panic!("{case:?}: timed out"));
        });
}

/// Only a row targeting IPv6 on a host without an IPv6 loopback is skipped; every other
/// row runs, and any failure to set it up fails it.
fn skips_for_lack_of_ipv6(target: Target, ipv6_loopback_available: bool) -> bool {
    target == Target::Ipv6 && !ipv6_loopback_available
}

async fn run_case(case: Case) {
    if skips_for_lack_of_ipv6(case.target, ipv6_loopback_available()) {
        eprintln!("{case:?}: skipped, no IPv6 loopback");
        return;
    }
    let origin_address = match case.target {
        Target::Ipv6 => "[::1]:0".parse().unwrap(),
        Target::Ipv4 | Target::Name => SocketAddress::local_ipv4(0),
    };
    let (origin, origin_tasks) = h3_origin_at(origin_address, case.quic)
        .await
        .unwrap_or_else(|error| panic!("{case:?}: origin: {error}"));
    let template = case.config.server();
    let (proxy, proxy_tasks) = masque_proxy_with(
        template.as_ref(),
        DestinationScopePolicy::allow_private(),
        case.carrier != Carrier::Http3Capsule,
        case.credentials.proxy(),
        case.quic,
    )
    .await;
    let version = case.carrier.version();
    let (scheme, client_template) = case.config.client();
    let proxy = with_version(
        ProxyAddress::try_from(
            format!(
                "{scheme}://{}{proxy}{client_template}",
                case.credentials.userinfo()
            )
            .as_str(),
        )
        .unwrap(),
        version,
    );
    let target = match case.target {
        Target::Ipv4 | Target::Ipv6 => HostWithPort::from(origin),
        Target::Name => {
            HostWithPort::try_from(format!("localhost:{}", origin.port()).as_str()).unwrap()
        }
    };
    let stats = proxy_tasks.proxy.clone().unwrap();

    // The egress fixtures stay up across runs; every run is a fresh client.
    let egress = match case.perspective {
        Perspective::Direct => None,
        Perspective::MitmEgress => Some(
            quic_mitm_with(
                proxy.clone(),
                target.clone(),
                version,
                masque_tunnels_on(WeakScope::detached(), case.quic),
            )
            .await,
        ),
        Perspective::RelayEgress => {
            Some(quic_relay(proxy.clone(), target.clone(), version, case.quic).await)
        }
    };
    let runs = match case.lifecycle {
        Lifecycle::Once => 1,
        Lifecycle::TenRuns => 10,
    };
    for run in 0..runs {
        let label = format!("{case:?} run {run}");
        let scope = WeakScope::detached();
        let (client, host, route) = match &egress {
            None => (
                tunneling_client_with(
                    scope.clone(),
                    masque_proxies(scope, masque_quic_transport(), case.quic),
                    case.quic,
                ),
                target.to_string(),
                Some(&proxy),
            ),
            Some((address, _tasks)) => {
                let host = match case.perspective {
                    // The MITM terminates the name it intercepts.
                    Perspective::MitmEgress => format!("localhost:{}", address.port()),
                    _ => address.to_string(),
                };
                (http_client_on(scope, case.quic), host, None)
            }
        };
        let result = exercise(&client, &host, route, case.workload).await;
        if case.credentials == Credentials::WrongPassword {
            let error = result.expect_err(&label);
            if case.perspective == Perspective::Direct {
                assert!(
                    format!("{error:?}").contains("407"),
                    "{label}: expected 407, got {error:?}"
                );
            }
            // The 407 answers the egress; an inner QUIC client only sees its handshake fail.
            assert_eq!(
                proxy_tasks.requests.load(Ordering::SeqCst),
                0,
                "{label}: nothing passed the proxy's authentication"
            );
            assert_eq!(stats.opened(), 0, "{label}: no tunnel was opened");
            assert_eq!(
                origin_tasks.requests.load(Ordering::SeqCst),
                0,
                "{label}: nothing reached the origin"
            );
            return;
        }
        result.unwrap_or_else(|error| {
            panic!(
                "{label}: {error:?}, proxy requests: {}, tunnels opened: {}, origin requests: {}",
                proxy_tasks.requests.load(Ordering::SeqCst),
                stats.opened(),
                origin_tasks.requests.load(Ordering::SeqCst),
            )
        });
        if case.perspective == Perspective::Direct && case.workload == Workload::Parallel {
            assert_eq!(stats.opened(), run + 1, "{label}: one tunnel per client");
        }
        drop(client);
        if case.lifecycle == Lifecycle::TenRuns {
            released(&stats, &label).await;
        }
    }
    assert!(
        stats.opened() >= runs,
        "{case:?}: the proxy carried every run"
    );
}

/// Wait until every tunnel the proxy accepted is gone.
async fn released(stats: &EgressSockets, label: &str) {
    let released = timeout(Duration::from_secs(10), async {
        while stats.active() > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        released.is_ok(),
        "{label}: {} tunnels still active",
        stats.active()
    );
}

/// The workload against `host` over HTTP/3, through `route` when the client tunnels itself.
async fn exercise(
    client: &Client,
    host: &str,
    route: Option<&ProxyAddress>,
    workload: Workload,
) -> Result<(), BoxError> {
    let request = |method: Method, body: Body| {
        let request = Request::builder()
            .method(method)
            .version(Version::HTTP_3)
            .uri(format!("https://{host}/"))
            .body(body)
            .unwrap();
        if let Some(proxy) = route {
            request
                .extensions()
                .insert(ProxyRoute::Proxy(proxy.clone()));
        }
        request
            .extensions()
            .insert(TargetHttpVersion(Version::HTTP_3));
        // Loopback fixtures listen on IPv4 unless the origin itself is IPv6.
        request.extensions().insert(DnsResolveIpMode::SingleIpV4);
        request
    };
    match workload {
        Workload::GetSmall => {
            let body = collect(client.serve(request(Method::GET, Body::empty())).await?).await?;
            assert_eq!(&body[..], b"HTTP/3.0 origin");
        }
        Workload::PostLarge => {
            let payload: Vec<u8> = (0..mib(2)).map(|i| (i % 251) as u8).collect();
            let body = collect(
                client
                    .serve(request(Method::POST, Body::from(payload.clone())))
                    .await?,
            )
            .await?;
            assert!(body == payload, "echo of {} bytes differs", payload.len());
        }
        Workload::Parallel => {
            let responses =
                join_all((0..8).map(|_| client.serve(request(Method::GET, Body::empty())))).await;
            for response in responses {
                assert_eq!(&collect(response?).await?[..], b"HTTP/3.0 origin");
            }
        }
    }
    Ok(())
}

/// The body of a `200 OK`; a failure mid-body is the workload's error, so it names its cell.
async fn collect(response: Response) -> Result<Vec<u8>, BoxError> {
    assert_eq!(response.status(), StatusCode::OK);
    Ok(response.into_body().collect().await?.to_bytes().to_vec())
}

/// One named test per curated row, so a failure names its cell.
macro_rules! rows {
    ($($name:ident => $case:expr;)*) => {
        $(
            #[test]
            fn $name() {
                run($case);
            }
        )*
    };
}

use Carrier::{Http1, Http2, Http3Capsule, Http3Datagram};
use Perspective::{Direct, MitmEgress, RelayEgress};

// Every carrier × perspective pair.
rows! {
    direct_h1 => Case { carrier: Http1, ..BASE };
    direct_h2 => Case { carrier: Http2, ..BASE };
    direct_h3_capsules => Case { carrier: Http3Capsule, ..BASE };
    direct_h3_datagrams => Case { carrier: Http3Datagram, ..BASE };
    mitm_h1 => Case { perspective: MitmEgress, carrier: Http1, ..BASE };
    mitm_h2 => Case { perspective: MitmEgress, carrier: Http2, ..BASE };
    mitm_h3_capsules => Case { perspective: MitmEgress, carrier: Http3Capsule, ..BASE };
    mitm_h3_datagrams => Case { perspective: MitmEgress, carrier: Http3Datagram, ..BASE };
    relay_h1 => Case { perspective: RelayEgress, carrier: Http1, ..BASE };
    relay_h2 => Case { perspective: RelayEgress, carrier: Http2, ..BASE };
    relay_h3_capsules => Case { perspective: RelayEgress, carrier: Http3Capsule, ..BASE };
    relay_h3_datagrams => Case { perspective: RelayEgress, carrier: Http3Datagram, ..BASE };
}

// Every proxy configuration.
rows! {
    config_masque_path => Case { config: ProxyConfig::MasquePath, ..BASE };
    config_masque_query => Case { config: ProxyConfig::MasqueQuery, carrier: Http2, ..BASE };
    config_https_well_known => Case { config: ProxyConfig::HttpsWellKnown, carrier: Http1, ..BASE };
    config_https_query_expansion => Case {
        config: ProxyConfig::HttpsQueryExpansion,
        perspective: MitmEgress,
        ..BASE
    };
}

// Every credential kind, and the wrong password refused.
rows! {
    credentials_basic_h2 => Case { credentials: Credentials::Basic, carrier: Http2, ..BASE };
    credentials_basic_mitm => Case {
        credentials: Credentials::Basic,
        perspective: MitmEgress,
        ..BASE
    };
    credentials_labels_h3 => Case { credentials: Credentials::BasicWithLabels, ..BASE };
    credentials_labels_relay_h1 => Case {
        credentials: Credentials::BasicWithLabels,
        perspective: RelayEgress,
        carrier: Http1,
        ..BASE
    };
    credentials_wrong_password_is_refused => Case {
        credentials: Credentials::WrongPassword,
        carrier: Http2,
        ..BASE
    };
    credentials_wrong_password_refuses_the_mitm_egress => Case {
        credentials: Credentials::WrongPassword,
        perspective: MitmEgress,
        ..BASE
    };
    credentials_wrong_password_refuses_the_relay_egress => Case {
        credentials: Credentials::WrongPassword,
        perspective: RelayEgress,
        carrier: Http1,
        ..BASE
    };
}

// Every target kind.
rows! {
    target_name_h1 => Case { target: Target::Name, carrier: Http1, ..BASE };
    target_name_mitm => Case { target: Target::Name, perspective: MitmEgress, ..BASE };
    target_name_relay_h2 => Case {
        target: Target::Name,
        perspective: RelayEgress,
        carrier: Http2,
        ..BASE
    };
    target_ipv6 => Case { target: Target::Ipv6, ..BASE };
    target_ipv6_capsules => Case { target: Target::Ipv6, carrier: Http3Capsule, ..BASE };
}

// Every workload.
rows! {
    workload_post_large_h3 => Case { workload: Workload::PostLarge, ..BASE };
    workload_post_large_h1 => Case { workload: Workload::PostLarge, carrier: Http1, ..BASE };
    workload_post_large_mitm => Case {
        workload: Workload::PostLarge,
        perspective: MitmEgress,
        ..BASE
    };
    workload_post_large_relay_capsules => Case {
        workload: Workload::PostLarge,
        perspective: RelayEgress,
        carrier: Http3Capsule,
        ..BASE
    };
    workload_parallel_h3 => Case { workload: Workload::Parallel, ..BASE };
    workload_parallel_mitm_h2 => Case {
        workload: Workload::Parallel,
        perspective: MitmEgress,
        carrier: Http2,
        ..BASE
    };
}

// Criterion (a): ten consecutive runs, every tunnel released, on both QUIC TLS backends.
rows! {
    ten_runs_direct => Case { lifecycle: Lifecycle::TenRuns, ..BASE };
    ten_runs_mitm => Case {
        lifecycle: Lifecycle::TenRuns,
        perspective: MitmEgress,
        ..BASE
    };
}

#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
rows! {
    ten_runs_direct_rustls => Case { lifecycle: Lifecycle::TenRuns, quic: QuicTls::Rustls, ..BASE };
    ten_runs_mitm_rustls => Case {
        lifecycle: Lifecycle::TenRuns,
        perspective: MitmEgress,
        quic: QuicTls::Rustls,
        ..BASE
    };
}

// Rustls on every carrier and perspective.
#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
rows! {
    rustls_direct_h1 => Case { quic: QuicTls::Rustls, carrier: Http1, ..BASE };
    rustls_direct_h3_capsules => Case { quic: QuicTls::Rustls, carrier: Http3Capsule, ..BASE };
    rustls_relay_h2 => Case {
        quic: QuicTls::Rustls,
        perspective: RelayEgress,
        carrier: Http2,
        ..BASE
    };
    rustls_relay_h3_datagrams => Case { quic: QuicTls::Rustls, perspective: RelayEgress, ..BASE };
    rustls_mitm_h1 => Case { quic: QuicTls::Rustls, perspective: MitmEgress, carrier: Http1, ..BASE };
    rustls_mitm_h2_ipv6 => Case {
        quic: QuicTls::Rustls,
        perspective: MitmEgress,
        config: ProxyConfig::HttpsWellKnown,
        carrier: Http2,
        target: Target::Ipv6,
        ..BASE
    };
    rustls_workload_post_large => Case {
        quic: QuicTls::Rustls,
        workload: Workload::PostLarge,
        ..BASE
    };
}

/// Every combination of every dimension, one run each, in one test per perspective and QUIC
/// TLS provider. A wrong password behind a MITM or relay egress fails the outer CONNECT-UDP
/// before any inner traffic, so there it is crossed with neither carrier, target nor
/// workload: the curated `credentials_wrong_password_*` rows cover it, and each of its cells
/// would wait out the inner handshake timeout.
fn cross_product(perspective: Perspective, quic: QuicTls) {
    for config in [
        ProxyConfig::MasqueDefault,
        ProxyConfig::MasquePath,
        ProxyConfig::MasqueQuery,
        ProxyConfig::HttpsWellKnown,
        ProxyConfig::HttpsQueryExpansion,
    ] {
        for credentials in [
            Credentials::None,
            Credentials::Basic,
            Credentials::BasicWithLabels,
            Credentials::WrongPassword,
        ] {
            if credentials == Credentials::WrongPassword && perspective != Direct {
                continue;
            }
            for carrier in Carrier::ALL {
                for target in [Target::Ipv4, Target::Ipv6, Target::Name] {
                    for workload in [Workload::GetSmall, Workload::PostLarge, Workload::Parallel] {
                        run(Case {
                            perspective,
                            quic,
                            config,
                            credentials,
                            carrier,
                            target,
                            workload,
                            lifecycle: Lifecycle::Once,
                        });
                    }
                }
            }
        }
    }
}

macro_rules! cross_product {
    ($($name:ident => ($perspective:expr, $quic:expr);)*) => {
        $(
            #[test]
            #[ignore = "full MASQUE matrix"]
            fn $name() {
                cross_product($perspective, $quic);
            }
        )*
    };
}

cross_product! {
    full_cross_product_direct_boring => (Direct, QuicTls::Boring);
    full_cross_product_mitm_boring => (MitmEgress, QuicTls::Boring);
    full_cross_product_relay_boring => (RelayEgress, QuicTls::Boring);
}

#[cfg(all(feature = "rustls", any(feature = "ring", feature = "aws-lc")))]
cross_product! {
    full_cross_product_direct_rustls => (Direct, QuicTls::Rustls);
    full_cross_product_mitm_rustls => (MitmEgress, QuicTls::Rustls);
    full_cross_product_relay_rustls => (RelayEgress, QuicTls::Rustls);
}

#[test]
fn only_ipv6_rows_without_an_ipv6_loopback_are_skipped() {
    for available in [true, false] {
        assert!(!skips_for_lack_of_ipv6(Target::Ipv4, available));
        assert!(!skips_for_lack_of_ipv6(Target::Name, available));
    }
    assert!(!skips_for_lack_of_ipv6(Target::Ipv6, true));
    assert!(skips_for_lack_of_ipv6(Target::Ipv6, false));
}

/// An origin that cannot bind reports why instead of passing for an unavailable host.
#[tokio::test]
async fn an_origin_bind_failure_is_an_error() {
    let taken = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = SocketAddress::from(taken.local_addr().unwrap());
    assert!(h3_origin_at(address, QuicTls::Boring).await.is_err());
}
