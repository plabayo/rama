use rama_masque::connect_udp::{ConnectUdpTargetParser as _, InferConnectUdpTarget};
use rama_net::uri::Uri;

fn main() {
    divan::main();
}

/// Measure extraction alone. HTTP has already parsed the URI by the time the
/// request matcher is called, and the same parser serves many requests.
#[divan::bench(args = [
    "/.well-known/masque/udp/example.org/443/",
    "/private?target_host=example.org&target_port=443",
    "/private/2001%3Adb8%3A%3A1/8443/",
    "/a.example/443/b.example/8443",
    "/opaque/session/abcdef",
])]
#[expect(
    clippy::unwrap_used,
    reason = "the benchmark only uses fixed valid URI fixtures"
)]
fn parse_target(bencher: divan::Bencher, path: &str) {
    let uri: Uri = format!("https://proxy.example{path}").parse().unwrap();
    let parser = InferConnectUdpTarget::default();
    bencher.bench(|| parser.parse_target(divan::black_box(&uri)));
}
