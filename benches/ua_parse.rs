use rama::ua::UserAgent;

mod bench_alloc;

fn main() {
    // Run registered benchmarks.
    divan::main();
}

#[divan::bench(args = [
    "android okhttp",
    "ios urlsession",
    "macos safari",
    "okhttp/5.3.2",
    "RamaFP/1 CFNetwork/3896.100.1 Darwin/27.0.0",
    "org.ramaproxy.fp/1 (Linux; Android 17; Cronet/143.0.7445.0)",
    "rama/0.2",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.2478.67",
    "Mozilla/5.0 (Windows NT 6.1; WOW64; rv:12.0) Gecko/20100101 Firefox/12.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:125.0) Gecko/20100101 Firefox/125.",
])]
fn ua_parse(ua: &str) {
    _ = UserAgent::new(ua);
}
