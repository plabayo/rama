//! RAMA_PAC_BENCH_SCOPED=1 adds a shutdown scope to serial lookups.
//! RAMA_PAC_BENCH_TASK=1 runs serial lookups in a spawned Tokio task.
//! Set RAMA_PAC_BENCH_DIRECT=1 to isolate small scripts on the calling thread.
//! Set RAMA_PAC_BENCH_SERIAL=1 for uninterrupted serial lookups with default limits.
//! Set RAMA_PAC_BENCH_DISPATCH=1 to split default small PAC worker timings.
//! Set RAMA_PAC_BENCH_SCAN=1 to measure synthetic full scans (issue #1429).
//! RAMA_PAC_BENCH_BACKEND accepts default, cranelift or pulley. Enable
//! js-cranelift or js-interpreter respectively for the optional backends.
//! Run in a fresh process for each cold/warm disk-cache measurement.
#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup and evaluations must succeed"
)]
#![expect(clippy::print_stdout, reason = "emit benchmark measurements as CSV")]

use std::{hint::black_box, time::Instant};

use rama_js::JsRuntime;
use rama_net::uri::Uri;
use rama_pac::PacResolver;

#[path = "../tests/support/representative.rs"]
mod representative;

#[expect(
    clippy::panic,
    reason = "invalid benchmark configuration must fail the run"
)]
fn main() {
    let backend = match std::env::var("RAMA_PAC_BENCH_BACKEND")
        .or_else(|_| std::env::var("RAMA_PAC_BENCH_INTERPRETER"))
        .as_deref()
    {
        Err(std::env::VarError::NotPresent) | Ok("default") => rama_js::JsBackend::default(),
        #[cfg(all(not(target_os = "ios"), feature = "js-cranelift"))]
        Ok("cranelift") => rama_js::JsBackend::Cranelift,
        Ok("1" | "pulley") => {
            #[cfg(any(target_os = "ios", feature = "js-interpreter"))]
            {
                rama_js::JsBackend::Interpreter
            }
            #[cfg(not(any(target_os = "ios", feature = "js-interpreter")))]
            {
                panic!("enable js-interpreter for interpreter measurements")
            }
        }
        value => panic!("invalid benchmark backend selection: {value:?}"),
    };
    let blueprint = JsRuntime::builder()
        .with_backend(backend)
        .without_loop_iteration_limit();
    let started = Instant::now();
    #[cfg(feature = "js-disk-cache")]
    if let Some(root) = std::env::var_os("RAMA_PAC_BENCH_CACHE") {
        blueprint
            .warm_up_with_disk_cache(std::path::Path::new(&root), "compiled")
            .unwrap();
    } else {
        blueprint.warm_up().unwrap();
    }
    #[cfg(not(feature = "js-disk-cache"))]
    {
        assert!(
            std::env::var_os("RAMA_PAC_BENCH_CACHE").is_none(),
            "enable js-disk-cache"
        );
        blueprint.warm_up().unwrap();
    }
    let engine_ms = started.elapsed().as_secs_f64() * 1_000.0;
    if std::env::var_os("RAMA_PAC_BENCH_SERIAL").is_some()
        && std::env::var_os("RAMA_PAC_BENCH_TASK").is_some()
    {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(runtime.spawn(bench_serial(backend)))
            .unwrap();
        return;
    }
    let scope = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    scope.block_on(async {
        if std::env::var_os("RAMA_PAC_BENCH_DIRECT").is_some() {
            bench_direct(backend);
            return;
        }
        if std::env::var_os("RAMA_PAC_BENCH_SERIAL").is_some() {
            bench_serial(backend).await;
            return;
        }
        if std::env::var_os("RAMA_PAC_BENCH_DISPATCH").is_some() {
            bench_dispatch(backend).await;
            return;
        }
        if std::env::var_os("RAMA_PAC_BENCH_SCAN").is_some() {
            bench_scans(backend, engine_ms).await;
            return;
        }
        let started = Instant::now();
        let resolver = PacResolver::builder()
            .with_backend(backend)
            .build_static(representative::SCRIPT)
            .unwrap();
        let cases: Vec<(Uri, &str)> = representative::CASES
            .iter()
            .map(|(url, expected)| (url.parse().unwrap(), *expected))
            .collect();
        // The worker loads the PAC lazily on its first evaluation.
        for (url, expected) in &cases {
            assert_eq!(
                resolver.find_proxy(url).await.unwrap().to_string(),
                *expected
            );
        }
        let load_ms = started.elapsed().as_secs_f64() * 1_000.0;
        for _ in 0..20 {
            for (url, _) in &cases {
                black_box(resolver.find_proxy(black_box(url)).await.unwrap());
            }
        }
        let mut samples = Vec::with_capacity(2_000);
        for _ in 0..400 {
            for (url, _) in &cases {
                let started = Instant::now();
                black_box(resolver.find_proxy(black_box(url)).await.unwrap());
                samples.push(started.elapsed().as_secs_f64() * 1_000_000.0);
            }
        }
        samples.sort_by(f64::total_cmp);
        let mean = samples.iter().sum::<f64>() / samples.len() as f64;
        println!("backend,engine_ms,load_and_first_five_ms,requests,mean_us,p50_us,p95_us");
        println!(
            "{},{engine_ms:.3},{load_ms:.3},{},{mean:.3},{:.3},{:.3}",
            match backend {
                #[cfg(not(target_os = "ios"))]
                rama_js::JsBackend::Native => "winch",
                #[cfg(all(not(target_os = "ios"), feature = "js-cranelift"))]
                rama_js::JsBackend::Cranelift => "cranelift",
                #[cfg(any(target_os = "ios", feature = "js-interpreter"))]
                rama_js::JsBackend::Interpreter => "pulley",
            },
            samples.len(),
            samples[samples.len() / 2],
            samples[samples.len() * 95 / 100]
        );
    });
}

// Issue #1429 uses arrays as dictionaries. A miss visits every key.
fn tables(prefixes: usize, domains: usize, indexed: bool) -> String {
    use std::fmt::Write;
    let mut script = String::from("var prefixes = [], domains = [];\n");
    for (table, count) in [("prefixes", prefixes), ("domains", domains)] {
        for i in 0..count {
            writeln!(
                script,
                "{table}['service-{i:05}.internal.example.com'] = 'PROXY proxy.example.com:8080';"
            )
            .unwrap();
        }
    }
    script.push_str("function FindProxyForURL(url, host) {");
    script.push_str(if indexed {
        "return prefixes[host] || domains[host] || 'DIRECT';"
    } else {
        "for (var k in prefixes) if (host.substring(0, k.length) === k) return prefixes[k];
         for (var k in domains) if (dnsDomainIs(host, k)) return domains[k];
         return 'DIRECT';"
    });
    script.push('}');
    script
}

const SMALL: &str = "function FindProxyForURL(url, host) {
    return dnsDomainIs(host, '.internal') ? 'PROXY p:80' : 'DIRECT';
}";

async fn bench_scans(backend: rama_js::JsBackend, engine_ms: f64) {
    println!("backend,engine_ms,case,bytes,load_and_first_ms,requests,mean_us,p50_us,p95_us");
    #[cfg(any(target_os = "ios", feature = "js-interpreter"))]
    let interpreted = backend == rama_js::JsBackend::Interpreter;
    #[cfg(not(any(target_os = "ios", feature = "js-interpreter")))]
    let interpreted = false;
    let scans = if interpreted { 6 } else { 30 };
    let short = if interpreted { 60 } else { 500 };
    let giant = if interpreted { 3 } else { 30 };
    for (name, script, count) in [
        ("small", SMALL.to_owned(), short),
        ("indexed", tables(494, 397, true), short),
        ("prefix_only", tables(494, 0, false), scans),
        ("domain_only", tables(0, 397, false), scans),
        ("linear", tables(494, 397, false), scans),
        ("giant", tables(4940, 3970, false), giant),
        ("giant_prefix", tables(4940, 0, false), giant),
        ("giant_domain", tables(0, 3970, false), giant),
        ("giant_long", tables(4940, 3970, false), giant),
    ] {
        let urls: [Uri; 3] = [
            "https://www.example.org/",
            "https://github.com/",
            "https://www.longer-than-the-rule.example.com/",
        ]
        .map(|s| s.parse().unwrap());
        // Long misses exercise actual substring creation and suffix comparison.
        let urls = if name == "giant_long" {
            [urls[2].clone(), urls[2].clone(), urls[2].clone()]
        } else {
            urls
        };
        let bytes = script.len();
        let started = Instant::now();
        let resolver = PacResolver::builder()
            // Only generated, bounded scripts run here. The giant case can exceed normal fuel.
            .with_runtime(
                JsRuntime::builder()
                    .with_backend(backend)
                    // Leave room for the original host codec during giant scans.
                    .with_memory_limit(rama_utils::octets::mib(256))
                    .without_loop_iteration_limit(),
            )
            .without_execution_time_limit()
            .build_static(script)
            .unwrap();
        assert_eq!(
            resolver.find_proxy(&urls[0]).await.unwrap().to_string(),
            "DIRECT"
        );
        let load = started.elapsed().as_secs_f64() * 1000.;
        let mut samples = Vec::with_capacity(count);
        for i in 0..count {
            let url = &urls[i % urls.len()];
            let started = Instant::now();
            let result = resolver.find_proxy(black_box(url)).await.unwrap();
            samples.push(started.elapsed().as_secs_f64() * 1e6);
            assert_eq!(result.to_string(), "DIRECT");
        }
        samples.sort_by(f64::total_cmp);
        let mean = samples.iter().sum::<f64>() / count as f64;
        let p50 = samples[count / 2];
        let p95 = samples[count * 95 / 100];
        println!(
            "{backend:?},{engine_ms:.3},{name},{bytes},{load:.3},{count},{mean:.3},{p50:.3},{p95:.3}"
        );
    }
}

// Do not interleave these calls with work on another runtime. The
// scheduler can behave differently when a caller immediately resubmits.
async fn bench_serial(backend: rama_js::JsBackend) {
    println!("backend,case,p50_us,p95_us,mean_us");
    let scope =
        std::env::var_os("RAMA_PAC_BENCH_SCOPED").map(|_| rama_core::graceful::Scope::new());
    let build = |script: &str| {
        PacResolver::builder()
            .with_backend(backend)
            .maybe_with_scope(scope.clone())
            .build_static(script)
            .unwrap()
    };
    let resolver = build(SMALL);
    let hosts = [
        "www.example.org",
        "github.com",
        "www.longer-than-the-rule.example.com",
    ];
    for (name, count) in [
        ("fixed", 1),
        ("rotating", 3),
        ("distinct", 4352),
        ("hit", 0),
    ] {
        let cases: Vec<_> = (0..count.max(1))
            .map(|i| {
                let host = match count {
                    0 => "app.internal".to_owned(),
                    1 | 3 => hosts[i].to_owned(),
                    _ => format!("app-{i}.example.com"),
                };
                let expected = if count == 0 { "PROXY p:80" } else { "DIRECT" };
                (format!("https://{host}/").parse().unwrap(), expected)
            })
            .collect();
        measure_serial(backend, name, &resolver, &cases, 4096).await;
    }
    let cases: Vec<_> = representative::CASES
        .iter()
        .map(|(url, result)| (url.parse().unwrap(), *result))
        .collect();
    measure_serial(
        backend,
        "representative",
        &build(representative::SCRIPT),
        &cases,
        4096,
    )
    .await;
    let urls = hosts.map(|h| (format!("https://{h}/").parse().unwrap(), "DIRECT"));
    const CONSTANT: &str = "function FindProxyForURL(){return 'DIRECT'}";
    const PREFIX: &str = "function FindProxyForURL(u,h){
        return h.substring(0,4)==='xyz.' ? 'PROXY p:80' : 'DIRECT';
    }";
    for (name, script, count) in [
        ("constant", CONSTANT.to_owned(), 4096),
        ("prefix", PREFIX.to_owned(), 4096),
        ("indexed", tables(494, 397, true), 4096),
        ("linear", tables(494, 397, false), 100),
        ("giant", tables(4940, 3970, false), 30),
    ] {
        measure_serial(backend, name, &build(&script), &urls, count).await;
    }
}

async fn measure_serial(
    backend: rama_js::JsBackend,
    name: &str,
    resolver: &PacResolver,
    cases: &[(Uri, &str)],
    count: usize,
) {
    let expected: Vec<_> = cases
        .iter()
        .map(|(_, result)| result.parse::<rama_pac::PacDirectives>().unwrap())
        .collect();
    let warmup = 256.min(count / 2);
    let mut samples = Vec::with_capacity(count);
    for i in 0..count + warmup {
        let index = i % cases.len();
        let uri = &cases[index].0;
        let start = Instant::now();
        let result = resolver.find_proxy(black_box(uri)).await.unwrap();
        let elapsed = start.elapsed();
        assert_eq!(result.as_slice(), expected[index].as_slice());
        if i >= warmup {
            samples.push(elapsed.as_secs_f64() * 1e6);
        }
    }
    samples.sort_by(f64::total_cmp);
    let mean = samples.iter().sum::<f64>() / count as f64;
    println!(
        "{backend:?},{name},{:.3},{:.3},{mean:.3}",
        samples[count / 2],
        samples[count * 95 / 100]
    );
}

// Isolate the actual JS call, including input and output conversion. Use
// fresh runtimes to keep global property caches and helper choices local.
fn bench_direct(backend: rama_js::JsBackend) {
    use rama_js::JsStr;
    use rama_pac::PacEnv;
    println!("backend,case,p50_us,p95_us,mean_us");
    const HOST: &str = "www.example.org";
    const HIT: &str = "app.internal";
    const CONSTANT: &str = "function FindProxyForURL(url, host) { return 'DIRECT'; }";
    const PREFIX: &str = "function FindProxyForURL(url, host) {
        return host.substring(0, 4) === 'www.' ? 'DIRECT' : 'PROXY p:80';
    }";
    for (name, script, host, guest) in [
        ("constant", CONSTANT, HOST, false),
        ("prefix", PREFIX, HOST, false),
        ("rust_miss", SMALL, HOST, false),
        ("guest_miss", SMALL, HOST, true),
        ("rust_hit", SMALL, HIT, false),
        ("guest_hit", SMALL, HIT, true),
    ] {
        let (mut js, budget) = PacEnv::default()
            .register(
                JsRuntime::builder()
                    .with_backend(backend)
                    .without_loop_iteration_limit()
                    .with_execution_time_limit(PacResolver::DEFAULT_EXECUTION_TIME_LIMIT),
            )
            .unwrap()
            .build()
            .unwrap();
        if guest {
            js.exec(include_str!("../src/env/predicates.js")).unwrap();
        }
        budget.arm();
        js.exec(script).unwrap();
        let args = [JsStr::from(format!("https://{host}/")), JsStr::new(host)];
        let expected = if host == HIT { "PROXY p:80" } else { "DIRECT" };
        let mut samples = Vec::with_capacity(4096);
        for i in 0..4352 {
            let start = Instant::now();
            budget.arm();
            let result = js.call("FindProxyForURL", black_box(args.clone())).unwrap();
            let elapsed = start.elapsed();
            assert_eq!(result.as_str(), Some(expected));
            if i >= 256 {
                samples.push(elapsed.as_secs_f64() * 1e6);
            }
        }
        samples.sort_by(f64::total_cmp);
        let mean = samples.iter().sum::<f64>() / samples.len() as f64;
        println!(
            "{backend:?},{name},{:.3},{:.3},{mean:.3}",
            samples[2048],
            samples[4096 * 95 / 100]
        );
    }
}

// Split the worker round trip at the two points where the job runs.
// The direct control uses the same helpers and re-arms the budget every time.
async fn bench_dispatch(backend: rama_js::JsBackend) {
    use rama_js::JsStr;
    use rama_pac::{PacDirectives, PacEnv};
    let limit = PacResolver::DEFAULT_EXECUTION_TIME_LIMIT;
    let builder = || {
        PacEnv::default()
            .register(
                JsRuntime::builder()
                    .with_backend(backend)
                    .without_loop_iteration_limit()
                    .with_execution_time_limit(limit),
            )
            .unwrap()
    };
    let (mut direct, direct_budget) = builder().build().unwrap();
    let (worker, budget) = builder()
        .spawn_with(
            rama_js::JsWorker::builder().with_timeout(PacResolver::default_timeout_for(limit)),
        )
        .unwrap();
    let helpers = include_str!("../src/env/predicates.js");
    #[cfg(not(target_os = "ios"))]
    let helpers = if backend == rama_js::JsBackend::Native {
        ""
    } else {
        helpers
    };
    for script in [helpers, SMALL] {
        direct.exec(script).unwrap();
        worker.exec(script).await.unwrap();
    }
    let url = "https://www.example.org/";
    let uri = url.parse().unwrap();
    let args = [JsStr::new(url), JsStr::new("www.example.org")];
    let resolver = PacResolver::builder()
        .with_backend(backend)
        .build_static(SMALL)
        .unwrap();
    let mut stages = [const { Vec::new() }; 7];
    for i in 0..2100 {
        let start = Instant::now();
        direct_budget.arm();
        let result = direct.call("FindProxyForURL", args.clone()).unwrap();
        let direct_time = start.elapsed();
        assert_eq!(result.as_str(), Some("DIRECT"));
        let start = Instant::now();
        black_box(result.as_str().unwrap().parse::<PacDirectives>().unwrap());
        let parse = start.elapsed();
        let start = Instant::now();
        let budget = budget.clone();
        let argv = args.clone();
        let (entered, result, finished) = worker
            .run(move |js| {
                let entered = Instant::now();
                budget.arm();
                let result = js.call("FindProxyForURL", argv)?;
                Ok((entered, result, Instant::now()))
            })
            .await
            .unwrap();
        let end = Instant::now();
        assert_eq!(result.as_str(), Some("DIRECT"));
        let start_full = Instant::now();
        let result = resolver.find_proxy(black_box(&uri)).await.unwrap();
        let full = start_full.elapsed();
        assert_eq!(result.to_string(), "DIRECT");
        if i >= 100 {
            for (s, dt) in stages.iter_mut().zip([
                direct_time,
                parse,
                entered - start,
                finished - entered,
                end - finished,
                end - start,
                full,
            ]) {
                s.push(dt.as_secs_f64() * 1e6);
            }
        }
    }
    println!("backend,case,p50_us,p95_us,mean_us");
    for (name, mut s) in [
        "direct", "parse", "send", "execute", "reply", "worker", "resolver",
    ]
    .into_iter()
    .zip(stages)
    {
        s.sort_by(f64::total_cmp);
        let mean = s.iter().sum::<f64>() / s.len() as f64;
        println!("{backend:?},{name},{:.3},{:.3},{mean:.3}", s[1000], s[1900]);
    }

    // Independent lookups share a worker without waiting for the
    // preceding caller to wake up before offering the next job.
    use rama_core::futures::{StreamExt as _, stream};
    for width in [1, 8, 32] {
        let start = Instant::now();
        let mut results = stream::iter(0..4096)
            .map(|_| resolver.find_proxy(&uri))
            .buffered(width);
        while let Some(answer) = results.next().await {
            assert_eq!(
                answer.unwrap().as_slice(),
                &[rama_pac::PacDirective::Direct]
            );
        }
        let mean = start.elapsed().as_secs_f64() * 1e6 / 4096.0;
        println!("{backend:?},pipeline_{width},,,{mean:.3}");
    }
}
