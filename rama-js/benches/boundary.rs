//! Set RAMA_JS_BENCH_ERRORS=1 to isolate error construction and throwing.
//! RAMA_JS_BENCH_TRACE=1 also writes ordered error samples to stderr.
//! RAMA_JS_BENCH_DEADLINE_ONLY=1 uses a five-second deadline without instruction fuel.
//! Run with cargo bench -p rama-js --bench boundary --features cranelift.
//! Set RAMA_JS_BENCH_CALLBACKS=1 for matched 0/256-call batches and fallbacks.
#![expect(clippy::unwrap_used, reason = "benchmarks must complete successfully")]
#![expect(clippy::print_stdout, reason = "CSV output")]
use rama_js::{JsBackend, JsRuntime, JsValue, JsWorker};
use std::{hint::black_box, time::Instant};

fn measure<T>(backend: JsBackend, case: &str, mut run: impl FnMut() -> T) {
    for _ in 0..5 {
        black_box(run());
    }
    let mut samples = [0.; 101];
    for sample in &mut samples {
        let start = Instant::now();
        black_box(run());
        *sample = start.elapsed().as_secs_f64() * 1e6;
    }
    samples.sort_by(f64::total_cmp);
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    println!(
        "{backend:?},{case},{:.3},{:.3},{mean:.3}",
        samples[50], samples[95]
    );
}

fn runtime_builder(backend: JsBackend) -> rama_js::JsRuntimeBuilder {
    let builder = JsRuntime::builder().with_backend(backend);
    if std::env::var_os("RAMA_JS_BENCH_DEADLINE_ONLY").is_some() {
        builder
            .without_loop_iteration_limit()
            .with_execution_time_limit(std::time::Duration::from_secs(5))
    } else {
        builder
    }
}

fn main() {
    println!("backend,case,p50_us,p95_us,mean_us");
    for backend in [
        JsBackend::default(),
        #[cfg(all(feature = "cranelift", not(target_os = "ios")))]
        JsBackend::Cranelift,
    ] {
        if std::env::var_os("RAMA_JS_BENCH_ERRORS").is_some() {
            measure_errors(backend);
            continue;
        }
        if std::env::var_os("RAMA_JS_BENCH_CALLBACKS").is_some() {
            measure_callbacks(backend);
            continue;
        }
        let builder = runtime_builder(backend)
            .with_fn("yes", || true)
            .with_fn("suffix", |s: String, t: String| s.ends_with(&t))
            .with_fn("inc", |n: f64| n + 1.);
        let mut js = builder.clone().build().unwrap();
        js.exec(r#"
            function empty(){}
            function route(){return 'DIRECT'}
            function echo(url, host){return host}
            const rows = Array.from({length: 256}, (_, id) => ({id, active: id % 2 === 0}));
            function properties() {
                let total = 0;
                for (let i = 0; i < rows.length; i++) if (rows[i].active) total += rows[i].id;
                return total;
            }
            const rules = [];
            for (let i = 0; i < 494; i++) rules["service-" + i + ".internal.example.com"] = i;
            function enumerate() {
                let n = 0;
                for (const key in rules) n++;
                return n;
            }
            function enumerateValues() {
                let n = 0;
                for (const key in rules) n += rules[key];
                return n;
            }
            function substring(host) {
                let n = 0;
                for (const key in rules) n += host.substring(0, key.length) === key;
                return n;
            }
            function regex() {
                let n = 0;
                const suffix = /(^|[.])example[.]org$/i;
                for (let i = 0; i < 100; i++) n += suffix.test('www.example.org');
                return n;
            }
            function compute(){let n=0; for(let i=0;i<1000;i++) n+=i; return n}
            function strings(){let n=0;for(let i=0;i<100;i++) n+='example.org'.endsWith('.org');return n}
            function callbacks(){let n=0;for(let i=0;i<32;i++) n+=yes();return n}
            function numbers(){let n=0;for(let i=0;i<32;i++) n=inc(n);return n}
            function predicates(){let n=0;for(let i=0;i<32;i++) n+=suffix('example.org','.org');return n}
            function record(){return {ok:true,n:123,list:['foo','bar','baz']}}
            function list(){return Array.from({length:128},(_,i)=>i)}
            const fixedList = list(), fixedRecord = record();
            function readList(){return fixedList}
            function readRecord(){return fixedRecord}
            function sumList(values){return values[0] + values[127]}
            function copyList(values){return values}
            function getRecord(obj){return obj.list[2]}
            function copyRecord(obj){return obj}
        "#).unwrap();
        for (case, expected) in [
            ("properties", 16256.),
            ("enumerate", 494.),
            ("enumerateValues", 121771.),
            ("regex", 100.),
            ("compute", 499500.),
            ("strings", 100.),
            ("callbacks", 32.),
            ("numbers", 32.),
            ("predicates", 32.),
        ] {
            assert_eq!(
                js.call(case, [] as [JsValue; 0]).unwrap().as_f64(),
                Some(expected)
            );
        }
        measure(backend, "lookup", || js.has_global_fn("empty").unwrap());
        measure(backend, "exec", || js.exec("1+1").unwrap());
        measure(backend, "eval", || js.eval("1+1").unwrap());
        for case in [
            "empty",
            "route",
            "compute",
            "properties",
            "enumerate",
            "enumerateValues",
            "regex",
            "strings",
            "callbacks",
            "numbers",
            "predicates",
            "record",
            "list",
            "readList",
            "readRecord",
        ] {
            measure(backend, case, || js.call(case, [] as [JsValue; 0]).unwrap());
        }
        for (case, host) in [
            ("substring_short", "example.org"),
            ("substring_long", "www.longer-than-the-rule.example.com"),
        ] {
            assert_eq!(js.call("substring", [host]).unwrap().as_f64(), Some(0.));
            measure(backend, case, || js.call("substring", [host]).unwrap());
        }
        // Keep construction out of the measured interval. These separate
        // repeated reads, argument lifting and a complete round trip.
        let list = js.call("list", [] as [JsValue; 0]).unwrap();
        let record = js.call("record", [] as [JsValue; 0]).unwrap();
        for (case, input, expected) in [
            ("sumList", &list, JsValue::from(127.0)),
            ("copyList", &list, list.clone()),
            ("getRecord", &record, JsValue::from("baz")),
            ("copyRecord", &record, record.clone()),
        ] {
            let args = [input.clone()];
            assert_eq!(js.call(case, args.clone()).unwrap(), expected);
            measure(backend, case, || js.call(case, args.clone()).unwrap());
        }
        let args = ["https://www.example.org/", "www.example.org"];
        measure(backend, "echo", || js.call("echo", args).unwrap());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let worker = JsWorker::spawn(builder).unwrap();
        rt.block_on(worker.exec("function echo(url, host){return host}"))
            .unwrap();
        measure(backend, "queue", || {
            rt.block_on(worker.run(|_| Ok(()))).unwrap()
        });
        measure(backend, "worker_echo", || {
            rt.block_on(worker.call("echo", args)).unwrap()
        });
    }
}

fn measure_callbacks(backend: JsBackend) {
    // Identical entry point and argument shape at both batch sizes. The
    // difference estimates marginal loop + host costs without the fixed
    // runtime.call and JS result conversion on every iteration.
    let builder = runtime_builder(backend)
        .with_fn("yes", || true)
        .with_fn("inc", |n: f64| n + 1.)
        .with_fn("suffix", |s: String, t: String| s.ends_with(&t))
        .with_fn("copy", |s: String| s)
        .with_fn("sum", |a: f64, b: f64, c: f64| a + b + c)
        .with_fn("nargs", |args: rama_js::JsArgs| args.len() as f64)
        .with_fn("pass", |x: JsValue| x)
        .with_fn("fail", || -> Result<bool, rama_js::JsError> {
            Err(rama_js::JsError::throw("rejected"))
        });
    for name in [
        "none",
        "numeric",
        "twoStrings",
        "stringResult",
        "threeNumbers",
        "variadic",
        "failure",
        "structured",
    ] {
        let mut js = builder.clone().build().unwrap();
        js.exec(include_str!("callbacks.js")).unwrap();
        for n in [0, 256] {
            let count = f64::from(n);
            assert_eq!(js.call(name, [count]).unwrap().as_f64(), Some(count));
            measure(backend, &format!("{name}_{n}"), || {
                js.call(name, [count]).unwrap()
            });
        }
    }
}

// Compare Error construction, throwing and catching without a callback,
// and the entire Rust failure path. Keep each workload in a fresh realm.
fn measure_errors(backend: JsBackend) {
    for case in ["construct", "caught", "failure", "single"] {
        let mut js = runtime_builder(backend)
            .with_fn("fail", || -> Result<bool, rama_js::JsError> {
                Err(rama_js::JsError::throw("rejected"))
            })
            .build()
            .unwrap();
        js.exec(include_str!("callbacks.js")).unwrap();
        js.exec(r#"
            function construct(n) {
                let hits = 0;
                for(let i=0;i<n;++i) hits += new Error("fail: rejected").message.includes("rejected");
                return hits;
            }
            function caught(n) {
                let hits = 0;
                for(let i=0;i<n;++i) {
                    try { throw new Error("fail: rejected"); }
                    catch(e) { hits += e.message.includes("rejected"); }
                }
                return hits;
            }
        "#).unwrap();
        let (name, n, count) = if case == "single" {
            ("failure", 1., 10000)
        } else {
            (case, 256., 500)
        };
        let mut times = Vec::with_capacity(count);
        for i in 0..count + 20 {
            let now = Instant::now();
            let result = js.call(name, [n]).unwrap();
            let elapsed = now.elapsed().as_secs_f64() * 1e6;
            assert_eq!(result.as_f64(), Some(n));
            if i >= 20 {
                times.push(elapsed);
            }
        }
        if std::env::var_os("RAMA_JS_BENCH_TRACE").is_some() {
            for (i, t) in times.iter().enumerate() {
                eprintln!("{backend:?},{case},{i},{t:.3}");
            }
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{backend:?},{case},{:.3},{:.3},{:.3}",
            times[count / 2],
            times[count * 95 / 100],
            times.iter().sum::<f64>() / count as f64
        );
    }
}
