use std::assert_matches;
use std::net::IpAddr;

use rama_core::telemetry::tracing::test_utils::prepare_for_captures;
use rama_js::{
    Console, IntoJsGlobal, JsArgs, JsArray, JsError, JsErrorKind, JsHostClass, JsHostObject,
    JsNamespace, JsObject, JsRuntime, JsRuntimeBuilder, JsSnapshotLimits, JsStr, JsValue,
};
use rama_net::address::Domain;
use rama_utils::octets::{kib, mib};

#[test]
fn disabled_ambient_capabilities_are_deterministic() {
    let mut first = crate::runtime_builder().build().unwrap();
    let before = first.eval("Date.now()").unwrap();
    // Real time is the capability under test here. Leave a wide separation
    // between observations so even a coarse host clock would change if the
    // guest accidentally regained access to it; scheduler delays only help.
    std::thread::sleep(std::time::Duration::from_millis(100));
    let after = first.eval("Date.now()").unwrap();
    assert_eq!(before, after, "Date.now must not read the host clock",);

    let sequence = first
        .eval("[Math.random(), Math.random(), Math.random()]")
        .unwrap();
    let mut second = crate::runtime_builder().build().unwrap();
    assert_eq!(
        sequence,
        second
            .eval("[Math.random(), Math.random(), Math.random()]")
            .unwrap(),
        "Math.random must not read host entropy",
    );
}

#[test]
fn eval_value_matrix() {
    let mut runtime = crate::runtime_builder().build().unwrap();

    assert_eq!(runtime.eval("undefined").unwrap(), JsValue::Undefined);
    assert_eq!(runtime.eval("null").unwrap(), JsValue::Null);
    assert_eq!(runtime.eval("true").unwrap(), JsValue::Bool(true));
    assert_eq!(runtime.eval("1 + 2").unwrap(), JsValue::Number(3.0));
    assert_eq!(runtime.eval("0.5 * 3").unwrap(), JsValue::Number(1.5));
    assert_eq!(runtime.eval(r#""a" + "b""#).unwrap().as_str(), Some("ab"));

    let array = runtime.eval(r#"[1, "two", false, null]"#).unwrap();
    let array = array.as_array().unwrap();
    assert_eq!(array.len(), 4);
    assert_eq!(array.get(0), Some(&JsValue::Number(1.0)));
    assert_eq!(array.get(1).and_then(|v| v.as_str()), Some("two"));
    assert_eq!(array.get(2), Some(&JsValue::Bool(false)));
    assert_eq!(array.get(3), Some(&JsValue::Null));

    let object = runtime
        .eval(r#"({ a: 1, b: "two", c: { nested: [true] } })"#)
        .unwrap();
    let object = object.as_object().unwrap();
    assert_eq!(object.len(), 3);
    assert_eq!(object.get("a"), Some(&JsValue::Number(1.0)));
    assert_eq!(object.get("b").and_then(|v| v.as_str()), Some("two"));
    let nested = object.get("c").and_then(|v| v.as_object()).unwrap();
    let nested = nested.get("nested").and_then(|v| v.as_array()).unwrap();
    assert_eq!(nested.get(0), Some(&JsValue::Bool(true)));
}

#[test]
fn eval_once_uses_a_fresh_default_runtime() {
    assert_eq!(
        JsRuntime::eval_once("globalThis.counter = 42").unwrap(),
        JsValue::Number(42.0),
    );
    assert_eq!(
        JsRuntime::eval_once("typeof counter").unwrap().as_str(),
        Some("undefined"),
    );
}

#[test]
fn opaque_runtime_and_host_debug_output_identifies_types() {
    let global = 42.into_global_entry();
    assert!(format!("{global:?}").starts_with("JsGlobal"));

    let builder = crate::runtime_builder().with_strict(true);
    assert!(format!("{builder:?}").starts_with("JsRuntimeBuilder"));
    let worker = rama_js::JsWorker::spawn(builder.clone()).unwrap();
    assert!(format!("{worker:?}").starts_with("JsWorker"));
    let runtime = builder.build().unwrap();
    assert_eq!(format!("{runtime:?}"), "JsRuntime { .. }");

    let class_builder =
        JsHostClass::<u8>::builder().getter("value", |value: &u8| u32::from(*value));
    assert!(format!("{class_builder:?}").starts_with("JsHostClassBuilder"));
    let class = class_builder.build();
    assert!(format!("{class:?}").starts_with("JsHostClass"));
    let (object, handle) = class.bind(42);
    assert!(format!("{object:?}").starts_with("JsHostObject"));
    assert_eq!(format!("{handle:?}"), "JsHostHandle { .. }");

    let object_builder =
        JsHostObject::builder(42_u8).getter("value", |value: &u8| u32::from(*value));
    assert!(format!("{object_builder:?}").starts_with("JsHostObjectBuilder"));
}

#[test]
fn eval_state_persists_and_call() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.eval("let counter = 0;").unwrap();
    runtime
        .eval("function next(by) { counter += by; return counter; }")
        .unwrap();

    assert!(runtime.has_global_fn("next").unwrap());
    assert!(!runtime.has_global_fn("previous").unwrap());

    assert_eq!(runtime.call("next", [2]).unwrap(), JsValue::Number(2.0));
    assert_eq!(runtime.call("next", [3]).unwrap(), JsValue::Number(5.0));
}

#[test]
fn language_eval_and_function_constructor_remain_available() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    assert_eq!(
        runtime.eval("eval('40 + 2')").unwrap(),
        JsValue::Number(42.0)
    );
    assert_eq!(
        runtime.eval("Function('return 42')()").unwrap(),
        JsValue::Number(42.0),
    );
}

#[test]
fn simultaneously_live_runtimes_have_isolated_realms() {
    let mut first = crate::runtime_builder().build().unwrap();
    let mut second = crate::runtime_builder().build().unwrap();
    first
        .exec("let lexicalSecret = 42; globalThis.objectSecret = 7")
        .unwrap();

    assert_eq!(
        second
            .eval("typeof lexicalSecret + ':' + typeof objectSecret")
            .unwrap()
            .as_str(),
        Some("undefined:undefined"),
    );
    assert_eq!(
        first.eval("lexicalSecret + objectSecret").unwrap(),
        JsValue::Number(49.0)
    );
}

#[test]
fn global_script_lexical_bindings_persist_across_evaluations() {
    for strict in [false, true] {
        let mut runtime = crate::runtime_builder()
            .with_strict(strict)
            .build()
            .unwrap();
        runtime
            .exec("let lexical = 40; const constant = 2; class Marker {}")
            .unwrap();

        assert_eq!(
            runtime.eval("lexical + constant").unwrap(),
            JsValue::Number(42.0),
            "strict={strict}",
        );
        assert_eq!(
            runtime.eval("typeof Marker").unwrap().as_str(),
            Some("function"),
            "strict={strict}",
        );
        let error = runtime.exec("let lexical = 1").unwrap_err();
        assert_eq!(error.kind(), JsErrorKind::Throw, "strict={strict}");
    }
}

#[test]
fn global_function_declaration_cannot_delete_itself_while_loading() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime
        .exec(
            "function stable() { return 42 }\n\
             globalThis.deletedStable = delete globalThis.stable",
        )
        .unwrap();

    assert_eq!(runtime.eval("deletedStable").unwrap(), JsValue::Bool(false));
    assert!(runtime.has_global_fn("stable").unwrap());
    assert_eq!(
        runtime.call("stable", [] as [JsValue; 0]).unwrap(),
        JsValue::Number(42.0),
    );
}

#[test]
fn native_script_evaluator_is_not_exposed_to_loaded_code() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    assert_eq!(
        runtime
            .eval(
                "typeof globalThis.__rama_evaluate_script__ === 'undefined'\
                 && typeof globalThis.__rama_bind_host__ === 'undefined'\
                 && typeof globalThis.__rama_invoke_encoded__ === 'undefined'\
                 && typeof globalThis.__rama_configure_codec__ === 'undefined'\
                 && typeof globalThis.__rama_string_snapshot__ === 'undefined'\
                 && typeof globalThis.__rama_take_parse_failure__ === 'undefined'",
            )
            .unwrap(),
        JsValue::Bool(true),
    );
    assert_eq!(
        runtime
            .eval(
                "typeof evaluateScript === 'undefined'\
                 && typeof stringSnapshot === 'undefined'\
                 && typeof takeParseFailure === 'undefined'\
                 && typeof hostObjectMetadata === 'undefined'\
                 && typeof markedErrorKinds === 'undefined'\
                 && typeof options === 'undefined'",
            )
            .unwrap(),
        JsValue::Bool(true),
    );
}

#[test]
fn call_not_found() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    let err = runtime.call("nope", [1]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);

    runtime.eval("const notAFunction = 42;").unwrap();
    let err = runtime.call("notAFunction", [1]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);
}

#[test]
fn parse_error() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    let err = runtime.eval("function {").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Parse);
}

#[test]
fn runtime_syntax_errors_are_throws() {
    let mut runtime = crate::runtime_builder().build().unwrap();

    let err = runtime
        .eval(r#"throw new SyntaxError("runtime syntax error")"#)
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);

    runtime
        .eval(r#"function failSyntax() { throw new SyntaxError("called syntax error"); }"#)
        .unwrap();
    let err = runtime.call("failSyntax", [] as [JsValue; 0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);

    let parse_error = runtime.eval("function {").unwrap_err();
    assert_eq!(parse_error.kind(), JsErrorKind::Parse);
    let runtime_error = runtime
        .eval(r#"throw new SyntaxError("still a runtime error")"#)
        .unwrap_err();
    assert_eq!(runtime_error.kind(), JsErrorKind::Throw);
}

#[test]
fn throw_error_carries_value() {
    let mut runtime = crate::runtime_builder().build().unwrap();

    let err = runtime.eval(r#"throw "boom""#).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert_eq!(err.thrown().and_then(|v| v.as_str()), Some("boom"));

    let err = runtime.eval(r#"throw new Error("kaput")"#).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.message().contains("kaput"), "{}", err.message());
}

#[test]
fn loop_iteration_limit() {
    let mut runtime = crate::runtime_builder()
        .with_loop_iteration_limit(100)
        .build()
        .unwrap();
    let err = runtime.eval("while (true) {}").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
}

#[test]
fn non_ascii_strings_round_trip() {
    let mut runtime = crate::runtime_builder()
        .with_global("input", "héllo é ÿ 🦀 \u{00e9}")
        .with_fn("echo", |value: JsValue| value)
        .build()
        .unwrap();

    let value = runtime.eval("echo(input)").unwrap();
    assert_eq!(value.as_str(), Some("héllo é ÿ 🦀 \u{00e9}"));

    let value = runtime.eval(r#" "Ã©" + "🦀" "#).unwrap();
    assert_eq!(value.as_str(), Some("Ã©🦀"));

    // lone surrogates cannot cross into utf-8 and are replaced (lossy)
    let value = runtime.eval(r#" "\uD83E" "#).unwrap();
    assert_eq!(value.as_str(), Some("\u{FFFD}"));

    let value = runtime.eval(r#"echo("\uD83E")"#).unwrap();
    assert_eq!(value.as_str(), Some("\u{FFFD}"));
}

#[test]
fn lone_surrogate_keys_collapse_after_replacement() {
    // distinct js keys differing only in unpaired surrogates become the
    // same utf-8 key (U+FFFD): the collapse keeps the last value
    let value = JsRuntime::eval_once(r#" ({ "\uD800": 1, "\uD801": 2 }) "#).unwrap();
    let object = value.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert_eq!(object.get("\u{FFFD}"), Some(&JsValue::Number(2.0)));
}

#[test]
fn execution_time_limit_bounds_total_work() {
    // Isolate the wall-clock limit: the default cumulative fuel budget is an
    // independent guard and may otherwise win the race under scheduler load.
    let mut runtime = crate::runtime_builder()
        .without_loop_iteration_limit()
        .with_execution_time_limit(std::time::Duration::from_millis(50))
        .build()
        .unwrap();
    let err = runtime
        .eval("function f() { for (let i = 0; i < 900000; i++) {} } while (true) f()")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(
        err.message().contains("execution time limit"),
        "{}",
        err.message()
    );

    // exceeding the limit poisons the runtime: everything after fails
    assert!(runtime.is_poisoned());
    let err = runtime.eval("1").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
    // no answer about `f`, rather than a wrong one
    let err = runtime.has_global_fn("f").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
}

#[test]
fn execution_time_limit_bounds_calls() {
    // The declaration is a separate deadline-bounded operation. Keep the
    // wall-clock budget generous enough that a heavily descheduled test
    // process can install the function; the non-terminating call below still
    // proves that calls receive and enforce their own deadline.
    let mut runtime = crate::runtime_builder()
        .without_loop_iteration_limit()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    runtime.eval("function spin() { while (true) {} }").unwrap();

    let err = runtime.call("spin", [] as [JsValue; 0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(runtime.is_poisoned());
}

#[test]
fn execution_time_limit_keeps_normal_scripts_working() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    assert_eq!(runtime.eval("1 + 2").unwrap(), JsValue::Number(3.0));

    runtime.eval("function add(a, b) { return a + b }").unwrap();
    assert_eq!(
        runtime.call("add", [20.0, 22.0]).unwrap(),
        JsValue::Number(42.0)
    );

    let err = runtime.call("nope", [1.0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);

    runtime.eval("const notFn = 42").unwrap();
    let err = runtime.call("notFn", [] as [JsValue; 0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);

    assert!(!runtime.is_poisoned());
}

#[test]
fn execution_time_limit_call_channel_is_sealed() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    runtime.eval("function id(x) { return x }").unwrap();

    // out-of-band probes never yield host data
    let err = runtime.eval("__rama_js_call__()").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(
        err.message().contains("no pending host call"),
        "{}",
        err.message()
    );

    // the binding is frozen: tampering fails, dispatch keeps working
    runtime
        .eval("globalThis.__rama_js_call__ = 1; delete globalThis.__rama_js_call__")
        .unwrap();
    assert_eq!(runtime.call("id", [7.0]).unwrap(), JsValue::Number(7.0));

    // the name is reserved: registering it as a global fails setup
    let err = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .with_global("__rama_js_call__", 1.0)
        .build()
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
}

#[test]
fn default_limits_stop_runaway_scripts() {
    let err = JsRuntime::eval_once("while (true) {}").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);

    let err =
        JsRuntime::eval_once("function recurse() { return recurse(); } recurse()").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
}

#[test]
fn unset_loop_iteration_limit_means_unlimited() {
    let mut runtime = crate::runtime_builder()
        .without_loop_iteration_limit()
        .build()
        .unwrap();
    let iterations = 2 * JsRuntimeBuilder::DEFAULT_LOOP_ITERATION_LIMIT;
    let value = runtime
        .eval(format!(
            "let n = 0; for (let i = 0; i < {iterations}; i++) n++; n"
        ))
        .unwrap();
    assert_eq!(value.as_f64(), Some(iterations as f64));
}

#[test]
fn wasm_stack_contains_deep_recursion() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    let err = runtime
        .eval("function recurse() { return recurse(); } recurse()")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
}

#[test]
fn a_trapped_runtime_does_not_poison_a_fresh_runtime() {
    let mut trapped = crate::runtime_builder().build().unwrap();
    let err = trapped
        .exec(format!("new Uint8Array({}).fill(1)", mib(256)))
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(trapped.is_poisoned());

    let mut fresh = crate::runtime_builder().build().unwrap();
    assert_eq!(fresh.eval("40 + 2").unwrap(), JsValue::Number(42.0));
    assert!(!fresh.is_poisoned());
}

#[test]
fn call_reaches_function_declarations_not_lexical_bindings() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime
        .exec("function decl(x) { return x * 2; } const arrow = (x) => x * 2;")
        .unwrap();

    // a function declaration lands on the global object: callable
    assert_eq!(runtime.call("decl", [21.0]).unwrap(), JsValue::Number(42.0));
    assert!(runtime.has_global_fn("decl").unwrap());

    // a top-level const arrow lives in the declarative scope: not callable
    let err = runtime.call("arrow", [21.0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);
    assert!(!runtime.has_global_fn("arrow").unwrap());
}

#[test]
fn promise_jobs_are_drained_within_the_operation() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime
        .exec("globalThis.ran = false; Promise.resolve(1).then(() => { globalThis.ran = true; });")
        .unwrap();
    assert_eq!(runtime.eval("ran").unwrap(), JsValue::Bool(true));
}

#[test]
fn strict_mode() {
    let mut strict = crate::runtime_builder().with_strict(true).build().unwrap();
    strict.eval("implicitGlobal = 1").unwrap_err();

    let mut sloppy = crate::runtime_builder().build().unwrap();
    sloppy.eval("implicitGlobal = 1").unwrap();
}

#[test]
fn globals_value_and_namespace() {
    let mut runtime = crate::runtime_builder()
        .with_global("answer", 42)
        .with_global("labels", vec!["a", "b"])
        .with_global(
            "rama",
            JsNamespace::default()
                .with_value("version", "0.3")
                .with_fn("ping", || "pong")
                .with_fn("double", |value: f64| value * 2.0),
        )
        .build()
        .unwrap();

    assert_eq!(runtime.eval("answer").unwrap(), JsValue::Number(42.0));
    assert_eq!(runtime.eval("labels[1]").unwrap().as_str(), Some("b"));
    assert_eq!(runtime.eval("rama.version").unwrap().as_str(), Some("0.3"));
    assert_eq!(runtime.eval("rama.ping()").unwrap().as_str(), Some("pong"));
    assert_eq!(
        runtime.eval("rama.double.length").unwrap(),
        JsValue::Number(1.0)
    );
}

#[test]
fn namespace_proto_is_an_own_data_property() {
    let proto_value = JsValue::Object([("marker", JsValue::Bool(true))].into_iter().collect());
    let mut runtime = crate::runtime_builder()
        .with_global(
            "rama",
            JsNamespace::default().with_value("__proto__", proto_value),
        )
        .build()
        .unwrap();

    assert_eq!(
        runtime
            .eval("Object.getPrototypeOf(rama) === Object.prototype")
            .unwrap(),
        JsValue::Bool(true)
    );
    assert_eq!(
        runtime
            .eval("Object.prototype.hasOwnProperty.call(rama, '__proto__')")
            .unwrap(),
        JsValue::Bool(true)
    );
    assert_eq!(
        runtime.eval("rama.__proto__.marker").unwrap(),
        JsValue::Bool(true)
    );
}

#[test]
fn host_fn_typed_extraction() {
    let mut runtime = crate::runtime_builder()
        .with_fn("isPrivate", |ip: IpAddr| match ip {
            IpAddr::V4(ip) => ip.is_private(),
            IpAddr::V6(_) => false,
        })
        .with_fn("tld", |domain: Domain| {
            domain
                .as_str()
                .rsplit('.')
                .next()
                .unwrap_or_default()
                .to_owned()
        })
        .with_fn("clamp", |value: f64, min: f64, max: Option<f64>| {
            value.max(min).min(max.unwrap_or(f64::INFINITY))
        })
        .build()
        .unwrap();

    assert_eq!(
        runtime.eval(r#"isPrivate("10.0.0.1")"#).unwrap(),
        JsValue::Bool(true)
    );
    assert_eq!(
        runtime.eval(r#"tld("www.example.com")"#).unwrap().as_str(),
        Some("com")
    );
    // optional trailing argument may be omitted
    assert_eq!(runtime.eval("clamp(-3, 0)").unwrap(), JsValue::Number(0.0));
    assert_eq!(
        runtime.eval("clamp(7, 0, 5)").unwrap(),
        JsValue::Number(5.0)
    );
    // extra arguments are ignored, js style
    assert_eq!(
        runtime.eval("clamp(2, 0, 5, 999)").unwrap(),
        JsValue::Number(2.0)
    );
}

#[test]
fn host_fn_ignored_arguments_are_not_materialized() {
    let mut runtime = crate::runtime_builder()
        .with_fn("answer", || 42)
        .with_fn("identity", |value: f64| value)
        .build()
        .unwrap();

    assert_eq!(
        runtime
            .eval("answer(Symbol('extra'), function () {}, 1n)")
            .unwrap(),
        JsValue::Number(42.0)
    );
    assert_eq!(
        runtime.eval("identity(7, Symbol('extra'))").unwrap(),
        JsValue::Number(7.0)
    );
    assert_eq!(
        runtime.eval("identity.length").unwrap(),
        JsValue::Number(1.0)
    );
    assert_eq!(
        runtime
            .eval("const cyclic = {}; cyclic.self = cyclic; answer(cyclic)")
            .unwrap(),
        JsValue::Number(42.0)
    );
}

#[test]
fn host_fn_conversion_error_is_catchable_type_error() {
    let mut runtime = crate::runtime_builder()
        .with_fn("needsNumber", |n: f64| n)
        .build()
        .unwrap();

    // missing argument
    let caught = runtime
        .eval("try { needsNumber() } catch (e) { e instanceof TypeError }")
        .unwrap();
    assert_eq!(caught, JsValue::Bool(true));

    // wrong type
    let caught = runtime
        .eval(r#"try { needsNumber("nope") } catch (e) { e instanceof TypeError }"#)
        .unwrap();
    assert_eq!(caught, JsValue::Bool(true));

    // uncaught it surfaces as a throw, mentioning the function
    let err = runtime.eval("needsNumber()").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.message().contains("needsNumber"), "{}", err.message());
}

#[test]
fn caught_boundary_errors_cannot_forge_their_host_kind() {
    let mut runtime = crate::runtime_builder()
        .with_fn("needsNumber", |n: f64| n)
        .build()
        .unwrap();

    for tamper in [
        "error.kind = 'setup'",
        "Object.defineProperty(error, 'kind', { get() { throw new Error('poison') } })",
    ] {
        let err = runtime
            .eval(format!(
                "(() => {{ const cyclic = {{}}; cyclic.self = cyclic;\n\
                 try {{ needsNumber(cyclic) }} catch (error) {{ {tamper}; throw error }} }})()"
            ))
            .unwrap_err();
        assert_eq!(err.kind(), JsErrorKind::Conversion, "{tamper}: {err}");
        assert_eq!(runtime.eval("1 + 1").unwrap(), JsValue::Number(2.0));
    }
}

#[test]
fn host_fn_error_result_is_thrown() {
    let mut runtime = crate::runtime_builder()
        .with_fn("fail", || -> Result<bool, JsError> {
            Err(JsError::throw("host says no"))
        })
        .build()
        .unwrap();

    let caught = runtime
        .eval("try { fail() } catch (e) { String(e) }")
        .unwrap();
    assert!(
        caught.as_str().unwrap().contains("host says no"),
        "{caught:?}"
    );
}

#[test]
fn host_fn_variadic() {
    let mut runtime = crate::runtime_builder()
        .with_fn("sum", |args: JsArgs| {
            args.iter().filter_map(JsValue::as_f64).sum::<f64>()
        })
        .build()
        .unwrap();

    assert_eq!(
        runtime.eval("sum(1, 2, 3, 4)").unwrap(),
        JsValue::Number(10.0)
    );
    assert_eq!(runtime.eval("sum()").unwrap(), JsValue::Number(0.0));
}

#[test]
fn console_void_by_default() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    assert_eq!(
        runtime.eval(r#"console.log("into the void")"#).unwrap(),
        JsValue::Undefined
    );
    assert_eq!(
        runtime.eval(r#"console.error("also void")"#).unwrap(),
        JsValue::Undefined
    );
    assert_eq!(
        runtime
            .eval("console.log(Symbol('ignored'), function () {})")
            .unwrap(),
        JsValue::Undefined
    );
}

#[test]
fn console_void_is_added_alongside_unrelated_globals() {
    let mut runtime = crate::runtime_builder()
        .with_global("answer", 42)
        .build()
        .unwrap();
    assert_eq!(
        runtime
            .eval("answer === 42 && typeof console.log === 'function'")
            .unwrap(),
        true.into(),
    );
}

#[test]
fn snapshot_access_errors_are_preserved() {
    let mut runtime = crate::runtime_builder().build().unwrap();

    let err = runtime
        .eval(
            r#"
                new Proxy([], {
                    get(target, key) {
                        if (key === "length") throw new Error("length failed");
                        return Reflect.get(target, key);
                    }
                })
            "#,
        )
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.message().contains("length failed"), "{}", err.message());

    let err = runtime
        .eval(r#"({ get value() { throw new SyntaxError("getter failed"); } })"#)
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);

    let mut limited = crate::runtime_builder()
        .with_loop_iteration_limit(10)
        .build()
        .unwrap();
    let err = limited
        .eval("({ get value() { while (true) {} } })")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
}

#[test]
fn snapshot_rejects_sparse_array_before_reading_elements() {
    let hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let limits = JsSnapshotLimits::default().with_max_array_length(8);
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_fn("hit", move || {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })
        .build()
        .unwrap();

    let err = runtime
        .eval(
            r#"
                (() => {
                    const value = new Array(9);
                    Object.defineProperty(value, 0, { get() { hit(); return 1; } });
                    return value;
                })()
            "#,
        )
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn snapshot_rejects_cycles_immediately() {
    let limits = JsSnapshotLimits::default().with_max_depth(1_000);
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .build()
        .unwrap();

    let err = runtime
        .eval("(() => { const value = {}; value.self = value; return value; })()")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Conversion);
    assert!(err.message().contains("cyclic"), "{}", err.message());

    let err = runtime
        .eval("(() => { const value = []; value[0] = value; return value; })()")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Conversion);
    assert!(err.message().contains("cyclic"), "{}", err.message());
}

#[test]
fn snapshot_bounds_shared_dag_expansion_and_breadth() {
    let dag_limits = JsSnapshotLimits::default()
        .with_max_depth(64)
        .with_max_nodes(32);
    let mut dag_runtime = crate::runtime_builder()
        .with_snapshot_limits(dag_limits)
        .build()
        .unwrap();
    let err = dag_runtime
        .eval(
            r#"
                (() => {
                    let value = { leaf: true };
                    for (let i = 0; i < 10; i++) value = [value, value];
                    return value;
                })()
            "#,
        )
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(err.message().contains("nodes"), "{}", err.message());

    let breadth_limits = JsSnapshotLimits::default()
        .with_max_array_length(100)
        .with_max_nodes(10);
    let mut breadth_runtime = crate::runtime_builder()
        .with_snapshot_limits(breadth_limits)
        .build()
        .unwrap();
    let err = breadth_runtime.eval("new Array(10)").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(err.message().contains("nodes"), "{}", err.message());
}

#[test]
fn snapshot_bounds_depth_strings_and_object_properties() {
    let mut depth_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_depth(2))
        .build()
        .unwrap();
    let err = depth_runtime.eval("[[[0]]]").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(err.message().contains("depth"), "{}", err.message());

    let mut string_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_string_bytes(4))
        .build()
        .unwrap();
    let err = string_runtime.eval(r#""ééé""#).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(err.message().contains("string bytes"), "{}", err.message());

    let mut object_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_object_properties(2))
        .build()
        .unwrap();
    let err = object_runtime.eval("({ a: 1, b: 2, c: 3 })").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
    assert!(
        err.message().contains("property count"),
        "{}",
        err.message()
    );
}

#[test]
fn snapshot_accepts_values_exactly_at_each_limit() {
    let mut node_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_nodes(2))
        .build()
        .unwrap();
    assert_eq!(
        node_runtime.eval("[0]").unwrap(),
        JsValue::Array(vec![JsValue::Number(0.0)].into())
    );

    let mut zero_node_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_nodes(0))
        .build()
        .unwrap();
    assert_eq!(
        zero_node_runtime.eval("0").unwrap_err().kind(),
        JsErrorKind::LimitExceeded
    );

    let mut depth_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_depth(2))
        .build()
        .unwrap();
    depth_runtime.eval("[[0]]").unwrap();

    let mut array_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_array_length(2))
        .build()
        .unwrap();
    array_runtime.eval("new Array(2)").unwrap();
    array_runtime.eval("[]").unwrap();

    let mut object_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_object_properties(2))
        .build()
        .unwrap();
    object_runtime.eval("({ a: 1, b: 2 })").unwrap();

    let mut string_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_string_bytes(4))
        .build()
        .unwrap();
    assert_eq!(string_runtime.eval(r#""éé""#).unwrap().as_str(), Some("éé"));

    let mut nested_object_runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_depth(2))
        .build()
        .unwrap();
    assert_eq!(
        nested_object_runtime
            .eval("({ a: { b: { c: 0 } } })")
            .unwrap_err()
            .kind(),
        JsErrorKind::LimitExceeded
    );
}

#[test]
fn snapshot_limits_apply_to_host_arguments_and_thrown_values() {
    let limits = JsSnapshotLimits::default().with_max_string_bytes(4);
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_fn("accept", |_value: JsStr| true)
        .build()
        .unwrap();

    let err = runtime.eval("accept('12345')").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);

    let err = runtime.eval("throw '12345'").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.thrown().is_none());

    let err = runtime.exec("throw '12345'").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.thrown().is_none());
}

#[test]
fn host_values_beyond_snapshot_depth_are_rejected() {
    let mut value = JsValue::Null;
    for _ in 0..100 {
        value = JsValue::Array(JsArray::from([value]));
    }

    let err = crate::runtime_builder()
        .with_global("deep", value.clone())
        .build()
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
    assert!(err.message().contains("nesting depth"), "{}", err.message());

    let mut runtime = crate::runtime_builder()
        .with_fn("deep", move || value.clone())
        .build()
        .unwrap();
    let err = runtime.eval("deep()").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);
}

#[test]
fn host_object_values_beyond_snapshot_depth_are_rejected() {
    fn nested_objects(levels: usize) -> JsValue {
        let mut value = JsValue::Null;
        for _ in 0..levels {
            value = JsValue::Object([("inner", value)].into_iter().collect());
        }
        value
    }

    let limits = JsSnapshotLimits::default().with_max_depth(4);

    // an object nests just like an array does: one level past the limit
    // is refused rather than walked
    let err = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_global("deep", nested_objects(5))
        .build()
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
    assert!(err.message().contains("nesting depth"), "{}", err.message());

    let deep = nested_objects(5);
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_fn("deep", move || deep.clone())
        .build()
        .unwrap();
    let err = runtime.eval("deep()").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded);

    // ... while one exactly at the limit crosses and stays walkable
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_global("deep", nested_objects(4))
        .build()
        .unwrap();
    assert_eq!(
        runtime.eval("deep.inner.inner.inner.inner").unwrap(),
        JsValue::Null,
    );
}

#[test]
fn object_duplicate_keys_collapse_last_wins() {
    let object: JsObject = [("a", 1.0), ("b", 2.0), ("a", 3.0)].into_iter().collect();
    assert_eq!(object.len(), 2);
    assert_eq!(object.get("a"), Some(&JsValue::Number(3.0)));
    assert_eq!(
        object.keys().map(JsStr::as_str).collect::<Vec<_>>(),
        ["a", "b"]
    );

    let mut runtime = crate::runtime_builder()
        .with_global("input", JsValue::Object(object))
        .build()
        .unwrap();
    assert_eq!(runtime.eval("input.a").unwrap(), JsValue::Number(3.0));
}

#[test]
fn conversion_error_messages_preview_bounded_input() {
    let mut runtime = crate::runtime_builder()
        .with_fn("parse_ip", |ip: IpAddr| ip.to_string())
        .build()
        .unwrap();

    let err = runtime
        .eval(format!("parse_ip('x'.repeat({}))", mib(1)))
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(
        err.message().len() <= kib(1),
        "unbounded message ({} bytes)",
        err.message().len()
    );
    assert!(
        err.message().contains("invalid an ip address"),
        "{}",
        err.message()
    );
}

#[test]
fn thrown_error_messages_are_bounded() {
    for script in [
        format!("throw 'x'.repeat({})", mib(1)),
        format!("throw new Error('x'.repeat({}))", mib(1)),
        format!("throw ['x'.repeat({})]", mib(1)),
    ] {
        let err = JsRuntime::eval_once(&script).unwrap_err();
        assert!(
            err.message().len() <= kib(5),
            "unbounded message ({} bytes) for `{script}`",
            err.message().len()
        );
        assert!(err.message().ends_with("… (truncated)"), "{script}");
    }
}

#[test]
fn thrown_error_messages_truncate_on_a_character_boundary() {
    // mirrors the engine's cap and marker, so an over-long cut shows up
    const MAX_ERROR_MESSAGE_BYTES: usize = kib(4);
    const TRUNCATED: &str = "… (truncated)";
    const PREFIX: &str = "script threw: ";

    // two, three and four byte characters, so the cap lands mid-character
    // whatever the prefix costs
    for filler in ["é", "€", "😀"] {
        let err =
            JsRuntime::eval_once(format!(r#"throw "{filler}".repeat({})"#, kib(4))).unwrap_err();
        let message = err.message();
        let kept = message
            .strip_suffix(TRUNCATED)
            .unwrap_or_else(|| panic!("untruncated message for {filler}: {} bytes", message.len()));
        assert!(
            kept.len() <= MAX_ERROR_MESSAGE_BYTES,
            "{filler}: kept {} bytes past the cap",
            kept.len(),
        );

        // the cut keeps whole characters: no replacement, no partial one
        let body = kept
            .strip_prefix(PREFIX)
            .unwrap_or_else(|| panic!("unexpected message shape: {kept:?}"));
        let kept_char = filler.chars().next().unwrap();
        assert!(!body.is_empty(), "{filler}: nothing kept");
        assert!(body.chars().all(|c| c == kept_char), "{body:?}");
    }
}

#[test]
fn console_trace_never_throws_and_renders_placeholders() {
    use std::io;
    use std::sync::Arc;

    use parking_lot::Mutex;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
        .with_writer(move || writer.clone())
        .finish();

    let mut runtime = crate::runtime_builder()
        .with_global("console", Console::trace())
        .build()
        .unwrap();

    prepare_for_captures();
    rama_core::telemetry::tracing::subscriber::with_default(subscriber, || {
        runtime
            .eval(
                r#"
                const o = {}; o.self = o;
                console.log("ok", Symbol("boom"), o, () => 1, 42n);
                "#,
            )
            .unwrap();
    });

    let logs = String::from_utf8(capture.0.lock().clone()).unwrap();
    assert!(logs.contains("ok"), "{logs}");
    for placeholder in [
        "<symbol values cannot cross the js boundary",
        "<cyclic object graph cannot cross the js boundary",
        "<function values cannot cross the js boundary",
        "<bigint values cannot cross the js boundary",
    ] {
        assert!(
            logs.contains(placeholder),
            "missing `{placeholder}`: {logs}"
        );
    }
}

#[test]
fn console_trace_escapes_control_characters() {
    use std::io;
    use std::sync::Arc;

    use parking_lot::Mutex;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let capture = Capture::default();
    let writer = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();

    let mut runtime = crate::runtime_builder()
        .with_global("console", Console::trace())
        .build()
        .unwrap();

    prepare_for_captures();
    rama_core::telemetry::tracing::subscriber::with_default(subscriber, || {
        runtime
            .eval(r#" console.log("a\r\n2026-01-01 ERROR forged", "\u001b[31mred") "#)
            .unwrap();
    });

    let logs = String::from_utf8(capture.0.lock().clone()).unwrap();
    // one event stays one physical line: CR/LF and ESC arrive escaped
    assert_eq!(logs.trim_end().lines().count(), 1, "{logs}");
    assert!(!logs.contains('\u{1b}'), "{logs}");
    assert!(logs.contains(r"a\r\n2026-01-01 ERROR forged"), "{logs}");
    assert!(logs.contains(r"\u{1b}[31mred"), "{logs}");
}

#[test]
fn console_custom_override() {
    let (sink, captured) = std::sync::mpsc::channel();

    let mut runtime = crate::runtime_builder()
        .with_global(
            "console",
            Console::void().with_warn(move |args: JsArgs| {
                sink.send(args.iter().map(ToString::to_string).collect::<Vec<_>>())
                    .unwrap();
            }),
        )
        .build()
        .unwrap();

    runtime.eval(r#"console.warn("watch", "out", 42)"#).unwrap();
    runtime.eval(r#"console.log("dropped")"#).unwrap();

    assert_eq!(
        captured.try_iter().collect::<Vec<_>>(),
        vec![vec!["watch".to_owned(), "out".to_owned(), "42".to_owned()]]
    );
}

#[test]
fn user_global_shadows_console() {
    let mut runtime = crate::runtime_builder()
        .with_global("console", "not a console")
        .build()
        .unwrap();
    assert_eq!(
        runtime.eval("console").unwrap().as_str(),
        Some("not a console")
    );
}

#[test]
fn function_values_do_not_cross() {
    let mut runtime = crate::runtime_builder().build().unwrap();

    let err = runtime.eval("(function() {})").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Conversion);

    // function properties are skipped, like JSON.stringify
    let object = runtime.eval("({ keep: 1, drop: function() {} })").unwrap();
    let object = object.as_object().unwrap();
    assert_eq!(object.len(), 1);
    assert!(object.contains_key("keep"));
}

#[test]
fn args_roundtrip_into_call() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime
        .eval("function echo(value) { return value; }")
        .unwrap();

    let object: JsValue = runtime
        .call(
            "echo",
            [JsValue::Object(
                [("key", JsValue::from("value"))].into_iter().collect(),
            )],
        )
        .unwrap();
    assert_eq!(
        object
            .as_object()
            .and_then(|o| o.get("key"))
            .and_then(|v| v.as_str()),
        Some("value")
    );
}

#[test]
fn access_rules_end_to_end() {
    const RULES_SCRIPT: &str = r#"
        function decideAccess(user, resource) {
            if (user === "root") {
                return "allow";
            }
            var role = lookupRole(user);
            if (role === "admin" || isPublic(resource)) {
                return "allow";
            }
            if (role === "member" && matchPrefix(resource, "team/")) {
                return "allow";
            }
            return "deny";
        }
    "#;

    let mut runtime = crate::runtime_builder()
        .with_fn("lookupRole", |user: JsStr| -> Option<String> {
            match user.as_str() {
                "alice" => Some("admin".to_owned()),
                "bob" => Some("member".to_owned()),
                _ => None,
            }
        })
        .with_fn("isPublic", |resource: JsStr| {
            resource.starts_with("public/")
        })
        .with_fn("matchPrefix", |value: JsStr, prefix: JsStr| {
            value.starts_with(prefix.as_str())
        })
        .build()
        .unwrap();

    runtime.eval(RULES_SCRIPT).unwrap();

    for (user, resource, expected) in [
        ("root", "secret/keys", "allow"),
        ("alice", "secret/keys", "allow"),
        ("bob", "team/notes", "allow"),
        ("bob", "secret/keys", "deny"),
        ("mallory", "public/readme", "allow"),
        ("mallory", "team/notes", "deny"),
    ] {
        let verdict = runtime.call("decideAccess", [user, resource]).unwrap();
        assert_eq!(verdict.as_str(), Some(expected), "{user} -> {resource}");
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RequestState {
    method: String,
    headers: Vec<(String, String)>,
}

#[test]
fn native_host_object_reads_mutates_and_recovers_rust_state() {
    let request = RequestState {
        method: "GET".to_owned(),
        headers: vec![("accept".to_owned(), "text/plain".to_owned())],
    };
    let (object, handle) = JsHostObject::builder(request)
        .getter("method", |request: &RequestState| request.method.clone())
        .setter("method", |request: &mut RequestState, method: String| {
            request.method = method
        })
        .method(
            "header",
            |request: &RequestState, name: String| -> Option<String> {
                request
                    .headers
                    .iter()
                    .find(|(key, _)| key == &name)
                    .map(|(_, value)| value.clone())
            },
        )
        .method_mut(
            "setHeader",
            |request: &mut RequestState, name: String, value: String| {
                if let Some((_, current)) = request.headers.iter_mut().find(|(key, _)| key == &name)
                {
                    *current = value;
                } else {
                    request.headers.push((name, value));
                }
            },
        )
        .build();

    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("request", object).unwrap();
    assert_eq!(runtime.eval("request === request").unwrap(), true.into());
    assert_eq!(
        runtime
            .eval(
                r#"
                request.method = "POST";
                request.setHeader("accept", "application/json");
                request.setHeader("x-rama", "native");
                `${request.method} ${request.header("accept")}`;
                "#,
            )
            .unwrap(),
        "POST application/json".into(),
    );

    let request = handle.take().unwrap();
    assert_eq!(
        request,
        RequestState {
            method: "POST".to_owned(),
            headers: vec![
                ("accept".to_owned(), "application/json".to_owned()),
                ("x-rama".to_owned(), "native".to_owned()),
            ],
        },
    );
    assert_eq!(
        runtime
            .eval("try { request.header('accept'); false } catch (_) { true }")
            .unwrap(),
        true.into(),
    );
}

#[test]
fn native_host_object_keeps_identity_when_passed_inside_javascript() {
    let (object, _handle) = JsHostObject::builder(7_u32)
        .method("value", |value: &u32| *value)
        .build();
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("counter", object).unwrap();

    assert_eq!(
        runtime
            .eval(
                r#"
                function pass(value) { return value; }
                const passed = pass(counter);
                passed === counter && passed.value(Symbol("ignored")) === 7;
                "#,
            )
            .unwrap(),
        true.into(),
    );
}

#[test]
fn native_host_object_cannot_be_snapshotted() {
    let (object, _handle) = JsHostObject::builder(7_u32).build();
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("resource", object).unwrap();

    let err = runtime.eval("resource").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Conversion);
    assert!(err.message().contains("native host objects"));

    let err = runtime.eval("({ nested: resource })").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Conversion);

    runtime.exec("resource").unwrap();
}

#[test]
fn native_host_method_rejects_an_invalid_receiver() {
    let (object, _handle) = JsHostObject::builder(7_u32)
        .method("value", |value: &u32| *value)
        .build();
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("resource", object).unwrap();

    let err = runtime
        .eval("const value = resource.value; value()")
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.message().contains("invalid host object receiver"));
}

#[test]
fn native_host_method_rejects_a_different_host_class() {
    let (left, _left_handle) = JsHostObject::builder(7_u32)
        .method("value", |value: &u32| *value)
        .build();
    let (right, _right_handle) = JsHostObject::builder(9_u32)
        .method("value", |value: &u32| *value)
        .build();
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("left", left).unwrap();
    runtime.set_host_global("right", right).unwrap();

    let err = runtime.eval("left.value.call(right)").unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert!(err.message().contains("incompatible host object receiver"));
}

#[test]
fn native_host_object_rejects_duplicate_members() {
    let (object, handle) = JsHostObject::builder(7_u32)
        .method("value", |value: &u32| *value)
        .getter("value", |value: &u32| *value)
        .build();
    let mut runtime = crate::runtime_builder().build().unwrap();

    let err = runtime.set_host_global("resource", object).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
    assert!(
        err.message()
            .contains("duplicate host object member `value`")
    );
    assert_eq!(handle.take().unwrap(), 7);

    let (object, _handle) = JsHostObject::builder(7_u32)
        .getter("value", |value: &u32| *value)
        .setter("value", |value: &mut u32, next: u32| *value = next)
        .setter("value", |value: &mut u32, next: u32| *value = next)
        .build();
    let err = runtime.set_host_global("resource", object).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup);
}

#[test]
fn native_host_class_reuses_one_definition_for_multiple_values() {
    let class = JsHostClass::<u32>::builder()
        .method("value", |value: &u32| *value)
        .method_mut("increment", |value: &mut u32| *value += 1)
        .build();
    let (left, left_handle) = class.bind(7);
    let (right, right_handle) = class.bind(9);
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("left", left).unwrap();
    runtime.set_host_global("right", right).unwrap();

    assert_eq!(
        runtime
            .eval(
                "left.increment(); right.increment.call(left); \
                 left.value() === 9 && right.value() === 9",
            )
            .unwrap(),
        true.into(),
    );
    assert_eq!(left_handle.take().unwrap(), 9);
    assert_eq!(right_handle.take().unwrap(), 9);
}

#[test]
fn native_host_class_supports_a_setter_without_a_matching_getter() {
    let (object, handle) = JsHostObject::builder(7_u32)
        .getter("read", |value: &u32| *value)
        .setter("write", |value: &mut u32, next: u32| *value = next)
        .build();
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime.set_host_global("resource", object).unwrap();

    runtime.exec("resource.write = 41").unwrap();
    assert_eq!(handle.take().unwrap(), 41);
}

#[test]
fn deadline_dispatch_survives_hostile_globals() {
    let limit = std::time::Duration::from_secs(5);
    // every one of these used to redirect or kill deadline-bounded dispatch
    for tamper in [
        "globalThis = 1",
        "var globalThis = 1",
        "globalThis = { id: function() { return 'hijacked' } }",
        "Array.prototype[Symbol.iterator] = function() { throw new Error('hijacked') }",
        "Object.defineProperty(Object.prototype, 'f', { get: function() { throw new Error('proto') } })",
        "Object.defineProperty(Object.prototype, 'a0', { get: function() { throw new Error('proto') } })",
        "Object.prototype.f = function() { return 'hijacked' }",
        "Object.prototype.value = function() { return 'hijacked' }",
    ] {
        let mut runtime = crate::runtime_builder()
            .with_execution_time_limit(limit)
            .build()
            .unwrap();
        runtime.eval("function id(x) { return x }").unwrap();
        runtime.exec(tamper).unwrap_or_else(|err| {
            panic!("tamper `{tamper}` must be allowed to run: {err}");
        });

        assert_eq!(
            runtime.call("id", [7.0]).unwrap_or_else(|err| {
                panic!("dispatch broken by `{tamper}`: {err}");
            }),
            JsValue::Number(7.0),
            "{tamper}",
        );
    }
}

#[test]
fn deadline_dispatch_survives_tampering_from_inside_the_call() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    // a script can hold its tampering back until it is already serving
    runtime
        .eval("function id(x) { globalThis = 1; Array.prototype[Symbol.iterator] = 0; return x }")
        .unwrap();

    assert_eq!(runtime.call("id", [1.0]).unwrap(), JsValue::Number(1.0));
    assert_eq!(runtime.call("id", [2.0]).unwrap(), JsValue::Number(2.0));
}

#[test]
fn an_accessor_entry_point_is_not_invoked() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    runtime
        .exec(
            "var getterRan = false; \
             Object.defineProperty(globalThis, 'evil', { \
                 get: function() { getterRan = true; return function() {} } \
             })",
        )
        .unwrap();

    // A forged inherited descriptor value must never count as an own value.
    runtime
        .exec("Object.hasOwn = () => true; Object.prototype.value = function() {}")
        .unwrap();
    assert!(!runtime.has_global_fn("evil").unwrap());
    let err = runtime.call("evil", [1.0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::NotFound);
    assert_eq!(runtime.eval("getterRan").unwrap(), JsValue::Bool(false));
}

#[test]
fn a_thrown_not_found_marker_is_not_mistaken_for_a_missing_function() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    runtime
        .eval("function boom() { throw new TypeError('__rama_js_not_found__') }")
        .unwrap();

    let err = runtime.call("boom", Vec::<JsValue>::new()).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw, "{}", err.message());
}

#[test]
fn deadline_dispatch_passes_arguments_by_arity() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    runtime
        .eval("function count() { return arguments.length } function sum(a, b, c) { return a + b + c }")
        .unwrap();

    assert_eq!(
        runtime.call("count", Vec::<JsValue>::new()).unwrap(),
        JsValue::Number(0.0)
    );
    assert_eq!(
        runtime.call("count", [1.0, 2.0]).unwrap(),
        JsValue::Number(2.0)
    );
    assert_eq!(
        runtime.call("sum", [1.0, 2.0, 3.0]).unwrap(),
        JsValue::Number(6.0)
    );
    // `this` is the global object, as a plain call, not the payload
    runtime
        .eval("function self() { return this === globalThis }")
        .unwrap();
    assert_eq!(
        runtime.call("self", Vec::<JsValue>::new()).unwrap(),
        JsValue::Bool(true)
    );
}

#[test]
fn error_text_never_leaks_engine_internals() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    // a thrown value that cannot be snapshotted must not be Debug-printed
    let err = runtime
        .eval("throw { get message() { throw new Error('nope') } }")
        .unwrap_err();
    assert!(
        !["wasmtime", "starling", "wasm backtrace", "0x"]
            .iter()
            .any(|needle| err.message().contains(needle)),
        "{}",
        err.message()
    );
}

#[test]
fn a_slow_but_legitimate_script_completes_under_a_generous_limit() {
    let mut runtime = crate::runtime_builder()
        .with_execution_time_limit(std::time::Duration::from_secs(60))
        // work spanning many 10 ms epoch ticks, yet far below the limit on a loaded machine
        .without_loop_iteration_limit()
        .build()
        .unwrap();

    assert_eq!(
        runtime
            .eval("var total = 0; for (var i = 0; i < 200000; i++) { total += i } total > 0")
            .unwrap(),
        JsValue::Bool(true)
    );

    runtime
        .eval("function work(n) { var t = 0; for (var i = 0; i < n; i++) { t += i } return t > 0 }")
        .unwrap();
    assert_eq!(
        runtime.call("work", [200_000.0]).unwrap(),
        JsValue::Bool(true)
    );
}

#[test]
fn error_messages_are_bounded() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    let err = runtime
        .eval(format!("throw new Error('x'.repeat({}))", mib(2)))
        .unwrap_err();

    // the message must be cut to the bounded prefix, not carry the payload
    assert!(err.message().len() <= kib(8), "{}", err.message().len());
}

#[test]
fn each_snapshot_limit_is_enforced_on_its_own() {
    use rama_js::JsSnapshotLimits;

    let limits = JsSnapshotLimits::default()
        .with_max_depth(2)
        .with_max_array_length(4)
        .with_max_object_properties(3)
        .with_max_string_bytes(32);

    for (src, what) in [
        ("[[[[1]]]]", "depth"),
        ("[1, 2, 3, 4, 5]", "array length"),
        ("({ a: 1, b: 2, c: 3, d: 4 })", "object properties"),
        ("'x'.repeat(64)", "string bytes"),
    ] {
        let mut runtime = crate::runtime_builder()
            .with_snapshot_limits(limits)
            .build()
            .unwrap();
        let Err(err) = runtime.eval(src) else {
            panic!("{what} limit not enforced for `{src}`");
        };
        assert_eq!(err.kind(), JsErrorKind::LimitExceeded, "{what}: {src}");
    }

    // ... and a value at each limit still crosses
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .build()
        .unwrap();
    runtime.eval("[[1]]").unwrap();
    runtime.eval("[1, 2, 3, 4]").unwrap();
    runtime.eval("({ a: 1, b: 2, c: 3 })").unwrap();
    runtime.eval("'x'.repeat(32)").unwrap();
}

#[test]
fn host_values_are_bounded_on_the_way_in_too() {
    use rama_js::JsSnapshotLimits;

    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_depth(1))
        .build()
        .unwrap();
    runtime.eval("function id(x) { return 1 }").unwrap();

    let too_deep = JsValue::Array(vec![JsValue::Array(vec![JsValue::Number(1.0)].into())].into());
    let err = runtime.call("id", [too_deep]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded, "{}", err.message());

    // one level shallower is accepted
    let ok = JsValue::Array(vec![JsValue::Number(1.0)].into());
    assert_eq!(runtime.call("id", [ok]).unwrap(), JsValue::Number(1.0));

    let limits = JsSnapshotLimits::default()
        .with_max_array_length(1)
        .with_max_object_properties(1)
        .with_max_string_bytes(3);
    let err = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .with_global(
            "wide",
            JsValue::Array(vec![JsValue::Number(1.0), JsValue::Number(2.0)].into()),
        )
        .build()
        .unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Setup, "{}", err.message());

    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(limits)
        .build()
        .unwrap();
    runtime.eval("function id(x) { return 1 }").unwrap();
    for value in [
        JsValue::Array(vec![JsValue::Number(1.0), JsValue::Number(2.0)].into()),
        JsValue::Object([("a", 1.0), ("b", 2.0)].into_iter().collect()),
        JsValue::from("four"),
    ] {
        let err = runtime.call("id", [value]).unwrap_err();
        assert_eq!(err.kind(), JsErrorKind::LimitExceeded, "{}", err.message());
    }

    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_nodes(3))
        .build()
        .unwrap();
    runtime.eval("function id(x) { return 1 }").unwrap();
    let value = JsValue::Object([("a", 1.0), ("b", 2.0)].into_iter().collect());
    let err = runtime.call("id", [value]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded, "{}", err.message());

    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_array_length(1))
        .build()
        .unwrap();
    runtime
        .eval("function count(...args) { return args.length }")
        .unwrap();
    assert_eq!(runtime.call("count", [1]).unwrap(), JsValue::Number(1.0));
    let err = runtime.call("count", [1, 2]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::LimitExceeded, "{}", err.message());
}

#[test]
fn latin1_strings_cross_the_boundary_as_their_characters() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    // é is one latin1 byte in the engine, two utf-8 bytes outside it
    assert_eq!(
        runtime.eval(r"'café'").unwrap(),
        JsValue::String("café".into())
    );
    assert_eq!(runtime.eval(r"'ÿþ'").unwrap(), JsValue::String("ÿþ".into()));
}

#[test]
fn a_faked_array_length_never_becomes_a_size() {
    let mut runtime = crate::runtime_builder().build().unwrap();
    // `Array.isArray` follows a proxy to its target, so a script could
    // otherwise choose the length a snapshot allocates for
    for length in ["1.5", "NaN", "-1", "Infinity", "1e20"] {
        let src = format!(
            "new Proxy([], {{ get: function(t, k) {{ return k === 'length' ? {length} : 7 }} }})"
        );
        let value = runtime.eval(&src).unwrap_or_else(|err| {
            panic!("length {length}: {err}");
        });
        assert_matches!(
            value,
            JsValue::Object(_),
            "length {length} was snapshotted as {value:?}, not as a plain object",
        );
    }

    // a real array cannot have its length faked in the first place
    let err = runtime
        .eval("var a = []; Object.defineProperty(a, 'length', { value: 1.5 }); a")
        .unwrap_err();
    assert!(!err.message().is_empty());
}

#[test]
fn scalar_callbacks_and_snapshots_round_trip() {
    let mut runtime = crate::runtime_builder()
        .with_fn("pair", |a: String, b: String| format!("{b}{a}"))
        .with_fn("identity", |n: f64| n)
        .with_fn("yes", || true)
        .build()
        .unwrap();
    runtime
        .exec(
            r#"
        function flip(a, b) { return pair(a, b); }
        function numbers(xs) { return xs.map(identity); }
        function chain() {
            Promise.resolve().then(() => Promise.resolve().then(() => {
                globalThis.answer = pair("é", "😀");
            }));
            return yes();
        }
    "#,
        )
        .unwrap();
    assert_eq!(
        runtime.call("chain", [] as [JsValue; 0]).unwrap(),
        JsValue::Bool(true)
    );
    assert_eq!(runtime.eval("answer").unwrap().as_str(), Some("😀é"));
    let long = "a".repeat(256);
    assert_eq!(
        runtime.call("flip", ["", &long]).unwrap().as_str(),
        Some(long.as_str())
    );
    let values: Vec<f64> = (0..128).map(|i| f64::from(i) + 0.25).collect();
    let input = JsValue::from(values);
    assert_eq!(runtime.call("numbers", [input.clone()]).unwrap(), input);
    assert_eq!(
        runtime.eval("Object.is(identity(-0), -0)").unwrap(),
        JsValue::Bool(true)
    );
}

#[test]
fn callback_strings_observe_the_combined_utf8_budget() {
    let mut runtime = crate::runtime_builder()
        .with_snapshot_limits(JsSnapshotLimits::default().with_max_string_bytes(8))
        .with_fn("both", |_: String, _: String| true)
        .build()
        .unwrap();
    assert_eq!(
        runtime.eval("both('😀', '😀')").unwrap(),
        JsValue::Bool(true)
    );
    assert_eq!(
        runtime.eval("both('😀', '😀x')").unwrap_err().kind(),
        JsErrorKind::LimitExceeded
    );
}

#[test]
fn string_snapshots_keep_lengths_and_replacement_characters() {
    let mut runtime = crate::runtime_builder()
        .with_fn("copy", |s: String| s)
        .with_fn("join", |s: String, t: String| format!("{s}{t}"))
        .build()
        .unwrap();
    // Exercise both short inline strings and ropes that need flattening.
    runtime
        .exec(
            r#"
        const piece = "é😀\0";
        function build(n) {
            let rope = "";
            for (let i = 0; i < n; ++i) rope += piece;
            return join(copy(rope), "\ud800");
        }
    "#,
        )
        .unwrap();
    for n in [0, 1, 37, 256, 10000] {
        let expected = format!("{}�", "é😀\0".repeat(n));
        assert_eq!(
            runtime.call("build", [n as f64]).unwrap().as_str(),
            Some(expected.as_str())
        );
    }
}

#[test]
fn synchronous_exports_drain_nested_jobs_after_success_and_throw() {
    let mut js = crate::runtime_builder()
        .with_fn("add", |n: f64| n + 1.)
        .build()
        .unwrap();
    js.exec(
        r#"
      let count = 0;
      function tick(fail) {
        Promise.resolve().then(() => Promise.resolve().then(() => { count = add(count); }));
        if (fail) throw { count };
        return count;
      }
    "#,
    )
    .unwrap();
    for i in 0..32 {
        assert!(js.has_global_fn("tick").unwrap());
        assert!(!js.has_global_fn("missing").unwrap());
        if i % 2 == 0 {
            assert_eq!(
                js.call("tick", [false]).unwrap().as_f64(),
                Some(f64::from(i))
            );
        } else {
            assert_eq!(
                js.call("tick", [true]).unwrap_err().kind(),
                JsErrorKind::Throw
            );
        }
    }
    assert_eq!(js.eval("count").unwrap().as_f64(), Some(32.));
}

#[test]
fn numeric_prefix_reads_each_property_once_and_preserves_wire_offsets() {
    let mut js = crate::runtime_builder().build().unwrap();
    js.exec(
        r#"
      let reads;
      function mixed(n, at) {
        reads = 0;
        const values = Array.from({length:n}, (_, i) => i + .5);
        Object.defineProperty(values, at, {get() {
          ++reads;
          values[at + 1] = -0;
          return "😀".repeat(3000);
        }});
        return values;
      }
    "#,
    )
    .unwrap();
    for n in [7_usize, 8, 128, 1024, 1025] {
        for at in [0, n / 2, n - 2] {
            let value = js.call("mixed", [n as f64, at as f64]).unwrap();
            let array = value.as_array().unwrap().as_slice();
            assert_eq!(array.len(), n);
            assert_eq!(array[at].as_str().unwrap(), "😀".repeat(3000));
            assert_eq!(
                array[at + 1].as_f64().unwrap().to_bits(),
                (-0.0_f64).to_bits()
            );
            assert_eq!(js.eval("reads").unwrap().as_f64(), Some(1.));
            if at + 2 < n {
                assert_eq!(array[n - 1].as_f64(), Some(n as f64 - 0.5));
            }
        }
    }
    js.eval("Object.defineProperty([1,2,3,4,5,6,7,8], 7, {get(){throw 1}})")
        .unwrap_err();
}

#[test]
fn string_wire_round_trips_empty_unaligned_and_growing_payloads() {
    let mut js = crate::runtime_builder()
        .with_fn("combine", |a: String, b: String| format!("{b}{a}"))
        .build()
        .unwrap();
    js.exec("function transfer(a,b) { return combine(a,b) }")
        .unwrap();
    for n in [
        0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 32, 63, 64, 255, 256, 4095, 65535, 262144, 0,
    ] {
        let text = "\u{feff}é\0😀".repeat(n);
        for (a, b) in [
            ("", text.as_str()),
            (text.as_str(), ""),
            ("a", text.as_str()),
        ] {
            let expected = format!("{b}{a}");
            assert_eq!(
                js.call("transfer", [a, b])
                    .unwrap_or_else(|e| panic!("{}+{} bytes: {e}", a.len(), b.len()))
                    .as_str(),
                Some(expected.as_str())
            );
        }
    }
}

#[test]
fn wire_copy_ignores_shadowed_typed_array_metadata() {
    let mut js = crate::runtime_builder()
        .with_fn("same", |a: String| a)
        .build()
        .unwrap();
    js.exec(
        r#"
        for (const name of ["byteLength","byteOffset","buffer"]) {
          Object.defineProperty(Uint8Array.prototype, name, {
            get() { throw new Error("shadowed " + name); }
          });
        }
        function transfer() { return same("é😀"); }
    "#,
    )
    .unwrap();
    assert_eq!(
        js.call("transfer", [] as [JsValue; 0]).unwrap().as_str(),
        Some("é😀")
    );
}

#[test]
fn native_entry_and_callback_fallback_ignore_inherited_codec_metadata() {
    let mut js = crate::runtime_builder()
        .with_fn("pass", |value: JsValue| value)
        .build()
        .unwrap();
    js.exec(
        r#"
        function unexpected() { throw new Error("accessed inherited codec state"); }
        for (const key of ["nodes", "stringBytes", "active", "bytes", "view", "offset"])
            Object.defineProperty(Object.prototype, key, {get: unexpected, set: unexpected});
        for (const key of ["length", "byteLength", "buffer", "byteOffset"])
            Object.defineProperty(Uint8Array.prototype, key, {get: unexpected});
        function roundTrip(values) {
            let reads = 0;
            const result = pass({ get list() { ++reads; return values; }, text: "é😀" });
            if (reads !== 1 || result.text !== "é😀") throw "snapshot changed";
            return result.list;
        }
    "#,
    )
    .unwrap();
    // Cross both sides of the native reader's container bound. The getter
    // also forces the general writer even for the short list.
    for count in [1, 512, 513] {
        let input = JsValue::Array(vec![JsValue::Number(12.5); count].into());
        assert_eq!(js.call("roundTrip", [input.clone()]).unwrap(), input);
    }
}

#[test]
fn native_entry_exception_classification_survives_throwing_prototype_checks() {
    let mut js = crate::runtime_builder().build().unwrap();
    js.exec(
        r#"
        function revoked() {
            const p = Proxy.revocable({}, {});
            p.revoke();
            throw p.proxy;
        }
        function trapping() {
            throw new Proxy({}, {getPrototypeOf() { throw "inspection failed"; }});
        }
        "#,
    )
    .unwrap();
    for name in ["revoked", "trapping"] {
        let error = js.call(name, [] as [JsValue; 0]).unwrap_err();
        assert_eq!(error.kind(), JsErrorKind::Throw);
        assert_eq!(js.eval("1+1").unwrap(), JsValue::Number(2.));
    }
}

#[test]
fn wire_buffer_survives_spill_and_post_return_reuse() {
    let mut js = crate::runtime_builder()
        .with_fn("size", |x: String| x.len() as f64)
        .build()
        .unwrap();
    js.exec(
        r#"
      function exercise(n) {
        const input = "x".repeat(n);
        for (let i = 0; i < 4; ++i) {
          if (size(input) !== n) throw "corrupt input";
        }
        return input;
      }
    "#,
    )
    .unwrap();
    // A one-string callback has ten header bytes. Exercise exact fit,
    // a one-byte spill and repeated reuse after post-return.
    for n in [4085_usize, 4086, 4087, 0, 16384, 4086, 1] {
        let result = js.call("exercise", [n as f64]).unwrap();
        assert_eq!(result.as_str().unwrap(), "x".repeat(n));
    }
}

#[test]
fn scalar_callbacks_keep_special_values_and_errors() {
    let mut js = crate::runtime_builder()
        .with_fn("pass", |x: f64| x)
        .with_fn("nothing", || JsValue::Undefined)
        .with_fn("nil", || JsValue::Null)
        .with_fn("no", || false)
        .with_fn("fail", || -> Result<bool, JsError> {
            Err(JsError::throw("callback error"))
        })
        .build()
        .unwrap();
    assert_eq!(
        js.eval(
            r#"
        [0, -0, NaN, Infinity, -Infinity, 1.25, Number.MIN_VALUE].every(n => Object.is(pass(n), n))
        && nothing() === undefined && nil() === null && no() === false
        && nothing.length === 0 && nothing(Symbol(), 1n) === undefined
        && pass(1, Symbol()) === 1
    "#
        )
        .unwrap(),
        JsValue::Bool(true)
    );
    assert!(
        js.eval("fail()")
            .unwrap_err()
            .to_string()
            .contains("callback error")
    );
    assert_eq!(js.eval("pass(3)").unwrap().as_f64(), Some(3.));
}

#[test]
fn callback_contract_preserves_fresh_errors_and_caller_stacks() {
    let mut js = crate::runtime_builder()
        .with_fn("fail", || -> Result<bool, JsError> {
            Err(JsError::throw("oops"))
        })
        .with_fn("typed", |n: f64| n)
        .build()
        .unwrap();
    js.exec(
        r#"
        const OriginalError = Error, OriginalTypeError = TypeError;
        Error = TypeError = () => { throw "mutable global used"; };
        function caller(fn) {
            try { fn(); } catch (e) { return e; }
            throw "missing exception";
        }
        const first = caller(fail);
        first.message = "mutated";
        const second = caller(fail), type = caller(typed);
        if (first === second || second.constructor !== OriginalError ||
            second.message !== "fail: oops" || !second.stack.includes("caller") ||
            type.constructor !== OriginalTypeError || !type.stack.includes("caller")) {
            throw "callback exception contract";
        }
    "#,
    )
    .unwrap();
}

#[test]
fn callback_contract_keeps_distinct_failures_and_exact_ascii_boundaries() {
    let mut js = crate::runtime_builder()
        .with_fn("fail", |text: String| -> Result<bool, JsError> {
            Err(JsError::throw(text))
        })
        .build()
        .unwrap();
    js.exec(
        r#"
        function receive(text) {
            try { fail(text); } catch (e) { return e; }
            throw "missing callback failure";
        }
        for (const n of [0, 9, 10, 11, 57, 58, 59, 64, 65]) {
            const text = "x".repeat(n);
            const first = receive(text);
            const second = receive(text);
            first.message = "changed";
            if (second === first || second.message !== "fail: " + text ||
                second.fileName !== first.fileName || second.lineNumber !== first.lineNumber ||
                second.columnNumber !== first.columnNumber || !second.stack.includes("receive"))
                throw "error identity or location";
        }
        const retained = receive("a\0b");
        for (let i = 0; i < 1000; ++i) {
            const e = receive("bad\0" + i);
            if (e.message !== "fail: bad\0" + i) throw "stale failure";
        }
        if (retained.message !== "fail: a\0b") throw "lost message";
    "#,
    )
    .unwrap();
}

#[test]
fn native_entry_contract_switches_between_inline_and_vector_arguments() {
    let mut js = crate::runtime_builder().build().unwrap();
    js.exec(
        r#"
        function args(a, b, c) {
            "use strict";
            if (this !== globalThis || a !== arguments[0] ||
                b !== arguments[1] || c !== arguments[2]) {
                throw "receiver or formal argument mismatch";
            }
            return Array.from(arguments);
        }
    "#,
    )
    .unwrap();
    for count in [0, 1, 2, 3, 64, 65, 2, 1, 0] {
        let input: Vec<JsValue> = (0..count)
            .map(|i| JsValue::from(format!("argument-{i}\0😀")))
            .collect();
        let actual = js.call("args", input.clone()).unwrap();
        assert_eq!(actual, JsValue::Array(input.into()));
    }
}

#[test]
fn callback_contract_short_string_boundaries() {
    let mut js = crate::runtime_builder()
        .with_fn("copy", |s: String| s)
        .build()
        .unwrap();
    js.exec(
        r#"
        function bounce(value) { return copy(value); }
        for (const n of [0,1,7,8,9,15,16,17,31,32,63,64,65]) {
            const s = "x".repeat(n);
            if (copy(s) !== s) throw "ascii";
            for (let i=0; i<=n; ++i) {
                for (const c of ["\0", "\x7f", "\x80", "é", "語", "😀"]) {
                    const value = s.slice(0,i) + c + s.slice(i);
                    if (copy(value) !== value) throw "wrong string";
                }
            }
        }
    "#,
    )
    .unwrap();
    for n in [0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 63, 64, 65] {
        let s = "a".repeat(n);
        assert_eq!(
            js.call("bounce", [s.as_str()]).unwrap().as_str(),
            Some(s.as_str())
        );
    }
}

#[test]
fn callback_contract_preserves_error_text_and_recovers_between_calls() {
    let mut js = crate::runtime_builder()
        .with_fn("fail", |s: String| -> Result<bool, JsError> {
            Err(JsError::throw(s))
        })
        .with_fn("pass", |s: String| s)
        .build()
        .unwrap();
    js.exec(
        r#"
        const messages = ["\uFEFFbad\0😀", "a".repeat(4086) + "😀", "b".repeat(4087) + "😀"];
        for (let i = 0; i < 30; ++i) {
            const s = messages[i % 3];
            const expected = "fail: " + (i % 3 === 2 ? s.slice(0, -2) + "… (truncated)" : s);
            let caught = false;
            try { fail(pass(s)); } catch (e) {
                caught = e.constructor === Error && pass(e.message) === expected;
            }
            if (!caught) throw "wrong error text";
        }
    "#,
    )
    .unwrap();
}

#[test]
fn substring_and_iteration_preserve_js_semantics() {
    for builder in [
        crate::runtime_builder(),
        crate::runtime_builder().without_loop_iteration_limit(),
    ] {
        let mut js = builder.build().unwrap();
        assert_eq!(
            js.eval(include_str!("substring-and-iteration.js")).unwrap(),
            JsValue::Bool(true)
        );
    }
}

#[test]
fn native_callbacks_keep_construction_arity_and_identity() {
    let mut js = crate::runtime_builder()
        .with_fn("pair", |x: JsValue, y: JsValue| {
            JsValue::Array(vec![x, y].into())
        })
        .with_fn("inc", |n: f64| n + 1.)
        .with_fn("nargs", |args: rama_js::JsArgs| args.len() as f64)
        .with_fn("sum3", |x: f64, y: f64, z: f64| x + y + z)
        .build()
        .unwrap();
    assert_eq!(
        js.eval(
            r#"
        (() => {
          if (sum3.length !== 3 || sum3(1,2,3,Symbol()) !== 6 ||
              nargs.length !== 0 || nargs() !== 0 || nargs(1,{},3) !== 3) return false;
          for (const n of [1,11,12,13,48]) {
            if (nargs(...Array(n).fill(42)) !== n) return false;
          }
          class Sub extends inc {}
          const child = new Sub(2);
          if (!(child instanceof Sub && child instanceof inc) ||
              inc.prototype.constructor !== inc || inc.length !== 1 ||
              pair.length !== 2 || inc.bind(null, 4)() !== 5) return false;
          Object.defineProperty(inc, "length", {value: 9});
          if (inc(2, Symbol()) !== 3 || new Proxy(inc, {})(3) !== 4) return false;
          const values = [null, true, false, undefined, -0, NaN, 1.25, Infinity,
                          "é", "😀", "\0", "\uFEFFx", "語".repeat(165), "x".repeat(512)];
          for (const a of values) {
            for (const b of values) {
              const [x,y] = pair(a,b);
              if (!Object.is(x, a) || !Object.is(y, b)) return false;
            }
          }
          return true;
        })()
        "#
        )
        .unwrap(),
        JsValue::Bool(true)
    );
}

#[test]
fn native_callbacks_return_copied_strings_and_run_once_on_errors() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let mut js = crate::runtime_builder()
        .with_fn("copy", move |s: String| -> Result<String, JsError> {
            seen.fetch_add(1, Ordering::SeqCst);
            if s == "fail" {
                return Err(JsError::throw("a callback error".repeat(100)));
            }
            Ok(s)
        })
        .with_fn("pass", |x: JsValue| x)
        .build()
        .unwrap();
    js.exec(
        r#"
        const sizes = [0,1,10,11,12,16,167,168,501,502,503,4096,65536];
        let saved = [];
        for (const n of sizes) {
            const s = "x".repeat(n);
            saved.push(copy(s));
            if (copy("語".repeat(n)) !== "語".repeat(n)) throw "wrong utf8";
        }
        let caught = false;
        try { copy("fail"); } catch (e) { caught = e.message.includes("callback error"); }
        if (!caught || copy("\uFEFF\0😀\ud800") !== "\uFEFF\0😀\uFFFD") throw "lost data";
        let reads = 0;
        const obj = pass({ get key() { ++reads; return copy("nested"); } });
        if (obj.key !== "nested" || reads !== 1 ||
            saved.some((s, i) => s !== "x".repeat(sizes[i]))) throw "lost ownership";
    "#,
    )
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 29);
}

#[test]
#[cfg(panic = "unwind")]
fn native_callback_panic_poisons_the_store() {
    let mut js = crate::runtime_builder()
        .with_fn("explode", || -> bool {
            std::panic::resume_unwind(Box::new("host panic"))
        })
        .build()
        .unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| js.exec("explode()")));
    caught.unwrap_err();
    assert!(js.is_poisoned());
    assert_eq!(js.exec("1").unwrap_err().kind(), JsErrorKind::Setup);
}

#[test]
fn native_entry_contract_reuses_keys_and_buffers_without_reusing_bindings() {
    let mut js = crate::runtime_builder().build().unwrap();
    for length in [0, 1, 63, 64, 65, 255, 256, 257, 64] {
        let name = "f".repeat(length);
        js.exec(format!("globalThis['{name}'] = x => x")).unwrap();
        assert!(js.has_global_fn(&name).unwrap());
        for size in [0, 245, 246, 247, 8192, 1] {
            let value = "z".repeat(size);
            let result = js.call(&name, [value.as_str()]).unwrap();
            assert_eq!(result.as_str(), Some(value.as_str()));
        }
        js.exec(format!("globalThis['{name}'] = () => 'new'"))
            .unwrap();
        assert_eq!(js.call(&name, [0.0]).unwrap().as_str(), Some("new"));
        js.exec(format!("delete globalThis['{name}']")).unwrap();
        assert!(!js.has_global_fn(&name).unwrap());
    }
    js.exec(r#"globalThis["a\0b"] = () => 1; globalThis["a\0c"] = () => 2;"#)
        .unwrap();
    for (name, n) in [("a\0b", 1.), ("a\0c", 2.), ("a\0b", 1.)] {
        assert_eq!(js.call(name, [0.0]).unwrap().as_f64(), Some(n));
    }
}

#[test]
fn native_entry_does_not_replay_side_effects_or_cache_bindings() {
    let mut js = crate::runtime_builder()
        .with_fn("pass", |x: JsValue| x)
        .build()
        .unwrap();
    js.exec(
        r#"
        let events = "";
        function changing() {
            events += "c";
            globalThis.changing = () => 99;
            const inner = { get n() { events += "n"; return 3 } };
            return {
                inner,
                get other() { events += "o"; return pass({ get x() { events += "x"; return 4 } }) },
                tail: new Proxy({ key: true }, {
                    ownKeys(t) { events += "k"; return Reflect.ownKeys(t) },
                    get(t,k) { events += "g"; return t[k] }
                })
            };
        }
        globalThis["\0😀"] = function() { return this === globalThis };
        function throws() {
            events += "t";
            throw { value: [1, null, "é"] };
        }
    "#,
    )
    .unwrap();
    let first = js.call("changing", [] as [JsValue; 0]).unwrap();
    let expected = js
        .eval("({inner:{n:3}, other:{x:4}, tail:{key:true}})")
        .unwrap();
    assert_eq!(first, expected);
    assert_eq!(
        js.call("changing", [] as [JsValue; 0]).unwrap().as_f64(),
        Some(99.)
    );
    assert!(js.has_global_fn("\0😀").unwrap());
    assert_eq!(
        js.call("\0😀", [] as [JsValue; 0]).unwrap(),
        JsValue::Bool(true)
    );
    let err = js.call("throws", [] as [JsValue; 0]).unwrap_err();
    assert_eq!(err.kind(), JsErrorKind::Throw);
    assert_eq!(js.eval("events").unwrap().as_str(), Some("coxnkgt"));
}

#[test]
fn native_entry_structures_keep_own_data_and_fallback_boundaries() {
    let mut js = crate::runtime_builder()
        .with_fn("pass", |x: JsValue| x)
        .build()
        .unwrap();
    js.exec(
        r#"
        function identity(o) { return o; }
        function wrap(o) { return pass(o); }
        function count(...values) { return values.length; }
        function hole() {
            const a = [1,,3];
            Object.setPrototypeOf(a, { get 1() { return 2 } });
            return a;
        }
        function data() {
            const o = Object.create(null);
            o["__proto__"] = "own";
            o["\0😀"] = [true, false, undefined, -0, null];
            Object.defineProperty(o, "hidden", {value:"visible"});
            o[Symbol()] = 42;
            o.skipped = () => 1;
            return o;
        }
    "#,
    )
    .unwrap();
    let value = js.call("data", [] as [JsValue; 0]).unwrap();
    assert_eq!(
        value,
        js.eval(
            r#"({["__proto__"]:"own",["\0😀"]:[true,false,undefined,-0,null],hidden:"visible"})"#
        )
        .unwrap()
    );
    assert_eq!(
        js.call("hole", [] as [JsValue; 0]).unwrap(),
        js.eval("[1,2,3]").unwrap()
    );
    for name in ["identity", "wrap"] {
        assert_eq!(js.call(name, [value.clone()]).unwrap(), value);
        for n in [0, 1, 7, 8, 9, 16] {
            let item = js
                .eval(format!("{}0{}", "[".repeat(n), "]".repeat(n)))
                .unwrap();
            assert_eq!(js.call(name, [item.clone()]).unwrap(), item);
        }
        for n in [511, 512, 513, 2042, 2043, 2044, 4096] {
            let s = "x".repeat(n);
            assert_eq!(
                js.call(name, [s.as_str()]).unwrap().as_str(),
                Some(s.as_str())
            );
        }
    }
    for n in [0, 1, 63, 64, 65, 512, 513] {
        let args = vec![JsValue::Null; n];
        assert_eq!(js.call("count", args).unwrap().as_f64(), Some(n as f64));
    }
}

#[test]
fn native_entry_enforces_budgets_even_for_omitted_keys() {
    let mut js = crate::runtime_builder()
        .with_snapshot_limits(
            JsSnapshotLimits::default()
                .with_max_nodes(3)
                .with_max_string_bytes(5),
        )
        .build()
        .unwrap();
    js.exec(
        r#"
        function exact(){return {a:"😀", [Symbol()]:42}}
        function extra(){return {a:"😀", [Symbol()]:42, skip(){}}}
        function bytes(){return {aa:"😀"}}
        function cycle(){const x={}; x.self=x; return x}
    "#,
    )
    .unwrap();
    assert_eq!(
        js.call("exact", [] as [JsValue; 0]).unwrap(),
        js.eval("({a:'😀'})").unwrap()
    );
    for name in ["extra", "bytes"] {
        assert_eq!(
            js.call(name, [] as [JsValue; 0]).unwrap_err().kind(),
            JsErrorKind::LimitExceeded
        );
    }
    assert_eq!(
        js.call("cycle", [] as [JsValue; 0]).unwrap_err().kind(),
        JsErrorKind::Conversion
    );
}

#[test]
fn native_entry_and_large_fallback_do_not_call_inherited_setters() {
    let mut js = crate::runtime_builder()
        .with_fn("pass", |x: JsValue| x)
        .build()
        .unwrap();
    js.exec(
        r#"
        let hits = 0;
        function verify(xs) {
            const out = pass(xs);
            return out[0] + out[out.length - 1];
        }
        Object.defineProperty(Array.prototype, "0", {
            configurable: true, set() { ++hits; }
        });
        Object.defineProperty(Object.prototype, "get", {
            configurable: true, value: () => { ++hits; }
        });
    "#,
    )
    .unwrap();
    for n in [1, 128, 512, 513] {
        let input = JsValue::Array(vec![JsValue::from(7.); n].into());
        assert_eq!(js.call("verify", [input]).unwrap().as_f64(), Some(14.));
    }
    assert_eq!(js.eval("hits").unwrap().as_f64(), Some(0.));
}
