use rama_roto::Library;

#[test]
fn external_registration_and_reference() {
    let mut lib = Library::default();
    lib.module("arithmetic", "Demo", |m| {
        m.function("double(value)", "Returns <value> twice.", |v: u32| {
            v.saturating_mul(2)
        })
    })
    .unwrap();
    lib.function("broken(x)", "wrong arity", || true)
        .unwrap_err();
    let docs = lib.reference().render(None, true).unwrap();
    assert!(docs.contains("double</a>(value: u32) <span>-&gt;</span> u32"));
    assert!(docs.contains("&lt;value&gt;"));
    lib.reference().render(Some("missing"), false).unwrap_err();
    let mut program = rama_roto::include_roto!(lib, "bindings.roto").unwrap();
    assert!(program.function::<String, u32>("calculate").is_err());
    let f = program.function::<u32, u32>("calculate").unwrap();
    drop(program);
    assert_eq!(f(21), 42);
}

#[derive(Clone)]
struct Counter(u32);

rama_roto::types! {
    fn register_types {
        /// An application counter.
        type Counter = Counter;
    }
}

#[test]
fn macros_infer_signatures_and_link_registered_types() -> Result<(), rama_roto::RegistrationError> {
    use rama_roto::Object;

    let mut lib = Library::default();
    register_types(&mut lib)?;

    rama_roto::module!(lib, app, "Application", {
        /// Start a counter
        /// with the given value.
        fn counter(value: u32) -> Object<Counter> {
            Object::new(Counter(value))
        }

        /// Return the seventh value.
        fn seventh(_a: u32, _b: u32, _c: u32, _d: u32, _e: u32, _f: u32, last: u32) -> u32 {
            last
        }

        /// This function should be omitted.
        #[cfg(any())]
        fn disabled() {
            unreachable!()
        }
    })?;

    rama_roto::methods!(lib, Counter, {
        /// Add a list of counters.
        fn add(mut counter, others: Vec<Object<Counter>>) {
            for other in others {
                counter.make_mut().0 = counter.0.saturating_add(other.0);
            }
            counter
        }
    })?;

    let reference = lib.reference();
    assert!(reference.has_function("app", "seventh"));
    assert!(!reference.has_function("app", "disabled"));
    assert_eq!(
        reference.render(Some("app.counter"), false)?,
        "app.counter(value: u32) -> Counter\n  Start a counter with the given value.\n"
    );
    let html = reference.render(Some("Counter.add"), true)?;
    assert!(html.contains(r##"List[<a class="argument" href="#Counter">Counter</a>]"##));
    assert!(html.contains(r##"<a class="result" href="#Counter">Counter</a>"##));
    assert!(html.contains(r#"data-topic="Counter.add""#));

    let mut program = lib.compile(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/custom.roto"))?;
    let result = program.call::<Object<Counter>>("total")?;
    assert_eq!(result.0, 42);
    Ok(())
}

#[test]
fn download_preserves_filename_and_source_without_javascript() {
    let source = "// ラマ & <tag> %20 # +\r\n\r\nfn main() {}\n";
    let example = rama_roto::Example {
        name: "sample",
        category: "HTTP",
        title: "Test",
        summary: "Check a download.",
        source,
        bindings: &[],
    };
    let html = Library::default()
        .reference()
        .render_with_examples(Some("examples.sample"), true, &[example])
        .unwrap();
    let toolbar = html.split_once(r#"<div class="toolbar">"#).unwrap().1;
    let toolbar = toolbar.split_once("<pre>").unwrap().0;
    let data = toolbar
        .split_once(r#"download="sample.roto" href="data:text/plain;charset=utf-8,"#)
        .unwrap()
        .1
        .split_once('"')
        .unwrap()
        .0;
    assert!(toolbar.contains("Copy code"));
    assert_eq!(
        percent_encoding::percent_decode_str(data).collect::<Vec<_>>(),
        source.as_bytes()
    );
}

#[test]
fn shared_modules_reject_duplicates_and_track_local_types() {
    let mut lib = Library::default();
    lib.module("app", "Application", |m| {
        register_types(m)?;
        m.function("count()", "Count", || 1u32)
    })
    .unwrap();
    assert!(lib.is_registered::<Counter>());
    let err = lib
        .module("app", "Application", |m| {
            m.function("count()", "Count again", || 2u32)
        })
        .unwrap_err();
    assert!(err.to_string().contains("app.count"));
    assert_eq!(lib.reference().modules().count(), 1);
}

#[test]
fn byte_counts_use_native_saturating_conversions() {
    let mut lib = Library::default();
    lib.register_octets().unwrap();
    lib.register_octets().unwrap();
    let mut program = lib
        .compile(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/octets.roto"))
        .unwrap();

    for (name, shift) in [("kib", 10), ("mib", 20), ("gib", 30)] {
        let bytes = program.function::<u64, u64>(name).unwrap();
        assert_eq!(bytes(0), 0);
        assert_eq!(bytes(5), 5 << shift);
        assert_eq!(bytes(u64::MAX), u64::MAX);
    }
}

#[test]
fn checking_uses_registered_signatures_without_executing_host_code() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/bindings.roto");
    Library::default().check(path).unwrap_err();
    let mut lib = Library::default();
    lib.module("arithmetic", "Demo", |m| {
        m.function("double(value)", "Double.", |_: u32| -> u32 {
            panic!("type checking must never call a host function")
        })
    })
    .unwrap();
    lib.check(path).unwrap();
}

#[test]
fn embedded_diagnostics_include_the_source_name() {
    let error = Library::default()
        .compile_str("embedded.roto", "fn main() { missing(); }")
        .err()
        .expect("unknown function");
    assert!(error.to_string().contains("embedded.roto"), "{error}");
    let hint = error.downcast_ref::<rama_roto::CompileError>().unwrap();
    let loc = hint.location.as_ref().unwrap_or_else(|| panic!("{error}"));
    assert_eq!(loc.file, "embedded.roto");
    assert_eq!(loc.line, 1);
    assert_eq!(loc.column, 13);
    assert_eq!(loc.declaration.as_deref(), Some("main"));
}

#[test]
fn compiler_hints_preserve_drive_letters_and_use_character_columns() {
    let error = Library::default()
        .compile_str(
            r"C:\scripts\a.roto",
            "fn foo() { }\nfn main() { \"é\"; missing(); }",
        )
        .err()
        .unwrap();
    let hint = error.downcast_ref::<rama_roto::CompileError>().unwrap();
    let loc = hint.location.as_ref().unwrap_or_else(|| panic!("{error}"));
    assert_eq!(loc.file, r"C:\scripts\a.roto");
    assert_eq!((loc.line, loc.column), (2, 18));
    assert_eq!(loc.declaration.as_deref(), Some("main"));
}

#[test]
fn embedded_binding_errors_have_source_locations() {
    let mut lib = Library::default();
    let errors = lib.diagnostics();
    lib.function("reject_input()", "Report an invalid input.", move || {
        errors.error_at("reject_input", "invalid value");
    })
    .unwrap();
    let mut program = lib
        .compile_str("embedded.roto", "fn main() {\n    reject_input();\n}")
        .unwrap();
    let error = program.run().unwrap_err().to_string();
    assert!(
        error.contains("embedded.roto:2:") && error.contains("invalid value"),
        "{error}"
    );
}
