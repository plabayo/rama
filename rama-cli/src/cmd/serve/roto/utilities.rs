//! Check CLI option coverage against the public Rama registry.

use super::{BoxError, LibraryBuilder};
use crate::cmd::serve::ServeSubcommand;
use clap::{FromArgMatches as _, Subcommand as _};
use std::fmt::Write as _;

fn schema() -> clap::Command {
    let mut cmd = ServeSubcommand::augment_subcommands(
        clap::Command::new("serve").disable_help_subcommand(true),
    );
    cmd.build();
    cmd
}

#[test]
fn every_serve_option_has_a_native_binding() -> Result<(), BoxError> {
    let host = LibraryBuilder::default().build()?;
    let mut source = String::from("fn main() {\n");
    let mut expected = Vec::new();
    let cmd = schema();
    for group in cmd.get_subcommands() {
        let leaves = if group.has_subcommands() {
            group.get_subcommands().collect()
        } else {
            vec![group]
        };
        for leaf in leaves {
            let mut argv = vec![String::from("serve"), group.get_name().to_owned()];
            if group.has_subcommands() {
                argv.push(leaf.get_name().to_owned());
            }
            let constructor = argv[1..].join("_").replace('-', "_");
            let matches = cmd.clone().try_get_matches_from(argv)?;
            expected.push(super::Standalone::try_from(
                ServeSubcommand::from_arg_matches(&matches)?,
            )?);
            writeln!(source, "    serve.{constructor}().start();")?;
            let prefix = format!("{constructor}() -> ");
            let ty = host
                .library
                .reference()
                .bindings()
                .filter(|b| b.namespace == "serve")
                .find_map(|b| b.signature.strip_prefix(&prefix))
                .ok_or_else(|| format!("missing serve.{constructor}"))?;
            for arg in leaf.get_arguments() {
                if matches!(arg.get_id().as_str(), "help" | "version") {
                    continue;
                }
                let name = arg
                    .get_long()
                    .unwrap_or(arg.get_id().as_str())
                    .replace('-', "_");
                let prefix = format!("{name}(");
                let params = host
                    .library
                    .reference()
                    .bindings()
                    .filter(|b| b.namespace == ty)
                    .find_map(|b| b.signature.strip_prefix(&prefix))
                    .and_then(|s| s.split_once(')'))
                    .map(|(p, _)| p)
                    .ok_or_else(|| format!("missing {ty}.{name}"))?;
                assert_eq!(
                    arg.get_action().takes_values(),
                    !params.is_empty(),
                    "{ty}.{name}"
                );
            }
        }
    }
    source.push('}');
    host.library.compile_str("defaults.roto", source)?.run()?;
    let mut actual = super::Standalone::collect(host.declarations.take_listeners().services);
    assert_eq!(actual.len(), expected.len());
    // Default declarations contain no credentials. Check all fields, including
    // options that the two adapters represent using different input types.
    actual.sort_by_key(|s| format!("{s:#?}"));
    expected.sort_by_key(|s| format!("{s:#?}"));
    for (script, cli) in actual.iter().zip(&expected) {
        assert_eq!(format!("{script:#?}"), format!("{cli:#?}"));
    }
    Ok(())
}

#[test]
fn explicit_settings_produce_the_same_native_services() -> Result<(), BoxError> {
    let host = LibraryBuilder::default().build()?;
    let source = r#"fn main() {
    serve.echo()
        .mode("tcp")
        .bind("127.0.0.1:8082")
        .timeout(time.seconds(7))
        .timeout_grace(time.millis(250))
        .rate(80)
        .throttle(octets.kib(2))
        .concurrent(32)
        .start();

    serve.proxy()
        .protocol(["http", "socks5"])
        .http_bind(["127.0.0.1:9001", "127.0.0.1:9002"])
        .proxy_bypass(["localhost,127.0.0.1", "example.org"])
        .tcp_keepalive(false)
        .connect_timeout(time.seconds(4))
        .start();

    serve.fp()
        .secure()
        .http_version("h3")
        .h3_mtu_upper_bound(1300)
        .h3_bootstrap_bind("127.0.0.1:443")
        .timeout(time.millis(750))
        .start();
}"#;
    host.library.compile_str("settings.roto", source)?.run()?;
    let services = super::Standalone::collect(host.declarations.take_listeners().services);
    let cli = [
        "serve echo --mode tcp --bind 127.0.0.1:8082 --timeout 7 --timeout-grace 0.25 --rate 80 --throttle 2048 --concurrent 32",
        "serve fp --secure --http-version h3 --h3-mtu-upper-bound 1300 --h3-bootstrap-bind 127.0.0.1:443 --timeout 0.75",
        "serve proxy --protocol http,socks5 --http-bind 127.0.0.1:9001 --http-bind 127.0.0.1:9002 --proxy-bypass localhost,127.0.0.1,example.org --tcp-keepalive false --connect-timeout 4",
    ];
    assert_eq!(services.len(), cli.len());
    for (script, args) in services.iter().zip(cli) {
        let matches = schema().try_get_matches_from(args.split_whitespace())?;
        let native = super::Standalone::try_from(ServeSubcommand::from_arg_matches(&matches)?)?;
        assert_eq!(format!("{script:#?}"), format!("{native:#?}"));
    }
    Ok(())
}

#[test]
fn invalid_options_never_publish_a_proxy() -> Result<(), BoxError> {
    for (option, message) in [
        (
            "protocol([\"nope\"])",
            "expected http, https, socks5, masque",
        ),
        ("rate(1).rate(2)", "duplicate option rate"),
        ("icap_allow_204()", "ICAP options require icap"),
        (
            "mitm_allow([\"example.org\"])",
            "inspection options require mitm",
        ),
        ("inspect_json()", "inspection options require mitm"),
        (
            "icap(\"icap://localhost/echo\").icap_allow_206()",
            "icap_allow_206 requires icap_allow_204",
        ),
    ] {
        let host = LibraryBuilder::default().build()?;
        let mut program = host.library.compile_str(
            "proxy.roto",
            format!("fn main() {{ serve.proxy().{option}.start(); }}"),
        )?;
        let error = program.run().unwrap_err().to_string();
        assert!(error.contains(message), "{error}");
        assert!(host.declarations.take_listeners().services.proxy.is_empty());
    }
    Ok(())
}
