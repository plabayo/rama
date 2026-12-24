set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

# Set `ALLOW_WARNINGS=true` for local iteration to drop `-D warnings`
# so in-progress code with unused imports / dead code still builds.
#
# Set `TOKIO_UNSTABLE=true` to add `--cfg tokio_unstable`, which widens
# dial9's task coverage.

# This is an `export` rather than a `.cargo/config.toml` entry because
# justfile's `export RUSTFLAGS` overrides cargo's config either way.
export RUSTFLAGS := \
    (if env_var_or_default("ALLOW_WARNINGS", "false") == "true" { \
        "" \
    } else { \
        "-D warnings" \
    }) + (if env_var_or_default("TOKIO_UNSTABLE", "false") == "true" { \
        " --cfg tokio_unstable" \
    } else { \
        "" \
    })
# Mirror CI's doc job: rustdoc warnings (e.g. private intra-doc links) fail
# locally too, unless ALLOW_WARNINGS=true. rustdoc reads RUSTDOCFLAGS, not
# RUSTFLAGS, so it needs its own export.
export RUSTDOCFLAGS := \
    if env_var_or_default("ALLOW_WARNINGS", "false") == "true" { \
        "" \
    } else { \
        "-D warnings" \
    }
export RAMA_DEV_DENY_C_WARNINGS := \
    if env_var_or_default("ALLOW_WARNINGS", "false") == "true" { \
        "0" \
    } else { \
        "1" \
    }
export RUST_LOG := "debug"

# Install a cargo tool only when it is missing. The probe needs a shell of its
# own on each platform: Windows PowerShell has neither `command` nor `||`.
_ensure-installed TOOL PACKAGE:
    @just _ensure-installed-{{os_family()}} {{TOOL}} {{PACKAGE}}

_ensure-installed-unix TOOL PACKAGE:
    @command -v {{TOOL}} >/dev/null || cargo install {{PACKAGE}} --locked

_ensure-installed-windows TOOL PACKAGE:
    @if (-not (Get-Command {{TOOL}} -ErrorAction SilentlyContinue)) { cargo install {{PACKAGE}} --locked }

# Add a rustup target only when it is missing, for the same reason.
_ensure-rust-target TARGET:
    @just _ensure-rust-target-{{os_family()}} {{TARGET}}

_ensure-rust-target-unix TARGET:
    @rustup target list --installed | grep -q {{TARGET}} || rustup target add {{TARGET}}

_ensure-rust-target-windows TARGET:
    @if (-not (rustup target list --installed | Select-String -SimpleMatch -Quiet {{TARGET}})) { rustup target add {{TARGET}} }

fmt *ARGS:
    cargo fmt --all {{ARGS}}
    just rama-quic/fmt-interop {{ARGS}}

fmt-crate CRATE *ARGS:
    cargo fmt -p {{CRATE}} {{ARGS}}

fmt-check *ARGS:
    cargo fmt --all --check {{ARGS}}
    just rama-quic/fmt-interop --check {{ARGS}}

fmt-check-crate CRATE *ARGS:
    cargo fmt -p {{CRATE}} --check {{ARGS}}

sort:
    @just _ensure-installed cargo-sort cargo-sort
    cargo sort --workspace --grouped

sort-check *ARGS:
    cargo sort --workspace --check {{ARGS}}

lint: fmt sort

deny:
    @cargo install cargo-deny
    cargo deny --workspace --all-features check

# Test targets with `test = false`, which `--all-targets` leaves out: the JS interpreter
# suites (`test-js-interpreter`) and the native relay fixture.
harness-targets := "-p rama -p rama-js -p rama-pac --test 'interpreter_*' --test native-relay"

# Fuzz-only code is checked separately with `check-fuzz`.
check:
    cargo check --workspace --all-targets --all-features
    cargo check {{harness-targets}} --all-features

# type check for the fuzz targets, without nightly or a sanitizer
check-fuzz:
    @just _check-fuzz-{{os_family()}}

# A `VAR=value cmd` prefix is sh syntax, and the top-level `export RUSTFLAGS`
# would win over an inherited value, so each shell sets it on the cargo call.
_check-fuzz-unix:
    RUSTFLAGS="--cfg fuzzing" cargo check -p rama-fuzz --all-targets

_check-fuzz-windows:
    $env:RUSTFLAGS = "--cfg fuzzing"; cargo check -p rama-fuzz --all-targets

check-crate CRATE:
    cargo check -p {{CRATE}} --all-targets --all-features

check-crate-linux CRATE:
  cargo check -p {{CRATE}} --target x86_64-unknown-linux-gnu --all-features
  cargo check -p {{CRATE}} --target aarch64-unknown-linux-gnu --all-features

# Tier2 (mobile) coverage of the `rama` crate alone, so desktop tooling such as
# rama-cli stays out; the narrower combos catch gaps all-features would mask,
# and the test build makes the target linker verify the cross-compile.
check-tier2 TARGET:
    @just _ensure-rust-target {{TARGET}}
    cargo check --locked -p rama --target {{TARGET}} --no-default-features
    cargo check --locked -p rama --target {{TARGET}} --no-default-features --features tcp,udp,dns,unix
    cargo check --locked -p rama --target {{TARGET}} --no-default-features --features rustls,ring,http-full
    cargo check --locked -p rama --target {{TARGET}} --no-default-features --features boring,http-full
    cargo check --locked -p rama --target {{TARGET}} --all-features
    cargo build --locked -p rama --target {{TARGET}} --tests --all-features

# Cross-link the same bounded Linux GNU coverage used by CI. The default
# target keeps compatibility with glibc 2.17; pass another cargo-zigbuild
# target explicitly when a different architecture or baseline is needed.
test-zigbuild-linux-gnu TARGET="x86_64-unknown-linux-gnu.2.17":
    just test-zigbuild-linux-gnu-sentinels {{TARGET}}
    just test-zigbuild-linux-gnu-cli {{TARGET}}
    just test-zigbuild-linux-gnu-all {{TARGET}}

# Cross-link configurations where all-features could mask a target ABI issue
# or activate several interchangeable backends at once.
test-zigbuild-linux-gnu-sentinels TARGET="x86_64-unknown-linux-gnu.2.17":
    @just _zigbuild-linux-gnu-with-native-env _zigbuild-linux-gnu-sentinels {{TARGET}}

_zigbuild-linux-gnu-sentinels TARGET:
    cargo zigbuild --locked -p rama --tests --no-default-features --target {{TARGET}}
    just test-zigbuild-linux-gnu-native-dns {{TARGET}}
    cargo zigbuild --locked -p rama --tests --no-default-features --features rustls,ring --target {{TARGET}}
    cargo zigbuild --locked -p rama --tests --no-default-features --features rustls,aws-lc --target {{TARGET}}
    cargo zigbuild --locked -p rama-examples --bin tls_boring_dynamic_certs --no-default-features --features boring,http-full --target {{TARGET}}

# Link the focused downstream path that originally exposed the glibc resolver
# symbol mismatch. This is also the inexpensive AArch64 CI gate.
test-zigbuild-linux-gnu-native-dns TARGET="x86_64-unknown-linux-gnu.2.17":
    cargo zigbuild --locked -p rama-examples --bin native_dns --features dns --target {{TARGET}}

# Build the real CLI with its curated distribution features, independently of
# workspace-wide feature unification.
test-zigbuild-linux-gnu-cli TARGET="x86_64-unknown-linux-gnu.2.17":
    @just _zigbuild-linux-gnu-with-native-env _zigbuild-linux-gnu-cli {{TARGET}}

_zigbuild-linux-gnu-cli TARGET:
    cargo zigbuild --locked -p rama-cli --bin rama --target {{TARGET}}

# On a Linux x86_64 host, start the cross-built CLI to verify its ELF loader,
# dynamic dependencies, allocator, and command-line entry point.
test-zigbuild-linux-gnu-smoke BINARY="target/x86_64-unknown-linux-gnu/debug/rama":
    chmod +x {{BINARY}}
    {{BINARY}} --version

# Cross-link every workspace target and feature. rama-fuzz is a cargo-fuzz
# harness and gets its entry points from cargo fuzz rather than plain Cargo.
test-zigbuild-linux-gnu-all TARGET="x86_64-unknown-linux-gnu.2.17":
    @just _zigbuild-linux-gnu-with-native-env _zigbuild-linux-gnu-all {{TARGET}}

_zigbuild-linux-gnu-all TARGET:
    cargo zigbuild --locked --workspace --all-targets --all-features --exclude rama-fuzz --target {{TARGET}}

# Native dependencies need the target archiver, while AWS-LC's cc builder uses
# the compiler environment supplied by cargo-zigbuild. Keep the platform shell
# details below this shared recipe boundary.
_zigbuild-linux-gnu-with-native-env RECIPE TARGET:
    @just _zigbuild-linux-gnu-with-native-env-{{os_family()}} {{RECIPE}} {{TARGET}}

_zigbuild-linux-gnu-with-native-env-unix RECIPE TARGET:
    AR="zig ar" AWS_LC_SYS_CMAKE_BUILDER=0 just {{RECIPE}} {{TARGET}}

# jemalloc 0.7 links its installed archive, then removes out/build. Its
# unquoted install paths lose Windows backslashes in sh; install relative to
# out/build so the archive and headers land in out/lib and out/include.
_zigbuild-linux-gnu-with-native-env-windows RECIPE TARGET:
    $gitShell = (Get-Command sh.exe).Source; $shortShell = (New-Object -ComObject Scripting.FileSystemObject).GetFile($gitShell).ShortPath.Replace('\', '/'); $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"; $env:MAKEFLAGS = "SHELL=$shortShell LIBDIR=../lib INCLUDEDIR=../include"; $env:AR = "zig ar"; $env:AWS_LC_SYS_CMAKE_BUILDER = "0"; just {{RECIPE}} {{TARGET}}

# check no_std crates against a target without std: any dep that links
# std fails loudly here instead of poisoning downstream no_std consumers
# (e.g. kernel drivers hit E0152 duplicate panic_impl)
check-nostd:
    @just _ensure-rust-target x86_64-unknown-none
    cargo check -p rama-error --no-default-features --target x86_64-unknown-none
    cargo check -p rama-utils --no-default-features --target x86_64-unknown-none
    cargo check -p rama-core --no-default-features --target x86_64-unknown-none
    cargo check -p rama-net --no-default-features --target x86_64-unknown-none
    cargo check -p rama-icap --no-default-features --target x86_64-unknown-none
    cargo check -p rama --no-default-features --target x86_64-unknown-none
    cargo check -p rama --no-default-features --features icap --target x86_64-unknown-none
    cargo check -p rama --no-default-features --features net --target x86_64-unknown-none

# Tracked files only, as in the Links workflow's fresh checkout.
check-links:
    git ls-files -z '*.md' '*.html' '*.rst' | RUST_LOG= xargs -0 lychee --no-progress --max-concurrency 8

# HTTP and native relays resolve without user-agent profile support (cargo tree only).
check-http-features:
    uv run --frozen --project scripts/ci python scripts/ci/check_http_features.py

clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings
    cargo clippy {{harness-targets}} --all-features -- -D warnings

clippy-beta:
    cargo +beta clippy --workspace --all-targets --all-features

clippy-beta-crate CRATE:
    cargo +beta clippy -p {{CRATE}} --all-targets --all-features

clippy-crate CRATE:
    cargo clippy -p {{CRATE}} --all-targets --all-features

clippy-fix *ARGS:
    cargo clippy --workspace --all-targets --all-features --fix {{ARGS}}

clippy-fix-crate CRATE *ARGS:
    cargo clippy -p {{CRATE}} --all-targets --all-features --fix {{ARGS}}

typos:
    typos -w

extra-checks:
    @just _extra-checks-{{os_family()}}

_extra-checks-unix:
    {{justfile_directory()}}/scripts/extra-checks.sh

_extra-checks-windows:
    @echo "Skipping extra checks on Windows"

doc:
    cargo doc --all-features --no-deps --workspace --exclude rama-cli --exclude rama-net-apple-xpc
    just doc-crate rama-cli

# Run after `just doc-crate rama` or against an assembled site.
doc-roto root="target/doc":
    cargo test --locked -p rama-cli --test roto published_examples
    mkdir -p "{{root}}/roto"
    cargo run --locked --quiet -p rama-cli --bin rama -- roto docs --html | python3 scripts/ci/check_roto_links.py "{{root}}" -
    cargo run --locked --quiet -p rama-cli --bin rama -- roto docs --html --rustdoc "{{root}}" | sed 's|<!--favicon-->|<link rel="icon" href="/static/old_logo.svg">|' > "{{root}}/roto/index.html"
    cargo run --locked --quiet -p rama-cli --bin rama -- roto docs --json --rustdoc "{{root}}" > "{{root}}/roto/api.json"
    cargo run --locked --quiet -p rama-cli --bin rama -- roto docs --snippets > "{{root}}/roto/rama-roto.code-snippets"
    python3 scripts/ci/check_roto_links.py "{{root}}"

doc-crate CRATE:
    cargo doc --all-features --no-deps -p {{CRATE}}

# Build every publishable crate with its docs.rs metadata and declared targets.
# cargo-docs-rs supplies the docs.rs environment and rustdoc invocation.
docsrs-check:
    uv run --frozen --project scripts/ci python {{justfile_directory()}}/scripts/docsrs_check.py

# Keep the explicit full recipe name for release tooling.
docsrs-check-full:
    uv run --frozen --project scripts/ci python {{justfile_directory()}}/scripts/docsrs_check.py --all-targets

# Apply docs.rs settings while documenting the current host target.
docsrs-check-native:
    uv run --frozen --project scripts/ci python {{justfile_directory()}}/scripts/docsrs_check.py

hack:
    @cargo install cargo-hack
    cargo hack check --each-feature --no-dev-deps --workspace

test *ARGS:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --all-features --workspace {{ARGS}}
    bash scripts/test-crypto.sh all {{ARGS}}

# Run crypto and TLS tests with each backend isolated (or choose rustcrypto/ring/aws-lc/boring/large-dates).
test-crypto BACKEND="all" *ARGS:
    @just _ensure-installed cargo-nextest cargo-nextest
    bash scripts/test-crypto.sh {{BACKEND}} {{ARGS}}

test-no-default-features *ARGS:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --no-default-features --workspace {{ARGS}}

test-doc *ARGS:
    cargo test --doc --all-features --workspace {{ARGS}}

test-datastar-sdk *ARGS:
    bash scripts/test-datastar-sdk.sh {{ARGS}}

test-proxy-dashboard-browser:
    node --test rama-cli/src/cmd/serve/proxy/dashboard-browser.test.cjs

# Run rama-ua tests per feature combination: --all-features hides feature-dependent behaviour.
test-ua-features:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --locked -p rama-ua --no-default-features
    cargo nextest run --locked -p rama-ua --no-default-features --features embed-profiles
    cargo nextest run --locked -p rama-ua --no-default-features --features tls
    cargo nextest run --locked -p rama-ua --no-default-features --features embed-profiles,tls
    cargo nextest run --locked -p rama-ua --no-default-features --features inspect

test-crate CRATE *ARGS:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --all-features -p {{CRATE}} {{ARGS}}

test-doc-crate CRATE *ARGS:
    cargo test --doc --all-features -p {{CRATE}} {{ARGS}}

test-spec-h2 *ARGS:
    bash rama-http-core/ci/h2spec.sh {{ARGS}}

# MITM revocation gate (Linux/macOS): hermetic staple matrix (curl --cert-status,
# incl. the no-staple negative) + proxy-hosted CRL/OCSP endpoint acceptance
# (openssl -crl_check / ocsp) + a real-crates.io curl/cargo leg through the
# CONNECT proxy. Skips the strict legs if no OpenSSL-backed curl is found (set
# OCSP_GATE_REQUIRE=1 to make that a failure, as CI does).
test-revocation-gate *ARGS:
    bash scripts/ocsp-relay-gate.sh {{ARGS}}

# MITM revocation gate (Windows): cargo through the CONNECT proxy to real
# crates.io, where schannel enforces revocation (the customer scenario).
test-revocation-gate-windows:
    pwsh scripts/ocsp-relay-gate.ps1

test-spec: test-spec-h2 test-revocation-gate

test-ignored:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --all-features --workspace --run-ignored=only

test-ignored-release:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run --all-features --release --workspace --run-ignored=only

# Windows only: print how a plain tokio stream and `PostedRecv` fare around a
# TCP reset, and what `PostedRecv` costs in throughput and latency.
characterize-posted-recv $RAMA_POSTED_RECV_CHARACTERIZE="1":
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run -p rama-tcp --all-features --release --run-ignored=only --no-capture --no-tests=warn posted_recv::

test-loom:
    @just _ensure-installed cargo-nextest cargo-nextest
    @just _test-loom-{{os_family()}}

_test-loom-unix:
    RUSTFLAGS="--cfg loom -Dwarnings" cargo nextest run --all-features -p rama-utils
    LOOM_MAX_PREEMPTIONS=3 RUSTFLAGS="--cfg rama_loom -Dwarnings" cargo nextest run --release --all-features -p rama-core -E 'test(loom_tests)'

_test-loom-windows:
    $env:RUSTFLAGS = "--cfg loom -Dwarnings"; cargo nextest run --all-features -p rama-utils
    $env:LOOM_MAX_PREEMPTIONS = "3"; $env:RUSTFLAGS = "--cfg rama_loom -Dwarnings"; cargo nextest run --release --all-features -p rama-core -E 'test(loom_tests)'

qq: sort-check fmt-check check check-fuzz check-nostd clippy doc extra-checks
    just rama-quic/qq

qa: qq test test-no-default-features test-doc deny test-tools

# On-device Android tests on an attached device or emulator (booted when absent).
test-android FILTER="":
    just ffi/android/tests/test "{{FILTER}}"

# QA pass for the optional `dial9` runtime-telemetry feature. Builds, lints
# and tests the rama crates that opt into dial9, on stable Tokio. Use
# `qa-dial9-tokio-unstable` for the same pass with `--cfg tokio_unstable`.
#
# Kept separate from the main `qa` recipe so the standard QA path stays
# focused — but is part of `qa-full` so anyone running the full suite
# covers it. CI runs it as its own job.
qa-dial9:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo check -p rama-core -p rama-http -p rama-http-core -p rama-http-backend -p rama-ws -p rama-net -p rama-tcp -p rama-net-apple-networkextension -p rama-dns -p rama-tls-rustls -p rama-tls-boring -p rama-socks5 -p rama --features dial9 --all-targets
    cargo clippy -p rama-core -p rama-http -p rama-http-core -p rama-http-backend -p rama-ws -p rama-net -p rama-tcp -p rama-net-apple-networkextension -p rama-dns -p rama-tls-rustls -p rama-tls-boring -p rama-socks5 -p rama --features dial9 --all-targets
    cargo nextest run -p rama-core -p rama-http -p rama-http-core -p rama-http-backend -p rama-ws -p rama-net -p rama-tcp -p rama-net-apple-networkextension -p rama-dns -p rama-socks5 --features dial9
    cargo check -p rama-examples --features dial9,http-full --bin dial9_local
    just rama-quic/qa-dial9

# `qa-dial9` under `--cfg tokio_unstable`, where dial9 gets its full task coverage.
qa-dial9-tokio-unstable:
    @just _qa-dial9-tokio-unstable-{{os_family()}}

_qa-dial9-tokio-unstable-unix:
    TOKIO_UNSTABLE=true just qa-dial9

_qa-dial9-tokio-unstable-windows:
    $env:TOKIO_UNSTABLE = "true"; just qa-dial9

# Interactive: boot the fastcgi-php gateway demo (HTTPS → FastCGI/TCP → php-fpm)
# and leave it running until Ctrl-C so you can curl / browse it.
example-fastcgi-php-gateway:
    ./examples/src/gateway/fastcgi-php/gateway/run.sh run

# Interactive: boot the fastcgi-php migration demo (HTTP → router → FastCGI/Unix → php-fpm).
example-fastcgi-php-migration:
    ./examples/src/gateway/fastcgi-php/migration/run.sh run

# CI/test: boot both, run jq assertions, tear down.
test-fastcgi-php:
    ./examples/src/gateway/fastcgi-php/test.sh test

# Build and start the pinned c-icap interoperability oracle.
icap-oracle-up:
    docker compose -f rama-icap/tests/oracle/c-icap/compose.yaml up --build --detach --wait

# Ask c-icap's own client to perform OPTIONS against the echo service.
icap-oracle-smoke: icap-oracle-up
    docker compose -f rama-icap/tests/oracle/c-icap/compose.yaml exec -T c-icap /opt/c-icap/bin/c-icap-client -i 127.0.0.1 -p 1344 -s echo
    docker compose -f rama-icap/tests/oracle/c-icap/compose.yaml exec -T c-icap-204 /opt/c-icap/bin/c-icap-client -i 127.0.0.1 -p 1344 -s echo

# Run c-icap's client against c-icap's servers across the reference scenario matrix.
icap-oracle-test:
    bash rama-icap/tests/oracle/c-icap/run-matrix.sh

# Run Rama's client against the pinned c-icap servers.
icap-oracle-test-rama-client: icap-oracle-up
    RAMA_ICAP_ORACLE_REQUIRED=1 RAMA_ICAP_ORACLE_ECHO_ADDR=127.0.0.1:${RAMA_ICAP_C_ICAP_PORT:-1345} RAMA_ICAP_ORACLE_204_ADDR=127.0.0.1:${RAMA_ICAP_C_ICAP_204_PORT:-1346} cargo test --locked -p rama-icap --features http --test c_icap_interop -- --include-ignored --nocapture

# Run c-icap's full client matrix against local Rama servers.
icap-oracle-test-rama-server-local:
    rama-icap/tests/oracle/c-icap/rama-server-matrix.sh

# Run the same C reference-client matrix against a Rama server on the host.
icap-oracle-test-rama-server MODE="normal" HOST="host.docker.internal" PORT="1344":
    docker compose -f rama-icap/tests/oracle/c-icap/compose.yaml run --build --rm --no-deps --entrypoint /opt/rama-icap-oracle/reference-matrix.sh c-icap {{MODE}} {{HOST}} {{PORT}} rama

# Stop the c-icap oracle and remove its Compose resources.
icap-oracle-down:
    docker compose -f rama-icap/tests/oracle/c-icap/compose.yaml down --volumes --remove-orphans

qa-crate CRATE:
    just fmt-check-crate {{CRATE}}
    just check-crate {{CRATE}}
    just clippy-crate {{CRATE}}
    just doc-crate {{CRATE}}
    just test-crate {{CRATE}}
    just test-doc-crate {{CRATE}}

qa-ffi-apple:
    RAMA_TPROXY_SKIP_CODESIGNING=1 RAMA_TPROXY_ISOLATED_CACHE=1 just ./ffi/apple/examples/transparent_proxy/qa

qa-xpc-apple:
    cargo check -p rama-net-apple-xpc
    cargo clippy -p rama-net-apple-xpc --all-targets -- -D warnings
    cargo doc --all-features --no-deps -p rama-net-apple-xpc
    cargo check -p rama --features net-apple-xpc
    cargo run -p rama-examples --bin xpc_echo --features=net-apple-xpc
    cargo run -p rama-examples --bin xpc_ca_exchange --features=net-apple-xpc

test-e2e-ffi-apple:
    just ./ffi/apple/examples/transparent_proxy/test-e2e

test-e2e-ffi-swift:
    just ./ffi/apple/examples/transparent_proxy/run-tproxy-ffi-e2e-swift

test-ffi-apple-full: qa-ffi-apple test-e2e-ffi-apple test-e2e-ffi-swift qa-xpc-apple

qa-quic-stress:
    just rama-quic/qa-stress

qa-full: qa qa-quic-stress qa-quic-interop qa-dial9 qa-dial9-tokio-unstable hack test-ignored test-ignored-release test-loom fuzz-60s check-links qa-miri-udp

bench-e2e-http-client-server *ARGS:
    just scripts/bench/http {{ARGS}}

clean: clean-rust clean-ffi-apple clean-quic clean-python clean-js

clean-rust:
    cargo clean
    cargo clean --target-dir examples/target

clean-ffi-apple:
    just ./ffi/apple/examples/transparent_proxy/clean

clean-quic:
    just rama-quic/clean

clean-python:
    @just _clean-python-{{os_family()}}

_clean-python-unix:
    rm -rf -- scripts/ci/.venv

_clean-python-windows:
    if (Test-Path scripts/ci/.venv) { Remove-Item -Recurse -Force scripts/ci/.venv }

clean-js:
    @just _clean-js-{{os_family()}}

_clean-js-unix:
    rm -rf -- rama-js/engine/starling/.build

# `-ErrorAction SilentlyContinue` only hides the message: a missing path still
# fails the recipe, as `rm -rf` above does not. Ask before removing instead.
_clean-js-windows:
    if (Test-Path rama-js/engine/starling/.build) { Remove-Item -Recurse -Force rama-js/engine/starling/.build }

watch-docs:
    @cargo install cargo-watch
    cargo watch -x doc

watch-check:
    @cargo install cargo-watch
    cargo watch -x check -x test

# Keep each CLI argument intact, e.g. just rama -H 'User-Agent: desktop' example.com
[unix]
[positional-arguments]
rama +ARGS:
    cargo run -p rama-cli -- "$@"

[windows]
[extension('.ps1')]
[positional-arguments]
rama +ARGS:
    #!powershell.exe -File
    cargo run -p rama-cli -- @args
    exit $LASTEXITCODE

[unix]
[positional-arguments]
rama-fp *ARGS:
    cargo run -p rama-fp -- "$@"

[windows]
[extension('.ps1')]
[positional-arguments]
rama-fp *ARGS:
    #!powershell.exe -File
    cargo run -p rama-fp -- @args
    exit $LASTEXITCODE

[unix]
[positional-arguments]
watch-rama-fp *ARGS:
    @cargo install cargo-watch
    cargo watch --use-shell=none -- cargo run -p rama-fp -- "$@"

[windows]
[extension('.ps1')]
[positional-arguments]
watch-rama-fp *ARGS:
    #!powershell.exe -File
    cargo install cargo-watch
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    cargo watch --use-shell=none -- cargo run -p rama-fp -- @args
    exit $LASTEXITCODE

docker-build-rama-cli:
    docker build -f rama-cli/infra/Dockerfile -t glendc/rama-cli:latest .
    echo 'glendc/rama-cli:latest ready to use'

# Refresh rama-ua's embedded profiles from production.
[unix]
update-embedded-profiles DAYS="14":
    just rama-fp/update-embedded-profiles {{quote(DAYS)}}

example NAME:
        cargo run -p rama-examples --bin {{NAME}}

self-signed-certs CRT KEY:
    openssl req -new -newkey rsa:4096 -x509 -sha256 -days 3650 -nodes -out {{CRT}} -keyout {{KEY}}

report-code-lines:
    find . -type f -name '*.rs' -exec cat {} + \
        | grep -v target | tr -d ' ' | grep -v '^$' | grep -v '^//' \
        | wc -l

# Fuzzing lives in `fuzz/justfile`: `just fuzz/` lists its recipes and, for one target,
# `just fuzz/quic 60` runs it for a minute. Only the pre-release gates are mirrored here.
fuzz-60s:
    just fuzz/all-60s

fuzz-full:
    just fuzz/full

bench *ARGS:
    cargo bench --features=http-full,grpc,rustls,aws-lc,boring,socks5,ua,udp,quic,test-utils,rss,fuzz-utils,unix {{ARGS}}

bench-icap *ARGS:
    cargo bench -p rama-icap --features=http --bench icap -- {{ARGS}}

vet:
    cargo vet

miri:
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test

# Narrow Miri pass for the Apple NetworkExtension crate's pure Rust FFI
# ownership/conversion tests. Keep this separate from `miri`: the full
# workspace pass is broader, while this target is intended as the fast
# preflight for Apple bridge hardening work.
miri-apple-ne-ffi:
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test -p rama-net-apple-networkextension ffi::bytes --lib
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test -p rama-net-apple-networkextension ffi::tproxy::tests::ffi_enum_decoders_fail_safe_on_bad_byte --lib
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test -p rama-net-apple-networkextension ffi::tproxy::tests::ffi_struct_layout_matches_c_header_on_64_bit_targets --lib

# Miri over the lock-free collections and the `Extensions` store built on them;
# the randomized chain tests are skipped as too slow under Miri.
miri-collections:
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test -p rama-utils --all-features --lib collections::append_only_vec
    cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test -p rama-core --all-features --lib extensions -- --skip random_chains --skip other_threads --skip more_targets_than_slots

detect-unused-deps:
    @cargo install cargo-machete
    cargo machete --skip-target-dir --with-metadata

detect-biggest-fn:
    cargo bloat --package rama-cli --release -n 10

detect-biggest-crates:
    cargo bloat --package rama-cli --release --crates

mdbook-serve:
    cd docs/book && mdbook serve

# Verify every crate before tagging, including codegen without a system protoc.
publish-dry-run $PROTOC="rama-vendored-protoc-only":
    cargo publish --workspace --locked --dry-run

publish *ARGS:
    cargo publish --workspace {{ARGS}}

update-deps:
    bash scripts/update-deps.sh

# Regenerate rama-net's vendored TCP info bindings from this host's headers (Linux or macOS).
generate-tcp-info-bindings:
    bash scripts/generate-tcp-info-bindings.sh

# A fresh value makes their build scripts run again despite a warm cache.
# Regenerate the vendored docs.rs bindings of the Apple crates (macOS only).
generate-docsrs-bindings:
    RAMA_UPDATE_DOCSRS_BINDINGS="$(date +%s)" cargo check --locked \
        -p rama-net-apple-networkextension \
        -p rama-net-apple-xpc

oss-endpoint-healthcheck:
    bash rama-fp/infra/scripts/remote-healthcheck.sh

# Native QUIC peer prerequisites are documented in rama-quic/e2e.
qa-quic-interop:
    just rama-quic/qa-interop

# Socket-free ancillary buffer round trips under both aliasing models; unix-only code.
[unix]
qa-miri-udp: miri-udp-cmsg

[windows]
qa-miri-udp:
    @echo "Skipping the UDP cmsg Miri pass on Windows"

[unix]
miri-udp-cmsg:
    MIRIFLAGS="-Zmiri-strict-provenance" cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test --locked -p rama-udp --lib sys::cmsg
    MIRIFLAGS="-Zmiri-strict-provenance -Zmiri-tree-borrows" cargo +"${MIRI_TOOLCHAIN:-nightly}" miri test --locked -p rama-udp --lib sys::cmsg

# Profile, relay and wire tooling lives in `rama-fp/justfile` and `examples/tests/justfile`:
# `just rama-fp/` and `just examples/tests/` list their recipes. Only the shared gates and
# entry points used outside CI are mirrored here.
test-tools:
    just rama-fp/test-tools
    just examples/tests/test-tools

# Public demo DNS and HTTP checks; same bounded entry point as scheduled CI.
remote-healthcheck *ARGS:
    just rama-fp/remote-healthcheck {{ARGS}}

# Exercise the optional backend without changing production defaults.
test-js-interpreter *ARGS:
    @just _ensure-installed cargo-nextest cargo-nextest
    cargo nextest run -p rama-js -p rama-pac --all-features --test 'interpreter_*' {{ARGS}}
