use std::{
    env,
    path::{Path, PathBuf},
    ptr,
    sync::{Arc, OnceLock},
};

use rama::{
    crypto::cert::boring::generate_certificate_authority_x509,
    tls::{
        boring::core::x509::{X509, store::X509StoreBuilder},
        server::{CertificateSubject, SelfSignedCaConfig},
    },
};

use super::{bindings, types::BADGE_LABEL};

static MITM_CA: OnceLock<(String, String)> = OnceLock::new();

fn get_or_generate_mitm_ca() -> &'static (String, String) {
    MITM_CA.get_or_init(|| {
        let (cert, key) = generate_certificate_authority_x509(&SelfSignedCaConfig {
            subject: CertificateSubject {
                organisation_name: Some("Rama Transparent Proxy E2E Test Root CA".to_owned()),
                ..Default::default()
            },
            ..Default::default()
        })
        .expect("generate e2e test MITM CA");
        let cert_pem = String::from_utf8(cert.to_pem().expect("encode cert to PEM"))
            .expect("cert PEM is valid UTF-8");
        let key_pem = String::from_utf8(key.private_key_to_pem_pkcs8().expect("encode key to PEM"))
            .expect("key PEM is valid UTF-8");
        (cert_pem, key_pem)
    })
}

pub(crate) fn test_storage_dir() -> PathBuf {
    env::temp_dir().join("rama_tproxy_ffi_e2e")
}

pub(crate) fn initialize_ffi(storage_dir: &Path) {
    // dial9 is off for this suite: `build.rs` links a `tproxy_rs` built with the
    // `e2e` feature, which disables the recorder.

    // Raise the per-process soft FD limit. The e2e suite spins up
    // ~50 fresh transparent-proxy engines (each with its own
    // multi-thread tokio runtime, plus 6 spawned servers per test)
    // and the engine drop doesn't synchronously close every FD
    // before the next test starts. On the macOS-default
    // `ulimit -n` 256 the suite trips EMFILE around test 38 with
    // `Too many open files (os error 24)` from
    // `TransparentProxyEngineBuilder::create async runtime`.
    // `rama::unix::raise_nofile` bumps the soft limit up to the
    // hard limit; macOS's `kern.maxfilesperproc` is typically
    // ~245760, so 8192 is comfortably within range on any
    // default-configured host. Best-effort: if the hard limit is
    // also capped, we inherit it.
    let _ = rama::unix::utils::raise_nofile(8192);

    let storage_bytes = storage_dir.to_string_lossy().into_owned().into_bytes();
    let cfg = bindings::RamaTransparentProxyInitConfig {
        storage_dir_utf8: storage_bytes.as_ptr().cast(),
        storage_dir_utf8_len: storage_bytes.len(),
        app_group_dir_utf8: ptr::null(),
        app_group_dir_utf8_len: 0,
        bundle_identifier_utf8: ptr::null(),
        bundle_identifier_utf8_len: 0,
    };
    // SAFETY: `rama_transparent_proxy_initialize` reads `config` and its pointer/
    // length pairs during the call only. `cfg` is a live local, `storage_bytes` is
    // live and exactly `storage_dir_utf8_len` bytes, and the other pairs are (NULL, 0).
    let ok = unsafe { bindings::rama_transparent_proxy_initialize(&raw const cfg) };
    assert!(ok, "ffi initialize should succeed");
}

/// Owning engine handle. The field is private so other modules cannot build a
/// second owner of the same engine or replace the pointer.
pub(crate) struct EngineHandle {
    // Safety invariant: null or a live engine handle owned by this value; only
    // `Drop` stops it.
    raw: *mut bindings::RamaTransparentProxyEngine,
}

// SAFETY: `rama_apple_ne_ffi.h`: engine handle methods are Send + Sync and may be
// called concurrently from any thread, so the handle may move to another thread.
unsafe impl Send for EngineHandle {}
// SAFETY: as for `Send`; `&EngineHandle` only exposes the handle for such calls.
unsafe impl Sync for EngineHandle {}

impl EngineHandle {
    pub(crate) fn new_with_json(value: &serde_json::Value) -> Self {
        let json = serde_json::to_vec(value).expect("serialize engine config");
        // SAFETY: the engine constructor reads the borrowed view during the call
        // only; `json` is live and exactly `len` bytes.
        let raw = unsafe {
            bindings::rama_transparent_proxy_engine_new_with_config(bindings::RamaBytesView {
                ptr: json.as_ptr(),
                len: json.len(),
            })
        };
        assert!(!raw.is_null(), "ffi engine allocation must succeed");

        // Field invariant: non-null, freshly allocated, owned only by this value.
        Self { raw }
    }

    /// Borrowed engine pointer for FFI calls; live while `self` is.
    pub(crate) fn raw(&self) -> *mut bindings::RamaTransparentProxyEngine {
        self.raw
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        // The earlier no-op `drop` leaked every test's engine —
        // dial9 trace files stayed open, the engine's tokio
        // runtime threads + their per-flow file descriptors
        // stayed alive — and after ~33 tests the process ran out
        // of FDs (EMFILE), making every subsequent
        // `rama_transparent_proxy_engine_new_with_config` return
        // null with `ffi engine allocation must succeed`.
        //
        // `_stop` is the right teardown FFI (it consumes the
        // pointer, signals cooperative shutdown, and drops the
        // engine's internal tokio runtime). But `_stop` is
        // blocking and drops a tokio runtime — calling it from
        // within another tokio runtime's worker thread (where
        // tests' Arc<EngineHandle> typically gets its final
        // strong-count zero) trips tokio's "cannot drop runtime
        // in async context" guard with a non-unwinding panic
        // that aborts the test binary.
        //
        // Off-load to a dedicated OS thread and join. The join
        // blocks the calling thread (test thread, which IS in
        // tokio) but does NOT itself drop a tokio runtime in
        // tokio context — that drop now happens on the spawned
        // thread which has no tokio attribution. Brief block at
        // test teardown is acceptable; serial_test serializes
        // the suite anyway.
        let raw = std::mem::replace(&mut self.raw, std::ptr::null_mut());
        if raw.is_null() {
            return;
        }
        let raw_addr = raw as usize;
        let _ = std::thread::Builder::new()
            .name("rama-e2e-engine-stop".to_owned())
            .spawn(move || {
                let raw = raw_addr as *mut bindings::RamaTransparentProxyEngine;
                // SAFETY: `raw` is the live engine this handle owned (field
                // invariant); it was swapped out for null above, so it is stopped
                // exactly once, and engine calls may run on any thread.
                unsafe {
                    bindings::rama_transparent_proxy_engine_stop(raw, 0);
                }
            })
            .expect("spawn engine-stop thread")
            .join();
    }
}

pub(crate) fn default_engine() -> Arc<EngineHandle> {
    engine_with_udp_ingress_probe_lease_ms(None)
}

/// Build the real example engine with an optional probe lease override carried
/// through its public opaque-JSON configuration. Keeping this in the linked
/// harness (rather than reaching into engine internals) proves that the same
/// operational knob available to the Network Extension controls the ABI path.
pub(crate) fn engine_with_udp_ingress_probe_lease_ms(
    probe_lease_ms: Option<u64>,
) -> Arc<EngineHandle> {
    let (cert_pem, key_pem) = get_or_generate_mitm_ca();
    let mut config = serde_json::json!({
        "html_badge_enabled": true,
        "html_badge_label": BADGE_LABEL,
        "exclude_domains": [],
        "ca_cert_pem": cert_pem,
        "ca_key_pem": key_pem,
    });
    if let Some(probe_lease_ms) = probe_lease_ms {
        config["udp_ingress_probe_lease_ms"] = probe_lease_ms.into();
    }
    Arc::new(EngineHandle::new_with_json(&config))
}

/// The example engine with `settings` (a JSON object) merged into its configuration.
pub(crate) fn engine_with_settings(settings: serde_json::Value) -> Arc<EngineHandle> {
    let (cert_pem, key_pem) = get_or_generate_mitm_ca();
    let mut config = serde_json::json!({
        "html_badge_enabled": true,
        "html_badge_label": BADGE_LABEL,
        "exclude_domains": [],
        "ca_cert_pem": cert_pem,
        "ca_key_pem": key_pem,
    });
    if let (Some(config), serde_json::Value::Object(settings)) = (config.as_object_mut(), settings)
    {
        config.extend(settings);
    }
    Arc::new(EngineHandle::new_with_json(&config))
}

/// The example engine with `ports` served by its per-destination QUIC path, and `settings`
/// (a JSON object) overriding its configuration.
pub(crate) fn engine_with_udp_quic_ports(
    ports: &[u16],
    settings: serde_json::Value,
) -> Arc<EngineHandle> {
    let (cert_pem, key_pem) = get_or_generate_mitm_ca();
    let mut config = serde_json::json!({
        "html_badge_enabled": true,
        "html_badge_label": BADGE_LABEL,
        "exclude_domains": [],
        "ca_cert_pem": cert_pem,
        "ca_key_pem": key_pem,
        "udp_quic_ports": ports,
    });
    if let (Some(config), serde_json::Value::Object(settings)) = (config.as_object_mut(), settings)
    {
        config.extend(settings);
    }
    Arc::new(EngineHandle::new_with_json(&config))
}

/// The MITM CA certificate in PEM, for a client that trusts the engine's interception.
pub(crate) fn mitm_ca_pem() -> &'static str {
    &get_or_generate_mitm_ca().0
}

pub(crate) fn load_mitm_ca_store() -> Arc<rama::tls::boring::core::x509::store::X509Store> {
    let (cert_pem, _) = get_or_generate_mitm_ca();
    let cert = X509::from_pem(cert_pem.as_bytes()).expect("parse e2e test MITM CA cert");
    let mut builder = X509StoreBuilder::new().expect("x509 store builder");
    builder.add_cert(cert).expect("add mitm ca cert");
    Arc::new(builder.build())
}
