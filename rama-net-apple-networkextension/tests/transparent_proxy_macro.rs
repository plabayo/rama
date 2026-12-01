#![cfg(all(test, target_vendor = "apple"))]

use parking_lot::Mutex;
use rama_net_apple_networkextension::{
    ffi::tproxy::TransparentFlowEndpoint,
    tproxy::{
        TransparentProxyConfig, TransparentProxyEngineBuilder, TransparentProxyHandler,
        TransparentProxyHandlerFactory, TransparentProxyNetworkRule, TransparentProxyRuleProtocol,
        TransparentProxyServiceContext,
    },
    transparent_proxy_ffi,
};
use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
};

static INIT_SHOULD_PANIC: AtomicBool = AtomicBool::new(false);
static CONFIG_SHOULD_PANIC: AtomicBool = AtomicBool::new(false);
// Serialises engine builds so a test cannot consume `CONFIG_SHOULD_PANIC`.
static ENGINE_BUILD: Mutex<()> = Mutex::new(());

fn init(
    _config: Option<rama_net_apple_networkextension::tproxy::TransparentProxyInitConfig>,
) -> bool {
    assert!(
        !INIT_SHOULD_PANIC.swap(false, Ordering::SeqCst),
        "synthetic initialization panic"
    );
    true
}

fn proxy_config() -> TransparentProxyConfig {
    assert!(
        !CONFIG_SHOULD_PANIC.swap(false, Ordering::SeqCst),
        "synthetic configuration panic"
    );
    TransparentProxyConfig::new().with_rules(vec![
        TransparentProxyNetworkRule::any().with_protocol(TransparentProxyRuleProtocol::Tcp),
    ])
}

#[derive(Clone, Copy, Default)]
struct TestFactory;

#[derive(Clone)]
struct TestHandler;

impl TransparentProxyHandlerFactory for TestFactory {
    type Handler = TestHandler;
    type Error = Box<dyn std::error::Error + Send + Sync + 'static>;

    fn create_transparent_proxy_handler(
        &self,
        _ctx: TransparentProxyServiceContext,
    ) -> impl Future<Output = Result<Self::Handler, Self::Error>> + Send {
        std::future::ready(Ok(TestHandler))
    }
}

impl TransparentProxyHandler for TestHandler {
    fn transparent_proxy_config(&self) -> TransparentProxyConfig {
        proxy_config()
    }
}

transparent_proxy_ffi! {
    init = init,
    engine_builder = TransparentProxyEngineBuilder::new(TestFactory),
}

#[test]
fn macro_generates_direct_dependency_ffi_symbols() {
    _ = rama_transparent_proxy_initialize
        as unsafe extern "C" fn(
            *const rama_net_apple_networkextension::ffi::tproxy::TransparentProxyInitConfig,
        ) -> bool;
    _ = rama_transparent_proxy_engine_new as extern "C" fn() -> *mut RamaTransparentProxyEngine;
    _ = rama_transparent_proxy_engine_handle_app_message
        as unsafe extern "C" fn(
            *mut RamaTransparentProxyEngine,
            rama_net_apple_networkextension::ffi::BytesView,
        ) -> rama_net_apple_networkextension::ffi::BytesOwned;
    _ = rama_transparent_proxy_engine_udp_idle_timeout_ms
        as unsafe extern "C" fn(*mut RamaTransparentProxyEngine) -> u64;
    _ = rama_transparent_proxy_engine_new_udp_session
        as unsafe extern "C" fn(
            *mut RamaTransparentProxyEngine,
            *const RamaTransparentProxyFlowMeta,
            RamaTransparentProxyUdpSessionCallbacks,
        ) -> RamaTransparentProxyUdpSessionResult;
    let _demand: Option<unsafe extern "C" fn(*mut std::ffi::c_void, u64)> =
        RamaTransparentProxyUdpSessionCallbacks {
            context: std::ptr::null_mut(),
            on_server_datagram: None,
            on_client_read_demand: None,
            on_server_closed: None,
        }
        .on_client_read_demand;
}

#[test]
fn macro_generates_promote_ffi_symbols() {
    _ = rama_transparent_proxy_tcp_session_register_promote_callbacks
        as unsafe extern "C" fn(
            *mut RamaTransparentProxyTcpSession,
            RamaTransparentProxyTcpPromoteCallbacks,
        );
    _ = rama_transparent_proxy_tcp_session_confirm_promoted
        as unsafe extern "C" fn(
            *mut RamaTransparentProxyTcpSession,
            u8,
            *const ::std::ffi::c_char,
            usize,
        );
}

fn no_udp_callbacks() -> RamaTransparentProxyUdpSessionCallbacks {
    RamaTransparentProxyUdpSessionCallbacks {
        context: std::ptr::null_mut(),
        on_server_datagram: None,
        on_client_read_demand: None,
        on_server_closed: None,
    }
}

fn unknown_protocol_meta() -> RamaTransparentProxyFlowMeta {
    let endpoint = || TransparentFlowEndpoint {
        host_utf8: std::ptr::null(),
        host_utf8_len: 0,
        port: 0,
    };
    RamaTransparentProxyFlowMeta {
        protocol: 0xDEAD_BEEF,
        remote_endpoint: endpoint(),
        local_endpoint: endpoint(),
        source_app_signing_identifier_utf8: std::ptr::null(),
        source_app_signing_identifier_utf8_len: 0,
        source_app_bundle_identifier_utf8: std::ptr::null(),
        source_app_bundle_identifier_utf8_len: 0,
        source_app_audit_token_bytes: std::ptr::null(),
        source_app_audit_token_bytes_len: 0,
        source_app_pid: 0,
        source_app_pid_is_set: false,
        remote_hostname_utf8: std::ptr::null(),
        remote_hostname_utf8_len: 0,
        local_interface_name_utf8: std::ptr::null(),
        local_interface_name_utf8_len: 0,
        local_interface_index: 0,
        local_interface_index_is_set: false,
        local_interface_type: 0,
        local_interface_type_is_set: false,
        is_bound: false,
        is_bound_is_set: false,
    }
}

#[test]
fn null_engine_blocks_udp_and_passes_tcp_through() {
    // SAFETY: a null engine and a null meta are allowed; no callback is set.
    let udp = unsafe {
        rama_transparent_proxy_engine_new_udp_session(
            std::ptr::null_mut(),
            std::ptr::null(),
            no_udp_callbacks(),
        )
    };
    assert_eq!(udp.action, RamaTransparentProxyFlowAction::Blocked);
    assert!(udp.session.is_null());

    // SAFETY: as above.
    let tcp = unsafe {
        rama_transparent_proxy_engine_new_tcp_session(
            std::ptr::null_mut(),
            std::ptr::null(),
            RamaTransparentProxyTcpSessionCallbacks {
                context: std::ptr::null_mut(),
                on_server_bytes: None,
                on_server_closed: None,
                on_client_read_demand: None,
            },
        )
    };
    assert_eq!(tcp.action, RamaTransparentProxyFlowAction::Passthrough);
    assert!(tcp.session.is_null());
}

#[test]
fn unknown_protocol_udp_meta_blocks_by_default() {
    let engine = {
        let _build = ENGINE_BUILD.lock();
        rama_transparent_proxy_engine_new()
    };
    assert!(!engine.is_null());
    let meta = unknown_protocol_meta();
    // SAFETY: `engine` is live, `meta` outlives the call and no callback is set.
    let udp = unsafe {
        rama_transparent_proxy_engine_new_udp_session(engine, &raw const meta, no_udp_callbacks())
    };
    assert_eq!(udp.action, RamaTransparentProxyFlowAction::Blocked);
    assert!(udp.session.is_null());
    // SAFETY: `engine` is live and not used afterwards.
    unsafe { rama_transparent_proxy_engine_free(engine) };
}

#[test]
fn initialization_panic_is_contained_at_c_boundary() {
    INIT_SHOULD_PANIC.store(true, Ordering::SeqCst);
    // SAFETY: a null config is allowed.
    assert!(!unsafe { rama_transparent_proxy_initialize(std::ptr::null()) });
}

#[test]
fn engine_build_panic_is_contained_at_c_boundary() {
    let _build = ENGINE_BUILD.lock();
    CONFIG_SHOULD_PANIC.store(true, Ordering::SeqCst);
    let engine = rama_transparent_proxy_engine_new();
    assert!(engine.is_null());

    let engine = rama_transparent_proxy_engine_new();
    assert!(!engine.is_null());
    assert_eq!(
        // SAFETY: `engine` is a live handle used only on this thread.
        unsafe { rama_transparent_proxy_engine_udp_idle_timeout_ms(engine) },
        0
    );
    // SAFETY: `engine` is live and not used afterwards.
    unsafe { rama_transparent_proxy_engine_free(engine) };
}
