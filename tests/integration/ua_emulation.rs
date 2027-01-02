use rama::extensions::{Egress, Extension, Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::Request;
use rama::http::client::HttpConnectorLayer;
use rama::http::fingerprint::Ja4H;
use rama::http::proto::h2::frame::{
    EarlyFrame, EarlyFrameCapture, EarlyFrameStreamContext, Setting, Settings,
};
use rama::http::server::HttpServer;
use rama::http::{Body, Response};
use rama::http::{HeaderMap, HeaderName, HeaderValue};
use rama::http::{Method, Version};
use rama::net::{
    client::{ConnectorTarget, EstablishedClientConnection},
    ip::{
        IpFamily,
        io::{PacketReceiver, PacketReceiverExt, PacketSenderExt, memory::linked_pair},
        profile::{Header, IpProfile},
    },
    transport::TransportProtocol,
};
use rama::service::service_fn;
use rama::tcp::{
    fingerprint::TcpFingerprint,
    userspace::{
        Handshake, Layout, Policy, Role, Stack,
        capture::{PacketShape, Trace},
    },
};
use rama::tls::boring::client::TlsConnector;
use rama::tls::boring::client::profile::compiler::ConnectionProfileCompiler;
use rama::tls::boring::server::TlsAcceptorLayer;
use rama::tls::client::ClientHello;
use rama::tls::client::parse_client_hello;
use rama::tls::client::{ServerVerifyMode, TlsClientConfig};
use rama::tls::fingerprint::Ja4;
use rama::tls::server::TlsServerConfig;
#[cfg(feature = "ua-embed-profiles")]
use rama::ua::layer::emulate::SelectedUserAgentProfile;
use rama::ua::layer::emulate::{
    ProfileEmulateHttpConnectModifier, ProfileEmulateHttpRequestModifierLayer, ProfileEmulateLayer,
};
use rama::ua::profile::analysis::profile::{ProfileAnalysisLimits, analyze_profile_evidence};
use rama::ua::profile::capture::CAPTURE_REVISION;
use rama::ua::profile::capture::completeness::ProfileCaptureCompleteness;
use rama::ua::profile::capture::headers::HeaderCapturePolicy;
use rama::ua::profile::capture::http2::{H2Capture, H2CaptureLimits};
use rama::ua::profile::capture::joint::{
    CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture,
};
use rama::ua::profile::capture::observation::ProfileCapture;
use rama::ua::profile::capture::tls::{TlsCapture, TlsCaptureLimits, TlsCaptureTransport};
use rama::ua::profile::capture::transport::{
    Opening, Provenance, Sender, TransportCapture, TransportKey,
};
use rama::ua::profile::evidence::collector::ProfileEvidenceCollector;
use rama::ua::profile::evidence::transaction::CaptureRunId;
use rama::ua::profile::model::identity::{ConnectionContext, FetchContext, FlowKey, ProfileKey};
use rama::ua::profile::model::runtime_hints::RequestInitiator;
use rama::ua::profile::model::ua::UserAgentProfile;
use rama::ua::profile::replay::connection::transport::{Applied, TcpConnector, WithTransport};
use rama::ua::profile::selection::database::UserAgentDatabase;
use rama::ua::{PlatformKind, UserAgent, UserAgentKind};
use rama::{Layer, Service};
use rama_http::layer::version_adapter::RequestVersionAdapter;
use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
#[cfg(feature = "ua-embed-profiles")]
use std::sync::atomic::AtomicUsize;
use std::time::Duration;
#[cfg(feature = "ua-embed-profiles")]
use tokio::task::JoinSet;
use tokio::{io::duplex, sync::oneshot, time::timeout};

#[derive(Debug)]
struct TestCase {
    description: &'static str,
    uri: &'static str,
    ua_kind: UserAgentKind,
    ua_platform: Option<PlatformKind>,
    ua_version: Option<usize>,
    tls_client_hello_data: &'static [u8],
    h2_headers_navigate: HeaderMap,
    expected: TestCaseExpected,
}

#[derive(Debug, Clone, Copy)]
struct TestCaseExpected {
    ja4: &'static str,
    ja4h: &'static str,
}

#[tokio::test]
async fn test_ua_emulation() {
    let test_cases = [
        TestCase {
            description: "MacOS Firefox 135 at 2025-03-09 @ https://echo.ramaproxy.org",
            uri: "https://echo.ramaproxy.org",
            ua_kind: UserAgentKind::Firefox,
            ua_platform: Some(PlatformKind::MacOS),
            ua_version: Some(135),
            tls_client_hello_data: &[
                0x03, 0x03, 0x6e, 0x28, 0x6d, 0x09, 0x00, 0xef, 0xbc, 0xf9, 0x0b, 0xbd, 0x5a, 0x4b,
                0xbf, 0xe7, 0xfb, 0x3c, 0x1a, 0x17, 0xc0, 0xfe, 0x9e, 0x6a, 0x44, 0xea, 0x84, 0x1c,
                0x87, 0xbb, 0x19, 0xc7, 0xc2, 0x63, 0x20, 0xc8, 0xf0, 0x5d, 0x66, 0x66, 0x55, 0x11,
                0x0a, 0x15, 0xd2, 0x2c, 0x77, 0x36, 0x1d, 0x18, 0x54, 0x6e, 0x85, 0x45, 0x43, 0xe1,
                0x4b, 0x8f, 0x79, 0xfd, 0x19, 0xa0, 0x5b, 0x74, 0x3b, 0xfd, 0x60, 0x00, 0x22, 0x13,
                0x01, 0x13, 0x03, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0,
                0x2c, 0xc0, 0x30, 0xc0, 0x0a, 0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x14, 0x00, 0x9c, 0x00,
                0x9d, 0x00, 0x2f, 0x00, 0x35, 0x01, 0x00, 0x06, 0xfb, 0x00, 0x00, 0x00, 0x17, 0x00,
                0x15, 0x00, 0x00, 0x12, 0x65, 0x63, 0x68, 0x6f, 0x2e, 0x72, 0x61, 0x6d, 0x61, 0x70,
                0x72, 0x6f, 0x78, 0x79, 0x2e, 0x6f, 0x72, 0x67, 0x00, 0x17, 0x00, 0x00, 0xff, 0x01,
                0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x10, 0x00, 0x0e, 0x11, 0xec, 0x00, 0x1d, 0x00,
                0x17, 0x00, 0x18, 0x00, 0x19, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0b, 0x00, 0x02, 0x01,
                0x00, 0x00, 0x23, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, 0x68, 0x32,
                0x08, 0x68, 0x74, 0x74, 0x70, 0x2f, 0x31, 0x2e, 0x31, 0x00, 0x05, 0x00, 0x05, 0x01,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x22, 0x00, 0x0a, 0x00, 0x08, 0x04, 0x03, 0x05, 0x03,
                0x06, 0x03, 0x02, 0x03, 0x00, 0x12, 0x00, 0x00, 0x00, 0x33, 0x05, 0x2f, 0x05, 0x2d,
                0x11, 0xec, 0x04, 0xc0, 0x08, 0x87, 0x91, 0xd4, 0xcc, 0x79, 0xc2, 0x4c, 0x1d, 0xc1,
                0xd5, 0xa1, 0xfb, 0x64, 0x6b, 0x79, 0x1b, 0x8d, 0xb5, 0xcc, 0x7a, 0xd9, 0x5b, 0x90,
                0xa4, 0x63, 0x1f, 0xd7, 0x16, 0x65, 0x11, 0x50, 0x44, 0xe6, 0x0a, 0x32, 0xef, 0x01,
                0x4d, 0xaf, 0xb7, 0xc0, 0xdd, 0x11, 0xaf, 0xf3, 0x77, 0x69, 0x2b, 0xa2, 0x41, 0xf6,
                0x23, 0x83, 0xd1, 0xaa, 0x81, 0xe5, 0xc6, 0x4a, 0xe6, 0x81, 0x65, 0x21, 0x19, 0x25,
                0xf0, 0x91, 0x29, 0xfc, 0xda, 0x07, 0x57, 0x21, 0x25, 0x7b, 0x34, 0x29, 0xd5, 0xf9,
                0xc1, 0xd7, 0x32, 0x03, 0x26, 0xb4, 0x0d, 0x98, 0x47, 0x42, 0xef, 0x0c, 0x2d, 0x59,
                0x35, 0xa6, 0xa5, 0xb9, 0x3e, 0x64, 0x57, 0xb1, 0x8a, 0x4b, 0xbb, 0x71, 0x18, 0xb4,
                0xec, 0x69, 0xa2, 0x90, 0xd0, 0xb9, 0x2a, 0xf0, 0x41, 0x49, 0x2c, 0x1f, 0x3f, 0x91,
                0x6a, 0x8e, 0x70, 0x53, 0xa8, 0xf9, 0x7e, 0x02, 0x06, 0x67, 0x97, 0x91, 0x4d, 0xd9,
                0x92, 0x46, 0x92, 0xbb, 0x00, 0xd4, 0xf6, 0x95, 0xe7, 0x80, 0x60, 0x50, 0x01, 0xbf,
                0x5d, 0xf2, 0xb3, 0x09, 0x5c, 0x79, 0x8b, 0x23, 0x22, 0x2f, 0x29, 0xc6, 0x77, 0xe8,
                0x64, 0xa1, 0xec, 0x61, 0xe9, 0x59, 0x1b, 0xb2, 0x50, 0x2d, 0x1b, 0x00, 0x79, 0x90,
                0x3b, 0x8e, 0xa5, 0xa8, 0xb9, 0x63, 0x55, 0x8f, 0x96, 0x72, 0x3b, 0x5e, 0xb9, 0xc2,
                0xe9, 0x4a, 0x30, 0x35, 0x1b, 0xcf, 0x3a, 0x1c, 0x1a, 0x69, 0x72, 0x48, 0x3b, 0x0c,
                0x9c, 0x60, 0x5b, 0x45, 0xf9, 0x57, 0x9e, 0x08, 0x60, 0x75, 0xb8, 0x55, 0xcc, 0xe8,
                0x85, 0xa5, 0xdb, 0x7c, 0x47, 0x25, 0x54, 0x0a, 0x91, 0x58, 0x7e, 0xb0, 0x05, 0xa7,
                0x69, 0x71, 0x82, 0x7c, 0x54, 0x57, 0xa7, 0x46, 0xad, 0xdd, 0x0a, 0x53, 0xa4, 0xe6,
                0x47, 0x9d, 0xe5, 0x8d, 0x37, 0xe9, 0x9b, 0x6c, 0x01, 0x8e, 0x49, 0x77, 0xcb, 0x67,
                0xc9, 0x0f, 0xcd, 0xb7, 0x9c, 0xc2, 0x3c, 0xab, 0x5e, 0x10, 0xcf, 0x1a, 0x00, 0x77,
                0x93, 0xda, 0x0d, 0xa1, 0xa5, 0xb7, 0x56, 0xa0, 0x3e, 0xcf, 0xcc, 0x6c, 0x2d, 0x40,
                0x26, 0x1e, 0x8c, 0x29, 0x62, 0x5b, 0x54, 0x9e, 0x15, 0x05, 0xeb, 0xfb, 0x53, 0xb2,
                0x00, 0x1f, 0xa9, 0x92, 0xbf, 0xf2, 0xe8, 0x8f, 0x41, 0xe7, 0xc5, 0x7b, 0x3c, 0x1f,
                0xcb, 0xd4, 0x44, 0x7c, 0x25, 0x5e, 0x04, 0xb5, 0x99, 0x65, 0x7c, 0x01, 0x94, 0x85,
                0x52, 0xd3, 0xc8, 0x8d, 0xfb, 0xc3, 0xc3, 0xeb, 0x92, 0x51, 0xdc, 0xab, 0x61, 0x24,
                0x88, 0x64, 0xb9, 0x1a, 0x15, 0xde, 0xd3, 0x8b, 0xff, 0xa6, 0xa6, 0x9f, 0x53, 0x75,
                0x0d, 0x81, 0x7f, 0x1e, 0x9a, 0x8a, 0x7a, 0x06, 0x95, 0xdf, 0x05, 0x16, 0xa7, 0x9b,
                0x12, 0xd3, 0x97, 0x69, 0xe2, 0xc3, 0xa1, 0x50, 0x31, 0x0b, 0x9d, 0x66, 0xcb, 0x06,
                0x93, 0x39, 0x83, 0x48, 0xac, 0xf9, 0x80, 0x15, 0x0e, 0xb6, 0x9a, 0xec, 0xdc, 0x18,
                0x89, 0xb9, 0x62, 0x6e, 0x32, 0x67, 0xde, 0xa3, 0x53, 0x0d, 0x22, 0x6f, 0xc4, 0x66,
                0xb0, 0x22, 0xc4, 0xbb, 0x72, 0x76, 0x1f, 0xcc, 0xdb, 0x33, 0x24, 0xe9, 0x45, 0x55,
                0x18, 0x31, 0x16, 0x94, 0x28, 0x22, 0x5c, 0x2f, 0xd5, 0x01, 0x13, 0x0d, 0xc4, 0x1d,
                0x4d, 0x30, 0x6a, 0x3e, 0xd8, 0x2b, 0x58, 0xd9, 0x34, 0xc2, 0x04, 0x66, 0x68, 0x1c,
                0x47, 0x3b, 0x23, 0xa1, 0x39, 0x16, 0x34, 0xce, 0x24, 0x09, 0x62, 0x11, 0xa3, 0xda,
                0xd0, 0x23, 0x90, 0x24, 0x10, 0xa9, 0x42, 0x3b, 0xa2, 0x72, 0x12, 0x22, 0xc4, 0x67,
                0x3f, 0x56, 0x81, 0x9f, 0x65, 0x8b, 0x50, 0x54, 0x62, 0x15, 0xa5, 0xc3, 0x69, 0x51,
                0xc3, 0x8a, 0x31, 0xb9, 0xd6, 0xd5, 0xb1, 0x02, 0xa1, 0x93, 0x70, 0x3c, 0x89, 0xb3,
                0x69, 0x73, 0x23, 0x31, 0x34, 0xfc, 0xd7, 0xc1, 0x34, 0x5b, 0x05, 0x8f, 0x56, 0x03,
                0xc4, 0xa2, 0x32, 0xf2, 0xfc, 0x19, 0x84, 0x85, 0xc6, 0xd4, 0xb3, 0x1d, 0x8d, 0x06,
                0x83, 0x36, 0x44, 0x37, 0x81, 0x72, 0x7b, 0xe6, 0x20, 0x85, 0x38, 0x82, 0x66, 0x6c,
                0x56, 0x39, 0xc8, 0x3b, 0x92, 0x08, 0x68, 0x8e, 0xf2, 0x2a, 0xc9, 0x5b, 0xa9, 0x4e,
                0xc2, 0x45, 0x27, 0x14, 0x47, 0x87, 0xac, 0xb0, 0xa0, 0x40, 0x59, 0xc6, 0x65, 0x41,
                0x46, 0xcb, 0xa2, 0x59, 0x38, 0x57, 0x88, 0xa9, 0x01, 0x25, 0x49, 0xb1, 0x8a, 0x87,
                0x67, 0x07, 0x8e, 0x1a, 0xc7, 0x89, 0xf7, 0x82, 0x02, 0x16, 0xac, 0x93, 0xfc, 0xa3,
                0x75, 0xcb, 0x0a, 0x1d, 0x84, 0x94, 0xc5, 0x8a, 0xce, 0xc3, 0x17, 0x81, 0x02, 0x9c,
                0xa5, 0xb7, 0xf8, 0x02, 0x17, 0x75, 0x0b, 0x1b, 0xb9, 0x9d, 0x6b, 0x8c, 0x7f, 0x46,
                0x90, 0x67, 0xef, 0x0c, 0xa4, 0xa5, 0xf7, 0x3d, 0x14, 0x9c, 0x1e, 0x7f, 0x6a, 0x3d,
                0x66, 0x73, 0x91, 0xae, 0x68, 0x75, 0x1e, 0xd5, 0xc0, 0x99, 0xac, 0x5f, 0x35, 0xd7,
                0xbd, 0xe3, 0x9c, 0x1c, 0x45, 0x36, 0x18, 0x2a, 0x0a, 0xd0, 0x2b, 0xb6, 0xab, 0x92,
                0x27, 0x0c, 0x71, 0x64, 0x19, 0x8c, 0x53, 0xb7, 0x5c, 0x43, 0x12, 0x25, 0xc8, 0xc6,
                0xeb, 0xa7, 0x43, 0xe1, 0x15, 0x27, 0xfa, 0x66, 0x96, 0x25, 0xa0, 0x47, 0x36, 0x50,
                0x34, 0xd4, 0x48, 0x1c, 0x36, 0x95, 0x04, 0x36, 0x4c, 0xa6, 0x3c, 0x62, 0x1d, 0x66,
                0xc4, 0x10, 0x3c, 0xd4, 0x54, 0x69, 0x9c, 0x49, 0x96, 0x35, 0x50, 0x29, 0xa9, 0x4c,
                0x14, 0xf2, 0x4c, 0x13, 0xb8, 0x51, 0x35, 0x66, 0x3d, 0x69, 0x6b, 0x4f, 0x2b, 0x32,
                0x23, 0xdd, 0x64, 0x7f, 0x79, 0xb8, 0xa8, 0xff, 0xdb, 0xbd, 0x5e, 0x87, 0x19, 0x35,
                0xb7, 0x6e, 0xaf, 0x5b, 0x89, 0xe6, 0x1b, 0x55, 0x6e, 0xb5, 0x20, 0x24, 0x94, 0xcb,
                0xfc, 0x59, 0x8f, 0xea, 0x54, 0xab, 0xbf, 0x30, 0xcf, 0xb3, 0x7c, 0xb3, 0xde, 0x82,
                0x20, 0xfb, 0xa2, 0xba, 0xda, 0x4b, 0x1e, 0xa7, 0xa7, 0x52, 0x31, 0xc5, 0x88, 0x1d,
                0x3a, 0x22, 0xc6, 0x10, 0x6f, 0x31, 0xc6, 0x32, 0x97, 0x39, 0x05, 0xa5, 0xa8, 0x26,
                0xc9, 0x7b, 0xb1, 0x01, 0xf1, 0xa4, 0x9a, 0x16, 0x1e, 0x88, 0xf4, 0x7e, 0xd4, 0xaa,
                0x7c, 0x3e, 0xe2, 0x47, 0x9e, 0x8a, 0x82, 0x84, 0xc6, 0x1b, 0xf5, 0x82, 0xc7, 0x05,
                0xb4, 0x98, 0xb1, 0xfc, 0x78, 0x6e, 0x4b, 0xb5, 0x8e, 0xeb, 0x2d, 0xfb, 0x12, 0x8a,
                0x2c, 0xf7, 0x75, 0x5d, 0x22, 0xbb, 0x34, 0x1a, 0xce, 0x46, 0x55, 0x4e, 0xec, 0x6a,
                0x35, 0x64, 0x13, 0x21, 0x21, 0x61, 0x8e, 0xf6, 0x46, 0xc4, 0x94, 0xe8, 0xbc, 0x64,
                0x3c, 0x06, 0x28, 0xf1, 0x33, 0x0c, 0xc7, 0x12, 0x40, 0xab, 0xa4, 0xab, 0x67, 0x2d,
                0x1a, 0x30, 0x03, 0xff, 0x18, 0xa0, 0x9a, 0x47, 0x7a, 0x38, 0x34, 0x85, 0xae, 0xd7,
                0xc7, 0x7b, 0x68, 0x34, 0x44, 0xa7, 0xa7, 0x59, 0xc4, 0x42, 0xae, 0x63, 0x4a, 0x4b,
                0x79, 0x07, 0x92, 0x4a, 0x29, 0x5d, 0x7c, 0x4e, 0x21, 0x44, 0xc8, 0x68, 0xa5, 0x35,
                0x15, 0xe9, 0x02, 0xb8, 0xc0, 0x7b, 0xe0, 0x04, 0x7b, 0x96, 0xb5, 0xa7, 0xd3, 0x05,
                0x6c, 0x14, 0xa7, 0xbc, 0x54, 0x75, 0x13, 0x8e, 0x45, 0x03, 0x49, 0x44, 0x60, 0x78,
                0x77, 0x8f, 0x9f, 0x56, 0x1c, 0x02, 0x62, 0xcf, 0x8e, 0x86, 0xbe, 0xe7, 0x40, 0x8e,
                0xdc, 0x96, 0xc1, 0xbd, 0x65, 0x5b, 0x45, 0x0c, 0xc5, 0xd1, 0xd3, 0xbc, 0xed, 0x94,
                0x80, 0x14, 0xeb, 0x7c, 0xf1, 0xca, 0x1f, 0x25, 0xbc, 0x00, 0xeb, 0x03, 0x94, 0xd7,
                0x51, 0x33, 0x75, 0x41, 0x4b, 0x58, 0x02, 0x35, 0x78, 0xf3, 0x9a, 0xc7, 0x30, 0x92,
                0xfc, 0xa5, 0x24, 0x9a, 0x71, 0x5a, 0x92, 0x27, 0xce, 0xd7, 0xfc, 0x4e, 0xfd, 0xe7,
                0xa1, 0x35, 0xd3, 0x5b, 0x78, 0xa3, 0x2e, 0xd3, 0x74, 0x7e, 0xa3, 0xf3, 0x0b, 0xb1,
                0x47, 0x0d, 0x1f, 0xcc, 0x36, 0xb8, 0xf7, 0xc3, 0x5c, 0x67, 0x43, 0x24, 0x45, 0x1d,
                0x1e, 0xf8, 0x50, 0xd0, 0x93, 0x25, 0x98, 0x59, 0x4d, 0xb2, 0x57, 0x60, 0x7d, 0xe5,
                0xba, 0xe9, 0x72, 0x3d, 0xe2, 0xe1, 0x73, 0xb7, 0x4c, 0x78, 0x90, 0x55, 0x17, 0xc4,
                0xf0, 0x71, 0xdd, 0x4c, 0x33, 0x3b, 0xa7, 0x49, 0x70, 0x15, 0x52, 0xe7, 0xe1, 0x39,
                0x9b, 0x29, 0x52, 0x16, 0x8a, 0x69, 0x49, 0xa9, 0x6d, 0xde, 0xf1, 0x24, 0x87, 0xf3,
                0xbe, 0xa9, 0x93, 0x0b, 0x8a, 0x8b, 0x76, 0x48, 0x84, 0x86, 0x6c, 0xd4, 0x73, 0xe3,
                0x5a, 0x41, 0xde, 0x4c, 0xcd, 0x2d, 0x35, 0xa0, 0x88, 0x3e, 0x77, 0xce, 0x0f, 0xe1,
                0xc3, 0x95, 0x10, 0x82, 0x3a, 0xa7, 0x4c, 0x0e, 0xef, 0xf7, 0xc0, 0xb9, 0x43, 0xe8,
                0xf7, 0xe4, 0x03, 0x8b, 0xcf, 0x72, 0xbd, 0x14, 0xab, 0xbb, 0x3c, 0xd2, 0xc9, 0x28,
                0x1c, 0x1a, 0x87, 0xab, 0x65, 0x82, 0x14, 0xda, 0xba, 0x04, 0xf4, 0xb4, 0x37, 0xbc,
                0x91, 0x81, 0xcb, 0x48, 0x99, 0x7a, 0xbc, 0xda, 0x9c, 0x81, 0x00, 0x10, 0x4c, 0x48,
                0x06, 0x2e, 0x00, 0x1d, 0x00, 0x20, 0xc9, 0x28, 0x1c, 0x1a, 0x87, 0xab, 0x65, 0x82,
                0x14, 0xda, 0xba, 0x04, 0xf4, 0xb4, 0x37, 0xbc, 0x91, 0x81, 0xcb, 0x48, 0x99, 0x7a,
                0xbc, 0xda, 0x9c, 0x81, 0x00, 0x10, 0x4c, 0x48, 0x06, 0x2e, 0x00, 0x17, 0x00, 0x41,
                0x04, 0x49, 0xbd, 0xf3, 0x99, 0xf4, 0x5d, 0x8a, 0x73, 0x94, 0xcb, 0x53, 0x20, 0x86,
                0x93, 0x02, 0x5d, 0x91, 0x08, 0x17, 0xaa, 0xce, 0x10, 0xa9, 0xbb, 0xde, 0x85, 0xd1,
                0xe2, 0x5c, 0x59, 0x0a, 0xca, 0x2e, 0xec, 0x7b, 0xd9, 0xf2, 0x67, 0x85, 0xe5, 0xb2,
                0x3d, 0x3f, 0x98, 0x86, 0x42, 0x90, 0x73, 0xcf, 0xe3, 0x6f, 0xa2, 0x53, 0xc3, 0x7d,
                0x3c, 0xae, 0xd3, 0x16, 0x8c, 0xde, 0xa8, 0x22, 0x95, 0x00, 0x2b, 0x00, 0x05, 0x04,
                0x03, 0x04, 0x03, 0x03, 0x00, 0x0d, 0x00, 0x18, 0x00, 0x16, 0x04, 0x03, 0x05, 0x03,
                0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01,
                0x02, 0x03, 0x02, 0x01, 0x00, 0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02,
                0x40, 0x01, 0x00, 0x1b, 0x00, 0x07, 0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0xfe,
                0x0d, 0x01, 0x19, 0x00, 0x00, 0x01, 0x00, 0x03, 0xb6, 0x00, 0x20, 0xd9, 0x62, 0x90,
                0x3a, 0xfe, 0xd8, 0x30, 0x61, 0xe5, 0x78, 0x34, 0xe2, 0x7e, 0x81, 0xd5, 0x11, 0x1c,
                0xa8, 0x13, 0x4b, 0xfd, 0xbc, 0x0d, 0x56, 0x74, 0x31, 0xd3, 0xd0, 0x7a, 0xb1, 0x71,
                0x08, 0x00, 0xef, 0xba, 0x01, 0x6c, 0x16, 0x4b, 0xf6, 0xaa, 0x2e, 0xd9, 0x4e, 0x1f,
                0x2f, 0x23, 0x42, 0x47, 0x54, 0x50, 0x55, 0xfa, 0x82, 0xcf, 0xb6, 0xed, 0x58, 0x7c,
                0x94, 0x14, 0xc1, 0x6e, 0x15, 0x2e, 0xe1, 0x0a, 0x1f, 0xec, 0x92, 0x80, 0xc1, 0x85,
                0xad, 0xa0, 0x25, 0x67, 0xee, 0x6b, 0x30, 0xee, 0x0e, 0xd6, 0x81, 0x62, 0x24, 0x12,
                0xc8, 0x4a, 0x75, 0x1b, 0x04, 0x83, 0x04, 0x75, 0xfd, 0x3b, 0xd3, 0x0b, 0xa3, 0x03,
                0x6c, 0x0c, 0xa1, 0x40, 0x12, 0xfa, 0x82, 0x7d, 0xfa, 0x4b, 0x33, 0x0a, 0x68, 0x79,
                0x5b, 0xa2, 0x59, 0xf1, 0x3b, 0xbc, 0xf8, 0xf8, 0x33, 0x5d, 0x9a, 0x7e, 0xd2, 0x01,
                0x0b, 0x4e, 0x5c, 0x6e, 0xd6, 0xd5, 0x7e, 0x9a, 0x4c, 0x99, 0xaa, 0x47, 0xd0, 0xf7,
                0x75, 0xd7, 0x3b, 0x14, 0x55, 0x21, 0x9f, 0xcf, 0x59, 0x22, 0xf3, 0x07, 0x11, 0x9e,
                0x51, 0xa9, 0xba, 0x73, 0x9c, 0xea, 0x11, 0xc8, 0x03, 0xf6, 0x8e, 0x31, 0x65, 0x6c,
                0xc2, 0x26, 0x00, 0xa5, 0xb5, 0xfb, 0xa0, 0x2f, 0x6b, 0xac, 0x04, 0x51, 0x53, 0x41,
                0xa0, 0xee, 0xad, 0xc6, 0x93, 0xc6, 0x78, 0xc9, 0xd0, 0x6a, 0xf0, 0xcc, 0x97, 0x14,
                0x20, 0x4d, 0x94, 0x1d, 0xf5, 0xa6, 0x82, 0x37, 0xfa, 0xbd, 0xe9, 0x02, 0x37, 0x69,
                0x28, 0x86, 0x77, 0x08, 0x3c, 0xd1, 0xd0, 0xed, 0xad, 0x7c, 0x78, 0xa3, 0xdb, 0xe9,
                0x29, 0x29, 0x74, 0xe3, 0x0a, 0x79, 0x70, 0x30, 0xd4, 0xfd, 0x34, 0x63, 0xa9, 0xd6,
                0x71, 0xe0, 0x8e, 0x6a, 0x59, 0x69, 0x63, 0xcc, 0x43, 0x81, 0x25, 0xe1, 0x0e, 0xf2,
                0x0d, 0xe1, 0xb5, 0x92, 0xab, 0xe0, 0xc1, 0x87, 0x41, 0xf9, 0x55, 0xba, 0x68, 0x4d,
                0x70, 0x73, 0x79, 0x80,
            ],
            h2_headers_navigate: [
                            (HeaderName::from_static("user-agent"), HeaderValue::from_static("Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0) Gecko/20100101 Firefox/135.0")),
                            (HeaderName::from_static("accept"), HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")),
                            (HeaderName::from_static("accept-language"), HeaderValue::from_static("en-US,en;q=0.5")),
                            (HeaderName::from_static("accept-encoding"), HeaderValue::from_static("gzip, deflate, br, zstd")),
                            (HeaderName::from_static("upgrade-insecure-requests"), HeaderValue::from_static("1")),
                            (HeaderName::from_static("sec-fetch-dest"), HeaderValue::from_static("document")),
                            (HeaderName::from_static("sec-fetch-mode"), HeaderValue::from_static("navigate")),
                            (HeaderName::from_static("sec-fetch-site"), HeaderValue::from_static("none")),
                            (HeaderName::from_static("sec-fetch-user"), HeaderValue::from_static("?1")),
                            (HeaderName::from_static("dnt"), HeaderValue::from_static("1")),
                            (HeaderName::from_static("sec-gpc"), HeaderValue::from_static("1")),
                            (HeaderName::from_static("priority"), HeaderValue::from_static("u=0, i")),
                            (HeaderName::from_static("te"), HeaderValue::from_static("trailers")),
                        ].into_iter().collect(),
            expected: TestCaseExpected {
                ja4: "t13d1717h2_5b57614c22b0_3cbfd9057e0d",
                ja4h: "ge20nn13enus_dee81a311bfc_000000000000_000000000000",
            },
        },
    ];

    for test_case in test_cases {
        let expected = test_case.expected;
        let description = test_case.description;

        #[derive(Debug, Clone, Extension)]
        struct State {
            expected: TestCaseExpected,
            description: &'static str,
        }

        async fn server_svc_fn(req: Request) -> Result<Response, Infallible> {
            let state = req.extensions().get_ref::<State>().unwrap();
            let expected = state.expected;
            let description = state.description;

            println!("server receives {description}: {expected:?}");

            let ja4h = Ja4H::compute(&req).expect(description);
            println!("server receives {description}: ja4h: {ja4h:?}");
            assert_eq!(ja4h.to_string(), expected.ja4h, "{description}");

            let ja4 = Ja4::compute(req.extensions()).expect(description);
            println!("server receives {description}: ja4: {ja4:?}");
            assert_eq!(ja4.to_string(), expected.ja4, "{description}");

            // The profile's HTTP/2 startup reaches the wire of the connection it was prepared for.
            let settings = req
                .extensions()
                .get_ref::<EarlyFrameCapture>()
                .and_then(|capture| {
                    capture.iter().find_map(|frame| match frame {
                        EarlyFrame::Settings(settings) => settings.observation.clone(),
                        _ => None,
                    })
                })
                .map(|observation| observation.entries.to_vec())
                .unwrap_or_default();
            assert!(
                settings.contains(&marked_setting()),
                "{description}: {settings:?}"
            );

            Ok(Response::new(Body::empty()))
        }

        let client_hello = parse_client_hello(test_case.tls_client_hello_data).expect(description);

        let user_agent = test_case.h2_headers_navigate["user-agent"]
            .to_str()
            .unwrap()
            .to_owned();
        let profile = captured_profile(
            &user_agent,
            &client_hello,
            &marked_early_frames(),
            &test_case.h2_headers_navigate,
            None,
        );
        assert_eq!(profile.ua_kind, Some(test_case.ua_kind), "{description}");
        assert_eq!(profile.platform, test_case.ua_platform, "{description}");
        assert_eq!(profile.ua_version, test_case.ua_version, "{description}");
        let database: UserAgentDatabase = [profile].into_iter().collect();

        let client = ProfileEmulateLayer::new(Arc::new(database)).into_layer(service_fn(
            async |req: Request| {
                let tls_config =
                    TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
                tls_config.write_to(req.extensions());
                let connector = HttpConnectorLayer::default().into_layer(
                    ProfileEmulateHttpConnectModifier::new(RequestVersionAdapter::new(
                        TlsConnector::secure(MockConnectorService::new(service_fn(server_svc_fn))),
                    ))
                    .with_connection_compiler(ConnectionProfileCompiler::new(tls_config)),
                );

                let EstablishedClientConnection { input: req, conn } =
                    connector.serve(req).await.expect(description);

                req.extensions().insert(Egress(conn.extensions().clone()));

                let svc = ProfileEmulateHttpRequestModifierLayer.layer(conn);
                Ok::<_, Infallible>(svc.serve(req).await.expect(description))
            },
        ));

        let server_extensions = Extensions::new();
        server_extensions.insert(State {
            expected,
            description,
        });

        // `te` is request-owned in captured profiles, so the caller supplies it.
        let req = Request::builder()
            .uri(test_case.uri)
            .header("te", "trailers")
            .extension(ServerExtensions(server_extensions))
            .body(Body::empty())
            .unwrap();

        client.serve(req).await.expect(description);

        let state = State {
            expected,
            description,
        };
        Box::pin(correlated_tls(
            &test_case,
            &user_agent,
            &client_hello,
            service_fn(move |req: Request| {
                req.extensions().insert(state.clone());
                server_svc_fn(req)
            }),
        ))
        .await;
    }
}

#[cfg(feature = "ua-embed-profiles")]
#[tokio::test]
#[ignore = "slow: emulates every embedded browser profile"]
async fn test_ua_browser_profiles_are_all_resulting_in_correct_traffic_flow() {
    // Every embedded profile recorded with a navigation over TLS, emulated one at a time.
    let embedded = UserAgentDatabase::try_embedded().unwrap();
    let ua_db: UserAgentDatabase = embedded
        .iter()
        .filter(|profile| {
            let capabilities = profile.capabilities();
            capabilities.tls_tcp
                && profile.recorded_request_headers().iter().any(|recorded| {
                    recorded.initiator == Some(RequestInitiator::Navigate)
                        && recorded.method == Method::GET
                        && matches!(recorded.version, Version::HTTP_11 | Version::HTTP_2)
                })
        })
        .cloned()
        .collect();
    assert!(!ua_db.is_empty(), "no profiles found");

    let counter = Arc::new(AtomicUsize::new(0));

    let mut handles = JoinSet::new();
    for profile in ua_db.iter().cloned().collect::<Vec<_>>() {
        let database = Arc::new([profile.clone()].into_iter().collect::<UserAgentDatabase>());
        let counter = counter.clone();

        handles.spawn(async move {
            #[derive(Debug, Clone, Extension)]
            struct State {
                counter: Arc<AtomicUsize>,
            }

            async fn server_svc_fn(req: Request) -> Result<Response, Infallible> {
                req.extensions()
                    .get_ref::<State>()
                    .unwrap()
                    .counter
                    .fetch_add(1, std::sync::atomic::Ordering::Release);
                Ok(Response::new(Body::empty()))
            }

            let client =
                ProfileEmulateLayer::new(database).into_layer(service_fn(async |req: Request| {
                    let tls_config =
                        TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
                    tls_config.write_to(req.extensions());
                    let connector = HttpConnectorLayer::default().into_layer(
                        ProfileEmulateHttpConnectModifier::new(RequestVersionAdapter::new(
                            TlsConnector::secure(MockConnectorService::new(service_fn(
                                server_svc_fn,
                            ))),
                        ))
                        .with_connection_compiler(ConnectionProfileCompiler::new(tls_config)),
                    );

                    let profile = req
                        .extensions()
                        .get_ref::<SelectedUserAgentProfile>()
                        .unwrap();
                    let expect_msg = format!("selected profile to work: {profile:?}");

                    let EstablishedClientConnection { input: req, conn } =
                        connector.serve(req).await.expect(&expect_msg);

                    req.extensions().insert(Egress(conn.extensions().clone()));
                    let svc = ProfileEmulateHttpRequestModifierLayer.layer(conn);
                    Ok::<_, Infallible>(svc.serve(req).await.expect(&expect_msg))
                }));

            let expect_msg = format!("profile to work: {:?}", profile.ua_str());

            let server_extensions = Extensions::new();
            server_extensions.insert(State {
                counter: counter.clone(),
            });

            let req = Request::builder()
                .uri("https://www.example.com")
                .extension(ServerExtensions(server_extensions))
                .body(Body::empty())
                .expect(&expect_msg);

            client.serve(req).await.expect(&expect_msg);
        });
    }

    handles.join_all().await;

    assert_eq!(
        counter.load(std::sync::atomic::Ordering::Acquire),
        ua_db.len()
    );
}

struct MockConnectorService<S> {
    serve_svc: S,
}

impl<S: fmt::Debug> fmt::Debug for MockConnectorService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockConnectorService")
            .field("serve_svc", &self.serve_svc)
            .finish()
    }
}

impl<S> MockConnectorService<S> {
    fn new(serve_svc: S) -> Self {
        Self { serve_svc }
    }
}

#[derive(Clone, Default, Debug, Extension)]
/// [`ServerExtensions`] will be transferred from the client extensions to the server side
struct ServerExtensions(Extensions);

impl<S> Service<Request> for MockConnectorService<S>
where
    S: Service<Request, Output = Response, Error = Infallible> + Clone,
{
    type Error = S::Error;
    type Output = EstablishedClientConnection<MockSocket, Request>;

    async fn serve(&self, req: Request) -> Result<Self::Output, Self::Error> {
        let (client_socket, server_socket) = new_mock_sockets();

        if let Some(extensions) = req.extensions().get_ref::<ServerExtensions>() {
            server_socket.extensions().extend(&extensions.0);
        }

        let svc = self.serve_svc.clone();

        tokio::spawn(async move {
            let mut http = HttpServer::auto(WeakScope::detached());
            http.h2_mut().set_observe_early_frames(true);
            let server = TlsAcceptorLayer::new(TlsServerConfig::default_http().unwrap())
                .with_store_client_hello(true)
                .into_layer(http.service(svc));
            server.serve(server_socket).await.unwrap();
        });

        Ok(EstablishedClientConnection {
            input: req,
            conn: client_socket,
        })
    }
}

use rama::net::test_utils::client::MockSocket;

async fn correlated_tls(
    test: &TestCase,
    ua: &str,
    hello: &ClientHello,
    svc: impl Service<Request, Output = Response, Error = Infallible> + Clone,
) {
    const OPTIONS: &[u8] = &[2, 4, 5, 180, 1, 3, 3, 5, 1, 1, 4, 2];
    let shape = |hop_limit| PacketShape {
        ip: IpProfile {
            hop_limit,
            ..IpProfile::new(IpFamily::V4)
        },
        options: Layout::replay(&[1, 1, 1, 1]).unwrap(),
    };
    let row = TransportCapture {
        key: TransportKey {
            os: test.ua_platform.unwrap().as_str().into(),
            release: "test".into(),
            build: "test".into(),
            sender: Sender::Client,
            family: IpFamily::V4,
            protocol: TransportProtocol::Tcp,
            scenario: "h2".into(),
            path_class: "direct".into(),
            provenance: Provenance::Synthetic,
        },
        name: "test-h2".into(),
        ip: IpProfile {
            header: Header::V4 {
                dont_fragment: true,
                generate_id: true,
            },
            hop_limit: 53,
            traffic_class: Default::default(),
        },
        trace: Some(Box::new(Trace {
            ack: shape(51),
            data: shape(50),
            retry: shape(49),
            close: shape(48),
            queued_window: 2047,
            empty_window: 2048,
            opening_retry: Duration::from_secs(2),
            data_retry: Duration::from_secs(4),
            ack_delay: Duration::from_millis(32),
            timestamp_tick: None,
        })),
        opening: Opening::Tcp {
            options: Layout::replay(OPTIONS).unwrap(),
            window: 53760,
            ecn: false,
        },
    };
    let profile = captured_profile(
        ua,
        hello,
        &marked_early_frames(),
        &test.h2_headers_navigate,
        Some(&row),
    );
    let database: UserAgentDatabase = [profile].into_iter().collect();
    let expected = TcpFingerprint::from_profile(&row.tcp_policy().unwrap(), Role::Active).unwrap();
    let link = || linked_pair(32.try_into().unwrap(), 1500.try_into().unwrap());
    let (a, mut outgoing) = link();
    let (mut incoming, b) = link();
    let mut to_client = outgoing.create_sender().unwrap();
    let mut to_server = incoming.create_sender().unwrap();
    let (sent, first) = oneshot::channel();
    let (data, hello_packet) = oneshot::channel();
    let forward = tokio::spawn(async move {
        let mut bytes = [0; 1500];
        let mut sent = Some(sent);
        let mut data = Some(data);
        while let Ok(packet) = outgoing.recv(&mut bytes).await {
            let wire = &bytes[..packet.len];
            if let Some(sent) = sent.take() {
                sent.send(wire.to_vec()).unwrap();
            }
            if wire.len() > 20 + usize::from(wire[32] >> 4) * 4
                && let Some(data) = data.take()
            {
                data.send(wire.to_vec()).unwrap();
            }
            to_server.send(wire).await.unwrap();
        }
    });
    let reverse = tokio::spawn(async move {
        let mut bytes = [0; 1500];
        while let Ok(packet) = incoming.recv(&mut bytes).await {
            to_client.send(&bytes[..packet.len]).await.unwrap();
        }
    });
    let (stack, cd) = Stack::new(a, Policy::default()).unwrap();
    let (peer, sd) = Stack::new(b, Policy::default()).unwrap();
    let dst = ([192, 0, 2, 2], 443).into();
    let mut listener = peer.listen(dst, None).unwrap();
    let run = async move {
        let origin = async {
            let stream = listener.accept().await.unwrap();
            let wire = first.await.unwrap();
            assert_eq!(wire[0], 0x45);
            assert_eq!(&wire[6..10], &[0x40, 0, 53, 6]);
            assert_eq!(&wire[32..36], &[0x80, 2, 0xd2, 0]);
            assert_eq!(&wire[40..], OPTIONS);
            let syn = &Handshake::extract(&stream).unwrap().peer;
            assert_eq!(syn.header.window, 53760);
            assert_eq!(
                TcpFingerprint::compute_from_observation(syn).unwrap(),
                expected
            );
            let mut http = HttpServer::auto(WeakScope::detached());
            http.h2_mut().set_observe_early_frames(true);
            TlsAcceptorLayer::new(TlsServerConfig::default_http().unwrap())
                .with_store_client_hello(true)
                .into_layer(http.service(svc))
                .serve(stream)
                .await
                .unwrap();
        };
        let request = async {
            let tcp = TcpConnector::new(stack, ([192, 0, 2, 1], 0).into(), 1500);
            let client = ProfileEmulateLayer::new(Arc::new(database)).into_layer(service_fn(
                move |req: Request| {
                    let tcp = tcp.clone();
                    let key = row.key.clone();
                    async move {
                        req.extensions().insert(ConnectorTarget::Socket(dst.into()));
                        let config =
                            TlsClientConfig::new().with_server_verify(ServerVerifyMode::Disable);
                        config.write_to(req.extensions());
                        let connector = HttpConnectorLayer::<Body>::default().into_layer(
                            ProfileEmulateHttpConnectModifier::new(RequestVersionAdapter::new(
                                TlsConnector::secure(tcp),
                            ))
                            .with_connection_compiler(WithTransport {
                                inner: ConnectionProfileCompiler::new(config),
                                transport: key,
                            }),
                        );
                        let EstablishedClientConnection { input, conn } =
                            connector.serve(req).await.unwrap();
                        assert!(conn.extensions().contains::<Applied>());
                        input.extensions().insert(Egress(conn.extensions().clone()));
                        Ok::<_, Infallible>(
                            ProfileEmulateHttpRequestModifierLayer
                                .layer(conn)
                                .serve(input)
                                .await
                                .unwrap(),
                        )
                    }
                },
            ));
            let req = Request::builder()
                .uri(test.uri)
                .header("te", "trailers")
                .body(Body::empty())
                .unwrap();
            assert_eq!(client.serve(req).await.unwrap().status(), 200);
        };
        // Drive both queues only for this exchange. The two relay links
        // have independent EOFs and no further requests to drain.
        tokio::select! {
            result = cd.run() => panic!("client driver ended early {result:?}"),
            result = sd.run() => panic!("server driver ended early {result:?}"),
            _ = async { tokio::join!(origin, request); } => {}
        }
    };
    timeout(Duration::from_secs(10), Box::pin(run))
        .await
        .unwrap();
    let hello = hello_packet.await.unwrap();
    assert_eq!(hello[8], 50);
    assert_eq!(&hello[40..44], &[1, 1, 1, 1]);
    assert_eq!(hello[44], 22); // TLS handshake record
    forward.abort();
    reverse.abort();
}

/// A profile recorded with one TLS connection carrying `early` and a navigation under
/// each TCP HTTP version, the HTTP/2 one with `h2_headers`.
fn captured_profile(
    user_agent: &str,
    hello: &ClientHello,
    early: &EarlyFrameCapture,
    h2_headers: &HeaderMap,
    transport: Option<&TransportCapture>,
) -> UserAgentProfile {
    const DAY: u32 = 1;
    let key = ProfileKey::from_user_agent(&UserAgent::new(user_agent.to_owned()));
    let limits = ProfileAnalysisLimits::default();
    let mut collector = ProfileEvidenceCollector::new(
        &key,
        false,
        CaptureRunId::new(DAY, [0; 12]),
        [0; 32],
        DAY,
        limits,
    )
    .unwrap();
    let capture = |flow, level, slots: Vec<CapturedSlot>| ProfileCapture {
        revision: CAPTURE_REVISION,
        profile: key.clone(),
        flow,
        connection: ConnectionContext::default(),
        joint: JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level,
            slots: slots.into(),
        },
    };
    let tls_limits = TlsCaptureLimits::default();
    let h2_limits = H2CaptureLimits::default();
    let mut connection = vec![
        CapturedSlot {
            kind: CapturedSlotKind::TcpTls,
            value: TlsCapture::capture(
                ProfileCaptureCompleteness::Complete,
                TlsCaptureTransport::Tcp,
                hello,
                tls_limits,
            )
            .unwrap()
            .canonical(tls_limits)
            .unwrap(),
        },
        CapturedSlot {
            kind: CapturedSlotKind::Http2EarlyFrames,
            value: H2Capture::capture(early, h2_limits)
                .unwrap()
                .canonical(h2_limits)
                .unwrap(),
        },
    ];
    if let Some(t) = transport {
        connection.push(t.slot(2048).unwrap());
    }
    collector
        .observe(DAY, &capture(None, CaptureLevel::Connection, connection))
        .unwrap();
    let policy = HeaderCapturePolicy::default();
    for (version, headers) in [
        (Version::HTTP_11, &HeaderMap::default()),
        (Version::HTTP_2, h2_headers),
    ] {
        let flow = FlowKey::Http {
            version,
            method: Method::GET,
            initiator: Some(RequestInitiator::Navigate),
            fetch: FetchContext::from_headers(headers, limits.metadata_bytes).unwrap(),
            connection: ConnectionContext::default(),
        };
        let slots = vec![CapturedSlot {
            kind: CapturedSlotKind::Headers,
            value: policy
                .capture(ProfileCaptureCompleteness::Complete, version, headers, None)
                .unwrap()
                .canonical(&policy)
                .unwrap(),
        }];
        collector
            .observe(DAY, &capture(Some(flow), CaptureLevel::Request, slots))
            .unwrap();
    }
    UserAgentProfile::from_captured(
        analyze_profile_evidence(&collector.finish(), false, [0; 32], DAY, 1, limits).unwrap(),
    )
}

/// A SETTINGS entry no implementation sends on its own.
fn marked_setting() -> Setting {
    Setting::new(0xfefe_u16, 99)
}

fn marked_early_frames() -> EarlyFrameCapture {
    let mut recorder = EarlyFrameStreamContext::new_recorder();
    recorder.record_settings_frame(
        &Settings::from_ordered_entries([Setting::new(1_u16, 65_536), marked_setting()].into())
            .unwrap(),
    );
    recorder.freeze_recorder().unwrap()
}

fn new_mock_sockets() -> (MockSocket, MockSocket) {
    let (client, server) = duplex(1024);
    (MockSocket::new(client), MockSocket::new(server))
}
