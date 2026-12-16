//! Live checks against origins known to send HTTP/2 field values with outer
//! whitespace. Run on demand only: CI must not depend on external sites.

use rama::{
    graceful::WeakScope,
    http::{
        Version, client::EasyHttpWebClient, conn::TargetHttpVersion,
        proto::HeaderValueWhitespacePolicy, service::client::HttpClientExt as _,
    },
    tls::client::TlsClientConfig,
};

#[tokio::test]
#[ignore = "live: reaches fosdem.org over the internet"]
async fn fosdem_over_http2_with_preserved_header_value_whitespace() {
    let client = EasyHttpWebClient::connector_builder(WeakScope::detached())
        .with_default_tcp_connector()
        .with_default_dns_connector()
        .with_default_proxy_support()
        .with_tls_support_using_boringssl(TlsClientConfig::default_http())
        .with_default_http_connector()
        .with_default_connection_pool()
        .build_client();
    for uri in ["https://fosdem.org/", "https://archive.fosdem.org/2026/"] {
        let response = client
            .get(uri)
            .extension(TargetHttpVersion(Version::HTTP_2))
            .extension(HeaderValueWhitespacePolicy::PRESERVE)
            .send()
            .await
            .unwrap();
        assert!(
            !response.status().is_server_error(),
            "{uri}: {}",
            response.status()
        );
        assert_eq!(response.version(), Version::HTTP_2, "{uri}");
        if let Some(csp) = response.headers().get("content-security-policy") {
            println!(
                "{uri}: content-security-policy ends with {:?}",
                csp.as_bytes().last().map(|byte| char::from(*byte))
            );
        }
        // Strict, as the RFCs require: refused while the origin sends outer whitespace.
        let strict = client
            .get(uri)
            .extension(TargetHttpVersion(Version::HTTP_2))
            .extension(HeaderValueWhitespacePolicy::STRICT)
            .send()
            .await;
        println!(
            "{uri}: strict client: {:?}",
            strict.map(|response| response.status())
        );
    }
}
