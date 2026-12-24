use super::utils;
use rama::{
    crypto::pki_types::{CertificateDer, pem::PemObject as _},
    extensions::ExtensionsRef as _,
    tls::client::NegotiatedTlsParameters,
};
use tokio_test::assert_err;

#[tokio::test]
#[ignore = "spawns example processes"]
async fn test_tls_rustls_dynamic_config() {
    utils::init_tracing();
    let chain =
        CertificateDer::pem_slice_iter(include_bytes!("../../../examples/assets/example.com.crt"))
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

    let second_chain = CertificateDer::pem_slice_iter(include_bytes!(
        "../../../examples/assets/second_example.com.crt"
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();

    let tests = vec![
        (chain, Some("example")),
        (second_chain, Some("second.example")),
    ];

    let mut runner = utils::ExampleRunner::interactive_with_envs(
        utils::example!("tls_rustls_dynamic_config"),
        [("RAMA_TLS_RUSTLS_DYNAMIC_CONFIG_ADDR", "127.0.0.1:0")],
    );
    let url = format!("https://{}", runner.tcp_listener_addr().await);

    for (chain, host) in tests {
        runner.set_tls_server_name(host);

        let response = runner.get(&url).send().await.unwrap();

        let certificates = response
            .extensions()
            .get_ref::<NegotiatedTlsParameters>()
            .unwrap()
            .peer_certificate_chain
            .as_ref()
            .unwrap();

        assert_eq!(&chain, certificates);
    }

    // Connections for unknown or empty sni values should fail

    runner.set_tls_server_name(Some("unknown.value"));
    let result = runner.get(&url).send().await;
    assert_err!(result);

    runner.set_tls_server_name(None);

    let result = runner.get(&url).send().await;
    assert_err!(result);
}
