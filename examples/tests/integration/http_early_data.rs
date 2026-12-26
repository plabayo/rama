use super::utils;

#[tokio::test]
#[ignore = "spawns example processes"]
async fn gateway_only_returns_425_for_a_capable_origin() {
    for args in [&[][..], &["--incapable-origin"][..]] {
        let output =
            utils::ExampleRunner::run_with_args_output(utils::example!("http_early_data"), args)
                .await;
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{args:?}: {log}");
        assert!(log.contains("origin processed once"), "{log}");
        if !args.is_empty() {
            assert!(log.contains("client recovered from 425: false"), "{log}");
        }
    }
}
