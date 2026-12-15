use super::utils;
use rama::http::convert::http_file::HttpFile;

#[tokio::test]
#[ignore = "spawns example processes"]
async fn test_http_files() {
    utils::init_tracing();
    let output = utils::ExampleRunner::run_with_args_output(
        utils::example!("http_files"),
        std::iter::empty::<&str>(),
    )
    .await;
    assert!(output.status.success());
    let text = std::str::from_utf8(&output.stdout).unwrap();
    assert!(!text.contains("demo-secret"));
    let file = HttpFile::parse(text).unwrap();
    assert_eq!(file.requests().len(), 1);
    let req = &file.requests()[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.target, "https://library.example.org/books");
    assert!(req.body.contains("Wind in the Willows"));
}
