use super::utils;
use rama::http::BodyExtractExt;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct FdPassingResponse {
    message: String,
    pid: u64,
    listener: String,
}

#[tokio::test]
#[ignore = "spawns example processes"]
async fn test_tcp_listener_fd_passing() {
    utils::init_tracing();

    let mut runner = utils::ExampleRunner::capturing(
        utils::example!("tcp_listener_fd_passing"),
        [] as [&str; 0],
    );
    let limit = std::time::Duration::from_secs(5);
    let line = runner
        .wait_for_line("Worker ready, try curl http://", limit)
        .await;
    let addr: std::net::SocketAddr = line
        .split_once("http://")
        .unwrap()
        .1
        .trim()
        .parse()
        .unwrap();
    assert!(addr.ip().is_loopback());

    let response = tokio::time::timeout(limit, runner.get(format!("http://{addr}")).send())
        .await
        .expect("worker did not answer in time")
        .unwrap()
        .try_into_json::<FdPassingResponse>()
        .await
        .unwrap();

    assert_eq!(response.message, "Hello from child process!");
    assert_eq!(response.listener, addr.to_string());
    assert_ne!(response.pid, u64::from(runner.server_process.id()));
    assert!(response.pid > 0);

    // Reap the supervisor only after it has reaped the worker.
    let status = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            if let Some(status) = runner.server_process.try_wait().unwrap() {
                break status;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("supervisor failed to reap the worker");
    assert!(status.success(), "{status}");
}
