use rama_core::{extensions::ExtensionsRef as _, graceful::WeakScope, rt::spawn};
use rama_http::{
    headers::{HeaderMapExt as _, Priority},
    io::upgrade::handle_upgrade,
};
use rama_http_types::{Body, Method, Request, Response, Version, proto::ext::Protocol};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::oneshot,
    time::timeout,
};

use super::{LIMIT, Pair};
use crate::h3::{client, connection::Config, server};

#[tokio::test(start_paused = true)]
async fn early_priority_handle_forwards_updates_before_response_headers() {
    timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let (mut client, driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            Config::default(),
            WeakScope::detached(),
        )
        .unwrap();
        spawn(driver.run());
        let (mut server, driver) =
            server::handshake(pair.server.clone(), Config::default()).unwrap();
        spawn(driver.run());
        let (tx, rx) = oneshot::channel();
        let mut request = Request::builder()
            .uri("https://localhost/")
            .version(Version::HTTP_3)
            .body(Body::empty())
            .unwrap();
        let initial = Priority::new(5, false).unwrap();
        request.headers_mut().typed_insert(initial);
        let result = spawn(async move {
            client
                .send_request_with_priority(request, move |handle| {
                    tx.send(handle).unwrap();
                })
                .await
        });
        let (request, response) = server.accept().await.unwrap().resolve().await.unwrap();
        let mut observed = response.peer_priority();
        assert_eq!(observed.changed().await.unwrap(), initial);
        let handle = rx.await.unwrap();
        assert!(
            !result.is_finished(),
            "the handle must arrive before a response exists"
        );
        for priority in [
            Priority::new(0, true).unwrap(),
            Priority::new(7, false).unwrap(),
        ] {
            handle.update(priority).unwrap();
            assert_eq!(observed.changed().await.unwrap(), priority);
        }
        timeout(Duration::from_millis(1), observed.changed())
            .await
            .unwrap_err();
        let latest = Priority::new(2, true).unwrap();
        handle.update(latest).unwrap();
        assert_eq!(observed.changed().await.unwrap(), latest);
        drop(request);
        response
            .send_response(Response::new(Body::empty()))
            .await
            .unwrap();
        drop(result.await.unwrap().unwrap());
        pair.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn priority_observer_reports_connection_close_without_observation_enabled() {
    timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let config = Config::default();
        assert!(config.observation.is_none());
        let (mut client, driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            config.clone(),
            WeakScope::detached(),
        )
        .unwrap();
        spawn(driver.run());
        let (mut server, driver) = server::handshake(pair.server.clone(), config).unwrap();
        spawn(driver.run());
        let request = spawn(async move {
            client
                .send_request(
                    Request::builder()
                        .uri("https://localhost/")
                        .version(Version::HTTP_3)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
        });
        let (_body, response) = server.accept().await.unwrap().resolve().await.unwrap();
        let mut observed = response.peer_priority();
        observed.changed().await.unwrap();
        pair.client.close(0u32, b"finished");
        observed.changed().await.unwrap_err();
        drop(response);
        let _request_result = request.await;
        pair.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn priority_observer_ends_with_its_stream() {
    timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let (mut client, driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            Config::default(),
            WeakScope::detached(),
        )
        .unwrap();
        spawn(driver.run());
        let (mut server, driver) =
            server::handshake(pair.server.clone(), Config::default()).unwrap();
        spawn(driver.run());
        let request = spawn(async move {
            client
                .send_request(
                    Request::builder()
                        .uri("https://localhost/")
                        .version(Version::HTTP_3)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
        });
        let (body, response) = server.accept().await.unwrap().resolve().await.unwrap();
        let mut observed = response.peer_priority();
        observed.changed().await.unwrap();
        let ended = spawn(async move { observed.changed().await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        drop(body);
        response
            .send_response(Response::new(Body::empty()))
            .await
            .unwrap();
        drop(request.await.unwrap().unwrap());
        timeout(Duration::from_secs(1), ended)
            .await
            .expect("an observer waiting on its stream wakes when it ends")
            .unwrap()
            .unwrap_err();
        pair.close().await;
    })
    .await
    .unwrap();
}

#[tokio::test(start_paused = true)]
async fn priority_observer_ends_with_its_tunnel() {
    timeout(LIMIT, async {
        let pair = Pair::in_memory(None, None).await;
        let config = Config {
            extended_connect: true,
            ..Config::default()
        };
        let (mut client, driver) = client::handshake::<Body, _>(
            pair.client.clone(),
            config.clone(),
            WeakScope::detached(),
        )
        .unwrap();
        spawn(driver.run());
        let (mut server, driver) = server::handshake(pair.server.clone(), config).unwrap();
        spawn(driver.run());
        let request = Request::builder()
            .method(Method::CONNECT)
            .uri("https://localhost/tunnel")
            .body(Body::empty())
            .unwrap();
        request.extensions().insert(Protocol::from_static("echo"));
        let (accepted, (server_io, mut observed)) =
            tokio::join!(client.send_request(request), async {
                let (request, response) = server.accept().await.unwrap().resolve().await.unwrap();
                let upgrade = handle_upgrade(&request);
                let mut observed = response.peer_priority();
                observed.changed().await.unwrap();
                response
                    .send_response(Response::new(Body::empty()))
                    .await
                    .unwrap();
                (upgrade.await.unwrap(), observed)
            });
        let mut client_io = handle_upgrade(&accepted.unwrap()).await.unwrap();
        let mut server_io = server_io;
        let ended = spawn(async move { observed.changed().await });
        tokio::time::sleep(Duration::from_millis(1)).await;
        client_io.shutdown().await.unwrap();
        server_io.shutdown().await.unwrap();
        let mut rest = Vec::new();
        server_io.read_to_end(&mut rest).await.unwrap();
        client_io.read_to_end(&mut rest).await.unwrap();
        drop((client_io, server_io));
        timeout(Duration::from_secs(1), ended)
            .await
            .expect("an observer waiting on its tunnel wakes when it ends")
            .unwrap()
            .unwrap_err();
        drop((client, server));
        pair.close().await;
    })
    .await
    .unwrap();
}
