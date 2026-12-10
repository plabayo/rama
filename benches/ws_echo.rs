//! Async message throughput over a warm in-memory duplex stream. Changing the
//! burst size changes how often the client flushes and waits for echoes.
//! The production echo service processes every frame, including client masking.
//! With the dial9 feature, DIAL9_ENABLED and DIAL9_TRACE_DIR control recording.

#![expect(clippy::expect_used, reason = "invalid benchmark exchanges must fail")]

use divan::counter::ItemsCount;
use rama::{
    Service as _, ServiceInput,
    bytes::Bytes,
    futures::{SinkExt as _, StreamExt as _},
    http::{
        Request,
        ws::{
            AsyncWebSocket, Message,
            handshake::server::{ServerWebSocket, WebSocketEchoService},
            protocol::Role,
        },
    },
    rt::blocking::RuntimeBuilder,
};

mod bench_alloc;

fn main() {
    divan::main();
}

#[divan::bench(args = [1, 8, 32])]
fn binary_echo_burst(b: divan::Bencher, burst: usize) {
    let builder = RuntimeBuilder::new().with_worker_threads(2);
    #[cfg(feature = "dial9")]
    let builder = builder.with_dial9_from_env();
    let rt = builder.try_build().expect("echo runtime");
    let (mut client, server) = rt.block_on_task(async {
        let (client, server) = tokio::io::duplex(16 * 1024);
        let socket =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(server), Role::Server, None).await;
        let server = rama::rt::spawn(async move {
            WebSocketEchoService::new()
                .serve(ServerWebSocket {
                    socket,
                    request: Request::new(()).into_parts().0,
                })
                .await
        });
        let client =
            AsyncWebSocket::from_raw_socket(ServiceInput::new(client), Role::Client, None).await;
        (client, server)
    });

    let messages: Vec<_> = (0..32)
        .map(|id| Message::Binary(Bytes::from(vec![id; 64])))
        .collect();
    b.counter(ItemsCount::new(messages.len())).bench_local(|| {
        rt.block_on(async {
            for batch in messages.chunks(burst) {
                for message in batch {
                    client.feed(message.clone()).await.expect("queue frame");
                }
                client.flush().await.expect("flush burst");
                for message in batch {
                    let echo = client
                        .next()
                        .await
                        .expect("echo stream open")
                        .expect("echo frame");
                    assert_eq!(&echo, message);
                }
            }
        });
    });
    server.abort();
    rt.block_on(server).expect_err("echo service cancelled");
}
