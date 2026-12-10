#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "example/test/bench: panic-on-error and print-for-output are the standard patterns for demos and harnesses"
)]
#![deny(warnings)]

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

use rama::ServiceInput;
use rama_core::bytes::Bytes;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use rama::http::Response;
use rama::http::body::util::Full;
use rama::http::core::server::conn::http1;
use rama::service::service_fn;

mod bench_alloc;

fn main() {
    // Run registered benchmarks.
    divan::main();
}

// Retain the original depth-16 series for historical comparisons.
#[divan::bench]
fn hello_world_16(b: divan::Bencher) {
    pipeline(b, 16);
}

#[divan::bench(args = [1, 4, 32])]
fn pipeline_depth(b: divan::Bencher, requests: usize) {
    pipeline(b, requests);
}

fn pipeline(b: divan::Bencher, requests: usize) {
    let (_until_tx, until_rx) = oneshot::channel::<()>();

    let addr = {
        let (addr_tx, addr_rx) = mpsc::channel();
        std::thread::spawn(move || {
            let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt build");

            let listener = rt.block_on(TcpListener::bind(addr)).unwrap();
            let addr = listener.local_addr().unwrap();

            rt.spawn(async move {
                loop {
                    let (stream, _addr) = listener.accept().await.expect("accept");
                    let stream = ServiceInput::new(stream);

                    http1::Builder::new()
                        .with_pipeline_flush(true)
                        .serve_connection(
                            stream,
                            rama::http::core::service::RamaHttpService::new(service_fn(
                                async |_| {
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                        "Hello, World!",
                                    ))))
                                },
                            )),
                        )
                        .await
                        .unwrap();
                }
            });

            addr_tx.send(addr).unwrap();
            _ = rt.block_on(until_rx);
        });

        addr_rx.recv().unwrap()
    };

    let mut pipelined_reqs = Vec::new();
    for _ in 0..requests {
        pipelined_reqs.extend_from_slice(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n");
    }

    let total_bytes = {
        let mut tcp = TcpStream::connect(addr).unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut buf = Vec::new();
        tcp.read_to_end(&mut buf).unwrap() - "connection: close\r\n".len()
    } * requests;

    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut buf = [0u8; 8192];

    let bytes_per_iter = (pipelined_reqs.len() + total_bytes) as u64;
    let b = b
        .counter(divan::counter::ItemsCount::new(requests))
        .counter(divan::counter::BytesCount::u8(bytes_per_iter as usize));
    b.bench_local(|| {
        tcp.write_all(&pipelined_reqs).unwrap();
        let mut sum = 0;
        while sum < total_bytes {
            let read = tcp.read(&mut buf).unwrap();
            assert_ne!(read, 0, "server closed before all responses arrived");
            sum += read;
        }
        assert_eq!(sum, total_bytes);
    });
}
