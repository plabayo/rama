//! The loopback QUIC workloads need a TLS and certificate provider, for example
//! `cargo bench --bench http3 --features http-full,rustls,aws-lc -- multiplexed_small_echo`.

#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup and protocol assertions"
)]

use rama::{
    Service as _,
    bytes::{Bytes, BytesMut},
    extensions::ExtensionsRef as _,
    futures::stream,
    graceful::WeakScope,
    http::{
        Body, Method, Request, Response, StatusCode,
        body::{Frame, util::BodyExt as _},
        core::h3::{
            client,
            connection::Config,
            frame::{FrameDecoder, FrameEvent},
            qpack::{Decoder, DecoderConfig, Encoder, EncoderConfig},
            server,
            transport::{self, BoxedConnection},
        },
        layer::retry::{
            ManagedPolicy, Retry, RetryBody,
            early_data::{permit_attempt, prepare_bodyless, with_recovery},
        },
        proto::ext::early_data::{EarlyDataAttempt, EarlyDataReceived},
        proto::h3::{
            FrameHeader, FrameType, VarInt,
            qpack::{DecoderInstruction, EncoderInstruction},
        },
    },
    layer::MapInput,
    net::{
        address::SocketAddress,
        tls::{ApplicationProtocol, ForbidEarlyData},
    },
    quic::{
        ClientConfig, Connection, Endpoint, TransportConfig,
        proto::capture::QuicObservation,
        tls::{ClientSessionPolicy, TlsOptions},
    },
    service::service_fn,
    tls::{
        client::TlsClientConfig,
        server::{GeneratedServerAuthConfig, ServerAuthData, TlsServerConfig},
    },
    utils::octets::{kib, kib_u64, mib},
};
use std::{convert::Infallible, sync::Arc, time::Duration};

#[cfg(feature = "fuzz-utils")]
use rama::http::core::h3::fuzz::RequestEncoder;

mod bench_alloc;
fn main() {
    divan::main();
}

#[divan::bench]
fn data_frame_slices(bencher: divan::Bencher) {
    let mut bytes = BytesMut::new();
    FrameHeader::new(FrameType::DATA, kib(16) as u64)
        .encode(&mut bytes)
        .unwrap();
    bytes.resize(bytes.len() + kib(16), 42);
    let bytes = bytes.freeze();
    bencher
        .counter(divan::counter::BytesCount::new(kib(16)))
        .bench(|| {
            let mut decoder = FrameDecoder::new(kib(32));
            let mut input = bytes.clone();
            decoder.feed_bytes(&mut input).unwrap();
            let mut received = 0;
            while let Some(event) = decoder.poll().unwrap() {
                if let FrameEvent::DataChunk(bytes) = event {
                    received += bytes.len();
                    divan::black_box(bytes);
                }
            }
            assert_eq!(received, kib(16));
        });
}

/// `BOXED` runs the same connection behind [`BoxedConnection`].
#[divan::bench(consts = [false, true], args = [0, kib(16), mib(1)], sample_count = 20)]
fn pooled_streaming_round_trip<const BOXED: bool>(bencher: divan::Bencher, size: usize) {
    round_trip(
        bencher.counter(divan::counter::BytesCount::new(size)),
        size,
        Traffic::Echo,
        false,
        BOXED,
    );
}

#[divan::bench(sample_count = 20)]
fn abandoned_response_churn(bencher: divan::Bencher) {
    round_trip(bencher, kib(16), Traffic::Abandon, false, false);
}

// Retained responses keep scheduler entries alive without ready DATA. The
// active writer's cost should not grow linearly with these unrelated streams.
#[divan::bench(args = [16, 128, 1024], sample_count = 20)]
fn streaming_with_idle_responses(bencher: divan::Bencher, idle: usize) {
    round_trip(
        bencher.counter(divan::counter::BytesCount::new(kib(16))),
        kib(16),
        Traffic::Idle(idle),
        false,
        false,
    );
}

#[divan::bench(args = [false, true], sample_count = 20)]
fn observation_round_trip(bencher: divan::Bencher, observed: bool) {
    round_trip(bencher, 0, Traffic::Echo, observed, false);
}

// Each sample gets idle endpoints, a fixed trusted certificate and a fresh TLS
// policy before measurement. The measured closure includes both sides of one
// full QUIC handshake and native observation publication, without HTTP startup.
// Shutdown and verification run in Drop, outside timing/allocation accounting.
#[divan::bench(args = [false, true], sample_count = 100, sample_size = 1)]
fn observation_handshake(bencher: divan::Bencher, observed: bool) {
    bencher
        .with_inputs(|| ObservedHandshake::new(observed))
        .bench_local_refs(ObservedHandshake::connect);
}

struct ObservedHandshake {
    runtime: tokio::runtime::Runtime,
    server: Endpoint,
    client: Endpoint,
    config: ClientConfig,
    observed: bool,
    connections: Option<(Connection, Connection)>,
}

impl ObservedHandshake {
    fn new(observed: bool) -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
        let client_tls = TlsClientConfig::new()
            .try_with_server_trust_anchors(auth.cert_chain.clone())
            .unwrap()
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let server_tls = TlsServerConfig::new()
            .with_server_auth(auth)
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let options = TlsOptions::default().with_client_sessions(ClientSessionPolicy::Fresh);
        let mut server_config =
            rama::quic::ServerConfig::try_from_rama_tls(&server_tls, options).unwrap();
        if observed {
            server_config.set_capture(Default::default());
        }
        let config = ClientConfig::try_from_rama_tls(&client_tls, options).unwrap();
        let (server, client) = runtime.block_on(async {
            let server = Endpoint::build(WeakScope::detached())
                .with_server_config(server_config)
                .bind_address(SocketAddress::local_ipv4(0))
                .await
                .unwrap();
            let client = Endpoint::build(WeakScope::detached())
                .bind_address(SocketAddress::local_ipv4(0))
                .await
                .unwrap();
            (server, client)
        });
        Self {
            runtime,
            server,
            client,
            config,
            observed,
            connections: None,
        }
    }

    fn connect(&mut self) {
        let pair = self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let client = self
                    .client
                    .connect_with(
                        self.config.clone(),
                        self.server.local_addr().unwrap(),
                        "localhost",
                    )
                    .unwrap();
                let server = async { self.server.accept().await.unwrap().await.unwrap() };
                let (client, server) = tokio::join!(client, server);
                (client.unwrap(), server)
            })
            .await
            .unwrap()
        });
        self.connections = Some(pair);
    }
}

impl Drop for ObservedHandshake {
    fn drop(&mut self) {
        // Keep the accepted handle until after publication and transport shutdown.
        self.runtime.block_on(async {
            self.client.close(0u32, b"benchmark complete");
            self.server.close(0u32, b"benchmark complete");
            tokio::join!(self.client.shutdown(), self.server.shutdown());
        });
        let (_, server) = self.connections.as_ref().unwrap();
        let observation = server.extensions().get_ref::<QuicObservation>();
        assert_eq!(
            observation.is_some(),
            self.observed,
            "native capture policy"
        );
        if let Some(observation) = observation {
            assert!(observation.completeness.is_complete(), "{observation:?}");
            assert!(observation.first_flight.is_some(), "missing first flight");
            assert!(
                !observation.client_hello_message.is_empty(),
                "missing ClientHello"
            );
            assert!(
                !observation.transport_parameters.is_empty(),
                "missing parameters"
            );
        }
    }
}

/// Fully drain simultaneous small echoes on a single established QUIC connection.
#[divan::bench(args = [1, 8, 32], sample_count = 20)]
fn multiplexed_small_echo(bencher: divan::Bencher, streams: usize) {
    round_trip(
        bencher.counter(divan::counter::ItemsCount::new(streams)),
        128,
        Traffic::Concurrent(streams),
        false,
        false,
    );
}

#[derive(Clone, Copy)]
enum Traffic {
    Echo,
    Abandon,
    Idle(usize),
    Concurrent(usize),
}

fn round_trip(bencher: divan::Bencher, size: usize, traffic: Traffic, observed: bool, boxed: bool) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (endpoint, client_endpoint, served, sending, config) = rt.block_on(async {
        let auth = ServerAuthData::new_generated(GeneratedServerAuthConfig::default()).unwrap();
        let client_tls = TlsClientConfig::new()
            .try_with_server_trust_anchors(auth.cert_chain.clone())
            .unwrap()
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let server_tls = TlsServerConfig::new()
            .with_server_auth(auth)
            .with_alpn([ApplicationProtocol::HTTP_3].into_iter().collect());
        let mut transport = TransportConfig::default();
        let config = Config {
            max_requests: Config::default().max_requests.max(match traffic {
                Traffic::Idle(n) => n + 1,
                Traffic::Concurrent(n) => n,
                _ => 1,
            }),
            observation: observed.then(Default::default),
            ..Config::default()
        };
        config.configure_transport(&mut transport).unwrap();
        let mut server_config =
            rama::quic::ServerConfig::try_from_rama_tls(&server_tls, TlsOptions::default())
                .unwrap();
        let transport = Arc::new(transport);
        server_config.set_transport_config(transport.clone());
        if observed {
            server_config.set_capture(Default::default());
        }
        let mut client_config =
            rama::quic::ClientConfig::try_from_rama_tls(&client_tls, TlsOptions::default())
                .unwrap();
        client_config.set_transport_config(transport);
        let bind = SocketAddress::local_ipv4(0);
        let endpoint = Endpoint::build(WeakScope::detached())
            .with_server_config(server_config)
            .bind_address(bind)
            .await
            .unwrap();
        let accept = tokio::spawn({
            let endpoint = endpoint.clone();
            async move { endpoint.accept().await.unwrap().await.unwrap() }
        });
        let client_endpoint = Endpoint::build(WeakScope::detached())
            .bind_address(bind)
            .await
            .unwrap();
        let sending = client_endpoint
            .connect_with(client_config, endpoint.local_addr().unwrap(), "localhost")
            .unwrap()
            .await
            .unwrap();
        let served = accept.await.unwrap();
        (endpoint, client_endpoint, served, sending, config)
    });
    let run = RoundTrip {
        size,
        traffic,
        config,
    };
    if boxed {
        run.bench(
            &rt,
            bencher,
            BoxedConnection::new(served),
            BoxedConnection::new(sending),
        );
    } else {
        run.bench(&rt, bencher, served, sending);
    }
    rt.block_on(async {
        client_endpoint.close(0u32, b"benchmark complete");
        endpoint.close(0u32, b"benchmark complete");
        tokio::join!(client_endpoint.shutdown(), endpoint.shutdown());
    });
}

struct RoundTrip {
    size: usize,
    traffic: Traffic,
    config: Config,
}

impl RoundTrip {
    fn bench<C: transport::Connection>(
        self,
        rt: &tokio::runtime::Runtime,
        bencher: divan::Bencher,
        served: C,
        sending: C,
    ) {
        let Self {
            size,
            traffic,
            config,
        } = self;
        let idle = if let Traffic::Idle(n) = traffic { n } else { 0 };
        let (sender, retained) = rt.block_on(async {
            let (mut server, driver) = server::handshake(served, config.clone()).unwrap();
            tokio::spawn(driver.run());
            tokio::spawn(async move {
                while let Ok(stream) = server.accept().await {
                    tokio::spawn(async move {
                        let (request, response) = stream.resolve().await.unwrap();
                        if request.uri().request_target() == "/hold" {
                            let frames = stream::pending::<Result<Frame<Bytes>, Infallible>>();
                            let body = Body::from_frame_stream(frames);
                            let _result = response.send_response(Response::new(body)).await;
                            return;
                        }
                        // Cancellation is expected in the churn benchmark.
                        let _result = response
                            .send_response(Response::new(request.into_body()))
                            .await;
                    });
                }
            });
            let (sender, driver) =
                client::handshake::<Body, _>(sending, config, WeakScope::detached()).unwrap();
            tokio::spawn(driver.run());
            let mut retained = Vec::with_capacity(idle);
            for _ in 0..idle {
                retained.push(
                    sender
                        .clone()
                        .send_request(
                            Request::builder()
                                .uri("https://localhost/hold")
                                .body(Body::empty())
                                .unwrap(),
                        )
                        .await
                        .unwrap(),
                );
            }
            (sender, retained)
        });
        let payload = Bytes::from(vec![42; size]);
        let exchange = || async {
            let response = sender
                .clone()
                .send_request(
                    Request::builder()
                        .method(Method::POST)
                        .uri("https://localhost/echo")
                        .body(Body::from(payload.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            if matches!(traffic, Traffic::Abandon) {
                drop(response);
                return;
            }
            let mut body = response.into_body();
            let mut received = 0;
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.unwrap().into_data() {
                    received += data.len();
                }
            }
            assert_eq!(received, size);
        };
        match traffic {
            Traffic::Concurrent(n) => bencher.bench(|| {
                rt.block_on(rama::futures::future::join_all((0..n).map(|_| exchange())));
            }),
            _ => bencher.bench(|| rt.block_on(exchange())),
        }
        drop(retained);
    }
}

// Field-section assembly is the deliberate copy path: fragmented HEADERS must
// become one bounded QPACK input while contiguous DATA keeps shared storage.
#[divan::bench(args = [1, 16, kib(4)])]
fn fragmented_headers(bencher: divan::Bencher, fragment: usize) {
    let mut bytes = BytesMut::new();
    FrameHeader::new(FrameType::HEADERS, kib(4) as u64)
        .encode(&mut bytes)
        .unwrap();
    bytes.resize(bytes.len() + kib(4), 42);
    let bytes = bytes.freeze();
    bencher.bench(|| {
        let mut decoder = FrameDecoder::with_input_limit(kib(8), kib(8));
        let mut remaining = bytes.clone();
        let mut sections = 0;
        while !remaining.is_empty() {
            let mut part = remaining.split_to(fragment.min(remaining.len()));
            decoder.feed_bytes(&mut part).unwrap();
            while let Some(event) = decoder.poll().unwrap() {
                if let FrameEvent::Headers(bytes) = event {
                    assert_eq!(bytes.len(), kib(4));
                    sections += 1;
                    divan::black_box(bytes);
                }
            }
        }
        assert_eq!(sections, 1);
    });
}

#[divan::bench(args = [false, true])]
fn qpack_round_trip(bencher: divan::Bencher, dynamic: bool) {
    let mut encoder = Encoder::new(EncoderConfig {
        max_table_capacity: if dynamic { kib(4) as u64 } else { 0 },
        ..EncoderConfig::default()
    });
    let mut decoder = Decoder::new(DecoderConfig::default());
    let mut id = 0;
    bencher.bench_local(|| {
        let section = encoder
            .encode(
                id,
                [
                    (":status", "200"),
                    ("content-type", "application/json"),
                    ("x-repeated-field", "a repeated custom field value"),
                ],
            )
            .unwrap();
        decoder
            .feed_encoder_stream(&encoder.take_encoder_stream())
            .unwrap();
        let fields = decoder.decode_field_section(id, section).unwrap().unwrap();
        assert_eq!(fields.len(), 3);
        encoder
            .feed_decoder_stream(&decoder.take_decoder_stream())
            .unwrap();
        id += 4;
        divan::black_box(fields);
    });
}

/// A browser-like request head, as sent; `rewritten` adds fields the encoder must leave out or
/// rewrite: a connection-specific field, an unusable Host and a value with outer whitespace.
#[cfg(feature = "fuzz-utils")]
fn browser_request(rewritten: bool) -> Request<()> {
    let mut request = Request::builder()
        .method(Method::GET)
        .uri("https://www.example.com/assets/app/main.js?v=20261123&lang=en")
        .header(
            "user-agent",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/131.0.0.0 Safari/537.36",
        )
        .header("accept", "*/*")
        .header("accept-language", "en-US,en;q=0.9")
        .header("accept-encoding", "gzip, deflate, br, zstd")
        .header(
            "sec-ch-ua",
            "\"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\"",
        )
        .header("sec-ch-ua-mobile", "?0")
        .header("sec-ch-ua-platform", "\"Linux\"")
        .header("sec-fetch-site", "same-origin")
        .header("sec-fetch-mode", "no-cors")
        .header("sec-fetch-dest", "script")
        .header("referer", "https://www.example.com/")
        .header("cookie", "session=0123456789abcdef; theme=dark")
        .header("priority", "u=1");
    if rewritten {
        request = request
            .header("connection", "keep-alive")
            .header("host", "not a host")
            .header("x-padded", " padded value ");
    }
    request.body(()).unwrap()
}

/// Request head encoding on the client, including the record of the fields it sent.
#[cfg(feature = "fuzz-utils")]
#[divan::bench(args = [false, true])]
fn request_head_encode(bencher: divan::Bencher, rewritten: bool) {
    let mut encoder = RequestEncoder::new();
    bencher
        .with_inputs(|| browser_request(rewritten))
        .bench_local_values(|request| encoder.encode(request).unwrap());
}

// Unknown cancellations are valid feedback even when no dynamic section was
// emitted for that stream. Their cost must not scale with unrelated sections.
#[divan::bench(args = [0, 16, 1024])]
fn qpack_unknown_cancellations(bencher: divan::Bencher, outstanding: usize) {
    let mut encoder = Encoder::new(EncoderConfig {
        max_blocked_streams: outstanding as u64,
        ..EncoderConfig::default()
    });
    for stream in 0..outstanding {
        encoder
            .encode((stream as u64 + 1) * 4, [("x-shared", "value")])
            .unwrap();
    }
    assert_eq!(encoder.tracked_section_count(), outstanding);
    // 0x40 is a complete Stream Cancellation instruction for stream zero.
    let cancellations = vec![0x40; kib(64)];
    bencher
        .counter(divan::counter::BytesCount::new(cancellations.len()))
        .bench_local(|| {
            encoder
                .feed_decoder_stream(divan::black_box(&cancellations))
                .unwrap();
        });
}

// Fragmented feedback repeatedly exercises the bounded partial-integer parser.
// Cost per input byte should remain independent of unrelated live sections.
#[divan::bench(args = [0, 16, 1024])]
fn qpack_fragmented_decoder_feedback(bencher: divan::Bencher, outstanding: usize) {
    let mut encoder = Encoder::new(EncoderConfig {
        max_blocked_streams: outstanding as u64,
        ..EncoderConfig::default()
    });
    for stream in 0..outstanding {
        encoder
            .encode((stream as u64 + 1) * 4, [("x-shared", "value")])
            .unwrap();
    }
    let mut instruction = BytesMut::new();
    DecoderInstruction::StreamCancellation {
        stream_id: VarInt::MAX.into_inner(),
    }
    .encode(&mut instruction);
    let feedback = instruction.repeat(kib(4));
    bencher
        .counter(divan::counter::BytesCount::new(feedback.len()))
        .bench_local(|| {
            for byte in divan::black_box(&feedback) {
                encoder
                    .feed_decoder_stream(std::slice::from_ref(byte))
                    .unwrap();
            }
        });
}

// Both literals use Huffman coding. Bytewise input must probe only their length
// prefixes until complete, rather than repeatedly decoding the first literal.
#[divan::bench(args = [kib(1), kib(4), kib(16)])]
fn qpack_fragmented_encoder_literals(bencher: divan::Bencher, size: usize) {
    let mut wire = BytesMut::new();
    EncoderInstruction::SetDynamicTableCapacity {
        capacity: kib_u64(64),
    }
    .encode(&mut wire);
    EncoderInstruction::InsertWithLiteralName {
        name: Bytes::from(vec![b'a'; size]),
        value: Bytes::from(vec![0xff; size]),
        name_huffman: true,
        value_huffman: true,
    }
    .encode(&mut wire);
    bencher
        .counter(divan::counter::BytesCount::new(wire.len()))
        .bench(|| {
            let mut decoder = Decoder::new(DecoderConfig {
                max_table_capacity: kib_u64(64),
                ..DecoderConfig::default()
            });
            for byte in wire.iter() {
                decoder
                    .feed_encoder_stream(divan::black_box(&[*byte]))
                    .unwrap();
            }
            assert_eq!(decoder.insert_count(), 1);
            divan::black_box(decoder);
        });
}

// These opt-in microbenchmarks isolate policy/metadata allocation costs. They do
// not model network latency or claim a measured 0-RTT speedup.
#[divan::bench(args = [false, true])]
fn early_recovery_middleware(bencher: divan::Bencher, rejects: bool) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let application_rule =
        async |request, result: Result<Response, Infallible>| (request, result, false);
    let policy = ManagedPolicy::new(with_recovery(application_rule, |_| false))
        .with_prepare_body(prepare_bodyless);
    let service = Retry::new(
        policy,
        MapInput::new(
            service_fn(move |request: Request<RetryBody>| async move {
                let mut response = Response::new(Body::empty());
                if rejects && !request.extensions().contains::<ForbidEarlyData>() {
                    *response.status_mut() = StatusCode::TOO_EARLY;
                    // Simulated transport evidence; no TLS or socket work is measured here.
                    response
                        .extensions()
                        .insert(EarlyDataAttempt::sent_early(&request));
                }
                Ok::<_, Infallible>(response)
            }),
            permit_attempt,
        ),
    );
    bencher.bench_local(|| {
        let response = runtime
            .block_on(service.serve(Request::new(Body::empty())))
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        divan::black_box(response);
    });
}

#[divan::bench]
fn early_receipt_and_confirmation(bencher: divan::Bencher) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let connection = Arc::new(());
    bencher.bench_local(|| {
        let connection = connection.clone();
        let received = EarlyDataReceived::new(move || {
            let connection = connection.clone();
            async move {
                divan::black_box(connection);
                Ok(())
            }
        });
        runtime.block_on(received.confirmed()).unwrap();
    });
}

#[divan::bench]
fn early_settings_context(bencher: divan::Bencher) {
    let config = Config::default();
    bencher.bench(|| {
        let context = config.early_data_context().unwrap();
        divan::black_box(TlsOptions::default().with_early_data_context(context));
    });
}
