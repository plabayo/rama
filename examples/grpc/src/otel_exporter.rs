//! An example to show how to export your [`opentelemetry`] metrics over gRPC.
//! It also sets up [`tracing`] in a basic manner.
//!
//! Learn more about telemetry at <https://ramaproxy.org/book/intro/telemetry.html>.
//! In this book chapter you'll also find more information on how you can
//! consume the metrics of this example in tools such as Prometheus and Grafana.
//!
//! [`opentelemetry`]: https://opentelemetry.io/
//! [`tracing`]: https://tracing.rs/tracing/
//!
//! This example will create a server that listens on `127.0.0.1:12113`.
//!
//! It also expects you to run the OT collector, e.g.:
//!
//! ```
//! docker run \
//!   -p 127.0.0.1:4317:4317 \
//!   otel/opentelemetry-collector:latest
//! ```
//!
//! # Run the example
//!
//! ```sh
//! cargo run -p rama-grpc-examples --bin otel-exporter
//! ```
//!
//! # Expected output
//!
//! The server will start and listen on `:12113`. You can use `curl`:
//!
//! ```sh
//! curl -v http://127.0.0.1:12113
//! ```
//!
//! With the response you should see a response with `HTTP/1.1 200` and a greeting.
//!
//! You can now use tools like Grafana to collect metrics from the collector running at 127.0.0.1:4317 over gRPC.

#![expect(
    clippy::unwrap_used,
    reason = "example/test/bench: panic-on-error and print-for-output are the standard patterns for demos and harnesses"
)]

use rama::{
    Layer,
    extensions::{Extension, Extensions},
    graceful::Scope,
    http::{
        client::EasyHttpWebClient,
        grpc,
        layer::{
            error_handling::ErrorHandlerLayer, opentelemetry::RequestMetricsLayer,
            trace::TraceLayer,
        },
        server::HttpServer,
        service::web::{Router, response::Html},
    },
    layer::{AddInputExtensionLayer, ArcLayer},
    net::stream::layer::opentelemetry::NetworkMetricsLayer,
    tcp::server::TcpListener,
    telemetry::{
        opentelemetry::{
            self, InstrumentationScope, KeyValue,
            metrics::UpDownCounter,
            sdk::{
                Resource,
                metrics::{PeriodicReader, SdkMeterProvider},
            },
            semantic_conventions::{
                self,
                resource::{HOST_ARCH, OS_NAME, SERVICE_NAME, SERVICE_VERSION},
            },
        },
        tracing::{
            self,
            level_filters::LevelFilter,
            subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt},
        },
    },
};

use std::{sync::Arc, time::Duration};

#[derive(Debug, Extension)]
struct Metrics {
    counter: UpDownCounter<i64>,
}

impl Metrics {
    fn new() -> Self {
        let meter = opentelemetry::global::meter_with_scope(
            InstrumentationScope::builder("example.otel_exporter")
                .with_version(env!("CARGO_PKG_VERSION"))
                .with_schema_url(semantic_conventions::SCHEMA_URL)
                .with_attributes(vec![
                    KeyValue::new(OS_NAME, std::env::consts::OS),
                    KeyValue::new(HOST_ARCH, std::env::consts::ARCH),
                ])
                .build(),
        );

        let counter = meter.i64_up_down_counter("visitor_counter").build();
        Self { counter }
    }
}

#[tokio::main]
async fn main() {
    // tracing setup
    tracing::subscriber::registry()
        .with(fmt::layer())
        .with(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::DEBUG.into())
                .from_env_lossy(),
        )
        .init();

    let exporter_grpc_svc = EasyHttpWebClient::default();
    let exporter_grpc_client =
        grpc::service::opentelemetry::OtelExporter::new_grpc(exporter_grpc_svc)
            .with_endpoint(rama::net::uri::Uri::from_static("http://localhost:4317"))
            .with_timeout(Duration::from_secs(10));

    let meter_reader = PeriodicReader::builder(exporter_grpc_client)
        .with_interval(Duration::from_secs(3))
        .build();

    let resource = Resource::builder()
        .with_attribute(KeyValue::new(SERVICE_NAME, "otel_exporter"))
        .with_attribute(KeyValue::new(SERVICE_VERSION, rama::utils::info::VERSION))
        .build();

    let meter = SdkMeterProvider::builder()
        .with_resource(resource)
        .with_reader(meter_reader)
        .build();

    opentelemetry::global::set_meter_provider(meter);

    // state for our custom app metrics
    let state = Arc::new(Metrics::new());

    let scope = Scope::new()
        .with_default_signal()
        .with_grace(Duration::from_secs(30));

    // http web service
    let weak_scope = scope.clone_weak();
    scope.spawn_task(async move {
        // http service
        let http_service = HttpServer::auto(weak_scope.clone()).service(
            (
                TraceLayer::new_for_http(),
                RequestMetricsLayer::default(),
                ArcLayer::new(),
                ErrorHandlerLayer::new(),
            )
                .into_layer(Router::new().with_get("/", async |ext: Extensions| {
                    ext.get_ref::<Metrics>().unwrap().counter.add(1, &[]);
                    Html("<h1>Hello!</h1>")
                })),
        );

        // service setup & go
        TcpListener::build(weak_scope)
            .bind_address("127.0.0.1:12113")
            .await
            .unwrap()
            .serve(
                (
                    AddInputExtensionLayer::new_arc(state),
                    NetworkMetricsLayer::default(),
                )
                    .into_layer(http_service),
            )
            .await;
    });

    // wait for graceful shutdown
    scope.join().await.unwrap();
}
