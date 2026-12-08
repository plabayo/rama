use std::task::{Context, Poll};

use rama_core::{bytes::Bytes, extensions::Egress as EgressExtensions};
use rama_udp::{ConnectedDatagramSender, ConnectedDatagrams, DatagramCapabilities, DatagramError};
use tokio::sync::mpsc;

use super::*;

#[derive(Debug, rama_core::extensions::ExtensionsRef)]
struct Messages {
    rx: mpsc::UnboundedReceiver<Bytes>,
    tx: MessageSender,
    extensions: Extensions,
}

#[derive(Debug, Clone)]
struct MessageSender(mpsc::UnboundedSender<Bytes>);

impl ConnectedDatagramSender for MessageSender {
    fn poll_send(
        &mut self,
        _: &mut Context<'_>,
        payload: &[u8],
    ) -> Poll<Result<(), DatagramError>> {
        Poll::Ready(
            self.0
                .send(Bytes::copy_from_slice(payload))
                .map_err(|_closed| DatagramError::Closed),
        )
    }
}

impl ConnectedDatagrams for Messages {
    type Sender = MessageSender;

    fn payload_sender(&self) -> Self::Sender {
        self.tx.clone()
    }

    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.rx
            .poll_recv(cx)
            .map(|payload| payload.ok_or(DatagramError::Closed))
    }

    fn capabilities(&self) -> DatagramCapabilities {
        DatagramCapabilities::portable()
    }
}

fn pair() -> (Messages, Messages) {
    let (a, from_a) = mpsc::unbounded_channel();
    let (b, from_b) = mpsc::unbounded_channel();
    (
        Messages {
            rx: from_b,
            tx: MessageSender(a),
            extensions: Extensions::new(),
        },
        Messages {
            rx: from_a,
            tx: MessageSender(b),
            extensions: Extensions::new(),
        },
    )
}

#[tokio::test]
async fn connected_relay_publishes_only_a_declared_inner_target() {
    timeout(LIMIT, async {
        let cert = &identity();
        let server_config = crate::test_helpers::server(cert);
        let client_config = crate::test_helpers::client(cert);
        for declared in [false, true] {
            let (client, ingress) = pair();
            let (egress, origin) = pair();
            let inherited = Extensions::new();
            inherited.insert(ConnectorTarget::Authority(
                "outer-proxy.invalid:443".parse().unwrap(),
            ));
            ingress.extensions().insert(EgressExtensions(inherited));
            let route = declared
                .then(|| ConnectorTarget::Authority("declared.invalid:7443".parse().unwrap()));
            if let Some(route) = &route {
                ingress.extensions().insert(route.clone());
            }
            let client = Endpoint::build(WeakScope::detached())
                .with_connected_datagrams(client)
                .unwrap();
            let origin = Endpoint::build(WeakScope::detached())
                .with_server_config(server_config.clone())
                .with_connected_datagrams(origin)
                .unwrap();
            let peeked = peeked_client_hello_for("localhost", cert).await;
            let relay = relay(issuer(cert), cert).into_layer(service_fn(
                move |bridge: Bridge<
                    QuicIo<Connection<crate::ConnectedPath>>,
                    QuicIo<Connection<crate::ConnectedPath>>,
                >| {
                    assert!(bridge.egress.is_handshake_confirmed());
                    assert_eq!(
                        bridge
                            .egress
                            .extensions()
                            .self_get_ref::<TlsServerAuthentication>(),
                        Some(&TlsServerAuthentication(Some("localhost".parse().unwrap()))),
                    );
                    assert_eq!(
                        bridge.egress.extensions().self_get_ref::<ConnectorTarget>(),
                        route.as_ref()
                    );
                    bridge.ingress.close(0u32, b"checked");
                    bridge.egress.close(0u32, b"checked");
                    ready(Ok::<_, std::convert::Infallible>(()))
                },
            ));

            let (result, _, _) = tokio::join!(
                relay.serve(InputWithQuicClientHello {
                    input: Bridge::messages(ingress, egress),
                    peeked
                }),
                client
                    .connect_with(client_config.clone(), "localhost")
                    .unwrap(),
                origin.accept(),
            );
            result.unwrap();
        }
    })
    .await
    .unwrap();
}
