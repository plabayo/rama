use super::*;
use rama_core::bytes::Bytes;
use rama_udp::{ConnectedDatagramSender, ConnectedDatagrams, DatagramCapabilities, DatagramError};

#[derive(Debug)]
struct Messages {
    rx: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    tx: MessagesSender,
}

#[derive(Debug, Clone)]
struct MessagesSender(tokio::sync::mpsc::UnboundedSender<Bytes>);

impl ConnectedDatagramSender for MessagesSender {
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
    type Sender = MessagesSender;
    fn payload_sender(&self) -> Self::Sender {
        self.tx.clone()
    }
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, DatagramError>> {
        self.rx
            .poll_recv(cx)
            .map(|payload| payload.ok_or(DatagramError::Closed))
    }
    fn capabilities(&self) -> DatagramCapabilities {
        let mut caps = DatagramCapabilities::portable();
        // An underlying network may support offload, but this message API delivers
        // a single datagram at a time and cannot supply per-message IP metadata.
        caps.max_send_segments = 8;
        caps.send_source_ip = true;
        caps
    }
}

#[tokio::test]
async fn authenticated_handshake_and_streams_on_an_addressless_association() {
    use rama_core::extensions::ExtensionsRef as _;
    use rama_net::stream::SocketInfo;
    let (to_server, from_client) = tokio::sync::mpsc::unbounded_channel();
    let (to_client, from_server) = tokio::sync::mpsc::unbounded_channel();
    let (tls, config) = configs();
    let server = Endpoint::build(WeakScope::detached())
        .with_server_config(config)
        .with_connected_datagrams(Messages {
            rx: from_client,
            tx: MessagesSender(to_client),
        })
        .unwrap();
    let client = Endpoint::build(WeakScope::detached())
        .with_connected_datagrams(Messages {
            rx: from_server,
            tx: MessagesSender(to_server),
        })
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        let connecting = client.connect_with(tls, "localhost").unwrap();
        let (sent, received) = tokio::join!(connecting, server.accept());
        let client_conn = sent.unwrap();
        let server_conn = received.unwrap().unwrap();
        for connection in [&client_conn, &server_conn] {
            assert!(
                connection
                    .extensions()
                    .self_get_ref::<SocketInfo>()
                    .is_none()
            );
        }
        for conn in [&client_conn, &server_conn] {
            let socket = TestSocket::default();
            let addr = rama_net::stream::Socket::local_addr(&socket).unwrap();
            assert_eq!(
                conn.local_migration_capability(addr),
                crate::LocalMigrationCapability::Prohibited
            );
            assert_eq!(
                conn.rebind_datagram_socket(socket).unwrap_err().kind(),
                io::ErrorKind::Unsupported
            );
            assert!(conn.local_socket_address().is_none());
        }
        let payload = vec![0x31; 64 * 1024];
        let send = async {
            let mut stream = client_conn.open_uni().await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.finish().unwrap();
        };
        let recv = async {
            let mut stream = server_conn.accept_uni().await.unwrap();
            assert_eq!(stream.read_to_end(payload.len()).await.unwrap(), payload);
        };
        tokio::join!(send, recv);
    })
    .await
    .unwrap();
    client.close(0u32, b"done");
    server.close(0u32, b"done");
}
