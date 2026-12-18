//! Run a UDP echo exchange over an in-memory IP link.

use rama_net::ip::io::memory::linked_pair;
use rama_udp::{
    DatagramSenderExt, DatagramSocket, DatagramSocketExt, SendDatagram,
    userspace::{Policy, Stack},
};
use std::net::SocketAddr;

#[expect(clippy::print_stdout, reason = "show the echo result in the example")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (a, b) = linked_pair(8.try_into()?, 1500.try_into()?);
    let (client, client_driver) = Stack::new(a, Policy::default())?;
    let (server, server_driver) = Stack::new(b, Policy::default())?;
    let address: SocketAddr = "192.0.2.2:7000".parse()?;
    let mut listener = server.bind(address)?;
    let mut socket = client.bind("192.0.2.1:0".parse()?)?;
    let exchange = async {
        let mut buf = [0; 1500];
        let mut tx = socket.create_sender();
        tx.send(SendDatagram::new(address, b"echo")).await?;
        let request = listener.recv(&mut buf).await?;
        let mut reply = listener.create_sender();
        reply
            .send(SendDatagram::new(request.peer, &buf[..request.len]))
            .await?;
        let response = socket.recv(&mut buf).await?;
        assert_eq!(&buf[..response.len], b"echo");
        println!("received {} bytes from {}", response.len, response.peer);
        Ok::<_, rama_udp::DatagramError>(())
    };
    tokio::select! {
        result = client_driver.run() => result?,
        result = server_driver.run() => result?,
        result = exchange => result?,
    }
    Ok(())
}
