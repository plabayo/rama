//! Compare a raw UDP echo with the kernel's response on the same link.
//!
//! Use `userspace_udp` for an isolated echo exchange or `rama_udp::UdpSocket`
//! for a host service.
//!
//! Linux only. Build with `cargo build -p rama-udp --example raw_udp`.
//! Run `target/debug/examples/raw_udp` with CAP_NET_RAW on an isolated
//! link. Use lab0 at 192.0.2.1/30 and a controlled peer at 192.0.2.2:7000.
//! Exiting drops the sockets. No interface or firewall changes are made.
//! Have the peer echo UDP. Expect a four-byte reply. The kernel may
//! independently send ICMP port unreachable when the local port is unbound.
//! In the reverse direction, binding a kernel socket to the same port
//! delivered the incoming request to both sockets.

#![expect(clippy::print_stdout, reason = "lab transcript")]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("SKIP Linux required");
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rama_net::ip::{
        IpProtocol,
        io::raw::{Config, Endpoint, Header},
    };
    use rama_udp::{
        DatagramSenderExt, DatagramSocket, DatagramSocketExt, SendDatagram,
        userspace::{Policy, Stack},
    };

    let endpoint = Endpoint::open(Config {
        local: "192.0.2.1".parse()?,
        interface: "lab0",
        protocol: IpProtocol::UDP,
        header: Header::Caller,
    })?;

    let (stack, driver) = Stack::new(endpoint, Policy::default())?;
    let mut socket = stack.bind("192.0.2.1:7001".parse()?)?;
    let mut tx = socket.create_sender();
    let peer: rama_net::address::SocketAddress = "192.0.2.2:7000".parse()?;

    let exchange = async {
        tx.send(SendDatagram::new(peer, b"echo")).await?;
        let mut buf = [0; 1500];
        let msg = socket.recv(&mut buf).await?;
        assert_eq!(msg.peer, peer);
        assert_eq!(&buf[..msg.len], b"echo");
        println!("received echo (check the peer capture for ICMP port unreachable)");
        Ok::<_, rama_udp::DatagramError>(())
    };

    tokio::select! {
        result = driver.run() => result?,
        result = tokio::time::timeout(std::time::Duration::from_secs(2), exchange) => result??,
    }
    Ok(())
}
