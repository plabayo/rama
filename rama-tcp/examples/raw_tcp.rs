//! Echo over kernel TCP on loopback and observe the client SYN options.
//!
//! Build with `cargo build -p rama-tcp --example raw_tcp` and run
//! `target/debug/examples/raw_tcp` on Linux with `CAP_NET_RAW`.

#![expect(clippy::print_stdout, reason = "display captured headers")]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("This example requires Linux");
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use rama_core::graceful::WeakScope;
    use rama_net::{
        address::SocketAddress,
        ip::io::{PacketIoError, PacketReceiver, PacketReceiverExt, raw::RawIpv4Socket},
        socket::{DeviceName, opts::Protocol},
    };
    use rama_tcp::{client::TcpStreamConnector, server::TcpListener, userspace::capture};
    use std::{net::Ipv4Addr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    let local = Ipv4Addr::LOCALHOST;
    let mut observer = RawIpv4Socket::bind(DeviceName::new("lo"), local, Protocol::TCP)?;
    let listener =
        TcpListener::bind_address(SocketAddress::local_ipv4(0), WeakScope::detached()).await?;
    let server = listener.local_addr()?;
    let mut client = ().connect(server).await?;
    let (mut stream, peer) = listener.accept().await?;

    client.write_all(b"ping").await?;
    let mut data = [0; 4];
    stream.read_exact(&mut data).await?;
    stream.write_all(&data).await?;
    client.read_exact(&mut data).await?;
    assert_eq!(&data, b"ping");

    // Match both addresses and ports. Loopback checksums may be incomplete.
    let mut buf = vec![0; observer.capabilities().max_packet_size];
    timeout(Duration::from_secs(2), async {
        loop {
            let len = observer.recv(&mut buf).await?.len;
            let Ok(syn) = capture::inspect_syn(&buf[..len]) else {
                continue;
            };
            let obs = syn.observation;
            if SocketAddress::from(obs.source) == peer && obs.destination == server {
                println!(
                    "echo ping, SYN from {peer}, MSS {:?}, window {}, checksum verified {}",
                    obs.options.offer().mss,
                    obs.header.window,
                    syn.checksum_verified
                );
                break;
            }
        }
        Ok::<_, PacketIoError>(())
    })
    .await??;
    Ok(())
}
