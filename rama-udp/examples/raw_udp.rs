//! Echo over kernel UDP on loopback and observe the incoming IP traffic class and TTL.
//!
//! Build with `cargo build -p rama-udp --example raw_udp` and run
//! `target/debug/examples/raw_udp` on Linux with `CAP_NET_RAW`.

#![expect(clippy::print_stdout, reason = "display captured headers")]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("This example requires Linux");
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use rama_net::{
        ip::{
            IpPacket,
            io::{PacketIoError, PacketReceiver, PacketReceiverExt, raw::RawIpv4Socket},
        },
        socket::{DeviceName, opts::Protocol},
    };
    use rama_udp::{UdpSocket, userspace::wire::Header};
    use std::{net::Ipv4Addr, time::Duration};
    use tokio::time::timeout;

    let local = Ipv4Addr::LOCALHOST;
    let mut observer = RawIpv4Socket::bind(DeviceName::new("lo"), local, Protocol::UDP)?;
    let relay = UdpSocket::bind((local, 0)).await?;
    let server = relay.local_addr()?;
    let client = UdpSocket::bind((local, 0)).await?;
    client.set_ttl(42)?;
    client.send_to(b"ping", server).await?;
    let mut data = [0; 32];
    let (n, peer) = relay.recv_from(&mut data).await?;
    relay.send_to(&data[..n], peer).await?;
    let (n, _) = client.recv_from(&mut data).await?;
    assert_eq!(&data[..n], b"ping");

    // Match both addresses and ports. Loopback checksums may be incomplete.
    let mut buf = vec![0; observer.capabilities().max_packet_size];
    timeout(Duration::from_secs(2), async {
        loop {
            let len = observer.recv(&mut buf).await?.len;
            let Ok(ip) = IpPacket::parse(&buf[..len]) else {
                continue;
            };
            let Ok(header) = Header::inspect(ip) else {
                continue;
            };
            if header.source == peer && header.destination == server {
                println!(
                    "echo ping, UDP from {peer}, TTL {}, traffic class {}",
                    header.hop_limit, header.traffic_class
                );
                break;
            }
        }
        Ok::<_, PacketIoError>(())
    })
    .await??;
    Ok(())
}
