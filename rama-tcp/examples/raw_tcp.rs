//! Observe a TCP handshake on a shared Linux raw socket.
//!
//! `local_open_only` reports what Rama saw during connect. Even a successful
//! result can coincide with a kernel reset. Use `userspace_tcp` for a working
//! stream exchange, or `rama_tcp::server::TcpListener` for a host service.
//!
//! Linux only. Build with `cargo build -p rama-tcp --example raw_tcp`.
//! Run `target/debug/examples/raw_tcp` with CAP_NET_RAW on an isolated
//! link. Use lab0 at 192.0.2.1/30 and a controlled peer at 192.0.2.2:7000.
//! Exiting drops the sockets. No interface or firewall changes are made.
//! Have the peer listen on TCP. At both ends look for RST from
//! 192.0.2.1 with SEQ equal to the peer SYN-ACK's ACK. The reverse
//! experiment with a userspace listener elicited RST+ACK on ingress SYN.

#![expect(clippy::print_stdout, reason = "lab transcript")]

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("SKIP Linux required");
}

#[cfg(target_os = "linux")]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use rama_net::ip::{
        IpProtocol,
        io::raw::{Config, Endpoint, Header},
    };
    use rama_tcp::userspace::{Policy, Stack};
    use std::time::Duration;

    let endpoint = Endpoint::open(Config {
        local: "192.0.2.1".parse()?,
        interface: "lab0",
        protocol: IpProtocol::TCP,
        header: Header::Caller,
    })?;

    // A raw socket also sees kernel-owned connections on unrelated ports.
    let (stack, driver) = Stack::new(
        endpoint,
        Policy {
            reset_unknown: false,
            ..Default::default()
        },
    )?;
    let local = "192.0.2.1:7001".parse()?;
    let peer = "192.0.2.2:7000".parse()?;
    let task = tokio::spawn(driver.run());
    let result =
        tokio::time::timeout(Duration::from_secs(1), stack.connect(local, peer, None)).await;
    println!(
        "local_open_only {:?} (check the peer capture for a kernel reset)",
        result.as_ref().map(|r| r.as_ref().map(|_| ()))
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    stack.shutdown();
    task.await??;
    Ok(())
}
