//! Exercise a configured Windows packet-socket factory or UDP connector against a UDP echo peer.
//! See rama-net/examples/windows_compartment_probe/README.md for the fixture.

#[cfg(not(windows))]
fn main() {
    eprintln!("Run this fixture on native Windows");
    std::process::exit(1);
}

#[cfg(windows)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), rama_core::error::BoxError> {
    use rama_core::{Service as _, error::BoxError};
    use rama_net::{
        address::SocketAddress, client::ConnectRequest, socket::SocketOptions, stream::Socket as _,
    };
    use rama_udp::{
        DatagramSenderExt as _, DatagramSocket as _, DatagramSocketExt as _, SendDatagram,
        UdpSocketConfig, UdpSocketFactory, proxy::UdpConnector,
    };
    use std::{env, io, net::IpAddr, num::NonZeroU32, time::Duration};

    let args: Vec<_> = env::args().skip(1).collect();
    let [mode, source, peer, index, compartment] = args.as_slice() else {
        return Err(io::Error::other("usage: windows_packet_route <factory|connector> <source-ip> <peer> <index> <compartment-or-0>").into());
    };
    let source = SocketAddress::new(source.parse::<IpAddr>()?, 0);
    let peer = peer.parse::<SocketAddress>()?;
    let mut options = SocketOptions::default_udp();
    options.address = Some(source);
    options.interface_index = Some(index.parse::<NonZeroU32>()?);
    options.compartment = NonZeroU32::new(compartment.parse()?);
    let config = UdpSocketConfig::new().with_socket_options(options);
    let mut socket = match mode.as_str() {
        "factory" => UdpSocketFactory::new(config).bind(source).await?,
        "connector" => {
            UdpConnector::new()
                .with_config(config)
                .serve(ConnectRequest::new(peer.into()))
                .await?
                .conn
        }
        _ => return Err(io::Error::other("expected factory or connector").into()),
    };
    eprintln!("{mode} bound {}", socket.local_addr()?);
    let mut sender = socket.create_sender();
    tokio::time::timeout(Duration::from_secs(5), async {
        sender
            .send(SendDatagram::new(peer, mode.as_bytes()))
            .await?;
        let mut bytes = [0; 32];
        let metadata = socket.recv(&mut bytes).await?;
        assert_eq!(metadata.peer, peer);
        assert_eq!(&bytes[..metadata.len], mode.as_bytes());
        Ok::<(), BoxError>(())
    })
    .await??;
    Ok(())
}
