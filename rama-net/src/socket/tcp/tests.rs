use tokio::net::{TcpListener, TcpStream};

use super::*;

async fn connected_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, _) = listener.accept().await.unwrap();
    (client, server)
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "windows"
))]
#[tokio::test]
async fn tcp_info_reports_the_bytes_of_a_transfer() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const LEN: usize = 300_000;

    let (mut client, mut server) = connected_pair().await;
    let reader = tokio::spawn(async move {
        let mut buf = vec![0; LEN];
        server.read_exact(&mut buf).await.unwrap();
        server
    });
    client.write_all(&vec![7; LEN]).await.unwrap();
    let server = reader.await.unwrap();

    let sent = TcpInfo::try_from_socket(&client).unwrap();
    let received = TcpInfo::try_from_socket(&server).unwrap();

    assert!(sent.bytes_sent().unwrap() >= LEN as u64);
    assert_eq!(received.bytes_received(), Some(LEN as u64));
    assert!(sent.snd_mss().unwrap() > 0);
    assert!(sent.snd_cwnd().unwrap() >= u64::from(sent.snd_mss().unwrap()));
    // Older Linux kernels do not report the windows.
    assert!(sent.snd_wnd().is_none_or(|w| w > 0));
    assert!(received.rcv_wnd().is_none_or(|w| w > 0));
    assert!(sent.rtt().is_some());

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // The peer read every byte, so nothing is left unsent.
        assert_eq!(sent.notsent_bytes(), Some(0));
        assert!(received.rcv_ssthresh().unwrap() > 0);
        assert!(sent.busy_time().is_some());
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "windows"
)))]
#[tokio::test]
async fn tcp_info_is_unsupported() {
    let (client, _server) = connected_pair().await;
    assert_eq!(
        TcpInfo::try_from_socket(&client).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[tokio::test]
async fn notsent_lowat_round_trips_and_resets() {
    let (client, _server) = connected_pair().await;

    set_tcp_notsent_lowat(&client, 16 * 1024).unwrap();
    assert_eq!(tcp_notsent_lowat(&client).unwrap(), 16 * 1024);

    set_tcp_notsent_lowat(&client, 0).unwrap();
    assert_eq!(tcp_notsent_lowat(&client).unwrap(), 0);
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[test]
fn socket_options_apply_notsent_lowat() {
    use crate::socket::{SocketOptions, opts::Domain};

    let socket = SocketOptions {
        tcp_notsent_lowat: Some(32 * 1024),
        ..SocketOptions::default_tcp()
    }
    .try_build_socket(Domain::IPv4)
    .unwrap();
    assert_eq!(tcp_notsent_lowat(&socket).unwrap(), 32 * 1024);
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[tokio::test]
async fn stream_options_apply_notsent_lowat() {
    use crate::stream::layer::TcpStreamOptions;

    let (client, _server) = connected_pair().await;
    TcpStreamOptions {
        tcp_notsent_lowat: Some(48 * 1024),
        ..Default::default()
    }
    .try_apply(&client)
    .unwrap();
    assert_eq!(tcp_notsent_lowat(&client).unwrap(), 48 * 1024);
}
