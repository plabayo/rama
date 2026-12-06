use std::{
    assert_matches,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket},
    num::NonZeroUsize,
    time::Duration,
};

use rama_net::{
    socket::core::{Domain, Protocol, Socket, Type},
    stream::Socket as _,
};

use super::{UdpSocketConfig, UdpSocketFactory};
use crate::{
    DatagramError, DatagramFeature, DatagramMetadata, DatagramSender as _, DatagramSenderExt as _,
    DatagramSocket as _, DatagramSocketExt as _, EcnCodepoint, SendDatagram, UdpPacketSocket,
    sys::{get_socket_option, set_socket_option},
};

const WAIT: Duration = Duration::from_secs(3);

fn v6_socket(only_v6: bool, address: Ipv6Addr) -> io::Result<StdUdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(only_v6)?;
    socket.bind(&SocketAddr::from((address, 0)).into())?;
    Ok(socket.into())
}

#[test]
fn losing_send_permissions_keeps_the_os_error_and_never_sends_unmarked() {
    std::thread::spawn(|| {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let receiver = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let destination = receiver.local_addr().unwrap();
            receiver.set_nonblocking(true).unwrap();
            let factory = UdpSocketFactory::new(UdpSocketConfig::new().with_send_mark(true));
            let source = factory.bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            if !source.capabilities().send_mark {
                return;
            }

            drop_thread_capabilities();
            let after_drop = factory.bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            assert!(!after_drop.capabilities().send_mark);
            let mut sender = source.create_sender();
            let packet = SendDatagram::new(destination, b"sent");
            assert_matches!(
                sender.send(packet.with_mark(99)).await,
                Err(DatagramError::Io(error)) if error.raw_os_error() == Some(libc::EPERM)
            );
            assert_matches!(
                receiver.recv(&mut [0; 8]),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
            );
            sender.send(packet).await.unwrap();
        });
    })
    .join()
    .unwrap();
}

fn drop_thread_capabilities() {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    let header = [LINUX_CAPABILITY_VERSION_3, 0];
    let data = [0u32; 6];
    // SAFETY: Linux capset v3 reads a two-word header and two effective/permitted/inheritable
    // triples. PID zero applies to the dedicated test thread, which exits without reuse.
    let rc = unsafe { libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) };
    assert_eq!(rc, 0, "{}", io::Error::last_os_error());
}

#[tokio::test]
async fn marked_socket_capabilities_across_families() {
    let ipv4 = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let receive_supported = set_socket_option(&ipv4, libc::SOL_SOCKET, libc::SO_RCVMARK, 1).is_ok();
    let config = UdpSocketConfig::new()
        .with_required_feature(DatagramFeature::ReceiveMark)
        .with_receive_gro(false);
    if !receive_supported {
        assert_matches!(
            config.wrap_std(ipv4),
            Err(DatagramError::Unsupported(DatagramFeature::ReceiveMark))
        );
        return;
    }

    let send_config = UdpSocketConfig::new().with_required_feature(DatagramFeature::SendMark);
    let mut sockets = vec![(ipv4, false)];
    if let Ok(ipv6) = v6_socket(true, Ipv6Addr::LOCALHOST) {
        sockets.push((ipv6, false));
        sockets.push((v6_socket(false, Ipv6Addr::UNSPECIFIED).unwrap(), true));
        sockets.push((
            v6_socket(false, Ipv4Addr::LOCALHOST.to_ipv6_mapped()).unwrap(),
            false,
        ));
    }

    for (receiver, dual) in sockets {
        let address = receiver.local_addr().unwrap();
        let mut receiver = config.wrap_std(receiver).unwrap();
        assert!(receiver.capabilities().receive_mark);
        assert!(!receiver.capabilities().send_mark);
        let ordinary = if address.is_ipv4() {
            StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
        } else {
            let mapped =
                matches!(address, SocketAddr::V6(addr) if addr.ip().to_ipv4_mapped().is_some());
            v6_socket(!dual && !mapped, Ipv6Addr::UNSPECIFIED).unwrap()
        };
        let fallback = ordinary.try_clone().unwrap();
        let sender = match send_config.wrap_std(ordinary) {
            Ok(socket) => Some(socket),
            Err(DatagramError::Unsupported(DatagramFeature::SendMark)) => None,
            Err(error) => panic!("unexpected send mark probe error: {error}"),
        };
        if let Some(socket) = &sender {
            assert!(socket.create_sender().capabilities().send_mark);
        }

        let destinations = if dual {
            vec![
                SocketAddr::from((Ipv6Addr::LOCALHOST, address.port())),
                SocketAddr::from((Ipv4Addr::LOCALHOST, address.port())),
            ]
        } else {
            vec![address]
        };
        for destination in destinations {
            fallback.send_to(b"default", destination).unwrap();
            let mut buffer = [0; 8];
            let metadata = tokio::time::timeout(WAIT, receiver.recv(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(metadata.mark, Some(0));
            assert_eq!(&buffer[..metadata.len], b"default");
            if let Some(socket) = &sender {
                let mut sender = socket.create_sender();
                let packet = SendDatagram::new(destination, b"marked").with_mark(u32::MAX);
                sender.send(packet).await.unwrap();
                let metadata = tokio::time::timeout(WAIT, receiver.recv(&mut buffer))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(metadata.mark, Some(u32::MAX), "{destination}");
                assert_eq!(&buffer[..metadata.len], b"marked");
            }
        }
    }
}

#[tokio::test]
async fn concurrent_marked_handles_keep_the_socket_default_and_batch_entries_separate() {
    let factory = UdpSocketFactory::new(
        UdpSocketConfig::new()
            .with_receive_mark(true)
            .with_send_mark(true)
            .with_receive_gro(false),
    );
    let mut receiver = factory.bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source = factory.bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    if !receiver.capabilities().receive_mark || !source.capabilities().send_mark {
        return;
    }
    source.socket_ref().set_mark(7).unwrap();
    let destination = receiver.local_addr().unwrap();

    let mut a = source.create_sender();
    let mut b = source.create_sender();
    let mut payloads = [[0u8; 8]; 32];
    let mut metas = [DatagramMetadata::default(); 32];
    let mut buffers = payloads.each_mut().map(|bytes| IoSliceMut::new(bytes));
    for _ in 0..64 {
        let a = async {
            for _ in 0..8 {
                a.send(SendDatagram::new(destination, b"").with_mark(0))
                    .await
                    .unwrap();
                tokio::task::yield_now().await;
            }
        };
        let b = async {
            for _ in 0..8 {
                b.send(SendDatagram::new(destination, &[9; 32]).with_mark(9))
                    .await
                    .unwrap();
                b.send(SendDatagram::new(destination, &[7])).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        tokio::join!(a, b);
        let mut counts = [0; 3];
        while counts.iter().sum::<usize>() < 24 {
            let count = tokio::time::timeout(WAIT, receiver.recv_batch(&mut buffers, &mut metas))
                .await
                .unwrap()
                .unwrap();
            for (meta, data) in metas[..count].iter().zip(&buffers) {
                let index = match meta.mark {
                    Some(0) if meta.len == 0 && !meta.truncated => 0,
                    Some(9) if meta.truncated && meta.original_len == 32 && data[..] == [9; 8] => 1,
                    Some(7) if meta.len == 1 && data[0] == 7 && !meta.truncated => 2,
                    other => panic!("unexpected packet mark {other:?}: {meta:?}"),
                };
                counts[index] += 1;
            }
        }
        assert_eq!(counts, [8; 3]);
    }
    assert_eq!(source.socket_ref().mark().unwrap(), 7);
}

#[tokio::test]
async fn marked_gso_carries_the_mark_on_a_short_tail_and_after_runtime_downgrade() {
    let source = UdpSocketFactory::new(UdpSocketConfig::new().with_send_mark(true))
        .bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    if !source.capabilities().send_mark || source.capabilities().max_send_segments < 2 {
        return;
    }
    let mut sender = source.create_sender();
    let gro = (libc::SOL_UDP, libc::UDP_GRO);
    for enabled in [true, false] {
        let std = StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        set_socket_option(&std, gro.0, gro.1, 1).unwrap();
        let mut receiver = UdpSocketConfig::new()
            .with_receive_mark(true)
            .with_receive_original_destination(true)
            .with_receive_gro(enabled)
            .wrap_std(std)
            .unwrap();
        if !receiver.capabilities().receive_mark {
            return;
        }
        assert_eq!(
            get_socket_option(&*receiver.socket_ref(), gro.0, gro.1).unwrap(),
            i32::from(enabled)
        );
        let destination = receiver.local_addr().unwrap();
        let packet = SendDatagram::new(destination, b"abcdEF")
            .with_mark(42)
            .with_ecn(EcnCodepoint::Ect0)
            .with_source_ip(Ipv4Addr::LOCALHOST.into())
            .with_segment_size(NonZeroUsize::new(4).unwrap());
        sender.send(packet).await.unwrap();
        if enabled {
            receive_marked(&mut receiver, b"abcdEF", Some(4)).await;
            continue;
        }
        receive_marked(&mut receiver, b"abcd", None).await;
        receive_marked(&mut receiver, b"EF", None).await;

        // IPv4 UDP GSO rejects a socket configured to skip UDP checksums.
        set_socket_option(
            &*source.socket_ref(),
            libc::SOL_SOCKET,
            libc::SO_NO_CHECK,
            1,
        )
        .unwrap();
        assert_matches!(
            sender.send(packet).await,
            Err(DatagramError::SegmentationRejected(error)) if error.raw_os_error() == Some(libc::EINVAL)
        );
        assert_eq!(sender.capabilities().max_send_segments, 1);
        for segment in packet.payload().chunks(4) {
            let fallback = SendDatagram::new(destination, segment)
                .maybe_with_mark(packet.mark())
                .maybe_with_ecn(packet.ecn());
            sender.send(fallback).await.unwrap();
            receive_marked(&mut receiver, segment, None).await;
        }
    }
}

#[expect(clippy::unwrap_used, reason = "assert the test datagram arrives")]
async fn receive_marked(receiver: &mut UdpPacketSocket, payload: &[u8], stride: Option<usize>) {
    let mut buffer = [0; 32];
    let meta = tokio::time::timeout(WAIT, receiver.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert!(!meta.truncated);
    assert_eq!(meta.segment_size.map(NonZeroUsize::get), stride);
    assert_eq!(&buffer[..meta.len], payload);
    assert_eq!(meta.mark, Some(42));
    assert_eq!(meta.ecn, Some(EcnCodepoint::Ect0));
    assert_eq!(
        meta.original_destination,
        Some(receiver.local_addr().unwrap())
    );
}
