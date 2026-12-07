use super::*;
use std::assert_matches;

#[tokio::test]
async fn packet_marks_are_off_by_default() {
    use crate::{DatagramSenderExt as _, DatagramSocketExt as _, SendDatagram};
    use rama_net::stream::Socket as _;

    let mut receiver = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let sender = UdpPacketSocket::bind(([127, 0, 0, 1], 0)).await.unwrap();
    let mut sender = sender.create_sender();
    let packet = SendDatagram::new(receiver.local_addr().unwrap(), b"payload");
    assert!(!receiver.capabilities().receive_mark);
    assert!(!receiver.capabilities().send_mark);
    assert_matches!(
        sender.send(packet.with_mark(0)).await,
        Err(DatagramError::Unsupported(DatagramFeature::SendMark))
    );
    sender.send(packet).await.unwrap();
    let metadata = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        receiver.recv(&mut [0; 8]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(metadata.mark, None);
}

#[cfg(not(target_os = "linux"))]
#[tokio::test]
async fn required_marks_are_refused_by_name() {
    for feature in [DatagramFeature::ReceiveMark, DatagramFeature::SendMark] {
        let factory = UdpSocketFactory::new(UdpSocketConfig::new().with_required_feature(feature));
        assert_matches!(
            factory.bind(([127, 0, 0, 1], 0)).await,
            Err(DatagramError::Unsupported(missing)) if missing == feature
        );
    }
}

#[test]
fn config_builders_preserve_options_and_deduplicate_requirements() {
    let mut options = SocketOptions::default_udp();
    options.broadcast = Some(true);
    let mut config = UdpSocketConfig::new()
        .with_socket_options(options)
        .with_required_feature(DatagramFeature::SendEcn)
        .with_required_feature(DatagramFeature::SendEcn);

    assert_eq!(config.socket_options().broadcast, Some(true));
    assert_eq!(config.required_features(), &[DatagramFeature::SendEcn]);
    assert!(!config.setup.receive_original_destination);

    config.set_required_feature(DatagramFeature::ReceiveOriginalDestination);
    assert_eq!(
        config.required_features(),
        &[
            DatagramFeature::SendEcn,
            DatagramFeature::ReceiveOriginalDestination,
        ]
    );
    assert!(config.setup.receive_original_destination);

    assert_matches!(
        config.validate_capabilities(crate::DatagramCapabilities::portable()),
        Err(DatagramError::Unsupported(DatagramFeature::SendEcn)),
    );
    let capabilities = crate::DatagramCapabilities {
        send_ecn: true,
        receive_original_destination: true,
        ..crate::DatagramCapabilities::portable()
    };
    config.validate_capabilities(capabilities).unwrap();
}

/// A buffer floor never shrinks a socket's buffers, grows them as far as the platform allows
/// and leaves an explicitly sized buffer alone.
#[tokio::test]
async fn a_buffer_floor_grows_the_kernel_buffers_best_effort() {
    let socket = Socket::new(Domain::IPv4.into(), Type::Datagram.into(), None).unwrap();
    let before = socket.recv_buffer_size().unwrap();
    grow_buffer(&socket, Buffer::Receive, before * 2);
    assert!(socket.recv_buffer_size().unwrap() >= before);
    grow_buffer(&socket, Buffer::Send, 1);
    assert!(
        socket.send_buffer_size().unwrap() > 1,
        "a floor below the size changes nothing"
    );

    let address: SocketAddress = "127.0.0.1:0".parse().unwrap();
    let mut options = SocketOptions::default_udp();
    options.recv_buffer_size = Some(before);
    let config = UdpSocketConfig::default()
        .with_socket_options(options)
        .with_min_buffer_size(before * 4);
    assert_eq!(config.min_buffer_size(), Some(before * 4));
    UdpSocketFactory::new(config).bind(address).await.unwrap();
}

/// Wrapping a socket the caller bound sets up the metadata the configuration asks for and
/// validates what it requires, through both entries. Where the platform provides
/// transparent-proxy original destinations the feature is reported; where it does not, the
/// requirement is refused by name.
#[tokio::test]
async fn wrapping_requests_the_configured_metadata() {
    let feature = DatagramFeature::ReceiveOriginalDestination;
    let config = UdpSocketConfig::default().with_required_feature(feature);

    let bound = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    check_wrapped(feature, config.wrap_std(bound));

    let bound = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    bound.set_nonblocking(true).unwrap();
    let registered = crate::UdpSocket::from_std(bound).unwrap();
    check_wrapped(feature, config.wrap_tokio(registered));
}

fn check_wrapped(feature: DatagramFeature, wrapped: Result<UdpPacketSocket, DatagramError>) {
    match wrapped {
        Ok(socket) => {
            assert!(
                socket.capabilities().supports(feature),
                "a socket that satisfied the requirement reports the feature"
            );
        }
        Err(DatagramError::Unsupported(refused)) => {
            assert_eq!(refused, feature, "the refusal names the feature");
            #[cfg(any(target_os = "android", target_os = "linux"))]
            panic!("this platform sets the original-destination options when asked");
        }
        Err(other) => panic!(
            "an unexpected error: the metadata setup turns a refused socket option into a \
             capability the socket does not have, so a required feature is refused by name \
             rather than as an error: {other:?}"
        ),
    }
}

#[cfg(target_os = "linux")]
mod linux;
