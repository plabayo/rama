use std::net::SocketAddrV6;

use super::*;
use std::assert_matches;

#[test]
fn mark_builders_preserve_zero_and_clear_explicit_marks() {
    let mut datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"");
    assert_eq!(datagram.mark(), None);
    assert_eq!(datagram.set_mark(0).mark(), Some(0));
    assert_eq!(
        datagram.maybe_set_mark(Some(u32::MAX)).mark(),
        Some(u32::MAX)
    );
    assert_eq!(datagram.unset_mark().mark(), None);
    assert_eq!(datagram.with_mark(0).mark(), Some(0));
    assert_eq!(
        datagram.maybe_with_mark(Some(7)).without_mark().mark(),
        None
    );
}

#[test]
fn validates_family_payload_limits() {
    let capabilities = DatagramCapabilities::portable();
    let maximum = vec![0; crate::MAX_UDP_PAYLOAD_IPV4];
    let datagram = SendDatagram::new(([127, 0, 0, 1], 443), &maximum);
    datagram.validate(capabilities).unwrap();

    let payload = vec![0; crate::MAX_UDP_PAYLOAD_IPV4 + 1];
    let datagram = SendDatagram::new(([127, 0, 0, 1], 443), &payload);

    assert_matches!(
        datagram.validate(capabilities),
        Err(DatagramError::PayloadTooLarge { .. }),
    );
}

#[test]
fn rejects_mismatched_source_family() {
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.send_source_ip = true;
    let datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"packet")
        .with_source_ip(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));

    assert_matches!(
        datagram.validate(capabilities),
        Err(DatagramError::SourceAddressFamilyMismatch { .. }),
    );
}

#[test]
fn rejects_a_source_port_a_socket_cannot_select() {
    let datagram = SendDatagram::new(([127, 0, 0, 1], 443), b"packet").with_source_port(8443);
    assert_matches!(
        datagram.validate(DatagramCapabilities::portable()),
        Err(DatagramError::Unsupported(DatagramFeature::SendSourcePort)),
    );
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.send_source_port = true;
    datagram.validate(capabilities).unwrap();
}

#[test]
fn rejects_invalid_segmentation_and_unsupported_metadata() {
    let destination = SocketAddress::from(([127, 0, 0, 1], 443));
    assert_matches!(
        SendDatagram::new(destination, b"abc")
            .with_segment_size(NonZeroUsize::new(3).unwrap())
            .validate(DatagramCapabilities::portable()),
        Err(DatagramError::InvalidSegmentSize { .. }),
    );
    assert_matches!(
        SendDatagram::new(destination, b"abc")
            .with_ecn(EcnCodepoint::Ect0)
            .validate(DatagramCapabilities::portable()),
        Err(DatagramError::Unsupported(DatagramFeature::SendEcn)),
    );
}

#[test]
fn canonicalizes_ipv4_mapped_addresses() {
    let mapped: SocketAddress = "[::ffff:127.0.0.1]:443".parse().unwrap();
    let source = "::ffff:127.0.0.2".parse().unwrap();
    let datagram = SendDatagram::new(mapped, b"packet").with_source_ip(source);
    assert_eq!(datagram.destination(), SocketAddress::local_ipv4(443));
    assert_eq!(datagram.source_ip(), Some([127, 0, 0, 2].into()));
}

#[test]
fn enforces_the_segment_count_limit() {
    let mut capabilities = DatagramCapabilities::portable();
    capabilities.max_payload_ipv4 = 2;
    capabilities.max_send_segments = 2;
    let segment_size = NonZeroUsize::new(2).unwrap();

    let accepted =
        SendDatagram::new(([127, 0, 0, 1], 443), b"abcd").with_segment_size(segment_size);
    assert_eq!(accepted.segment_size(), Some(segment_size));
    assert_eq!(accepted.segment_count(), 2);
    accepted.validate(capabilities).unwrap();

    let rejected =
        SendDatagram::new(([127, 0, 0, 1], 443), b"abcde").with_segment_size(segment_size);
    assert_eq!(rejected.segment_count(), 3);
    assert_matches!(
        rejected.validate(capabilities),
        Err(DatagramError::TooManySegments { count: 3, max: 2 }),
    );

    let oversized_segment = SendDatagram::new(([127, 0, 0, 1], 443), b"abcd")
        .with_segment_size(NonZeroUsize::new(3).unwrap());
    assert_matches!(
        oversized_segment.validate(capabilities),
        Err(DatagramError::InvalidSegmentSize {
            payload_len: 4,
            segment_size: 3,
        }),
    );
}

#[test]
fn option_set_tracks_each_builder_and_ignores_only_selected_options() {
    use SendDatagramOptions as Options;

    let plain = SendDatagram::new(([127, 0, 0, 1], 443), b"payload");
    let source = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let stride = NonZeroUsize::new(4).unwrap();

    for (datagram, option) in [
        (plain.with_ecn(EcnCodepoint::NotEct), Options::ECN),
        (plain.with_mark(0), Options::MARK),
        (plain.with_source_ip(source), Options::SOURCE_IP),
        (plain.with_source_port(0), Options::SOURCE_PORT),
        (plain.with_source_interface(0), Options::SOURCE_INTERFACE),
        (plain.with_segment_size(stride), Options::SEGMENTATION),
    ] {
        assert_eq!(datagram.options(), option);
        assert!(!datagram.is_plain());
        assert!(datagram.options().without(option).is_empty());
    }
    assert!(plain.is_plain());

    let mut datagram = plain
        .with_mark(0)
        .with_ecn(EcnCodepoint::Ect0)
        .with_source_ip(source)
        .with_source_port(0)
        .with_source_interface(0)
        .with_segment_size(stride);

    assert!(datagram.options().contains(Options::MARK));
    assert!(
        datagram
            .options()
            .without(Options::MARK)
            .contains(Options::SOURCE_INTERFACE)
    );
    datagram
        .maybe_set_ecn(None)
        .unset_source_ip()
        .unset_source_port()
        .maybe_set_source_interface(None)
        .unset_segment_size();
    assert_eq!(datagram.options(), Options::MARK);
    assert!(datagram.without_mark().options().is_empty());
}

#[test]
fn source_address_round_trips_the_scope_and_clears_it_for_ipv4() {
    let v6 = SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 12);
    let packet = SendDatagram::new(([127, 0, 0, 1], 443), b"payload");
    assert_eq!(packet.with_source_ip((*v6.ip()).into()).source_addr(), None);

    let packet = packet.with_source_addr(v6.into());
    assert!(packet.options().contains(SendDatagramOptions::SOURCE_IP));
    assert!(packet.options().contains(SendDatagramOptions::SOURCE_PORT));
    assert_eq!(packet.source_addr(), Some(v6.into()));
    assert_eq!(packet.source_interface(), Some(12));
    assert!(
        packet
            .options()
            .contains(SendDatagramOptions::SOURCE_INTERFACE)
    );

    let global = SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 7, 12);
    let replaced_ip = (*global.ip()).into();
    assert_eq!(
        packet.with_source_ip(replaced_ip).source_interface(),
        Some(v6.scope_id())
    );
    assert_eq!(
        packet
            .with_source_interface(12)
            .with_source_ip(replaced_ip)
            .source_interface(),
        Some(12),
    );
    let global_packet = packet
        .with_source_interface(3)
        .with_source_addr(global.into());
    assert_eq!(global_packet.source_ip(), Some((*global.ip()).into()));
    assert_eq!(global_packet.source_interface(), Some(global.scope_id()));
    assert_eq!(global_packet.source_addr(), Some(global.into()));
    let wider = SocketAddrV6::new("ff05::1".parse().unwrap(), 443, 9, 12);
    let wider_packet = packet
        .with_source_addr(wider.into())
        .with_source_interface(3);
    assert_eq!(wider_packet.source_interface(), Some(3));
    assert_eq!(wider_packet.source_addr(), Some(wider.into()));

    let v4 = std::net::Ipv4Addr::LOCALHOST;
    let mapped = SocketAddrV6::new(v4.to_ipv6_mapped(), 0, 0, 12);
    let packet = packet.with_source_addr(mapped.into());
    assert_eq!(packet.source_addr(), Some((v4, 0).into()));
    assert_eq!(packet.source_interface(), None);
    assert!(
        !packet
            .options()
            .contains(SendDatagramOptions::SOURCE_INTERFACE)
    );
}
