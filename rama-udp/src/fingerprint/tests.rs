use super::*;
use crate::{
    DatagramMetadata, EcnCodepoint,
    userspace::{
        OptionReport,
        fixtures::{UDP4, UDP6},
    },
};
use rama_core::extensions::{Egress, Extensions, Ingress, NoExtensionsTransfer};
use serde_json::to_value;

fn packet(bytes: &[u8]) -> Observation {
    let Capture::Packet(o) = Capture::packet(bytes, Some(3)).unwrap() else {
        panic!()
    };
    o
}

#[test]
fn ancillary_data_cannot_supply_a_header() {
    let o = packet(&UDP4);
    for ecn in [None, Some(EcnCodepoint::NotEct), Some(EcnCodepoint::Ce)] {
        let metadata = DatagramMetadata {
            local: o.path.local.into(),
            peer: o.path.peer.into(),
            len: 4,
            original_len: 4,
            interface_index: Some(3),
            mark: Some(42),
            ecn,
            ..Default::default()
        };
        let capture = Capture::ancillary(Ok(metadata)).unwrap();
        assert_eq!(
            UdpFingerprint::compute_from_capture(&capture),
            Err(FingerprintError::MissingHeaders)
        );
    }
}

fn key(o: &Observation) -> Result<String, FingerprintError> {
    UdpFingerprint::compute_from_observation(o).map(|k| k.to_string())
}

#[test]
fn length_and_path_change_without_changing_identity() {
    for (bytes, expected) in [
        (&UDP4[..], "udp1:4df:0:1:-"),
        (&UDP6[..], "udp1:6:0.17:1:-"),
    ] {
        let original = packet(bytes);
        assert_eq!(key(&original).unwrap(), expected);
        let fingerprint = UdpFingerprint::compute_from_observation(&original).unwrap();
        assert_eq!(to_value(&fingerprint).unwrap(), expected);
        let mut header = original.header;
        header.source.set_port(555);
        header.destination.set_port(556);
        header.hop_limit = 51;
        header.traffic_class = 3;
        match &mut header.ip {
            IpFields::V4 { identification, .. } => *identification = 0,
            IpFields::V6 { flow_label } => *flow_label = 0,
        }
        let mut buf = [0; 128];
        let n = header
            .encode(b"different", &[], wire::Checksum::Required, &mut buf)
            .unwrap();
        let changed = packet(&buf[..n]);
        assert_eq!(key(&changed), key(&original));
        assert_eq!(
            UdpFingerprint::compute_from_observation(&changed),
            UdpFingerprint::compute_from_observation(&original)
        );
        assert_ne!(changed.udp_len, original.udp_len);
        assert_ne!(changed.header.hop_limit, original.header.hop_limit);
        let n = header
            .encode(
                &[],
                &[1, 6, 6, 0, 0, 0, 42, 0],
                wire::Checksum::Required,
                &mut buf,
            )
            .unwrap();
        let emitted = packet(&buf[..n]);
        assert!(key(&emitted).unwrap().ends_with(":+1.1,6.6,0.1"));
    }
    let mut omitted = UDP4;
    omitted[26..28].fill(0);
    assert_eq!(key(&packet(&omitted)).unwrap(), "udp1:4df:0:0:-");
    let mut invalid = UDP6;
    invalid[46..48].fill(0);
    assert_eq!(
        Capture::packet(&invalid, None).unwrap_err(),
        wire::Error::Checksum
    );
}

#[test]
fn bounded_layout_and_unavailable_options() {
    let mut o = packet(&UDP4);
    o.options = Surplus::Present(Box::new([30, 2, 30, 3, 99, 1, 0]));
    let original = key(&o).unwrap();
    assert_eq!(original, "udp1:4df:0:1:+30.2,30.3,1.1,0.1");
    o.options = Surplus::Present(Box::new([30, 2, 30, 3, 0, 1, 0]));
    assert_eq!(key(&o).unwrap(), original);
    o.options = Surplus::Present(Box::new([1, 30, 2, 30, 3, 0, 0]));
    assert_ne!(key(&o).unwrap(), original);
    let mut extended = [0; 512];
    extended[..4].copy_from_slice(&[30, 255, 2, 0]);
    o.options = Surplus::Present(Box::new(extended));
    assert!(key(&o).unwrap().ends_with(":+30.512"));
    assert_eq!(option_layout(&[1; 64]).unwrap().as_slice(), &[(1, 1); 64]);
    assert!(!option_layout(&[1; 8]).unwrap().spilled());
    for bytes in [
        &[1; 65][..],
        &[0, 1],
        &[30, 1],
        &[30, 255],
        &[192, 2],
        &[1; 513],
    ] {
        o.options = Surplus::Present(bytes.into());
        assert_eq!(key(&o), Err(FingerprintError::DiscardedOptions));
    }
    o.options = Surplus::Disabled;
    assert_eq!(key(&o), Err(FingerprintError::Disabled));
    o.options = Surplus::Processed(Box::new(OptionReport {
        raw: Box::default(),
        datagram: wire::Report::default(),
        fragments: Some(wire::Report::default()),
        discarded: None,
    }));
    assert_eq!(key(&o), Err(FingerprintError::Reassembled));
    o.options = Surplus::Absent;
    o.ip_options = None;
    assert_eq!(key(&o), Err(FingerprintError::Truncated));
    assert_eq!(
        UdpFingerprint::compute_from_observation(&o),
        Err(FingerprintError::Truncated)
    );
    let ext = Extensions::new();
    let capture = ext.insert(Capture::Packet(o.clone()));
    assert_eq!(
        UdpFingerprint::compute_from_capture(capture),
        Err(FingerprintError::Truncated)
    );
    assert_eq!(
        UdpFingerprint::compute(&ext, &o),
        Err(FingerprintError::Truncated)
    );
    let mut v6 = packet(&UDP6);
    let mut v4 = packet(&UDP4);
    v4.next_header = v6.next_header;
    assert_eq!(key(&v4), Err(FingerprintError::Invalid));
    v6.checksum = 0;
    assert_eq!(key(&v6), Err(FingerprintError::Invalid));
    v6.next_header = None;
    assert_eq!(key(&v6), Err(FingerprintError::MissingHeaders));
}

#[test]
fn explicit_ingress_and_empty_option_area() {
    let mut observation = packet(&UDP4);
    let ingress = Extensions::new();
    let egress = Extensions::new();
    let first = ingress.insert(Capture::Packet(observation.clone()));
    observation.options = Surplus::Present(Box::default());
    let second = egress.insert(Capture::Packet(observation.clone()));
    assert_eq!(key(&observation).unwrap(), "udp1:4df:0:1:+");
    assert_ne!(
        UdpFingerprint::compute_from_capture(first),
        UdpFingerprint::compute_from_capture(second)
    );
    for reverse in [true, false] {
        let request = Extensions::new();
        if reverse {
            request.insert(Egress(egress.clone()));
        }
        request.insert(Ingress(ingress.clone()));
        if !reverse {
            request.insert(Egress(egress.clone()));
        }
        assert!(Capture::extract(&request, observation.path).is_none());
        let client = request.get_connection_ref::<Ingress<Extensions>>().unwrap();
        assert!(std::ptr::eq(
            first,
            Capture::extract(&client.0, observation.path).unwrap()
        ));
    }
}

#[test]
fn detached_capture_only_matches_the_latest_path() {
    let o = packet(&UDP4);
    let path = o.path;
    let connection = Extensions::new();
    let first = connection.insert(Capture::Packet(o.clone()));
    let mut next = o;
    next.path.interface = Some(4);
    let migrated = connection.fork();
    migrated.insert(Capture::Packet(next.clone()));
    assert!(Capture::extract(&migrated, path).is_none());
    assert!(Capture::extract(&migrated, next.path).is_some());
    let mut other = path;
    other.peer.set_port(80);
    assert!(Capture::extract(&connection, other).is_none());
    let inner = connection
        .fork_connection(&NoExtensionsTransfer::new())
        .fork();
    assert!(Capture::extract(&inner, path).is_none());
    let outer = inner.parent_connection().unwrap();
    assert!(std::ptr::eq(first, Capture::extract(outer, path).unwrap()));
}
