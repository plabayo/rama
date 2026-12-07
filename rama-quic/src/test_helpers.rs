//! TLS fixtures shared by the transport and driver suites.

#![expect(
    clippy::unwrap_used,
    reason = "shared test fixtures fail immediately on invalid setup"
)]

use crate::{ClientConfig, ServerConfig, tls::TlsOptions};
use rama_quic_proto::TransportErrorCode;
use rama_tls::{
    client::TlsClientConfig,
    server::{LeafCertRequest, ServerAuthData, TlsServerConfig},
};

#[cfg(feature = "boring")]
#[path = "../tests/support/ech_keys/mod.rs"]
pub(crate) mod ech_keys;

pub(crate) fn identity() -> ServerAuthData {
    ServerAuthData::new_self_signed_leaf(LeafCertRequest::default()).unwrap()
}

pub(crate) fn options() -> TlsOptions {
    TlsOptions::default()
        .with_early_data(true)
        .with_early_data_context(b"rama-quic-test")
}

pub(crate) fn client(identity: &ServerAuthData) -> ClientConfig {
    let tls = TlsClientConfig::new()
        .with_alpn([b"rama-quic-test".as_slice().into()].into_iter().collect())
        .try_with_server_trust_anchors([identity.cert_chain.last().unwrap().clone()])
        .unwrap();
    ClientConfig::try_from_rama_tls(&tls, options()).unwrap()
}

pub(crate) fn server(identity: &ServerAuthData) -> ServerConfig {
    let tls = TlsServerConfig::new()
        .with_alpn([b"rama-quic-test".as_slice().into()].into_iter().collect())
        .with_server_auth(identity.clone());
    ServerConfig::try_from_rama_tls(&tls, options()).unwrap()
}

pub(crate) fn untrusted_identity() -> ServerAuthData {
    let mut request = LeafCertRequest::default();
    request.config.subject.organisation_name = Some("Rama test issuer".into());
    ServerAuthData::new_self_signed_leaf(request).unwrap()
}

pub(crate) fn untrusted_certificate_error() -> TransportErrorCode {
    // TLS unknown_ca alert, independent of the provider's native error type.
    TransportErrorCode::crypto(48)
}

/// Protect a test handshake flight carried in one CRYPTO frame per Initial.
pub(crate) fn protect_test_initials(
    hello: &[u8],
    provider: &impl rama_quic_proto::capture::KeyProvider,
) -> Vec<Vec<u8>> {
    use rama_core::bytes::Bytes;
    use rama_quic_proto::{
        ConnectionId, Side, Version,
        coding::BufMutExt as _,
        packet::{Header, InitialHeader, PacketNumber},
    };

    let cid = ConnectionId::try_from_bytes(&[7; 8]).unwrap();
    let scid = ConnectionId::try_from_bytes(&[8; 8]).unwrap();
    let protection = provider
        .initial_keys(Version::V1, &cid, Side::Server)
        .unwrap();
    hello
        .chunks(1000)
        .enumerate()
        .map(|(index, fragment)| {
            let mut packet = Vec::new();
            let header = Header::Initial(InitialHeader {
                dst_cid: cid,
                src_cid: scid,
                token: Bytes::new(),
                number: PacketNumber::new_at_least(index as u64, 0, 2).unwrap(),
                version: Version::V1.to_wire().unwrap(),
            })
            .encode_with_max_packet_len(&mut packet, 1252);
            packet.push(6); // QUIC CRYPTO frame type.
            packet.write_var((index * 1000) as u64);
            packet.write_var(fragment.len() as u64);
            packet.extend_from_slice(fragment);
            packet.resize(1252, 0); // PADDING and space for the authentication tag.
            header
                .finish(
                    &mut packet,
                    &protection.header,
                    Some((index as u64, &protection.packet)),
                )
                .unwrap();
            packet
        })
        .collect()
}
