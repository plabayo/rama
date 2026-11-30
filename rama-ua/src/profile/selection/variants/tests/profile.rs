use super::*;

#[test]
fn advertised_alpn_requires_every_possible_http_outcome() {
    let required = CapabilitySet::for_alpn(&TlsAlpn::http_auto(), Transport::TlsTcp).unwrap();
    assert_eq!(
        required,
        CapabilitySet {
            h1: true,
            h2: true,
            tls_tcp: true,
            ..CapabilitySet::default()
        }
    );
    assert!(matches!(
        CapabilitySet::for_alpn(
            &TlsAlpn(vec![ApplicationProtocol::HTTP_3].into()),
            Transport::TlsTcp,
        ),
        Err(SelectionError::IncompatibleTransport)
    ));
}

#[test]
fn transport_capabilities_round_trip_and_keep_alpn_on_its_transport() {
    let tcp = TlsAlpn(vec![ApplicationProtocol::HTTP_11, ApplicationProtocol::HTTP_2].into());
    let quic = TlsAlpn(vec![ApplicationProtocol::HTTP_3].into());
    for (transport, alpn, other) in [
        (Transport::Tcp, &tcp, &quic),
        (Transport::TlsTcp, &tcp, &quic),
        (Transport::QuicTls, &quic, &tcp),
        (Transport::Quic, &quic, &tcp),
    ] {
        let required = CapabilitySet::for_alpn(alpn, transport).unwrap();
        assert_eq!(required.transport(), transport);
        assert_eq!(required.tls_tcp, transport == Transport::TlsTcp);
        assert_eq!(required.tls_quic, transport == Transport::QuicTls);
        assert_eq!(
            required.quic,
            matches!(transport, Transport::QuicTls | Transport::Quic)
        );
        assert!(matches!(
            CapabilitySet::for_alpn(other, transport),
            Err(SelectionError::IncompatibleTransport)
        ));
    }
}

#[test]
fn selection_requires_flow_and_complete_capability_closure() {
    let context = ConnectionContext::default();
    let database: UserAgentDatabase = [
        profile(
            "incomplete",
            CapabilitySet {
                h3: true,
                ..CapabilitySet::default()
            },
            context.clone(),
        ),
        profile("complete", h3_capabilities(), context.clone()),
    ]
    .into_iter()
    .collect();
    let selected = database
        .select(&request(context), ProfileSeed([3; 32]), DrawKey([4; 32]))
        .unwrap();
    assert_eq!(selected.profile().key.client.as_ref(), "complete");
}

#[test]
fn ip_family_does_not_fragment_a_wire_equivalent_selection() {
    let captured = ConnectionContext {
        ip_family: Some(ConnectionIpFamily::V4),
        ..ConnectionContext::default()
    };
    let requested = ConnectionContext {
        ip_family: Some(ConnectionIpFamily::V6),
        ..ConnectionContext::default()
    };
    let database: UserAgentDatabase = [profile("complete", h3_capabilities(), captured.clone())]
        .into_iter()
        .collect();
    let captured_selection = database
        .select(
            &request(captured.clone()),
            ProfileSeed([46; 32]),
            DrawKey([47; 32]),
        )
        .unwrap();
    let selected = database
        .select(
            &request(requested.clone()),
            ProfileSeed([46; 32]),
            DrawKey([47; 32]),
        )
        .unwrap();
    let captured_connection = captured_selection
        .connection(&captured, ProfileSeed([46; 32]), DrawKey([48; 32]))
        .unwrap();
    let connection = selected
        .connection(&requested, ProfileSeed([46; 32]), DrawKey([48; 32]))
        .unwrap();
    assert_eq!(connection.variant, captured_connection.variant);
    assert_eq!(connection.effective.context.connection, captured);
    let request = selected
        .request(
            &connection,
            &flow(requested.clone(), Version::HTTP_3),
            &HeaderMap::new(),
            ProfileSeed([46; 32]),
            DrawKey([49; 32]),
        )
        .unwrap();
    assert_eq!(
        request
            .effective
            .flow
            .canonical(MAXIMUM_IDENTITY_BYTES)
            .unwrap()
            .id,
        flow(requested, Version::HTTP_3)
            .canonical(MAXIMUM_IDENTITY_BYTES)
            .unwrap()
            .id
    );

    let fresh = ConnectionContext {
        resumption: ResumptionContext::Fresh,
        ip_family: Some(ConnectionIpFamily::V6),
        ..ConnectionContext::default()
    };
    let fresh = selected
        .connection(&fresh, ProfileSeed([46; 32]), DrawKey([48; 32]))
        .unwrap();
    assert_eq!(fresh.variant, connection.variant);
    assert_eq!(
        fresh.effective.capture.bytes,
        connection.effective.capture.bytes
    );
}

#[test]
fn readiness_weighting_keeps_positive_candidates_and_bounds_the_draw_total() {
    let mut weights = [u64::MAX / 2, u64::MAX / 2, 1, 0];
    prefer_exact_weights(&mut weights, &[true, false, false, true]);
    assert!(weights[0] > weights[1]);
    assert!(weights[..3].iter().all(|weight| *weight > 0));
    assert_eq!(weights[3], 0);
    assert!(
        weights
            .iter()
            .try_fold(0_u64, |sum, weight| sum.checked_add(*weight))
            .is_some()
    );
}
