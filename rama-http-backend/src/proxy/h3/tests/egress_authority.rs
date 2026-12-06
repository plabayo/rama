use rama_core::extensions::{Egress, Extensions};
use rama_net::client::ConnectorTarget;
use rama_tls::client::TlsServerAuthentication;

use super::*;

#[tokio::test(start_paused = true)]
async fn egress_authority_fails_before_settings_without_own_verified_identity_and_port() {
    timeout(LIMIT, async {
        for case in [
            "missing",
            "inherited",
            "unverified",
            "zero-port",
            "missing-port",
        ] {
            let (_browser_endpoint, _ingress_endpoint, browser, ingress) = hop().await;
            let (_egress_endpoint, _origin_endpoint, egress, origin) = hop().await;
            let identity = || TlsServerAuthentication(Some("localhost".parse().unwrap()));
            let target = || ConnectorTarget("endpoint.invalid:443".parse().unwrap());
            match case {
                "inherited" => {
                    let inherited = Extensions::new();
                    inherited.insert(identity());
                    inherited.insert(target());
                    egress.extensions().insert(Egress(inherited));
                }
                "unverified" => {
                    egress.extensions().insert(TlsServerAuthentication(None));
                    egress.extensions().insert(target());
                }
                "zero-port" => {
                    egress.extensions().insert(identity());
                    egress
                        .extensions()
                        .insert(ConnectorTarget("localhost:0".parse().unwrap()));
                }
                "missing-port" => {
                    egress.extensions().insert(identity());
                }
                _ => {}
            }
            let error = Http3MitmRelay::new(WeakScope::detached())
                .with_egress_bound_authority(true, false)
                .serve(Bridge::quic(ingress, egress))
                .await
                .unwrap_err();
            let missing_port = matches!(case, "zero-port" | "missing-port");
            assert!(
                error.to_string().contains(if missing_port {
                    "logical target port"
                } else {
                    "authenticated server identity"
                }),
                "{case}: {error}"
            );
            for connection in [browser, origin] {
                assert!(
                    matches!(
                        connection.accept_uni().await,
                        Err(ConnectionError::ApplicationClosed(_))
                    ),
                    "{case}"
                );
            }
        }
    })
    .await
    .unwrap();
}

#[test]
fn explicit_host_binding_can_replace_egress_binding() {
    let relay = Http3MitmRelay::new(WeakScope::detached())
        .with_egress_bound_authority(true, false)
        .with_bound_authority(BoundAuthority::https_host(
            "localhost".parse().unwrap(),
            true,
        ));
    assert!(matches!(
        relay.authority,
        Some(AuthorityBinding::Explicit(_))
    ));
    relay
        .authority
        .unwrap()
        .resolve(&Extensions::new())
        .unwrap();
}
