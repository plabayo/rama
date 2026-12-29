use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use rama::{
    crypto::{
        dep::{
            aws_lc_rs::digest::{SHA256, digest},
            x509_parser::{
                certificate::X509Certificate, extensions::GeneralName, oid_registry::Oid,
                prelude::FromDer as _,
            },
        },
        jose::JWK,
    },
    tls::boring::core::ssl::{SslConnector, SslMethod, SslVerifyMode},
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, time::SystemTime};

pub(super) const ACME: &[u8] = b"\x0aacme-tls/1";

pub(super) fn handshake(
    addr: SocketAddr,
    sni: &str,
    protocols: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut tls = SslConnector::builder(SslMethod::tls_client()).unwrap();
    tls.set_verify(SslVerifyMode::NONE);
    tls.set_alpn_protos(protocols).unwrap();
    let socket = TcpStream::connect_timeout(&addr, WAIT).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    let stream = tls.build().connect(Some(sni), socket).ok()?;
    let ssl = stream.ssl();
    Some((
        ssl.selected_alpn_protocol()?.to_vec(),
        ssl.peer_certificate()?.to_der().unwrap(),
    ))
}

fn validate_proof(addresses: &Bindings, name: &str, authorization: &str, renewal: Option<&Path>) {
    let addr = addresses[name];
    let (alpn, der) = handshake(addr, name, ACME).unwrap_or_else(|| panic!("no proof for {name}"));
    assert_eq!(alpn, b"acme-tls/1");
    let (_, leaf) = X509Certificate::from_der(&der).unwrap();
    let san = leaf.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names, [GeneralName::DNSName(name)]);
    let oid = Oid::from(&[1, 3, 6, 1, 5, 5, 7, 1, 31]).unwrap();
    let proof = leaf.get_extension_unique(&oid).unwrap().unwrap();
    assert!(proof.critical);
    assert_eq!(
        proof.value,
        [
            &[4, 32][..],
            digest(&SHA256, authorization.as_bytes()).as_ref()
        ]
        .concat()
    );

    if name == "echo.ramaproxy.org" {
        assert!(handshake(addr, "fp.ramaproxy.org", ACME).is_none());
        assert!(handshake(addr, name, b"\x0aacme-tls/1\x08http/1.1").is_none());
        if let Some(dir) = renewal {
            // While the proof is live, both transports must still present
            // the ordinary certificate signed by the original test root.
            for version in ["--http1.1", "--http3"] {
                let out = request(dir, addr, "echo", version, true);
                assert!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        } else {
            assert!(handshake(addr, name, b"\x08http/1.1").is_none());
        }
    }
}

pub(super) fn issue(
    listener: &TcpListener,
    origin: &str,
    ca: &rcgen::Issuer<'_, rcgen::KeyPair>,
    renewal: Option<&Path>,
    addresses: &Bindings,
    thumb: &mut String,
) {
    let mut names = Value::Null;
    let mut pem = String::new();
    let mut verified = BTreeSet::new();
    let challenge = |i: usize, status: &str| {
        json!({
            "type":"tls-alpn-01", "status":status, "url":format!("{origin}/verify/{i}"),
            "token": format!("example_validation_token_{i}")
        })
    };
    for _ in 0..(3 * addresses.len() + 15) {
        let mut io = accept_until(listener);
        let head = read_head(&mut io);
        let path = head.split_ascii_whitespace().nth(1).unwrap();
        let size = head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, n)| n.trim().parse().unwrap());
        let mut body = vec![0; size];
        io.read_exact(&mut body).unwrap();
        let payload = || {
            let signed: Value = serde_json::from_slice(&body).unwrap();
            serde_json::from_slice::<Value>(
                &B64.decode(signed["payload"].as_str().unwrap()).unwrap(),
            )
            .unwrap()
        };
        let response = match path {
            "/directory" => json!({
                "newNonce": format!("{origin}/nonce"),
                "newAccount": format!("{origin}/account"),
                "newOrder": format!("{origin}/order"),
                "revokeCert": format!("{origin}/revoke"),
                "keyChange": format!("{origin}/change")
            })
            .to_string(),
            "/nonce" => String::new(),
            "/account" => {
                let signed: Value = serde_json::from_slice(&body).unwrap();
                let header: Value = serde_json::from_slice(
                    &B64.decode(signed["protected"].as_str().unwrap()).unwrap(),
                )
                .unwrap();
                let jwk: JWK = serde_json::from_value(header["jwk"].clone()).unwrap();
                *thumb = B64.encode(jwk.thumb_sha256().unwrap());
                json!({"status":"valid"}).to_string()
            }
            p if p.starts_with("/auth/") => {
                let i: usize = p[6..].parse().unwrap();
                json!({"identifier":names[i],"status":"pending","challenges":[challenge(i,"pending")]}).to_string()
            }
            p if p.starts_with("/verify/") => {
                let i: usize = p[8..].parse().unwrap();
                let signed: Value = serde_json::from_slice(&body).unwrap();
                if signed["payload"] != "" {
                    assert!(verified.insert(i));
                    assert!(!thumb.is_empty());
                    validate_proof(
                        addresses,
                        names[i]["value"].as_str().unwrap(),
                        &format!("example_validation_token_{i}.{thumb}"),
                        renewal,
                    );
                }
                challenge(i, "valid").to_string()
            }
            "/order" | "/state" | "/final" => {
                if path == "/order" {
                    names = payload()["identifiers"].clone();
                    let requested = names
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|id| id["value"].as_str().unwrap())
                        .collect::<BTreeSet<_>>();
                    assert_eq!(requested, addresses.keys().copied().collect());
                }
                if path == "/final" {
                    assert_eq!(verified.len(), addresses.len());
                    let csr = B64.decode(payload()["csr"].as_str().unwrap()).unwrap();
                    let mut req =
                        rcgen::CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
                    if renewal.is_none() {
                        // A short-lived leaf becomes due at half its lifetime.
                        let now = SystemTime::now();
                        req.params.not_before = (now - Duration::from_secs(60)).into();
                        req.params.not_after = (now + Duration::from_secs(68)).into();
                    }
                    pem = req.signed_by(ca).unwrap().pem();
                }
                let status = if verified.len() < addresses.len() {
                    "pending"
                } else if pem.is_empty() {
                    "ready"
                } else {
                    "valid"
                };
                json!({
                    "status": status,
                    "identifiers": names,
                    "authorizations": (0..addresses.len()).map(|i|format!("{origin}/auth/{i}")).collect::<Vec<_>>(),
                    "finalize": format!("{origin}/final"),
                    "certificate": format!("{origin}/cert")
                })
                .to_string()
            }
            "/cert" => pem.clone(),
            _ => panic!("unexpected CA request {path}"),
        };
        let mime = if path == "/cert" {
            "application/pem-certificate-chain"
        } else {
            "application/json"
        };
        write!(io,"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nReplay-Nonce: nonce\r\nLocation: {origin}/state\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{response}",response.len()).unwrap();
        if path == "/cert" {
            return;
        }
    }
    panic!("certificate was never requested")
}
