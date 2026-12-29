use super::*;
use crate::dns::{NamecheapCredentials, NamecheapDnsProvider};
use parking_lot::Mutex;
use rama_crypto::pki_types::PrivatePkcs8KeyDer;
use rama_crypto::{dep::rcgen, jose::JWK};
use rama_http::StatusCode;
use rama_http::{Body, body::util::BodyExt as _};
use rama_net::address::Domain;
use rama_tls::{
    ProtocolVersion,
    client::{ClientHello, ClientHelloExtension},
    server::{CertificateIdentity, CertificateIssuanceContext, DynamicCertIssuer as _},
};
use rama_utils::fs::TempDir;
use serde_json::Value;
use std::sync::atomic::AtomicBool;
use std::{
    convert::Infallible,
    sync::atomic::{AtomicUsize, Ordering},
};

const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz123456";
const DIRECTORY: &str = "https://ca.test/directory";

#[derive(Clone)]
struct Ca {
    id: Identity,
    conflict: bool,
    orders: Arc<AtomicUsize>,
    pem: Arc<Mutex<Option<String>>>,
    thumb: Arc<Mutex<String>>,
    valid: Arc<AtomicBool>,
    replaces: Arc<Mutex<Option<String>>>,
}

fn response(body: impl Into<Value>) -> Response {
    Response::builder()
        .header("replay-nonce", "nonce")
        .header("location", "https://ca.test/state")
        .header("content-type", "application/json")
        .body(Body::from(body.into().to_string()))
        .unwrap()
}

fn decode(data: &Value) -> Value {
    serde_json::from_slice(&B64.decode(data.as_str().unwrap()).unwrap()).unwrap()
}

impl Ca {
    fn new(id: Identity) -> Self {
        Self {
            id,
            conflict: false,
            orders: Arc::default(),
            pem: Arc::default(),
            thumb: Arc::default(),
            valid: Arc::default(),
            replaces: Arc::default(),
        }
    }

    fn order(&self) -> Response {
        let status = if self.pem.lock().is_some() {
            "valid"
        } else if self.valid.load(Ordering::Relaxed) {
            "ready"
        } else {
            "pending"
        };
        response(
            json!({"status":status,"identifiers":self.id.names.as_ref(),"authorizations":["https://ca.test/auth"],"finalize":"https://ca.test/final","certificate":"https://ca.test/cert","replaces":self.replaces.lock().clone()}),
        )
    }

    async fn challenge(&self) {
        match self.id.kind {
            ChallengeType::Http01 => {
                for (host, method, suffix, expected) in [
                    ("example.org", "GET", "", 200),
                    ("elsewhere.test", "GET", "", 404),
                    ("example.org", "POST", "", 404),
                    ("example.org", "GET", "x", 404),
                ] {
                    let req = Request::builder()
                        .method(method)
                        .header("host", host)
                        .uri(format!("/.well-known/acme-challenge/{TOKEN}{suffix}"))
                        .body(Body::empty())
                        .unwrap();
                    let res = self.id.serve(req).await.unwrap();
                    assert_eq!(res.status(), expected);
                    if expected == 200 {
                        let bytes = res.into_body().collect().await.unwrap().to_bytes();
                        assert_eq!(bytes, format!("{TOKEN}.{}", self.thumb.lock()));
                    }
                }
            }
            ChallengeType::TlsAlpn01 => {
                assert!(self.id.tls_challenge("elsewhere.test").is_none());
                let cert = self.id.tls_challenge("example.org").unwrap();
                assert_eq!(cert.chain.len(), 1);
                let digest = sha256(format!("{TOKEN}.{}", self.thumb.lock()).as_bytes());
                assert!(cert.chain[0].windows(32).any(|s| s == digest));
            }
            ChallengeType::Dns01 => assert!(self.id.lease.lock().is_some()),
            ChallengeType::Unknown(_) => panic!("unexpected challenge"),
        }
    }
}

impl Service<Request> for Ca {
    type Output = Response;
    type Error = Infallible;

    async fn serve(&self, req: Request) -> Result<Response, Infallible> {
        let path = req.uri().path_or_root().into_owned();
        if path == "/directory" {
            return Ok(response(
                json!({"newNonce":"https://ca.test/nonce","newAccount":"https://ca.test/account","newOrder":"https://ca.test/order","revokeCert":"https://ca.test/revoke","keyChange":"https://ca.test/change","renewalInfo":"https://ca.test/ari","meta":{"termsOfService":"https://ca.test/terms","externalAccountRequired":true}}),
            ));
        }
        if path == "/nonce" {
            return Ok(response(Value::Null));
        }
        if let Some(id) = path.strip_prefix("/ari/") {
            assert_eq!(req.method(), "GET");
            assert!(req.headers().get("authorization").is_none());
            *self.replaces.lock() = Some(id.to_owned());
            return Ok(Response::builder().header("retry-after","1").header("content-type","application/json").body(Body::from(json!({"suggestedWindow":{"start":"2020-01-01T00:00:00Z","end":"2020-01-02T00:00:00Z"}}).to_string())).unwrap());
        }
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        let data: Value = serde_json::from_slice(&bytes).unwrap();
        let protected = decode(&data["protected"]);
        let payload = if data["payload"] == "" {
            Value::Null
        } else {
            decode(&data["payload"])
        };
        let challenge = json!({"status":"valid","type":self.id.kind,"url":"https://ca.test/verify","token":TOKEN});
        Ok(match path.as_str() {
            "/account" => {
                let jwk: JWK = serde_json::from_value(protected["jwk"].clone()).unwrap();
                let thumb = B64.encode(jwk.thumb_sha256().unwrap());
                if self.thumb.lock().is_empty() && payload["onlyReturnExisting"] == true {
                    let mut res = response(
                        json!({"type":"urn:ietf:params:acme:error:accountDoesNotExist","detail":"no such account"}),
                    );
                    *res.status_mut() = StatusCode::BAD_REQUEST;
                    return Ok(res);
                }
                if self.thumb.lock().is_empty() {
                    assert_eq!(payload["termsOfServiceAgreed"], true);
                    let eab = &payload["externalAccountBinding"];
                    assert_eq!(
                        decode(&eab["protected"]),
                        json!({"alg":"HS256","kid":"kid","url":"https://ca.test/account"})
                    );
                    assert_eq!(decode(&eab["payload"]), protected["jwk"]);
                    let input = format!(
                        "{}.{}",
                        eab["protected"].as_str().unwrap(),
                        eab["payload"].as_str().unwrap()
                    );
                    hmac::verify(
                        &hmac::Key::new(hmac::HMAC_SHA256, b"binding"),
                        input.as_bytes(),
                        &B64.decode(eab["signature"].as_str().unwrap()).unwrap(),
                    )
                    .unwrap();
                    *self.thumb.lock() = thumb;
                } else {
                    assert_eq!(*self.thumb.lock(), thumb);
                    assert_eq!(payload, json!({"onlyReturnExisting":true}));
                }
                response(json!({"status":"valid"}))
            }
            "/order" => {
                let n = self.orders.fetch_add(1, Ordering::Relaxed);
                if self.conflict && n == 1 {
                    assert!(payload["replaces"].is_string());
                    let mut res = response(
                        json!({"type":"urn:ietf:params:acme:error:alreadyReplaced","detail":"previous order completed"}),
                    );
                    *res.status_mut() = StatusCode::CONFLICT;
                    return Ok(res);
                }
                if n == 0 || self.conflict {
                    assert!(payload.get("replaces").is_none());
                } else {
                    assert_eq!(
                        payload["replaces"].as_str(),
                        Some(self.replaces.lock().as_deref().unwrap())
                    );
                }
                if self.conflict {
                    *self.replaces.lock() = None;
                }
                self.valid.store(false, Ordering::Relaxed);
                *self.pem.lock() = None;
                self.order()
            }
            "/state" => self.order(),
            "/auth" => response(
                json!({"identifier":{"type":"dns","value":"example.org"},"wildcard":self.id.kind==ChallengeType::Dns01,"status":"pending","challenges":[challenge]}),
            ),
            "/verify" => {
                self.challenge().await;
                self.valid.store(true, Ordering::Relaxed);
                response(challenge)
            }
            "/final" => {
                let csr = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
                let mut request =
                    rcgen::CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
                request.params.use_authority_key_identifier_extension = true;
                request.params.not_before =
                    time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
                request.params.not_after =
                    time::OffsetDateTime::now_utc() + time::Duration::days(30);
                let ca = rcgen::Issuer::new(
                    rcgen::CertificateParams::default(),
                    rcgen::KeyPair::generate().unwrap(),
                );
                *self.pem.lock() = Some(request.signed_by(&ca).unwrap().pem());
                self.order()
            }
            "/cert" => Response::builder()
                .header("replay-nonce", "nonce")
                .body(Body::from(self.pem.lock().clone().unwrap()))
                .unwrap(),
            _ => panic!("unexpected request {path}"),
        })
    }
}

fn handshake(sni: Option<&'static str>) -> CertificateIssuanceContext {
    let extensions = sni
        .into_iter()
        .map(|name| ClientHelloExtension::ServerName(Some(Domain::from_static(name).into())))
        .collect();
    CertificateIssuanceContext {
        client_hello: ClientHello::new(ProtocolVersion::TLSv1_3, vec![], vec![], extensions),
        // A fallback authority must not substitute for the client's SNI.
        server_identity: Some(CertificateIdentity::Dns(Domain::from_static("example.org"))),
    }
}

#[tokio::test]
async fn managed_issuance_restore_and_ari_replacement() -> Result<(), BoxError> {
    for id in [
        Identity::http01(["example.org".parse()?])?,
        Identity::tls_alpn01(["example.org".parse()?])?,
    ] {
        let dir = TempDir::new().await?;
        let store = dir.path().join("acme");
        let mut ca = Ca::new(id.clone());
        ca.conflict = id.kind == ChallengeType::TlsAlpn01;
        let issuer = Issuer::new(DIRECTORY, &store)
            .try_with_external_account("kid", &B64.encode(b"binding"))?;
        assert!(
            issuer
                .step(&id, ca.clone())
                .await
                .unwrap_err()
                .to_string()
                .contains("https://ca.test/terms")
        );
        assert_eq!(ca.orders.load(Ordering::Relaxed), 0);
        let issuer = issuer.with_terms_accepted(true);
        let other = id.clone();
        let hello = handshake(Some("example.org"));
        let err = other.issue_cert(hello.clone()).await.unwrap_err();
        assert!(err.to_string().contains("no valid managed TLS certificate"));
        assert!(issuer.step(&id, ca.clone()).await? > 1);
        assert!(issuer.step(&id, ca.clone()).await? > 1);
        assert_eq!(ca.orders.load(Ordering::Relaxed), 1);
        assert!(id.proof.load().is_none());
        let first = id.current().unwrap();
        assert!(Arc::ptr_eq(&first, &other.current().unwrap()));
        for (sni, reason) in [
            (None, "missing managed TLS SNI"),
            (Some("unknown.example.org"), "unrecognized managed TLS name"),
        ] {
            let err = other.issue_cert(handshake(sni)).await.unwrap_err();
            assert!(err.to_string().contains(reason), "{err}");
        }
        assert_eq!(
            other.issue_cert(hello.clone()).await?.cert_chain,
            first.chain
        );
        let restored = Identity::http01(["example.org".parse()?])?;
        assert!(issuer.restore(&restored).await?);
        assert_eq!(restored.current().unwrap().chain, first.chain);
        let name = issuer.key(Some(&id))?;
        let mut record: Record = serde_json::from_slice(&issuer.store.read(&name).await?.unwrap())?;
        record.schedule.renew_at = now() - 1;
        record.schedule.earliest = 0;
        issuer.persist(&name, &record).await?;
        issuer.step(&id, ca.clone()).await?;
        assert_eq!(
            ca.orders.load(Ordering::Relaxed),
            if ca.conflict { 3 } else { 2 }
        );
        let renewed = other.issue_cert(hello).await?;
        assert_ne!(renewed.cert_chain, first.chain);
        assert_eq!(renewed.cert_chain, id.current().unwrap().chain);
        let name = issuer.key(Some(&id))?;
        issuer.store.write(&name, b"invalid").await?;
        issuer.restore(&id).await.unwrap_err();
        let err = issuer.step(&id, ca.clone()).await.unwrap_err();
        assert!(err.to_string().contains(&name));
        assert!(id.current().is_some());
    }
    Ok(())
}

#[tokio::test]
async fn wildcard_dns_releases_on_failure_success_and_shutdown() -> Result<(), BoxError> {
    use crate::dns::{TxtChallenge, TxtLease};
    use rama_core::{
        graceful::{Cause, Scope},
        service::service_fn,
    };
    for mode in 0..3 {
        let released = Arc::new(AtomicUsize::new(0));
        let count = released.clone();
        let entered = Arc::new(tokio::sync::Notify::new());
        let signal = entered.clone();
        let id = Identity::dns01(
            ["*.example.org".parse()?],
            crate::dns::Provider::new(service_fn(move |txt: TxtChallenge| {
                let count = count.clone();
                let signal = signal.clone();
                async move {
                    assert_eq!(txt.name.as_str(), "_acme-challenge.example.org");
                    assert_eq!(txt.value.len(), 43);
                    Ok::<_, BoxError>(
                        TxtLease::owned(async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        })
                        .with_propagation(async move {
                            signal.notify_one();
                            match mode {
                                0 => Ok(()),
                                1 => Err(BoxError::from_static_str("propagation failed")),
                                _ => std::future::pending().await,
                            }
                        }),
                    )
                }
            })),
        )?;
        let dir = TempDir::new().await?;
        let ca = Ca::new(id.clone());
        let issuer = Issuer::new(DIRECTORY, dir.path().join("store"))
            .with_terms_accepted(true)
            .try_with_external_account("kid", &B64.encode(b"binding"))?;
        if mode == 2 {
            let scope = Scope::new();
            let weak = scope.clone_weak();
            let worker =
                scope.spawn_task_to_completion(async move { issuer.run(&id, weak, ca).await });
            timeout(Duration::from_secs(5), entered.notified()).await?;
            scope.cancel(Cause::Owner);
            timeout(Duration::from_secs(5), worker).await??;
        } else {
            let result = issuer.step(&id, ca).await;
            if mode == 0 {
                result?;
                assert!(id.current().is_some());
            } else {
                assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("propagation failed")
                );
                assert!(id.current().is_none());
            }
        }
        assert_eq!(released.load(Ordering::Relaxed), 1);
    }
    Ok(())
}

#[cfg(feature = "roto")]
#[tokio::test]
async fn scripted_dns_dispatch_issues_and_cleans_up() -> Result<(), BoxError> {
    use crate::{
        dns::{TxtChallenge, TxtLease},
        roto::{DnsProvider, Managed},
    };
    use rama_core::service::service_fn;
    use rama_roto::{Library, Object};

    let dir = TempDir::new().await?;
    let mut lib = Library::default();
    lib.register_time()?;
    lib.register_octets()?;
    rama_net::roto::register_snapshot(&mut lib, dir.path().to_owned())?;
    let captured = Arc::new(Mutex::new(None));
    let output = captured.clone();
    rama_http::roto::register(&mut lib, dir.path().to_owned(), move |listener, _| {
        *output.lock() = listener.extensions.get_arc::<Managed>();
    })?;
    crate::roto::register(&mut lib, dir.path().to_owned())?;
    let released = Arc::new(AtomicUsize::new(0));
    let count = released.clone();
    lib.module("app", "Local DNS", |m| {
        m.function("provider()", "Serve a test zone.", move || {
            let count = count.clone();
            Object::new(DnsProvider::new(service_fn(move |txt: TxtChallenge| {
                let count = count.clone();
                async move {
                    assert_eq!(txt.name.as_str(), "_acme-challenge.example.org");
                    Ok::<_, BoxError>(
                        TxtLease::owned(async move {
                            count.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        })
                        .with_propagation(async { Ok(()) }),
                    )
                }
            })))
        })
    })?;
    let mut program = lib.compile_str(
        "wildcard.roto",
        r#"
fn choose(owner: String) -> DnsProvider {
    if owner == "_acme-challenge.example.org" {
        app.provider()
    } else {
        dns.provider("unexpected")
    }
}

fn main() {
    let issuer = acme.issuer("https://ca.test/directory", "state");

    let cert = issuer.dns01(["*.example.org"], dns.provider("choose"));

    http.listen("127.0.0.1:8443")
        .tls_managed(cert)
        .serve(http.status(204));
}
"#,
    )?;
    program.run()?;
    let managed = captured.lock().take().unwrap();
    managed.resolve(&mut program)?;
    drop(program);
    let id = &managed.identity;
    let ca = Ca::new(id.clone());
    let issuer = Issuer::new(DIRECTORY, dir.path().join("store"))
        .with_terms_accepted(true)
        .try_with_external_account("kid", &B64.encode(b"binding"))?;
    issuer.step(id, ca).await?;
    assert!(id.current().is_some());
    assert_eq!(released.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn ari_validates_advice_and_bounds_retry_after() -> Result<(), BoxError> {
    use rama_core::service::service_fn;

    for (after, end, expected) in [
        (Some("0"), "2031-02-01T04:05:06Z", Some(60)),
        (Some("999999"), "2031-02-01T04:05:06Z", Some(86400)),
        (Some("120"), "2031-02-01T04:05:06Z", Some(120)),
        (None, "2031-02-01T04:05:06Z", None),
        (Some("invalid"), "2031-02-01T04:05:06Z", None),
        (Some("120"), "2031-01-01T04:05:06Z", None),
        (Some("120"), "2030-01-01T04:05:06Z", None),
    ] {
        let service = service_fn(move |req: Request| async move {
            let res = if req.uri().path_or_root() == "/directory" {
                response(
                    json!({"newNonce":"https://ca.test/nonce","newAccount":"https://ca.test/account","newOrder":"https://ca.test/order","revokeCert":"https://ca.test/revoke","keyChange":"https://ca.test/change","renewalInfo":"https://ca.test/ari/"}),
                )
            } else {
                assert_eq!(req.uri().path_or_root(), "/ari/YQ.Yg");
                let mut builder = Response::builder().header("content-type", "application/json");
                if let Some(value) = after {
                    builder = builder.header("retry-after", value);
                }
                builder.body(Body::from(json!({"suggestedWindow":{"start":"2031-01-01T04:05:06Z","end":end},"explanationURL":"https://ca.test/info"}).to_string())).unwrap()
            };
            Ok::<_, Infallible>(res)
        });
        let client = AcmeClient::try_new(DIRECTORY, service).await?;
        client.renewal_info("../other").await.unwrap_err();
        let reply = client.renewal_info("YQ.Yg").await;
        if let Some(seconds) = expected {
            let (info, delay) = reply?.unwrap();
            assert_eq!(
                info.explanation_url.as_deref(),
                Some("https://ca.test/info")
            );
            assert_eq!(delay.as_secs(), seconds);
        } else {
            reply.unwrap_err();
        }
    }
    Ok(())
}

#[test]
fn directory_requires_https_and_has_no_embedded_credentials() {
    for url in [
        "http://ca.test/dir",
        "https://",
        "https:///directory",
        "https://:443/directory",
        "https://ca.test:/directory",
        "https://@ca.test/directory",
        "https://ca.test/dir#",
        "https://usr@ca.test/dir",
        "https://ca.test/dir#fragment",
    ] {
        assert!(!valid_directory(url), "{url}");
    }
    assert!(valid_directory("https://ca.test/directory"));
    assert!(valid_directory("https://ca.test:443/dir?profile=test"));
}

#[test]
fn renewal_transport_errors_classify_timeouts_only() {
    use std::io::{Error, ErrorKind};
    assert!(crate::renewal::is_temporary(&Error::from(
        ErrorKind::TimedOut
    )));
    assert!(!crate::renewal::is_temporary(&Error::from(
        ErrorKind::ConnectionRefused
    )));
}

#[tokio::test]
async fn interrupted_registration_reuses_the_saved_key() -> Result<(), BoxError> {
    let dir = TempDir::new().await?;
    let issuer = Issuer::new(DIRECTORY, dir.path().join("store"))
        .with_terms_accepted(true)
        .try_with_external_account("kid", &B64.encode(b"binding"))?;
    let id = Identity::http01(["example.org".parse()?])?;
    let ca = Ca::new(id.clone());
    let key = EcdsaKey::generate()?;
    let expected = B64.encode(key.create_jwk().thumb_sha256()?.as_ref());
    issuer
        .store
        .write(&issuer.key(None)?, key.pkcs8_der()?.as_ref())
        .await?;
    issuer.step(&id, ca.clone()).await?;
    assert_eq!(*ca.thumb.lock(), expected);
    Ok(())
}

#[tokio::test]
async fn bad_chain_persists_retry_across_restart() -> Result<(), BoxError> {
    let dir = TempDir::new().await?;
    let make = || {
        Issuer::new(DIRECTORY, dir.path().join("store"))
            .with_terms_accepted(true)
            .try_with_external_account("kid", &B64.encode(b"binding"))
    };
    let id = Identity::http01(["example.org".parse()?])?;
    let ca = Ca::new(id.clone());
    let server = ca.clone();
    let transport = rama_core::service::service_fn(move |request: Request| {
        let ca = server.clone();
        async move {
            let corrupt = request.uri().path_or_root() == "/cert";
            let mut res = ca.serve(request).await?;
            if corrupt {
                *res.body_mut() = Body::from("invalid certificate chain");
            }
            Ok::<_, Infallible>(res)
        }
    });
    make()?.step(&id, transport).await.unwrap_err();
    assert!(id.current().is_none());
    let restarted = Identity::http01(["example.org".parse()?])?;
    assert!(make()?.step(&restarted, ca.clone()).await? > 0);
    assert_eq!(ca.orders.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn new_connections_require_a_currently_valid_generation() -> Result<(), BoxError> {
    let id = Identity::http01(["example.org".parse()?])?;
    let time = now();
    for (start, expires) in [(time - 60, time - 1), (time + 60, time + 120)] {
        id.current.store(Some(Arc::new(Credential {
            chain: Vec::new(),
            key: PrivatePkcs8KeyDer::from(Vec::new()),
            start,
            expires,
        })));
        assert!(id.current().is_none());
    }
    Ok(())
}

#[tokio::test]
async fn busy_zone_defers_before_spending_an_order() -> Result<(), BoxError> {
    use rama_core::service::service_fn;

    let dir = TempDir::new().await?;
    let issuer = Issuer::new(DIRECTORY, dir.path().join("store"))
        .with_terms_accepted(true)
        .try_with_external_account("kid", &B64.encode(b"binding"))?;
    let dns = NamecheapDnsProvider::new(
        service_fn(|_: Request| std::future::pending::<Result<Response, Infallible>>()),
        "example.org".parse()?,
        NamecheapCredentials {
            user: "user".into(),
            api_key: Box::<str>::from("dummy").into(),
            client_ip: "192.0.2.1".parse()?,
        },
    );
    let id = Identity::dns01(["*.example.org".parse()?], dns)?;
    let ca = Ca::new(id.clone());
    let keys = id.provider.as_ref().unwrap().zone_keys(&id)?;
    assert_eq!(keys.len(), 1);
    let guard = issuer.store.try_lock(&keys[0]).await?.unwrap();

    let wait = tokio::time::timeout(Duration::from_secs(3), issuer.step(&id, ca.clone())).await??;
    assert!(wait > 0);
    assert_eq!(ca.orders.load(Ordering::Relaxed), 0);
    let retry = format!("{}-retry", issuer.key(Some(&id))?);
    assert!(issuer.store.read(&retry).await?.is_none());

    drop(guard);
    let journal = crate::dns::JournalStore::reserve(issuer.store.clone(), keys.clone())
        .await?
        .unwrap();
    assert!(issuer.store.try_lock(&keys[0]).await?.is_none());
    drop(journal);
    assert!(issuer.store.try_lock(&keys[0]).await?.is_some());
    Ok(())
}

#[tokio::test]
async fn maintenance_pause_waits_for_publication_and_resumes_on_rollback() -> Result<(), BoxError> {
    use rama_core::{
        graceful::{Cause, Scope},
        service::service_fn,
    };
    use tokio::sync::Notify;

    for id in [
        Identity::http01(["example.org".parse()?])?,
        Identity::tls_alpn01(["example.org".parse()?])?,
    ] {
        let root = TempDir::new().await?;
        let path = root.path().join("store");
        let issuer = Issuer::new(DIRECTORY, &path)
            .with_terms_accepted(true)
            .try_with_external_account("kid", &B64.encode(b"binding"))?;
        let ca = Ca::new(id.clone());
        let orders = ca.orders.clone();
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let ready = entered.clone();
        let release = resume.clone();
        let client = service_fn(move |req: Request| {
            let ca = ca.clone();
            let ready = ready.clone();
            let release = release.clone();
            async move {
                if req.uri().path_or_root() == "/verify" && !ca.valid.load(Ordering::Relaxed) {
                    ready.notify_one();
                    release.notified().await;
                }
                ca.serve(req).await
            }
        });
        let paused = id.pause_maintenance().await;
        let scope = Scope::new();
        let weak = scope.clone_weak();
        let worker_id = id.clone();
        assert!(id.shares_worker(&worker_id));
        let worker = scope.spawn_task_to_completion(async move {
            issuer.run(&worker_id, weak, client).await;
        });
        assert!(
            timeout(Duration::from_millis(50), entered.notified())
                .await
                .is_err()
        );
        assert_eq!(orders.load(Ordering::Relaxed), 0);
        drop(paused);
        timeout(Duration::from_secs(5), entered.notified()).await?;
        assert!(
            timeout(Duration::from_millis(50), id.pause_maintenance())
                .await
                .is_err()
        );
        assert!(id.proof.load().is_some());
        resume.notify_one();
        let paused = timeout(Duration::from_secs(5), id.pause_maintenance()).await?;
        assert!(id.proof.load().is_none());
        let successor = Identity::http01(["example.org".parse()?])?;
        assert!(!successor.shares_worker(&id));
        assert!(
            Issuer::new(DIRECTORY, &path)
                .try_with_external_account("kid", &B64.encode(b"binding"))?
                .restore(&successor)
                .await?
        );
        assert_eq!(
            id.current().unwrap().chain,
            successor.current().unwrap().chain
        );
        scope.cancel(Cause::Handoff);
        timeout(Duration::from_secs(5), worker).await??;
        drop(paused);
        assert_eq!(orders.load(Ordering::Relaxed), 1);
    }
    Ok(())
}
