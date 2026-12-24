use super::*;
use parking_lot::Mutex;
use rama_core::futures::poll;
use rama_core::service::service_fn;
use rama_http::{Body, Request, Response, body::util::BodyExt as _};
use std::convert::Infallible;

fn txt() -> TxtChallenge {
    TxtChallenge {
        journal: None,
        name: "_acme-challenge.example.org".parse().unwrap(),
        value: "proof".into(),
    }
}

#[tokio::test]
async fn cloudflare_deletes_only_the_created_record() -> Result<(), BoxError> {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let output = calls.clone();
    let client = service_fn(move |req: Request| {
        assert_eq!(req.headers().get("authorization").unwrap(), "Bearer dummy");
        assert!(req.headers().get("authorization").unwrap().is_sensitive());
        let method = req.method().to_string();
        let path = req.uri().path_or_root().into_owned();
        assert_eq!(req.uri().host().unwrap().to_string(), "api.cloudflare.com");
        output.lock().push(method.clone());
        let result = if method == "GET" && path.ends_with("dns_records") {
            serde_json::json!([{"content":"other"}])
        } else {
            if method != "POST" {
                assert!(path.ends_with("/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
            }
            serde_json::json!({"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"TXT","name":"_acme-challenge.example.org","content":"proof"})
        };
        async move {
            if method == "POST" {
                #[derive(serde::Deserialize)]
                struct Creation<'a> {
                    name: &'a str,
                    r#type: &'a str,
                    content: String,
                    ttl: u16,
                }

                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                let record: Creation<'_> = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(record.name, "_acme-challenge.example.org");
                assert_eq!(record.r#type, "TXT");
                assert_eq!(record.content, r#""proof""#);
                assert_eq!(record.ttl, 60);
            }

            Ok::<_, Infallible>(Response::new(Body::from(
                serde_json::json!({"success":true,"result":result}).to_string(),
            )))
        }
    });
    let provider = CloudflareDnsProvider::new(
        client,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?,
        "dummy".parse()?,
    );
    for value in ["", "a\"b", "a\\b", "a b", &"a".repeat(256)] {
        let mut invalid = txt();
        invalid.value = value.into();
        assert!(provider.serve(invalid).await.is_err());
    }

    assert!(calls.lock().is_empty());
    provider.serve(txt()).await?.release().await?;
    assert_eq!(*calls.lock(), ["GET", "POST", "GET", "DELETE"]);
    Ok(())
}

#[tokio::test]
async fn namecheap_preserves_siblings_and_refuses_unrepresentable_zones() -> Result<(), BoxError> {
    for (kind, mode, allowed) in [
        ("A", "NONE", true),
        ("MX", "MX", true),
        ("MX", "FWD", false),
        ("A", "OX", false),
        ("UNKNOWN", "NONE", false),
    ] {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let calls = writes.clone();
        let client = service_fn(move |req: Request| {
            let calls = calls.clone();
            async move {
                assert_eq!(req.method(), "POST");
                assert!(req.uri().query().is_none());
                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                let form = String::from_utf8(bytes.to_vec()).unwrap();
                let result = if form.contains("getHosts") {
                    let proof = if calls.lock().is_empty() {
                        ""
                    } else {
                        r#"<host Name="_acme-challenge" Type="TXT" Address="proof" TTL="60"/>"#
                    };
                    format!(
                        r#"<DomainDNSGetHostsResult Domain="example.org" EmailType="{mode}" IsUsingOurDNS="true"><host Name="@" Type="{kind}" MXPref="10" Address="192.0.2.1" TTL="1800"/><host Name="_acme-challenge" Type="TXT" Address="unrelated" TTL="300"/>{proof}</DomainDNSGetHostsResult>"#
                    )
                } else {
                    calls.lock().push(form);
                    r#"<DomainDNSSetHostsResult Domain="example.org" IsSuccess="true"/>"#.to_owned()
                };
                Ok::<_, Infallible>(Response::new(Body::from(format!(
                    r#"<ApiResponse Status="OK"><CommandResponse>{result}</CommandResponse></ApiResponse>"#
                ))))
            }
        });
        let provider = NamecheapDnsProvider::new(
            client,
            "example.org".parse()?,
            NamecheapCredentials {
                user: "user".into(),
                api_key: Box::<str>::from("dummy").into(),
                client_ip: "192.0.2.1".parse()?,
            },
        );
        let root = rama_utils::fs::TempDir::new().await?;
        let challenge = || {
            let mut challenge = txt();
            challenge.journal = Some(journal::JournalStore::new(crate::store::Directory::new(
                root.path().join("store"),
            )));
            challenge
        };
        let result = provider.serve(challenge()).await;
        if allowed {
            let lease = result?;
            assert!(
                timeout(Duration::from_millis(50), provider.serve(challenge()))
                    .await
                    .is_err()
            );
            lease.release().await?;
            let writes = writes.lock();
            assert_eq!(writes.len(), 2);
            for form in writes.iter() {
                assert_eq!(form.contains("EmailType=MX"), kind == "MX");
                assert!(form.contains("Address1=192.0.2.1"));
                assert!(form.contains("Address2=unrelated"));
                assert!(form.contains("TTL2=300"));
            }
            assert!(writes[0].contains("Address3=proof"));
            assert!(!writes[1].contains("proof"));
        } else {
            assert!(result.is_err());
            assert!(writes.lock().is_empty());
        }
    }
    Ok(())
}

#[tokio::test]
async fn existing_txt_is_borrowed_and_split_records_propagate() -> Result<(), BoxError> {
    let client = service_fn(async |req: Request| {
        assert_eq!(req.method(), "GET");
        Ok::<_, Infallible>(Response::new(Body::from(
            r#"{"success":true,"result":[{"content":"proof"}]}"#,
        )))
    });
    let provider = CloudflareDnsProvider::new(
        client,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?,
        "dummy".parse()?,
    );
    provider.serve(txt()).await?.release().await?;
    let record = rama_dns::wire::Txt::try_from_strings([b"pro".as_slice(), b"of".as_slice()])?;
    timeout(Duration::from_secs(1), wait_for_txt(record, txt())).await??;
    Ok(())
}

#[tokio::test]
async fn shared_zone_excludes_writers_and_recovers_pending_cleanup() -> Result<(), BoxError> {
    use journal::{Journal, JournalStore};
    let root = rama_utils::fs::TempDir::new().await?;
    let store = crate::store::Directory::new(root.path().join("store"));
    let mut challenge = txt();
    challenge.journal = Some(JournalStore::new(store));
    let first = Journal::open(&challenge, "test", "example.org").await?;
    first
        .remember(&challenge, Some("record-1".to_owned()))
        .await?;
    assert!(
        timeout(
            Duration::from_millis(50),
            Journal::open(&challenge, "test", "EXAMPLE.ORG")
        )
        .await
        .is_err()
    );
    drop(first);
    let mut second = Journal::open(&challenge, "test", "example.org").await?;
    let pending = second.pending.take().unwrap();
    assert_eq!(pending.id.as_deref(), Some("record-1"));
    assert_eq!(pending.txt.name, challenge.name);
    assert_eq!(pending.txt.value, challenge.value);
    second.clear().await?;
    drop(second);
    let third = Journal::open(&challenge, "test", "example.org").await?;
    assert!(third.pending.is_none());
    Ok(())
}

#[tokio::test]
async fn cloudflare_never_follows_a_provider_redirect() -> Result<(), BoxError> {
    let client = service_fn(async |req: Request| {
        assert_eq!(req.uri().host().unwrap().to_string(), "api.cloudflare.com");
        Ok::<_, Infallible>(
            Response::builder()
                .status(307)
                .header("location", "https://elsewhere.test/")
                .body(Body::empty())
                .unwrap(),
        )
    });
    let provider = CloudflareDnsProvider::new(
        client,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?,
        "dummy".parse()?,
    );
    assert!(provider.serve(txt()).await.is_err());
    Ok(())
}

#[tokio::test]
async fn cloudflare_recovers_interrupted_create_and_respects_edits() -> Result<(), BoxError> {
    use serde_json::json;
    use std::collections::VecDeque;

    for edited in [false, true] {
        let root = rama_utils::fs::TempDir::new().await?;
        let challenge = |proof: &str| {
            let mut challenge = txt();
            challenge.value = proof.into();
            challenge.journal = Some(journal::JournalStore::new(crate::store::Directory::new(
                root.path().join("store"),
            )));
            challenge
        };
        let record = |proof: &str| {
            json!({
                "name": "_acme-challenge.example.org",
                "type": "TXT",
                "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "content": proof,
            })
        };
        let mut steps = VecDeque::from([
            ("GET", 200, json!([])),
            // Simulate a lost response after the provider created the TXT.
            ("POST", 502, json!(null)),
            ("GET", 200, json!([record("old")])),
            ("GET", 200, record(if edited { "operator" } else { "old" })),
        ]);
        if !edited {
            steps.extend([
                ("DELETE", 503, json!(null)),
                ("GET", 200, json!([record("old")])),
                ("GET", 200, record("old")),
                ("DELETE", 200, json!({})),
            ]);
        }
        steps.extend([
            ("GET", 200, json!([])),
            ("POST", 200, record("new")),
            ("GET", 200, record("new")),
            ("DELETE", 200, json!({})),
        ]);
        let queue = Arc::new(Mutex::new(steps));
        let calls = queue.clone();
        let client = service_fn(move |req: Request| {
            let (method, status, result) = calls.lock().pop_front().unwrap();
            assert_eq!(req.method(), method);
            async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(status)
                        .body(Body::from(
                            json!({"success": true, "result": result}).to_string(),
                        ))
                        .unwrap(),
                )
            }
        });
        let provider = CloudflareDnsProvider::new(
            client,
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse()?,
            "dummy".parse()?,
        );
        assert!(provider.serve(challenge("old")).await.is_err());
        if !edited {
            assert!(provider.serve(challenge("new")).await.is_err());
        }
        provider.serve(challenge("new")).await?.release().await?;
        assert!(queue.lock().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn namecheap_refuses_duplicate_proofs_and_concurrent_changes() -> Result<(), BoxError> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    for duplicate in [false, true] {
        let reads = Arc::new(AtomicUsize::new(0));
        let calls = reads.clone();
        let client = service_fn(move |req: Request| {
            let index = calls.fetch_add(1, Ordering::Relaxed);
            async move {
                let body = req.into_body().collect().await.unwrap().to_bytes();
                assert!(std::str::from_utf8(&body).unwrap().contains("getHosts"));
                let proof = r#"<host Name="_acme-challenge" Type="TXT" Address="proof" TTL="60"/>"#;
                let records = if duplicate {
                    proof.repeat(2)
                } else {
                    format!(r#"<host Name="@" Type="A" Address="192.0.2.{index}" TTL="300"/>"#)
                };
                Ok::<_, Infallible>(Response::new(Body::from(format!(
                    r#"<ApiResponse Status="OK"><CommandResponse><DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true">{records}</DomainDNSGetHostsResult></CommandResponse></ApiResponse>"#
                ))))
            }
        });
        let provider = NamecheapDnsProvider::new(
            client,
            "example.org".parse()?,
            NamecheapCredentials {
                user: "user".into(),
                api_key: Box::<str>::from("dummy").into(),
                client_ip: "192.0.2.1".parse()?,
            },
        );
        assert!(provider.serve(txt()).await.is_err());
        assert_eq!(reads.load(Ordering::Relaxed), if duplicate { 1 } else { 2 });
    }
    Ok(())
}

#[tokio::test]
async fn namecheap_slow_zone_does_not_block_another_zone() -> Result<(), BoxError> {
    let slow = NamecheapDnsProvider::new(
        service_fn(|_: Request| std::future::pending::<Result<Response, Infallible>>()),
        "example.org".parse()?,
        NamecheapCredentials {
            user: "user".into(),
            api_key: Box::<str>::from("dummy").into(),
            client_ip: "192.0.2.1".parse()?,
        },
    );
    let stalled = slow.serve(txt());
    tokio::pin!(stalled);
    assert!(poll!(&mut stalled).is_pending());

    let fast = NamecheapDnsProvider::new(
        service_fn(|_: Request| async {
            Ok::<_, Infallible>(Response::new(Body::from(
                r#"<ApiResponse Status="OK"><CommandResponse><DomainDNSGetHostsResult Domain="example.net" IsUsingOurDNS="true"><host Name="_acme-challenge" Type="TXT" Address="proof" TTL="300"/></DomainDNSGetHostsResult></CommandResponse></ApiResponse>"#,
            )))
        }),
        "example.net".parse()?,
        NamecheapCredentials {
            user: "user".into(),
            api_key: Box::<str>::from("dummy").into(),
            client_ip: "192.0.2.1".parse()?,
        },
    );
    let mut challenge = txt();
    challenge.name = "_acme-challenge.example.net".parse()?;
    tokio::time::timeout(std::time::Duration::from_secs(2), fast.serve(challenge)).await??;
    Ok(())
}

#[tokio::test]
async fn reservations_roll_back_and_follow_the_cleanup_lease() -> Result<(), BoxError> {
    use crate::store::Store as _;
    use journal::{Journal, zone_key};

    let root = rama_utils::fs::TempDir::new().await?;
    let store = crate::store::Directory::new(root.path().join("store"));
    let key = zone_key("test", "example.org");
    let other = zone_key("test", "example.net");
    let busy = store.try_lock(&other).await?.unwrap();
    let keys = vec![key.clone(), key.clone(), other.clone()];
    assert!(
        JournalStore::reserve(store.clone(), keys.clone())
            .await?
            .is_none()
    );
    assert!(store.try_lock(&key).await?.is_some());
    drop(busy);

    let mut challenge = txt();
    challenge.journal = JournalStore::reserve(store.clone(), keys).await?;
    assert!(challenge.journal.is_some());
    let lease = timeout(
        Duration::from_secs(2),
        Journal::open(&challenge, "test", "example.org"),
    )
    .await??;
    drop(challenge);
    assert!(store.try_lock(&other).await?.is_some());
    assert!(store.try_lock(&key).await?.is_none());
    drop(lease);
    assert!(store.try_lock(&key).await?.is_some());
    Ok(())
}
