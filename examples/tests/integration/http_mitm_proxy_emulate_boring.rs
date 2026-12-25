use std::{sync::Arc, time::Duration};

use super::utils;

use rama::{
    Layer,
    extensions::ExtensionsRef,
    graceful::WeakScope,
    http::{
        BodyExtractExt, HeaderName, Request, Version,
        fingerprint::{HttpRequestInput, Ja4H},
        header::{CONNECTION, USER_AGENT},
        server::HttpServer,
        service::web::response::Json,
    },
    net::{address::ProxyAddress, client::ProxyRoute},
    service::service_fn,
    tcp::server::TcpListener,
    tls::{
        boring::server::TlsAcceptorLayer,
        fingerprint::Ja4,
        server::{GeneratedServerAuthConfig, TlsServerConfig},
    },
    ua::profile::{model::ua::UserAgentProfile, selection::database::UserAgentDatabase},
};

use serde_json::{Value, json};

// Two captured apps can render the same default product. The echo cache
// deliberately leaves such a User-Agent unresolved. Here we also have the
// observed fingerprints, so require both to match one and the same profile.
fn matches_user_agent(profile: &UserAgentProfile, ua: &str) -> bool {
    profile.ua_str() == Some(ua)
        || profile
            .key
            .app_templates
            .iter()
            .any(|template| template.header(None).is_ok_and(|value| value == ua))
}

fn matches_tls(profile: &UserAgentProfile, actual: &Ja4) -> bool {
    profile.recorded_tcp_client_hellos().iter().any(|hello| {
        Ja4::compute_from_client_hello(hello).is_ok_and(|expected| &expected == actual)
    })
}

fn matches_http(profile: &UserAgentProfile, actual: &Ja4H, has_connection: bool) -> bool {
    profile
        .recorded_request_headers()
        .into_iter()
        .any(|mut recorded| {
            // A proxy terminates the incoming hop. A captured HTTP/1.1
            // Connection slot (e.g. Dalvik's keep-alive) may be absent on egress.
            if !has_connection && recorded.version == Version::HTTP_11 {
                recorded.headers.remove(CONNECTION);
            }
            Ja4H::compute(HttpRequestInput {
                header_map: recorded.headers,
                http_method: recorded.method,
                version: recorded.version,
            })
            .is_ok_and(|expected| expected.matches_client_shape(actual))
        })
}

#[tokio::test]
#[ignore = "spawns example processes"]
async fn test_http_mitm_proxy_emulate() {
    utils::init_tracing();

    let database = Arc::new(UserAgentDatabase::try_embedded().expect("embedded profiles"));
    let tls = TlsServerConfig::new()
        .try_with_generated_server_auth(GeneratedServerAuthConfig::default())
        .expect("self-signed")
        .with_alpn_http_auto();
    let origin = TlsAcceptorLayer::new(tls)
        .with_store_client_hello(true)
        .into_layer(HttpServer::auto(WeakScope::detached()).service(service_fn(
            move |req: Request| {
                let database = database.clone();
                async move {
                    let user_agent = req
                        .headers()
                        .get(USER_AGENT)
                        .and_then(|value| value.to_str().ok())
                        .map(ToOwned::to_owned);
                    let ja4 = Ja4::compute(req.extensions()).ok();
                    let ja4h = Ja4H::compute(&req).ok();
                    let header_names: Vec<_> =
                        req.headers().keys().map(HeaderName::as_str).collect();
                    let candidates: Vec<_> = database
                        .iter()
                        .filter(|profile| {
                            user_agent
                                .as_deref()
                                .is_some_and(|ua| matches_user_agent(profile, ua))
                        })
                        .collect();
                    let has_connection = req.headers().contains_key(CONNECTION);
                    let matches = ja4.as_ref().zip(ja4h.as_ref()).is_some_and(|(tls, http)| {
                        candidates.iter().any(|profile| {
                            matches_tls(profile, tls) && matches_http(profile, http, has_connection)
                        })
                    });
                    Ok(Json(json!({
                        "header_names": header_names,
                        "user_agent": user_agent,
                        "ja4": ja4.as_ref().map(ToString::to_string),
                        "ja4h": ja4h.as_ref().map(ToString::to_string),
                        "candidate_profiles": candidates.len(),
                        "matches_profile": matches,
                    })))
                }
            },
        )));
    tokio::spawn(async {
        TcpListener::bind_address("127.0.0.1:13048", WeakScope::detached())
            .await
            .unwrap_or_else(|e| panic!("bind TCP Listener: emulation origin: {e}"))
            .serve(origin)
            .await;
    });

    let mut runner =
        utils::ExampleRunner::interactive(utils::example!("http_mitm_proxy_emulate_boring"));
    // Loading the embedded profile database is CPU-heavy in unoptimized CI builds.
    runner
        .wait_for_tcp_within(([127, 0, 0, 1], 12066), Duration::from_mins(1))
        .await;

    let observe = async |username: &str| -> Value {
        let proxy =
            ProxyAddress::try_from(format!("http://{username}:secret@127.0.0.1:12066")).unwrap();
        // A hostname keeps SNI in the ClientHello, as the profiles were captured.
        let response = runner
            .get("https://localhost:13048/")
            .header(USER_AGENT, "rama-example-test")
            .extension(ProxyRoute::Proxy(proxy))
            .send()
            .await
            .unwrap();
        let selected = response
            .headers()
            .get("x-emulated-user-agent")
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
            .expect("the proxy reports the profile it selected");
        let observed = response.try_into_json::<Value>().await.unwrap();
        // The origin saw the selected profile, with that profile's TLS and HTTP fingerprints.
        assert_eq!(
            observed["user_agent"].as_str(),
            Some(selected.as_str()),
            "{observed}"
        );
        assert_eq!(observed["matches_profile"], true, "{observed}");
        observed
    };

    let firefox = observe("john-ua_firefox").await;
    let chrome = observe("john-ua_chrome-ua_macos").await;
    let dalvik = observe("john-ua_dalvik").await;
    assert!(
        dalvik["user_agent"]
            .as_str()
            .unwrap()
            .starts_with("Dalvik/"),
        "{dalvik}"
    );
    observe("john").await;

    let user_agent = |observed: &Value| observed["user_agent"].as_str().unwrap().to_owned();
    assert!(user_agent(&firefox).contains("Firefox/"), "{firefox}");
    let chrome_agent = user_agent(&chrome);
    assert!(
        chrome_agent.contains("Chrome/") && chrome_agent.contains("Macintosh"),
        "{chrome}"
    );
}
