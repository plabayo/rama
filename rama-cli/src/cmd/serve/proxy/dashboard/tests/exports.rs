use rama::http::{Version, layer::har::layer::HARExportLayer};

use super::*;

fn selected_export() -> Query<ExportQuery> {
    Query(ExportQuery {
        session: None,
        ids: Some("1".to_owned()),
        connection_ids: None,
    })
}

#[tokio::test]
async fn export_concurrency_is_unlimited_by_default() {
    let state = test_state();
    capture_request_for_replay(&state, "http://example.test/").await;
    let mut downloads = Vec::new();
    for _ in 0..4 {
        let response = export_har(State(state.clone()), selected_export()).await;
        assert_eq!(response.status(), StatusCode::OK);
        downloads.push(response);
    }
}

#[tokio::test]
async fn configured_export_limit_is_shared_and_released_with_the_download() {
    let state = test_state().with_export_limit(1).unwrap();
    capture_request_for_replay(&state, "http://example.test/").await;
    let first = export_har(State(state.clone()), selected_export()).await;
    assert_eq!(first.status(), StatusCode::OK);
    let second = export_har(State(state.clone()), selected_export()).await;
    assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second.headers().get("retry-after").unwrap(), "1");
    let profiles = export_profiles(State(state.clone()), selected_export()).await;
    assert_eq!(profiles.status(), StatusCode::TOO_MANY_REQUESTS);

    let independent = test_state().with_export_limit(1).unwrap();
    capture_request_for_replay(&independent, "http://example.test/").await;
    let other = export_har(State(independent), selected_export()).await;
    assert_eq!(other.status(), StatusCode::OK);

    drop(first);
    let profiles = export_profiles(State(state.clone()), selected_export()).await;
    assert_eq!(profiles.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let next = export_har(State(state), selected_export()).await;
    assert_eq!(next.status(), StatusCode::OK);
}

#[tokio::test]
async fn export_limit_rejects_unsupported_capacity_and_can_be_disabled() {
    test_state()
        .with_export_limit(Semaphore::MAX_PERMITS + 1)
        .unwrap_err();
    let state = test_state()
        .with_export_limit(1)
        .unwrap()
        .with_export_limit(0)
        .unwrap();
    assert!(state.export_limit.is_none());
}

#[test]
fn unicode_header_values_are_bounded_on_a_character_boundary() {
    let details = test_details(vec![StoredRecord::RequestHead {
        method: Method::GET,
        url: "http://example.test".parse().unwrap(),
        version: Version::HTTP_11,
        headers: test_headers([("x-unicode".to_owned(), "é".repeat(5_000))]),
    }]);

    let rendered = render_details(&details).into_string();
    assert!(rendered.contains(&format!("{}…", "é".repeat(4_096))));
    assert!(!rendered.contains(&"é".repeat(4_097)));
}

#[tokio::test]
async fn har_control_is_compact_and_streams_a_cross_browser_download() {
    let state = test_state();
    state.ensure_session("known");

    let inactive = state.render_live("known", 0).await;
    assert!(inactive.contains("class=\"request-tools\""));
    assert!(inactive.contains("data-har-action=\"start\""));
    assert!(inactive.contains("Record"));
    assert!(!inactive.contains("HAR output file"));

    let response = start_har(
        State(state.clone()),
        Query(StartHarQuery {
            session: NonEmptyStr::try_from("known").ok(),
            file_name: "picked.har".to_owned(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    let active = state.render_live("known", 0).await;
    assert!(active.contains("data-har-action=\"stop\""));
    assert!(active.contains("data-session=\"known\""));

    let response = stop_har(
        State(state.clone()),
        Query(HarSessionQuery {
            session: NonEmptyStr::try_from("known").ok(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(
        response.headers()["content-disposition"],
        "attachment; filename=\"picked.har\""
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(value.get("log").is_some());
    assert!(!state.har.status().active);

    let response = start_har(
        State(state),
        Query(StartHarQuery {
            session: NonEmptyStr::try_from("unknown").ok(),
            file_name: "ignored.har".to_owned(),
        }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

async fn retain(state: &DashboardState, payload: &'static [u8]) -> u64 {
    retain_many(state, &[payload]).await
}

async fn retain_many(state: &DashboardState, bodies: &[&'static [u8]]) -> u64 {
    state.har.start_browser("saved.har".into()).await.unwrap();
    let service = HARExportLayer::new(state.har.clone(), state.har.clone()).into_layer(
        rama::service::service_fn(async |req: Request| {
            req.into_body().collect().await?;
            Ok::<_, BoxError>(
                Response::builder()
                    .header("content-type", "text/plain")
                    .body(Body::from("response only"))?,
            )
        }),
    );

    for &payload in bodies {
        service
            .serve(
                Request::builder()
                    .method(Method::POST)
                    .uri("http://example.test/recorded")
                    .header("authorization", "hidden")
                    .header("content-type", "text/plain")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
    }

    let response = finish_recording(
        State(state.clone()),
        Query(HarSessionQuery { session: None }),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["id"]
        .as_u64()
        .unwrap()
}

#[tokio::test]
async fn recording_downloads_are_independent_and_survive_discard() {
    let state = test_state();
    state.ensure_session("known");
    let id = retain(&state, b"recorded payload").await;
    let other = retain(&state, b"second").await;
    assert_ne!(id, other);
    let html = state.render_live("known", 0).await;
    assert!(html.contains(&format!("/api/recordings/{id}/http-file")));
    assert!(html.contains("Download HAR"));
    assert!(html.contains("Download .http"));
    let list = list_recordings(State(state.clone()))
        .await
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let names: serde_json::Value = serde_json::from_slice(&list).unwrap();
    assert_eq!(names[0]["id"], other);
    assert_eq!(names[1]["id"], id);

    let first = recording_har(State(state.clone()), Path(IdPath { id })).await;
    let second = recording_har(State(state.clone()), Path(IdPath { id })).await;
    let http = recording_http(State(state.clone()), Path(IdPath { id })).await;
    assert_eq!(http.status(), StatusCode::OK);
    assert_eq!(
        http.headers()["content-disposition"],
        "attachment; filename=\"saved.http\""
    );
    assert_eq!(http.headers()["cache-control"], "no-store");

    assert_eq!(
        discard_recording(State(state.clone()), Path(IdPath { id })).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        recording_har(State(state.clone()), Path(IdPath { id }))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        recording_http(State(state.clone()), Path(IdPath { id }))
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(state.recording_names(), [(other, "saved.har".to_owned())]);
    let bytes = first.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        bytes,
        second.into_body().collect().await.unwrap().to_bytes()
    );
    assert!(
        std::str::from_utf8(&bytes)
            .unwrap()
            .contains("response only")
    );
    let bytes = http.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&bytes).unwrap();
    let file = rama::http::convert::http_file::HttpFile::parse(text).unwrap();
    assert_eq!(file.requests()[0].body, "recorded payload");
    assert!(!text.contains("response only"));
    assert!(!text.contains("hidden"));
}

#[tokio::test]
async fn recording_conversion_failure_keeps_original_and_releases_permit() {
    let state = test_state().with_export_limit(1).unwrap();
    let id = retain(&state, b"{{not_a_variable}}").await;
    let har = recording_har(State(state.clone()), Path(IdPath { id })).await;
    assert_eq!(
        recording_http(State(state.clone()), Path(IdPath { id }))
            .await
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    drop(har);

    let response = recording_http(State(state.clone()), Path(IdPath { id })).await;
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert!(
        std::str::from_utf8(&bytes)
            .unwrap()
            .contains("Download HAR")
    );
    assert_eq!(
        recording_har(State(state), Path(IdPath { id }))
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn recording_limit_never_evicts_an_earlier_download() {
    let state = test_state();
    let start = || {
        start_har(
            State(state.clone()),
            Query(StartHarQuery {
                session: None,
                file_name: "empty.har".to_owned(),
            }),
        )
    };
    for _ in 0..8 {
        assert_eq!(start().await.status(), StatusCode::NO_CONTENT);
        let stopped = finish_recording(
            State(state.clone()),
            Query(HarSessionQuery { session: None }),
        )
        .await;
        assert_eq!(stopped.status(), StatusCode::OK);
    }
    assert_eq!(start().await.status(), StatusCode::CONFLICT);
    assert_eq!(
        recording_har(State(state.clone()), Path(IdPath { id: 1 }))
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        discard_recording(State(state.clone()), Path(IdPath { id: 1 })).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(start().await.status(), StatusCode::NO_CONTENT);
    state.har.stop_browser().await.unwrap();
}

#[tokio::test]
async fn mixed_recording_keeps_inline_requests_and_marks_omissions() {
    let state = test_state();
    let id = retain_many(
        &state,
        &[
            b"first",
            b"{{not_a_variable}}",
            b"second",
            b"trailing newline\n",
        ],
    )
    .await;
    let response = recording_http(State(state), Path(IdPath { id })).await;
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("### HAR entry 2 skipped"));
    assert!(text.contains("### HAR entry 4 skipped"));
    assert!(!text.contains("not_a_variable"));
    let file = rama::http::convert::http_file::HttpFile::parse(text).unwrap();
    assert_eq!(file.requests().len(), 2);
    assert_eq!(file.requests()[0].body, "first");
    assert_eq!(file.requests()[1].body, "second");
}
