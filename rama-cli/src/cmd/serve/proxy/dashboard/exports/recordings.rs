use super::*;
use rama::http::{convert::http_file::request_from_har, layer::har::stream::read_requests};
use std::io::{BufWriter, Write as _};

pub(super) const MAX_RECORDINGS: usize = 8;

impl DashboardState {
    pub(in crate::cmd::serve::proxy::dashboard) fn recording_names(&self) -> Vec<(u64, String)> {
        self.recordings
            .read()
            .iter()
            .rev()
            .map(|(&id, recording)| (id, recording.file_name.clone()))
            .collect()
    }
}

pub(in crate::cmd::serve::proxy::dashboard) async fn list_recordings(
    State(state): State<DashboardState>,
) -> Response {
    let names = state
        .recording_names()
        .into_iter()
        .map(|(id, name)| serde_json::json!({"id": id, "name": name}))
        .collect::<Vec<_>>();
    (
        Headers::single(CacheControl::new().with_no_store()),
        Json(names),
    )
        .into_response()
}

pub(in crate::cmd::serve::proxy::dashboard) async fn finish_recording(
    State(state): State<DashboardState>,
    Query(query): Query<HarSessionQuery>,
) -> Response {
    if query
        .session
        .as_deref()
        .is_some_and(|session| !state.has_session(session))
    {
        return StatusCode::NOT_FOUND.into_response();
    }

    let _transition = state.recording_transition.lock().await;
    match state.har.finish_browser().await {
        Ok(recording) => {
            let id = state.next_recording.fetch_add(1, Ordering::Relaxed);
            state.recordings.write().insert(id, recording);
            state.notify();
            Json(serde_json::json!({"id": id})).into_response()
        }
        Err(error) => error_response(StatusCode::BAD_REQUEST, error),
    }
}

pub(in crate::cmd::serve::proxy::dashboard) async fn discard_recording(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
) -> StatusCode {
    let removed = state.recordings.write().remove(&id);
    if removed.is_none() {
        return StatusCode::NOT_FOUND;
    }
    state.notify();
    StatusCode::NO_CONTENT
}

pub(in crate::cmd::serve::proxy::dashboard) async fn recording_har(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
) -> Response {
    let Some(recording) = state.recordings.read().get(&id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let permit = match state.acquire_export_permit() {
        Ok(permit) => permit,
        Err(error) => return export_busy(error),
    };
    match recording.download(permit).await {
        Ok(download) => har_download_response(download),
        Err(error) => error_response(StatusCode::INTERNAL_SERVER_ERROR, error),
    }
}

pub(in crate::cmd::serve::proxy::dashboard) async fn recording_http(
    State(state): State<DashboardState>,
    Path(IdPath { id }): Path<IdPath>,
) -> Response {
    let Some(recording) = state.recordings.read().get(&id).cloned() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let permit = match state.acquire_export_permit() {
        Ok(permit) => permit,
        Err(error) => return export_busy(error),
    };
    match convert_recording(recording, permit).await {
        Ok(download) => download_response(download, ContentType::text_utf8()),
        Err(error) => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Cannot export .http. Download HAR instead. {error}"),
        ),
    }
}

async fn convert_recording(
    recording: Recording,
    permit: Option<OwnedSemaphorePermit>,
) -> Result<CaptureDownload, BoxError> {
    let (staging, writer) = CaptureDownload::stage().await?;
    let file = writer.into_inner().into_std().await;
    let source = recording.clone();
    let (staging, file, permit) = tokio::task::spawn_blocking(move || -> Result<_, BoxError> {
        let input = source.open()?;
        let mut writer = BufWriter::new(file);
        let mut encoder = Encoder::new(&mut writer);
        read_requests(input, |index, har| {
            let request = request_from_har(&har).context_field("entry", index)?;
            if request.body().len() as u64 > MAX_BODY_PREVIEW_LIMIT {
                return Err(format!("Request {index} exceeds the inline body limit").into());
            }
            encoder
                .write_request(&request, request.body())
                .context_field("entry", index)?;
            Ok(())
        })?;
        writer.flush()?;
        Ok((staging, writer.into_inner()?, permit))
    })
    .await??;
    let writer = tokio::io::BufWriter::new(tokio::fs::File::from_std(file));
    let mut download = CaptureDownload::finish(staging, writer, permit, "http").await?;
    download.file_name = std::path::Path::new(&recording.file_name)
        .with_extension("http")
        .to_string_lossy()
        .into_owned();
    Ok(download)
}
