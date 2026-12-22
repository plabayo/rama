//! File replay shares send's client and preflight path with --next.
use super::{SendCommand, request};
use crate::cmd::http_output::Selection;
use rama::{
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::{Extension, ExtensionsRef as _},
    http::{
        Body, Request,
        conn::TargetHttpVersion,
        convert::http_file::{HttpFile, Payload, dynamic_variable, request_from_har},
        header::PROXY_AUTHORIZATION,
        layer::har::{spec, stream::read_requests},
    },
    stream::io::ReaderStream,
    utils::octets::{mib, mib_u64},
};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    path::{Component, Path},
};
use tokio::{fs, io::AsyncReadExt as _};

#[derive(Debug, Clone, Copy, Extension)]
pub(super) struct NoRedirect;

async fn read(path: &Path, limit: u64) -> Result<Vec<u8>, BoxError> {
    if !fs::metadata(path).await?.is_file() {
        return Err(BoxError::from_static_str("expected a regular file"));
    }

    let mut bytes = Vec::new();
    fs::File::open(path)
        .await?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .await?;

    if bytes.len() as u64 > limit {
        return Err(BoxError::from_static_str("HTTP file input too large"));
    }

    Ok(bytes)
}

async fn local(root: &Path, path: &str) -> Result<std::path::PathBuf, BoxError> {
    if Path::new(path)
        .components()
        .any(|c| !matches!(c, Component::CurDir | Component::Normal(_)))
    {
        return Err(BoxError::from_static_str(
            "expected a relative path under the HTTP file directory",
        ));
    }

    let file = fs::canonicalize(root.join(path)).await?;
    if !file.starts_with(root) || !fs::metadata(&file).await?.is_file() {
        return Err(BoxError::from_static_str("expected a local regular file"));
    }

    Ok(file)
}

async fn merge_environment(
    path: &Path,
    name: &str,
    values: &mut BTreeMap<String, String>,
) -> Result<bool, BoxError> {
    let bytes = read(path, mib_u64(1))
        .await
        .context("read HTTP environment")
        .context_field("path", path.display().to_string())?;
    let mut doc: serde_json::Value = serde_json::from_slice(&bytes)
        .context("parse HTTP environment")
        .context_field("path", path.display().to_string())?;
    let Some(env) = doc.get_mut(name) else {
        return Ok(false);
    };
    let serde_json::Value::Object(entries) = env.take() else {
        return Err(BoxError::from_static_str("expected environment object")
            .context_field("path", path.display().to_string())
            .context_str_field("environment", name));
    };

    for (key, value) in entries {
        let value = match value {
            serde_json::Value::String(s) => s,
            serde_json::Value::Number(_) | serde_json::Value::Bool(_) => value.to_string(),
            // Ignore structured client settings such as TLS configuration.
            _ => continue,
        };
        values.insert(key, value);
    }
    Ok(true)
}

async fn variables(cfg: &SendCommand, root: &Path) -> Result<BTreeMap<String, String>, BoxError> {
    let mut values = BTreeMap::new();

    if let Some(env) = &cfg.file.http_env {
        let mut found = false;
        if cfg.file.http_env_file.is_empty() {
            for name in ["http-client.env.json", "http-client.private.env.json"] {
                if fs::try_exists(root.join(name)).await? {
                    found |= merge_environment(&local(root, name).await?, env, &mut values).await?;
                }
            }
        } else {
            for path in &cfg.file.http_env_file {
                found |= merge_environment(path, env, &mut values).await?;
            }
        }

        if !found {
            return Err(BoxError::from_static_str("unknown HTTP environment"));
        }
    }

    for pair in &cfg.file.http_var {
        let (key, value) = pair
            .split_once('=')
            .filter(|(k, _)| !k.is_empty())
            .context("expected --http-var KEY=VALUE")?;
        values.insert(key.into(), value.into());
    }

    Ok(values)
}

pub(super) async fn build(cfg: &SendCommand, path: &Path) -> Result<Vec<Request>, BoxError> {
    let path = fs::canonicalize(path).await.context("locate HTTP file")?;
    let root = path.parent().context("missing HTTP file directory")?;

    let source = Bytes::from(read(&path, mib_u64(32)).await?);
    let text = std::str::from_utf8(&source)?;

    let explicit = !cfg.file.select_name.is_empty() || cfg.file.select.is_some();
    let file = if explicit {
        HttpFile::parse_recovering(text, Default::default())?
    } else {
        HttpFile::parse(text)?
    };

    let vars = variables(cfg, root).await?;
    let requests = file.requests();
    let selection = Selection::parse(cfg.file.select.as_deref())?;
    selection.validate(requests.len())?;
    let named = named_indices(&file, &cfg.file.select_name)?;

    let mut result = Vec::new();
    let mut budget = mib(64);

    for (index, def) in requests.iter().enumerate() {
        if explicit {
            if !(cfg.file.select.is_some() && selection.contains(index + 1))
                && named.binary_search(&index).is_err()
            {
                continue;
            }
        } else if def.has_directive("disabled") {
            continue;
        }

        if def.has_directive("no-log") && (cfg.har.is_some() || cfg.verbose || cfg.trace.is_some())
        {
            return Err(BoxError::from_static_str(
                "@no-log conflicts with HAR, verbose or trace output",
            ));
        }

        for (directive, _) in def.directives() {
            match directive {
                "name" | "disabled" | "no-redirect" | "no-cookie-jar" | "no-log" | "note" => {}
                "timeout" => {
                    return Err(BoxError::from_static_str(
                        "replace @timeout with --max-time",
                    ));
                }
                "connection-timeout" => {
                    return Err(BoxError::from_static_str(
                        "replace @connection-timeout with --connect-timeout",
                    ));
                }
                "ref" | "import" | "loop" | "proxy" | "prompt" | "secret" | "save" => {
                    return Err(BoxError::from_static_str("unsupported execution directive")
                        .context_field("directive", directive.to_owned()));
                }
                _ => rama::telemetry::tracing::warn!(
                    line = def.line, directive = ?directive,
                    "ignoring unknown HTTP file annotation"
                ),
            }
        }

        if def.response.is_some() {
            return Err(BoxError::from_static_str(
                "response directives are unsupported for replay",
            ));
        }

        if def.has_directive("note") {
            return Err(BoxError::from_static_str(
                "@note requires an interactive confirmation, unsupported by send",
            ));
        }
        let resolved = file.resolve(def, |k| {
            vars.get(k).cloned().or_else(|| dynamic_variable(k))
        })?;

        if !resolved.uri().scheme().is_some_and(|s| s.is_http())
            || resolved.uri().authority().is_none()
        {
            return Err(BoxError::from_static_str(
                "expected an absolute HTTP(S) target",
            ));
        }

        if resolved.uri().userinfo().is_some()
            || resolved.headers().contains_key(PROXY_AUTHORIZATION)
        {
            return Err(BoxError::from_static_str(
                "expected absolute HTTP(S) target without userinfo or proxy credentials",
            ));
        }
        let (mut parts, payload) = resolved.into_parts();
        let size = parts.uri.as_str().len()
            + parts
                .headers
                .ordered_iter()
                .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
                .sum::<usize>();
        budget = budget
            .checked_sub(size)
            .context("resolved collection too large")?;

        let body = match payload {
            Payload::Inline(text) => {
                budget = budget
                    .checked_sub(text.len())
                    .context("resolved collection too large")?;
                Body::from(match text {
                    Cow::Borrowed("") => Bytes::new(),
                    Cow::Borrowed(s) => source.slice_ref(s.as_bytes()),
                    Cow::Owned(s) => Bytes::from(s),
                })
            }
            Payload::External(rel) => {
                if !cfg.file.http_read_body_files {
                    return Err(BoxError::from_static_str(
                        "external payload requires --http-read-body-files",
                    ));
                }
                let f = fs::File::open(local(root, &rel).await?).await?;
                let size = f.metadata().await?.len();
                parts.headers.insert(
                    rama::http::header::CONTENT_LENGTH,
                    rama::http::HeaderValue::from(size),
                );
                Body::from_stream(ReaderStream::new(f.take(size)))
            }
        };
        let mut req = Request::from_parts(parts, body);

        if let Some(version) = def.version {
            req.extensions().insert(TargetHttpVersion(version));
        }

        if def.has_directive("no-redirect") {
            req.extensions().insert(NoRedirect);
        }
        request::apply_preferences(cfg, &mut req)?;
        result.push(req);
    }

    Ok(result)
}

// Only track names the user asked for. A title and annotation may
// both match the same request without making the name ambiguous.
fn named_indices(file: &HttpFile<'_>, names: &[String]) -> Result<Vec<usize>, BoxError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }

    let mut matched: BTreeMap<_, _> = names.iter().map(|name| (name.as_str(), None)).collect();
    for (index, request) in file.requests().iter().enumerate() {
        for name in [request.title, request.name()].into_iter().flatten() {
            if let Some(slot) = matched.get_mut(name)
                && slot
                    .replace(index)
                    .is_some_and(|previous| previous != index)
            {
                return Err(BoxError::from_static_str("ambiguous request name")
                    .context_str_field("name", name));
            }
        }
    }

    let mut indices = Vec::with_capacity(matched.len());
    for (name, index) in matched {
        indices.push(
            index
                .ok_or_else(|| BoxError::from_static_str("unknown request name"))
                .context_str_field("name", name)?,
        );
    }
    indices.sort_unstable();
    Ok(indices)
}

pub(super) async fn is_har(path: &Path) -> Result<bool, BoxError> {
    let ext = path.extension();
    if ext.is_some_and(|s| s.eq_ignore_ascii_case("har")) {
        return Ok(true);
    }
    if ext.is_some_and(|s| s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("rest")) {
        return Ok(false);
    }
    if !fs::metadata(path).await?.is_file() {
        return Err(BoxError::from_static_str("expected a regular file"));
    }
    let mut head = Vec::new();
    fs::File::open(path)
        .await?
        .take(4096)
        .read_to_end(&mut head)
        .await?;
    Ok(spec::looks_like_har(&head))
}

/// A single queued request backpressures the blocking JSON reader.
pub(super) struct HarStream {
    requests: tokio::sync::mpsc::Receiver<(usize, spec::Request)>,
    reader: tokio::task::JoinHandle<Result<(), BoxError>>,
}

impl HarStream {
    pub(super) async fn preflight(mut self, cfg: &SendCommand) -> Result<Vec<Request>, BoxError> {
        let mut requests = Vec::new();
        while let Some((index, har)) = self.next().await? {
            let mut req = request_from_har(&har)
                .context("prepare HAR entry")
                .context_field("entry", index)?
                .map(Body::from);
            req.extensions().insert(TargetHttpVersion(req.version()));
            request::apply_preferences(cfg, &mut req)?;
            requests.push(req);
        }
        Ok(requests)
    }

    pub(super) fn open(cfg: &SendCommand, path: &Path) -> Result<Self, BoxError> {
        if !cfg.file.select_name.is_empty()
            || cfg.file.http_env.is_some()
            || !cfg.file.http_var.is_empty()
            || cfg.file.http_read_body_files
        {
            return Err(BoxError::from_static_str(
                "--select-name, --http-env, --http-env-file, --http-var and --http-read-body-files apply only to HTTP files",
            ));
        }

        let selection = Selection::parse(cfg.file.select.as_deref())?;
        let path = path.to_owned();
        let preflight = !cfg.file.http_file;
        let (sender, requests) = tokio::sync::mpsc::channel(1);
        let reader = tokio::task::spawn_blocking(move || {
            let metadata = std::fs::metadata(&path)?;
            if !metadata.is_file() {
                return Err(BoxError::from_static_str("expected a regular file"));
            }
            if preflight && metadata.len() > mib_u64(256) {
                return Err(BoxError::from_static_str("HAR replay input too large"));
            }

            let input = std::fs::File::open(path)?;
            let len = read_requests(input, |index, har| {
                if preflight && index > 100_000 {
                    return Err(BoxError::from_static_str("too many HAR entries"));
                }
                if sender.is_closed() {
                    return Err(BoxError::from_static_str("HAR replay cancelled"));
                }
                if selection.contains(index) {
                    sender
                        .blocking_send((index, har))
                        .map_err(|_err| BoxError::from_static_str("HAR replay cancelled"))?;
                }
                Ok(())
            })?;
            selection.validate(len)
        });
        Ok(Self { requests, reader })
    }

    pub(super) async fn next(&mut self) -> Result<Option<(usize, spec::Request)>, BoxError> {
        let Some(req) = self.requests.recv().await else {
            (&mut self.reader).await??;
            return Ok(None);
        };
        Ok(Some(req))
    }
}
