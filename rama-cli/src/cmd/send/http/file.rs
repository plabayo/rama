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
        layer::har::stream::read_requests,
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

async fn variables(cfg: &SendCommand, root: &Path) -> Result<BTreeMap<String, String>, BoxError> {
    let mut values = BTreeMap::new();

    if let Some(env) = &cfg.env {
        let mut found = false;

        for name in ["http-client.env.json", "http-client.private.env.json"] {
            if !fs::try_exists(root.join(name)).await? {
                continue;
            }
            let bytes = read(&local(root, name).await?, mib_u64(1)).await?;
            let doc: serde_json::Value =
                serde_json::from_slice(&bytes).context("parse HTTP environment")?;
            if let Some(obj) = doc.get(env) {
                found = true;
                for (key, value) in obj.as_object().context("expected environment object")? {
                    let value = match value {
                        serde_json::Value::String(s) => s.clone(),
                        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {
                            value.to_string()
                        }
                        // JetBrains also stores structured SSL configuration here.
                        _ => continue,
                    };
                    values.insert(key.clone(), value);
                }
            }
        }

        if !found {
            return Err(BoxError::from_static_str("unknown HTTP environment"));
        }
    }

    for pair in &cfg.var {
        let (key, value) = pair
            .split_once('=')
            .filter(|(k, _)| !k.is_empty())
            .context("expected --var KEY=VALUE")?;
        values.insert(key.into(), value.into());
    }

    Ok(values)
}

pub(super) async fn build(cfg: &SendCommand, path: &Path) -> Result<Vec<Request>, BoxError> {
    if is_har(path) {
        let mut input = HarStream::open(cfg, path)?;
        let mut requests = Vec::new();
        while let Some(request) = input.next(cfg).await? {
            requests.push(request);
        }
        return Ok(requests);
    }

    let path = fs::canonicalize(path).await.context("locate HTTP file")?;
    let root = path.parent().context("missing HTTP file directory")?;

    let source = Bytes::from(read(&path, mib_u64(32)).await?);
    let text = std::str::from_utf8(&source)?;

    let file = if cfg.name.is_some() || cfg.select.is_some() {
        HttpFile::parse_recovering(text, Default::default())?
    } else {
        HttpFile::parse(text)?
    };

    let vars = variables(cfg, root).await?;
    let requests = match cfg.name.as_deref() {
        Some(name) => std::slice::from_ref(file.named(name)?),
        None => file.requests(),
    };

    let selection = Selection::parse(cfg.select.as_deref())?;
    selection.validate(requests.len())?;

    let mut result = Vec::new();
    let mut budget = mib(64);

    for (index, def) in requests.iter().enumerate() {
        if !selection.contains(index + 1) {
            continue;
        }

        if cfg.name.is_none() && cfg.select.is_none() && def.has_directive("disabled") {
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
                if !cfg.allow_files {
                    return Err(BoxError::from_static_str(
                        "external payload requires --allow-files",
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

pub(super) fn is_har(path: &Path) -> bool {
    path.extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("har"))
}

/// A single queued request backpressures the blocking JSON reader.
pub(super) struct HarStream {
    requests: tokio::sync::mpsc::Receiver<Request>,
    reader: tokio::task::JoinHandle<Result<(), BoxError>>,
}

impl HarStream {
    pub(super) fn open(cfg: &SendCommand, path: &Path) -> Result<Self, BoxError> {
        if cfg.name.is_some() || cfg.env.is_some() || !cfg.var.is_empty() || cfg.allow_files {
            return Err(BoxError::from_static_str(
                "--name, --env, --var and --allow-files apply only to HTTP files",
            ));
        }

        let selection = Selection::parse(cfg.select.as_deref())?;
        let path = path.to_owned();
        let preflight = !cfg.http_file;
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
                    let request = request_from_har(&har)
                        .context("prepare HAR entry")
                        .context_field("entry", index)?
                        .map(Body::from);
                    sender
                        .blocking_send(request)
                        .map_err(|_err| BoxError::from_static_str("HAR replay cancelled"))?;
                }
                Ok(())
            })?;
            selection.validate(len)
        });
        Ok(Self { requests, reader })
    }

    pub(super) async fn next(&mut self, cfg: &SendCommand) -> Result<Option<Request>, BoxError> {
        let Some(mut req) = self.requests.recv().await else {
            (&mut self.reader).await??;
            return Ok(None);
        };
        req.extensions().insert(TargetHttpVersion(req.version()));
        request::apply_preferences(cfg, &mut req)?;
        Ok(Some(req))
    }
}
