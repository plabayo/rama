//! File replay shares send's client and preflight path with --next.
use super::{SendCommand, request};
use rama::{
    bytes::Bytes,
    error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _},
    extensions::{Extension, ExtensionsRef as _},
    http::{
        Body, Request,
        conn::TargetHttpVersion,
        convert::http_file::{HttpFile, Payload, dynamic_variable},
        header::PROXY_AUTHORIZATION,
    },
    stream::io::ReaderStream,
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
            let bytes = read(&local(root, name).await?, rama::utils::octets::mib_u64(1)).await?;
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
    let path = fs::canonicalize(path).await.context("locate HTTP file")?;
    let root = path.parent().context("missing HTTP file directory")?;

    let source = Bytes::from(read(&path, rama::utils::octets::mib_u64(32)).await?);
    let text = std::str::from_utf8(&source)?;

    let file = if cfg.name.is_some() || cfg.index.is_some() {
        HttpFile::parse_recovering(text, Default::default())?
    } else {
        HttpFile::parse(text)?
    };

    let vars = variables(cfg, root).await?;
    let requests = file.requests();

    let selected = if let Some(name) = &cfg.name {
        std::slice::from_ref(file.named(name)?)
    } else if let Some(index) = cfg.index {
        std::slice::from_ref(
            index
                .checked_sub(1)
                .and_then(|i| requests.get(i))
                .context("invalid one-based request index")?,
        )
    } else if cfg.all || requests.len() == 1 {
        requests
    } else {
        return Err(BoxError::from_static_str(
            "select a request with --name, --index or --all",
        ));
    };

    let mut result = Vec::new();
    let mut budget = rama::utils::octets::mib(64);

    for def in selected {
        if cfg.all && def.has_directive("disabled") {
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
