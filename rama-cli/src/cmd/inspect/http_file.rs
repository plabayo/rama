use super::{InspectCommand, Limits, util};
use rama::{
    error::{BoxError, BoxErrorExt as _, ErrorContext as _},
    http::{
        convert::http_file::{Encoder, HttpFile, Limits as FileLimits, inline_safe},
        layer::har::spec::{LogFile, Request as HarRequest},
    },
    inspect::timeline::{Entry, Field, Section, Timeline},
};
use std::{
    fs::File,
    io::{self, BufReader, BufWriter, Read, Write},
    path::Path,
    time::Duration,
};

pub(super) fn decode(
    reader: impl Read,
    source: &str,
    limits: Limits,
) -> Result<Timeline, BoxError> {
    let mut text = String::new();
    reader
        .take(limits.max_bytes.saturating_add(1))
        .read_to_string(&mut text)?;
    let mut bounds = FileLimits::default();
    bounds.requests = limits.max_records;
    bounds.bytes = usize::try_from(limits.max_bytes).unwrap_or(usize::MAX);

    let doc = HttpFile::parse_recovering(&text, bounds)?;
    let mut timeline = Timeline::new("HTTP file", util::preview(source, usize::MAX));
    let mut names: Vec<_> = doc.variables().map(|(key, _)| key).collect();
    names.sort_unstable();
    timeline.summary.push(Field::new(
        "variables",
        util::preview(&names.join(", "), limits.max_body),
    ));
    let mut entries = Vec::with_capacity(doc.requests().len());

    for r in doc.requests() {
        let mut entry = Entry::new(Duration::ZERO, util::preview(&r.target, limits.max_body));
        entry.badge = Some(r.method.into());
        entry.detail = Some(util::preview(
            format!("line {} {}", r.line, r.name().unwrap_or("")).trim_end(),
            limits.max_body,
        ));

        if let Some(error) = &r.diagnostic {
            entry
                .sections
                .push(Section::text("syntax error", error.to_string()))
        } else if let Some(reason) = r.unsupported {
            entry.sections.push(Section::text("unsupported", reason))
        }

        if let Some(response) = r.response {
            entry.sections.push(Section::text(
                "response directive",
                util::preview(response, limits.max_body),
            ))
        }

        if !r.comments.is_empty() {
            entry.sections.push(Section::text(
                "comments",
                util::preview(&r.comments.join("\n"), limits.max_body),
            ))
        }
        entry.sections.push(Section::fields(
            "headers",
            r.headers()
                .iter()
                .map(|&(k, v)| Field::new(k, util::preview(v, limits.max_body)))
                .collect(),
        ));

        if !r.body.is_empty() {
            entry.sections.push(Section::text(
                "body",
                util::preview(r.body, limits.max_body),
            ))
        }
        entries.push(entry);
    }
    timeline.set_entries(entries);

    Ok(timeline)
}

fn selection(spec: Option<&str>, len: usize) -> Result<Vec<bool>, BoxError> {
    let mut mask = vec![spec.is_none(); len];

    if let Some(spec) = spec {
        for token in spec.split(',') {
            let (start, end) = token.trim().split_once('-').unwrap_or((token, token));
            let start = start.trim().parse::<usize>()?;
            let end = end.trim().parse::<usize>()?;
            if start == 0 || end > len || end < start {
                return Err(BoxError::from_static_str("invalid HAR selection"));
            }
            mask[start - 1..end].fill(true);
        }
    }

    Ok(mask)
}

pub(super) fn export(cfg: InspectCommand) -> Result<(), BoxError> {
    let file = File::open(cfg.path)?;

    if file.metadata()?.len() > cfg.max_size {
        return Err(BoxError::from_static_str("capture exceeds --max-size"));
    }
    let archive: LogFile = serde_json::from_reader(BufReader::new(file.take(cfg.max_size)))?;
    let entries = archive.log.entries;

    if entries.len() > cfg.max_records {
        return Err(BoxError::from_static_str("too many entries"));
    }
    let mask = selection(cfg.select.as_deref(), entries.len())?;
    let mut pending = crate::cmd::http_output::Pending::default();
    // stdout cannot be rolled back. Validate before emitting any record,
    // keeping memory bounded to one encoded request at a time.
    if cfg.output.is_none() {
        for (i, entry) in entries.iter().enumerate().filter(|(i, _)| mask[*i]) {
            write(
                io::sink(),
                &entry.request,
                None,
                cfg.max_body,
                cfg.include_sensitive,
            )
            .map_err(|error| io::Error::other(format!("HAR entry {}: {error}", i + 1)))?;
        }
    }

    let writer: Box<dyn Write> = match &cfg.output {
        Some(path) => Box::new(pending.create(path)?),
        None => Box::new(io::stdout().lock()),
    };

    let mut out = BufWriter::new(writer);
    for (i, (selected, entry)) in mask.into_iter().zip(entries).enumerate() {
        if selected {
            write(
                &mut out,
                &entry.request,
                cfg.output
                    .as_deref()
                    .filter(|_| cfg.sidecars)
                    .map(|p| (p, &mut pending)),
                cfg.max_body,
                cfg.include_sensitive,
            )
            .map_err(|error| std::io::Error::other(format!("HAR entry {}: {error}", i + 1)))?;
        }
    }
    out.flush()?;
    pending.commit();

    Ok(())
}

pub(super) fn write(
    writer: impl Write,
    har: &HarRequest,
    sidecars: Option<(&Path, &mut crate::cmd::http_output::Pending)>,
    limit: usize,
    sensitive: bool,
) -> Result<(), BoxError> {
    let bytes = har.payload_bytes();

    if har.body_size > 0 && har.body_size as usize != bytes.len()
        || har
            .post_data
            .as_ref()
            .is_some_and(|p| p.text.is_none() && p.params.as_ref().is_some_and(|v| !v.is_empty()))
    {
        return Err(BoxError::from_static_str(
            "missing or incomplete HAR request payload",
        ));
    }
    let mut head = har.clone();
    head.post_data = None;
    let request: rama::http::Request = head.try_into().context("convert HAR request")?;

    if !request.uri().scheme().is_some_and(|s| s.is_http()) {
        return Err(BoxError::from_static_str("expected an HTTP(S) request"));
    }

    let mut encoder = Encoder::new(writer).with_sensitive_headers(sensitive);
    if bytes.len() > limit || !inline_safe(&bytes) {
        let (document, pending) = sidecars.ok_or_else(|| {
            BoxError::from_static_str(
                "payload requires a sidecar, export HAR with --output and --sidecars",
            )
        })?;
        let (name, mut file) = pending.sidecar(document)?;
        file.write_all(&bytes)?;
        encoder.write_external(&request, &name)?;
    } else {
        encoder.write_request(&request, &bytes)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        assert_eq!(
            selection(Some("1,3-4,4"), 5).unwrap(),
            [true, false, true, true, false]
        );

        for bad in ["0", "2-1", "1-6", "-", ""] {
            selection(Some(bad), 5).unwrap_err();
        }
    }
}
