use super::{Limits, util};
use rama::{
    error::{BoxError, BoxErrorExt as _},
    http::{
        convert::http_file::{Encoder, HttpFile, Limits as FileLimits, request_from_har},
        layer::har::spec::Request as HarRequest,
    },
    inspect::timeline::{Entry, Field, Section, Timeline},
};
use std::{io::Read, time::Duration};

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

        if !r.comments().is_empty() {
            entry.sections.push(Section::text(
                "comments",
                util::preview(&r.comments().join("\n"), limits.max_body),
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

pub(super) fn render(har: &HarRequest, limit: usize) -> Result<Vec<u8>, BoxError> {
    let request = request_from_har(har)?;
    if request.body().len() > limit {
        return Err(BoxError::from_static_str(
            "payload exceeds the inline export limit",
        ));
    }
    let mut encoder = Encoder::new(Vec::new());
    encoder.write_request(&request, request.body())?;
    Ok(encoder.into_inner())
}
