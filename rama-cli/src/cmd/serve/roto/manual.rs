//! A section 7 reference generated from the same registered bindings as plain text.

use super::examples::EXAMPLES;

fn line(out: &mut String, text: &str) {
    // Every line of user-visible text starts with a zero-width escape so
    // neither a leading dot nor a leading quote can introduce a roff request.
    out.push_str(r"\&");
    // Prefer a line break at a path boundary over splitting an identifier
    // or printing a hyphen in a long Rustdoc URL.
    let link = text.contains("https://") || text.contains("::");
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str(r"\e"),
            '-' => out.push_str(r"\-"),
            '/' | '#' | ':' if link => {
                out.push(ch);
                out.push_str(r"\:");
            }
            _ => out.push(ch),
        }
    }
    out.push('\n');
}

fn paragraph(out: &mut String, text: &str) {
    // Split long help at word boundaries. Roff handles the final wrapping.
    let mut buffer = String::new();
    for word in text.split_whitespace() {
        if !buffer.is_empty() && buffer.len() + word.len() > 70 {
            line(out, &buffer);
            buffer.clear();
        }
        if !buffer.is_empty() {
            buffer.push(' ');
        }
        buffer.extend(word.chars().filter(|&ch| ch != '`'));
    }
    if !buffer.is_empty() {
        line(out, &buffer);
    }
}

fn example(out: &mut String, name: &str, summary: &str, source: &str) {
    // Names come from the built-in catalog.
    out.push_str(&format!(".SS {name}.roto\n"));
    paragraph(out, summary);
    out.push_str(".PP\n.nf\n");
    for text in source.lines() {
        line(out, text);
    }
    out.push_str(".fi\n");
}

pub(super) fn render(topic: Option<&str>, reference: &str) -> String {
    let date = std::env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|value| value.parse().ok())
        .and_then(|seconds| jiff::Timestamp::from_second(seconds).ok())
        .unwrap_or_else(jiff::Timestamp::now)
        .strftime("%F");
    let mut out = format!(
        ".TH RAMA-ROTO 7 \"{date}\" \"Rama {}\" \"Rama Manual\"\n",
        env!("CARGO_PKG_VERSION")
    );
    out.push_str(concat!(
        ".na\n.nh\n",
        ".SH NAME\nrama\\-roto \\- scripting reference for Rama services\n",
        ".SH SYNOPSIS\n.nf\nrama roto docs [topic] [\\-\\-html | \\-\\-man]\nrama roto docs \\-\\-json | \\-\\-snippets\nrama roto check file.roto\n",
        "rama serve \\-f file.roto\n.fi\n",
        ".SH DESCRIPTION\nCompose services in a trusted Roto script.\n",
        "Checking a script executes its startup code without binding listeners.\n"
    ));

    if topic.is_none() {
        out.push_str(concat!(
            ".SH NAVIGATION\n",
            "The reference and all examples are in this page. In less, type\n",
            ".B /gateway.roto\n",
            "or a slash followed by a function or type name, then press Enter.\n",
            "Use n and N for the next and previous matches, g for the top and q to quit.\n",
            ".SH EXAMPLES\n"
        ));
        for entry in EXAMPLES {
            example(&mut out, entry.name, entry.summary, entry.source);
        }
    }

    if let Some(name) = topic.and_then(|t| t.strip_prefix("examples."))
        && name.ends_with(".middleware")
    {
        out.push_str(".SH MIDDLEWARE\n");
        example(
            &mut out,
            name,
            "Load these hooks in an existing HTTP service.",
            reference,
        );
    } else if let Some(entry) = topic
        .and_then(|t| t.strip_prefix("examples."))
        .and_then(|name| EXAMPLES.iter().find(|e| e.name == name))
    {
        out.push_str(".SH EXAMPLE\n");
        example(&mut out, entry.name, entry.summary, reference);
        out.push_str(".SH RUN\n");
        line(&mut out, &format!("rama serve -f {}.roto", entry.name));
    } else {
        out.push_str(if topic == Some("examples") {
            ".SH EXAMPLES\n"
        } else {
            ".SH REFERENCE\n"
        });
        let mut first = true;
        for text in reference.lines().filter(|line| !line.trim().is_empty()) {
            if text.starts_with(' ') {
                out.push_str(".br\n");
                paragraph(&mut out, text);
            } else {
                if !first {
                    out.push_str(".PP\n");
                }
                first = false;
                out.push_str(".B\n");
                line(&mut out, text);
            }
        }
    }

    out.push_str(".SH SEE ALSO\nhttps://ramaproxy.org/docs/roto/\n");
    out
}
