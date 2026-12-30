use rama_core::error::BoxError;
use std::fmt;

// Roto renders reports into a writer. Bound the text retained after
// compilation and stop rendering further diagnostics once full.
const LIMIT: usize = rama_utils::octets::kib(16);

#[derive(Default)]
struct ReportText(String);

impl fmt::Write for ReportText {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let room = LIMIT - self.0.len();
        if text.len() > room {
            self.0.push_str(&text[..text.floor_char_boundary(room)]);
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

pub(crate) fn report(error: roto::RotoReport) -> BoxError {
    let mut rendered = ReportText::default();
    if error.write(&mut rendered, false).is_err() {
        rendered.0.push('…');
    }
    let location = primary_location(error, &rendered.0);
    CompileError {
        message: rendered.0.into_boxed_str(),
        location,
    }
    .into()
}

/// A Roto compiler report. Display includes the original diagnostic and
/// potentially sensitive source snippets. Do not send it to untrusted clients.
#[derive(Debug)]
pub struct CompileError {
    message: Box<str>,
    location: Option<SourceLocation>,
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(&self.message)
    }
}

impl std::error::Error for CompileError {}

/// Best-effort editor hint. Line and Unicode scalar column are one-based.
/// A declaration name is included only inside a recognized function body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceLocation {
    file: Box<str>,
    line: usize,
    column: usize,
    declaration: Option<Box<str>>,
}

impl CompileError {
    /// May be absent if the compiler cannot identify a source span.
    #[must_use]
    pub fn location(&self) -> Option<&SourceLocation> {
        self.location.as_ref()
    }
}

impl SourceLocation {
    #[must_use]
    pub fn file(&self) -> &str {
        &self.file
    }

    #[must_use]
    pub fn line(&self) -> usize {
        self.line
    }

    #[must_use]
    pub fn column(&self) -> usize {
        self.column
    }

    #[must_use]
    pub fn declaration(&self) -> Option<&str> {
        self.declaration.as_deref()
    }
}

// Roto 0.14 keeps its primary span private. Isolate the Ariadne display
// adapter here. Check the source name and position against the compiler's
// original input and gracefully omit the hint on unknown output formats.
fn primary_location(report: roto::RotoReport, message: &str) -> Option<SourceLocation> {
    let line_ref = message
        .lines()
        .nth(1)?
        .trim()
        .strip_prefix("╭─[ ")?
        .strip_suffix(" ]")?;
    let (prefix, column) = line_ref.rsplit_once(':')?;
    let (name, line) = prefix.rsplit_once(':')?;
    let file = report.files.into_iter().find(|f| {
        if f.location_offset == 0 {
            f.name == name
        } else {
            name.rsplit_once('@').is_some_and(|(path, offset)| {
                path == f.name && offset.parse().ok() == Some(f.location_offset)
            })
        }
    })?;
    let line = line.parse::<usize>().ok()?;
    let column = column.parse::<usize>().ok()?;
    let line_idx = line.checked_sub(file.location_offset)?.checked_sub(1)?;
    let row = file.contents.split('\n').nth(line_idx)?;
    let col = column.checked_sub(1)?;
    let end = row
        .char_indices()
        .map(|(i, _)| i)
        .chain([row.len()])
        .nth(col)?;
    let offset = file.contents.substr_range(row)?.start.checked_add(end)?;
    let declaration = enclosing_declaration(file.contents.get(..offset)?);
    Some(SourceLocation {
        file: file.name.into_boxed_str(),
        line,
        column,
        declaration,
    })
}

fn enclosing_declaration(prefix: &str) -> Option<Box<str>> {
    let mut name = None;
    let mut depth = 0usize;
    let mut iter = crate::editor::Tokens::new(prefix);
    while let Some(token) = iter.next() {
        match token {
            "fn" | "filter" | "filtermap" if depth == 0 => name = iter.next(),
            "{" => depth = depth.saturating_add(1),
            "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    name = None;
                }
            }
            _ => {}
        }
    }
    if depth == 0 {
        return None;
    }
    name.filter(|s| !s.is_empty() && s.chars().all(|c| c.is_alphanumeric() || c == '_'))
        .map(Box::from)
}

#[test]
fn ignores_braces_in_strings_and_comments() {
    let source = "fn first() {} // fn ignored() {\nfn next() { \"}\"; ";
    assert_eq!(enclosing_declaration(source).as_deref(), Some("next"));
    assert_eq!(enclosing_declaration("fn first() {}"), None);
    assert_eq!(enclosing_declaration("}"), None);
}

#[test]
fn compiler_report_is_bounded_even_for_large_source_lines() {
    let source = format!("fn main() {{ missing(); }} // {}", "é".repeat(LIMIT));
    let error = crate::Library::default()
        .compile_str("large.roto", source)
        .err()
        .unwrap();
    let report = error.downcast_ref::<CompileError>().unwrap();
    assert!(report.message.len() <= LIMIT + '…'.len_utf8());
    assert!(report.message.ends_with('…'));
    assert_eq!(report.location().unwrap().declaration(), Some("main"));
}

#[test]
fn truncation_preserves_unicode() {
    let mut text = ReportText::default();
    assert!(fmt::Write::write_str(&mut text, &"€".repeat(LIMIT)).is_err());
    assert_eq!(text.0.len(), LIMIT - LIMIT % 3);
}
