//! HTML directory-listing renderer. Compiled in only via the `html`
//! feature; declared from [`super`] as a path-mod so the file name
//! parallels its sibling `open_file.rs` rather than living under
//! `open_file/html.rs`.
//!
//! Every untrusted value (file names, breadcrumb labels, the current
//! path) is routed through the `html!` macro family, which auto-escapes
//! via [`crate::protocols::html::IntoHtml::escape_and_write`]. Per-row `href`
//! values are constructed via [`rama_net::uri::Uri::path_mut`] so unsafe
//! bytes inside filenames are percent-encoded by the URI builder rather
//! than spliced into the attribute raw.

use crate::protocols::html::{
    IntoHtml as _, a, body, div, h1, head, hr, html, meta, table, tbody, td, th, thead, title, tr,
};
use crate::service::fs::serve_dir::{HiddenPathFilter, open_file::OpenFileOutput};
use jiff::{Timestamp, tz::TimeZone};
use rama_net::uri::Uri;
use rama_utils::include_dir;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt as _;
use std::{fmt, path::Path, time::SystemTime};

/// Render a filesystem directory under
/// [`DirectoryServeMode::HtmlFileList`](crate::service::fs::serve_dir::DirectoryServeMode::HtmlFileList)
/// into an [`OpenFileOutput::Html`] response body; hidden entries are omitted.
///
/// Blocking: called from the blocking task that resolves the request.
pub(super) fn list_filesystem_dir(
    path_to_file: &Path,
    uri: &Uri,
    hidden: &HiddenPathFilter,
) -> std::io::Result<OpenFileOutput> {
    let mut entries = vec![];
    for entry in std::fs::read_dir(path_to_file)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if hidden.hides_name(&file_name) {
            continue;
        }
        let file_name_str = file_name.to_string_lossy().to_string();

        let metadata = entry.metadata()?;
        #[cfg(windows)]
        if hidden.hides_attributes(&file_name, metadata.file_attributes()) {
            continue;
        }
        let is_dir = metadata.is_dir();
        let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let size = if is_dir { 0 } else { metadata.len() };

        entries.push(DirEntry::new(file_name_str, is_dir, modified, size));
    }
    Ok(OpenFileOutput::Html(generate_directory_html(entries, uri)))
}

/// Render an embedded directory like [`list_filesystem_dir`].
pub(super) fn list_embedded_dir(
    base: &include_dir::Dir<'_>,
    path_to_file: &Path,
    uri: &Uri,
    hidden: &HiddenPathFilter,
) -> OpenFileOutput {
    // the empty path is the embedded root itself, which is not one of its entries
    let dir = if path_to_file.as_os_str().is_empty() {
        base
    } else {
        match base.get_dir(path_to_file) {
            Some(dir) => dir,
            None => return OpenFileOutput::FileNotFound,
        }
    };

    let mut entries = vec![];
    for entry in dir.entries() {
        let file_name = entry.path().file_name();
        if file_name.is_some_and(|name| hidden.hides_name(name)) {
            continue;
        }
        let file_name_str = file_name
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();

        match entry {
            include_dir::DirEntry::Dir(_) => {
                let modified = SystemTime::UNIX_EPOCH;
                entries.push(DirEntry::new(file_name_str, true, modified, 0));
            }
            include_dir::DirEntry::File(file) => {
                let modified = file
                    .metadata()
                    .map(|m| m.modified())
                    .unwrap_or(SystemTime::UNIX_EPOCH);

                entries.push(DirEntry::new(
                    file_name_str,
                    false,
                    modified,
                    file.contents().len() as u64,
                ));
            }
        }
    }
    OpenFileOutput::Html(generate_directory_html(entries, uri))
}

/// Human-readable file size representation.
enum HumanSize {
    None,
    Bytes(u64),
    KiloBytes(f64),
    MegaBytes(f64),
    GigaBytes(f64),
    TeraBytes(f64),
}

impl fmt::Display for HumanSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "--"),
            Self::Bytes(n) => write!(f, "{n}B"),
            Self::KiloBytes(d) => write!(f, "{d:.1}KB"),
            Self::MegaBytes(d) => write!(f, "{d:.1}MB"),
            Self::GigaBytes(d) => write!(f, "{d:.1}GB"),
            Self::TeraBytes(d) => write!(f, "{d:.1}TB"),
        }
    }
}

/// Format file size in human-readable units (B, KB, MB, GB, TB).
fn format_size(bytes: u64) -> HumanSize {
    const MAX_UNITS: usize = 5;

    let mut size = bytes as f64;
    let mut unit = 0;

    while size >= 1024.0 && unit < MAX_UNITS - 1 {
        size /= 1024.0;
        unit += 1;
    }
    match unit {
        0 => HumanSize::Bytes(size as u64),
        1 => HumanSize::KiloBytes(size),
        2 => HumanSize::MegaBytes(size),
        3 => HumanSize::GigaBytes(size),
        _ => HumanSize::TeraBytes(size),
    }
}

/// Get an appropriate emoji icon for a file based on its MIME type.
fn emoji_for_mime(mime: Option<&crate::mime::Mime>, is_dir: bool) -> &'static str {
    if is_dir {
        return "📁";
    }

    match mime.map(|m| (m.type_().as_str(), m.subtype().as_str())) {
        Some(("text", "css")) => "🎨",
        Some(("image", _)) => "🖼️",
        Some(("audio", _)) => "🎵",
        Some(("video", _)) => "🎬",
        Some(("application", "pdf")) => "📕",
        Some(("application", "zip" | "x-tar")) => "🗜️",
        Some(("application", "json" | "xml")) => "🔧",
        Some(("application", "msword")) => "📃",
        Some(("application", "vnd.ms-excel")) => "📊",
        Some(("application", "javascript")) => "🧩",
        _ => "📄",
    }
}

/// Represents a directory entry for HTML file listing.
struct DirEntry {
    name: String,
    is_dir: bool,
    modified: SystemTime,
    size: u64,
}

impl DirEntry {
    fn new(name: String, is_dir: bool, modified: SystemTime, size: u64) -> Self {
        Self {
            name,
            is_dir,
            modified,
            size,
        }
    }
}

/// Generate HTML page for directory listing with file details and navigation.
fn generate_directory_html(entries: Vec<DirEntry>, uri: &Uri) -> String {
    let canonical_uri = uri.clone().canonicalize();
    let mut base_link = Uri::default().with_path(canonical_uri.path_ref_or_root());
    base_link.path_mut().ensure_single_leading_slash();
    let uri_path = base_link.path_ref_or_root();
    let title_text = format!("Directory listing for .{uri_path}");

    let rows: Vec<_> = entries
        .into_iter()
        .map(|entry| {
            let modified = format_system_time_utc(entry.modified);
            let mime = (!entry.is_dir)
                .then(|| crate::mime::guess::from_path(entry.name.as_str()).first())
                .flatten();
            let emoji = emoji_for_mime(mime.as_ref(), entry.is_dir);
            let size = if entry.is_dir {
                HumanSize::None
            } else {
                format_size(entry.size)
            }
            .to_string();

            let href = base_link
                .clone()
                .with_additional_path_segment(entry.name.as_str())
                .to_string();

            tr!(
                td!(emoji, " ", a!(href = href, entry.name)),
                td!(modified),
                td!(size),
            )
        })
        .collect();

    let mut current = Uri::default();
    let crumb_links: Vec<_> = uri_path
        .segments()
        .filter(|part| !part.is_empty())
        .map(|part| {
            current.path_mut().push_segment(part);
            (" » ", a!(href = current.to_string(), part.to_string()))
        })
        .collect();

    html!(
        head!(meta!(charset = "utf-8"), title!(&title_text)),
        body!(
            h1!(&title_text),
            div!(a!(href = "/", "/"), crumb_links),
            hr!(),
            table!(
                style = "width:100%; border-collapse:collapse;",
                thead!(tr!(
                    th!(align = "left", "Name"),
                    th!(align = "left", "Last Modified"),
                    th!(align = "left", "Size"),
                )),
                tbody!(rows),
            ),
            hr!(),
        ),
    )
    .into_string()
}

// UTC needs no time zone database and reads the same in every build.
fn format_system_time_utc(system_time: SystemTime) -> String {
    Timestamp::try_from(system_time)
        .map(|ts| {
            ts.to_zoned_datetime(TimeZone::UTC)
                .strftime("%Y-%m-%d %H:%M:%S %:z")
                .to_string()
        })
        .unwrap_or_else(|_| "-".to_owned())
}

#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;
    use crate::mime::Mime;

    #[test]
    fn listing_times_render_in_utc() {
        let modified = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(90 * 60);
        assert_eq!(
            format_system_time_utc(modified),
            "1970-01-01 01:30:00 +00:00"
        );
    }

    #[test]
    fn test_emoji_for_mime() {
        struct Case {
            mime: Option<Mime>,
            is_dir: bool,
            expected: &'static str,
        }

        let cases = [
            Case {
                mime: None,
                is_dir: true,
                expected: "📁",
            },
            Case {
                mime: Some(Mime::from_str("text/plain").unwrap()),
                is_dir: false,
                expected: "📄",
            },
            Case {
                mime: Some(Mime::from_str("image/png").unwrap()),
                is_dir: false,
                expected: "🖼️",
            },
            Case {
                mime: Some(Mime::from_str("audio/mpeg").unwrap()),
                is_dir: false,
                expected: "🎵",
            },
            Case {
                mime: Some(Mime::from_str("application/pdf").unwrap()),
                is_dir: false,
                expected: "📕",
            },
            Case {
                mime: Some(Mime::from_str("application/zip").unwrap()),
                is_dir: false,
                expected: "🗜️",
            },
            Case {
                mime: Some(Mime::from_str("application/json").unwrap()),
                is_dir: false,
                expected: "🔧",
            },
            Case {
                mime: Some(Mime::from_str("application/octet-stream").unwrap()),
                is_dir: false,
                expected: "📄",
            },
        ];

        for case in cases {
            let actual = emoji_for_mime(case.mime.as_ref(), case.is_dir);
            assert_eq!(actual, case.expected, "Failed on case: {:?}", case.mime);
        }
    }

    #[test]
    fn test_format_size() {
        struct Case {
            input: u64,
            expected: &'static str,
        }

        let cases = [
            Case {
                input: 0,
                expected: "0B",
            },
            Case {
                input: 512,
                expected: "512B",
            },
            Case {
                input: 1023,
                expected: "1023B",
            },
            Case {
                input: 1024,
                expected: "1.0KB",
            },
            Case {
                input: 1048576,
                expected: "1.0MB",
            },
            Case {
                input: 1073741824,
                expected: "1.0GB",
            },
            Case {
                input: 1099511627776,
                expected: "1.0TB",
            },
        ];

        for case in cases {
            let actual = format_size(case.input).to_string();
            assert_eq!(actual, case.expected, "Failed on input: {}", case.input);
        }
    }

    #[test]
    fn listing_of_double_slash_path_links_stay_paths() {
        for target in ["//a:b/..", "//sub", "//sub/"] {
            let entries = vec![DirEntry::new(
                "x.txt".to_owned(),
                false,
                SystemTime::UNIX_EPOCH,
                0,
            )];
            let uri = Uri::parse(target).unwrap();
            let payload = generate_directory_html(entries, &uri);
            assert!(!payload.contains(r#"href="//"#), "{target}: {payload}");
        }
    }

    #[test]
    fn listing_links_keep_encoded_segments_and_drop_the_query() {
        let uri = Uri::parse("https://example.com///a%2Fb//c%20d/?q=1#frag").unwrap();
        let entries = vec![DirEntry::new(
            "x%y".into(),
            false,
            SystemTime::UNIX_EPOCH,
            0,
        )];
        let page = generate_directory_html(entries, &uri);
        for href in ["/a%2Fb", "/a%2Fb/c%20d", "/a%2Fb//c%20d/x%25y"] {
            assert!(page.contains(&format!(r#"href="{href}""#)), "{page}");
        }
        assert!(!page.contains("example.com") && !page.contains("?q="));
    }

    /// Regression test for [GHSA-cwv4-h3j5-w3cf]: filenames containing
    /// HTML metacharacters must be HTML-escaped (and URI-unsafe bytes
    /// percent-encoded) before being spliced into the directory listing
    /// page. Driven straight against `generate_directory_html` rather
    /// than through a real `tempdir`, because every dangerous filename
    /// shape here (`<`, `>`, `"`) is unrepresentable on NTFS — the
    /// filesystem-driven version panics on Windows runners.
    ///
    /// [GHSA-cwv4-h3j5-w3cf]: https://github.com/plabayo/rama/security/advisories/GHSA-cwv4-h3j5-w3cf
    #[test]
    fn test_escape_xss_in_listing() {
        let entries = [
            "\"><img src=x onerror=alert(1)>.txt",
            "<script src=x>alert.txt",
            "a&b.txt",
            "quote\"test.txt",
            "single'test.txt",
        ]
        .into_iter()
        .map(|name| DirEntry::new(name.to_owned(), false, SystemTime::UNIX_EPOCH, 0))
        .collect();

        let uri: Uri = "/".parse().expect("static `/` is a valid uri");
        let payload = generate_directory_html(entries, &uri);

        // No raw HTML/JS injection survives — the dangerous shape is the
        // unescaped `<…>` tag, so it's enough to confirm those bytes
        // never reach the parser.
        assert!(
            !payload.contains("<script src=x>"),
            "raw <script> tag present in body: {payload}",
        );
        assert!(
            !payload.contains("<img src=x"),
            "raw <img> tag present in body: {payload}",
        );

        // Escaped forms are emitted instead — link *text* goes through
        // the `html!` macro's `IntoHtml::escape_and_write`.
        assert!(payload.contains("&lt;script src=x&gt;alert"));
        assert!(payload.contains("&lt;img src=x"));
        assert!(payload.contains("a&amp;b.txt"));
        assert!(payload.contains("&quot;test.txt"));
        assert!(payload.contains("&#x27;test.txt"));

        // Per-row href values are built through
        // `rama_net::uri::Uri::path_mut`, which percent-encodes the
        // URI-unsafe bytes (`"`, `<`, `>`, space, …) and leaves
        // URI-safe ones (`&`, `'`) alone — the latter then pass through
        // the html attribute writer, which HTML-escapes them. Both
        // properties together rule out a future regression that spliced
        // `entry.name` raw into the href again.
        assert!(payload.contains(r#"href="/quote%22test.txt""#));
        assert!(payload.contains(r#"href="/%22%3E%3Cimg%20src=x%20onerror=alert(1)%3E.txt""#));
        assert!(payload.contains(r#"href="/%3Cscript%20src=x%3Ealert.txt""#));
        assert!(payload.contains(r#"href="/a&amp;b.txt""#));
        assert!(payload.contains(r#"href="/single&#x27;test.txt""#));
    }
}
