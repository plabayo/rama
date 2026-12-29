//! Literal mount selection for small, dynamically supplied route tables.
//! Use [super::Router] for compiled patterns and captures.

use crate::matcher::PathCase;
use rama_net::uri::{PathMatchOptions, PathRef};

/// A literal path or a path and all its descendants.
#[derive(Clone, Copy, Debug)]
pub enum Mount<'a> {
    Exact(&'a str),
    Tree(&'a str),
}

/// Select the longest matching absolute mount on a segment boundary.
/// Compare paths in the same representation. This never decodes escapes,
/// resolves dot segments or treats braces as pattern syntax. Validate and
/// normalize both inputs before dispatch. Exact beats tree on a tie, then
/// declaration order wins.
pub fn select<'a, T>(
    path: &str,
    case: PathCase,
    routes: impl IntoIterator<Item = (Mount<'a>, T)>,
) -> Option<T> {
    use std::cmp::Reverse;
    if !path.starts_with('/') {
        return None;
    }
    let opts = PathMatchOptions {
        ignore_ascii_case: case == PathCase::AsciiInsensitive,
        partial: false,
        percent_decode: false,
    };
    let request = PathRef::from_raw_str(path);
    routes
        .into_iter()
        .enumerate()
        .filter_map(|(pos, (mount, target))| {
            let (prefix, exact) = match mount {
                Mount::Exact(name) => (name, true),
                Mount::Tree(name) => (name, false),
            };
            if !prefix.starts_with('/') || prefix.starts_with("//") {
                return None;
            }
            let matched = if exact {
                match case {
                    PathCase::Sensitive => prefix == path,
                    PathCase::AsciiInsensitive => prefix.eq_ignore_ascii_case(path),
                }
            } else {
                request.has_prefix_with_opts(prefix, opts)
            };
            matched.then_some((
                (prefix.trim_end_matches('/').len(), exact, Reverse(pos)),
                target,
            ))
        })
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, value)| value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Mount::{Exact, Tree};
    use PathCase::{AsciiInsensitive, Sensitive};

    #[test]
    fn mounts_are_literal_and_boundary_aware() {
        let routes = [
            (Tree("/"), 0),
            (Tree("/docs/"), 1),
            (Exact("/docs"), 2),
            (Tree("/docs/{id}"), 3),
        ];
        for (path, expected) in [
            ("/", 0),
            ("/docs", 2),
            ("/docs/", 1),
            ("/docs/{id}/a", 3),
            ("/docs/abc", 1),
            ("/docs-old", 0),
            ("/docs%2Fsecret", 0),
            ("/DOCS", 0),
        ] {
            assert_eq!(select(path, Sensitive, routes), Some(expected));
        }
        assert_eq!(select("/DOCS", AsciiInsensitive, routes), Some(2));
        assert_eq!(select("docs", Sensitive, routes), None);
        assert_eq!(select("/a", Sensitive, [(Tree(""), 1)]), None);
    }
}
