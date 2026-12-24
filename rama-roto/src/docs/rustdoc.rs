//! Index the generated public facade, including inlined re-exports.
//! Keep filesystem access out of registration and request handling.

use super::{Reference, facade, rust_item};
use rama_core::error::{BoxError, BoxErrorExt as _};
use std::{fs, path::Path};

struct Page<'a> {
    path: String,
    kind: &'a str,
    file: &'a str,
}

fn pages(html: &str) -> Vec<Page<'_>> {
    html.split("href=\"")
        .skip(1)
        .filter_map(|s| {
            let file = s.split_once('"')?.0;
            let (module, leaf) = file.rsplit_once('/').unwrap_or(("", file));
            let (kind, name) = leaf.strip_suffix(".html")?.split_once('.')?;
            if !matches!(kind, "enum" | "trait" | "struct")
                || !module
                    .split('/')
                    .chain([name])
                    .all(|s| s.chars().all(|c| c.is_alphanumeric() || c == '_'))
            {
                return None;
            }
            let path = if module.is_empty() {
                format!("rama::{name}")
            } else {
                format!("rama::{}::{name}", module.replace('/', "::"))
            };
            Some(Page { path, kind, file })
        })
        .collect()
}

fn lookup<'a>(pages: &'a [Page<'a>], symbol: &str) -> Option<&'a Page<'a>> {
    if let Some(exact) = pages.iter().find(|p| p.path == symbol) {
        return Some(exact);
    }
    // A public re-export can omit one or more private parent modules.
    // Never pick the first match when two exports could describe the type.
    let (parent, name) = symbol.rsplit_once("::")?;
    let mut matches = pages.iter().filter(|p| {
        p.path.rsplit_once("::").is_some_and(|(module, leaf)| {
            leaf == name
                && parent
                    .strip_prefix(module)
                    .is_some_and(|rest| rest.starts_with("::"))
        })
    });
    let candidate = matches.next()?;
    matches.next().is_none().then_some(candidate)
}

fn inherent_methods(html: &str) -> &str {
    let Some((_, methods)) = html.split_once(r#"id="implementations""#) else {
        return "";
    };
    methods
        .split_once(r#"id="trait-implementations""#)
        .map_or(methods, |(section, _)| section)
}

impl Reference {
    pub(crate) fn resolve_rustdoc(&mut self, root: &Path) -> Result<(), BoxError> {
        let root = root.join("rama");
        let index = fs::read_to_string(root.join("all.html"))?;
        let pages = pages(&index);
        if pages.is_empty() {
            return Err(BoxError::from_static_str("empty Rama rustdoc index"));
        }
        for (&namespace, &ty) in &self.native_types {
            let Some((_, _, _, link)) = self
                .entries
                .iter()
                .find(|(ns, sig, ..)| ns == namespace && sig == ns)
            else {
                continue;
            };
            let inferred = facade(ty);
            let symbol = link.as_deref().map(|s| rust_item(s).1).unwrap_or(&inferred);
            let Some(page) = lookup(&pages, symbol) else {
                if symbol == inferred {
                    for (ns, _, _, rust) in &mut self.entries {
                        if ns == namespace
                            && rust.as_deref().is_some_and(|s| {
                                s == inferred
                                    || s.strip_prefix(&inferred)
                                        .is_some_and(|rest| rest.starts_with("::"))
                            })
                        {
                            *rust = None;
                        }
                    }
                }
                continue;
            };
            let html = fs::read_to_string(root.join(page.file))?;
            let public = match page.kind {
                "struct" => page.path.clone(),
                kind => format!("{kind}@{}", page.path),
            };
            let original = link.clone();
            for (_, signature, _, rust) in
                self.entries.iter_mut().filter(|(ns, ..)| ns == namespace)
            {
                if signature == namespace {
                    *rust = Some(public.clone());
                } else if let Some((name, _)) = signature.split_once('(') {
                    if rust.is_some()
                        && *rust != original.as_ref().map(|path| format!("{path}::{name}"))
                    {
                        continue;
                    }
                    *rust = inherent_methods(&html)
                        .contains(&format!("id=\"method.{name}\""))
                        .then(|| format!("{public}::{name}"));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_trait_method_is_not_a_native_binding() {
        let html = r#"<h2 id="implementations"><section id="method.host"><h2 id="trait-implementations"><section id="method.clone">"#;
        assert!(inherent_methods(html).contains("method.host"));
        assert!(!inherent_methods(html).contains("method.clone"));
        assert!(inherent_methods(r#"<section id="method.from">"#).is_empty());
    }

    #[test]
    fn only_unambiguous_public_reexports() {
        let pages = pages(
            r#"<a href="net/enum.Host.html"><a href="net/uri/struct.Path.html"><a href="net/struct.Path.html"><a href="../struct.Private.html">"#,
        );
        assert_eq!(pages.len(), 3);
        assert_eq!(
            lookup(&pages, "rama::net::address::Host").map(|p| p.kind),
            Some("enum")
        );
        assert!(lookup(&pages, "rama::net::uri::private::Path").is_none());
        assert!(lookup(&pages, "rama::net::uri::Path").is_some());
        assert!(lookup(&pages, "rama::http::Host").is_none());
    }
}
