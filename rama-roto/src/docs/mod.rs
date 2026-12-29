mod rustdoc;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use rama_core::error::{BoxError, BoxErrorExt as _};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

/// API reference for the bindings actually registered by this host.
#[derive(Default)]
pub struct Reference {
    pub(crate) native_types: BTreeMap<&'static str, &'static str>,
    entries: Vec<(String, String, String, Option<String>)>,
    modules: BTreeMap<String, String>,
    functions: BTreeMap<String, BTreeSet<String>>,
}

/// A registered symbol, borrowed from the host reference.
pub struct Binding<'a> {
    pub namespace: &'a str,
    pub signature: &'a str,
    pub description: &'a str,
    pub rust: Option<&'a str>,
}

impl Binding<'_> {
    /// Link to the corresponding native API, when the binding supplies one.
    pub fn rustdoc_url(&self) -> Option<String> {
        self.rust.map(rustdoc)
    }
}

/// A description with an optional native Rust API path. Use a string for
/// plain help or a pair of (help, fully qualified Rama symbol).
/// Structs and free functions are inferred. Use rustdoc's `enum@` or
/// `trait@` prefix to identify other native types.
#[derive(Clone, Copy)]
pub struct Documentation<'a>(pub(crate) &'a str, pub(crate) Option<&'a str>);

impl<'a> From<&'a str> for Documentation<'a> {
    fn from(doc: &'a str) -> Self {
        Self(doc, None)
    }
}

impl<'a> From<(&'a str, &'a str)> for Documentation<'a> {
    fn from((doc, symbol): (&'a str, &'a str)) -> Self {
        Self(doc, Some(symbol))
    }
}

fn rust_item(symbol: &str) -> (&str, &str) {
    match symbol.split_once('@') {
        Some((kind @ ("enum" | "trait" | "struct"), path)) => (kind, path),
        _ => ("struct", symbol),
    }
}

// Rust reports defining crate names. Public documentation uses the Rama facade.
// Private modules and renamed re-exports still need an explicit public path.
fn facade(symbol: &str) -> String {
    let (kind, path) = symbol.split_once('@').map_or(("", symbol), |(_, path)| {
        (&symbol[..symbol.len() - path.len()], path)
    });
    let Some((krate, tail)) = path.split_once("::") else {
        return symbol.into();
    };
    match krate {
        "rama_core" => format!("{kind}rama::{tail}"),
        "rama_http_types" => format!("{kind}rama::http::{tail}"),
        "rama_tls_acme" => format!("{kind}rama::tls::acme::{tail}"),
        "rama_fastcgi" => format!("{kind}rama::gateway::fastcgi::{tail}"),
        "rama_haproxy" => format!("{kind}rama::proxy::haproxy::{tail}"),
        _ => match krate.strip_prefix("rama_") {
            Some(module) => format!("{kind}rama::{module}::{tail}"),
            None => symbol.into(),
        },
    }
}

fn rustdoc(symbol: &str) -> String {
    let (kind, symbol) = rust_item(symbol);
    let mut path = String::from("https://ramaproxy.org/docs/");
    let mut parts = symbol.split("::").peekable();
    while let Some(part) = parts.next() {
        if part.starts_with(char::is_uppercase) {
            path.push_str(&format!("{kind}.{part}.html"));
            if let Some(method) = parts.next() {
                path.push_str(&format!("#method.{method}"))
            }
            break;
        }
        if parts.peek().is_none() {
            path.push_str(&format!("fn.{part}.html"))
        } else {
            path.push_str(part);
            path.push('/')
        }
    }
    path
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A runnable program and the bindings it illustrates.
pub struct Example<'a> {
    pub name: &'a str,
    pub category: &'a str,
    pub title: &'a str,
    pub summary: &'a str,
    /// In an HTTP middleware example, put the hooks before a
    /// `// Standalone service` line to offer a separate hook download.
    pub source: &'a str,
    pub bindings: &'a [&'a str],
}

// Only link type tokens present in this particular export. This also handles
// nested signatures such as List[HttpLayer] and Optional[Uri].
fn linked_types(text: &str, role: &str, types: &BTreeSet<&str>) -> String {
    let mut out = String::new();

    for part in text.split_inclusive(|c: char| !c.is_alphanumeric() && c != '_') {
        let word = part.trim_end_matches(|c: char| !c.is_alphanumeric() && c != '_');
        if types.contains(word) {
            let name = escape(word);
            out.push_str(&format!(r##"<a class="{role}" href="#{name}">{name}</a>"##));
        } else {
            out.push_str(&escape(word));
        }
        out.push_str(&escape(&part[word.len()..]));
    }

    out
}

fn article(sig: &str, types: &BTreeSet<&str>) -> String {
    let Some((name, args)) = sig.split_once('(') else {
        return format!(
            r#"<article class="description"><code>{}</code>"#,
            escape(sig)
        );
    };

    let name = escape(name);
    let (params, result) = args.split_once(" -> ").unwrap_or((args, ""));
    let mut html = format!(
        r##"<article id="{name}"><code><a class="call" href="#{name}">{name}</a>({}"##,
        linked_types(params, "argument", types)
    );

    if !result.is_empty() {
        html.push_str(" <span>-&gt;</span> ");
        html.push_str(&linked_types(result, "result", types));
    }

    html.push_str("</code>");
    html
}

// Help strings come from Rust doc comments and Clap. Only interpret code spans.
// Escape both the surrounding text and the code, including user-supplied docs.
fn inline(mut text: &str) -> String {
    let mut html = String::new();
    while let Some((before, rest)) = text.split_once('`')
        && let Some((code, after)) = rest.split_once('`')
    {
        html.push_str(&escape(before));
        html.push_str("<code>");
        html.push_str(&escape(code));
        html.push_str("</code>");
        text = after;
    }
    html.push_str(&escape(text));
    html
}

// Keep the hook file an exact prefix of the tested program, including
// constants. A named boundary survives edits above the standalone section.
fn middleware_source<'a>(example: &Example<'a>) -> Option<&'a str> {
    if !example.bindings.contains(&"http.roto_layer") {
        return None;
    }
    let (source, rest) = example.source.split_once("\n// Standalone service")?;
    if !rest.starts_with('\n') && !rest.starts_with("\r\n") {
        return None;
    }
    Some(source.strip_suffix('\r').unwrap_or(source))
}

fn snippet(name: &str, source: &str) -> Result<String, BoxError> {
    let name = escape(name);
    let mut out = String::new();
    write!(
        out,
        r#"<div class="snippet"><div class="toolbar"><span>{name}.roto</span><div class="actions"><a class="download" download="{name}.roto" href="data:text/plain;charset=utf-8,{}" aria-label="Download {name}.roto">↓ Download</a><button type="button" class="copy">Copy code</button></div></div><pre><code>{}</code></pre></div>"#,
        utf8_percent_encode(source, NON_ALPHANUMERIC),
        escape(source)
    )?;
    Ok(out)
}

fn example_card(
    example: &Example<'_>,
    home: &str,
    detail: bool,
    show_layers: bool,
) -> Result<String, BoxError> {
    let name = escape(example.name);
    let title = escape(example.title);
    let mut out = format!(
        r#"<article class="example" id="examples.{name}"><small>{}</small>"#,
        escape(example.category)
    );
    let url = if home.is_empty() {
        format!("#examples.{name}")
    } else {
        format!("{home}examples/{name}/")
    };
    if detail {
        write!(out, "<h1>{title}</h1>")?;
    } else {
        write!(out, r#"<h3><a href="{url}">{title}</a></h3>"#)?;
    }
    write!(
        out,
        r#"<p>{}</p><div class="links">"#,
        inline(example.summary)
    )?;
    for binding in example.bindings {
        let target = escape(binding);
        write!(out, r#"<a href="{home}#{target}">{target}</a>"#)?;
    }
    out.push_str("</div>");
    if detail || home.is_empty() {
        out.push_str(r#"<div class="program">"#);
        if let Some(source) = middleware_source(example) {
            out.push_str(r#"<h2>Middleware only</h2><p>Your application supplies the listener and endpoint. Load this file once at startup and wrap your service with the <a target="_blank" rel="noopener noreferrer" href="https://ramaproxy.org/docs/rama/http/roto/struct.RotoService.html">RotoService</a> adapter.</p>"#);
            out.push_str(r#"<a class="rust" target="_blank" rel="noopener noreferrer" href="https://ramaproxy.org/docs/rama/http/roto/struct.RotoLayer.html#loading-a-middleware-file"><b>Rust</b> <span>How to load this file and wrap a service</span></a>"#);
            out.push_str(&snippet(&format!("{}.middleware", example.name), source)?);
            out.push_str(r#"<h2>Standalone service</h2><p><code>main</code> starts a listener. <code>.layers([http.roto_layer()])</code> wraps the service. At startup Rama looks for <code>handle_request</code> and <code>handle_response</code>. Define either or both.</p>"#);
            if source.contains("handle_request(") {
                out.push_str(r#"<p><code>handle_request</code> runs first. An <code>accept</code> passes the request to the service. A <code>reject</code> returns immediately and skips the service and response hook.</p>"#);
            }
            if source.contains("handle_response(") {
                out.push_str(r#"<p><code>handle_response</code> receives the service’s reply and returns the response to send to the client.</p>"#);
            }
            if show_layers {
                let layers = if home.is_empty() {
                    "#examples.layers".to_owned()
                } else {
                    format!("{home}examples/layers/")
                };
                write!(
                    out,
                    r#"<p>Chain edits in one hook or <a href="{layers}">stack named pairs</a> in the same file. Each pair needs both names. Inline closures aren’t supported.</p>"#
                )?;
            }
        }
        out.push_str(&snippet(example.name, example.source)?);
        out.push_str("</div>");
    } else {
        write!(
            out,
            r#"<a class="open-example" href="{url}">View code →</a>"#
        )?;
    }
    out.push_str("</article>");
    Ok(out)
}

impl Reference {
    pub(crate) fn push(&mut self, namespace: &str, sig: &str, doc: Documentation<'_>) {
        if let Some((name, _)) = sig.split_once('(') {
            self.functions
                .entry(namespace.into())
                .or_default()
                .insert(name.into());
        }
        self.entries.push((
            namespace.into(),
            sig.into(),
            doc.0.into(),
            doc.1.map(facade),
        ))
    }

    pub(crate) fn module(&mut self, name: &str, description: &str) {
        self.modules.insert(name.into(), description.into());
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.native_types.extend(other.native_types);
        self.modules.extend(other.modules);
        for (ns, functions) in other.functions {
            self.functions.entry(ns).or_default().extend(functions);
        }
        self.entries.extend(other.entries);
    }

    /// Iterate over this host's registered namespaces.
    pub fn modules(&self) -> impl Iterator<Item = (&str, &str)> {
        self.modules
            .iter()
            .map(|(name, doc)| (name.as_str(), doc.as_str()))
    }

    /// Iterate over the bindings without parsing the human-oriented output.
    pub fn bindings(&self) -> impl Iterator<Item = Binding<'_>> {
        self.entries
            .iter()
            .map(|(namespace, signature, description, rust)| Binding {
                namespace,
                signature,
                description,
                rust: rust.as_deref(),
            })
    }

    /// Check whether this build registered a particular function or method.
    pub fn has_function(&self, namespace: &str, name: &str) -> bool {
        self.functions
            .get(namespace)
            .is_some_and(|names| names.contains(name))
    }

    /// Render one module, one type or the entire reference.
    pub fn render(&self, topic: Option<&str>, html: bool) -> Result<String, BoxError> {
        self.render_with_examples(topic, html, &[])
    }

    /// Render a complete host reference with a curated set of tested programs.
    /// The text view of an individual example is the executable source.
    pub fn render_with_examples(
        &self,
        topic: Option<&str>,
        html: bool,
        examples: &[Example<'_>],
    ) -> Result<String, BoxError> {
        self.render_page(topic, html, examples, false)
    }

    /// Render a static site page. The API lives at the root, the catalog at
    /// `examples/`, and each runnable program at `examples/NAME/`.
    pub fn render_site_page(
        &self,
        topic: Option<&str>,
        examples: &[Example<'_>],
    ) -> Result<String, BoxError> {
        self.render_page(topic, true, examples, true)
    }

    fn render_page(
        &self,
        topic: Option<&str>,
        html: bool,
        examples: &[Example<'_>],
        site: bool,
    ) -> Result<String, BoxError> {
        if !html && !examples.is_empty() {
            if topic == Some("examples") {
                let mut index = String::new();

                for example in examples {
                    writeln!(
                        index,
                        "examples.{}  [{}] {}\n  {}",
                        example.name, example.category, example.title, example.summary
                    )?;
                }

                return Ok(index);
            }

            if let Some(id) = topic.and_then(|t| t.strip_prefix("examples."))
                && let Some(example) = examples.iter().find(|e| e.name == id)
            {
                return Ok(example.source.to_owned());
            }
        }

        // A text export is just the hooks. HTML shows both files together.
        let mut topic = topic;
        if !site
            && let Some(parent) = topic.and_then(|id| id.strip_suffix(".middleware"))
            && let Some(name) = parent.strip_prefix("examples.")
            && let Some(example) = examples.iter().find(|e| e.name == name)
            && let Some(source) = middleware_source(example)
        {
            if !html {
                return Ok(source.to_owned());
            }
            topic = Some(parent);
        }
        let show_examples = html && !examples.is_empty();
        let show_layers = examples.iter().any(|example| example.name == "layers");
        let mut found = topic.is_none_or(|t| {
            show_examples
                && (t == "examples"
                    || examples
                        .iter()
                        .any(|e| t.strip_prefix("examples.") == Some(e.name)))
        });
        let mut groups = BTreeMap::new();

        for (ns, sig, doc, symbol) in &self.entries {
            let group = if ns.is_empty() { "global" } else { ns.as_str() };
            let kind = if group.starts_with(char::is_uppercase) {
                "Types"
            } else {
                "Namespaces"
            };
            let sig = if sig == ns || ns.is_empty() {
                sig.clone()
            } else {
                format!("{ns}.{sig}")
            };
            let name = sig.split_once('(').map_or(sig.as_str(), |(name, _)| name);

            let selected = topic.is_none_or(|t| t == group || t == name);
            found |= selected;

            // Keep linked types and examples available when opening a focused HTML export.
            if html || selected {
                groups
                    .entry((kind, group))
                    .or_insert_with(Vec::new)
                    .push((sig, doc, symbol));
            }
        }
        if !found || (groups.is_empty() && !show_examples) {
            return Err(BoxError::from_static_str("unknown documentation topic"));
        }
        let types = groups
            .keys()
            .filter_map(|(kind, name)| (*kind == "Types").then_some(*name))
            .collect();
        let mut overview = String::new();
        let mut nav = String::new();
        let mut out = String::new();
        let mut section = "";
        let home = match (site, topic) {
            (false, _) => "",
            (true, None) => "./",
            (true, Some("examples")) => "../",
            (true, Some(_)) => "../../",
        };
        let catalog = if site {
            format!("{home}examples/")
        } else {
            "#examples".into()
        };
        if show_examples {
            write!(nav, r#"<a class="examples" href="{catalog}">Examples</a>"#)?;
        }

        for ((kind, ns), mut items) in groups {
            items.sort_unstable();
            if html {
                if section != kind {
                    write!(nav, "<h3>{kind}</h3>")?;
                    if !section.is_empty() {
                        overview.push_str("</dl>");
                    }
                    write!(overview, "<h2>{kind}</h2><dl>")?;
                    section = kind;
                }
                let name = escape(ns);
                let description = self.modules.get(ns).or_else(|| {
                    items
                        .iter()
                        .find(|(sig, _, _)| sig == ns)
                        .map(|(_, doc, _)| *doc)
                });
                write!(
                    overview,
                    r##"<div><dt><a href="#{name}">{name}</a></dt><dd>{}</dd></div>"##,
                    description.map_or_else(String::new, |doc| inline(doc))
                )?;
                write!(nav, r#"<a href="{home}#{name}">{name}</a>"#)?;
                if site && topic.is_some() {
                    continue;
                }
                write!(
                    out,
                    r##"<section id="{name}"><h2><a href="#{name}">{name}</a></h2>"##
                )?;
            }
            for (sig, doc, symbol) in items {
                if html {
                    write!(out, "{}<p>{}</p>", article(&sig, &types), inline(doc))?;
                    if let Some(symbol) = symbol {
                        // Keep the entire path in one flex item so only the badge gets a gap.
                        write!(
                            out,
                            r#"<a class="rust" target="_blank" rel="noopener noreferrer" href="{}"><b>Rust</b> <span>{}</span></a>"#,
                            escape(&rustdoc(symbol)),
                            escape(rust_item(symbol).1).replace("::", "::<wbr>")
                        )?;
                    }
                    out.push_str("</article>");
                } else {
                    writeln!(out, "{sig}")?;
                    for line in doc.lines() {
                        writeln!(out, "  {line}")?;
                    }
                    if let Some(symbol) = symbol {
                        writeln!(out, "  Rust  {}  {}", rust_item(symbol).1, rustdoc(symbol))?
                    }
                }
            }
            if html {
                out.push_str("</section>")
            }
        }
        if !html {
            return Ok(out);
        }
        if !overview.is_empty() {
            overview.push_str("</dl>");
        }
        let mut title = String::from("Rama · Roto API reference");
        let mut script = include_str!("reference.js");
        let content = if site && let Some(topic) = topic {
            script = include_str!("examples.js");
            let mut page = format!(r#"<div class="crumbs"><a href="{home}">API reference</a> / "#);
            if topic == "examples" {
                title = "Examples · Rama Roto".into();
                page.push_str(r#"Examples</div><div class="catalog"><h1>Roto <span>examples</span></h1><p>Choose a tested program to run locally or adapt for your own service.</p><div class="categories"></div><p role="status" hidden>No matching examples.</p>"#);
                for example in examples {
                    page.push_str(&example_card(example, home, false, show_layers)?);
                }
            } else {
                let example = examples
                    .iter()
                    .find(|e| topic.strip_prefix("examples.") == Some(e.name))
                    .ok_or_else(|| BoxError::from_static_str("unknown example"))?;
                title = format!("{} · Rama Roto", escape(example.title));
                write!(
                    page,
                    r#"<a href="{catalog}">Examples</a></div><div class="example-page">{}<h2>Run locally</h2><pre><code>rama serve -f {}.roto</code></pre>"#,
                    example_card(example, home, true, show_layers)?,
                    escape(example.name)
                )?;
            }
            page.push_str("</div>");
            page
        } else {
            if show_examples {
                out.push_str(r#"<section id="examples"><h2>Examples</h2>"#);
                for example in examples {
                    out.push_str(&example_card(
                        example,
                        if site { home } else { "" },
                        false,
                        show_layers,
                    )?);
                }
                out.push_str("</section>");
            }
            include_str!("index.html")
                .replace("<!--overview-->", &overview)
                .replace("<!--entries-->", &out)
        };
        let link = if show_examples {
            format!(r#"<a class="example-link" href="{catalog}">Examples</a>"#)
        } else {
            String::new()
        };
        Ok(include_str!("reference.html")
            .replace("<!--title-->", &title)
            .replace("#home", if site { home } else { "#" })
            .replace(
                "<!--topic-->",
                &escape(topic.filter(|_| !site).unwrap_or_default()),
            )
            .replace(
                "<!--script-->",
                &format!("{}\n{script}", include_str!("common.js")),
            )
            .replace("<!--navigation-->", &nav)
            .replace("<!--example-link-->", &link)
            .replace("<!--content-->", &content))
    }
}
