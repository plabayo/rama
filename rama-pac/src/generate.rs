//! Generate a PAC script from typed routing rules.

use rama_net::address::{Domain, ip::ipnet::IpNet};
use std::fmt::Write as _;

use crate::{PacDirectives, PacScript};

/// Builds a PAC script that routes matching hosts to given proxies.
///
/// Rules are tried in order and the first match wins; anything unmatched
/// falls through to the default route.
#[derive(Debug, Clone, Default)]
pub struct PacGenerator {
    routes: Vec<Route>,
    default_route: Option<PacDirectives>,
}

#[derive(Debug, Clone)]
struct Route {
    directives: PacDirectives,
    matcher: RouteMatcher,
}

/// Kept private and open-ended so new rule kinds (CIDR, glob, ...) can be
/// added without breaking the generated script's shape.
#[derive(Debug, Clone)]
enum RouteMatcher {
    Network(IpNet),
    /// The listed domains, and optionally any subdomain of them.
    Domains {
        domains: Vec<Domain>,
        subdomains: bool,
    },
}

impl PacGenerator {
    /// Create a new [`PacGenerator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Route the given domains, **and any of their subdomains**, through
    /// these directives: `example.com` also matches `www.example.com`.
    ///
    /// A wildcard domain (`*.example.com`) is read as rama reads it
    /// everywhere else: its parent and everything under it.
    #[must_use]
    pub fn with_route(
        mut self,
        directives: PacDirectives,
        domains: impl IntoIterator<Item = Domain>,
    ) -> Self {
        self.set_route(directives, domains);
        self
    }

    /// See [`Self::with_route`].
    pub fn set_route(
        &mut self,
        directives: PacDirectives,
        domains: impl IntoIterator<Item = Domain>,
    ) -> &mut Self {
        self.push_route(directives, domains, true)
    }

    /// Route exactly the given domains, and no subdomain of them, through
    /// these directives.
    ///
    /// A wildcard domain (`*.example.com`) keeps its own meaning — parent
    /// and subdomains — as it does in [`Self::with_route`].
    #[must_use]
    pub fn with_exact_route(
        mut self,
        directives: PacDirectives,
        domains: impl IntoIterator<Item = Domain>,
    ) -> Self {
        self.set_exact_route(directives, domains);
        self
    }

    /// See [`Self::with_exact_route`].
    pub fn set_exact_route(
        &mut self,
        directives: PacDirectives,
        domains: impl IntoIterator<Item = Domain>,
    ) -> &mut Self {
        self.push_route(directives, domains, false)
    }

    /// Match an IPv4 or IPv6 literal without resolving DNS names. Use
    /// `IpNet::from(address)` for a single IP. Networks are normalized and
    /// ordered like domain rules, so an earlier broad prefix wins.
    #[must_use]
    pub fn with_network(mut self, directives: PacDirectives, network: impl Into<IpNet>) -> Self {
        self.set_network(directives, network);
        self
    }

    /// See [Self::with_network].
    pub fn set_network(
        &mut self,
        directives: PacDirectives,
        network: impl Into<IpNet>,
    ) -> &mut Self {
        self.routes.push(Route {
            directives,
            matcher: RouteMatcher::Network(network.into()),
        });
        self
    }

    fn push_route(
        &mut self,
        directives: PacDirectives,
        domains: impl IntoIterator<Item = Domain>,
        subdomains: bool,
    ) -> &mut Self {
        // `*.x` means "x and everything under it", so a wildcard domain in an
        // exact route becomes its parent in a subdomain-matching rule instead
        let mut plain: Vec<Domain> = Vec::new();
        let mut wildcard: Vec<Domain> = Vec::new();
        for domain in domains {
            match domain.as_wildcard_parent() {
                Some(parent) if subdomains => plain.push(parent),
                Some(parent) => wildcard.push(parent),
                None => plain.push(domain),
            }
        }

        self.push_domain_route(directives.clone(), plain, subdomains);
        self.push_domain_route(directives, wildcard, true);
        self
    }

    fn push_domain_route(
        &mut self,
        directives: PacDirectives,
        domains: Vec<Domain>,
        subdomains: bool,
    ) {
        if !domains.is_empty() {
            self.routes.push(Route {
                directives,
                matcher: RouteMatcher::Domains {
                    domains,
                    subdomains,
                },
            });
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// What to return when no route matches (defaults to `DIRECT`).
        pub fn default_route(mut self, directives: Option<PacDirectives>) -> Self {
            self.default_route = directives;
            self
        }
    }

    /// Render the PAC script.
    #[must_use]
    pub fn generate(&self) -> PacScript {
        let mut out = String::from(
            "function FindProxyForURL(url, host) {\n    \
             if (!host) { return \"DIRECT\"; }\n    \
             host = host.toLowerCase();\n    \
             // browsers may pass a fully qualified name like \"example.com.\"\n    \
             if (host.charCodeAt(host.length - 1) === 46) { host = host.slice(0, -1); }\n",
        );

        if self
            .routes
            .iter()
            .any(|r| matches!(r.matcher, RouteMatcher::Network(_)))
        {
            out.push_str(include_str!("network.js"));
            out.push_str("    var ip = literalIP(host);\n");
        }

        for (index, route) in self.routes.iter().enumerate() {
            match &route.matcher {
                RouteMatcher::Network(net) => write_network(&mut out, *net, &route.directives),
                RouteMatcher::Domains {
                    domains,
                    subdomains,
                } => {
                    write_domain_route(&mut out, index, domains, &route.directives, *subdomains);
                }
            }
        }

        let default_route = self
            .default_route
            .clone()
            .unwrap_or_else(PacDirectives::direct);
        out.push_str("    return ");
        out.push_str(&js_string(&default_route.to_string()));
        out.push_str(";\n}\n");

        PacScript::from(out)
    }
}

// Compare fixed-width hex literals without converting IPv6 into a lossy
// JavaScript number. Emit only the significant digits and any partial nibble.
fn write_network(out: &mut String, network: IpNet, directives: &PacDirectives) {
    let literal = match network.network() {
        std::net::IpAddr::V4(ip) => format!("{:08x}", u32::from(ip)),
        std::net::IpAddr::V6(ip) => format!("{:032x}", u128::from(ip)),
    };
    let bits = usize::from(network.prefix_len());
    let digits = bits / 4;
    if digits == literal.len() {
        let _written = write!(out, "    if (ip === \"{literal}\"");
    } else {
        let _written = write!(out, "    if (ip.length === {}", literal.len());
        if digits > 0 {
            let _written = write!(out, " && ip.indexOf(\"{}\") === 0", &literal[..digits]);
        }
        if !bits.is_multiple_of(4) {
            let shift = 4 - bits % 4;
            let value = literal.as_bytes()[digits];
            let nibble = if value <= b'9' {
                value - b'0'
            } else {
                value - b'a' + 10
            };
            let _written = write!(
                out,
                " && (parseInt(ip.charAt({digits}), 16) >> {shift}) === {}",
                nibble >> shift
            );
        }
    }
    let _written = writeln!(
        out,
        ") {{ return {}; }}",
        js_string(&directives.to_string())
    );
}

/// Exact hosts go in an object literal (hash lookup); with `subdomains`
/// the same names also back a suffix scan.
///
/// Keys carry a leading `.`: `__proto__` as a bare key is the
/// `[[Prototype]]` setter rather than an own property, and reading it back
/// yields `Object.prototype` — the sentinel keeps both sides literal.
fn write_domain_route(
    out: &mut String,
    index: usize,
    domains: &[Domain],
    route: &PacDirectives,
    subdomains: bool,
) {
    let mut names: Vec<String> = domains
        .iter()
        .map(|domain| domain.as_str().trim_matches('.').to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    names.sort_unstable();
    names.dedup();
    if names.is_empty() {
        return;
    }

    out.push_str(&format!("    var exact{index} = {{"));
    for (position, name) in names.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&js_string(&format!(".{name}")));
        out.push_str(":1");
    }
    out.push_str("};\n");

    let result = js_string(&route.to_string());
    out.push_str(&format!(
        "    if (exact{index}[\".\" + host] === 1) {{ return {result}; }}\n"
    ));
    if !subdomains {
        return;
    }

    out.push_str(&format!("    var suffix{index} = ["));
    for (position, name) in names.iter().enumerate() {
        if position > 0 {
            out.push(',');
        }
        out.push_str(&js_string(&format!(".{name}")));
    }
    out.push_str("];\n");

    out.push_str(&format!(
        "    for (var i{index} = 0; i{index} < suffix{index}.length; i{index}++) {{\n        \
         var s{index} = suffix{index}[i{index}];\n        \
         if (host.length > s{index}.length && \
         host.lastIndexOf(s{index}) === host.length - s{index}.length) \
         {{ return {result}; }}\n    }}\n",
    ));
}

/// Render a js string literal. Domains are LDH-validated and directives
/// render from typed values, so this only has to be correct, not clever.
fn js_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            // U+2028/U+2029 terminate a string literal in older js parsers
            c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directives(raw: &str) -> PacDirectives {
        raw.parse()
            .unwrap_or_else(|err| panic!("`{raw}` must parse: {err}"))
    }

    #[test]
    fn empty_generator_is_direct_only() {
        let script = PacGenerator::new().generate();
        assert!(script.as_str().contains("function FindProxyForURL"));
        assert!(script.as_str().contains(r#"return "DIRECT";"#));
    }

    #[test]
    fn route_contains_its_domains_and_directives() {
        let script = PacGenerator::new()
            .with_route(
                directives("PROXY p.example:8080; DIRECT"),
                [
                    Domain::from_static("example.com"),
                    Domain::from_static("aikido.gent"),
                ],
            )
            .generate();

        let source = script.as_str();
        assert!(source.contains("example.com"), "{source}");
        assert!(source.contains("aikido.gent"), "{source}");
        assert!(
            source.contains(r#"return "PROXY p.example:8080; DIRECT";"#),
            "{source}",
        );
    }

    #[test]
    fn default_route_is_configurable() {
        let script = PacGenerator::new()
            .with_default_route(directives("PROXY fallback:1"))
            .generate();
        assert!(
            script.as_str().contains(r#"return "PROXY fallback:1";"#),
            "{}",
            script.as_str(),
        );
    }

    #[test]
    fn domains_are_normalised_and_deduplicated() {
        let script = PacGenerator::new()
            .with_route(
                directives("DIRECT"),
                [
                    Domain::from_static("Example.COM"),
                    Domain::from_static("example.com"),
                ],
            )
            .generate();

        let source = script.as_str();
        assert!(
            source.contains(r#"var exact0 = {".example.com":1};"#),
            "{source}",
        );
        assert!(!source.contains("Example.COM"), "{source}");
    }

    #[test]
    fn a_wildcard_domain_becomes_a_suffix_rule_for_its_parent() {
        let script = PacGenerator::new()
            .with_route(
                directives("PROXY gw:8080"),
                [Domain::from_static("*.corp.example")],
            )
            .generate();

        let source = script.as_str();
        // the `*` must never reach the generated script: nothing would match it
        assert!(!source.contains('*'), "{source}");
        assert!(
            source.contains(r#"var exact0 = {".corp.example":1};"#),
            "{source}",
        );
        assert!(
            source.contains(r#"var suffix0 = [".corp.example"];"#),
            "{source}",
        );
    }

    #[test]
    fn a_wildcard_domain_keeps_matching_subdomains_in_an_exact_route() {
        let script = PacGenerator::new()
            .with_exact_route(
                directives("PROXY gw:8080"),
                [
                    Domain::from_static("plain.example"),
                    Domain::from_static("*.corp.example"),
                ],
            )
            .generate();

        let source = script.as_str();
        // the plain name stays exact-only ...
        assert!(
            source.contains(r#"var exact0 = {".plain.example":1};"#),
            "{source}",
        );
        assert!(!source.contains("suffix0"), "{source}");
        // ... while the wildcard gets its own subdomain-matching rule
        assert!(
            source.contains(r#"var suffix1 = [".corp.example"];"#),
            "{source}",
        );
    }

    #[test]
    fn exact_keys_are_prototype_safe() {
        let script = PacGenerator::new()
            .with_exact_route(
                directives("PROXY gw:8080"),
                [
                    Domain::from_static("__proto__"),
                    Domain::from_static("_dmarc"),
                ],
            )
            .generate();

        let source = script.as_str();
        // a bare `__proto__` key would be the [[Prototype]] setter, and a bare
        // `exact0[host]` lookup would read `Object.prototype` back
        assert!(
            source.contains(r#"var exact0 = {".__proto__":1,"._dmarc":1};"#),
            "{source}",
        );
        assert!(
            source.contains(r#"if (exact0["." + host] === 1)"#),
            "{source}",
        );
    }

    #[test]
    fn an_empty_domain_list_adds_no_rule() {
        let script = PacGenerator::new()
            .with_route(directives("PROXY p:1"), [])
            .generate();
        assert!(!script.as_str().contains("exact0"), "{}", script.as_str());
    }

    #[test]
    fn network_lookup_is_optional_and_shared() {
        assert!(
            !PacGenerator::new()
                .generate()
                .as_str()
                .contains("literalIP")
        );
        let mut generator = PacGenerator::new();
        for network in ["0.0.0.0/0", "2001:db8::/33", "192.0.2.1/32"] {
            generator.set_network(PacDirectives::direct(), network.parse::<IpNet>().unwrap());
        }
        let script = generator.generate();
        assert_eq!(
            script.as_str().matches("var ip = literalIP(host)").count(),
            1
        );
        assert!(!script.as_str().contains("dnsResolve"));
    }

    #[test]
    fn generated_script_stays_pre_es6() {
        let script = PacGenerator::new()
            .with_network(PacDirectives::direct(), "::/0".parse::<IpNet>().unwrap())
            .with_route(
                directives("PROXY p:1"),
                [Domain::from_static("example.com")],
            )
            .generate();
        // consumers may be old pac engines: no ES2015-only methods
        assert!(!script.as_str().contains("endsWith"), "{}", script.as_str());
        assert!(!script.as_str().contains("let "), "{}", script.as_str());
    }

    #[test]
    fn js_strings_are_escaped() {
        assert_eq!(js_string("plain"), r#""plain""#);
        assert_eq!(js_string(r#"a"b"#), r#""a\"b""#);
        assert_eq!(js_string("a\\b"), r#""a\\b""#);
        assert_eq!(js_string("a\nb"), r#""a\nb""#);
        assert_eq!(js_string("a\rb"), r#""a\rb""#);
        assert_eq!(js_string("a\u{0}b"), r#""a\u0000b""#);
        // line separators end a string literal in older js parsers
        assert_eq!(js_string("a\u{2028}b"), r#""a\u2028b""#);
        assert_eq!(js_string("a\u{2029}b"), r#""a\u2029b""#);
    }
}
