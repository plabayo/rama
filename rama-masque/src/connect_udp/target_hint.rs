//! Optional destination hints for intermediaries observing an unfamiliar proxy URI.
use super::{ConnectUdpRequestMatcher, ConnectUdpTarget};
use rama_core::extensions::Extension;
use rama_net::uri::Uri;
use std::fmt;

/// How the target was recovered, in increasing order of confidence.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[non_exhaustive]
pub enum TargetEvidence {
    /// An adjacent host-shaped path segment and decimal port.
    PathSegments,
    /// Values of named host and port query parameters.
    NamedQuery,
    /// The caller knows the proxy's URI mapping.
    KnownTemplate,
}

/// The target suggested by a proxy URI and the evidence behind it.
/// Only a known mapping identifies what the client requested. An inferred
/// value is suitable for diagnostics and must not authorize traffic.
#[derive(Debug, Clone, PartialEq, Eq, Extension)]
#[extension(scope(connection))]
pub struct ConnectUdpTargetHint {
    pub target: ConnectUdpTarget,
    pub evidence: TargetEvidence,
}

/// Extracts optional target metadata independently of routing an accepted tunnel.
/// Closures can supply the URI conventions of a particular proxy.
pub trait ConnectUdpTargetParser: Send + Sync + 'static {
    fn parse_target(&self, uri: &Uri) -> Option<ConnectUdpTargetHint>;
}

impl fmt::Debug for dyn ConnectUdpTargetParser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ConnectUdpTargetParser")
    }
}

impl<F> ConnectUdpTargetParser for F
where
    F: Fn(&Uri) -> Option<ConnectUdpTargetHint> + Send + Sync + 'static,
{
    fn parse_target(&self, uri: &Uri) -> Option<ConnectUdpTargetHint> {
        self(uri)
    }
}

impl ConnectUdpTargetParser for ConnectUdpRequestMatcher {
    fn parse_target(&self, uri: &Uri) -> Option<ConnectUdpTargetHint> {
        Some(ConnectUdpTargetHint {
            target: self.target_from_uri(uri).ok()?,
            evidence: TargetEvidence::KnownTemplate,
        })
    }
}

/// Try a known template first, then inspect query names and adjacent path
/// segments. Conflicting candidates and duplicate named parameters yield no
/// hint. A path-only hostname must contain a dot or colon. Percent decoding
/// works on individual components, so encoded separators cannot create segments.
#[derive(Debug, Clone, Default)]
pub struct InferConnectUdpTarget {
    known: ConnectUdpRequestMatcher,
}

impl InferConnectUdpTarget {
    pub fn new(known: ConnectUdpRequestMatcher) -> Self {
        Self { known }
    }
}

impl ConnectUdpTargetParser for InferConnectUdpTarget {
    fn parse_target(&self, uri: &Uri) -> Option<ConnectUdpTargetHint> {
        if let Some(exact) = self.known.parse_target(uri) {
            return Some(exact);
        }

        let mut host = None;
        let mut port = None;
        for pair in uri.query().into_iter().flat_map(|q| q.pairs()) {
            let slot = match pair.name_decoded().as_ref() {
                "target_host" | "host" | "h" => &mut host,
                "target_port" | "port" | "p" => &mut port,
                _ => continue,
            };
            if slot.replace(pair.value_decoded()?).is_some() {
                return None;
            }
        }
        let mut hint = match (host, port) {
            (Some(h), Some(p)) => Some(ConnectUdpTargetHint {
                target: ConnectUdpTarget::from_template_values(&h, &p).ok()?,
                evidence: TargetEvidence::NamedQuery,
            }),
            (None, None) => None,
            _ => return None,
        };

        let mut previous: Option<std::borrow::Cow<'_, str>> = None;
        for segment in uri.path().into_iter().flat_map(|path| path.segments()) {
            let value = segment.as_decoded_str();
            if let Some(host) = previous.take()
                && value.len() <= 5
                && value.as_bytes().first().is_some_and(u8::is_ascii_digit)
                && let Ok(target) = ConnectUdpTarget::from_template_values(&host, &value)
            {
                if let Some(found) = &hint {
                    if found.target != target {
                        return None;
                    }
                } else {
                    hint = Some(ConnectUdpTargetHint {
                        target,
                        evidence: TargetEvidence::PathSegments,
                    });
                }
            }
            if value.contains(['.', ':']) {
                previous = Some(value);
            }
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confidence_and_ambiguity() {
        let parser = InferConnectUdpTarget::default();
        for (path, expected) in [
            (
                "/.well-known/masque/udp/example.org/443/",
                Some(("example.org:443", TargetEvidence::KnownTemplate)),
            ),
            (
                "/relay?p=8443&h=origin",
                Some(("origin:8443", TargetEvidence::NamedQuery)),
            ),
            (
                "/private/2001%3Adb8%3A%3A1/123/",
                Some(("[2001:db8::1]:123", TargetEvidence::PathSegments)),
            ),
            ("/a.example/443/b.example/8443", None),
            ("/a.example/443?h=b.example&p=443", None),
            ("/?host=a.example&h=a.example&port=443", None),
            ("/a.example%2F443", None),
            ("/1/443", None),
            ("/a.example/65536", None),
        ] {
            let uri = format!("https://proxy.example{path}").parse().unwrap();
            let found = parser
                .parse_target(&uri)
                .map(|h| (h.target.to_string(), h.evidence));
            assert_eq!(
                found.as_ref().map(|(s, e)| (s.as_str(), *e)),
                expected,
                "{path}"
            );
        }
    }
}
