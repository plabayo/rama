use crate::{
    address::{DomainLabels as _, DomainRef, Host},
    uri::{PathRef, Uri},
};
use rama_core::error::BoxError;
use rama_roto::{Inline, Library, Text};

rama_roto::types! {
    inline fn register_uris {
        /// A parsed Rama URI.
        type Uri = Uri;

        /// A view into the URI. Escaped separators remain inside their segment.
        #[rust = "rama::net::uri::PathRef"]
        type Path = Path;

        /// A host name or IP address without a port.
        #[rust = "enum@rama::net::address::Host"]
        type Host = Host;
    }
}

#[derive(Clone)]
struct Path(Uri);

impl PartialEq for Path {
    fn eq(&self, other: &Self) -> bool {
        self.view() == other.view()
    }
}

impl Path {
    fn view(&self) -> PathRef<'_> {
        self.0
            .path()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| PathRef::from_raw_str("/"))
    }
}

/// Register URI inspection without granting filesystem capabilities.
pub fn register_uri(lib: &mut Library) -> Result<(), BoxError> {
    register_uris(lib)?;

    rama_roto::methods!(lib, inline Uri, {
        /// Match a path prefix using Rama URI semantics.
        fn has_path_prefix(uri, prefix: Text) {
            uri.has_path_prefix(&*prefix)
        }

        /// Match the end of the parsed path without inspecting the query.
        fn has_path_suffix(uri, suffix: Text) {
            uri.has_path_suffix(&*suffix)
        }

        /// Read the URI host when the request target includes an authority.
        fn host(uri) {
            uri.host().map(|host| Inline(host.into_owned()))
        }

        /// Inspect the path, defaulting to the root.
        fn path(uri) {
            Inline(Path(uri.0))
        }

        /// Return the first decoded query value.
        fn first_query_value(uri, key: Text) {
            uri.first_query_value(&*key).map(|v| Text::from(v.as_ref()))
        }
    })?;

    rama_roto::methods!(lib, inline Path, {
        /// Percent-encoded path without the query or fragment.
        fn as_encoded_str(path) {
            Text::from(path.view().as_encoded_str().as_ref())
        }

        /// Match a consecutive run of complete path segments.
        fn contains_segments(path, needle: Text) {
            path.view().contains_segments(&*needle)
        }

        /// Count segments including empty and trailing segments.
        fn segment_count(path) {
            path.view().segment_count() as u64
        }

        /// Read a decoded segment by zero-based index. An encoded slash stays in one segment.
        #[rust = "rama::net::uri::PathRef::segments"]
        fn segment(path, index: u64) {
            usize::try_from(index).ok().and_then(|i| path.view().segments().nth(i))
                .map(|s| Text::from(s.as_decoded_str().as_ref()))
        }
    })?;

    rama_roto::methods!(lib, inline Host, {
        /// Read the host as text.
        fn to_str(host) {
            Text::from(host.to_str().as_ref())
        }

        /// Test for an IPv4 or IPv6 address.
        fn is_ip(host) {
            host.is_ip()
        }

        /// Return the address for IP literals.
        fn try_as_ip(host) {
            host.try_as_ip().ok()
        }

        /// Match a domain or one of its subdomains on label boundaries.
        /// Invalid parent names and IP addresses never match.
        #[rust = "trait@rama::net::address::DomainLabels::is_subdomain_of"]
        fn is_subdomain_of(host, parent: Text) {
            DomainRef::try_from(&*parent).is_ok_and(|d| host.is_subdomain_of(&d))
        }
    })
}
