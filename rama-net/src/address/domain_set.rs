//! Exact names and wildcard subtrees indexed by the native domain trie.

use super::{AsDomainRef, Domain, DomainTrie};
use rama_core::{error::BoxError, graceful::WeakScope, io::WatchedFile};
use std::{io, path::Path, str::FromStr};

/// Plain names match exactly. `*.example.org` includes the apex and all descendants.
#[derive(Default)]
pub struct DomainSet(DomainTrie<()>);

impl DomainSet {
    pub fn contains(&self, domain: impl AsDomainRef) -> bool {
        self.0.is_match(domain)
    }

    pub fn watch(path: impl AsRef<Path>, scope: WeakScope) -> Result<WatchedFile<Self>, BoxError> {
        WatchedFile::open(path, scope, |text| Ok(text.parse()?))
    }
}

impl FromIterator<Domain> for DomainSet {
    fn from_iter<I: IntoIterator<Item = Domain>>(iter: I) -> Self {
        let mut trie = DomainTrie::new();
        for domain in iter {
            trie.insert_domain(domain, ());
        }
        Self(trie)
    }
}

impl FromStr for DomainSet {
    type Err = io::Error;

    fn from_str(text: &str) -> io::Result<Self> {
        text.lines()
            .enumerate()
            .filter_map(|(i, line)| {
                let name = line.split_once('#').map_or(line, |(left, _)| left).trim();
                (!name.is_empty()).then(|| {
                    name.parse::<Domain>().map_err(|e| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid domain on line {}: {e}", i + 1),
                        )
                    })
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_subtree_and_invalid_lines() {
        let domains: DomainSet = "# rules\nOne.Example # exact\r\n*.two.example\n"
            .parse()
            .unwrap();
        for (name, expected) in [
            ("one.example", true),
            ("www.one.example", false),
            ("two.example", true),
            ("sub.two.example", true),
            ("nottwo.example", false),
        ] {
            assert_eq!(domains.contains(name.parse::<Domain>().unwrap()), expected);
        }
        assert!("good.example\na bad name".parse::<DomainSet>().is_err());
    }
}
