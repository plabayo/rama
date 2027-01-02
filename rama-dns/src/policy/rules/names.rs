use super::{DnsNameAccess, NameAction, NameRule, Pattern};
use crate::wire::Name;
use ahash::HashMap;
use rama_net::ip::IpFamily;

// Scanning avoids folding and hashing a short list. In measurements with
// three-label names, misses crossed over at 8–16 rules, late hits earlier.
const LINEAR_LIMIT: usize = 8;

pub(super) enum Names {
    Linear(Vec<NameRule>),
    Indexed(Index),
}

impl Default for Names {
    fn default() -> Self {
        Self::Linear(Vec::new())
    }
}

impl Names {
    pub(super) fn new(rules: Vec<NameRule>) -> Self {
        if rules.len() <= LINEAR_LIMIT {
            Self::Linear(rules)
        } else {
            Self::Indexed(Index::compile(rules))
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Linear(rules) => rules.len(),
            Self::Indexed(index) => index.rule_count,
        }
    }

    pub(super) fn lookup(&self, name: &Name) -> DnsNameAccess {
        match self {
            Self::Linear(rules) => scan(rules, name),
            Self::Indexed(index) => index.lookup(name),
        }
    }
}

fn scan(rules: &[NameRule], name: &Name) -> DnsNameAccess {
    let mut first = Matches::default();
    for (position, rule) in rules.iter().enumerate() {
        let matches = match &rule.pattern {
            Pattern::Exact(exact) => name == exact,
            Pattern::Suffix(suffix) => name.prefix_before(suffix).is_some(),
        };
        if matches {
            first.consider(position, rule.action.family());
            if first.v4 != NO_MATCH && first.v6 != NO_MATCH {
                break;
            }
        }
    }
    first.access(|i| rules.get(i).map(|rule| &rule.action))
}

pub(super) struct Index {
    names: HashMap<Box<[u8]>, Bucket>,
    outcomes: Vec<NameAction>,
    rule_count: usize,
    has_suffixes: bool,
}

// At the owner both exact and suffix rules apply. Below the owner
// only suffix rules apply. Each case needs just one winner per family.
#[derive(Default)]
struct Bucket {
    owner: Matches,
    descendants: Matches,
}

impl Index {
    fn compile(rules: Vec<NameRule>) -> Self {
        let mut index = Self {
            names: HashMap::default(),
            outcomes: Vec::new(),
            rule_count: rules.len(),
            has_suffixes: false,
        };

        // Preserve declaration order while dropping fully shadowed rules.
        // Grow with distinct names, even if a large list repeats one key.
        for rule in rules {
            let suffix = matches!(rule.pattern, Pattern::Suffix(_));
            let (Pattern::Exact(key) | Pattern::Suffix(key)) = rule.pattern;
            let wire = key.as_wire().to_ascii_lowercase().into_boxed_slice();
            let bucket = index.names.entry(wire).or_default();
            let position = index.outcomes.len();
            let mut used = bucket.owner.consider(position, rule.action.family());
            if suffix {
                index.has_suffixes = true;
                used |= bucket.descendants.consider(position, rule.action.family());
            }
            if used {
                index.outcomes.push(rule.action);
            }
        }
        index
    }

    fn lookup(&self, name: &Name) -> DnsNameAccess {
        let mut buffer = [0; Name::MAX_WIRE_LEN];
        let mut suffixes = name.folded_suffixes(&mut buffer);
        let mut first = suffixes
            .next()
            .and_then(|owner| self.names.get(owner))
            .map_or_else(Matches::default, |bucket| bucket.owner);

        // A shorter suffix may precede an exact rule. Compare declaration
        // positions across all matching suffixes, including the root.
        if self.has_suffixes {
            for suffix in suffixes {
                if let Some(bucket) = self.names.get(suffix) {
                    first.v4 = first.v4.min(bucket.descendants.v4);
                    first.v6 = first.v6.min(bucket.descendants.v6);
                }
            }
        }
        first.access(|i| self.outcomes.get(i))
    }
}

// Greater than any valid Vec index, so min selects the first match
// and get maps a missing rule to the default action.
const NO_MATCH: usize = usize::MAX;

#[derive(Clone, Copy)]
struct Matches {
    v4: usize,
    v6: usize,
}

impl Default for Matches {
    fn default() -> Self {
        Self {
            v4: NO_MATCH,
            v6: NO_MATCH,
        }
    }
}

impl Matches {
    fn consider(&mut self, position: usize, family: Option<IpFamily>) -> bool {
        let mut used = false;
        if family != Some(IpFamily::V6) && self.v4 == NO_MATCH {
            self.v4 = position;
            used = true;
        }
        if family != Some(IpFamily::V4) && self.v6 == NO_MATCH {
            self.v6 = position;
            used = true;
        }
        used
    }

    fn access<'a>(self, get: impl Fn(usize) -> Option<&'a NameAction>) -> DnsNameAccess {
        let winner = |position| get(position).map_or(DnsNameAccess::ALLOW, NameAction::access);
        DnsNameAccess {
            v4: winner(self.v4).v4,
            v6: winner(self.v6).v6,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DnsRuleAction, Outcome};
    use super::*;
    use core::net::{Ipv4Addr, Ipv6Addr};
    use rama_utils::collections::non_empty_vec;

    #[test]
    fn compiled_matches_scan_for_overlaps_and_local_answers() {
        let names = [
            ".",
            "Example",
            "edge.example",
            "EDGE.EXAMPLE.",
            "x.edge.example",
            r"x\007example",
        ]
        .map(|s| Name::from_presentation(s).unwrap());
        let mut rules = Vec::new();
        for key in &names {
            for action in [
                NameAction::V4(Outcome::Deny),
                NameAction::V6(Outcome::Deny),
                NameAction::Both(DnsRuleAction::Deny),
            ] {
                rules.push(NameRule {
                    pattern: Pattern::Exact(key.clone()),
                    action: action.clone(),
                });
                rules.push(NameRule {
                    pattern: Pattern::Suffix(key.clone()),
                    action: match action.family() {
                        Some(family) => NameAction::for_family(family, DnsRuleAction::Allow),
                        None => NameAction::Both(DnsRuleAction::Allow),
                    },
                });
            }
            rules.push(NameRule {
                pattern: Pattern::Exact(key.clone()),
                action: NameAction::V4(
                    Outcome::answer(Some(key), non_empty_vec![Ipv4Addr::LOCALHOST], 25).unwrap(),
                ),
            });
            rules.push(NameRule {
                pattern: Pattern::Exact(key.clone()),
                action: NameAction::V6(
                    Outcome::answer(Some(key), non_empty_vec![Ipv6Addr::LOCALHOST], 90).unwrap(),
                ),
            });
        }
        // Move every rule through first place. A later exact name must
        // never override an earlier matching suffix of the same family.
        for _ in 0..rules.len() {
            rules.rotate_left(1);
            let index = Index::compile(rules.clone());
            for name in &names {
                assert_eq!(index.lookup(name), scan(&rules, name));
            }
        }
    }

    #[test]
    fn repeated_rules_retain_only_winning_outcomes() {
        let owner = Name::from_presentation("example").unwrap();
        let repeated = NameRule {
            pattern: Pattern::Exact(owner.clone()),
            action: NameAction::V4(Outcome::Deny),
        };
        let index = Index::compile(vec![repeated; 10_000]);
        assert_eq!(index.names.len(), 1);
        assert_eq!(index.outcomes.len(), 1);
        assert_eq!(
            index.lookup(&owner),
            DnsNameAccess::deny_family(IpFamily::V4)
        );
        assert_eq!(
            index.lookup(&Name::from_presentation("sub.example").unwrap()),
            DnsNameAccess::ALLOW
        );
    }
}
