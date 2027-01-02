//! Local address records for one name, class and record type share a
//! time to live (RFC 2181 §5.2). Keep their order for answering and
//! index membership for filtering hints and checking outbound addresses.

use crate::wire::{EncodeError, Name, ReplyBuilder};
use ahash::HashSet;
use core::{fmt, hash::Hash, net::IpAddr};
use rama_utils::collections::NonEmptyVec;
use std::sync::Arc;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Outcome<T: Eq + Hash> {
    Allow,
    Deny,
    NoData,
    Answer(Arc<LocalAnswer<T>>),
}

#[derive(Eq, PartialEq)]
pub(super) struct LocalAnswer<T: Eq + Hash> {
    addresses: NonEmptyVec<T>,
    others: HashSet<T>,
    pub(super) ttl: u32,
}

impl<T: Eq + Hash + fmt::Debug> fmt::Debug for LocalAnswer<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalAnswer")
            .field("addresses", &self.addresses)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl<T: Copy + Eq + Hash> LocalAnswer<T> {
    fn new(mut addresses: NonEmptyVec<T>, ttl: u32) -> Self {
        // Keep the first occurrence of each address. The common single
        // address needs neither a tail allocation nor a hash table.
        let mut others = HashSet::default();
        addresses
            .tail
            .retain(|&ip| ip != addresses.head && others.insert(ip));
        Self {
            addresses,
            others,
            ttl,
        }
    }

    fn contains(&self, ip: T) -> bool {
        self.addresses.head == ip || self.others.contains(&ip)
    }

    pub(super) fn addresses(&self) -> impl ExactSizeIterator<Item = IpAddr>
    where
        T: Into<IpAddr>,
    {
        self.addresses.iter().copied().map(Into::into)
    }
}

impl<T: Copy + Eq + Hash> Outcome<T> {
    pub(super) fn answer(
        owner: Option<&Name>,
        addresses: NonEmptyVec<T>,
        ttl: u32,
    ) -> Result<Self, EncodeError>
    where
        T: Into<IpAddr>,
    {
        ReplyBuilder::validate_ttl(ttl)?;
        let answer = LocalAnswer::new(addresses, ttl);
        // Bound synchronous policy checks even if all candidates are denied.
        if answer.addresses.len()
            > ReplyBuilder::max_address_count(owner, answer.addresses.head.into())
        {
            return Err(EncodeError::TooLong);
        }
        Ok(Self::Answer(Arc::new(answer)))
    }

    pub(super) fn intersect(&self, other: Self) -> Self {
        match (self, other) {
            (Self::Allow, rule) => rule,
            (rule, Self::Allow) => rule.clone(),
            (Self::NoData, Self::NoData) => Self::NoData,
            (Self::Answer(left), Self::Answer(right)) => {
                if Arc::ptr_eq(left, &right) || left.addresses.iter().all(|&ip| right.contains(ip))
                {
                    return self.clone();
                }
                // Only a partial overlap needs a new, smaller answer.
                let mut shared = left
                    .addresses
                    .iter()
                    .copied()
                    .filter(|&ip| right.contains(ip));
                let Some(head) = shared.next() else {
                    return Self::Deny;
                };
                let addresses = NonEmptyVec {
                    head,
                    tail: shared.collect(),
                };
                Self::Answer(Arc::new(LocalAnswer::new(addresses, left.ttl)))
            }
            _ => Self::Deny,
        }
    }

    pub(super) fn allows(&self, ip: T) -> bool {
        match self {
            Self::Allow => true,
            Self::Deny | Self::NoData => false,
            Self::Answer(answer) => answer.contains(ip),
        }
    }
}
