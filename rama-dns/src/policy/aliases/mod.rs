//! Walk only aliases reachable from this lookup. Never join two owners
//! by address, and never retain this state across independent lookups.

use super::{DnsNameAccess, DnsPolicy, access::Outcome};
use crate::wire::{CompleteMessage, Name, Question, RecordData, RecordType, ResourceRecord};
use rama_core::bytes::BytesMut;
use rama_utils::collections::smallvec::SmallVec;

mod paths;
pub(super) use paths::AnswerPaths;

/// One question and its successive redirects, possibly across packets.
/// For example, a.example CNAME b.example adds b.example as one hop.
pub(super) struct AliasChain {
    origin: Name,
    aliases: SmallVec<AliasHop, 1>,
    ty: RecordType,
    initial: DnsNameAccess,
    access: DnsNameAccess,
}

// One redirect to a new name. A service alias redirects a particular
// service only, so save its owner's independent address rights here.
#[derive(PartialEq, Eq)]
struct AliasHop {
    target: Name,
    before_binding: Option<DnsNameAccess>,
}

#[derive(Debug)]
pub(super) struct Refuse;

impl AliasChain {
    pub(super) fn new(question: &Question, access: DnsNameAccess) -> Self {
        Self::start(question.name(), question.record_type(), access)
    }

    fn start(name: &Name, ty: RecordType, access: DnsNameAccess) -> Self {
        Self {
            origin: name.clone(),
            aliases: SmallVec::new(),
            ty,
            initial: access,
            access,
        }
    }

    pub(super) fn origin(&self) -> &Name {
        &self.origin
    }

    pub(super) fn current(&self) -> &Name {
        self.aliases.last().map_or(&self.origin, |hop| &hop.target)
    }

    pub(super) fn access(&self) -> DnsNameAccess {
        self.access
    }

    pub(super) fn record_type(&self) -> RecordType {
        self.ty
    }

    // A synthesized CNAME and the corresponding DNAME count as one
    // hop and must agree, even when they occur in different sections.
    fn walk(
        &mut self,
        policy: &impl DnsPolicy,
        message: &CompleteMessage,
        path: Path,
        limit: usize,
    ) -> Result<Walk, Refuse> {
        let start = self.aliases.len();
        let mut bindings = false;
        loop {
            let mut next = None;
            let mut in_answer = false;
            for (index, entry) in message.records().iter().enumerate() {
                let rr = entry.value();
                let is_binding = rr.data().as_service_binding().is_some();
                bindings |= is_binding;
                let Some(target) = alias(rr, self.current(), self.ty)? else {
                    continue;
                };
                let hop = AliasHop {
                    target,
                    before_binding: is_binding.then_some(self.access),
                };
                if next.as_ref().is_some_and(|known| known != &hop) {
                    return Err(Refuse);
                }
                next = Some(hop);
                in_answer |= index < message.answers().len();
            }

            // Additional data can restrict what we return, but must
            // never select another question or displace a real answer.
            let hop = match next {
                Some(hop) if in_answer || path == Path::Endpoint => hop,
                _ => {
                    return Ok(Walk {
                        advanced: self.aliases.len() != start,
                        glue: next.map(|hop| hop.target),
                        bindings,
                    });
                }
            };

            if self.aliases.len() >= limit || self.access_at(&hop.target).is_some() {
                return Err(Refuse);
            }
            // Only check address conflicts when following a canonical
            // alias. A service alias can coexist with independent addresses.
            if in_answer
                && hop.before_binding.is_none()
                && message.answers().iter().any(|entry| {
                    let rr = entry.value();
                    rr.data().ip_addr().is_some() && rr.name() == self.current()
                })
            {
                return Err(Refuse);
            }

            self.access = self.access.intersect(policy.name_access(&hop.target));
            if self.access.question(self.ty) == Outcome::Deny {
                return Err(Refuse);
            }
            self.aliases.push(hop);
        }
    }

    // A hint and the address at the end of its canonical redirects
    // must pass the same target checks. An AliasMode boundary keeps
    // independent addresses on the owner side separate.
    pub(super) fn canonical_targets<'a>(
        &'a self,
        target: &'a Name,
        path: Path,
    ) -> impl Iterator<Item = &'a Name> {
        // Each service alias starts a new group. Only the first group
        // can also contain the name at the start of this chain.
        let group = self
            .aliases
            .chunk_by(|_, next| next.before_binding.is_none())
            .find(|group| {
                (group[0].before_binding.is_none() && self.origin == *target)
                    || group.iter().any(|hop| hop.target == *target)
            })
            .unwrap_or_default();

        // The question origin is supplied separately. An endpoint
        // chain starts at the advertised service target.
        let endpoint = (path == Path::Endpoint
            && group
                .first()
                .is_some_and(|hop| hop.before_binding.is_none()))
        .then_some(&self.origin);
        endpoint
            .into_iter()
            .chain(group.iter().map(|hop| &hop.target))
    }

    fn access_at(&self, name: &Name) -> Option<DnsNameAccess> {
        let mut access = self.access;
        for hop in self.aliases.iter().rev() {
            if hop.target == *name {
                return Some(access);
            }
            if let Some(owner) = hop.before_binding {
                access = owner;
            }
        }
        (self.origin == *name).then_some(access)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Path {
    Question,
    Endpoint,
}

struct Walk {
    advanced: bool,
    glue: Option<Name>,
    bindings: bool,
}

fn alias(rr: &ResourceRecord, name: &Name, ty: RecordType) -> Result<Option<Name>, Refuse> {
    match rr.data() {
        RecordData::Cname(target) if rr.name() == name => Ok(Some(target.clone())),
        RecordData::Dname(target) => {
            // RFC 6672 §2.2 substitutes only a strict descendant. Keep the
            // original label octets, including embedded dots and zeroes.
            let Some(prefix) = name.prefix_before(rr.name()).filter(|p| !p.is_empty()) else {
                return Ok(None);
            };
            let len = prefix.len() + target.as_wire().len();
            if len > Name::MAX_WIRE_LEN {
                return Err(Refuse);
            }
            let mut wire = BytesMut::with_capacity(len);
            wire.extend_from_slice(prefix);
            wire.extend_from_slice(target.as_wire());
            Ok(Some(
                Name::from_wire_bytes(&wire.freeze()).map_err(|_invalid_name| Refuse)?,
            ))
        }
        RecordData::ServiceBinding(binding)
            if rr.record_type() == ty
                && rr.name() == name
                && binding.is_alias_mode()
                && !binding.target().is_root() =>
        {
            Ok(Some(binding.target().clone()))
        }
        _ => Ok(None),
    }
}
