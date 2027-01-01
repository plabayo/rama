use super::{AliasChain, Path, Refuse};
use crate::{
    policy::{DnsDestination, DnsNameAccess, DnsPolicy, access::Outcome},
    wire::{CompleteMessage, Name, RecordData, RecordType},
};
use ahash::{HashMap, HashSet};

// Unrelated data is evaluated under its own name. An allowed question
// must never confer its origin's privileges on unrelated additional data.
pub(in crate::policy) struct PathAccess<'a> {
    pub(in crate::policy) origin: &'a Name,
    pub(in crate::policy) access: DnsNameAccess,
}

// ServiceMode can offer several independent endpoints. Its target may
// itself own a CNAME. Retain the intersection along each path so that
// additional records in any wire order cannot bypass a name restriction.
pub(in crate::policy) struct AnswerPaths<'a, P> {
    primary: &'a AliasChain,
    endpoints: Vec<AliasChain>,
    direct: Option<HashMap<&'a Name, DnsNameAccess>>,
    remaining: usize,
    policy: &'a P,
    pub(in crate::policy) advanced: bool,
}

impl<'a, P: DnsPolicy> AnswerPaths<'a, P> {
    pub(in crate::policy) fn inspect(
        primary: &'a mut AliasChain,
        policy: &'a P,
        limit: usize,
        message: &'a CompleteMessage,
    ) -> Result<Self, Refuse> {
        let walk = primary.walk(policy, message, Path::Question, limit)?;
        let mut paths = Self {
            primary,
            endpoints: Vec::new(),
            direct: None,
            remaining: limit,
            policy,
            advanced: walk.advanced,
        };
        if let Some(target) = walk.glue {
            paths.follow_alias(message, &target, primary.ty, primary.access)?;
        }
        if walk.bindings {
            paths.bindings(message)?;
        }
        Ok(paths)
    }

    // The first link (glue or AliasMode) already redirects to start.
    fn follow_alias(
        &mut self,
        message: &CompleteMessage,
        start: &Name,
        ty: RecordType,
        inherited: DnsNameAccess,
    ) -> Result<(), Refuse> {
        let access = inherited.intersect(self.policy.name_access(start));
        if access.question(ty) == Outcome::Deny {
            return Err(Refuse);
        }
        if self
            .endpoints
            .iter()
            .any(|e| e.origin == *start && e.ty == ty && e.initial == access)
        {
            return Ok(());
        }
        self.remaining = self.remaining.checked_sub(1).ok_or(Refuse)?;
        self.follow_chain(message, start, ty, access)
    }

    fn follow_chain(
        &mut self,
        message: &CompleteMessage,
        start: &Name,
        ty: RecordType,
        access: DnsNameAccess,
    ) -> Result<(), Refuse> {
        let mut endpoint = AliasChain::start(start, ty, access);
        endpoint.walk(self.policy, message, Path::Endpoint, self.remaining)?;
        self.remaining -= endpoint.aliases.len();
        self.endpoints.push(endpoint);
        Ok(())
    }

    fn service_target(&mut self, target: &'a Name, inherited: DnsNameAccess) -> Result<(), Refuse> {
        let access = inherited.intersect(self.policy.name_access(target));
        let effective = self
            .direct
            .get_or_insert_default()
            .entry(target)
            .and_modify(|previous| *previous = previous.intersect(access))
            .or_insert(access);
        if effective.question(RecordType::ANY) == Outcome::Deny {
            return Err(Refuse);
        }
        Ok(())
    }

    // An ANY reply can contain two different AliasMode sets. A binding
    // restricts its target, never an independent address at its owner.
    fn bindings(&mut self, message: &'a CompleteMessage) -> Result<(), Refuse> {
        for entry in message.records() {
            let rr = entry.value();
            let Some(binding) = rr.data().as_service_binding() else {
                continue;
            };
            if binding.target().is_root() {
                continue;
            }

            let Some(access) = self.primary.access_at(rr.name()) else {
                continue;
            };
            if binding.is_alias_mode() && rr.record_type() != self.primary.ty {
                self.follow_alias(message, binding.target(), rr.record_type(), access)?;
            } else if binding.is_service_mode() && binding.target() != rr.name() {
                self.service_target(binding.target(), access)?;
            }
        }

        // Only AliasMode can lead to more service records of its type.
        // ServiceMode endpoints need address checks only.
        for index in 0..self.endpoints.len() {
            let ty = self.endpoints[index].ty;
            if !ty.is_service_binding() {
                continue;
            }
            for entry in message.records() {
                let rr = entry.value();
                let Some(binding) = rr.data().as_service_binding() else {
                    continue;
                };
                let source = &self.endpoints[index];
                if rr.record_type() == ty
                    && binding.is_service_mode()
                    && !binding.target().is_root()
                    && binding.target() != rr.name()
                    && let Some(access) = source.access_at(rr.name())
                {
                    self.service_target(binding.target(), access)?;
                }
            }
        }
        self.follow_service_aliases(message)
    }

    // A wide ServiceMode set should cost one index pass, not one full
    // packet scan per target. Only real redirects consume the work budget.
    fn follow_service_aliases(&mut self, message: &CompleteMessage) -> Result<(), Refuse> {
        let Some(direct) = self.direct.take() else {
            return Ok(());
        };
        let mut canonical = HashSet::default();
        let mut subtrees = HashSet::default();
        for entry in message.records() {
            let rr = entry.value();
            match rr.data() {
                RecordData::Cname(_) => {
                    canonical.insert(rr.name());
                }
                RecordData::Dname(_) => {
                    subtrees.insert(rr.name().as_wire().to_ascii_lowercase());
                }
                _ => {}
            }
        }
        if !canonical.is_empty() || !subtrees.is_empty() {
            let mut buffer = [0; Name::MAX_WIRE_LEN];
            for (&target, &access) in &direct {
                // A subtree alias affects strict descendants only.
                let redirected = canonical.contains(target)
                    || (!subtrees.is_empty()
                        && target
                            .folded_suffixes(&mut buffer)
                            .skip(1)
                            .any(|parent| subtrees.contains(parent)));
                if redirected {
                    self.follow_chain(message, target, RecordType::ANY, access)?;
                }
            }
        }
        self.direct = Some(direct);
        Ok(())
    }

    pub(in crate::policy) fn permits(
        &self,
        access: DnsNameAccess,
        destination: DnsDestination<'_>,
    ) -> bool {
        access.permits(
            self.policy,
            &destination.on_paths(self.primary, &self.endpoints),
        )
    }

    pub(in crate::policy) fn current(&self) -> &Name {
        self.primary.current()
    }

    pub(in crate::policy) fn access<'n>(&'n self, name: &'n Name) -> PathAccess<'n> {
        let mut access = self.primary.access_at(name);
        if let Some(&direct) = self.direct.as_ref().and_then(|targets| targets.get(name)) {
            access = Some(access.map_or(direct, |a| a.intersect(direct)));
        }
        for endpoint in &self.endpoints {
            if let Some(restriction) = endpoint.access_at(name) {
                access = Some(access.map_or(restriction, |a| a.intersect(restriction)));
            }
        }
        match access {
            Some(access) => PathAccess {
                origin: self.primary.origin(),
                access,
            },
            None => PathAccess {
                origin: name,
                access: self.policy.name_access(name),
            },
        }
    }
}
