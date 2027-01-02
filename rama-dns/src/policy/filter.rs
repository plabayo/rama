use super::{
    DnsAddressSource, DnsDestination, DnsPolicy,
    aliases::{AliasChain, AnswerPaths, Refuse},
};
use crate::wire::{CompleteMessage, EncodeError, RecordData};
use core::num::NonZeroU8;
use rama_core::bytes::Bytes;

impl From<EncodeError> for Refuse {
    fn from(_unsafe_edit: EncodeError) -> Self {
        Self
    }
}

pub(super) struct Filtered {
    pub(super) bytes: Bytes,
    pub(super) follow: bool,
}

pub(super) fn apply(
    policy: &impl DnsPolicy,
    alias_limit: NonZeroU8,
    chain: &mut AliasChain,
    response: &CompleteMessage,
) -> Result<Filtered, Refuse> {
    let ty = chain.record_type();
    let paths = AnswerPaths::inspect(chain, policy, usize::from(alias_limit.get()), response)?;
    let mut editor = response.edit_response()?;

    // Count only answers to this lookup. Unrelated addresses, including
    // glue, cannot make up for removing the last address of the target.
    let mut answered = false;
    let mut retained = false;
    for (index, entry) in response.records().iter().enumerate() {
        let rr = entry.value();
        let requested = index < response.answers().len()
            && rr.record_type() == ty
            && rr.name() == paths.current();
        answered |= requested;

        if let Some(ip) = rr.data().ip_addr() {
            let path = paths.access(rr.name());
            let destination = DnsDestination::new(
                path.origin,
                rr.name(),
                rr.name(),
                ip,
                DnsAddressSource::Address,
            );
            if paths.permits(&path, destination) {
                retained |= requested;
            } else {
                editor = editor.remove_address(entry)?;
            }
        } else if let Some(binding) = rr.data().as_service_binding()
            && binding.is_service_mode()
        {
            let path = paths.access(rr.name());
            let target = if binding.target().is_root() {
                rr.name()
            } else {
                binding.target()
            };
            let endpoint = (target != rr.name()).then(|| paths.access(target));
            editor = editor.retain_hints(entry, |ip| {
                endpoint.as_ref().is_none_or(|access| access.allows_ip(ip))
                    && paths.permits(
                        &path,
                        DnsDestination::new(
                            path.origin,
                            rr.name(),
                            target,
                            ip,
                            DnsAddressSource::Hint,
                        ),
                    )
            })?;
        }
    }

    if ty.is_address() && answered && !retained {
        return Err(Refuse);
    }

    // Negative answers are terminal, including a CNAME followed by an
    // empty result with a Start of Authority (SOA) record.
    let follow = paths.advanced
        && !answered
        && response.response_code().bits() == 0
        && (ty.is_address() || ty.is_service_binding())
        && !response
            .authority()
            .iter()
            .any(|entry| matches!(entry.value().data(), RecordData::Soa(_)));
    Ok(Filtered {
        bytes: editor.encode()?,
        follow,
    })
}
