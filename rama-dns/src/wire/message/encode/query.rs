use super::{
    EncodeError, MIN_EDNS_PAYLOAD, valid_question_type,
    writer::{Counts, Writer},
};
use crate::wire::{
    EdnsFlags, HeaderFlag, HeaderFlags, MessageHeader, Name, RecordClass, RecordType,
    message::MIN_RECORD_WIRE_LEN,
};
use core::fmt;
use rama_core::bytes::Bytes;
use rama_utils::macros::generate_set_and_with;

#[derive(Clone, Copy, Debug)]
struct QueryEdns {
    udp_payload_size: u16,
    flags: EdnsFlags,
}

/// An ordinary, single-question Internet query. Recursion is requested by
/// default. No options or client state are added implicitly.
#[derive(Clone)]
#[must_use]
pub struct QueryBuilder<'a> {
    id: u16,
    name: &'a Name,
    ty: RecordType,
    flags: HeaderFlags,
    edns: Option<QueryEdns>,
}

impl<'a> QueryBuilder<'a> {
    /// Borrow the query name until encoding. Unknown ordinary types are allowed.
    pub fn new(id: u16, name: &'a Name, ty: RecordType) -> Self {
        Self {
            id,
            name,
            ty,
            flags: HeaderFlags::default().with_flag(HeaderFlag::RecursionDesired, true),
            edns: None,
        }
    }

    generate_set_and_with! {
        /// Set RD (recursion desired).
        pub fn recursion_desired(mut self, enabled: bool) -> Self {
            self.flags.set_flag(HeaderFlag::RecursionDesired, enabled);
            self
        }
    }

    generate_set_and_with! {
        /// Set CD (checking disabled).
        pub fn checking_disabled(mut self, enabled: bool) -> Self {
            self.flags.set_flag(HeaderFlag::CheckingDisabled, enabled);
            self
        }
    }

    generate_set_and_with! {
        /// Advertise a payload size and DNSSEC OK bit via version-zero EDNS
        /// (Extension Mechanisms for DNS). RFC 6891 §6.2.3 sets a 512-byte minimum.
        pub fn edns(mut self, payload: u16, flags: EdnsFlags) -> Self {
            self.edns = Some(QueryEdns {
                udp_payload_size: payload.max(MIN_EDNS_PAYLOAD),
                flags: flags.outbound(),
            });
            self
        }
    }

    /// Encode one unframed packet, preserving the spelling of the name.
    pub fn encode(self) -> Result<Bytes, EncodeError> {
        if !valid_question_type(self.ty) {
            return Err(EncodeError::UnsupportedOperation);
        }
        let capacity = MessageHeader::WIRE_LEN
            + self.name.as_wire().len()
            + 4
            + usize::from(self.edns.is_some()) * MIN_RECORD_WIRE_LEN;
        let mut out = Writer::new(self.id, capacity);
        out.question(self.name, self.ty, RecordClass::IN)?;
        if let Some(opt) = self.edns {
            out.opt(opt.udp_payload_size, opt.flags, 0)?;
        }
        out.finish(
            self.flags,
            Counts {
                questions: 1,
                additional: u16::from(self.edns.is_some()),
                ..Counts::default()
            },
        )
    }
}

impl fmt::Debug for QueryBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QueryBuilder")
            .field("ty", &self.ty)
            .field("flags", &self.flags)
            .field("edns", &self.edns)
            .finish_non_exhaustive()
    }
}
