use super::{
    EncodeError,
    binding::BindingChanges,
    writer::{Counts, Writer},
};
use crate::wire::{
    CompleteMessage, HeaderFlag, RecordClass, RecordData, RecordType, ResourceRecord, Section,
    ServiceBinding, WireEntry,
};
use ahash::HashSet;
use core::{fmt, net::IpAddr};
use rama_core::bytes::Bytes;
use rama_utils::macros::generate_set_and_with;

type Entry = WireEntry<ResourceRecord>;

/// Pending changes to individual records of one response. Select entries
/// directly from its answer, authority or additional section. The original
/// stays immutable. A failed mutable setter also invalidates the transaction,
/// so ignoring its result cannot publish a partially filtered answer.
///
/// The first change allocates one slot per record. Reconstruction also needs
/// the output packet, the suffix index and one section's signature keys
/// (see the [wire limits](crate::wire)). Only changed bindings own hint lists. ECH
/// (Encrypted ClientHello) lists are borrowed until encoding. This API has
/// no I/O, deadline or cancellation point. Policy, including whether the
/// last address of a family may be removed, belongs to the caller.
#[must_use]
pub struct ResponseEditor<'a> {
    message: &'a CompleteMessage,
    changes: Vec<Change<'a>>,
    failure: Option<EncodeError>,
}

enum Change<'a> {
    RemoveAddress,
    Keep,
    Binding(Box<BindingChanges<'a>>),
}

impl CompleteMessage {
    /// Start a transaction over the original entries. Use [`Self::into_wire`]
    /// directly if no inspection or editing is needed.
    pub fn edit_response(&self) -> Result<ResponseEditor<'_>, EncodeError> {
        if !self.header().is_response() {
            return Err(EncodeError::InvalidResponse);
        }
        Ok(ResponseEditor {
            message: self,
            changes: Vec::new(),
            failure: None,
        })
    }
}

impl<'a> ResponseEditor<'a> {
    // An equal value or wire offset in a different packet is not the selected
    // entry. Use its position in the original slice, even after other removals.
    fn index(&self, entry: &Entry) -> Result<usize, EncodeError> {
        self.message
            .records()
            .element_offset(entry)
            .ok_or(EncodeError::ForeignRecord)
    }

    fn slot(&mut self, index: usize) -> &mut Change<'a> {
        if self.changes.is_empty() {
            self.changes
                .resize_with(self.message.records().len(), || Change::Keep);
        }
        &mut self.changes[index]
    }

    /// Remove exactly one A (IPv4) or AAAA (IPv6) entry, even when several
    /// records have the same owner or value.
    pub fn remove_address(mut self, entry: &Entry) -> Result<Self, EncodeError> {
        let index = self.index(entry)?;
        if !matches!(entry.value().data(), RecordData::A(_) | RecordData::Aaaa(_)) {
            return Err(EncodeError::WrongRecordType);
        }
        *self.slot(index) = Change::RemoveAddress;
        Ok(self)
    }

    /// Retain matching IPv4 and IPv6 hints in order. Remove exhausted
    /// optional parameters and reject removal of mandatory ones. AliasMode
    /// parameters are ignored, as required by RFC 9460 §2.4.2.
    pub fn retain_hints(
        mut self,
        entry: &Entry,
        keep: impl FnMut(IpAddr) -> bool,
    ) -> Result<Self, EncodeError> {
        self.binding(entry, |changes, binding| {
            if binding.is_alias_mode() {
                return Ok(());
            }
            changes.retain_hints(binding, keep)
        })?;
        Ok(self)
    }

    generate_set_and_with! {
        /// Publish an ECH (Encrypted ClientHello) list with its length prefix,
        /// or remove the optional parameter with `None`. Checks list framing
        /// only. AliasMode ignores removal and rejects publication. A failed
        /// setter invalidates this editor, including earlier changes.
        pub fn ech(mut self, entry: &Entry, value: Option<&'a [u8]>) -> Result<Self, EncodeError> {
            self.update_ech(entry, value)?;
            Ok(self)
        }
    }

    fn update_ech(&mut self, entry: &Entry, value: Option<&'a [u8]>) -> Result<(), EncodeError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        let result = self.binding(entry, |changes, binding| changes.update_ech(binding, value));
        self.failure = result.err();
        result
    }

    fn binding(
        &mut self,
        entry: &Entry,
        apply: impl FnOnce(&mut BindingChanges<'a>, &ServiceBinding) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        let index = self.index(entry)?;
        let RecordData::ServiceBinding(binding) = entry.value().data() else {
            return Err(EncodeError::WrongRecordType);
        };

        // A no-op on an untouched packet must not allocate an edit table.
        if let Some(Change::Binding(changes)) = self.changes.get_mut(index) {
            apply(changes, binding)?;
            if changes.unchanged() {
                self.changes[index] = Change::Keep;
            }
        } else {
            let mut changes = BindingChanges::default();
            apply(&mut changes, binding)?;
            if !changes.unchanged() {
                *self.slot(index) = Change::Binding(Box::new(changes));
            }
        }
        Ok(())
    }

    /// Return the original shared bytes for a no-op. Otherwise rebuild all
    /// sections together, clearing authority and authentication claims.
    /// No bytes are published if any change or relocation is unsafe.
    pub fn encode(self) -> Result<Bytes, EncodeError> {
        let msg = self.message;
        if let Some(error) = self.failure {
            return Err(error);
        }
        if self
            .changes
            .iter()
            .all(|change| matches!(change, Change::Keep))
        {
            return Ok(msg.shared_wire());
        }
        if msg.has_transaction_signature() {
            return Err(EncodeError::Protected);
        }
        if msg.header().is_truncated() {
            return Err(EncodeError::InvalidResponse);
        }
        let flags = msg
            .header()
            .flags()
            .without_reserved_bit()
            .with_flag(HeaderFlag::AuthoritativeAnswer, false)
            .with_flag(HeaderFlag::AuthenticData, false);
        let mut out = Writer::new(msg.header().id(), msg.as_wire().len());
        let mut counts = Counts::default();
        if let Some(question) = msg.questions().first() {
            let q = question.value();
            out.question(q.name(), q.record_type(), q.class())?;
            counts.questions = 1;
        }

        let (answers, rest) = self.changes.split_at(msg.answers().len());
        let (authority, additional) = rest.split_at(msg.authority().len());
        counts.answers = self.section(&mut out, Section::Answer, msg.answers(), answers)?;
        counts.authority =
            self.section(&mut out, Section::Authority, msg.authority(), authority)?;
        counts.additional =
            self.section(&mut out, Section::Additional, msg.additional(), additional)?;
        out.finish(flags, counts)
    }

    fn section(
        &self,
        out: &mut Writer<'a>,
        section: Section,
        records: &'a [Entry],
        changes: &[Change<'_>],
    ) -> Result<u16, EncodeError> {
        // A signature may follow the covered data. Index once per section.
        let covered: HashSet<_> = self.message.covered_rrsets(section).collect();
        let mut count = 0;
        for (entry, change) in records.iter().zip(changes) {
            let record = entry.value();
            if !matches!(change, Change::Keep) && covered.contains(&record.rrset_key()) {
                return Err(EncodeError::Protected);
            }
            if matches!(change, Change::RemoveAddress) {
                continue;
            }
            out.record(
                record.name(),
                record.record_type(),
                record.class(),
                record.ttl(),
                |out| self.write_data(out, entry, change),
            )?;
            count += 1;
        }
        Ok(count)
    }

    fn write_data(
        &self,
        out: &mut Writer<'a>,
        entry: &'a Entry,
        change: &Change<'_>,
    ) -> Result<(), EncodeError> {
        let record = entry.value();
        if let Change::Binding(changes) = change {
            let RecordData::ServiceBinding(binding) = record.data() else {
                return Err(EncodeError::WrongRecordType);
            };
            return out.binding(binding, changes);
        }

        // Rebuild every field that may contain relative pointers. For the
        // remaining values a single copy preserves the original octets.
        match record.data() {
            data @ (RecordData::Cname(_)
            | RecordData::Ns(_)
            | RecordData::Ptr(_)
            | RecordData::Soa(_)) => out.data(data),
            RecordData::Opaque(_) if !relocatable(record) => {
                Err(EncodeError::UnsafeRelocation(record.record_type()))
            }
            _ => out.bytes(&self.message.as_wire()[entry.rdata_range()]),
        }
    }
}

// RFC 3597 §4 forbids compression in new types. Older records can embed
// offsets even if their own position does not change. Never guess from a
// pointer-shaped pair of octets in arbitrary binary data.
fn relocatable(record: &ResourceRecord) -> bool {
    if record.record_type() == RecordType::OPT {
        return true;
    }
    record.class() == RecordClass::IN
        && !matches!(
            record.record_type(),
            RecordType::MD
                | RecordType::MF
                | RecordType::MB
                | RecordType::MG
                | RecordType::MR
                | RecordType::MINFO
                | RecordType::MX
                | RecordType::RP
                | RecordType::AFSDB
                | RecordType::RT
                | RecordType::NSAP_PTR
                | RecordType::SIG
                | RecordType::PX
                | RecordType::NXT
                | RecordType::SRV
                | RecordType::NAPTR
                | RecordType::KX
                | RecordType::A6
        )
}

impl fmt::Debug for ResponseEditor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseEditor")
            .field("failure", &self.failure)
            .finish_non_exhaustive()
    }
}
