use crate::wire::{ResourceRecord, message::RECORD_FIELDS_WIRE_LEN};
use core::ops::Range;

/// Location in a DNS packet, in wire order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Section {
    /// Fixed 12-byte header.
    Header,
    /// Questions.
    Question,
    /// Answers.
    Answer,
    /// Authority records.
    Authority,
    /// Additional records, including the OPT (options) record.
    Additional,
}

/// A decoded entry and its original offsets in [`CompleteMessage::as_wire`](super::CompleteMessage::as_wire).
/// Ranges are relative to the beginning of the DNS header.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WireEntry<T> {
    pub(super) value: T,
    start: u16,
    name_end: u16,
    end: u16,
}

impl<T> WireEntry<T> {
    pub(super) fn new(value: T, start: usize, name_end: usize, end: usize) -> Self {
        // The reader checks the entire packet against u16::MAX before walking it.
        debug_assert!(start < name_end && name_end <= end && end <= usize::from(u16::MAX));
        Self {
            value,
            start: start as u16,
            name_end: name_end as u16,
            end: end as u16,
        }
    }

    /// Decoded question or record.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Original encoded entry, including the name.
    #[must_use]
    pub fn range(&self) -> Range<usize> {
        usize::from(self.start)..usize::from(self.end)
    }

    /// Original question name (QNAME) or owner name, retaining compression and case.
    #[must_use]
    pub fn name_range(&self) -> Range<usize> {
        usize::from(self.start)..usize::from(self.name_end)
    }
}

impl WireEntry<ResourceRecord> {
    /// Original resource record data (RDATA). Even opaque records such as
    /// MX (mail exchange) can contain pointers into earlier sections, so
    /// these bytes cannot generally be moved to another packet offset.
    #[must_use]
    pub fn rdata_range(&self) -> Range<usize> {
        usize::from(self.name_end) + RECORD_FIELDS_WIRE_LEN..usize::from(self.end)
    }

    /// Whether the original owner ends in a compression pointer.
    #[must_use]
    pub fn owner_is_compressed(&self) -> bool {
        // A two-byte pointer replaces a suffix of one (root) or at least
        // three octets. Its size can never equal the expanded suffix size.
        self.name_range().len() != self.value.name().as_wire().len()
    }
}
