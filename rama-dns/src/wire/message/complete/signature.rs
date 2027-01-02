use super::{CompleteMessage, Section, WireEntry};
use crate::wire::message::record::RecordDataRef;
use crate::wire::{
    MessageHeader, Name, RecordClass, RecordData, RecordType, ResourceRecord, RrsetKey,
    name::{Decoder, validate_prefix},
};

impl MessageHeader {
    // The full reader can stop before it sees the signature, e.g. on
    // duplicate OPT or UPDATE. Only for a header-only error, walk the
    // declared envelopes without interpreting names or following pointers.
    // If we lose the boundary, never assume the transaction is unsigned.
    pub(crate) fn permits_unsigned_error(&self, packet: &[u8]) -> bool {
        if self.additional_count() == 0 {
            return true;
        }
        let mut offset = Self::WIRE_LEN;
        for _ in 0..self.question_count() {
            let Some(fields) = skip_name(packet, offset) else {
                return false;
            };
            offset = fields + 4;
        }
        for count in [
            self.answer_count(),
            self.authority_count(),
            self.additional_count(),
        ] {
            for _ in 0..count {
                let Some(fields) = skip_name(packet, offset) else {
                    return false;
                };
                let Ok((_, record)) = RecordDataRef::read(packet, fields) else {
                    return false;
                };
                if record.record_type == RecordType::TSIG
                    || (record.record_type == RecordType::SIG && record.rdata.starts_with(&[0, 0]))
                {
                    return false;
                }
                offset = record.offset + record.rdata.len();
            }
        }
        offset == packet.len()
    }
}

fn skip_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        match *packet.get(offset)? {
            0 => return Some(offset + 1),
            len @ 1..=63 => offset += 1 + usize::from(len),
            192..=255 => return Some(offset + 2),
            _ => return None,
        }
    }
}

impl CompleteMessage {
    /// Whether a transaction signature protects this packet.
    #[must_use]
    pub fn has_transaction_signature(&self) -> bool {
        self.additional()
            .last()
            .is_some_and(WireEntry::is_transaction_signature)
    }

    /// Look for a resource record signature (RRSIG) or legacy signature (SIG)
    /// covering this resource record set (RRset) in the given section.
    ///
    /// Each lookup takes up to one full section scan. Calling this for every
    /// record can take quadratic time. For bulk checks, build a set once
    /// with [`Self::covered_rrsets`].
    #[must_use]
    pub fn is_covered(
        &self,
        section: Section,
        owner: &Name,
        class: RecordClass,
        record_type: RecordType,
    ) -> bool {
        let key = RrsetKey {
            owner,
            class,
            record_type,
        };
        self.covered_rrsets(section).any(|covered| covered == key)
    }

    /// Scan a section once, yielding one borrowed key per resource record
    /// signature (RRSIG) or legacy signature (SIG) in wire order. Multiple
    /// signatures may cover the same set. The scan excludes transaction
    /// signatures and does not verify trust.
    ///
    /// Collect these keys into a set for repeated lookups against
    /// [`ResourceRecord::rrset_key`] in the same section.
    pub fn covered_rrsets(&self, section: Section) -> impl Iterator<Item = RrsetKey<'_>> {
        let records = match section {
            Section::Answer => self.answers(),
            Section::Authority => self.authority(),
            Section::Additional => self.additional(),
            Section::Header | Section::Question => &[],
        };

        records.iter().filter_map(|entry| {
            let record_type = entry.type_covered()?;
            if entry.is_transaction_signature() {
                return None;
            }

            Some(RrsetKey {
                record_type,
                ..entry.value.rrset_key()
            })
        })
    }
}

impl WireEntry<ResourceRecord> {
    /// Type covered by a resource record signature (RRSIG) or legacy
    /// signature (SIG). The record supplies the owner and class. A zero
    /// type on SIG identifies a transaction signature.
    #[must_use]
    pub fn type_covered(&self) -> Option<RecordType> {
        match self.value.record_type() {
            RecordType::RRSIG | RecordType::SIG => {
                let RecordData::Opaque(data) = self.value.data() else {
                    return None;
                };
                let [hi, lo, ..] = data.as_ref() else {
                    return None;
                };
                Some(RecordType::from(u16::from_be_bytes([*hi, *lo])))
            }
            _ => None,
        }
    }

    /// Detect a transaction signature (TSIG) or message signature (SIG(0)).
    /// This does not verify the signature.
    #[must_use]
    pub fn is_transaction_signature(&self) -> bool {
        self.value.record_type() == RecordType::TSIG
            || (self.value.record_type() == RecordType::SIG
                && self.type_covered() == Some(RecordType::Reserved))
    }
}

// Only walk the length-delimited fields. Algorithm and key policy belong to
// a verifier and cannot be inferred from the presence of a signature.
pub(super) fn framed(record: RecordDataRef<'_>, names: &mut Decoder<'_>) -> bool {
    if record.record_type != RecordType::TSIG {
        // RFC 4034 section 3: fixed fields, signer name and signature.
        let Some(signer) = record.rdata.get(18..) else {
            return false;
        };
        // RFC 3597 section 4 allows compressed signer names in legacy SIG.
        // RRSIG requires the uncompressed encoding (RFC 4034 section 3.1.7).
        if record.record_type == RecordType::SIG {
            return names
                .rdata(record.offset + 18, record.offset + record.rdata.len())
                .is_ok_and(|(_, len)| len < signer.len());
        }
        return validate_prefix(signer).is_ok_and(|len| len < signer.len());
    }

    // RFC 8945 section 4.2: algorithm name, time, fudge, sized MAC,
    // original ID, error and sized other data. Error replies may omit a MAC.
    let Ok(len) = validate_prefix(record.rdata) else {
        return false;
    };

    let Some([hi, lo, rest @ ..]) = record.rdata.get(len + 8..) else {
        return false;
    };
    let mac_len = usize::from(u16::from_be_bytes([*hi, *lo]));

    let Some([hi, lo, other @ ..]) = rest.get(mac_len + 4..) else {
        return false;
    };
    other.len() == usize::from(u16::from_be_bytes([*hi, *lo]))
}
