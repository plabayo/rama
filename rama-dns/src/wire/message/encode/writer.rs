use super::EncodeError;
use crate::wire::{
    EdnsFlags, HeaderFlags, MessageHeader, Name, RecordClass, RecordData, RecordType,
};
use ahash::HashMap;
use rama_core::bytes::Bytes;
use std::collections::hash_map::Entry;

/// Offsets refer exclusively to the new packet. Borrow expanded suffixes
/// from the input so even split names need no new allocation for indexing.
pub(super) struct Writer<'a> {
    wire: Vec<u8>,
    question: Option<&'a [u8]>,
    suffixes: HashMap<&'a [u8], u16>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Counts {
    pub(super) questions: u16,
    pub(super) answers: u16,
    pub(super) authority: u16,
    pub(super) additional: u16,
}

impl<'a> Writer<'a> {
    pub(super) fn new(id: u16, capacity: usize) -> Self {
        let mut wire = Vec::with_capacity(capacity);
        wire.extend(id.to_be_bytes());
        wire.resize(MessageHeader::WIRE_LEN, 0);
        Self {
            wire,
            question: None,
            suffixes: HashMap::default(),
        }
    }

    pub(super) fn finish(
        mut self,
        flags: HeaderFlags,
        counts: Counts,
    ) -> Result<Bytes, EncodeError> {
        let bits = flags
            .maybe_outbound_bits()
            .ok_or(EncodeError::InvalidResponse)?;
        self.wire[2..4].copy_from_slice(&bits.to_be_bytes());
        let fields = [
            counts.questions,
            counts.answers,
            counts.authority,
            counts.additional,
        ];
        let (words, _) = self.wire[4..MessageHeader::WIRE_LEN].as_chunks_mut::<2>();
        for (word, count) in words.iter_mut().zip(fields) {
            *word = count.to_be_bytes();
        }
        Ok(self.wire.into())
    }

    pub(super) fn bytes(&mut self, value: &[u8]) -> Result<(), EncodeError> {
        if value.len() > usize::from(u16::MAX) - self.wire.len() {
            return Err(EncodeError::TooLong);
        }
        self.wire.extend_from_slice(value);
        Ok(())
    }

    pub(super) fn word(&mut self, value: u16) -> Result<(), EncodeError> {
        self.bytes(&value.to_be_bytes())
    }

    // Patch lengths after writing. The enclosing packet limit also bounds
    // every nested length, including compressed resource record data.
    pub(super) fn sized(
        &mut self,
        write: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        self.word(0)?;
        let start = self.wire.len();
        write(self)?;
        let len = (self.wire.len() - start) as u16;
        self.wire[start - 2..start].copy_from_slice(&len.to_be_bytes());
        Ok(())
    }

    fn name(&mut self, name: &'a Name) -> Result<(), EncodeError> {
        // RFC 1035 §4.1.4. Match the longest byte-exact suffix, since Name
        // equality folds case. Only index actual labels, never a pointer or
        // the root. Each hop therefore adds at least one expanded label.
        const POINTER: u16 = 0xc000;
        const MAX_OFFSET: usize = 0x3fff;

        if name.is_root() {
            return self.bytes(&[0]);
        }

        // Most address replies only repeat the question name. Allocate the
        // suffix dictionary when we first encounter a different name.
        let mut suffix = name.as_wire();
        if let Some(question) = self.question {
            if suffix == question {
                return self.word(POINTER | MessageHeader::WIRE_LEN as u16);
            }
            self.index_question(question);
            self.question = None;
        }

        while suffix[0] != 0 {
            let offset = self.wire.len();
            match self.suffixes.entry(suffix) {
                Entry::Occupied(entry) => {
                    let pointer = POINTER | *entry.get();
                    return self.word(pointer);
                }
                Entry::Vacant(entry) if offset <= MAX_OFFSET => {
                    entry.insert(offset as u16);
                }
                Entry::Vacant(_) => {}
            }
            let (label, rest) = suffix.split_at(1 + usize::from(suffix[0]));
            self.bytes(label)?;
            suffix = rest;
        }
        self.bytes(suffix)
    }

    fn index_question(&mut self, mut suffix: &'a [u8]) {
        let mut offset = MessageHeader::WIRE_LEN;
        while suffix[0] != 0 {
            self.suffixes.insert(suffix, offset as u16);
            let len = 1 + usize::from(suffix[0]);
            offset += len;
            suffix = &suffix[len..];
        }
    }

    pub(super) fn question(
        &mut self,
        name: &'a Name,
        ty: RecordType,
        class: RecordClass,
    ) -> Result<(), EncodeError> {
        debug_assert_eq!(self.wire.len(), MessageHeader::WIRE_LEN);
        self.bytes(name.as_wire())?;
        self.question = Some(name.as_wire());
        self.fields(ty, class)
    }

    fn fields(&mut self, ty: RecordType, class: RecordClass) -> Result<(), EncodeError> {
        self.word(ty.into())?;
        self.word(class.into())
    }

    pub(super) fn record(
        &mut self,
        name: &'a Name,
        ty: RecordType,
        class: RecordClass,
        ttl: u32,
        write: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        self.name(name)?;
        self.fields(ty, class)?;
        self.bytes(&ttl.to_be_bytes())?;
        self.sized(write)
    }

    pub(super) fn data(&mut self, data: &'a RecordData) -> Result<(), EncodeError> {
        match data {
            RecordData::A(ip) => self.bytes(&ip.octets()),
            RecordData::Aaaa(ip) => self.bytes(&ip.octets()),
            RecordData::Cname(name) | RecordData::Ns(name) | RecordData::Ptr(name) => {
                self.name(name)
            }
            RecordData::Dname(name) => self.bytes(name.as_wire()),
            RecordData::Soa(soa) => {
                self.name(soa.mname())?;
                self.name(soa.rname())?;
                for field in [
                    soa.serial(),
                    soa.refresh(),
                    soa.retry(),
                    soa.expire(),
                    soa.minimum(),
                ] {
                    self.bytes(&field.to_be_bytes())?;
                }
                Ok(())
            }
            RecordData::Txt(txt) => self.bytes(txt.as_wire()),
            RecordData::ServiceBinding(binding) => self.binding(binding, &Default::default()),
            // Only the reconstruction path can authorize opaque data.
            RecordData::Opaque(_) => Err(EncodeError::WrongRecordType),
        }
    }

    // Fresh version-zero OPT (options) record. Never reflect client options.
    pub(super) fn opt(
        &mut self,
        payload: u16,
        flags: EdnsFlags,
        extended_rcode: u8,
    ) -> Result<(), EncodeError> {
        self.bytes(&[0])?;
        self.word(RecordType::OPT.into())?;
        self.word(payload)?;
        self.bytes(&[extended_rcode, 0])?;
        self.word(flags.bits())?;
        self.word(0)
    }
}
