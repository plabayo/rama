use super::{
    CompleteMessage, CompleteMessageError, CompleteMessageErrorKind as Kind, Section, Soa,
    WireEntry, edns::validate_options, error::error, signature,
};
use crate::wire::{
    MessageHeader, Name, OpCode, Question, RdataError, RecordClass, RecordData, RecordType,
    ResourceRecord,
    message::{
        MIN_RECORD_WIRE_LEN, RECORD_FIELDS_WIRE_LEN, bounded_capacity,
        record::{RecordDataRef, ShortRecord},
    },
    name::{Decoder, Input},
};
use rama_core::bytes::Bytes;

pub(super) fn header(packet: &[u8]) -> Result<MessageHeader, CompleteMessageError> {
    if packet.len() > usize::from(u16::MAX) {
        return Err(error(Section::Header, 0, Kind::TooLong));
    }

    let header = MessageHeader::parse(packet)
        .map_err(|_short_header| error(Section::Header, packet.len(), Kind::Truncated))?;
    if header.opcode() != OpCode::Query {
        return Err(error(
            Section::Header,
            2,
            Kind::UnsupportedOpcode(header.opcode()),
        ));
    }

    // RFC 9619 permits zero questions. Reject multiple questions before
    // touching their names, even if the second one is incomplete.
    if header.question_count() > 1 {
        return Err(error(Section::Header, 4, Kind::MultipleQuestions));
    }
    Ok(header)
}

pub(super) fn parse(
    wire: Bytes,
    header: MessageHeader,
) -> Result<CompleteMessage, CompleteMessageError> {
    let mut reader = Reader {
        wire: &wire,
        names: Decoder::new(Input::Complete(&wire)),
        offset: MessageHeader::WIRE_LEN,
    };
    let question = (header.question_count() == 1)
        .then(|| reader.question())
        .transpose()?;

    // A single allocation covers all three sections. Never reserve from
    // untrusted counts alone, even for a packet that will fail the walk.
    let sections = [
        (Section::Answer, header.answer_count()),
        (Section::Authority, header.authority_count()),
        (Section::Additional, header.additional_count()),
    ];
    let total = sections
        .iter()
        .fold(0u16, |n, (_, count)| n.saturating_add(*count));
    let mut records = Vec::with_capacity(bounded_capacity(
        total,
        &wire,
        reader.offset,
        MIN_RECORD_WIRE_LEN,
    ));
    let mut opt = None;

    for (section, count) in sections {
        for index in 0..count {
            let entry = reader.record(section, index + 1 == count)?;
            if entry.value.record_type() == RecordType::OPT && opt.replace(records.len()).is_some()
            {
                return Err(error(section, entry.range().start, Kind::DuplicateOpt));
            }
            records.push(entry);
        }
    }

    // Only publish decoded entries after the entire tail has been validated.
    if reader.offset != wire.len() {
        return Err(error(
            Section::Additional,
            reader.offset,
            Kind::TrailingData,
        ));
    }
    Ok(CompleteMessage {
        wire,
        header,
        question,
        records: records.into_boxed_slice(),
        opt,
    })
}

struct Reader<'a> {
    wire: &'a Bytes,
    names: Decoder<'a>,
    offset: usize,
}

impl Reader<'_> {
    fn owner(&mut self, section: Section) -> Result<Name, CompleteMessageError> {
        let (name, len) = self.names.read(self.offset, self.wire.len()).map_err(|e| {
            let kind = if e.is_truncated() {
                Kind::Truncated
            } else {
                Kind::Name(e)
            };
            error(section, self.offset, kind)
        })?;
        self.offset += len;
        Ok(name)
    }

    fn question(&mut self) -> Result<WireEntry<Question>, CompleteMessageError> {
        let start = self.offset;
        let name = self.owner(Section::Question)?;
        let fields = self.offset;
        let question = Question::read_fields(self.wire, fields, name)
            .ok_or_else(|| error(Section::Question, fields, Kind::Truncated))?;
        self.offset += 4;
        Ok(WireEntry::new(question, start, fields, self.offset))
    }

    fn record(
        &mut self,
        section: Section,
        last: bool,
    ) -> Result<WireEntry<ResourceRecord>, CompleteMessageError> {
        let start = self.offset;
        let name = self.owner(section)?;
        let fields = self.offset;
        let (ttl, record) = RecordDataRef::read(self.wire, fields).map_err(|short| {
            let at = match short {
                ShortRecord::Fields => fields,
                ShortRecord::Data { .. } => fields + RECORD_FIELDS_WIRE_LEN,
            };
            error(section, at, Kind::Truncated)
        })?;

        let end = record.offset + record.rdata.len();
        let data = self.data(section, record, end)?;
        let entry = WireEntry::new(record.finish(name, ttl, data), start, fields, end);

        match record.record_type {
            RecordType::OPT => {
                if section != Section::Additional
                    || !entry.value.name().is_root()
                    || fields - start != 1
                {
                    return Err(error(section, start, Kind::InvalidOpt));
                }
                validate_options(record.rdata)
                    .map_err(|at| error(section, record.offset + at, Kind::InvalidOption))?;
            }
            RecordType::SIG | RecordType::RRSIG | RecordType::TSIG => {
                // A transaction signature must be the final additional record.
                if entry.is_transaction_signature() && (section != Section::Additional || !last) {
                    return Err(error(section, start, Kind::SignaturePlacement));
                }
                if !signature::framed(record, &mut self.names) {
                    return Err(error(section, record.offset, Kind::InvalidSignature));
                }
            }
            _ => {}
        }

        self.offset = end;
        Ok(entry)
    }

    fn data(
        &mut self,
        section: Section,
        record: RecordDataRef<'_>,
        end: usize,
    ) -> Result<RecordData, CompleteMessageError> {
        // RDLENGTH limits the encoded bytes, even when a name can point back
        // into a different section. DNAME requires an uncompressed target.
        let start = record.offset;
        let invalid =
            |source| CompleteMessageError::rdata(section, start, record.record_type, source);

        match (record.class, record.record_type) {
            (RecordClass::IN, RecordType::DNAME) => Name::from_rdata(self.wire, start..end)
                .map(RecordData::Dname)
                .map_err(|e| invalid(RdataError::Name(e.in_rdata()))),
            (RecordClass::IN, RecordType::SOA) => {
                let soa = Soa::read(&mut self.names, section, start, &self.wire[..end])?;
                Ok(RecordData::Soa(Box::new(soa)))
            }
            _ => record
                .decode(
                    |range| self.wire.slice(range),
                    || self.names.rdata(start, end),
                )
                .map_err(invalid),
        }
    }
}
