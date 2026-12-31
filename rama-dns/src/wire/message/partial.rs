use super::{
    MIN_QUESTION_WIRE_LEN, MIN_RECORD_WIRE_LEN, MessageHeader, Question, ResourceRecord,
    bounded_capacity,
    record::{RdataError, RecordDataRef, ShortRecord},
};
use crate::wire::{
    AddressRdataParseError, NameParseError, RecordType, ServiceBindingParseError, TxtParseError,
    name::{Decoder, Input},
};
use core::fmt;
use rama_core::bytes::Bytes;

/// A parsed DNS message header, question section, and answer section.
///
/// Parsing stops after the answer section. It skips the authority and
/// additional records, including the OPT (options) record used for DNS
/// extensions (EDNS). Use
/// [`MessageHeader::authority_count`] and [`MessageHeader::additional_count`]
/// to see what was skipped.
///
/// The result stays close to the wire. Names keep their original case and
/// trailing root label, records keep their class and time to live (TTL), and no
/// section is capped or deduplicated. Normalisation and limits belong with
/// the caller.
///
/// [`Message::parse`] is lenient, because a message that goes wrong halfway
/// is still worth what precedes it. Only a message shorter than its fixed
/// header fails outright; a question or answer that cannot be decoded ends
/// the walk and everything before it is kept. [`Message::is_complete`] and
/// [`Message::incomplete_reason`] report whether the walk ended early and
/// why. A question that fails also ends it before the answer section, whose
/// start is then unknown.
///
/// [`Message::parse_strict`] instead rejects such a message, and its error
/// still hands back that same partial result through
/// [`MessageParseError::partial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    header: MessageHeader,
    questions: Box<[Question]>,
    answers: Box<[ResourceRecord]>,
    incomplete: Option<Box<MessageParseError>>,
}

impl Message {
    /// Parse one borrowed DNS message, keeping what decodes.
    ///
    /// Retained names and record data (RDATA) are copied. Use
    /// [`Message::parse_bytes`] when the caller already owns the message as
    /// [`Bytes`] and wants that RDATA to share its allocation.
    pub fn parse(message: &[u8]) -> Result<Self, MessageParseError> {
        Self::parse_with(Input::Borrowed(message))
    }

    /// Parse shared DNS bytes, keeping what decodes. Contiguous names and
    /// uninterpreted RDATA share the input. Split names are assembled.
    ///
    /// Retained slices keep the whole message allocation alive. Use [`Message::parse`]
    /// to copy out of an oversized or reused buffer.
    pub fn parse_bytes(message: &Bytes) -> Result<Self, MessageParseError> {
        Self::parse_with(Input::Shared(message))
    }

    /// Parse one borrowed DNS message, rejecting an incomplete result.
    ///
    /// A question or answer that [`Message::parse`] would stop on is an error
    /// here. The error carries everything parsed before it through
    /// [`MessageParseError::partial`].
    pub fn parse_strict(message: &[u8]) -> Result<Self, MessageParseError> {
        Self::parse(message)?.into_complete()
    }

    /// Parse shared DNS bytes, rejecting an incomplete result.
    ///
    /// This is [`Message::parse_strict`] with the sharing behaviour of
    /// [`Message::parse_bytes`].
    pub fn parse_bytes_strict(message: &Bytes) -> Result<Self, MessageParseError> {
        Self::parse_bytes(message)?.into_complete()
    }

    fn parse_with(input: Input<'_>) -> Result<Self, MessageParseError> {
        let header = MessageHeader::parse(input.bytes())?;
        let mut questions = Vec::new();
        let mut answers = Vec::new();
        // Only the fixed header is required; a section that stops early
        // leaves its reason behind instead of discarding the records before
        // it.
        let incomplete = parse_sections(input, header, &mut questions, &mut answers)
            .err()
            .map(Box::new);

        Ok(Self {
            header,
            questions: questions.into_boxed_slice(),
            answers: answers.into_boxed_slice(),
            incomplete,
        })
    }

    fn into_complete(self) -> Result<Self, MessageParseError> {
        let Some(error) = self.incomplete.as_deref().cloned() else {
            return Ok(self);
        };
        Err(error.with_partial(self))
    }

    /// Return the message's header.
    #[must_use]
    pub const fn header(&self) -> &MessageHeader {
        &self.header
    }

    /// Return the message's questions, in wire order.
    ///
    /// This holds fewer entries than [`MessageHeader::question_count`] when
    /// the walk ended early.
    #[must_use]
    pub const fn questions(&self) -> &[Question] {
        &self.questions
    }

    /// Return the message's answer records, in wire order.
    ///
    /// This holds fewer entries than [`MessageHeader::answer_count`] when the
    /// walk ended early.
    #[must_use]
    pub const fn answers(&self) -> &[ResourceRecord] {
        &self.answers
    }

    /// Return whether every question and answer the header declared was
    /// parsed.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.incomplete.is_none()
    }

    /// Return what stopped the section walk, when it stopped early.
    ///
    /// This is the error [`Message::parse_strict`] reports for the same
    /// message, without a partial message of its own.
    #[must_use]
    pub fn incomplete_reason(&self) -> Option<&MessageParseError> {
        self.incomplete.as_deref()
    }
}

/// Walk the question and answer sections, appending what decodes.
///
/// The error reports where the walk stopped; the records before that point
/// stay in `questions` and `answers`.
fn parse_sections(
    input: Input<'_>,
    header: MessageHeader,
    questions: &mut Vec<Question>,
    answers: &mut Vec<ResourceRecord>,
) -> Result<(), MessageParseError> {
    let message = input.bytes();
    let mut names = Decoder::new(input);
    let mut offset = MessageHeader::WIRE_LEN;

    questions.reserve_exact(bounded_capacity(
        header.question_count(),
        message,
        offset,
        MIN_QUESTION_WIRE_LEN,
    ));
    for index in 0..usize::from(header.question_count()) {
        let (name, name_len) = names.read(offset, message.len()).map_err(|error| {
            MessageParseError::new(MessageParseErrorKind::InvalidQuestionName { index, error })
        })?;
        offset += name_len;
        questions.push(Question::read_fields(message, offset, name).ok_or_else(|| {
            MessageParseError::new(MessageParseErrorKind::TruncatedQuestion { index })
        })?);
        offset += 4;
    }

    answers.reserve_exact(bounded_capacity(
        header.answer_count(),
        message,
        offset,
        MIN_RECORD_WIRE_LEN,
    ));
    for index in 0..usize::from(header.answer_count()) {
        let (name, name_len) = names.read(offset, message.len()).map_err(|error| {
            MessageParseError::new(MessageParseErrorKind::InvalidRecordName { index, error })
        })?;
        offset += name_len;
        let (ttl, record) = RecordDataRef::read(message, offset).map_err(|short| {
            MessageParseError::new(match short {
                ShortRecord::Fields => MessageParseErrorKind::TruncatedRecord { index },
                ShortRecord::Data {
                    rdlength,
                    available,
                } => MessageParseErrorKind::TruncatedRdata {
                    index,
                    rdlength,
                    available,
                },
            })
        })?;
        let data = record
            .decode(
                |range| input.retain(range),
                || names.read(record.offset, message.len()),
            )
            .map_err(|error| MessageParseError::rdata(index, record.record_type, error))?;
        offset = record.offset + record.rdata.len();
        answers.push(record.finish(name, ttl, data));
    }

    Ok(())
}

/// Error returned when a DNS message cannot be decoded.
///
/// Every failure except a truncated header stops a section walk part-way. The
/// strict constructors attach what they had decoded until then, so a caller
/// that rejects the message can still read its header and the records before
/// the failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageParseError {
    kind: MessageParseErrorKind,
    partial: Option<Box<Message>>,
}

impl MessageParseError {
    pub(super) const fn short_header(len: usize) -> Self {
        Self::new(MessageParseErrorKind::TruncatedHeader { len })
    }

    // Preserve the resolver's answer index and existing diagnostic messages.
    fn rdata(index: usize, record_type: RecordType, error: RdataError) -> Self {
        use MessageParseErrorKind as Kind;
        Self::new(match error {
            RdataError::Address(error) => Kind::InvalidAddressRdata { index, error },
            RdataError::Txt(error) => Kind::InvalidTxtRdata { index, error },
            RdataError::ServiceBinding(error) => Kind::InvalidServiceBindingRdata {
                index,
                record_type,
                error,
            },
            RdataError::Name(error) => Kind::InvalidRecordDataName {
                index,
                record_type,
                error,
            },
            RdataError::NameLength { rdlength, consumed } => Kind::RdataNameLengthMismatch {
                index,
                record_type,
                rdlength,
                consumed,
            },
        })
    }

    const fn new(kind: MessageParseErrorKind) -> Self {
        Self {
            kind,
            partial: None,
        }
    }

    fn with_partial(mut self, partial: Message) -> Self {
        self.partial = Some(Box::new(partial));
        self
    }

    /// Return everything decoded before this failure.
    ///
    /// Only [`Message::parse_strict`] and [`Message::parse_bytes_strict`]
    /// attach a partial message, and only once the fixed header was intact.
    /// It is exactly what [`Message::parse`] returns for the same octets.
    #[must_use]
    pub fn partial(&self) -> Option<&Message> {
        self.partial.as_deref()
    }

    /// Take ownership of everything decoded before this failure.
    #[must_use]
    pub fn into_partial(self) -> Option<Message> {
        self.partial.map(|partial| *partial)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MessageParseErrorKind {
    TruncatedHeader {
        len: usize,
    },
    TruncatedQuestion {
        index: usize,
    },
    TruncatedRecord {
        index: usize,
    },
    TruncatedRdata {
        index: usize,
        rdlength: usize,
        available: usize,
    },
    InvalidQuestionName {
        index: usize,
        error: NameParseError,
    },
    InvalidRecordName {
        index: usize,
        error: NameParseError,
    },
    InvalidRecordDataName {
        index: usize,
        record_type: RecordType,
        error: NameParseError,
    },
    RdataNameLengthMismatch {
        index: usize,
        record_type: RecordType,
        rdlength: usize,
        consumed: usize,
    },
    InvalidAddressRdata {
        index: usize,
        error: AddressRdataParseError,
    },
    InvalidTxtRdata {
        index: usize,
        error: TxtParseError,
    },
    InvalidServiceBindingRdata {
        index: usize,
        record_type: RecordType,
        error: ServiceBindingParseError,
    },
}

impl fmt::Display for MessageParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            MessageParseErrorKind::TruncatedHeader { len } => write!(
                f,
                "DNS message header requires {} octets, got {len}",
                MessageHeader::WIRE_LEN
            ),
            MessageParseErrorKind::TruncatedQuestion { index } => write!(
                f,
                "DNS question {index} ends within its QTYPE and QCLASS fields"
            ),
            MessageParseErrorKind::TruncatedRecord { index } => {
                write!(f, "DNS answer {index} ends within its record fields")
            }
            MessageParseErrorKind::TruncatedRdata {
                index,
                rdlength,
                available,
            } => write!(
                f,
                "DNS answer {index} declares {rdlength} RDATA octets but {available} remain"
            ),
            MessageParseErrorKind::InvalidQuestionName { index, error } => {
                write!(f, "DNS question {index} has an invalid name: {error}")
            }
            MessageParseErrorKind::InvalidRecordName { index, error } => {
                write!(f, "DNS answer {index} has an invalid owner name: {error}")
            }
            MessageParseErrorKind::InvalidRecordDataName {
                index,
                record_type,
                error,
            } => write!(
                f,
                "DNS answer {index} has an invalid {} RDATA name: {error}",
                record_type.variant_name()
            ),
            MessageParseErrorKind::RdataNameLengthMismatch {
                index,
                record_type,
                rdlength,
                consumed,
            } => write!(
                f,
                "DNS answer {index} declares {rdlength} {} RDATA octets but its name uses {consumed}",
                record_type.variant_name()
            ),
            MessageParseErrorKind::InvalidAddressRdata { index, error } => {
                write!(f, "DNS answer {index} has invalid address RDATA: {error}")
            }
            MessageParseErrorKind::InvalidTxtRdata { index, error } => {
                write!(f, "DNS answer {index} has invalid TXT RDATA: {error}")
            }
            MessageParseErrorKind::InvalidServiceBindingRdata {
                index,
                record_type,
                error,
            } => write!(
                f,
                "DNS answer {index} has invalid {} RDATA: {error}",
                record_type.variant_name()
            ),
        }
    }
}

impl core::error::Error for MessageParseError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.kind {
            MessageParseErrorKind::InvalidQuestionName { error, .. }
            | MessageParseErrorKind::InvalidRecordName { error, .. }
            | MessageParseErrorKind::InvalidRecordDataName { error, .. } => Some(error),
            MessageParseErrorKind::InvalidAddressRdata { error, .. } => Some(error),
            MessageParseErrorKind::InvalidTxtRdata { error, .. } => Some(error),
            MessageParseErrorKind::InvalidServiceBindingRdata { error, .. } => Some(error),
            _ => None,
        }
    }
}
