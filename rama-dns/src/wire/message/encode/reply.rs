use super::{
    EncodeError, MIN_EDNS_PAYLOAD, valid_question_type,
    writer::{Counts, Writer},
};
use crate::wire::{
    CompleteMessage, HeaderFlag, HeaderFlags, MessageHeader, Name, Question, RecordClass,
    RecordData, RecordType, ResponseCode, Section,
    message::{MIN_QUESTION_WIRE_LEN, MIN_RECORD_WIRE_LEN, RECORD_FIELDS_WIRE_LEN},
};
use core::{fmt, net::IpAddr};
use rama_core::bytes::Bytes;
use rama_utils::macros::generate_set_and_with;

impl MessageHeader {
    /// Construct a header-only FORMERR (format error), NOTIMP (not
    /// implemented), REFUSED or SERVFAIL (server failure). Use this when
    /// sections cannot be trusted, e.g. multiple questions or an unknown
    /// opcode. The header alone cannot establish transaction authentication.
    /// Use [`CompleteMessage::error_response`] for a parsed request.
    pub fn error_response(&self, code: ResponseCode) -> ErrorReply<'_> {
        ErrorReply {
            header: self,
            request: None,
            code,
            recursion_available: false,
        }
    }

    fn reply_flags(&self, code: ResponseCode) -> Result<HeaderFlags, EncodeError> {
        if self.is_response() {
            return Err(EncodeError::InvalidRequest);
        }

        // Only copy request semantics. A local responder supplies its own
        // recursion availability and makes no authority or authenticity claims.
        HeaderFlags::default()
            .with_opcode(self.opcode())
            .with_flag(HeaderFlag::Response, true)
            .with_flag(HeaderFlag::RecursionDesired, self.is_recursion_desired())
            .with_flag(HeaderFlag::CheckingDisabled, self.is_checking_disabled())
            .maybe_with_response_code(code)
            .ok_or(EncodeError::UnsupportedOperation)
    }
}

impl CompleteMessage {
    // A questionless QUERY can probe EDNS support (RFC 9619 §4). It
    // needs the normal response flags and fresh OPT, but no question.
    pub(crate) fn probe_response(&self, recursion_available: bool) -> Result<Bytes, EncodeError> {
        if self.has_transaction_signature() {
            return Err(EncodeError::Protected);
        }
        let flags = self
            .header()
            .reply_flags(ResponseCode::NoError)?
            .with_flag(HeaderFlag::RecursionAvailable, recursion_available);
        let out = Writer::new(self.header().id(), self.reply_capacity());
        self.finish_reply(out, flags, Counts::default(), 0)
    }

    /// Answer a parsed request with a fresh error, echoing only a safe
    /// question. A zero-question request stays questionless. Transaction
    /// signatures require a separate authenticated response path.
    /// Use BADVERS for an unsupported EDNS version.
    pub fn error_response(&self, code: ResponseCode) -> ErrorReply<'_> {
        ErrorReply {
            request: Some(self),
            ..self.header().error_response(code)
        }
    }

    /// Begin an unsigned local answer to a single IN (Internet class)
    /// question. The owner, type and class are fixed by the request.
    pub fn reply(&self) -> Result<ReplyBuilder<'_>, EncodeError> {
        self.reply_with_answer_capacity(1)
    }

    pub(crate) fn reply_with_answer_capacity(
        &self,
        count: usize,
    ) -> Result<ReplyBuilder<'_>, EncodeError> {
        let flags = self.header().reply_flags(ResponseCode::NoError)?;
        if self.has_transaction_signature() {
            return Err(EncodeError::Protected);
        }
        if self.edns().is_some_and(|opt| opt.version() != 0) {
            return Err(EncodeError::InvalidRequest);
        }
        let question = self
            .safe_question()
            .filter(|q| q.class() == RecordClass::IN)
            .ok_or(EncodeError::InvalidRequest)?;

        // A local set may shrink during filtering. Reserve at most a full
        // packet and let the writer check the size of the surviving records.
        let record_len = address_record_len(Some(question.name()), question.record_type());
        let capacity = self
            .reply_capacity()
            .saturating_add(count.saturating_mul(record_len))
            .min(usize::from(u16::MAX));
        let mut out = Writer::new(self.header().id(), capacity);
        out.question(question.name(), question.record_type(), question.class())?;
        Ok(ReplyBuilder {
            flags,
            request: self,
            question,
            out,
            answers: 0,
            ttl: 0,
        })
    }

    // The first question cannot be compressed. Never size a local response
    // from arbitrary additional records or the requester's advertised limit.
    fn reply_capacity(&self) -> usize {
        MessageHeader::WIRE_LEN
            + self.section_bytes(Section::Question).len()
            + usize::from(self.edns().is_some()) * MIN_RECORD_WIRE_LEN
    }

    // Admission and local replies must agree on which question can
    // safely be echoed. A questionless probe is valid too (RFC 9619).
    pub(crate) fn has_valid_query_sections(&self) -> bool {
        let header = self.header();
        // Ignore unassigned request flags (RFC 8906 §4). Fresh replies
        // start from a clean word and never copy the reserved bit.
        !header.is_truncated()
            && self.response_code().bits() == 0
            && self.answers().is_empty()
            && self.authority().is_empty()
            && self.question().is_none_or(|question| {
                valid_question_type(question.record_type())
                    && !matches!(
                        question.class(),
                        RecordClass::Reserved | RecordClass::ReservedMax | RecordClass::NONE
                    )
            })
    }

    fn safe_question(&self) -> Option<&Question> {
        let question = self.question()?;
        self.has_valid_query_sections().then_some(question)
    }

    fn finish_reply(
        &self,
        mut out: Writer<'_>,
        flags: HeaderFlags,
        mut counts: Counts,
        extended_rcode: u8,
    ) -> Result<Bytes, EncodeError> {
        if let Some(opt) = self.edns() {
            // Advertise the minimum local capacity, independent of the
            // requester's receive limit. Echo only DO (DNSSEC OK).
            out.opt(MIN_EDNS_PAYLOAD, opt.flags().outbound(), extended_rcode)?;
            counts.additional = 1;
        }
        out.finish(flags, counts)
    }
}

/// A fresh DNS error. A header-only error never inspects untrusted sections.
/// A complete request also permits a safe question and a fresh options record.
#[must_use]
pub struct ErrorReply<'a> {
    header: &'a MessageHeader,
    request: Option<&'a CompleteMessage>,
    code: ResponseCode,
    recursion_available: bool,
}

impl fmt::Debug for ErrorReply<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ErrorReply")
            .field("code", &self.code)
            .field("recursion_available", &self.recursion_available)
            .finish_non_exhaustive()
    }
}

impl ErrorReply<'_> {
    generate_set_and_with! {
        /// Advertise RA (recursion available). Defaults to false.
        pub fn recursion_available(mut self, enabled: bool) -> Self {
            self.recursion_available = enabled;
            self
        }
    }

    /// Encode a supported error without echoing any client option data.
    pub fn encode(self) -> Result<Bytes, EncodeError> {
        if self
            .request
            .is_some_and(CompleteMessage::has_transaction_signature)
        {
            return Err(EncodeError::Protected);
        }
        // BADVERS (16) needs a zero low nibble and an extension value of one in OPT.
        let code = match self.code {
            ResponseCode::FormErr
            | ResponseCode::NotImp
            | ResponseCode::Refused
            | ResponseCode::ServFail => self.code,
            ResponseCode::BADVERS if self.request.and_then(CompleteMessage::edns).is_some() => {
                ResponseCode::NoError
            }
            _ => return Err(EncodeError::UnsupportedOperation),
        };
        let flags = self
            .header
            .reply_flags(code)?
            .with_flag(HeaderFlag::RecursionAvailable, self.recursion_available);
        let capacity = self
            .request
            .map_or(MessageHeader::WIRE_LEN, CompleteMessage::reply_capacity);
        let mut out = Writer::new(self.header.id(), capacity);
        let mut counts = Counts::default();
        let Some(request) = self.request else {
            return out.finish(flags, counts);
        };

        if let Some(question) = request.safe_question() {
            out.question(question.name(), question.record_type(), question.class())?;
            counts.questions = 1;
        }
        request.finish_reply(out, flags, counts, u8::from(self.code) >> 4)
    }
}

// A root owner takes one octet. Every other answer points back to
// the question. For other types reserve the larger address width.
fn address_record_len(owner: Option<&Name>, ty: RecordType) -> usize {
    let owner_len = if owner.is_none_or(Name::is_root) {
        1
    } else {
        2
    };
    let width = if ty == RecordType::A { 4 } else { 16 };
    owner_len + RECORD_FIELDS_WIRE_LEN + width
}

/// A fresh unsigned reply. Each addition consumes the previous builder, so
/// a failed addition cannot leave a partially usable packet. Encoding is
/// synchronous and bounded by the DNS message size. All answers must
/// use the same time to live (TTL) in seconds.
#[must_use]
pub struct ReplyBuilder<'a> {
    flags: HeaderFlags,
    request: &'a CompleteMessage,
    question: &'a Question,
    out: Writer<'a>,
    answers: u16,
    ttl: u32,
}

impl<'a> ReplyBuilder<'a> {
    generate_set_and_with! {
        /// Advertise RA (recursion available). Defaults to false.
        pub fn recursion_available(mut self, enabled: bool) -> Self {
            self.flags.set_flag(HeaderFlag::RecursionAvailable, enabled);
            self
        }
    }

    /// Append an address by value. Callers can stream addresses into a reply
    /// without retaining a collection of record values.
    pub fn address(self, ttl: u32, address: IpAddr) -> Result<Self, EncodeError> {
        match (self.question.record_type(), address) {
            (RecordType::A, IpAddr::V4(ip)) => self.append(ttl, |out| out.bytes(&ip.octets())),
            (RecordType::AAAA, IpAddr::V6(ip)) => self.append(ttl, |out| out.bytes(&ip.octets())),
            _ => Err(EncodeError::WrongRecordType),
        }
    }

    /// Append one typed answer with a time to live in seconds. A service
    /// binding can answer either HTTPS or SVCB. Opaque bytes cannot be
    /// safely interpreted as a fresh answer.
    pub fn answer(self, ttl: u32, data: &'a RecordData) -> Result<Self, EncodeError> {
        let ty = self.question.record_type();
        if !matches!(
            (ty, data),
            (RecordType::A, RecordData::A(_))
                | (RecordType::AAAA, RecordData::Aaaa(_))
                | (RecordType::CNAME, RecordData::Cname(_))
                | (RecordType::NS, RecordData::Ns(_))
                | (RecordType::PTR, RecordData::Ptr(_))
                | (RecordType::DNAME, RecordData::Dname(_))
                | (RecordType::SOA, RecordData::Soa(_))
                | (RecordType::TXT, RecordData::Txt(_))
                | (
                    RecordType::HTTPS | RecordType::SVCB,
                    RecordData::ServiceBinding(_)
                )
        ) {
            return Err(EncodeError::WrongRecordType);
        }
        self.append(ttl, |out| out.data(data))
    }

    // A dynamic policy can prepare an answer before the owner is known.
    // Use the smallest possible question as its absolute work bound.
    // Exact rules must also fit the echoed name and an empty EDNS OPT.
    pub(crate) fn max_address_count(owner: Option<&Name>, address: IpAddr) -> usize {
        let ty = match address {
            IpAddr::V4(_) => RecordType::A,
            IpAddr::V6(_) => RecordType::AAAA,
        };
        let available = usize::from(u16::MAX) - MessageHeader::WIRE_LEN - MIN_QUESTION_WIRE_LEN;
        let extra = owner.map_or(0, |name| name.as_wire().len() - 1 + MIN_RECORD_WIRE_LEN);
        (available - extra) / address_record_len(owner, ty)
    }

    pub(crate) fn validate_ttl(ttl: u32) -> Result<(), EncodeError> {
        // RFC 2181 §8 restricts newly issued TTLs to 31 bits. Forwarded
        // records retain their original wire value.
        if ttl > i32::MAX as u32 {
            return Err(EncodeError::InvalidTtl);
        }
        Ok(())
    }

    fn append(
        mut self,
        ttl: u32,
        write: impl FnOnce(&mut Writer<'a>) -> Result<(), EncodeError>,
    ) -> Result<Self, EncodeError> {
        // The builder emits one owner, class and type. Both answer
        // methods therefore contribute to the same set (RFC 2181 §5.2).
        if self.answers == 0 {
            Self::validate_ttl(ttl)?;
            self.ttl = ttl;
        } else if self.ttl != ttl {
            return Err(EncodeError::InvalidTtl);
        }
        self.out.record(
            self.question.name(),
            self.question.record_type(),
            RecordClass::IN,
            ttl,
            write,
        )?;
        // Each successful record consumes at least 11 of the 65,535 octets.
        self.answers += 1;
        Ok(self)
    }

    /// Finalize section counts and emit the complete unframed reply.
    pub fn encode(self) -> Result<Bytes, EncodeError> {
        self.request.finish_reply(
            self.out,
            self.flags,
            Counts {
                questions: 1,
                answers: self.answers,
                ..Counts::default()
            },
            0,
        )
    }
}

impl fmt::Debug for ReplyBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplyBuilder")
            .field("answers", &self.answers)
            .finish_non_exhaustive()
    }
}
