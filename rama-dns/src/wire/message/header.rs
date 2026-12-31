use super::{HeaderFlag, HeaderFlags, MessageParseError, OpCode};
use crate::wire::ResponseCode;

/// The fixed twelve-octet header of a DNS message.
///
/// RFC 1035 Section 4.1.1 defines the identifier, the flag word, and the four
/// section counts. The counts describe the message as sent; they are not a
/// promise that every counted record is present or well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MessageHeader {
    id: u16,
    flags: HeaderFlags,
    question_count: u16,
    answer_count: u16,
    authority_count: u16,
    additional_count: u16,
}

impl MessageHeader {
    /// Wire length of a DNS message header in octets.
    pub const WIRE_LEN: usize = 12;

    /// Parse the fixed header at the start of a DNS message.
    ///
    /// Octets beyond the header are ignored, so this also inspects a message
    /// whose sections are unparsed, truncated, or not yet received.
    pub fn parse(message: &[u8]) -> Result<Self, MessageParseError> {
        let Some(header) = message.get(..Self::WIRE_LEN) else {
            return Err(MessageParseError::short_header(message.len()));
        };
        Ok(Self {
            id: u16::from_be_bytes([header[0], header[1]]),
            flags: HeaderFlags::from_bits(u16::from_be_bytes([header[2], header[3]])),
            question_count: u16::from_be_bytes([header[4], header[5]]),
            answer_count: u16::from_be_bytes([header[6], header[7]]),
            authority_count: u16::from_be_bytes([header[8], header[9]]),
            additional_count: u16::from_be_bytes([header[10], header[11]]),
        })
    }

    /// Return the message identifier that pairs a response with its query.
    #[must_use]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Inspect individual bits and fields without losing the raw flag word.
    /// Use [`HeaderFlags::bits`] to obtain the original `u16`.
    #[must_use]
    pub const fn flags(&self) -> HeaderFlags {
        self.flags
    }

    /// Return whether the query/response (QR) bit marks this message as a response.
    #[must_use]
    pub const fn is_response(&self) -> bool {
        self.flags.contains(HeaderFlag::Response)
    }

    /// Return the four-bit operation code. Use [`OpCode::bits`] for the
    /// unshifted `u8` value.
    #[must_use]
    pub const fn opcode(&self) -> OpCode {
        self.flags.opcode()
    }

    /// Return whether the answering server is authoritative for the name.
    #[must_use]
    pub const fn is_authoritative(&self) -> bool {
        self.flags.contains(HeaderFlag::AuthoritativeAnswer)
    }

    /// Return whether the sender set the truncation (TC) bit.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.flags.contains(HeaderFlag::Truncated)
    }

    /// Return whether the query asked the server to recurse.
    #[must_use]
    pub const fn is_recursion_desired(&self) -> bool {
        self.flags.contains(HeaderFlag::RecursionDesired)
    }

    /// Return whether the server offers recursion.
    #[must_use]
    pub const fn is_recursion_available(&self) -> bool {
        self.flags.contains(HeaderFlag::RecursionAvailable)
    }

    /// Return the RFC 4035 authentic-data bit.
    #[must_use]
    pub const fn is_authentic_data(&self) -> bool {
        self.flags.contains(HeaderFlag::AuthenticData)
    }

    /// Return the RFC 4035 checking-disabled bit.
    #[must_use]
    pub const fn is_checking_disabled(&self) -> bool {
        self.flags.contains(HeaderFlag::CheckingDisabled)
    }

    /// Return the response code held by the header's low four bits.
    ///
    /// See [`crate::wire::CompleteMessage::response_code`] for the full code
    /// including the DNS extension (EDNS) bits. A transaction signature
    /// (TSIG) carries its own error field.
    #[must_use]
    pub fn response_code(&self) -> ResponseCode {
        self.flags.response_code()
    }

    /// Return the declared question count (QDCOUNT).
    #[must_use]
    pub const fn question_count(&self) -> u16 {
        self.question_count
    }

    /// Return the declared answer count (ANCOUNT).
    #[must_use]
    pub const fn answer_count(&self) -> u16 {
        self.answer_count
    }

    /// Return the declared authority count (NSCOUNT).
    ///
    /// [`super::Message`] never parses that section; this reports what it skipped.
    #[must_use]
    pub const fn authority_count(&self) -> u16 {
        self.authority_count
    }

    /// Return the declared additional count (ARCOUNT).
    ///
    /// [`super::Message`] never parses that section; this reports what it skipped.
    #[must_use]
    pub const fn additional_count(&self) -> u16 {
        self.additional_count
    }
}
