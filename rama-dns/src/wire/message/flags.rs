use super::OpCode;
use crate::wire::ResponseCode;
use rama_utils::macros::generate_set_and_with;

/// One independent switch in the DNS header (RFC 1035 §4.1.1 and RFC 4035 §3).
/// The operation and response codes occupy multiple bits and have separate
/// accessors on [`HeaderFlags`]. The reserved Z bit is read-only.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[repr(u16)]
pub enum HeaderFlag {
    /// QR (query/response). Set for a response.
    Response = 1 << 15,
    /// AA (authoritative answer). The server is authoritative for the queried name.
    AuthoritativeAnswer = 1 << 10,
    /// TC (truncation). The sender shortened the message to fit a size limit.
    Truncated = 1 << 9,
    /// RD (recursion desired). The client requests recursive resolution.
    RecursionDesired = 1 << 8,
    /// RA (recursion available). The server offers recursive resolution.
    RecursionAvailable = 1 << 7,
    /// AD (authentic data). In a response the resolver asserts authenticity.
    AuthenticData = 1 << 5,
    /// CD (checking disabled). The client requests that validation be disabled.
    CheckingDisabled = 1 << 4,
}

/// The second 16-bit word of a DNS header, in host byte order.
///
/// Use [`Self::from_bits`] to retain a received word exactly, or start with
/// [`Self::default`] for a standard query. Each edit changes only its own field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct HeaderFlags(u16);

impl HeaderFlags {
    const OPCODE_SHIFT: u32 = 11;
    const OPCODE_MASK: u16 = 0x0f << Self::OPCODE_SHIFT;
    const RESERVED_Z: u16 = 1 << 6;
    const RCODE_MASK: u16 = 0x0f;

    /// Preserve all received bits, including the reserved Z bit.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self(bits)
    }

    /// The complete word for inspection or unchanged forwarding.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Reject a set Z bit before emitting a newly constructed header.
    /// The caller decides which operations it supports.
    #[must_use]
    pub const fn maybe_outbound_bits(self) -> Option<u16> {
        if self.has_reserved_bit() {
            return None;
        }
        Some(self.bits())
    }

    // A reconstructed packet must not originate a reserved bit. Unchanged
    // forwarding keeps the received word intact.
    pub(super) const fn without_reserved_bit(self) -> Self {
        Self(self.0 & !Self::RESERVED_Z)
    }

    /// Whether the sender set the reserved Z bit.
    #[must_use]
    pub const fn has_reserved_bit(self) -> bool {
        self.0 & Self::RESERVED_Z != 0
    }

    /// Whether the given flag is set.
    #[must_use]
    pub const fn contains(self, flag: HeaderFlag) -> bool {
        self.0 & flag as u16 != 0
    }

    generate_set_and_with! {
        /// Set or clear one flag without touching the other fields.
        pub const fn flag(mut self, flag: HeaderFlag, enabled: bool) -> Self {
            let mask = flag as u16;
            if enabled {
                self.0 |= mask;
            } else {
                self.0 &= !mask;
            }
            self
        }
    }

    /// Four-bit operation code (OPCODE). Zero denotes a standard query.
    #[must_use]
    pub const fn opcode(self) -> OpCode {
        // All 16 variants are declared in wire order, so the masked field
        // indexes ALL directly even in a const header accessor.
        let index = (self.0 & Self::OPCODE_MASK) >> Self::OPCODE_SHIFT;
        OpCode::ALL[index as usize]
    }

    generate_set_and_with! {
        /// Replace the operation code, including an unassigned code from a request.
        pub const fn opcode(mut self, opcode: OpCode) -> Self {
            let bits = (opcode.bits() as u16) << Self::OPCODE_SHIFT;
            self.0 = (self.0 & !Self::OPCODE_MASK) | bits;
            self
        }
    }

    /// The four-bit response code (RCODE) in the header.
    /// See [`crate::wire::CompleteMessage::response_code`] for the full code.
    #[must_use]
    pub fn response_code(self) -> ResponseCode {
        ResponseCode::from(self.rcode())
    }

    /// Replace the response code if it fits. Larger codes require an
    /// extension in the OPT (options) record and must never be truncated.
    #[must_use]
    pub fn maybe_with_response_code(self, code: ResponseCode) -> Option<Self> {
        let bits = u16::from(u8::from(code));
        if bits > Self::RCODE_MASK {
            return None;
        }
        Some(Self((self.0 & !Self::RCODE_MASK) | bits))
    }

    /// The raw low four bits of the response code.
    #[must_use]
    pub const fn rcode(self) -> u8 {
        (self.0 & Self::RCODE_MASK) as u8
    }
}
