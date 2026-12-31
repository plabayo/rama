use super::HeaderFlags;
use rama_utils::macros::enums::enum_builder;

enum_builder! {
    /// A DNS response code (RCODE) from the IANA DNS RCODEs registry.
    ///
    /// The header carries the low four bits. Extension mechanisms for DNS
    /// (EDNS) supply eight more bits (see [`super::CompleteMessage::response_code`]).
    /// Transaction signatures (TSIG) carry a separate error field.
    /// [`ResponseCode::Unknown`] retains unassigned and private-use values.
    ///
    /// This list reflects a snapshot of the [IANA DNS RCODEs registry] taken on
    /// 2026-09-16, restricted to the values that fit the octet this enum
    /// stores. The registry reserves everything up to 65535 for future use.
    ///
    /// [IANA DNS RCODEs registry]: https://www.iana.org/assignments/dns-parameters/dns-parameters.xhtml#dns-parameters-6
    #[non_exhaustive]
    #[allow(clippy::upper_case_acronyms)]
    @U8
    pub enum ResponseCode {
        /// Reports that no error occurred.
        NoError => 0,
        /// Reports that the server could not interpret the query.
        FormErr => 1,
        /// Reports a failure that prevented the server from answering.
        ServFail => 2,
        /// Reports that the queried name does not exist.
        NXDomain => 3,
        /// Reports that the server does not implement the requested query.
        NotImp => 4,
        /// Reports that policy prevented the server from answering.
        Refused => 5,
        /// Reports that a name exists that the update required to be absent.
        YXDomain => 6,
        /// Reports that an RRset exists that the update required to be absent.
        YXRRSet => 7,
        /// Reports that an RRset the update required to be present is absent.
        NXRRSet => 8,
        /// Reports an unauthorized update, or a server not authoritative for
        /// the zone.
        NotAuth => 9,
        /// Reports a name outside the zone named in the update.
        NotZone => 10,
        /// Reports a DSO-TYPE that the server does not implement.
        DSOTYPENI => 11,
        /// Reports an unsupported EDNS version, and a bad TSIG signature.
        ///
        /// The registry assigns this value twice: `BADVERS` for EDNS and
        /// `BADSIG` for TSIG. Which one applies follows from the extension
        /// that carried the code.
        BADVERS => 16,
        /// Reports a key not recognized by the server.
        BADKEY => 17,
        /// Reports a signature outside its validity window.
        BADTIME => 18,
        /// Reports a bad TKEY mode.
        BADMODE => 19,
        /// Reports a duplicate key name.
        BADNAME => 20,
        /// Reports an algorithm that the server does not support.
        BADALG => 21,
        /// Reports a truncated TSIG message authentication code.
        BADTRUNC => 22,
        /// Reports a bad or missing server cookie.
        BADCOOKIE => 23,
    }
}

/// The twelve-bit response code including the DNS extension (EDNS) bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ExtendedResponseCode(u16);

impl ExtendedResponseCode {
    /// Combine the upper eight bits from the OPT (options) record with the
    /// four bits in the header.
    #[must_use]
    pub const fn from_parts(flags: HeaderFlags, extension: u8) -> Self {
        Self(((extension as u16) << 4) | flags.rcode() as u16)
    }

    /// The complete value, including codes too large for [`ResponseCode`].
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Convert to the existing octet-sized type only when lossless.
    #[must_use]
    pub fn maybe_response_code(self) -> Option<ResponseCode> {
        u8::try_from(self.0).ok().map(ResponseCode::from)
    }
}
