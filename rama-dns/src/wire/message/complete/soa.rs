use super::{CompleteMessageError, CompleteMessageErrorKind as Kind, Section, error::error};
use crate::wire::{Name, RdataError, RecordType, name::Decoder};

/// An IN (Internet class) SOA (Start of Authority) record describes a DNS zone.
///
/// When caching a negative answer, use the smaller of [`Self::minimum`] and
/// the record's TTL (time to live), in seconds (RFC 2308 §5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Soa {
    mname: Name,
    rname: Name,
    serial: u32,
    refresh: u32,
    retry: u32,
    expire: u32,
    minimum: u32,
}

impl Soa {
    /// MNAME, the primary name server for the zone.
    #[must_use]
    pub const fn mname(&self) -> &Name {
        &self.mname
    }

    /// RNAME, the mailbox of the person responsible for the zone, encoded as a DNS name.
    #[must_use]
    pub const fn rname(&self) -> &Name {
        &self.rname
    }

    /// Serial number identifying this version of the zone.
    #[must_use]
    pub const fn serial(&self) -> u32 {
        self.serial
    }

    /// Seconds before a secondary server checks for a newer version.
    #[must_use]
    pub const fn refresh(&self) -> u32 {
        self.refresh
    }

    /// Seconds to wait after a failed refresh before retrying.
    #[must_use]
    pub const fn retry(&self) -> u32 {
        self.retry
    }

    /// Seconds without a successful refresh before a secondary stops serving the zone.
    #[must_use]
    pub const fn expire(&self) -> u32 {
        self.expire
    }

    /// Negative caching limit in seconds.
    #[must_use]
    pub const fn minimum(&self) -> u32 {
        self.minimum
    }

    pub(super) fn read(
        names: &mut Decoder<'_>,
        section: Section,
        mut offset: usize,
        packet: &[u8],
    ) -> Result<Self, CompleteMessageError> {
        let mut name = || {
            let (name, len) = names.rdata(offset, packet.len()).map_err(|e| {
                CompleteMessageError::rdata(section, offset, RecordType::SOA, RdataError::Name(e))
            })?;
            offset += len;
            Ok(name)
        };
        let mname = name()?;
        let rname = name()?;

        // Both missing and surplus bytes point to the fixed integer block.
        let ([serial, refresh, retry, expire, minimum], []) = packet[offset..].as_chunks::<4>()
        else {
            return Err(error(section, offset, Kind::SoaLength));
        };
        Ok(Self {
            mname,
            rname,
            serial: u32::from_be_bytes(*serial),
            refresh: u32::from_be_bytes(*refresh),
            retry: u32::from_be_bytes(*retry),
            expire: u32::from_be_bytes(*expire),
            minimum: u32::from_be_bytes(*minimum),
        })
    }
}
