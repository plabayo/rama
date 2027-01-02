use core::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ops::Range,
};

use rama_core::bytes::Bytes;

use crate::wire::{
    AddressRdataParseError, Name, NameParseError, RecordClass, RecordType, ServiceBinding,
    ServiceBindingParseError, Txt, TxtParseError, parse_a_rdata, parse_aaaa_rdata,
};

use super::{RECORD_FIELDS_WIRE_LEN, complete::Soa, field};

/// One entry of a DNS message's question section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    name: Name,
    record_type: RecordType,
    class: RecordClass,
}

impl Question {
    /// Return the queried name (QNAME), with compression already resolved.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// Return the queried record type (QTYPE).
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        self.record_type
    }

    /// Return the queried class (QCLASS).
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }
}

/// One resource record in wire order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    name: Name,
    record_type: RecordType,
    class: RecordClass,
    ttl: u32,
    data: RecordData,
}

impl ResourceRecord {
    /// Return the record's owner name, with compression already resolved.
    #[must_use]
    pub const fn name(&self) -> &Name {
        &self.name
    }

    /// Return the record's type, which also labels opaque RDATA.
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        self.record_type
    }

    /// Return the record's class.
    #[must_use]
    pub const fn class(&self) -> RecordClass {
        self.class
    }

    /// The set this record belongs to. For a signature this identifies
    /// the signature record itself, independently of the set it covers.
    #[must_use]
    pub const fn rrset_key(&self) -> RrsetKey<'_> {
        RrsetKey {
            owner: self.name(),
            class: self.class(),
            record_type: self.record_type(),
        }
    }

    /// Return the record's time to live (TTL), in seconds.
    ///
    /// The wire field is unsigned here. RFC 2181 Section 8 treats a TTL whose
    /// top bit is set as zero; that policy belongs with the cache.
    #[must_use]
    pub const fn ttl(&self) -> u32 {
        self.ttl
    }

    /// Return the decoded resource record data (RDATA).
    #[must_use]
    pub const fn data(&self) -> &RecordData {
        &self.data
    }
}

/// Identity of one resource record set (RRset) within a DNS section. Names are
/// borrowed, and their equality and hashing are ASCII case-insensitive.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RrsetKey<'a> {
    pub(super) record_type: RecordType,
    pub(super) class: RecordClass,
    pub(super) owner: &'a Name,
}

impl<'a> RrsetKey<'a> {
    /// Owner of the records in this set.
    #[must_use]
    pub const fn owner(self) -> &'a Name {
        self.owner
    }

    /// The class shared by the records.
    #[must_use]
    pub const fn class(self) -> RecordClass {
        self.class
    }

    /// The type of the records in the set.
    #[must_use]
    pub const fn record_type(self) -> RecordType {
        self.record_type
    }
}

/// Decoded resource record data (RDATA).
///
/// The reader decodes supported types in the Internet class ([`RecordClass::IN`]).
/// Other classes and unsupported types retain their bytes in [`RecordData::Opaque`]
/// and their type in [`ResourceRecord::record_type`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordData {
    /// An IPv4 host address from an [`RecordType::A`] record.
    A(Ipv4Addr),
    /// An IPv6 host address from an [`RecordType::AAAA`] record.
    Aaaa(Ipv6Addr),
    /// The canonical name (CNAME) of an alias.
    Cname(Name),
    /// An uncompressed target for a subtree alias (DNAME), decoded by the complete reader.
    Dname(Name),
    /// Start of Authority (SOA) metadata, decoded by the complete reader.
    Soa(Box<Soa>),
    /// The name of an authoritative name server (NS).
    Ns(Name),
    /// A pointer (PTR) record's target name.
    Ptr(Name),
    /// The character strings in one text (TXT) record.
    Txt(Txt),
    /// An [`RecordType::SVCB`] or [`RecordType::HTTPS`] service binding.
    ServiceBinding(ServiceBinding),
    /// Uninterpreted RDATA of a type or class this parser does not decode.
    Opaque(Bytes),
}

impl RecordData {
    /// The decoded address, preserving the wire family of mapped addresses.
    #[must_use]
    pub const fn ip_addr(&self) -> Option<IpAddr> {
        match self {
            Self::A(ip) => Some(IpAddr::V4(*ip)),
            Self::Aaaa(ip) => Some(IpAddr::V6(*ip)),
            _ => None,
        }
    }

    /// Borrow a decoded HTTPS or service binding (SVCB) record.
    #[must_use]
    pub const fn as_service_binding(&self) -> Option<&ServiceBinding> {
        match self {
            Self::ServiceBinding(binding) => Some(binding),
            _ => None,
        }
    }
}

impl Question {
    pub(super) fn read_fields(message: &[u8], offset: usize, name: Name) -> Option<Self> {
        let fields = field(message, offset, 4)?;
        Some(Self {
            name,
            record_type: RecordType::from(u16::from_be_bytes([fields[0], fields[1]])),
            class: RecordClass::from(u16::from_be_bytes([fields[2], fields[3]])),
        })
    }
}

/// One record's RDATA, located within its message.
#[derive(Clone, Copy)]
pub(super) struct RecordDataRef<'a> {
    pub(super) offset: usize,
    pub(super) rdata: &'a [u8],
    pub(super) record_type: RecordType,
    pub(super) class: RecordClass,
}

impl<'a> RecordDataRef<'a> {
    pub(super) fn read(message: &'a [u8], offset: usize) -> Result<(u32, Self), ShortRecord> {
        let Some(fields) = field(message, offset, RECORD_FIELDS_WIRE_LEN) else {
            return Err(ShortRecord::Fields);
        };
        let record_type = RecordType::from(u16::from_be_bytes([fields[0], fields[1]]));
        let class = RecordClass::from(u16::from_be_bytes([fields[2], fields[3]]));
        let ttl = u32::from_be_bytes([fields[4], fields[5], fields[6], fields[7]]);
        let rdlength = usize::from(u16::from_be_bytes([fields[8], fields[9]]));
        let offset = offset + RECORD_FIELDS_WIRE_LEN;

        let Some(rdata) = field(message, offset, rdlength) else {
            return Err(ShortRecord::Data {
                rdlength,
                available: message.len() - offset,
            });
        };
        Ok((
            ttl,
            Self {
                offset,
                rdata,
                record_type,
                class,
            },
        ))
    }

    pub(super) fn finish(self, name: Name, ttl: u32, data: RecordData) -> ResourceRecord {
        ResourceRecord {
            name,
            record_type: self.record_type,
            class: self.class,
            ttl,
            data,
        }
    }

    /// The two readers share the value decoder but enforce different limits
    /// on compressed names and retain the original bytes differently.
    pub(super) fn decode(
        self,
        retain: impl FnOnce(Range<usize>) -> Bytes,
        decode_name: impl FnOnce() -> Result<(Name, usize), NameParseError>,
    ) -> Result<RecordData, RdataError> {
        let data = self.rdata;
        let raw = || retain(self.offset..self.offset + data.len());
        if self.class != RecordClass::IN {
            return Ok(RecordData::Opaque(raw()));
        }

        let name = || {
            let (name, consumed) = decode_name().map_err(RdataError::Name)?;
            if consumed != data.len() {
                return Err(RdataError::NameLength {
                    rdlength: data.len(),
                    consumed,
                });
            }
            Ok(name)
        };

        Ok(match self.record_type {
            RecordType::A => RecordData::A(parse_a_rdata(data).map_err(RdataError::Address)?),
            RecordType::AAAA => {
                RecordData::Aaaa(parse_aaaa_rdata(data).map_err(RdataError::Address)?)
            }
            RecordType::CNAME => RecordData::Cname(name()?),
            RecordType::NS => RecordData::Ns(name()?),
            RecordType::PTR => RecordData::Ptr(name()?),
            RecordType::TXT => RecordData::Txt(Txt::from_bytes(raw()).map_err(RdataError::Txt)?),
            RecordType::SVCB | RecordType::HTTPS => RecordData::ServiceBinding(
                ServiceBinding::parse_rdata_bytes(&raw()).map_err(RdataError::ServiceBinding)?,
            ),
            _ => RecordData::Opaque(raw()),
        })
    }
}

pub(super) enum ShortRecord {
    Fields,
    Data { rdlength: usize, available: usize },
}

/// A malformed typed record value, independent of the containing section.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RdataError {
    /// Invalid IPv4 or IPv6 length.
    Address(AddressRdataParseError),
    /// Malformed name.
    Name(NameParseError),
    /// A single name must occupy the entire value.
    NameLength {
        /// Declared size.
        rdlength: usize,
        /// Encoded name size.
        consumed: usize,
    },
    /// Invalid TXT strings.
    Txt(TxtParseError),
    /// Invalid SVCB or HTTPS binding.
    ServiceBinding(ServiceBindingParseError),
}

impl fmt::Display for RdataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(e) => e.fmt(f),
            Self::Name(e) => e.fmt(f),
            Self::NameLength { rdlength, consumed } => {
                write!(f, "name uses {consumed} of {rdlength} RDATA octets")
            }
            Self::Txt(e) => e.fmt(f),
            Self::ServiceBinding(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for RdataError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Address(e) => Some(e),
            Self::Name(e) => Some(e),
            Self::NameLength { .. } => None,
            Self::Txt(e) => Some(e),
            Self::ServiceBinding(e) => Some(e),
        }
    }
}
