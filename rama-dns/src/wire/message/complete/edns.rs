use crate::wire::ResourceRecord;

/// Extension mechanisms for DNS (EDNS) carried by the OPT (options) record.
/// Option values are available as raw bytes in wire order.
#[derive(Clone, Copy, Debug)]
pub struct Edns<'a> {
    udp_payload_size: u16,
    extended_rcode: u8,
    version: u8,
    flags: EdnsFlags,
    options: &'a [u8],
}

impl<'a> Edns<'a> {
    /// Raw advertised UDP payload size before applying a local limit.
    #[must_use]
    pub const fn udp_payload_size(&self) -> u16 {
        self.udp_payload_size
    }

    /// Upper eight bits of the twelve-bit response code.
    #[must_use]
    pub const fn extended_rcode(&self) -> u8 {
        self.extended_rcode
    }

    /// EDNS version.
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// All sixteen flag bits, including DO (DNSSEC OK).
    #[must_use]
    pub const fn flags(&self) -> EdnsFlags {
        self.flags
    }

    pub(super) fn from_opt(record: &ResourceRecord, options: &'a [u8]) -> Self {
        let [extended_rcode, version, hi, lo] = record.ttl().to_be_bytes();
        Self {
            udp_payload_size: record.class().into(),
            extended_rcode,
            version,
            flags: EdnsFlags(u16::from_be_bytes([hi, lo])),
            options,
        }
    }

    /// Whether the DO (DNSSEC OK) bit is set. See [`EdnsFlags::DNSSEC_OK`].
    #[must_use]
    pub const fn dnssec_ok(&self) -> bool {
        self.flags.dnssec_ok()
    }

    /// Option codes and raw values in wire order, including unknown and
    /// repeated options. The complete reader has checked all lengths.
    pub fn options(&self) -> impl Iterator<Item = (u16, &'a [u8])> {
        let mut rest = self.options;
        core::iter::from_fn(move || {
            let (code, value, tail) = option(rest)?;
            rest = tail;
            Some((code, value))
        })
    }
}

fn option(bytes: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (&[a, b, c, d], rest) = bytes.split_first_chunk()?;
    let (value, tail) = rest.split_at_checked(usize::from(u16::from_be_bytes([c, d])))?;
    Some((u16::from_be_bytes([a, b]), value, tail))
}

/// Validate once during the section walk. Keep options in place until requested.
pub(super) fn validate_options(mut rest: &[u8]) -> Result<(), usize> {
    let len = rest.len();
    while !rest.is_empty() {
        let (_, _, tail) = option(rest).ok_or(len - rest.len())?;
        rest = tail;
    }
    Ok(())
}

/// Flags in the OPT (options) record, separate from the DNS header flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EdnsFlags(u16);

impl EdnsFlags {
    /// The DO (DNSSEC OK) bit signals support for DNS Security Extensions (DNSSEC).
    pub const DNSSEC_OK: Self = Self(0x8000);

    /// The received bits including unknown extensions.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Whether the sender set the DO (DNSSEC OK) bit.
    #[must_use]
    pub const fn dnssec_ok(self) -> bool {
        self.0 & Self::DNSSEC_OK.0 != 0
    }
}
