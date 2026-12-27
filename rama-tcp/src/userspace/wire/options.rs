//! TCP option framing shared by received segments and outgoing templates.

use super::{Error, Flags};
use crate::userspace::Layout;
use rama_core::bytes::Buf;
use rama_utils::macros::enums::enum_builder;

enum_builder! {
    /// TCP option kinds understood by the codec. Unrecognized kinds retain
    /// their numeric value and use the standard length-prefixed framing.
    @U8
    pub enum OptionKind {
        /// End of the option list, followed by padding (RFC 9293 §3.2).
        End => 0,
        /// One byte of alignment padding (RFC 9293 §3.2).
        NoOperation => 1,
        /// Maximum segment size advertised during setup (RFC 9293 §3.2).
        MaxSegmentSize => 2,
        /// Receive window shift count (RFC 7323 §2).
        WindowScale => 3,
        /// Permission to send selective acknowledgments (RFC 2018 §2).
        SackPermitted => 4,
        /// One or more received sequence intervals (RFC 2018 §3).
        Sack => 5,
        /// Sender timestamp and echoed peer timestamp (RFC 7323 §3).
        Timestamp => 8,
    }
}

/// One option in wire order, without cookies, clock values or tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OptionShape {
    /// Wire kind, including unknown values.
    pub kind: OptionKind,
    /// Length in bytes. EOL includes trailing padding.
    pub len: usize,
    /// Raw MSS or window scale for this occurrence.
    pub value: Option<u16>,
}

/// A single, structurally checked TCP option in a [super::super::Layout].
/// Numeric accessors preserve the wire values before negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOption<'a>(&'a [u8]);

impl<'a> TcpOption<'a> {
    /// The complete option, including its kind and any length byte or EOL padding.
    pub fn bytes(self) -> &'a [u8] {
        self.0
    }

    /// The wire kind, including unrecognized values.
    pub fn kind(self) -> OptionKind {
        OptionKind::from(self.0[0])
    }

    /// Advertised MSS, including a zero value that negotiation would ignore.
    pub fn mss(self) -> Option<u16> {
        (self.kind() == OptionKind::MaxSegmentSize).then(|| (&self.0[2..]).get_u16())
    }

    /// Raw shift count, even when it exceeds [super::MAX_WINDOW_SCALE].
    pub fn window_scale(self) -> Option<u8> {
        (self.kind() == OptionKind::WindowScale).then(|| self.0[2])
    }

    /// Sender timestamp (TSval) and echoed timestamp (TSecr) in host order.
    pub fn timestamp(self) -> Option<(u32, u32)> {
        (self.kind() == OptionKind::Timestamp).then(|| {
            let mut values = &self.0[2..];
            (values.get_u32(), values.get_u32())
        })
    }

    /// All bytes after EOL, including nonzero padding.
    pub fn padding(self) -> Option<&'a [u8]> {
        (self.kind() == OptionKind::End).then(|| &self.0[1..])
    }

    /// Framing and advertised numeric settings suitable for comparing layouts.
    pub fn shape(self) -> OptionShape {
        OptionShape {
            kind: self.kind(),
            len: self.0.len(),
            value: self.mss().or_else(|| self.window_scale().map(u16::from)),
        }
    }
}

/// Each item includes its kind and length bytes. EOL includes all padding.
/// A framing error terminates iteration.
#[derive(Debug, Clone)]
pub struct Options<'a>(pub(in crate::userspace) &'a [u8]);

impl<'a> Options<'a> {
    /// Decode the remaining options without applying negotiation rules.
    /// Preserves the order and duplicates, including unknown options.
    #[inline]
    pub fn decoded(self) -> impl Iterator<Item = Result<TcpOption<'a>, Error>> {
        self.map(|result| result.map(TcpOption))
    }

    // Layout checks the entire sequence on construction. Reuse framing
    // without validating every known option length on each subsequent walk.
    #[inline]
    pub(in crate::userspace) fn from_layout(
        layout: &'a Layout,
    ) -> impl Iterator<Item = TcpOption<'a>> {
        let mut options = Self(layout.bytes());
        std::iter::from_fn(move || options.next_option(false)?.ok().map(TcpOption))
    }

    #[inline]
    fn next_option(&mut self, validate: bool) -> Option<Result<&'a [u8], Error>> {
        let bytes = std::mem::take(&mut self.0);
        let kind = OptionKind::from(*bytes.first()?);
        let size = match kind {
            OptionKind::End => bytes.len(),
            OptionKind::NoOperation => 1,
            _ => {
                let Some(&len) = bytes.get(1) else {
                    return Some(Err(Error::Options));
                };
                if validate && !kind.valid_len(len) {
                    return Some(Err(Error::Options));
                }
                debug_assert!(kind.valid_len(len));
                usize::from(len)
            }
        };
        let Some((option, remaining)) = bytes.split_at_checked(size) else {
            return Some(Err(Error::Options));
        };
        self.0 = remaining;
        Some(Ok(option))
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = Result<&'a [u8], Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.next_option(true)
    }
}

impl OptionKind {
    fn valid_len(self, len: u8) -> bool {
        match self {
            Self::MaxSegmentSize => len == 4,
            Self::WindowScale => len == 3,
            Self::SackPermitted => len == 2,
            Self::Sack => matches!(len, 10 | 18 | 26 | 34),
            Self::Timestamp => len == 10,
            Self::Unknown(_) => len >= 2,
            Self::End | Self::NoOperation => len == 1,
        }
    }
}

// Input retains duplicates and unusual contexts for observation. On output,
// emit each negotiated option at most once and only on a suitable segment.
pub(super) fn validate(flags: Flags, bytes: &[u8]) -> Result<(), Error> {
    // Check the default layouts without walking each option. Exact lengths
    // leave only the timestamp, MSS and scale values unconstrained by framing.
    match (bytes.len(), bytes) {
        (0, _) | (super::ALIGNED_TIMESTAMP_LEN, [1, 1, 8, 10, ..]) => Ok(()),
        (20, [2, 4, hi, lo, 4, 2, 8, 10, .., 1, 3, 3, _])
            if flags.contains(Flags::SYN) && (*hi | *lo) != 0 =>
        {
            Ok(())
        }
        _ => validate_options(flags, bytes),
    }
}

pub(super) fn validate_options(flags: Flags, bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > super::MAX_OPTIONS_LEN || !bytes.len().is_multiple_of(4) {
        return Err(Error::Options);
    }

    let mut seen = 0u16;
    for option in Options(bytes) {
        let option = option?;
        let valid = match OptionKind::from(option[0]) {
            OptionKind::End | OptionKind::NoOperation | OptionKind::Unknown(_) => continue,
            OptionKind::MaxSegmentSize => {
                flags.contains(Flags::SYN) && (&option[2..]).get_u16() != 0
            }
            OptionKind::WindowScale | OptionKind::SackPermitted => flags.contains(Flags::SYN),
            OptionKind::Timestamp => true,
            OptionKind::Sack => {
                flags.contains(Flags::ACK)
                    && !flags.contains(Flags::SYN)
                    && option[2..].as_chunks::<8>().0.iter().all(|block| {
                        let mut edges = block.as_slice();
                        let left = edges.get_u32();
                        let right = edges.get_u32();
                        matches!(right.wrapping_sub(left), 1..=0x7fff_ffff)
                    })
            }
        };

        // Only the known singleton kinds above (2 through 8) reach here.
        let bit = 1u16 << option[0];
        if !valid || seen & bit != 0 {
            return Err(Error::Options);
        }
        seen |= bit;
    }
    Ok(())
}
