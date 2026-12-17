//! TCP option framing shared by received segments and outgoing templates.

use super::{Error, Flags};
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

/// Each item includes its kind and length bytes. EOL includes all padding.
/// A framing error terminates iteration.
#[derive(Debug, Clone)]
pub struct Options<'a>(pub(in crate::userspace) &'a [u8]);

impl<'a> Iterator for Options<'a> {
    type Item = Result<&'a [u8], Error>;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let bytes = std::mem::take(&mut self.0);
        let kind = OptionKind::from(*bytes.first()?);
        let size = match kind {
            OptionKind::End => bytes.len(),
            OptionKind::NoOperation => 1,
            _ => {
                let Some(&len) = bytes.get(1) else {
                    return Some(Err(Error::Options));
                };
                if !kind.valid_len(len) {
                    return Some(Err(Error::Options));
                }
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
        (0, _) | (12, [1, 1, 8, 10, ..]) => Ok(()),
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
