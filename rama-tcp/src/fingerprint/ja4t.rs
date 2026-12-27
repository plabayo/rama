use super::{FingerprintError, is_syn_ack, peer};
use crate::userspace::{
    Observation,
    wire::{MAX_OPTIONS_LEN, OptionKind},
};
use rama_core::extensions::Extensions;
use std::fmt;

/// Client SYN fingerprint following FoxIO Zeek at 97a6b51. EOL and padding
/// are omitted, so padded SYNs differ from the Wireshark form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ja4T {
    window: u16,
    kinds: [u8; MAX_OPTIONS_LEN],
    count: u8,
    mss: u16,
    scale: u8,
}

impl Ja4T {
    /// Fingerprint the peer’s client SYN from a handshake or a kernel-saved SYN.
    pub fn compute(ext: &Extensions) -> Result<Self, FingerprintError> {
        Self::compute_from_observation(peer(ext)?)
    }

    /// Keep the raw window and option order, before negotiation.
    pub fn compute_from_observation(o: &Observation) -> Result<Self, FingerprintError> {
        Self::from_packet(o, false)
    }

    fn from_packet(o: &Observation, syn_ack: bool) -> Result<Self, FingerprintError> {
        if is_syn_ack(o)? != syn_ack {
            return Err(FingerprintError::NotApplicable);
        }
        if o.header.window == 0 {
            return Err(FingerprintError::Unsupported);
        }
        let mut result = Self {
            window: o.header.window,
            kinds: [0; MAX_OPTIONS_LEN],
            count: 0,
            mss: 0,
            scale: 0,
        };
        // At most one kind per byte of the checked TCP option area.
        for option in o.options.iter_options() {
            if option.kind() == OptionKind::End {
                break;
            }
            if let Some(mss) = option.mss() {
                result.mss = mss;
            } else if let Some(scale) = option.window_scale() {
                result.scale = scale;
            }
            result.kinds[usize::from(result.count)] = option.kind().into();
            result.count += 1;
        }
        Ok(result)
    }
}

/// Server SYN-ACK fingerprint following FoxIO Zeek at 97a6b51. Omits EOL,
/// padding and trace-dependent retry timings.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ja4TS(Ja4T);

impl Ja4TS {
    /// Fingerprint the peer’s SYN-ACK on an outbound connection.
    pub fn compute(ext: &Extensions) -> Result<Self, FingerprintError> {
        Self::compute_from_observation(peer(ext)?)
    }

    /// Compute the four passive fields from a single SYN-ACK.
    pub fn compute_from_observation(o: &Observation) -> Result<Self, FingerprintError> {
        Ja4T::from_packet(o, true).map(Self)
    }
}

impl fmt::Display for Ja4T {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}_", self.window)?;
        if let Some((first, rest)) = self.kinds[..usize::from(self.count)].split_first() {
            write!(f, "{first}")?;
            for kind in rest {
                write!(f, "-{kind}")?;
            }
        } else {
            f.write_str("00")?;
        }
        write!(f, "_{:02}_", self.mss)?;
        if self.scale == 0 {
            f.write_str("00")
        } else {
            write!(f, "{}", self.scale)
        }
    }
}

impl fmt::Display for Ja4TS {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

rama_utils::macros::serde_str::impl_serde_str!(serialize display Ja4T);
rama_utils::macros::serde_str::impl_serde_str!(serialize display Ja4TS);
