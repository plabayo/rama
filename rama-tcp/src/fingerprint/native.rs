use super::{FingerprintError, ipv4, is_syn_ack, peer};
use crate::userspace::{
    Layout, Observation, Policy, Role,
    wire::{Flags, OptionShape},
};
use rama_core::extensions::Extensions;
use rama_net::ip::profile::Header;
use std::fmt;

/// Rama's tcp1 key. Equality and hashing use only the fields in the canonical text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TcpFingerprint {
    ipv4_df: Option<bool>,
    flags: u8,
    reserved: u8,
    window: u16,
    // A redacted layout keeps framing, MSS and scale. Never emit it as a template.
    options: Layout,
    unexpected_ack: bool,
    zero_ack: bool,
    unexpected_urgent: bool,
    unexpected_echo: bool,
    nonzero_padding: bool,
}

impl TcpFingerprint {
    /// Expected opening key before path limits or peer negotiation. A
    /// passive offer assumes a peer accepting all configured options.
    pub fn from_profile(profile: &Policy, role: Role) -> Result<Self, FingerprintError> {
        let (packet, mut flags) = match role {
            Role::Active => (profile.syn, Flags::SYN),
            Role::Passive => (profile.syn_ack, Flags::SYN | Flags::ACK),
        };
        if profile.ecn {
            flags |= Flags::ECE;
            if role == Role::Active {
                flags |= Flags::CWR;
            }
        }
        Ok(Self {
            ipv4_df: match packet.ip_profile.ok_or(FingerprintError::MissingHeaders)? {
                Header::V4 { dont_fragment, .. } => Some(dont_fragment),
                Header::V6 { .. } => None,
            },
            flags: flags.bits(),
            reserved: 0,
            window: profile.initial_window,
            options: packet.options,
            unexpected_ack: false,
            zero_ack: false,
            unexpected_urgent: false,
            unexpected_echo: false,
            nonzero_padding: false,
        })
    }

    /// Compute from the peer's handshake or a saved SYN on this connection.
    pub fn compute(ext: &Extensions) -> Result<Self, FingerprintError> {
        Self::compute_from_observation(peer(ext)?)
    }

    /// Compute from an inbound or outbound opening packet.
    pub fn compute_from_observation(o: &Observation) -> Result<Self, FingerprintError> {
        let server = is_syn_ack(o)?;
        let ipv4_df = ipv4(o)?.map(|v4| v4.dont_fragment);
        let h = &o.header;
        let mut options = Layout::EMPTY;
        let mut unexpected_echo = false;
        let mut nonzero_padding = false;
        for option in o.options.iter_options() {
            options.append_option_shape(option);
            if !server && let Some((_, echo)) = option.timestamp() {
                unexpected_echo |= echo != 0;
            }
            if let Some(padding) = option.padding() {
                nonzero_padding = padding.iter().any(|&b| b != 0);
            }
        }
        Ok(Self {
            ipv4_df,
            flags: h.flags.bits(),
            reserved: h.reserved,
            window: h.window,
            options,
            unexpected_ack: !server && h.ack != 0,
            zero_ack: server && h.ack == 0,
            unexpected_urgent: !h.flags.contains(Flags::URG) && h.urgent != 0,
            unexpected_echo,
            nonzero_padding,
        })
    }

    /// Original ordering and lengths, including duplicates.
    pub fn options(&self) -> impl Iterator<Item = OptionShape> + '_ {
        self.options.iter_options().map(|option| option.shape())
    }
}

rama_utils::macros::serde_str::impl_serde_str!(serialize display TcpFingerprint);

impl fmt::Display for TcpFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ip = match self.ipv4_df {
            Some(true) => "4df",
            Some(false) => "4",
            None => "6",
        };
        let role = if self.flags & Flags::ACK.bits() == 0 {
            'c'
        } else {
            's'
        };
        write!(
            f,
            "tcp1:{role}:{ip}:{:x}{:02x}:{}:",
            self.reserved, self.flags, self.window
        )?;
        for (i, option) in self.options().enumerate() {
            if i != 0 {
                f.write_str(",")?;
            }
            write!(f, "{}.{}", u8::from(option.kind), option.len)?;
            if let Some(value) = option.value {
                write!(f, "={value}")?;
            }
        }
        let quirks = u8::from(self.unexpected_ack)
            | u8::from(self.zero_ack) << 1
            | u8::from(self.unexpected_urgent) << 2
            | u8::from(self.unexpected_echo) << 3
            | u8::from(self.nonzero_padding) << 4;
        write!(f, ":{quirks:02x}")
    }
}
