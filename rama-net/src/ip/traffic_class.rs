use super::EcnCodepoint;
use serde::Serialize;

/// Six-bit Differentiated Services Code Point (RFC 2474), unshifted.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dscp(u8);

impl Dscp {
    pub const fn new(value: u8) -> Option<Self> {
        if value < 64 { Some(Self(value)) } else { None }
    }

    pub const fn value(self) -> u8 {
        self.0
    }
}

/// The IPv4 DS field or IPv6 traffic class octet, including ECN (RFC 3168).
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct TrafficClass(u8);

impl TrafficClass {
    pub const fn new(dscp: Dscp, ecn: EcnCodepoint) -> Self {
        Self((dscp.value() << 2) | ecn.bits())
    }

    /// Every octet is representable. The upper six bits encode DSCP and
    /// the lower two encode ECN. Transport policy decides which to send.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn dscp(self) -> Dscp {
        Dscp(self.0 >> 2)
    }

    pub const fn ecn(self) -> EcnCodepoint {
        EcnCodepoint::from_bits(self.0)
    }

    #[must_use]
    pub const fn with_ecn(self, ecn: EcnCodepoint) -> Self {
        Self::new(self.dscp(), ecn)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_codepoint_round_trips() {
        for bits in 0..=u8::MAX {
            let class = TrafficClass::from_bits(bits);
            assert_eq!(class.dscp().value(), bits >> 2);
            assert_eq!(class.ecn().bits(), bits & 3);
            assert_eq!(TrafficClass::new(class.dscp(), class.ecn()).bits(), bits);
            assert_eq!(class.with_ecn(EcnCodepoint::Ce).bits(), bits | 3);
            assert_eq!(Dscp::new(bits).is_some(), bits < 64);
        }
    }
}
