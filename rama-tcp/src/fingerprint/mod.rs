//! Passive TCP fingerprints from the opening SYN or SYN-ACK.
//!
//! [Ja4T], [Ja4TS], [P0f] and [TcpFingerprint] each accept connection
//! extensions or a borrowed [Observation]. A [Handshake](crate::userspace::Handshake)
//! also retains the local packet and negotiated settings.
//! [SavedSyn](crate::userspace::capture::SavedSyn) carries the checksum verdict.
//!
//! Extension lookups select the peer on the current connection. For a local
//! packet, pass the corresponding observation directly. When working through
//! a tunnel, select the outer connection via [Extensions::parent_connection].
//! A forwarded address cannot establish who sent a SYN.

use crate::userspace::{Ipv4Evidence, Observation, wire::Flags};
use rama_core::extensions::Extensions;
pub use rama_net::fingerprint::FingerprintError;
use rama_net::ip::Ipv4Header;

mod ja4t;
pub use ja4t::{Ja4T, Ja4TS};
mod native;
pub use native::TcpFingerprint;
mod p0f;
pub use p0f::P0f;

#[cfg(test)]
mod tests;

fn peer(ext: &Extensions) -> Result<&Observation, FingerprintError> {
    Observation::extract(ext).ok_or(FingerprintError::Missing)
}

fn is_syn_ack(o: &Observation) -> Result<bool, FingerprintError> {
    if !o.header.is_opening() {
        return Err(FingerprintError::Invalid);
    }
    if o.is_reassembled() {
        return Err(FingerprintError::Reassembled);
    }
    Ok(o.header.flags.contains(Flags::ACK))
}

// Observation fields are public. Reject inconsistent families and invalid
// IPv4 option lengths before narrowing them for a signature.
fn ipv4(o: &Observation) -> Result<Option<Ipv4Evidence>, FingerprintError> {
    match (o.ipv4, o.flow_label) {
        (Some(v4), None)
            if o.ip_options_len <= Ipv4Header::MAX_OPTIONS_LEN
                && o.ip_options_len.is_multiple_of(4) =>
        {
            Ok(Some(v4))
        }
        (None, Some(_)) => Ok(None),
        _ => Err(FingerprintError::Invalid),
    }
}
