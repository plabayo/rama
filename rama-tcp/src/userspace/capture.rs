//! Inspect a peer's SYN while kernel TCP handles the connection.
//!
//! On Linux, call `enable_save_syn` on the listener before the handshake
//! and `record_saved_syn` on the accepted stream. This associates the SYN
//! with the connection without observing every port through a raw socket.
//! Use [syn] when you already have the complete IP packet.
//!
//! If the saved headers omit Fast Open data, [saved_syn] returns
//! [CaptureError::Truncated]. On loopback or virtual links, checksum offload
//! can leave a complete SYN with a partial checksum. In that case
//! [SavedSyn::checksum_verified] is false.

use super::{
    Observation, Role,
    wire::{Flags, Segment},
};
use rama_net::ip::{
    IpPacketError, IpProtocol,
    dispatch::{Dispatcher, DropReason, Input},
};

#[cfg(target_os = "linux")]
use std::io;

/// Why no complete SYN evidence could be produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureError {
    /// TCP_SAVE_SYN was disabled on the listener.
    Disabled,
    /// No snapshot remains, including after a destructive read.
    Unavailable,
    /// The capture or the bounded extension prefix is incomplete.
    Truncated,
    /// Unsupported socket mode, IP extension or fragmented input.
    Unsupported,
    /// Malformed headers, role mismatch or failed strict checksum.
    Invalid,
}

/// Capture a complete inbound SYN or SYN-ACK for the given local role.
pub fn syn(bytes: &[u8], role: Role) -> Result<Observation, CaptureError> {
    decode(bytes, role, false).map(|s| s.observation)
}

/// Kernel-saved headers may still have a partial checksum on virtual links.
/// Never use these as verified transport input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedSyn {
    /// Inbound SYN for a passive local endpoint.
    pub observation: Observation,
    /// True only when the captured TCP pseudo-header checksum verified.
    pub checksum_verified: bool,
}

impl rama_core::extensions::Extension for SavedSyn {}

/// Decode TCP_SAVE_SYN mode 1 bytes, including the network header.
pub fn saved_syn(bytes: &[u8]) -> Result<SavedSyn, CaptureError> {
    decode(bytes, Role::Passive, true)
}

fn decode(bytes: &[u8], role: Role, saved: bool) -> Result<SavedSyn, CaptureError> {
    Dispatcher::default()
        .dispatch(bytes, |protocol, input| {
            let Input::Packet { packet, payload } = input else {
                return None;
            };
            if protocol != IpProtocol::TCP {
                return None;
            }
            Some((packet, payload))
        })
        .map_err(|e| match e {
            DropReason::Malformed(IpPacketError::Truncated) => CaptureError::Truncated,
            DropReason::Malformed(_) | DropReason::Unhandled(_) => CaptureError::Invalid,
            _ => CaptureError::Unsupported,
        })
        .and_then(|(packet, payload)| {
            if packet.as_bytes().len() != bytes.len() {
                return Err(CaptureError::Invalid);
            }
            let (s, checksum_verified) =
                match Segment::parse(packet.source(), packet.destination(), payload) {
                    Ok(segment) => (segment, true),
                    Err(super::wire::Error::Checksum) if saved => (
                        Segment::parse_headers(payload).map_err(|_err| CaptureError::Invalid)?,
                        false,
                    ),
                    Err(_) => return Err(CaptureError::Invalid),
                };
            if !s.header.flags.contains(Flags::SYN)
                || s.header.flags.intersects(Flags::RST | Flags::FIN)
                || s.header.flags.contains(Flags::ACK) != (role == Role::Active)
            {
                return Err(CaptureError::Invalid);
            }
            let observation = Observation::capture(role, packet, s);
            if observation.ip_options_len > observation.ip_options_or_extensions().len() {
                return Err(CaptureError::Truncated);
            }
            Ok(SavedSyn {
                observation,
                checksum_verified,
            })
        })
}

/// Build support only. Runtime support is established by enabling the option.
pub const fn supports_saved_syn() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        os::fd::{AsFd, AsRawFd},
        sync::Arc,
    };

    /// Set on the listener before starting the client. A value of one
    /// requests IP and TCP headers without a link-layer prefix.
    pub fn enable_save_syn(listener: &impl AsFd) -> io::Result<()> {
        let enabled: libc::c_int = 1;
        // SAFETY: the live listener owns the descriptor. The option takes
        // exactly one initialized int, borrowed only for this call.
        if unsafe {
            libc::setsockopt(
                listener.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_SAVE_SYN,
                std::ptr::from_ref(&enabled).cast(),
                size_of_val(&enabled) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Save once at accept time, before handing the stream to other tasks.
    /// Use fresh per-connection extensions. Readers use `get_arc::<SavedSyn>()`.
    pub fn record_saved_syn(
        stream: &impl AsFd,
        extensions: &mut rama_core::extensions::Extensions,
    ) -> io::Result<Result<Arc<SavedSyn>, CaptureError>> {
        if let Some(saved) = extensions.self_get_arc::<SavedSyn>() {
            return Ok(Ok(saved));
        }
        Ok(take_saved_syn(stream)?.map(|syn| extensions.insert_arc(syn)))
    }

    /// Destructive kernel read. Share the returned Arc among consumers.
    pub fn take_saved_syn(stream: &impl AsFd) -> io::Result<Result<Arc<SavedSyn>, CaptureError>> {
        let mut mode: libc::c_int = 0;
        let mut size = size_of_val(&mode) as libc::socklen_t;
        // SAFETY: Linux writes at most size bytes into this live int.
        if unsafe {
            libc::getsockopt(
                stream.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_SAVE_SYN,
                std::ptr::from_mut(&mut mode).cast(),
                &raw mut size,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        match mode {
            0 => return Ok(Err(CaptureError::Disabled)),
            1 => (),
            _ => return Ok(Err(CaptureError::Unsupported)),
        }
        read_saved(|bytes, len| read_headers(stream, bytes, len))
    }

    pub(super) fn read_headers(
        stream: &impl AsFd,
        bytes: &mut [u8],
        len: &mut libc::socklen_t,
    ) -> io::Result<()> {
        *len = bytes.len() as libc::socklen_t;

        // SAFETY: len starts at the slice capacity. Both pointers are
        // writable for the syscall and the borrowed descriptor stays live.
        if unsafe {
            libc::getsockopt(
                stream.as_fd().as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_SAVED_SYN,
                bytes.as_mut_ptr().cast(),
                len,
            )
        } < 0
        {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) fn read_saved(
        mut read: impl FnMut(&mut [u8], &mut libc::socklen_t) -> io::Result<()>,
    ) -> io::Result<Result<Arc<SavedSyn>, CaptureError>> {
        let mut small = [0u8; 256];
        let mut len = small.len() as libc::socklen_t;
        let mut large;
        let mut buf = &mut small[..];
        let mut result = read(buf, &mut len);
        // Linux reports the required capacity without consuming the SYN.
        // Retry at most once, bounded by the largest ordinary IPv6 packet.
        if result
            .as_ref()
            .is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL))
            && len as usize > buf.len()
            && len <= 65575
        {
            large = vec![0u8; len as usize];
            buf = &mut large;
            result = read(buf, &mut len);
        }
        if let Err(error) = result {
            return match error.raw_os_error() {
                Some(libc::ENOENT) => Ok(Err(CaptureError::Unavailable)),
                Some(libc::ENOPROTOOPT) => Ok(Err(CaptureError::Unsupported)),
                _ => Err(error),
            };
        }
        if len == 0 {
            return Ok(Err(CaptureError::Unavailable));
        }
        Ok(buf
            .get(..len as usize)
            .ok_or(CaptureError::Truncated)
            .and_then(saved_syn)
            .map(Arc::new))
    }
}

#[cfg(target_os = "linux")]
pub use linux::{enable_save_syn, record_saved_syn, take_saved_syn};

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    use std::net::{TcpListener, TcpStream};

    #[cfg(target_os = "linux")]
    #[test]
    fn retries_only_a_reported_buffer_shortage() {
        let mut calls = 0;
        let saved = linux::read_saved(|buf, len| {
            calls += 1;
            if calls == 1 {
                *len = 300;
                return Err(io::Error::from_raw_os_error(libc::EINVAL));
            }
            assert_eq!(buf.len(), 300);
            let syn = include_bytes!("../../tests/data/syn4.bin");
            buf[..syn.len()].copy_from_slice(syn);
            *len = syn.len() as libc::socklen_t;
            Ok(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(calls, 2);
        assert!(saved.checksum_verified);
        let err =
            linux::read_saved(|_, _| Err(io::Error::from_raw_os_error(libc::EINVAL))).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
    }

    // syn4.bin and syn6.bin are live Linux 7.0.14-linuxkit arm64
    // captures of synthetic traffic on an isolated veth pair. AF_PACKET
    // at peer egress matched local ingress with TX checksum, TSO, GSO
    // and GRO off. Only IP bytes and documentation addresses were kept.
    #[test]
    fn saved_headers_and_offload() {
        for (packet, port, mss) in [
            (
                &include_bytes!("../../tests/data/syn4.bin")[..],
                51771,
                1460,
            ),
            (
                &include_bytes!("../../tests/data/syn6.bin")[..],
                49755,
                1440,
            ),
        ] {
            let saved = saved_syn(packet).unwrap();
            assert!(saved.checksum_verified);
            let obs = saved.observation;
            assert_eq!(obs, syn(packet, Role::Passive).unwrap());
            assert_eq!(obs.source.port(), port);
            assert_eq!(obs.packet_len, packet.len());
            assert_eq!((obs.hop_limit, obs.traffic_class), (64, 0));
            if let Some(v4) = obs.ipv4 {
                assert!(v4.dont_fragment);
                assert_eq!((v4.identification, obs.header.window), (0x0e4e, 64240));
            } else {
                assert_eq!((obs.flow_label, obs.header.window), (Some(0x28461), 64800));
            }
            assert_eq!(obs.destination.port(), 7010);
            assert_eq!(obs.options.bytes(), &packet[packet.len() - 20..]);
            assert_eq!(obs.options.offer().mss, Some(mss));
            for n in 0..packet.len() {
                assert_eq!(saved_syn(&packet[..n]), Err(CaptureError::Truncated));
            }
            // Synthetic saved headers with four omitted Fast Open data bytes.
            let mut prefix = packet.to_vec();
            if packet.len() == 60 {
                prefix[3] += 4;
                prefix[11] -= 4;
            } else {
                prefix[5] += 4;
            }
            assert_eq!(saved_syn(&prefix), Err(CaptureError::Truncated));
            let mut offload = packet.to_vec();
            offload[packet.len() - 24] ^= 1;
            assert!(!saved_syn(&offload).unwrap().checksum_verified);
            assert_eq!(syn(&offload, Role::Passive), Err(CaptureError::Invalid));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn listener_state_and_destructive_read() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let connect = || {
            let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            listener.accept().unwrap().0
        };
        assert_eq!(
            take_saved_syn(&connect()).unwrap(),
            Err(CaptureError::Disabled)
        );
        enable_save_syn(&listener).unwrap();
        let stream = connect();
        // An undersized read reports the required length without consuming
        // the SYN. Compare against the actual packet, not a fixed option set.
        let mut tiny = [0u8; 4];
        let mut required = 0;
        let err = linux::read_headers(&stream, &mut tiny, &mut required).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        assert!(required as usize > tiny.len());

        let mut ext = rama_core::extensions::Extensions::new();
        let snapshot = record_saved_syn(&stream, &mut ext).unwrap().unwrap();
        assert_eq!(required as usize, snapshot.observation.packet_len);
        let other = record_saved_syn(&stream, &mut ext).unwrap().unwrap();
        assert_eq!(
            take_saved_syn(&stream).unwrap(),
            Err(CaptureError::Unavailable)
        );
        assert!(std::sync::Arc::ptr_eq(&snapshot, &other));
    }
}
