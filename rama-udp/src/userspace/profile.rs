//! Per-flow UDP replay. Use [Prepared::bind_transport] for generic datagram
//! senders or [Prepared::send] for explicit per-message path reports.

use super::{
    SendOptions, SendReport, Sender, Socket, SocketOptions, Stack, Surplus, TransportOptions,
    wire::{Checksum, DiscardReason, surplus_size, visit_options},
};
use crate::{DatagramError, SendDatagram};
use rama_net::{
    ip::{
        ETHERNET_MTU, EcnCodepoint, IpFamily,
        profile::{Header, IpProfile, Path},
    },
    transport::replay::{Difference, Mode, Reason},
};
use std::{
    error::Error,
    fmt, io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
};

/// Executable datagram defaults. APC is computed over the current payload.
/// REQ/RES tokens and FRAG IDs belong to the live application and socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct UdpProfile {
    pub ip: IpProfile,
    pub mtu: u16,
    pub omit_ipv4_checksum: bool,
    pub apc: bool,
    pub mds: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Prepared {
    send: SendOptions,
    options: TransportOptions,
    header: Header,
    mode: Mode,
    report: Vec<Difference>,
}

#[derive(Debug)]
pub enum SendError {
    Profile(Difference),
    Datagram(DatagramError),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(e) => e.fmt(f),
            Self::Datagram(e) => e.fmt(f),
        }
    }
}

impl Error for SendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(match self {
            Self::Profile(e) => e,
            Self::Datagram(e) => e,
        })
    }
}

impl Surplus {
    /// Static options in the order supported by the sender. Disabled capture,
    /// discarded options and layouts requiring live tokens are distinct from
    /// a datagram with no surplus. No checksum or token is copied.
    pub fn replay_options(&self) -> Result<Option<TransportOptions>, DiscardReason> {
        let raw = match self {
            Self::Absent => return Ok(Some(TransportOptions::default())),
            Self::Disabled => return Ok(None),
            Self::Discarded(reason) => return Err(*reason),
            Self::Present(b) => &b[..],
            Self::Processed(report) => {
                if let Some(reason) = report.discarded {
                    return Err(reason);
                }
                if report.raw.is_empty() {
                    return Ok(Some(TransportOptions::default()));
                }
                &report.raw[..]
            }
        };
        let mut settings = TransportOptions::default();
        visit_options(raw, |o| match (o.kind(), o.value()) {
            (2, _) => settings.apc = true,
            (4, [a, b]) => settings.mds = Some(u16::from_be_bytes([*a, *b])),
            _ => (),
        })?;
        let mut buf = [0; 28];
        let expected = settings.write(&[], &mut buf);
        // Only the four APC checksum octets vary with the live payload.
        let compatible = if settings.apc {
            raw.get(..2) == expected.get(..2) && raw.get(6..) == expected.get(6..)
        } else {
            raw == expected
        };
        if !compatible {
            return Err(DiscardReason::Unsupported);
        }
        Ok(Some(settings))
    }
}

impl UdpProfile {
    pub const fn new(ip: IpProfile) -> Self {
        Self {
            ip,
            mtu: ETHERNET_MTU,
            omit_ipv4_checksum: false,
            apc: false,
            mds: None,
        }
    }

    pub(crate) fn options(&self) -> TransportOptions {
        TransportOptions {
            apc: self.apc,
            mds: self.mds,
            ..Default::default()
        }
    }

    /// The caller must know whether both endpoints support UDP options.
    /// No probe is sent to learn this.
    pub fn prepare(
        &self,
        path: Path,
        options_supported: bool,
        mode: Mode,
    ) -> Result<Prepared, Difference> {
        let mut report = Vec::new();
        let family = self.ip.header.family();
        if self.ip.hop_limit == 0 {
            return Err(Difference::new("udp", "hop_limit", Reason::Invalid));
        }
        let mtu = path.resolve(family, self.mtu, family.header_len() + 8, mode, &mut report)?;
        let mut omit = self.omit_ipv4_checksum;
        if family == IpFamily::V6 && omit {
            mode.adjust(&mut report, "udp", "checksum", Reason::Unsupported)?;
            omit = false;
        }
        let mut options = self.options();
        if !options_supported {
            if self.apc {
                mode.adjust(&mut report, "udp", "apc", Reason::Unsupported)?;
            }
            if self.mds.is_some() {
                mode.adjust(&mut report, "udp", "mds", Reason::Unsupported)?;
            }
            options = TransportOptions::default();
        }
        let mut send = SendOptions {
            hop_limit: Some(self.ip.hop_limit),
            traffic_class: Some(self.ip.traffic_class),
            checksum: Some(if omit {
                Checksum::OmitIpv4
            } else {
                Checksum::Required
            }),
            max_packet_size: Some(usize::from(mtu)),
            ..Default::default()
        };
        match self.ip.header {
            Header::V4 {
                dont_fragment,
                generate_id,
            } => {
                if dont_fragment && !generate_id && path.endpoint.rewrites_zero_ipv4_id {
                    mode.adjust(&mut report, "udp", "identification", Reason::Endpoint)?;
                }
                send.dont_fragment = Some(dont_fragment);
            }
            Header::V6 { .. } => send.flow_label = Some(0),
        }
        Ok(Prepared {
            send,
            options,
            report,
            header: self.ip.header,
            mode,
        })
    }
}

/// Immutable send settings copied into every datagram sender, including clones.
#[derive(Clone, Debug)]
pub(super) struct Bound {
    pub options: TransportOptions,
    pub header: Header,
    pub strict: bool,
    pub ecn: bool,
    pub overhead: usize,
    pub feedback: TransportFeedback,
}

/// Cumulative admission facts shared by every generic sender on a binding.
/// Contains no packet contents, addresses or identifiers.
#[derive(Clone, Debug, Default)]
pub struct TransportFeedback(Arc<AtomicU8>);

impl TransportFeedback {
    pub(super) fn record(&self, sent: SendReport) {
        let flags = 1 | (u8::from(sent.size_clamped) << 1) | (u8::from(sent.forced_df) << 2);
        self.0.fetch_or(flags, Ordering::Relaxed);
    }

    pub fn has_sent(&self) -> bool {
        self.0.load(Ordering::Relaxed) & 1 != 0
    }

    pub fn adjustments(&self) -> impl Iterator<Item = Difference> {
        let flags = self.0.load(Ordering::Relaxed);
        [(2, "mtu", Reason::PathMtu), (4, "df", Reason::Endpoint)]
            .into_iter()
            .filter_map(move |(bit, field, reason)| {
                (flags & bit != 0).then_some(Difference::new("udp", field, reason))
            })
    }
}

impl Socket {
    pub fn transport_feedback(&self) -> Option<&TransportFeedback> {
        self.transport.as_ref().map(|b| &b.feedback)
    }
}

impl Prepared {
    /// Bind for a datagram transport that controls ECN per packet. An unmarked
    /// profile disables marking. Otherwise the transport supplies the live ECN
    /// bits, including falling back to Not-ECT when path validation fails.
    /// Generic sends keep the selected option layout and IP generators.
    pub fn bind_transport(&self, stack: &Stack, local: SocketAddr) -> io::Result<Socket> {
        if IpFamily::of(local.ip()) != self.header.family() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut options = self.socket_options();
        let class = options.send.traffic_class.unwrap_or_default();
        options.send.traffic_class = Some(class.with_ecn(EcnCodepoint::NotEct));
        let mut buf = [0; 28];
        // Advertise a safe limit for both odd and even datagram lengths.
        let overhead = surplus_size(self.options.write(&[], &mut buf), true)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let mut socket = stack.bind_with(local, options)?;
        socket.transport = Some(Bound {
            feedback: TransportFeedback::default(),
            options: self.options,
            header: self.header,
            strict: self.mode == Mode::Strict,
            ecn: class.ecn() != EcnCodepoint::NotEct,
            overhead,
        });
        Ok(socket)
    }

    pub fn adjustments(&self) -> &[Difference] {
        &self.report
    }

    /// Low-level socket defaults only. Use [Self::bind_transport] to apply
    /// the IP generators and UDP option layout to generic senders as well.
    pub fn socket_options(&self) -> SocketOptions {
        SocketOptions {
            send: self.send,
            udp_options: self.options.apc || self.options.mds.is_some(),
            ..Default::default()
        }
    }

    /// Check the selected family and descriptor overrides before admission.
    /// The driver's last check runs under the queue lock, including on wake.
    pub async fn send(
        &self,
        sender: &mut Sender,
        datagram: &SendDatagram<'_>,
    ) -> Result<(SendReport, Vec<Difference>), SendError> {
        let mut report = self.report.clone();
        if datagram.destination().is_ipv4() != (self.header.family() == IpFamily::V4) {
            return Err(SendError::Profile(Difference::new(
                "udp",
                "family",
                Reason::Invalid,
            )));
        }
        if let Some(ecn) = datagram.ecn()
            && self.send.traffic_class.unwrap_or_default().ecn() != ecn
        {
            self.mode
                .adjust(&mut report, "udp", "ecn", Reason::Endpoint)
                .map_err(SendError::Profile)?;
        }
        let sent = sender
            .send_profile(
                datagram,
                self.send,
                self.options,
                Some(self.header),
                self.mode == Mode::Strict,
            )
            .await
            .map_err(|error| {
                if let DatagramError::Io(e) = &error
                    && let Some(diff) = e.get_ref().and_then(|e| e.downcast_ref::<Difference>())
                {
                    return SendError::Profile(*diff);
                }
                SendError::Datagram(error)
            })?;
        for (field, changed, reason) in [
            (
                "mtu",
                sent.size_clamped && self.mode == Mode::BestEffort,
                Reason::PathMtu,
            ),
            ("df", sent.forced_df, Reason::Endpoint),
        ] {
            if changed {
                self.mode
                    .adjust(&mut report, "udp", field, reason)
                    .map_err(SendError::Profile)?;
            }
        }
        Ok((sent, report))
    }
}
