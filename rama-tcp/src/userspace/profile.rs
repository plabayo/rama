//! Portable settings for a userspace TCP flow.
//!
//! [Policy::prepare] checks the path before dial. [Prepared::verify] checks
//! peer negotiation after the handshake, when the SYN has already been sent.

use super::{
    Handshake, Layout, Observation, PacketPolicy, Policy, Role,
    wire::{self, Flags, OptionKind},
};
use rama_net::{
    ip::{
        EcnCodepoint, IpFamily,
        profile::{Header, IpProfile, Path},
    },
    transport::replay::{Difference, Mode, Reason},
};

impl Observation {
    /// Recover the reusable part of a classic SYN or SYN-ACK. The sequence
    /// space, addresses and both timestamp words belong to this flow only.
    pub fn opening_layout(&self) -> Result<Layout, wire::Error> {
        let h = &self.header;
        let server = h.flags.contains(Flags::ACK);
        let mut flags = Flags::SYN;
        if server {
            flags |= Flags::ACK;
        }
        if h.flags.contains(Flags::ECE) {
            flags |= Flags::ECE;
            if !server {
                flags |= Flags::CWR;
            }
        }
        if self.is_reassembled()
            || self.ip_options_len != 0
            || self.payload_len != 0
            || h.flags != flags
            || h.reserved != 0
            || h.urgent != 0
            || (!server && h.ack != 0)
        {
            return Err(wire::Error::Policy("opening"));
        }
        for option in self.options.iter_options() {
            if option.padding().is_some_and(|p| p.iter().any(|b| *b != 0))
                || (!server && option.timestamp().is_some_and(|(_, echo)| echo != 0))
            {
                return Err(wire::Error::Options);
            }
        }
        Layout::replay(self.options.shape().bytes())
    }
}

impl Layout {
    /// Accept only replayable options. Dynamic timestamp words must be zero.
    pub fn replay(bytes: &[u8]) -> Result<Self, wire::Error> {
        let layout = Self::new(Flags::SYN, bytes)?;
        let mut seen = 0u16;
        for option in layout.iter_options() {
            match option.kind() {
                OptionKind::End | OptionKind::NoOperation => continue,
                OptionKind::MaxSegmentSize if option.mss() != Some(0) => (),
                OptionKind::WindowScale | OptionKind::SackPermitted => (),
                OptionKind::Timestamp if option.timestamp() == Some((0, 0)) => (),
                _ => return Err(wire::Error::Options),
            }
            let bit = 1u16 << option.bytes()[0];
            if seen & bit != 0 {
                return Err(wire::Error::Options);
            }
            seen |= bit;
        }
        Ok(layout)
    }
}

#[derive(Clone, Debug)]
pub struct Prepared {
    policy: Policy,
    report: Vec<Difference>,
    mode: Mode,
}

fn invalid(packet: &'static str, field: &'static str) -> Difference {
    Difference::new(packet, field, Reason::Invalid)
}

impl Policy {
    /// Start with normal stack defaults and apply the IP settings to each class.
    /// TCP negotiates ECN. Preparation checks for conflicting ECN bits.
    pub fn for_ip(ip: IpProfile) -> Self {
        let mut policy = Self::default();
        let mss = policy.mtu - ip.header.family().header_len() - 20;
        policy.syn.options.limit_mss(mss);
        policy.syn_ack.options.limit_mss(mss);
        policy.for_each_packet(|packet| {
            packet.ip_profile = Some(ip.header);
            packet.hop_limit = ip.hop_limit;
            packet.traffic_class = ip.traffic_class;
        });
        policy
    }

    pub fn for_each_packet(&mut self, mut edit: impl FnMut(&mut PacketPolicy)) {
        for p in [
            &mut self.syn,
            &mut self.syn_ack,
            &mut self.ack,
            &mut self.data,
            &mut self.retry,
            &mut self.close,
            &mut self.reset,
        ] {
            edit(p);
        }
    }

    /// Resolve all packet templates against the path before sending a SYN.
    /// Invalid policies fail in both modes. See [Prepared::adjustments] and
    /// [Prepared::verify] for path and handshake differences respectively.
    pub fn prepare(&self, path: Path, mode: Mode) -> Result<Prepared, Difference> {
        let mut report = Vec::new();
        let header = self.syn.ip_profile.ok_or_else(|| invalid("ip", "family"))?;
        let family = header.family();
        let minimum = match family {
            IpFamily::V4 => 576,
            IpFamily::V6 => 1280,
        };
        let mtu = path.resolve(family, self.mtu, minimum, mode, &mut report)?;
        let max_mss = mtu - family.header_len() - 20;
        let mut packet = |name, p: PacketPolicy, flags: Flags| {
            let ip = p.ip_profile.ok_or_else(|| invalid(name, "family"))?;
            if p.hop_limit == 0 {
                return Err(invalid(name, "hop_limit"));
            }
            if ip.family() != family {
                return Err(invalid(name, "family"));
            }

            // TCP sets DF and owns ECN. The path may also rewrite a zero ID.
            let ip_profile = match ip {
                Header::V6 { .. } if ip != header => return Err(invalid(name, "flow_label")),
                Header::V4 {
                    generate_id,
                    dont_fragment,
                } => {
                    if !dont_fragment {
                        mode.adjust(&mut report, name, "df", Reason::Unsupported)?;
                    }
                    if !generate_id && path.endpoint.rewrites_zero_ipv4_id {
                        mode.adjust(&mut report, name, "identification", Reason::Endpoint)?;
                    }
                    Header::V4 {
                        dont_fragment: true,
                        generate_id,
                    }
                }
                h @ Header::V6 { .. } => h,
            };
            if p.identification != 0 || p.flow_label != 0 || !p.df {
                return Err(invalid(name, "ip_profile"));
            }
            if p.traffic_class.ecn() != EcnCodepoint::NotEct {
                mode.adjust(&mut report, name, "ecn_bits", Reason::Unsupported)?;
            }

            // Preserve option order when constraining the MSS to the path.
            let mut options =
                Layout::replay(p.options.bytes()).map_err(|_error| invalid(name, "options"))?;
            Layout::new(flags, options.bytes()).map_err(|_error| invalid(name, "options"))?;
            if options.offer().mss.is_some_and(|m| m > max_mss) {
                mode.adjust(&mut report, name, "mss", Reason::PathMtu)?;
                options.limit_mss(max_mss);
            }
            Ok(PacketPolicy {
                ip_profile: Some(ip_profile),
                traffic_class: p.traffic_class.with_ecn(EcnCodepoint::NotEct),
                options,
                ..p
            })
        };
        let policy = Self {
            syn: packet("syn", self.syn, Flags::SYN)?,
            syn_ack: packet("syn_ack", self.syn_ack, Flags::SYN | Flags::ACK)?,
            ack: packet("ack", self.ack, Flags::ACK)?,
            data: packet("data", self.data, Flags::ACK)?,
            retry: packet("retry", self.retry, Flags::ACK)?,
            close: packet("close", self.close, Flags::FIN | Flags::ACK)?,
            reset: packet("reset", self.reset, Flags::RST)?,
            mtu,
            ..*self
        };
        policy.validate().map_err(|e| {
            invalid(
                "tcp",
                match e {
                    wire::Error::Policy(field) => field,
                    _ => "options",
                },
            )
        })?;
        Ok(Prepared {
            policy,
            report,
            mode,
        })
    }
}

impl Prepared {
    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// Best-effort adjustments known before the handshake.
    pub fn adjustments(&self) -> &[Difference] {
        &self.report
    }

    /// Compare the first emitted packet and actual negotiation, including
    /// a declined scale of zero (which cannot be inferred from local_scale).
    pub fn verify(&self, handshake: &Handshake) -> Result<Vec<Difference>, Difference> {
        let mut report = self.report.clone();
        let local = &handshake.local;
        let (name, requested) = match local.role {
            Role::Active => ("syn", self.policy.syn),
            Role::Passive => ("syn_ack", self.policy.syn_ack),
        };
        let header = requested
            .ip_profile
            .ok_or_else(|| invalid("ip", "family"))?;
        if local.ipv4.is_some() != (header.family() == IpFamily::V4)
            || local.flow_label.is_some() != (header.family() == IpFamily::V6)
        {
            return Err(invalid("ip", "family"));
        }
        let mut effective = self.policy;
        for packet in [
            &mut effective.ack,
            &mut effective.data,
            &mut effective.retry,
            &mut effective.close,
        ] {
            packet.options.negotiate(handshake.negotiated.timestamps);
        }
        if effective != handshake.requested {
            return Err(invalid("tcp", "policy"));
        }
        let offer = requested.options.offer();
        let peer = handshake.peer.options.offer();
        let negotiated = handshake.negotiated;
        for (field, declined) in [
            ("scale", offer.scale.is_some() && peer.scale.is_none()),
            ("sack", offer.sack && !negotiated.sack),
            (
                "timestamps",
                offer.timestamp.is_some() && !negotiated.timestamps,
            ),
            ("ecn", self.policy.ecn && !negotiated.ecn),
        ] {
            if declined {
                self.mode
                    .adjust(&mut report, "negotiation", field, Reason::PeerDeclined)?;
            }
        }
        let filter = (local.role == Role::Passive).then_some(peer);
        let expected = requested.options.render(filter, 0, 0, &[]);
        for (field, changed) in [
            ("hop_limit", requested.hop_limit != local.hop_limit),
            (
                "traffic_class",
                requested.traffic_class.bits() != local.traffic_class,
            ),
            ("window", self.policy.initial_window != local.header.window),
            (
                "options",
                !expected
                    .iter_options()
                    .map(|o| o.shape())
                    .eq(local.options.iter_options().map(|o| o.shape())),
            ),
            (
                "identification",
                local
                    .ipv4
                    .is_some_and(|v| (v.identification != 0) != header.generated()),
            ),
            (
                "df",
                local.ipv4.is_some_and(|v| v.dont_fragment != requested.df),
            ),
            (
                "flow_label",
                local
                    .flow_label
                    .is_some_and(|v| (v != 0) != header.generated()),
            ),
        ] {
            if changed {
                self.mode
                    .adjust(&mut report, name, field, Reason::Endpoint)?;
            }
        }
        Ok(report)
    }
}
