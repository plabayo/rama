//! Sender-side transport observations. Attach a slot to the connection whose
//! packets were observed. A proxy's SYN describes the proxy, not the browser.
//! OS metadata comes from the capture manifest, never from a fingerprint.

use super::joint::{CapturedSlot, CapturedSlotKind};
use crate::profile::{
    format::canonical::{
        CanonicalDomain, CanonicalReader, CanonicalValue, CanonicalWriter,
        ProfileDataError as Error,
    },
    model::identity::{ConnectionContext, ConnectionIpFamily, Transport},
};
use rama_net::{
    ip::{
        IpFamily, IpProtocol, TrafficClass,
        profile::{Header, IpProfile},
    },
    transport::TransportProtocol as Protocol,
};
use rama_tcp::userspace::{
    Layout, Observation as TcpObservation, Role,
    capture::{CaptureError, PacketShape, Trace},
    wire::{Flags, MAX_OPTIONS_LEN},
};
use rama_udp::userspace::{
    Observation as UdpObservation,
    wire::{self, IpFields},
};
use serde::{Serialize, Serializer};
use std::{str::from_utf8, time::Duration};

/// Sender of the observation, independent of the local capture direction.
#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Sender {
    Client,
    Server,
}

#[derive(Serialize, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Provenance {
    Synthetic,
    Fixture(Box<str>),
    /// Reference into a caller-owned manifest. Admission is not certification.
    Capture(Box<str>),
}

#[derive(Serialize, Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct TransportKey {
    pub os: Box<str>,
    pub release: Box<str>,
    pub build: Box<str>,
    pub sender: Sender,
    pub family: IpFamily,
    pub protocol: Protocol,
    pub scenario: Box<str>,
    pub path_class: Box<str>,
    pub provenance: Provenance,
}

/// Only stable advertised settings. A missing slot conveys no observation.
/// Layouts outside the supported subset fail capture explicitly.
#[derive(Serialize, Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Opening {
    Tcp {
        #[serde(serialize_with = "serialize_options")]
        options: Layout,
        window: u16,
        ecn: bool,
    },
    Udp {
        checksum: bool,
        apc: bool,
        mds: Option<u16>,
    },
}

#[derive(Serialize, Clone, Debug, Eq, PartialEq, Hash)]
pub struct TransportCapture {
    pub key: TransportKey,
    pub name: Box<str>,
    pub ip: IpProfile,
    pub opening: Opening,
    /// Present only for a complete controlled TCP exchange.
    pub trace: Option<Box<Trace>>,
}

impl TransportKey {
    /// Count named observations within the same manifest scope. The name
    /// and packet fields are values, not separate structure buckets.
    pub(in crate::profile) fn structural(&self, maximum: usize) -> Result<CanonicalValue, Error> {
        let mut w = CanonicalWriter::new(CanonicalDomain::TransportStructure, maximum)?;
        let k = self;
        for label in [&k.os, &k.release, &k.build, &k.scenario, &k.path_class] {
            write_label(&mut w, label)?;
        }
        match &k.provenance {
            Provenance::Synthetic => w.u8(0)?,
            Provenance::Fixture(name) => {
                w.u8(1)?;
                write_label(&mut w, name)?;
            }
            Provenance::Capture(name) => {
                w.u8(2)?;
                write_label(&mut w, name)?;
            }
        }
        w.u8(u8::from(k.sender == Sender::Server))?;

        w.u8(match self.family {
            IpFamily::V4 => 4,
            IpFamily::V6 => 6,
        })?;
        w.u8(match self.protocol {
            Protocol::Tcp => 6,
            Protocol::Udp => 17,
        })?;
        Ok(w.finish())
    }

    pub(in crate::profile) fn from_structure(
        value: &CanonicalValue,
        maximum: usize,
    ) -> Result<Self, Error> {
        value.verify(CanonicalDomain::TransportStructure, maximum)?;
        let mut r = CanonicalReader::new(&value.bytes, CanonicalDomain::TransportStructure)?;
        let os = label(&mut r)?;
        let release = label(&mut r)?;
        let build = label(&mut r)?;
        let scenario = label(&mut r)?;
        let path_class = label(&mut r)?;
        let provenance = match r.u8()? {
            0 => Provenance::Synthetic,
            1 => Provenance::Fixture(label(&mut r)?),
            2 => Provenance::Capture(label(&mut r)?),
            _ => return Err(INVALID),
        };
        let sender = if flag(&mut r)? {
            Sender::Server
        } else {
            Sender::Client
        };

        let family = match r.u8()? {
            4 => IpFamily::V4,
            6 => IpFamily::V6,
            _ => return Err(INVALID),
        };
        let protocol = match r.u8()? {
            6 => Protocol::Tcp,
            17 => Protocol::Udp,
            _ => return Err(INVALID),
        };
        r.finish()?;
        let key = Self {
            os,
            release,
            build,
            scenario,
            path_class,
            provenance,
            family,
            protocol,
            sender,
        };
        if key.structural(maximum)?.bytes != value.bytes {
            return Err(INVALID);
        }
        Ok(key)
    }
}

impl TransportCapture {
    /// Supply the measured distance from the sender (zero at egress).
    /// A remote packet of unknown distance is suitable for inspection only.
    pub fn tcp(
        key: TransportKey,
        name: impl Into<Box<str>>,
        o: &TcpObservation,
        hops: u8,
    ) -> Result<Self, Error> {
        let ip = o.ip_profile(hops).map_err(|_error| INVALID)?;
        let server = o.header.flags.contains(Flags::ACK);
        if server != (key.sender == Sender::Server)
            || key.family != ip.header.family()
            || key.protocol != Protocol::Tcp
        {
            return Err(INVALID);
        }
        let ecn = o.header.flags.contains(Flags::ECE);
        let options = o
            .opening_layout()
            .map_err(|_error| Error::Unsupported("TCP opening"))?;
        let capture = Self {
            key,
            name: name.into(),
            ip,
            trace: None,
            opening: Opening::Tcp {
                options,
                window: o.header.window,
                ecn,
            },
        };
        Ok(capture)
    }

    /// Capture the controlled exchange defined by [Trace::capture].
    pub fn tcp_trace(
        key: TransportKey,
        name: impl Into<Box<str>>,
        packets: [(Duration, &[u8]); 10],
    ) -> Result<Self, Error> {
        let role = match key.sender {
            Sender::Client => Role::Active,
            Sender::Server => Role::Passive,
        };
        let (open, trace) = Trace::capture(role, packets).map_err(|e| match e {
            CaptureError::Unsupported => Error::Unsupported("TCP trace"),
            _ => Error::Invalid("TCP trace"),
        })?;
        let mut row = Self::tcp(key, name, &open, 0)?;
        row.trace = Some(Box::new(trace));
        Ok(row)
    }

    /// Supply the measured distance as for [Self::tcp]. The manifest must
    /// identify the sender because one datagram cannot establish its role.
    pub fn udp(
        key: TransportKey,
        name: impl Into<Box<str>>,
        o: &UdpObservation,
        hops: u8,
    ) -> Result<Self, Error> {
        let header = match o.header.ip {
            IpFields::V4 {
                dont_fragment,
                identification,
            } => Header::V4 {
                dont_fragment,
                generate_id: identification != 0,
            },
            IpFields::V6 { flow_label } => Header::V6 {
                generate_label: flow_label != 0,
            },
        };
        if key.family != header.family() || key.protocol != Protocol::Udp {
            return Err(INVALID);
        }
        let ip = IpProfile {
            header,
            hop_limit: o.header.hop_limit.checked_add(hops).ok_or(INVALID)?,
            traffic_class: TrafficClass::from_bits(o.header.traffic_class),
        };
        if o.is_reassembled()
            || o.udp_len < wire::HEADER_LEN
            || o.ip_options.as_deref() != Some(&[])
            || o.next_header != (key.family == IpFamily::V6).then_some(IpProtocol::UDP)
            || (key.family == IpFamily::V6 && o.checksum == 0)
        {
            return Err(Error::Unsupported("UDP packet layout"));
        }
        let options = o
            .options
            .replay_options()
            .map_err(|_error| Error::Unsupported("UDP options"))?
            .ok_or(Error::Incomplete("UDP option capture"))?;
        let capture = Self {
            key,
            name: name.into(),
            ip,
            trace: None,
            opening: Opening::Udp {
                checksum: o.checksum != 0,
                apc: options.apc,
                mds: options.mds,
            },
        };
        Ok(capture)
    }

    pub(crate) fn check_context(&self, ctx: &ConnectionContext) -> Result<(), Error> {
        if ctx
            .ip_family
            .is_some_and(|f| (f == ConnectionIpFamily::V4) != (self.key.family == IpFamily::V4))
            || ctx.transport.is_some_and(|t| {
                self.key.protocol
                    != match t {
                        Transport::Tcp | Transport::TlsTcp => Protocol::Tcp,
                        Transport::Quic | Transport::QuicTls => Protocol::Udp,
                    }
            })
        {
            return Err(Error::Invalid("transport context"));
        }
        Ok(())
    }

    pub fn slot(&self, maximum: usize) -> Result<CapturedSlot, Error> {
        Ok(CapturedSlot {
            kind: CapturedSlotKind::Transport,
            value: self.canonical(maximum)?,
        })
    }

    pub fn canonical(&self, maximum: usize) -> Result<CanonicalValue, Error> {
        let k = &self.key;
        if self.ip.header.family() != k.family || self.ip.hop_limit == 0 {
            return Err(INVALID);
        }
        let mut w = CanonicalWriter::new(CanonicalDomain::Transport, maximum)?;
        if self.trace.is_some() && self.tcp_policy().is_none() {
            return Err(INVALID);
        }
        w.bytes(&k.structural(maximum)?.bytes)?;
        write_label(&mut w, &self.name)?;
        write_ip(&mut w, self.ip)?;
        match (k.protocol, self.opening) {
            (
                Protocol::Tcp,
                Opening::Tcp {
                    window,
                    ecn,
                    options,
                },
            ) => {
                Layout::replay(options.bytes()).map_err(|_error| INVALID)?;
                w.u8(if self.trace.is_some() {
                    TCP_TRACE_V1
                } else {
                    6
                })?;
                w.u16(window)?;
                w.u8(ecn.into())?;
                w.bytes(options.bytes())?;
            }
            (Protocol::Udp, Opening::Udp { checksum, apc, mds }) => {
                if !checksum && k.family == IpFamily::V6 {
                    return Err(INVALID);
                }
                w.u8(17)?;
                w.u8(checksum.into())?;
                w.u8(apc.into())?;
                w.u8(mds.is_some().into())?;
                if let Some(size) = mds {
                    w.u16(size)?;
                }
            }
            _ => return Err(INVALID),
        }
        if let Some(trace) = self.trace.as_deref() {
            for shape in [trace.ack, trace.data, trace.retry, trace.close] {
                write_ip(&mut w, shape.ip)?;
                w.bytes(shape.options.bytes())?;
            }
            w.u16(trace.queued_window)?;
            w.u16(trace.empty_window)?;
            for time in [
                trace.opening_retry,
                trace.ack_delay,
                trace.data_retry,
                trace.timestamp_tick.unwrap_or_default(),
            ] {
                w.u32(time.as_millis().try_into().map_err(|_error| INVALID)?)?;
            }
        }
        Ok(w.finish())
    }

    pub fn from_canonical(value: &CanonicalValue, maximum: usize) -> Result<Self, Error> {
        value.verify(CanonicalDomain::Transport, maximum)?;
        let mut r = CanonicalReader::new(&value.bytes, CanonicalDomain::Transport)?;
        let structure = r.bytes(maximum)?;
        let key = TransportKey::from_structure(
            &CanonicalValue::from_bytes(value.bytes.slice_ref(structure)),
            maximum,
        )?;
        let name = label(&mut r)?;
        let ip = read_ip(&mut r)?;
        let family = ip.header.family();
        let kind = r.u8()?;
        let (protocol, opening) = match kind {
            6 | TCP_TRACE_V1 => (
                Protocol::Tcp,
                Opening::Tcp {
                    window: r.u16()?,
                    ecn: flag(&mut r)?,
                    options: Layout::replay(r.bytes(MAX_OPTIONS_LEN)?).map_err(|_error| INVALID)?,
                },
            ),
            17 => (
                Protocol::Udp,
                Opening::Udp {
                    checksum: flag(&mut r)?,
                    apc: flag(&mut r)?,
                    mds: if flag(&mut r)? { Some(r.u16()?) } else { None },
                },
            ),
            _ => return Err(INVALID),
        };
        let trace = if kind == TCP_TRACE_V1 {
            let mut shape = || -> Result<PacketShape, Error> {
                Ok(PacketShape {
                    ip: read_ip(&mut r)?,
                    options: Layout::replay(r.bytes(MAX_OPTIONS_LEN)?).map_err(|_error| INVALID)?,
                })
            };
            Some(Box::new(Trace {
                ack: shape()?,
                data: shape()?,
                retry: shape()?,
                close: shape()?,
                queued_window: r.u16()?,
                empty_window: r.u16()?,
                opening_retry: Duration::from_millis(u64::from(r.u32()?)),
                ack_delay: Duration::from_millis(u64::from(r.u32()?)),
                data_retry: Duration::from_millis(u64::from(r.u32()?)),
                timestamp_tick: match r.u32()? {
                    0 => None,
                    n => Some(Duration::from_millis(u64::from(n))),
                },
            }))
        } else {
            None
        };
        r.finish()?;
        if key.protocol != protocol || key.family != family {
            return Err(INVALID);
        }
        let capture = Self {
            key,
            name,
            ip,
            opening,
            trace,
        };
        if capture.canonical(maximum)?.bytes != value.bytes {
            return Err(INVALID);
        }
        Ok(capture)
    }
}

// Version the extended TCP value independently of the compiled container.
const TCP_TRACE_V1: u8 = 0x86;

#[cfg(feature = "embed-profiles")]
pub(in crate::profile) fn has_trace(bytes: &[u8]) -> bool {
    CanonicalReader::new(bytes, CanonicalDomain::Transport)
        .and_then(|mut r| {
            r.bytes(bytes.len())?;
            r.bytes(LABEL_BYTES)?;
            read_ip(&mut r)?;
            r.u8()
        })
        .is_ok_and(|kind| kind == TCP_TRACE_V1)
}

fn write_ip(w: &mut CanonicalWriter, ip: IpProfile) -> Result<(), Error> {
    match ip.header {
        Header::V4 {
            dont_fragment,
            generate_id,
        } => {
            w.u8(4)?;
            w.u8(dont_fragment.into())?;
            w.u8(generate_id.into())?;
        }
        Header::V6 { generate_label } => {
            w.u8(6)?;
            w.u8(generate_label.into())?;
        }
    }
    w.u8(ip.hop_limit)?;
    w.u8(ip.traffic_class.bits())?;

    Ok(())
}

fn read_ip(r: &mut CanonicalReader<'_>) -> Result<IpProfile, Error> {
    let header = match r.u8()? {
        4 => Header::V4 {
            dont_fragment: flag(r)?,
            generate_id: flag(r)?,
        },
        6 => Header::V6 {
            generate_label: flag(r)?,
        },
        _ => return Err(INVALID),
    };

    let ip = IpProfile {
        header,
        hop_limit: r.u8()?,
        traffic_class: TrafficClass::from_bits(r.u8()?),
    };

    Ok(ip)
}

fn serialize_options<S: Serializer>(layout: &Layout, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(layout.bytes())
}

const INVALID: Error = Error::Invalid("transport capture");
const LABEL_BYTES: usize = 96;

fn flag(r: &mut CanonicalReader<'_>) -> Result<bool, Error> {
    match r.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(INVALID),
    }
}

fn label(r: &mut CanonicalReader<'_>) -> Result<Box<str>, Error> {
    Ok(from_utf8(r.bytes(LABEL_BYTES)?)
        .map_err(|_error| INVALID)?
        .into())
}

fn write_label(w: &mut CanonicalWriter, s: &str) -> Result<(), Error> {
    if s.is_empty()
        || s != s.trim()
        || s.len() > LABEL_BYTES
        || !s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(INVALID);
    }
    w.bytes(s.as_bytes())
}
