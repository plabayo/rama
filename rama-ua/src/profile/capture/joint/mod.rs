//! Complete component tuples retain observed cross-component correlations.

#[cfg(feature = "tls")]
mod revision;
#[cfg(feature = "tls")]
pub use revision::{ConnectionCaptureKind, connection_capture_kind};

use rama_net::transport::TransportProtocol;
use rama_utils::octets::kib;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

#[cfg(feature = "tls")]
use crate::profile::capture::tls::{
    TlsCapture, TlsCaptureLimits, TlsCaptureTransport, TlsCapturedExtensionValue,
    structure::decode_tls_structure,
};

use crate::profile::{
    capture::{
        completeness::ProfileCaptureCompleteness,
        headers::{HeaderCapture, HeaderCapturePolicy, structure::normalize_header_structure},
        http2::{H2Capture, H2CaptureLimits},
        http3::{
            H3ClientSequenceCapture, H3SequenceCaptureLimits,
            bootstrap::{H3BootstrapCapture, H3BootstrapLimits},
        },
        order::{OrderCaptureLimits, OrderNamespace, OrderedProtocolCapture, validate_structure},
        pseudo_headers::PseudoHeaderCapture,
        quic::{QuicFlightCapture, QuicFlightCaptureLimits},
        runtime::RuntimeProfileCapture,
        transport::{TransportCapture, TransportKey},
    },
    format::canonical::{
        CanonicalDomain, CanonicalReader, CanonicalValue, CanonicalWriter, HEADER_DOMAIN,
        HEADER_STRUCTURE_DOMAIN, JOINT_DOMAIN, JOINT_STRUCTURE_DOMAIN, ORDER_STRUCTURE_DOMAIN,
        ProfileDataError, ValueId,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum CaptureLevel {
    Connection,
    Request,
}

impl CaptureLevel {
    fn tag(self) -> u8 {
        match self {
            Self::Connection => 0,
            Self::Request => 1,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ProfileDataError> {
        match tag {
            0 => Ok(Self::Connection),
            1 => Ok(Self::Request),
            _ => Err(ProfileDataError::Invalid("joint capture level")),
        }
    }
}

// Append new kinds: declaration order and numeric tags are both wire contracts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum CapturedSlotKind {
    /// Request header names, order and capture-safe value bindings.
    Headers,
    /// Ordered effective QUIC parameters, from the inner when ECH is accepted.
    QuicParameters,
    /// HTTP/3 SETTINGS sent on the client's control stream.
    Http3Settings,
    /// QUIC version-negotiation information advertised by the client.
    QuicVersions,
    /// Effective ClientHello over TCP; the decrypted inner when ECH is accepted.
    TcpTls,
    /// Effective ClientHello over QUIC; the decrypted inner when ECH is accepted.
    QuicTls,
    /// Initial HTTP/2 frames, including SETTINGS and connection flow control.
    Http2EarlyFrames,
    /// Request pseudo-header names and their wire order.
    PseudoHeaders,
    /// Request runtime observations that supplement the protocol captures.
    RuntimeMetadata,
    /// Layout of the client's first QUIC flight, including packet and frame sizes.
    QuicFirstFlight,
    /// Initial HTTP/3 stream, control-frame and QPACK instruction sequence.
    Http3Sequence,
    /// Correlation between HTTP/3 startup state and the initial request.
    Http3Bootstrap,
    /// Wire outer paired with the effective inner in the TLS slot of this connection.
    TlsOuter,
    /// Wire outer parameters when ECH carries a different effective parameter tuple.
    QuicOuterParameters,
    /// A redacted TCP opening or UDP datagram observed on this connection.
    Transport,
}

impl CapturedSlotKind {
    /// Whether this slot holds the effective ClientHello of a connection.
    #[cfg(feature = "tls")]
    pub(in crate::profile) fn is_effective_tls(self) -> bool {
        matches!(self, Self::TcpTls | Self::QuicTls)
    }

    pub(in crate::profile) fn tag(self) -> u16 {
        match self {
            Self::Headers => 0,
            Self::QuicParameters => 1,
            Self::Http3Settings => 2,
            Self::QuicVersions => 3,
            Self::TcpTls => 4,
            Self::QuicTls => 5,
            Self::Http2EarlyFrames => 6,
            Self::PseudoHeaders => 7,
            Self::RuntimeMetadata => 8,
            Self::QuicFirstFlight => 9,
            Self::Http3Sequence => 10,
            Self::Http3Bootstrap => 12,
            Self::TlsOuter => 13,
            Self::QuicOuterParameters => 14,
            Self::Transport => 15,
        }
    }

    pub(in crate::profile) fn from_tag(tag: u16) -> Result<Self, ProfileDataError> {
        match tag {
            0 => Ok(Self::Headers),
            1 => Ok(Self::QuicParameters),
            2 => Ok(Self::Http3Settings),
            3 => Ok(Self::QuicVersions),
            4 => Ok(Self::TcpTls),
            5 => Ok(Self::QuicTls),
            6 => Ok(Self::Http2EarlyFrames),
            7 => Ok(Self::PseudoHeaders),
            8 => Ok(Self::RuntimeMetadata),
            9 => Ok(Self::QuicFirstFlight),
            10 => Ok(Self::Http3Sequence),
            12 => Ok(Self::Http3Bootstrap),
            13 => Ok(Self::TlsOuter),
            14 => Ok(Self::QuicOuterParameters),
            15 => Ok(Self::Transport),
            _ => Err(ProfileDataError::Unsupported("joint slot kind")),
        }
    }

    fn level(self) -> CaptureLevel {
        match self {
            Self::Headers | Self::PseudoHeaders | Self::RuntimeMetadata => CaptureLevel::Request,
            _ => CaptureLevel::Connection,
        }
    }

    fn namespace(self) -> Option<OrderNamespace> {
        match self {
            Self::Headers
            | Self::Transport
            | Self::Http3Sequence
            | Self::Http3Bootstrap
            | Self::QuicFirstFlight
            | Self::RuntimeMetadata
            | Self::PseudoHeaders
            | Self::TlsOuter
            | Self::TcpTls
            | Self::QuicTls
            | Self::Http2EarlyFrames => None,
            Self::QuicParameters | Self::QuicOuterParameters => Some(OrderNamespace::QuicParameter),
            Self::Http3Settings => Some(OrderNamespace::Http3Setting),
            Self::QuicVersions => Some(OrderNamespace::QuicVersion),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CapturedSlot {
    pub kind: CapturedSlotKind,
    pub value: CanonicalValue,
}

impl CapturedSlot {
    /// The same owned normalization is used by joint and individual buckets.
    pub fn structural(&self, maximum_bytes: usize) -> Result<CanonicalValue, ProfileDataError> {
        validate_slot(self, false, maximum_bytes)?;
        if self.kind == CapturedSlotKind::Transport {
            return TransportCapture::from_canonical(&self.value, maximum_bytes)?
                .key
                .structural(maximum_bytes);
        }
        if self.kind == CapturedSlotKind::Http3Bootstrap {
            let limits = H3BootstrapLimits {
                bytes: maximum_bytes,
                ..Default::default()
            };
            return H3BootstrapCapture::from_canonical(&self.value, limits)?.structural(limits);
        }
        if self.kind == CapturedSlotKind::Http3Sequence {
            let limits = H3SequenceCaptureLimits {
                bytes: maximum_bytes,
                ..H3SequenceCaptureLimits::default()
            };
            return H3ClientSequenceCapture::from_canonical(&self.value, limits)?
                .structural(limits);
        }
        if self.kind == CapturedSlotKind::QuicFirstFlight {
            let limits = QuicFlightCaptureLimits {
                bytes: maximum_bytes,
                ..QuicFlightCaptureLimits::default()
            };
            return QuicFlightCapture::from_canonical(&self.value, limits)?.structural(limits);
        }
        if self.kind == CapturedSlotKind::RuntimeMetadata {
            return RuntimeProfileCapture::from_canonical(&self.value, maximum_bytes)?
                .structural(maximum_bytes);
        }
        if self.kind == CapturedSlotKind::PseudoHeaders {
            return PseudoHeaderCapture::from_canonical(&self.value, maximum_bytes)?
                .structural(maximum_bytes);
        }
        if self.kind == CapturedSlotKind::Http2EarlyFrames {
            let limits = H2CaptureLimits {
                frames: maximum_bytes,
                settings: maximum_bytes,
                bytes: maximum_bytes,
            };
            return H2Capture::from_canonical(&self.value, limits)?.structural(limits);
        }
        if matches!(
            self.kind,
            CapturedSlotKind::TcpTls | CapturedSlotKind::QuicTls | CapturedSlotKind::TlsOuter
        ) {
            #[cfg(feature = "tls")]
            {
                let limits = TlsCaptureLimits::uniform(maximum_bytes);
                return TlsCapture::from_canonical(&self.value, limits)?.structural(limits);
            }

            #[cfg(not(feature = "tls"))]
            return Err(ProfileDataError::Unsupported("TLS profile component"));
        }
        if self.kind == CapturedSlotKind::Headers {
            let policy = HeaderCapturePolicy {
                fields: maximum_bytes,
                bytes: maximum_bytes,
                overrides: Box::default(),
            };
            HeaderCapture::from_canonical(&self.value, &policy)?.structural(&policy)
        } else {
            let limits = OrderCaptureLimits {
                elements: maximum_bytes,
                bytes: maximum_bytes,
            };
            OrderedProtocolCapture::from_canonical(&self.value, limits)?.structural(limits)
        }
    }
}

#[derive(Debug, Clone)]
pub struct JointCapture {
    pub completeness: ProfileCaptureCompleteness,
    pub level: CaptureLevel,
    pub slots: Box<[CapturedSlot]>,
}

#[derive(Debug, Clone, Copy)]
pub struct JointCaptureLimits {
    pub slots: usize,
    pub value_bytes: usize,
    pub bytes: usize,
}

impl Default for JointCaptureLimits {
    fn default() -> Self {
        Self {
            slots: 16,
            value_bytes: kib(16),
            bytes: kib(64),
        }
    }
}

fn validate_slot(
    slot: &CapturedSlot,
    structural: bool,
    maximum: usize,
) -> Result<(), ProfileDataError> {
    if matches!(
        slot.kind,
        CapturedSlotKind::TcpTls | CapturedSlotKind::QuicTls | CapturedSlotKind::TlsOuter
    ) {
        #[cfg(feature = "tls")]
        {
            let capture = if structural {
                decode_tls_structure(&slot.value, maximum)?
            } else {
                TlsCapture::from_canonical(&slot.value, TlsCaptureLimits::uniform(maximum))?
            };
            if !matches!(
                (slot.kind, capture.transport),
                (CapturedSlotKind::TlsOuter, _)
                    | (CapturedSlotKind::TcpTls, TlsCaptureTransport::Tcp)
                    | (CapturedSlotKind::QuicTls, TlsCaptureTransport::Quic)
            ) {
                return Err(ProfileDataError::Invalid("joint TLS transport"));
            }
            return Ok(());
        }

        #[cfg(not(feature = "tls"))]
        return Err(ProfileDataError::Unsupported("TLS profile component"));
    }
    if slot.kind == CapturedSlotKind::Http3Bootstrap {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::H3BootstrapStructure
            } else {
                CanonicalDomain::H3Bootstrap
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::Http3Sequence {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::H3SequenceStructure
            } else {
                CanonicalDomain::H3Sequence
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::Transport {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::TransportStructure
            } else {
                CanonicalDomain::Transport
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::QuicFirstFlight {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::QuicFlightStructure
            } else {
                CanonicalDomain::QuicFlight
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::RuntimeMetadata {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::RuntimeMetadataStructure
            } else {
                CanonicalDomain::RuntimeMetadata
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::PseudoHeaders {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::PseudoHeaderStructure
            } else {
                CanonicalDomain::PseudoHeaders
            },
            maximum,
        );
    }
    if slot.kind == CapturedSlotKind::Http2EarlyFrames {
        return slot.value.validate_content(
            if structural {
                CanonicalDomain::H2Structure
            } else {
                CanonicalDomain::H2
            },
            maximum,
        );
    }
    let Some(namespace) = slot.kind.namespace() else {
        return slot.value.validate_content(
            if structural {
                HEADER_STRUCTURE_DOMAIN
            } else {
                HEADER_DOMAIN
            },
            maximum,
        );
    };
    if structural {
        validate_structure(&slot.value, maximum)?;
        let mut reader = CanonicalReader::new(&slot.value.bytes, ORDER_STRUCTURE_DOMAIN)?;
        if reader.u8()? != namespace.tag() {
            return Err(ProfileDataError::Invalid("joint structural namespace"));
        }
    } else {
        let captured = OrderedProtocolCapture::from_canonical(
            &slot.value,
            OrderCaptureLimits {
                elements: maximum,
                bytes: maximum,
            },
        )?;
        if captured.namespace.tag() != namespace.tag() {
            return Err(ProfileDataError::Invalid("joint value namespace"));
        }
    }
    Ok(())
}

fn encode_joint(
    capture: &JointCapture,
    structural: bool,
    limits: JointCaptureLimits,
) -> Result<CanonicalValue, ProfileDataError> {
    capture.completeness.require_complete("joint observation")?;
    if capture.slots.len() > limits.slots {
        return Err(ProfileDataError::LimitExceeded("joint slots"));
    }
    // Bound the complete input before collecting references or decoding components.
    let mut remaining = limits.bytes;
    let mut transport = None;
    for slot in &capture.slots {
        let current = match slot.kind {
            CapturedSlotKind::Transport => {
                let key = if structural {
                    TransportKey::from_structure(&slot.value, limits.value_bytes)?
                } else {
                    TransportCapture::from_canonical(&slot.value, limits.value_bytes)?.key
                };
                Some(key.protocol)
            }
            CapturedSlotKind::Headers
            | CapturedSlotKind::TlsOuter
            | CapturedSlotKind::PseudoHeaders
            | CapturedSlotKind::RuntimeMetadata => None,
            CapturedSlotKind::TcpTls | CapturedSlotKind::Http2EarlyFrames => {
                Some(TransportProtocol::Tcp)
            }
            CapturedSlotKind::Http3Sequence
            | CapturedSlotKind::Http3Bootstrap
            | CapturedSlotKind::QuicFirstFlight
            | CapturedSlotKind::QuicTls
            | CapturedSlotKind::QuicParameters
            | CapturedSlotKind::QuicOuterParameters
            | CapturedSlotKind::Http3Settings
            | CapturedSlotKind::QuicVersions => Some(TransportProtocol::Udp),
        };
        if let Some(current) = current {
            if transport.is_some_and(|previous| previous != current) {
                return Err(ProfileDataError::Invalid("mixed connection transports"));
            }
            transport = Some(current);
        }
        if slot.value.bytes.len() > limits.value_bytes {
            return Err(ProfileDataError::LimitExceeded("joint component bytes"));
        }
        remaining = remaining
            .checked_sub(slot.value.bytes.len())
            .ok_or(ProfileDataError::LimitExceeded("joint input bytes"))?;
        if slot.kind.level() != capture.level {
            return Err(ProfileDataError::Invalid(
                "connection/request slot ownership",
            ));
        }
    }
    let mut slots: Vec<_> = capture.slots.iter().collect();
    slots.sort_unstable_by_key(|slot| slot.kind);
    let mut writer = CanonicalWriter::new(
        if structural {
            JOINT_STRUCTURE_DOMAIN
        } else {
            JOINT_DOMAIN
        },
        limits.bytes,
    )?;
    writer.u8(capture.level.tag())?;
    writer.u8(capture.completeness.tag())?;
    writer.u64(slots.len() as u64)?;
    let mut previous = None;
    for slot in slots {
        if previous == Some(slot.kind) {
            return Err(ProfileDataError::Invalid("duplicate joint slot"));
        }
        validate_slot(slot, structural, limits.value_bytes)?;
        writer.u16(slot.kind.tag())?;
        writer.bytes(&slot.value.bytes)?;
        previous = Some(slot.kind);
    }
    #[cfg(feature = "tls")]
    validate_ech_pair(capture, structural, limits.value_bytes)?;
    Ok(writer.finish())
}

#[cfg(feature = "tls")]
fn validate_ech_pair(
    joint: &JointCapture,
    structural: bool,
    maximum: usize,
) -> Result<(), ProfileDataError> {
    let Some(outer) = joint.ech_outer_slot() else {
        // Older evidence may contain an unpaired inner; selection must not use
        // it as an ordinary wire offer.
        return Ok(());
    };
    let decode = |slot: &CapturedSlot| {
        if structural {
            decode_tls_structure(&slot.value, maximum)
        } else {
            TlsCapture::from_canonical(&slot.value, TlsCaptureLimits::uniform(maximum))
        }
    };
    let outer = decode(outer)?;
    let inner = joint.effective_tls_slot().ok_or(ProfileDataError::Invalid(
        "ECH outer without effective TLS companion",
    ))?;
    let inner = decode(inner)?;
    fn ech(capture: &TlsCapture) -> Option<&TlsCapturedExtensionValue> {
        capture
            .extensions
            .iter()
            .find(|extension| {
                extension.id == u16::from(rama_tls::ExtensionId::ENCRYPTED_CLIENT_HELLO)
            })
            .map(|extension| &extension.value)
    }
    if outer.transport != inner.transport
        || !matches!(
            ech(&outer),
            Some(TlsCapturedExtensionValue::EchOuter { .. })
        )
        || !matches!(ech(&inner), Some(TlsCapturedExtensionValue::EchInner))
    {
        return Err(ProfileDataError::Invalid("invalid ECH inner/outer pair"));
    }
    Ok(())
}

fn decode_joint(
    value: &CanonicalValue,
    structural: bool,
    limits: JointCaptureLimits,
) -> Result<JointCapture, ProfileDataError> {
    let domain = if structural {
        JOINT_STRUCTURE_DOMAIN
    } else {
        JOINT_DOMAIN
    };
    value.verify(domain, limits.bytes)?;
    let mut reader = CanonicalReader::new(&value.bytes, domain)?;
    let level = CaptureLevel::from_tag(reader.u8()?)?;
    let completeness = ProfileCaptureCompleteness::from_tag(reader.u8()?)?;
    completeness.require_complete("joint observation")?;
    let count = reader.count(limits.slots)?;
    let mut slots = Vec::new();
    let mut previous = None;
    for _ in 0..count {
        let kind = CapturedSlotKind::from_tag(reader.u16()?)?;
        if previous.is_some_and(|value| value >= kind) {
            return Err(ProfileDataError::Invalid("joint slot ordering"));
        }
        if kind.level() != level {
            return Err(ProfileDataError::Invalid(
                "connection/request slot ownership",
            ));
        }
        let bytes = reader.bytes(limits.value_bytes)?;
        // Slots share the joint capture's buffer rather than copying it.
        let nested = CanonicalValue {
            id: ValueId(Sha256::digest(bytes).into()),
            bytes: value.bytes.slice_ref(bytes),
        };
        let slot = CapturedSlot {
            kind,
            value: nested,
        };
        // Slot kinds admit only leaf domains, so nested tuples cannot cause recursive decoding.
        validate_slot(&slot, structural, limits.value_bytes)?;
        slots.push(slot);
        previous = Some(kind);
    }
    reader.finish()?;
    let capture = JointCapture {
        completeness,
        level,
        slots: slots.into(),
    };
    if encode_joint(&capture, structural, limits)?.bytes != value.bytes {
        return Err(ProfileDataError::Invalid("noncanonical joint capture"));
    }
    Ok(capture)
}

/// Visit the slot tags and value bytes of a trusted joint capture without decoding TLS.
#[cfg(feature = "embed-profiles")]
pub(in crate::profile) fn for_each_joint_slot<'a>(
    value: &'a CanonicalValue,
    mut visit: impl FnMut(u16, &'a [u8]),
) -> Result<(), ProfileDataError> {
    let limits = JointCaptureLimits::default();
    let mut reader = CanonicalReader::new(&value.bytes, JOINT_DOMAIN)?;
    let _level = reader.u8()?;
    let _completeness = reader.u8()?;
    for _ in 0..reader.count(limits.slots)? {
        let tag = reader.u16()?;
        visit(tag, reader.bytes(limits.value_bytes)?);
    }
    reader.finish()
}

/// The slot values of a trusted joint capture, sharing its buffer without decoding TLS.
#[cfg(feature = "embed-profiles")]
pub(in crate::profile) fn joint_slot_values(
    value: &CanonicalValue,
) -> Result<Vec<CanonicalValue>, ProfileDataError> {
    let mut slots = Vec::new();
    for_each_joint_slot(value, |_tag, bytes| {
        slots.push(CanonicalValue {
            id: ValueId(Sha256::digest(bytes).into()),
            bytes: value.bytes.slice_ref(bytes),
        });
    })?;
    Ok(slots)
}

impl JointCapture {
    /// The wire outer ClientHello paired with the effective one, if ECH was accepted.
    #[cfg(feature = "tls")]
    pub(in crate::profile) fn ech_outer_slot(&self) -> Option<&CapturedSlot> {
        self.slots
            .iter()
            .find(|slot| slot.kind == CapturedSlotKind::TlsOuter)
    }

    /// The effective ClientHello: the decrypted inner when ECH was accepted.
    #[cfg(feature = "tls")]
    pub(in crate::profile) fn effective_tls_slot(&self) -> Option<&CapturedSlot> {
        self.slots.iter().find(|slot| slot.kind.is_effective_tls())
    }

    /// Transform the ClientHello as sent on the wire: the outer of an ECH pair, with
    /// its inner regenerated as [`Self::map_ech_pair`] does, else every effective one.
    #[cfg(feature = "tls")]
    pub(in crate::profile) fn map_wire_tls(
        &mut self,
        limits: TlsCaptureLimits,
        mut map: impl FnMut(&mut TlsCapture),
    ) -> Result<(), ProfileDataError> {
        if self.ech_outer_slot().is_some() {
            self.map_ech_pair(limits, map)?;
            return Ok(());
        }
        for slot in &mut self.slots {
            if slot.kind.is_effective_tls() {
                let mut capture = TlsCapture::from_canonical(&slot.value, limits)?;
                map(&mut capture);
                slot.value = capture.canonical(limits)?;
            }
        }
        Ok(())
    }

    /// Transform an outer order and regenerate its correlated native inner.
    /// For unsupported pairs only the outer changes; captured inner evidence is
    /// retained and the backend reports the mismatch during replay preparation.
    #[cfg(feature = "tls")]
    pub(in crate::profile) fn map_ech_pair(
        &mut self,
        limits: TlsCaptureLimits,
        map: impl FnOnce(&mut TlsCapture),
    ) -> Result<bool, ProfileDataError> {
        let Some(outer_index) = self
            .slots
            .iter()
            .position(|slot| slot.kind == CapturedSlotKind::TlsOuter)
        else {
            return Ok(false);
        };
        let inner_index = self
            .slots
            .iter()
            .position(|slot| slot.kind.is_effective_tls())
            .ok_or(ProfileDataError::Invalid(
                "ECH pair missing effective hello",
            ))?;
        let mut outer = TlsCapture::from_canonical(&self.slots[outer_index].value, limits)?;
        let inner = TlsCapture::from_canonical(&self.slots[inner_index].value, limits)?;
        let expected = outer
            .ech_inner_from_outer()
            .map(TlsCapture::with_grease_placeholders)
            .transpose()?;
        let compatible = expected.as_ref() == Some(&inner.with_grease_placeholders()?);
        map(&mut outer);
        if compatible {
            let inner = outer
                .ech_inner_from_outer()
                .ok_or(ProfileDataError::Invalid("ECH order transformation"))?;
            self.slots[inner_index].value = inner.canonical(limits)?;
        }
        self.slots[outer_index].value = outer.canonical(limits)?;
        Ok(compatible)
    }

    pub fn canonical(
        &self,
        limits: JointCaptureLimits,
    ) -> Result<CanonicalValue, ProfileDataError> {
        encode_joint(self, false, limits)
    }

    pub fn from_canonical(
        value: &CanonicalValue,
        limits: JointCaptureLimits,
    ) -> Result<Self, ProfileDataError> {
        decode_joint(value, false, limits)
    }

    /// Structural normalization changes the index, never the retained complete tuple.
    /// Each component uses its owned normalizer and a separate structural namespace.
    pub fn structural(
        &self,
        limits: JointCaptureLimits,
    ) -> Result<CanonicalValue, ProfileDataError> {
        self.canonical(limits)?;
        let slots = self
            .slots
            .iter()
            .map(|slot| {
                let value = slot.structural(limits.value_bytes)?;
                Ok(CapturedSlot {
                    kind: slot.kind,
                    value,
                })
            })
            .collect::<Result<Box<[_]>, ProfileDataError>>()?;
        encode_joint(
            &Self {
                completeness: self.completeness,
                level: self.level,
                slots,
            },
            true,
            limits,
        )
    }
}

/// Compare historical indices under the current normalization without changing
/// their persisted scope IDs, counts, or reservoir sampling identities. Covers H2
/// ACK timing, header keys that retained per-request or per-device literals, and
/// TLS trust anchor lists kept in handshake order.
pub(in crate::profile) fn normalize_stored_structure(
    value: &CanonicalValue,
    maximum: usize,
) -> Result<CanonicalValue, ProfileDataError> {
    let domain = value.validated_domain(maximum)?;
    let h2_limits = H2CaptureLimits {
        frames: maximum,
        settings: maximum,
        bytes: maximum,
    };
    match domain {
        CanonicalDomain::H2Structure => {
            H2Capture::decode(value, h2_limits, true)?.structural(h2_limits)
        }
        HEADER_STRUCTURE_DOMAIN => normalize_header_structure(value, maximum),
        #[cfg(feature = "tls")]
        CanonicalDomain::TlsStructure => {
            decode_tls_structure(value, maximum)?.structural(TlsCaptureLimits::uniform(maximum))
        }
        CanonicalDomain::JointStructure => {
            let limits = JointCaptureLimits {
                slots: maximum,
                value_bytes: maximum,
                bytes: maximum,
            };
            let mut joint = decode_joint(value, true, limits)?;
            for slot in &mut joint.slots {
                match slot.kind {
                    CapturedSlotKind::Http2EarlyFrames => {
                        slot.value = H2Capture::decode(&slot.value, h2_limits, true)?
                            .structural(h2_limits)?;
                    }
                    CapturedSlotKind::Headers => {
                        slot.value = normalize_header_structure(&slot.value, maximum)?;
                    }
                    #[cfg(feature = "tls")]
                    CapturedSlotKind::TcpTls
                    | CapturedSlotKind::QuicTls
                    | CapturedSlotKind::TlsOuter => {
                        slot.value = decode_tls_structure(&slot.value, maximum)?
                            .structural(TlsCaptureLimits::uniform(maximum))?;
                    }
                    _ => {}
                }
            }
            encode_joint(&joint, true, limits)
        }
        _ => Ok(value.clone()),
    }
}

pub(in crate::profile) fn validate_joint_structure(
    value: &CanonicalValue,
    maximum: usize,
) -> Result<(), ProfileDataError> {
    decode_joint(
        value,
        true,
        JointCaptureLimits {
            slots: maximum,
            value_bytes: maximum,
            bytes: maximum,
        },
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
