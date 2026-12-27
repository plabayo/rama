//! Protocol-owned order normalization precedes statistical classification.

use rama_http::proto::h3::SettingId;
use rama_quic_proto::{
    Version, transport_parameters::TransportParameterId, version::VersionInformation,
};
use rama_utils::octets::kib;
use serde::{Deserialize, Serialize};

use crate::profile::{
    capture::completeness::ProfileCaptureCompleteness,
    format::canonical::{
        CanonicalReader, CanonicalValue, CanonicalWriter, ORDER_DOMAIN, ORDER_STRUCTURE_DOMAIN,
        ProfileDataError,
    },
};

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
/// The protocol registry whose ordered identifiers were observed.
pub enum OrderNamespace {
    /// QUIC transport parameters.
    QuicParameter,
    /// HTTP/3 settings.
    Http3Setting,
    /// QUIC versions.
    QuicVersion,
}

impl OrderNamespace {
    pub(in crate::profile) fn tag(self) -> u8 {
        match self {
            Self::QuicParameter => 0,
            Self::Http3Setting => 1,
            Self::QuicVersion => 2,
        }
    }

    pub(in crate::profile) fn from_tag(tag: u8) -> Result<Self, ProfileDataError> {
        match tag {
            0 => Ok(Self::QuicParameter),
            1 => Ok(Self::Http3Setting),
            2 => Ok(Self::QuicVersion),
            _ => Err(ProfileDataError::Invalid("order namespace")),
        }
    }

    /// Namespace membership is only a candidate marker, never a generation rule.
    #[must_use]
    pub fn reserved_candidate(self, id: u64) -> bool {
        match self {
            Self::QuicParameter => id < (1 << 62) && TransportParameterId::from(id).is_reserved(),
            Self::Http3Setting => id < (1 << 62) && SettingId::new(id).is_reserved(),
            Self::QuicVersion => {
                u32::try_from(id).is_ok_and(|id| Version::from_u32(id).is_reserved())
            }
        }
    }

    fn connection_owned(self, id: u64) -> bool {
        matches!(self, Self::QuicParameter)
            && TransportParameterId::from(id).has_connection_specific_value()
    }

    fn connection_value(self, id: u64) -> bool {
        matches!(self, Self::QuicParameter) && TransportParameterId::from(id).is_observation_only()
    }

    fn validate_field(
        self,
        field: &OrderedProtocolField,
        limits: OrderCaptureLimits,
    ) -> Result<(), ProfileDataError> {
        let limit = match self {
            Self::QuicVersion => u64::from(u32::MAX),
            Self::QuicParameter | Self::Http3Setting => (1 << 62) - 1,
        };
        if field.id > limit
            || match &field.value {
                ProtocolValue::Literal(bytes) => bytes.len() > limits.bytes,
                // Redacted transport bindings retain a scalar, not the wire payload.
                ProtocolValue::ConnectionLength(length) => *length > usize::from(u16::MAX),
            }
        {
            return Err(ProfileDataError::LimitExceeded("ordered protocol field"));
        }
        if self.connection_owned(field.id)
            != matches!(field.value, ProtocolValue::ConnectionLength(_))
        {
            return Err(ProfileDataError::Invalid("protocol value ownership"));
        }
        match (self, &field.value) {
            (Self::Http3Setting, ProtocolValue::Literal(bytes)) => {
                let bytes: [u8; 8] = bytes
                    .as_ref()
                    .try_into()
                    .map_err(|_error| ProfileDataError::Invalid("SETTINGS value encoding"))?;
                if u64::from_be_bytes(bytes) >= (1 << 62) {
                    return Err(ProfileDataError::Invalid("SETTINGS value range"));
                }
            }
            (Self::QuicParameter, ProtocolValue::Literal(bytes))
                if TransportParameterId::from(field.id)
                    == TransportParameterId::VersionInformation =>
            {
                version_information(bytes, limits)?;
            }
            (Self::QuicVersion, ProtocolValue::Literal(bytes)) if !bytes.is_empty() => {
                return Err(ProfileDataError::Invalid("QUIC version payload"));
            }
            _ => (),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
/// Resource limits for one retained ordered protocol capture.
pub struct OrderCaptureLimits {
    /// Maximum number of ordered fields.
    pub elements: usize,
    /// Maximum encoded bytes, including the canonical envelope.
    pub bytes: usize,
}

impl Default for OrderCaptureLimits {
    fn default() -> Self {
        Self {
            elements: 256,
            bytes: kib(16),
        }
    }
}

/// Transport bindings and opaque handshake messages retain only their shape.
/// Literal ordering is also used to canonicalize structural multisets.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ProtocolValue {
    /// A reusable protocol value retained exactly.
    Literal(Box<[u8]>),
    /// Length of connection-specific material whose contents were discarded.
    ConnectionLength(usize),
}

impl ProtocolValue {
    fn encode(&self, writer: &mut CanonicalWriter) -> Result<(), ProfileDataError> {
        match self {
            Self::Literal(bytes) => {
                writer.u8(0)?;
                writer.bytes(bytes)
            }
            Self::ConnectionLength(length) => {
                writer.u8(1)?;
                writer.u64(*length as u64)
            }
        }
    }

    fn decode(
        reader: &mut CanonicalReader<'_>,
        limits: OrderCaptureLimits,
    ) -> Result<Self, ProfileDataError> {
        match reader.u8()? {
            0 => Ok(Self::Literal(reader.bytes(limits.bytes)?.into())),
            1 => Ok(Self::ConnectionLength(reader.count(usize::from(u16::MAX))?)),
            _ => Err(ProfileDataError::Invalid("protocol value tag")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
/// One identifier and capture-safe value in an observed protocol order.
pub struct OrderedProtocolField {
    /// Raw identifier in the namespace's protocol registry.
    pub id: u64,
    /// Literal reusable value or redacted connection-specific shape.
    pub value: ProtocolValue,
}

#[derive(Debug, Clone, Serialize)]
/// A complete ordered list from one protocol namespace.
pub struct OrderedProtocolCapture {
    /// Whether the source observation was complete enough to retain.
    pub completeness: ProfileCaptureCompleteness,
    /// Registry used to interpret the field identifiers.
    pub namespace: OrderNamespace,
    /// Fields in their observed wire order.
    pub fields: Box<[OrderedProtocolField]>,
}

impl OrderedProtocolCapture {
    /// Values for SETTINGS use eight-byte big-endian integers; version values are empty.
    /// Source completeness is required before iterating or retaining available fields.
    pub fn capture<B: AsRef<[u8]>>(
        completeness: ProfileCaptureCompleteness,
        namespace: OrderNamespace,
        input: impl IntoIterator<Item = (u64, B)>,
        limits: OrderCaptureLimits,
    ) -> Result<Self, ProfileDataError> {
        Self::try_capture(completeness, namespace, input.into_iter().map(Ok), limits)
    }

    /// Capture fields from a fallible iterator.
    pub(crate) fn try_capture<B: AsRef<[u8]>>(
        completeness: ProfileCaptureCompleteness,
        namespace: OrderNamespace,
        input: impl IntoIterator<Item = Result<(u64, B), ProfileDataError>>,
        limits: OrderCaptureLimits,
    ) -> Result<Self, ProfileDataError> {
        completeness.require_complete("protocol order observation")?;
        let mut fields = Vec::new();
        let mut remaining = limits.bytes;
        for parameter in input {
            let (id, bytes) = parameter?;
            if fields.len() >= limits.elements {
                return Err(ProfileDataError::LimitExceeded("ordered elements"));
            }
            let bytes = bytes.as_ref();
            remaining = remaining
                .checked_sub(8)
                .and_then(|n| n.checked_sub(bytes.len()))
                .ok_or(ProfileDataError::LimitExceeded("ordered input bytes"))?;
            let value = if namespace.connection_owned(id) {
                ProtocolValue::ConnectionLength(bytes.len())
            } else {
                ProtocolValue::Literal(bytes.into())
            };
            let field = OrderedProtocolField { id, value };
            namespace.validate_field(&field, limits)?;
            fields.push(field);
        }
        let captured = Self {
            completeness,
            namespace,
            fields: fields.into(),
        };
        captured.canonical(limits)?;
        Ok(captured)
    }

    // Nested formats share semantic validation without allocating an unrelated
    // canonical envelope or charging its overhead to their own encoding budget.
    /// Validate the captured fields against the supplied limits.
    pub(in crate::profile) fn validate_fields(
        &self,
        limits: OrderCaptureLimits,
    ) -> Result<(), ProfileDataError> {
        self.completeness
            .require_complete("protocol order observation")?;
        if self.fields.len() > limits.elements {
            return Err(ProfileDataError::LimitExceeded("ordered elements"));
        }
        for field in &self.fields {
            self.namespace.validate_field(field, limits)?;
        }
        Ok(())
    }

    /// Encode this capture in canonical form.
    pub fn canonical(
        &self,
        limits: OrderCaptureLimits,
    ) -> Result<CanonicalValue, ProfileDataError> {
        self.validate_fields(limits)?;
        let mut writer = CanonicalWriter::new(ORDER_DOMAIN, limits.bytes)?;
        writer.u8(self.namespace.tag())?;
        writer.u8(self.completeness.tag())?;
        writer.u64(self.fields.len() as u64)?;
        for field in &self.fields {
            writer.u64(field.id)?;
            field.value.encode(&mut writer)?;
        }
        Ok(writer.finish())
    }

    /// Decode this capture from canonical form.
    pub fn from_canonical(
        value: &CanonicalValue,
        limits: OrderCaptureLimits,
    ) -> Result<Self, ProfileDataError> {
        value.verify(ORDER_DOMAIN, limits.bytes)?;
        let mut reader = CanonicalReader::new(&value.bytes, ORDER_DOMAIN)?;
        let namespace = OrderNamespace::from_tag(reader.u8()?)?;
        let completeness = ProfileCaptureCompleteness::from_tag(reader.u8()?)?;
        completeness.require_complete("protocol order observation")?;
        let count = reader.count(limits.elements)?;
        let mut fields = Vec::new();
        for _ in 0..count {
            let field = OrderedProtocolField {
                id: reader.u64()?,
                value: ProtocolValue::decode(&mut reader, limits)?,
            };
            namespace.validate_field(&field, limits)?;
            fields.push(field);
        }
        reader.finish()?;
        let captured = Self {
            completeness,
            namespace,
            fields: fields.into(),
        };
        if captured.canonical(limits)?.bytes != value.bytes {
            return Err(ProfileDataError::Invalid("noncanonical protocol order"));
        }
        Ok(captured)
    }

    /// Order and reserved-candidate identifiers do not multiply structural rows.
    /// Literal semantic choices and duplicate multiplicity remain in the key.
    /// Complete samples retain path measurements, padding and nested version ordering.
    pub fn structural(
        &self,
        limits: OrderCaptureLimits,
    ) -> Result<CanonicalValue, ProfileDataError> {
        self.canonical(limits)?;
        let mut entries: Vec<_> = self
            .fields
            .iter()
            .map(|field| {
                if self.namespace.reserved_candidate(field.id) {
                    Ok(StructureEntry::Reserved)
                } else {
                    Ok(StructureEntry::Literal(normalized_field(
                        self.namespace,
                        field,
                        limits,
                    )?))
                }
            })
            .collect::<Result<Vec<_>, ProfileDataError>>()?;
        entries.sort_unstable();
        encode_structure(self.namespace, &entries, limits)
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum StructureEntry {
    Literal(OrderedProtocolField),
    Reserved,
}

fn encode_structure(
    namespace: OrderNamespace,
    entries: &[StructureEntry],
    limits: OrderCaptureLimits,
) -> Result<CanonicalValue, ProfileDataError> {
    let mut writer = CanonicalWriter::new(ORDER_STRUCTURE_DOMAIN, limits.bytes)?;
    writer.u8(namespace.tag())?;
    writer.u64(entries.len() as u64)?;
    for entry in entries {
        match entry {
            StructureEntry::Literal(field) => {
                writer.u8(0)?;
                writer.u64(field.id)?;
                field.value.encode(&mut writer)?;
            }
            StructureEntry::Reserved => writer.u8(1)?,
        }
    }
    Ok(writer.finish())
}

pub(in crate::profile) fn validate_structure(
    value: &CanonicalValue,
    maximum_bytes: usize,
) -> Result<(), ProfileDataError> {
    value.verify(ORDER_STRUCTURE_DOMAIN, maximum_bytes)?;
    let limits = OrderCaptureLimits {
        elements: maximum_bytes,
        bytes: maximum_bytes,
    };
    let mut reader = CanonicalReader::new(&value.bytes, ORDER_STRUCTURE_DOMAIN)?;
    let namespace = OrderNamespace::from_tag(reader.u8()?)?;
    let count = reader.count(limits.elements)?;
    let mut entries = Vec::new();
    for _ in 0..count {
        let entry = match reader.u8()? {
            0 => {
                let field = OrderedProtocolField {
                    id: reader.u64()?,
                    value: ProtocolValue::decode(&mut reader, limits)?,
                };
                namespace.validate_field(&field, limits)?;
                if namespace.reserved_candidate(field.id) {
                    return Err(ProfileDataError::Invalid("literal reserved structural key"));
                }
                if normalized_field(namespace, &field, limits)? != field {
                    return Err(ProfileDataError::Invalid("unnormalized protocol structure"));
                }
                StructureEntry::Literal(field)
            }
            1 => StructureEntry::Reserved,
            _ => return Err(ProfileDataError::Invalid("structural element tag")),
        };
        if entries.last().is_some_and(|previous| previous > &entry) {
            return Err(ProfileDataError::Invalid("structural ordering"));
        }
        entries.push(entry);
    }
    reader.finish()?;
    if encode_structure(namespace, &entries, limits)?.bytes != value.bytes {
        return Err(ProfileDataError::Invalid("noncanonical structural key"));
    }
    Ok(())
}

fn version_information(
    bytes: &[u8],
    limits: OrderCaptureLimits,
) -> Result<VersionInformation, ProfileDataError> {
    if bytes.len() / 4 > limits.elements {
        return Err(ProfileDataError::LimitExceeded("QUIC version information"));
    }
    VersionInformation::read(true, bytes.len(), &mut &bytes[..])
        .map_err(|_error| ProfileDataError::Invalid("QUIC version information"))
}

fn normalized_field(
    namespace: OrderNamespace,
    field: &OrderedProtocolField,
    limits: OrderCaptureLimits,
) -> Result<OrderedProtocolField, ProfileDataError> {
    let value = match &field.value {
        ProtocolValue::ConnectionLength(_) => ProtocolValue::ConnectionLength(0),
        ProtocolValue::Literal(_) if namespace.connection_value(field.id) => {
            ProtocolValue::Literal(Box::default())
        }
        ProtocolValue::Literal(bytes)
            if matches!(namespace, OrderNamespace::QuicParameter)
                && TransportParameterId::from(field.id)
                    == TransportParameterId::VersionInformation =>
        {
            let versions = version_information(bytes, limits)?;
            let chosen = versions.chosen();
            let mut available: Vec<_> = versions
                .available()
                .iter()
                .map(|version| {
                    if version.is_reserved() && *version != chosen {
                        Version::from_u32(0x0a0a0a0a)
                    } else {
                        *version
                    }
                })
                .collect();
            // Keep known-version preference order; only reserved placement is a draw.
            available.sort_by_key(|version| version.is_reserved() && *version != chosen);
            let mut bytes = Vec::new();
            VersionInformation::new(chosen, available).write(&mut bytes);
            ProtocolValue::Literal(bytes.into())
        }
        value @ ProtocolValue::Literal(_) => value.clone(),
    };
    Ok(OrderedProtocolField {
        id: field.id,
        value,
    })
}

#[cfg(test)]
mod tests;
