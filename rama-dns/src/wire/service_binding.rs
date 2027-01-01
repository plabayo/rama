use core::{
    fmt,
    iter::FusedIterator,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use rama_core::bytes::Bytes;
use rama_net::tls::ApplicationProtocol;
use rama_utils::{
    fmt::{hex, utf8_or_hex, write_joined_with},
    macros::enums::enum_builder,
};

use super::{Name, NameParseError};

enum_builder! {
    /// Numeric key for a service binding parameter.
    ///
    /// The values defined for this implementation are the parameters used by
    /// RFC 9460 and RFC 9848. Other registry values are retained by
    /// [`SvcParamKey::Unknown`].
    /// Registry keys from other protocols remain unknown until Rama supports
    /// the protocol that defines their semantics.
    #[non_exhaustive]
    @U16
    pub enum SvcParamKey {
        /// Lists parameters that a client must understand.
        Mandatory => 0,
        /// Lists supported application protocols.
        Alpn => 1,
        /// Suppresses the protocol mapping's default ALPN set.
        NoDefaultAlpn => 2,
        /// Overrides the authority endpoint's port.
        Port => 3,
        /// Carries IPv4 address hints.
        Ipv4Hint => 4,
        /// Carries a TLS Encrypted ClientHello configuration list.
        Ech => 5,
        /// Carries IPv6 address hints.
        Ipv6Hint => 6,
        /// Reserved by RFC 9460 as the invalid service parameter key.
        Invalid => 65535,
    }
}

/// Protocol identifiers for ALPN (Application-Layer Protocol Negotiation).
/// The validated list shares one wire buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlpnList {
    wire: Bytes,
    protocol_count: u16,
}

impl AlpnList {
    fn from_wire(wire: Bytes) -> Option<Self> {
        if wire.is_empty() {
            return None;
        }

        let mut remaining = wire.as_ref();
        let mut protocol_count = 0_u16;
        while let Some((&length, encoded_protocols)) = remaining.split_first() {
            let length = usize::from(length);
            if length == 0 {
                return None;
            }
            remaining = encoded_protocols.get(length..)?;
            protocol_count = protocol_count.checked_add(1)?;
        }

        Some(Self {
            wire,
            protocol_count,
        })
    }

    /// Build a validated ALPN list from protocol identifiers, including opaque bytes.
    /// Returns `None` for an empty list, empty/oversized identifiers, or an
    /// encoding that exceeds the DNS parameter size.
    pub fn from_protocols<B: AsRef<[u8]>>(protocols: impl IntoIterator<Item = B>) -> Option<Self> {
        let mut wire = Vec::new();
        for protocol in protocols {
            let protocol = protocol.as_ref();
            let length = u8::try_from(protocol.len()).ok()?;
            if length == 0 || wire.len() + 1 + protocol.len() > usize::from(u16::MAX) {
                return None;
            }
            wire.push(length);
            wire.extend_from_slice(protocol);
        }
        Self::from_wire(wire.into())
    }

    /// Return the number of protocol identifiers.
    #[expect(
        clippy::len_without_is_empty,
        reason = "validated ALPN lists always contain at least one identifier"
    )]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.protocol_count as usize
    }

    /// Return the length-prefixed ALPN wire value.
    #[must_use]
    pub fn as_wire(&self) -> &[u8] {
        &self.wire
    }

    /// Iterate over borrowed ALPN protocol identifiers.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> + FusedIterator + Clone {
        AlpnIter {
            remaining: &self.wire,
            remaining_protocols: self.len(),
        }
    }

    /// Iterate over owned application-protocol identifiers.
    ///
    /// Known identifiers do not allocate. Unknown identifiers copy their bytes;
    /// use [`Self::iter`] when a borrowed zero-copy view is sufficient.
    pub fn application_protocols(
        &self,
    ) -> impl ExactSizeIterator<Item = ApplicationProtocol> + FusedIterator + Clone {
        self.iter().map(ApplicationProtocol::from)
    }
}

#[derive(Clone)]
struct AlpnIter<'a> {
    remaining: &'a [u8],
    remaining_protocols: usize,
}

impl<'a> Iterator for AlpnIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_protocols == 0 {
            return None;
        }

        let (&length, encoded_protocols) = self.remaining.split_first()?;
        let length = usize::from(length);
        let protocol = encoded_protocols.get(..length)?;
        self.remaining = encoded_protocols.get(length..)?;
        self.remaining_protocols -= 1;
        Some(protocol)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining_protocols, Some(self.remaining_protocols))
    }
}

impl ExactSizeIterator for AlpnIter<'_> {}
impl FusedIterator for AlpnIter<'_> {}

/// A decoded service binding parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SvcParam {
    /// Keys that a client must understand in order to use this record.
    Mandatory(Box<[SvcParamKey]>),
    /// ALPN protocol identifiers, each containing between 1 and 255 octets.
    Alpn(AlpnList),
    /// Indicates that the protocol mapping's default ALPN set is unsupported.
    NoDefaultAlpn,
    /// TCP or UDP port for the alternative endpoint.
    Port(u16),
    /// IPv4 address hints.
    Ipv4Hint(Box<[Ipv4Addr]>),
    /// An Encrypted ClientHello (ECH) configuration list, including its
    /// length prefix (RFC 9848).
    ///
    /// DNS validates the list framing but leaves version-specific ECHConfig
    /// interpretation to TLS.
    Ech(Bytes),
    /// IPv6 address hints.
    Ipv6Hint(Box<[Ipv6Addr]>),
    /// A parameter whose key or wire format Rama does not yet understand.
    Unknown {
        /// Numeric service parameter key.
        key: SvcParamKey,
        /// Uninterpreted wire-format value.
        value: Bytes,
    },
}

impl SvcParam {
    /// Return this parameter's numeric key.
    #[must_use]
    pub const fn key(&self) -> SvcParamKey {
        match self {
            Self::Mandatory(_) => SvcParamKey::Mandatory,
            Self::Alpn(_) => SvcParamKey::Alpn,
            Self::NoDefaultAlpn => SvcParamKey::NoDefaultAlpn,
            Self::Port(_) => SvcParamKey::Port,
            Self::Ipv4Hint(_) => SvcParamKey::Ipv4Hint,
            Self::Ech(_) => SvcParamKey::Ech,
            Self::Ipv6Hint(_) => SvcParamKey::Ipv6Hint,
            Self::Unknown { key, .. } => *key,
        }
    }
}

impl fmt::Display for SvcParam {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mandatory(keys) => {
                f.write_str("mandatory=")?;
                write_joined_with(f, keys, ",", |f, key| ParamKeyName(*key).fmt(f))
            }
            Self::Alpn(protocols) => {
                f.write_str("alpn=")?;
                write_joined_with(f, protocols.iter(), ",", |f, protocol| {
                    write!(f, "{}", utf8_or_hex(protocol))
                })
            }
            Self::NoDefaultAlpn => f.write_str("no-default-alpn"),
            Self::Port(port) => write!(f, "port={port}"),
            Self::Ipv4Hint(addresses) => {
                f.write_str("ipv4hint=")?;
                write_joined_with(f, addresses, ",", |f, address| address.fmt(f))
            }
            Self::Ech(config) => write!(f, "ech={:#X}", hex(config)),
            Self::Ipv6Hint(addresses) => {
                f.write_str("ipv6hint=")?;
                write_joined_with(f, addresses, ",", |f, address| address.fmt(f))
            }
            Self::Unknown { key, value } => {
                write!(f, "{}={:#X}", ParamKeyName(*key), hex(value))
            }
        }
    }
}

struct ParamKeyName(SvcParamKey);

impl fmt::Display for ParamKeyName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            SvcParamKey::Mandatory => "mandatory",
            SvcParamKey::Alpn => "alpn",
            SvcParamKey::NoDefaultAlpn => "no-default-alpn",
            SvcParamKey::Port => "port",
            SvcParamKey::Ipv4Hint => "ipv4hint",
            SvcParamKey::Ech => "ech",
            SvcParamKey::Ipv6Hint => "ipv6hint",
            SvcParamKey::Invalid => "key65535",
            SvcParamKey::Unknown(value) => return write!(f, "key{value}"),
        })
    }
}

/// Decoded record data (RDATA) shared by SVCB (service binding) and HTTPS records.
///
/// This client-side wire model is intentionally parse-only. DNS record
/// construction and authoritative-server encoding are outside its scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceBinding {
    priority: u16,
    target: Name,
    params: Box<[SvcParam]>,
}

impl ServiceBinding {
    /// Parse one complete borrowed SVCB-compatible RDATA value.
    ///
    /// The RDATA is copied once into shared immutable storage. Use
    /// [`ServiceBinding::parse_rdata_bytes`] when the caller already owns
    /// [`Bytes`] to avoid that copy.
    pub fn parse_rdata(rdata: &[u8]) -> Result<Self, ServiceBindingParseError> {
        if rdata.len() > usize::from(u16::MAX) {
            return Err(ServiceBindingParseError(
                ServiceBindingParseErrorKind::RdataTooLong,
            ));
        }
        Self::parse_rdata_bytes(&Bytes::copy_from_slice(rdata))
    }

    /// Parse one complete, owned SVCB-compatible RDATA value without copying
    /// opaque parameter bytes.
    ///
    /// This enforces the wire-format and self-consistency requirements in RFC
    /// 9460 Sections 2.2, 2.4.3, 7, and 8. RFC 9848 ECHConfigList framing is
    /// also checked, without interpreting version-specific TLS contents.
    pub fn parse_rdata_bytes(rdata: &Bytes) -> Result<Self, ServiceBindingParseError> {
        if rdata.len() > usize::from(u16::MAX) {
            return Err(ServiceBindingParseError(
                ServiceBindingParseErrorKind::RdataTooLong,
            ));
        }
        let Some(priority_bytes) = rdata.get(..2) else {
            return Err(ServiceBindingParseError(
                ServiceBindingParseErrorKind::MissingPriority,
            ));
        };
        let priority = u16::from_be_bytes([priority_bytes[0], priority_bytes[1]]);
        let (target, target_len) = Name::parse_prefix(rdata, 2).map_err(|error| {
            ServiceBindingParseError(ServiceBindingParseErrorKind::InvalidTarget(error))
        })?;

        let mut offset = 2 + target_len;
        let mut previous_key = None;
        // Every parameter needs at least a key and a length. Bound the
        // initial reservation for records containing one large value.
        let mut params = Vec::with_capacity(((rdata.len() - offset) / 4).min(8));
        while offset < rdata.len() {
            let Some(header) = rdata.get(offset..offset.saturating_add(4)) else {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::TruncatedParamHeader,
                ));
            };
            let key_number = u16::from_be_bytes([header[0], header[1]]);
            let key = SvcParamKey::from(key_number);
            let value_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
            if key == SvcParamKey::Invalid {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::InvalidParamKey,
                ));
            }
            if previous_key.is_some_and(|previous| key_number <= previous) {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::ParamKeyOrder,
                ));
            }
            offset += 4;
            let value_end = offset.checked_add(value_len).ok_or({
                ServiceBindingParseError(ServiceBindingParseErrorKind::TruncatedParamValue(key))
            })?;
            if value_end > rdata.len() {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::TruncatedParamValue(key),
                ));
            }
            params.push(parse_param(key, rdata, offset..value_end)?);
            previous_key = Some(key_number);
            offset = value_end;
        }

        let binding = Self {
            priority,
            target,
            params: params.into_boxed_slice(),
        };
        // AliasMode ignores parameter semantics, but malformed wire values
        // were already rejected above as required by RFC 9460 Section 2.2.
        if binding.is_service_mode() {
            binding.validate_self_consistency()?;
        }
        Ok(binding)
    }

    /// Construct a service binding from already-decoded values.
    ///
    /// Parameters must be in strictly increasing numeric key order. Validates
    /// parameter values, the DNS RDATA size, and ServiceMode self-consistency,
    /// just like [`Self::parse_rdata`], without serializing the complete record.
    /// Custom resolvers can use this independently of any DNS backend feature.
    pub fn from_parts(
        priority: u16,
        target: Name,
        params: Vec<SvcParam>,
    ) -> Result<Self, ServiceBindingParseError> {
        let mut previous = None;
        let mut size = 2 + target.as_wire().len();
        for param in &params {
            let key = param.key();
            let number = u16::from(key);
            let invalid =
                || ServiceBindingParseError(ServiceBindingParseErrorKind::InvalidParamValue(key));
            if key == SvcParamKey::Invalid || SvcParamKey::from(number) != key {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::InvalidParamKey,
                ));
            }
            if previous.is_some_and(|last| number <= last) {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::ParamKeyOrder,
                ));
            }
            previous = Some(number);
            let length = match param {
                SvcParam::Mandatory(keys) => {
                    if keys.contains(&SvcParamKey::Mandatory) {
                        return Err(ServiceBindingParseError(
                            ServiceBindingParseErrorKind::MandatoryIncludesItself,
                        ));
                    }
                    if keys.is_empty()
                        || keys.iter().any(|&key| {
                            key == SvcParamKey::Invalid || SvcParamKey::from(u16::from(key)) != key
                        })
                        || keys
                            .windows(2)
                            .any(|pair| u16::from(pair[0]) >= u16::from(pair[1]))
                    {
                        return Err(invalid());
                    }
                    keys.len().saturating_mul(2)
                }
                SvcParam::Alpn(protocols) => protocols.as_wire().len(),
                SvcParam::NoDefaultAlpn => 0,
                SvcParam::Port(_) => 2,
                SvcParam::Ipv4Hint(hints) => {
                    if hints.is_empty() {
                        return Err(invalid());
                    }
                    hints.len().saturating_mul(4)
                }
                SvcParam::Ipv6Hint(hints) => {
                    if hints.is_empty() {
                        return Err(invalid());
                    }
                    hints.len().saturating_mul(16)
                }
                SvcParam::Ech(bytes) => {
                    if !valid_ech_config_list(bytes) {
                        return Err(invalid());
                    }
                    bytes.len()
                }
                SvcParam::Unknown { key, value } => {
                    if !matches!(key, SvcParamKey::Unknown(_)) {
                        return Err(invalid());
                    }
                    value.len()
                }
            };
            size = size.saturating_add(4).saturating_add(length);
            if size > usize::from(u16::MAX) {
                return Err(ServiceBindingParseError(
                    ServiceBindingParseErrorKind::RdataTooLong,
                ));
            }
        }
        let binding = Self {
            priority,
            target,
            params: params.into_boxed_slice(),
        };
        if binding.is_service_mode() {
            binding.validate_self_consistency()?;
        }
        Ok(binding)
    }

    /// Return the record's SvcPriority.
    #[must_use]
    pub const fn priority(&self) -> u16 {
        self.priority
    }

    /// Return the record's TargetName.
    #[must_use]
    pub const fn target(&self) -> &Name {
        &self.target
    }

    /// Return the record's service parameters in numeric key order.
    #[must_use]
    pub const fn params(&self) -> &[SvcParam] {
        &self.params
    }

    /// Return whether this record is in AliasMode.
    #[must_use]
    pub const fn is_alias_mode(&self) -> bool {
        self.priority == 0
    }

    /// Return whether this record is in ServiceMode.
    #[must_use]
    pub const fn is_service_mode(&self) -> bool {
        self.priority != 0
    }

    /// Look up a parameter by numeric key.
    #[must_use]
    pub fn param(&self, key: SvcParamKey) -> Option<&SvcParam> {
        self.params
            .binary_search_by_key(&u16::from(key), |param| u16::from(param.key()))
            .ok()
            .map(|index| &self.params[index])
    }

    /// Return the explicitly mandatory keys, if present.
    #[must_use]
    pub fn mandatory_keys(&self) -> Option<&[SvcParamKey]> {
        match self.param(SvcParamKey::Mandatory) {
            Some(SvcParam::Mandatory(keys)) => Some(keys),
            _ => None,
        }
    }

    /// Return whether `key` is listed in the `mandatory` parameter.
    #[must_use]
    pub fn is_mandatory(&self, key: SvcParamKey) -> bool {
        self.mandatory_keys()
            .is_some_and(|keys| keys.contains(&key))
    }

    /// Return the advertised ALPN protocol identifiers, if present.
    #[must_use]
    pub fn alpn_protocols(&self) -> Option<&AlpnList> {
        match self.param(SvcParamKey::Alpn) {
            Some(SvcParam::Alpn(protocols)) => Some(protocols),
            _ => None,
        }
    }

    /// Return whether the protocol mapping's default ALPN set is suppressed.
    #[must_use]
    pub fn has_no_default_alpn(&self) -> bool {
        self.param(SvcParamKey::NoDefaultAlpn).is_some()
    }

    /// Return the alternative endpoint port, if present.
    #[must_use]
    pub fn port(&self) -> Option<u16> {
        match self.param(SvcParamKey::Port) {
            Some(SvcParam::Port(port)) => Some(*port),
            _ => None,
        }
    }

    /// Return the advertised IPv4 address hints, if present.
    #[must_use]
    pub fn ipv4_hints(&self) -> Option<&[Ipv4Addr]> {
        match self.param(SvcParamKey::Ipv4Hint) {
            Some(SvcParam::Ipv4Hint(addresses)) => Some(addresses),
            _ => None,
        }
    }

    /// Return the framed Encrypted ClientHello (ECH) configuration list, if present.
    #[must_use]
    pub fn ech_config_list(&self) -> Option<&Bytes> {
        match self.param(SvcParamKey::Ech) {
            Some(SvcParam::Ech(config)) => Some(config),
            _ => None,
        }
    }

    /// Return the advertised IPv6 address hints, if present.
    #[must_use]
    pub fn ipv6_hints(&self) -> Option<&[Ipv6Addr]> {
        match self.param(SvcParamKey::Ipv6Hint) {
            Some(SvcParam::Ipv6Hint(addresses)) => Some(addresses),
            _ => None,
        }
    }

    /// Iterate the advertised address hints, IPv4 hints before IPv6 hints.
    pub fn ip_hints(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ipv4_hints()
            .unwrap_or_default()
            .iter()
            .copied()
            .map(IpAddr::V4)
            .chain(
                self.ipv6_hints()
                    .unwrap_or_default()
                    .iter()
                    .copied()
                    .map(IpAddr::V6),
            )
    }

    fn validate_self_consistency(&self) -> Result<(), ServiceBindingParseError> {
        if self.param(SvcParamKey::NoDefaultAlpn).is_some()
            && self.param(SvcParamKey::Alpn).is_none()
        {
            return Err(ServiceBindingParseError(
                ServiceBindingParseErrorKind::NoDefaultAlpnWithoutAlpn,
            ));
        }

        if let Some(keys) = self.mandatory_keys()
            && keys.iter().any(|&key| self.param(key).is_none())
        {
            return Err(ServiceBindingParseError(
                ServiceBindingParseErrorKind::MissingMandatoryParam,
            ));
        }
        Ok(())
    }
}

/// Formats a human-readable service-binding diagnostic.
impl fmt::Display for ServiceBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.priority, self.target)?;
        for param in &self.params {
            write!(f, " {param}")?;
        }
        Ok(())
    }
}

fn parse_param(
    key: SvcParamKey,
    rdata: &Bytes,
    range: core::ops::Range<usize>,
) -> Result<SvcParam, ServiceBindingParseError> {
    // Borrow during validation. Only parameters retaining their wire value
    // need a shared handle. Typed hint lists own their converted addresses.
    let value = &rdata[range.clone()];
    let invalid_value =
        || ServiceBindingParseError(ServiceBindingParseErrorKind::InvalidParamValue(key));
    match key {
        SvcParamKey::Mandatory => {
            if value.is_empty() || !value.len().is_multiple_of(2) {
                return Err(invalid_value());
            }
            let mut keys = Vec::with_capacity(value.len() / 2);
            let mut previous = None;
            for pair in value.as_chunks::<2>().0 {
                let key_number = u16::from_be_bytes([pair[0], pair[1]]);
                let key = SvcParamKey::from(key_number);
                if key == SvcParamKey::Mandatory
                    || key == SvcParamKey::Invalid
                    || previous.is_some_and(|previous| key_number <= previous)
                {
                    return Err(if key == SvcParamKey::Mandatory {
                        ServiceBindingParseError(
                            ServiceBindingParseErrorKind::MandatoryIncludesItself,
                        )
                    } else {
                        invalid_value()
                    });
                }
                keys.push(key);
                previous = Some(key_number);
            }
            Ok(SvcParam::Mandatory(keys.into_boxed_slice()))
        }
        SvcParamKey::Alpn => {
            let protocols = AlpnList::from_wire(rdata.slice(range)).ok_or_else(invalid_value)?;
            Ok(SvcParam::Alpn(protocols))
        }
        SvcParamKey::NoDefaultAlpn => {
            if value.is_empty() {
                Ok(SvcParam::NoDefaultAlpn)
            } else {
                Err(invalid_value())
            }
        }
        SvcParamKey::Port => {
            let [high, low] = value else {
                return Err(invalid_value());
            };
            Ok(SvcParam::Port(u16::from_be_bytes([*high, *low])))
        }
        SvcParamKey::Ipv4Hint => {
            if value.is_empty() || !value.len().is_multiple_of(4) {
                return Err(invalid_value());
            }
            Ok(SvcParam::Ipv4Hint(
                value
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|octets| Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ))
        }
        SvcParamKey::Ech => {
            if !valid_ech_config_list(value) {
                return Err(invalid_value());
            }
            Ok(SvcParam::Ech(rdata.slice(range)))
        }
        SvcParamKey::Ipv6Hint => {
            if value.is_empty() || !value.len().is_multiple_of(16) {
                return Err(invalid_value());
            }
            Ok(SvcParam::Ipv6Hint(
                value
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|octets| {
                        let mut address = [0; 16];
                        address.copy_from_slice(octets);
                        Ipv6Addr::from(address)
                    })
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            ))
        }
        SvcParamKey::Invalid | SvcParamKey::Unknown(_) => Ok(SvcParam::Unknown {
            key,
            value: rdata.slice(range),
        }),
    }
}

pub(super) fn valid_ech_config_list(value: &[u8]) -> bool {
    let Some(length_bytes) = value.get(..2) else {
        return false;
    };
    let list_len = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
    if list_len < 4 || list_len != value.len() - 2 {
        return false;
    }

    let mut offset = 2;
    while offset < value.len() {
        let Some(header) = value.get(offset..offset.saturating_add(4)) else {
            return false;
        };
        let contents_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let Some(contents_offset) = offset.checked_add(4) else {
            return false;
        };
        let Some(end) = contents_offset.checked_add(contents_len) else {
            return false;
        };
        if end > value.len() {
            return false;
        }
        offset = end;
    }
    true
}

/// Error returned when SVCB-compatible RDATA is malformed or inconsistent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceBindingParseError(ServiceBindingParseErrorKind);

#[derive(Debug, Clone, PartialEq, Eq)]
enum ServiceBindingParseErrorKind {
    RdataTooLong,
    MissingPriority,
    InvalidTarget(NameParseError),
    TruncatedParamHeader,
    TruncatedParamValue(SvcParamKey),
    InvalidParamKey,
    ParamKeyOrder,
    InvalidParamValue(SvcParamKey),
    NoDefaultAlpnWithoutAlpn,
    MandatoryIncludesItself,
    MissingMandatoryParam,
}

impl fmt::Display for ServiceBindingParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ServiceBindingParseErrorKind::RdataTooLong => {
                f.write_str("service binding RDATA exceeds the DNS record size limit")
            }
            ServiceBindingParseErrorKind::MissingPriority => {
                f.write_str("service binding RDATA has no complete priority")
            }
            ServiceBindingParseErrorKind::InvalidTarget(error) => {
                write!(f, "invalid service binding target name: {error}")
            }
            ServiceBindingParseErrorKind::TruncatedParamHeader => {
                f.write_str("service parameter header is truncated")
            }
            ServiceBindingParseErrorKind::TruncatedParamValue(key) => {
                write!(f, "service parameter {key} is truncated")
            }
            ServiceBindingParseErrorKind::InvalidParamKey => {
                f.write_str("service parameter uses the reserved invalid key")
            }
            ServiceBindingParseErrorKind::ParamKeyOrder => {
                f.write_str("service parameter keys are not strictly increasing")
            }
            ServiceBindingParseErrorKind::InvalidParamValue(key) => {
                write!(f, "service parameter {key} has an invalid wire value")
            }
            ServiceBindingParseErrorKind::NoDefaultAlpnWithoutAlpn => {
                f.write_str("no-default-alpn requires alpn")
            }
            ServiceBindingParseErrorKind::MandatoryIncludesItself => {
                f.write_str("mandatory must not list itself")
            }
            ServiceBindingParseErrorKind::MissingMandatoryParam => {
                f.write_str("mandatory lists a parameter absent from the record")
            }
        }
    }
}

impl core::error::Error for ServiceBindingParseError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.0 {
            ServiceBindingParseErrorKind::InvalidTarget(error) => Some(error),
            _ => None,
        }
    }
}
