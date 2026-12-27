//! Connection observations have no request flow. Group their structures by
//! what they can replay, independently of the fields a revision started keeping.

use super::*;
use crate::profile::capture::tls::AlpnOffer;
use rama_http::Method;

/// Connection capabilities that must survive independent recaptures.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConnectionCaptureKind {
    slots: Vec<CapturedSlotKind>,
    tls: Option<TlsOffer>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct TlsOffer {
    alpn: AlpnOffer,
    // PSK survives structural normalization. A TLS 1.2 session ticket
    // loses its length, so only retained values can distinguish that case.
    resumes: bool,
    inner: bool,
}

impl From<&TlsCapture> for TlsOffer {
    fn from(hello: &TlsCapture) -> Self {
        Self {
            alpn: AlpnOffer::of(hello),
            resumes: hello.resumes_session(),
            inner: hello
                .extensions
                .iter()
                .any(|e| matches!(e.value, TlsCapturedExtensionValue::EchInner)),
        }
    }
}

/// Classify a stored connection structure and identify its initial request,
/// if any. An H3 bootstrap pins a recipe but does not define a new transport.
pub fn connection_capture_kind(
    structure: &CanonicalValue,
    maximum: usize,
) -> Result<(ConnectionCaptureKind, Option<(ValueId, Method)>), ProfileDataError> {
    let mut kind = ConnectionCaptureKind {
        slots: Vec::new(),
        tls: None,
    };
    let mut initial = None;
    let mut observe =
        |slot: CapturedSlotKind, value: &CanonicalValue| -> Result<(), ProfileDataError> {
            if slot == CapturedSlotKind::Http3Bootstrap {
                let bootstrap = H3BootstrapCapture::decode(
                    value,
                    H3BootstrapLimits {
                        bytes: maximum,
                        ..Default::default()
                    },
                    true,
                )?;
                initial = Some((bootstrap.request, bootstrap.method));
            } else {
                kind.slots.push(slot);
                if slot.is_effective_tls() || slot == CapturedSlotKind::TlsOuter {
                    let hello = decode_tls_structure(value, maximum)?;
                    kind.tls = Some(TlsOffer::from(&hello));
                }
            }
            Ok(())
        };
    match structure.validated_domain(maximum)? {
        CanonicalDomain::JointStructure => {
            let joint = decode_joint(
                structure,
                true,
                JointCaptureLimits {
                    slots: maximum,
                    value_bytes: maximum,
                    bytes: maximum,
                },
            )?;
            if joint.level != CaptureLevel::Connection {
                return Err(ProfileDataError::Invalid("connection joint level"));
            }
            for slot in &joint.slots {
                observe(slot.kind, &slot.value)?;
            }
        }
        CanonicalDomain::TlsStructure => {
            let hello = decode_tls_structure(structure, maximum)?;
            kind.slots.push(match hello.transport {
                TlsCaptureTransport::Tcp => CapturedSlotKind::TcpTls,
                TlsCaptureTransport::Quic => CapturedSlotKind::QuicTls,
            });
            kind.tls = Some(TlsOffer::from(&hello));
        }
        CanonicalDomain::OrderStructure => {
            let mut reader = CanonicalReader::new(&structure.bytes, ORDER_STRUCTURE_DOMAIN)?;
            kind.slots
                .push(match OrderNamespace::from_tag(reader.u8()?)? {
                    OrderNamespace::QuicParameter => CapturedSlotKind::QuicParameters,
                    OrderNamespace::Http3Setting => CapturedSlotKind::Http3Settings,
                    OrderNamespace::QuicVersion => CapturedSlotKind::QuicVersions,
                });
        }
        CanonicalDomain::H3BootstrapStructure => {
            observe(CapturedSlotKind::Http3Bootstrap, structure)?
        }
        // The domain alone names each other standalone component.
        _ => {}
    }
    Ok((kind, initial))
}
