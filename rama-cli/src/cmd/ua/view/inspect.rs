//! Readable retained captures for packet comparison and offline diagnostics.
//!
//! The archive loader validates and reanalyzes evidence; compiled sets, such as
//! the embedded profiles, carry the analysis Rama's export computed. Decoding uses the same bounded
//! public capture APIs available to applications, while wire comparison remains
//! independent (for example, tshark in the browser integration tests).

use rama::{
    error::BoxError,
    ua::profile::{
        analysis::{
            capture::AnalyzedCaptureVariant,
            profile::{AnalyzedProfile, AnalyzedProfileScope},
        },
        capture::joint::CapturedSlot,
        format::{
            archive::{ProfileArchiveLimits, load_profile_archive_snapshot},
            canonical::CanonicalValue,
            compiled::{decode_compiled_profiles, is_compiled_profile_set},
            decoded::{CaptureDecodeLimits, DecodedCapture},
        },
    },
    utils::octets::mib,
};
use serde::{
    Serialize, Serializer,
    ser::{Error as _, SerializeStruct as _},
};
use std::io::{self, Write};

/// Bound the decoded JSON buffered in memory for user-supplied files.
const INSPECTION_OUTPUT_BYTES: usize = mib(512);

/// Refuse an expanded diagnostic that exceeds the inspection output budget.
struct BoundedOutput {
    bytes: Vec<u8>,
    maximum: usize,
}

impl Write for BoundedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.maximum.saturating_sub(self.bytes.len()) {
            return Err(io::Error::other("profile inspection output limit exceeded"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize mapped iterators without retaining an intermediate collection.
struct Sequence<I>(I);

impl<I> Serialize for Sequence<I>
where
    I: Clone + IntoIterator,
    I::Item: Serialize,
{
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.clone())
    }
}

struct CaptureView<'a> {
    value: &'a CanonicalValue,
    maximum: usize,
    nested: bool,
}

impl Serialize for CaptureView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let limits = CaptureDecodeLimits {
            bytes: self.maximum,
            ..CaptureDecodeLimits::default()
        };
        let decoded =
            DecodedCapture::from_canonical(self.value, &limits).map_err(S::Error::custom)?;
        match decoded {
            DecodedCapture::Headers(value) => value.serialize(serializer),
            DecodedCapture::PseudoHeaders(value) => value.serialize(serializer),
            DecodedCapture::Tls(value) => value.serialize(serializer),
            DecodedCapture::H2(value) => value.serialize(serializer),
            DecodedCapture::Order(value) => value.serialize(serializer),
            DecodedCapture::Runtime(value) => value.serialize(serializer),
            DecodedCapture::Quic(value) => value.serialize(serializer),
            DecodedCapture::Transport(value) => value.serialize(serializer),
            DecodedCapture::H3(value) => value.serialize(serializer),
            DecodedCapture::H3Bootstrap(value) => value.serialize(serializer),
            DecodedCapture::Joint(joint) => {
                if self.nested {
                    return Err(S::Error::custom("nested joint capture"));
                }
                let mut output = serializer.serialize_struct("JointCapture", 3)?;
                output.serialize_field("completeness", &joint.completeness)?;
                output.serialize_field("level", &joint.level)?;
                output.serialize_field(
                    "slots",
                    &Sequence(joint.slots.iter().map(|slot| SlotView {
                        slot,
                        maximum: self.maximum,
                    })),
                )?;
                output.end()
            }
            DecodedCapture::Canonical { domain, value } => {
                let mut output = serializer.serialize_struct("CanonicalCapture", 2)?;
                output.serialize_field("domain", &domain)?;
                output.serialize_field("canonical", value)?;
                output.end()
            }
        }
    }
}

struct SlotView<'a> {
    slot: &'a CapturedSlot,
    maximum: usize,
}

impl Serialize for SlotView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut output = serializer.serialize_struct("Slot", 2)?;
        output.serialize_field("kind", &self.slot.kind)?;
        output.serialize_field(
            "capture",
            &CaptureView {
                value: &self.slot.value,
                maximum: self.maximum,
                nested: true,
            },
        )?;
        output.end()
    }
}

struct VariantView<'a> {
    variant: &'a AnalyzedCaptureVariant,
    maximum: usize,
}

impl Serialize for VariantView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = self.variant.value.canonical().map_err(S::Error::custom)?;
        let mut output = serializer.serialize_struct("Variant", 3)?;
        output.serialize_field("id", &value.id)?;
        output.serialize_field("weight", &self.variant.weight)?;
        output.serialize_field(
            "capture",
            &CaptureView {
                value: &value,
                maximum: self.maximum,
                nested: false,
            },
        )?;
        output.end()
    }
}

struct ScopeView<'a> {
    scope: &'a AnalyzedProfileScope,
    maximum: usize,
}

impl Serialize for ScopeView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut output = serializer.serialize_struct("Scope", 7)?;
        output.serialize_field("id", &self.scope.id)?;
        output.serialize_field("flow", &self.scope.flow)?;
        output.serialize_field("context", &self.scope.context)?;
        output.serialize_field("domain", &self.scope.observations.domain)?;
        // Variants read in this form, so wire checks can read observations the same way.
        output.serialize_field(
            "shuffled_tls_extensions",
            &self.scope.observations.shuffles_tls_extensions(),
        )?;
        output.serialize_field("network_hints", &self.scope.observations.network_hints)?;
        output.serialize_field(
            "variants",
            &Sequence(
                self.scope
                    .observations
                    .variants
                    .iter()
                    .map(|variant| VariantView {
                        variant,
                        maximum: self.maximum,
                    }),
            ),
        )?;
        output.end()
    }
}

struct ProfileView<'a> {
    profile: &'a AnalyzedProfile,
    maximum: usize,
}

impl Serialize for ProfileView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut output = serializer.serialize_struct("Profile", 3)?;
        output.serialize_field("key", &self.profile.key)?;
        output.serialize_field("components", &self.profile.components)?;
        output.serialize_field(
            "scopes",
            &Sequence(self.profile.scopes.iter().map(|scope| ScopeView {
                scope,
                maximum: self.maximum,
            })),
        )?;
        output.end()
    }
}

#[derive(Serialize)]
struct ArchiveView<P> {
    format_version: u16,
    profiles: P,
}

/// Archives are validated and reanalyzed; compiled sets decode their stored analysis.
pub(super) fn archive_json(bytes: &[u8], authorized: bool) -> Result<Vec<u8>, BoxError> {
    if is_compiled_profile_set(bytes) {
        let profiles = decode_compiled_profiles(bytes)?;
        return profiles_json(profiles.iter());
    }
    let profiles =
        load_profile_archive_snapshot(bytes, authorized, ProfileArchiveLimits::default())?;
    profiles_json(profiles.iter().map(|entry| &entry.analysis))
}

fn profiles_json<'a, I>(profiles: I) -> Result<Vec<u8>, BoxError>
where
    I: Clone + Iterator<Item = &'a AnalyzedProfile>,
{
    let mut output = BoundedOutput {
        bytes: Vec::new(),
        maximum: INSPECTION_OUTPUT_BYTES,
    };
    // Keep the final byte buffer private until every capture has validated and
    // serialized successfully. Stdout never receives a partial JSON document.
    write_profiles_json(&mut output, profiles)?;
    Ok(output.bytes)
}

pub(super) fn write_profiles_json<'a, I>(
    mut output: impl Write,
    profiles: I,
) -> Result<(), BoxError>
where
    I: Clone + Iterator<Item = &'a AnalyzedProfile>,
{
    let limits = ProfileArchiveLimits::default();
    let archive = ArchiveView {
        format_version: 1,
        profiles: Sequence(profiles.map(|profile| ProfileView {
            profile,
            maximum: limits.bytes,
        })),
    };
    serde_json::to_writer(&mut output, &archive)?;
    output.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::{
        http::{HeaderName, Version},
        ua::profile::{
            capture::{
                completeness::ProfileCaptureCompleteness,
                headers::{
                    HeaderCapture, HeaderCapturePolicy, HeaderOccurrence, HeaderValueSource,
                },
                joint::{
                    CaptureLevel, CapturedSlot, CapturedSlotKind, JointCapture, JointCaptureLimits,
                },
            },
            evidence::ProfileEvidence,
            format::archive::{ProfileArchiveEntry, ProfileArchiveWriter},
            model::identity::ProfileKey,
        },
    };
    use serde_json::{Value, json};

    #[test]
    fn inspection_preserves_order_values_and_repeated_headers() {
        let capture = HeaderCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            version: Version::HTTP_2,
            fields: [b"first".as_slice(), b"second".as_slice()]
                .into_iter()
                .enumerate()
                .map(|(occurrence, value)| HeaderOccurrence {
                    name: HeaderName::from_static("accept"),
                    occurrence: occurrence as u32,
                    sensitive: false,
                    representation: None,
                    value: HeaderValueSource::Profile(value.into()),
                })
                .collect(),
        };
        let canonical = capture.canonical(&HeaderCapturePolicy::default()).unwrap();
        let decoded = serde_json::to_value(CaptureView {
            value: &canonical,
            maximum: 65536,
            nested: false,
        })
        .unwrap();
        assert_eq!(decoded["fields"].as_array().unwrap().len(), 2);
        assert_eq!(decoded["fields"][0]["value"]["Profile"], json!(b"first"));
        assert_eq!(decoded["fields"][1]["value"]["Profile"], json!(b"second"));
        assert_eq!(decoded["fields"][1]["occurrence"], 1);
        let mut corrupt = canonical;
        let mut bytes = corrupt.bytes.to_vec();
        bytes[0] ^= 1;
        corrupt.bytes = bytes.into();
        serde_json::to_value(CaptureView {
            value: &corrupt,
            maximum: 65536,
            nested: false,
        })
        .unwrap_err();
    }

    #[test]
    fn inspection_reanalyzes_evidence_instead_of_trusting_saved_analysis() {
        let entry = ProfileArchiveEntry {
            evidence: ProfileEvidence {
                format_version: 1,
                profile: ProfileKey::new("real-client").canonical(16384).unwrap(),
                scopes: Box::default(),
            },
            sampler_seed: [3; 32],
        };
        let archive =
            ProfileArchiveWriter::new(Vec::new(), false, 100, 14, ProfileArchiveLimits::default())
                .unwrap()
                .write_profile(entry)
                .unwrap()
                .finish()
                .unwrap();
        let mut forged: Value = serde_json::from_slice(&archive).unwrap();
        forged["profiles"][0]["analysis"]["key"]["client"] = json!("forged-client");
        let inspected: Value = serde_json::from_slice(
            &archive_json(&serde_json::to_vec(&forged).unwrap(), false).unwrap(),
        )
        .unwrap();
        assert_eq!(inspected["profiles"][0]["key"]["client"], "real-client");
    }

    #[test]
    fn streamed_sequences_stop_visiting_values_at_the_output_budget() {
        let visited = std::cell::Cell::new(0);
        let sequence = Sequence((0..100).inspect(|_| {
            visited.set(visited.get() + 1);
        }));
        let mut output = BoundedOutput {
            bytes: Vec::new(),
            maximum: 3,
        };
        serde_json::to_writer(&mut output, &sequence).unwrap_err();
        assert!(visited.get() < 100);
        assert!(output.bytes.len() <= 3);
    }

    #[test]
    fn streamed_joint_preserves_slot_shape_and_canonical_fallback() {
        let capture = HeaderCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            version: Version::HTTP_2,
            fields: Box::default(),
        };
        let expected = serde_json::to_value(&capture).unwrap();
        let joint = JointCapture {
            completeness: ProfileCaptureCompleteness::Complete,
            level: CaptureLevel::Request,
            slots: vec![CapturedSlot {
                kind: CapturedSlotKind::Headers,
                value: capture.canonical(&HeaderCapturePolicy::default()).unwrap(),
            }]
            .into(),
        }
        .canonical(JointCaptureLimits::default())
        .unwrap();
        let actual = serde_json::to_value(CaptureView {
            value: &joint,
            maximum: 65536,
            nested: false,
        })
        .unwrap();
        assert_eq!(
            actual,
            json!({"completeness": "Complete", "level": "Request", "slots": [{"kind": "Headers", "capture": expected}]})
        );
        let value = ProfileKey::new("test-client").canonical(65536).unwrap();
        let actual = serde_json::to_value(CaptureView {
            value: &value,
            maximum: 65536,
            nested: false,
        })
        .unwrap();
        assert_eq!(actual["canonical"], serde_json::to_value(&value).unwrap());
        assert_eq!(actual["domain"], 2);
    }

    #[test]
    fn inspection_output_budget_rejects_overflow_without_partial_write() {
        let mut output = BoundedOutput {
            bytes: Vec::new(),
            maximum: 3,
        };
        output.write_all(b"abc").unwrap();
        output.write_all(b"d").unwrap_err();
        assert_eq!(output.bytes, b"abc");
    }
}
