//! Precompiled profile sets: analyzed profiles in a compact binary form.
//!
//! This is the form in which profiles are embedded. Loading decompresses and
//! decodes the analysis computed at export time; nothing is reanalyzed. Ids that
//! follow from stored bytes (profiles, scopes, structures and stored values) are
//! not stored but hashed again at load, so only data produced by Rama's own export
//! belongs in this format. Archives keep the evidence and are reanalyzed whenever
//! they are loaded.
//!
//! Only what selection and replay read is kept: scope totals and losses, variant
//! weights, the TLS extension and HTTP/3 SETTINGS order rules, and the samples
//! HTTP/3 SETTINGS replay derives its generators from. Other counters, orders and
//! samples stay in archives.
//!
//! A value whose bytes already exist elsewhere in the set, such as a component
//! capture also held by a joint capture, is stored once. Loaded values share
//! those bytes instead of each owning a copy. Request and header captures are
//! stored as positions in one field table, and each distinct header capture once.
//! Export loads what it wrote and refuses a set that does not come back exactly.

use std::io::Write as _;

use rama_core::error::{BoxError, BoxErrorExt as _, ErrorContext as _, ErrorExt as _};
use rama_utils::{macros::enums::enum_builder, octets::mib};

use self::{
    compile::{compile_set, retained},
    load::load_set,
    wire::{LegacyWireSet, TransportWireSet, WireSet},
};
use crate::profile::{
    analysis::profile::{AnalyzedProfile, PROFILE_CLASSIFIER_REVISION},
    capture::{
        joint::{CapturedSlotKind, for_each_joint_slot},
        transport::has_trace,
    },
    format::canonical::{CanonicalDomain, ProfileDataError},
    model::ua::UserAgentProfile,
};

const MAGIC: &[u8; 7] = b"RAMAUAC";

enum_builder! {
    /// Each layout has a paired ECH variant for readers that understand tag 13.
    @U8
    #[strict]
    enum FormatVersion {
        Legacy => 4,
        LegacyEch => 5,
        Transport => 6,
        TransportEch => 7,
        Templates => 8,
        TemplatesEch => 9,
        TransportSlots => 10,
        TransportTraces => 11,
    }
}

// Fixed single-threaded parameters keep the output reproducible. The long window
// lets identical captures shared by several profiles compress to back-references.
const LEVEL: i32 = 19;
const WINDOW_LOG: u32 = 27;

/// Upper bound on a decoded profile set.
pub const COMPILED_PROFILE_SET_BYTES: usize = mib(512);

/// Whether `bytes` start like a precompiled profile set.
#[must_use]
pub fn is_compiled_profile_set(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Encode analyzed profiles, for example from `rama ua export --embed`.
pub fn encode_compiled_profiles(profiles: &[AnalyzedProfile]) -> Result<Vec<u8>, BoxError> {
    if profiles.is_empty() {
        return Err(ProfileDataError::Incomplete("compiled profile set profiles").into());
    }
    if let Some(profile) = profiles
        .iter()
        .find(|profile| profile.classifier_revision != PROFILE_CLASSIFIER_REVISION)
    {
        return Err(
            BoxError::from_static_str("compiled profile classifier revision")
                .context_field("revision", profile.classifier_revision),
        );
    }
    let profiles: Vec<_> = profiles.iter().map(retained).collect();
    let mut output = frame(&compile_set(&profiles)?)?;
    let (transport, ech, traces) = slot_features(&profiles)?;
    if traces {
        output[MAGIC.len()] = u8::from(FormatVersion::TransportTraces);
    } else if transport {
        output[MAGIC.len()] = u8::from(FormatVersion::TransportSlots);
    } else if ech {
        output[MAGIC.len()] = u8::from(FormatVersion::TemplatesEch);
    }
    // Ids not stored are recomputed at load, so export proves they come back exactly.
    let loaded = decode_compiled_profiles(&output)?;
    if loaded.len() != profiles.len() {
        return Err(ProfileDataError::Invalid("compiled profile set round trip").into());
    }
    for (index, (expected, loaded)) in profiles.iter().zip(&loaded).enumerate() {
        let expected = postcard::to_allocvec(expected).context("encode exported profile")?;
        let loaded = postcard::to_allocvec(loaded).context("encode loaded profile")?;
        if expected != loaded {
            return Err(BoxError::from_static_str("compiled profile set round trip")
                .context_field("profile", index));
        }
    }
    Ok(output)
}

fn frame(set: &WireSet) -> Result<Vec<u8>, BoxError> {
    let encoded = postcard::to_allocvec(set).context("encode compiled profile set")?;
    if encoded.len() > COMPILED_PROFILE_SET_BYTES {
        return Err(ProfileDataError::LimitExceeded("compiled profile set bytes").into());
    }
    let mut output = MAGIC.to_vec();
    output.push(u8::from(FormatVersion::Templates));
    let mut encoder = zstd::Encoder::new(&mut output, LEVEL)?;
    encoder.window_log(WINDOW_LOG)?;
    encoder.long_distance_matching(true)?;
    encoder.include_checksum(true)?;
    // Decoders size their output from this instead of keeping a streaming window.
    encoder.set_pledged_src_size(Some(encoded.len() as u64))?;
    encoder.write_all(&encoded)?;
    encoder.finish()?;
    Ok(output)
}

/// Decode a precompiled profile set produced by [`encode_compiled_profiles`].
pub fn decode_compiled_profiles(bytes: &[u8]) -> Result<Vec<AnalyzedProfile>, BoxError> {
    let (&version, frame) = bytes
        .strip_prefix(MAGIC)
        .and_then(<[u8]>::split_first)
        .ok_or(ProfileDataError::Invalid("compiled profile set magic"))?;
    let version = FormatVersion::try_from(version).map_err(|_unknown| {
        let error = BoxError::from_static_str("unsupported compiled profile set format version")
            .context_field("version", version);
        (u8::from(FormatVersion::Legacy)..=u8::from(FormatVersion::TransportTraces))
            .fold(error, |error, supported| {
                error.context_field("supported", supported)
            })
    })?;
    // One pass into an exactly sized buffer: a streaming decoder would also keep
    // the long window, roughly doubling peak memory on small machines.
    let size = zstd::zstd_safe::get_frame_content_size(frame)
        .ok()
        .flatten()
        .ok_or(ProfileDataError::Invalid(
            "compiled profile set content size",
        ))?;
    if size > COMPILED_PROFILE_SET_BYTES as u64 {
        return Err(ProfileDataError::LimitExceeded("compiled profile set bytes").into());
    }
    let mut encoded = Vec::with_capacity(size as usize);
    zstd::bulk::Decompressor::new()
        .context("init compiled profile decoder")?
        .decompress_to_buffer(frame, &mut encoded)
        .context("decompress compiled profile set")?;
    if encoded.len() as u64 != size {
        return Err(ProfileDataError::Invalid("compiled profile set content size").into());
    }
    let set: WireSet = match version {
        FormatVersion::Legacy | FormatVersion::LegacyEch => {
            postcard::from_bytes::<LegacyWireSet>(&encoded)
                .context("decode legacy profile set")?
                .into()
        }
        FormatVersion::Transport | FormatVersion::TransportEch => {
            postcard::from_bytes::<TransportWireSet>(&encoded)
                .context("decode literal profile set")?
                .into()
        }
        FormatVersion::Templates
        | FormatVersion::TemplatesEch
        | FormatVersion::TransportSlots
        | FormatVersion::TransportTraces => {
            postcard::from_bytes(&encoded).context("decode compiled profile set")?
        }
    };
    drop(encoded);
    // Another classifier revision draws differently; stale data must be regenerated.
    if set.classifier_revision != PROFILE_CLASSIFIER_REVISION {
        return Err(
            BoxError::from_static_str("compiled profile classifier revision")
                .context_field("revision", set.classifier_revision),
        );
    }
    if set.profiles.is_empty() {
        return Err(ProfileDataError::Incomplete("compiled profile set profiles").into());
    }
    let profiles = load_set(set)?;
    let (transport, ech, traces) = slot_features(&profiles)?;
    if matches!(
        version,
        FormatVersion::TransportSlots | FormatVersion::TransportTraces
    ) != transport
        || matches!(version, FormatVersion::TransportTraces) != traces
    {
        return Err(ProfileDataError::Invalid("transport capture format version").into());
    }
    // Readers of the baseline version do not know paired ECH slots.
    if matches!(
        version,
        FormatVersion::Legacy | FormatVersion::Transport | FormatVersion::Templates
    ) && ech
    {
        return Err(ProfileDataError::Invalid("paired ECH slots in a baseline profile set").into());
    }
    Ok(profiles)
}

// Check the tags in one pass. Older sets have no explicit feature bits.
fn slot_features(profiles: &[AnalyzedProfile]) -> Result<(bool, bool, bool), ProfileDataError> {
    let mut traces = false;
    let mut transport = false;
    let mut ech = false;
    for scope in profiles.iter().flat_map(|p| &p.scopes) {
        match scope.observations.domain {
            CanonicalDomain::Transport => {
                transport = true;
                traces |= scope
                    .observations
                    .variants
                    .iter()
                    .filter_map(|v| v.value.as_canonical())
                    .any(|v| has_trace(&v.bytes));
            }
            CanonicalDomain::Joint => {
                // Compact values are request captures, with neither slot.
                for value in scope
                    .observations
                    .variants
                    .iter()
                    .filter_map(|v| v.value.as_canonical())
                {
                    for_each_joint_slot(value, |tag, bytes| {
                        if tag == CapturedSlotKind::Transport.tag() {
                            transport = true;
                            traces |= has_trace(bytes);
                        }
                        ech |= tag == CapturedSlotKind::TlsOuter.tag();
                    })?;
                }
            }
            _ => (),
        }
        if traces && ech {
            break;
        }
    }
    Ok((transport, ech, traces))
}

/// Decode a precompiled profile set into emulation profiles.
pub fn try_load_compiled_profiles(bytes: &[u8]) -> Result<Vec<UserAgentProfile>, BoxError> {
    Ok(decode_compiled_profiles(bytes)?
        .into_iter()
        .map(UserAgentProfile::from_captured)
        .collect())
}

mod compact;
mod compile;
mod load;
mod wire;

#[cfg(test)]
mod tests;
