//! Resolve profile, flow and component ownership before a counting transaction.

use crate::profile::{
    capture::{
        headers::{HeaderCapture, HeaderCapturePolicy},
        joint::{CaptureLevel, CapturedSlotKind, JointCapture, JointCaptureLimits},
        pseudo_headers::PseudoHeaderCapture,
        transport::{Sender, TransportCapture},
    },
    format::canonical::{CanonicalValue, ProfileDataError},
    model::{
        identity::{ConnectionContext, FlowKey, ProfileKey},
        scope::ProfileObservationScope,
    },
};

#[derive(Debug, Clone)]
pub struct ProfileCapture {
    /// [`CAPTURE_REVISION`](super::CAPTURE_REVISION) for live captures; stored evidence keeps its own.
    pub revision: u16,
    pub profile: ProfileKey,
    pub flow: Option<FlowKey>,
    pub connection: ConnectionContext,
    pub joint: JointCapture,
}

/// One complete tuple and one bucket per observed component. Identity is resolved
/// before storage; stores still verify equal-hash bytes and authorization on load.
#[derive(Debug, Clone)]
pub struct PreparedProfileCapture {
    pub profile: CanonicalValue,
    pub flow: Option<CanonicalValue>,
    pub buckets: Box<[ProfileBucketInput]>,
}

#[derive(Debug, Clone)]
pub struct ProfileBucketInput {
    pub scope: CanonicalValue,
    pub structure: CanonicalValue,
    pub value: CanonicalValue,
}

impl ProfileCapture {
    pub fn prepare(
        &self,
        authorized: bool,
        limits: JointCaptureLimits,
    ) -> Result<PreparedProfileCapture, ProfileDataError> {
        // A complete empty connection tuple records cleartext HTTP/1: there
        // are no connection-level protocol components to replay. An absent
        // observation is still distinct from this explicit tuple.
        if self.joint.slots.is_empty()
            && !(self.joint.level == CaptureLevel::Connection
                && self.joint.completeness
                    == crate::profile::capture::completeness::ProfileCaptureCompleteness::Complete)
        {
            return Err(ProfileDataError::Incomplete("empty profile capture"));
        }
        match (self.joint.level, &self.flow) {
            (CaptureLevel::Connection, None) => {}
            (
                CaptureLevel::Request,
                Some(FlowKey::Http {
                    version,
                    method,
                    connection,
                    ..
                }),
            ) => {
                if connection != &self.connection {
                    return Err(ProfileDataError::Invalid("flow connection context"));
                }
                // Canonicalizing the joint first bounds and validates every leaf.
                self.joint.canonical(limits)?;
                for slot in &self.joint.slots {
                    if slot.kind == CapturedSlotKind::PseudoHeaders {
                        let pseudo =
                            PseudoHeaderCapture::from_canonical(&slot.value, limits.value_bytes)?;
                        pseudo.validate_method(method)?;
                        if pseudo.version != *version {
                            return Err(ProfileDataError::Invalid("flow pseudo-header protocol"));
                        }
                    }
                    if slot.kind == CapturedSlotKind::Headers {
                        let policy = HeaderCapturePolicy {
                            fields: limits.value_bytes,
                            bytes: limits.value_bytes,
                            overrides: Box::default(),
                        };
                        if HeaderCapture::from_canonical(&slot.value, &policy)?.version != *version
                        {
                            return Err(ProfileDataError::Invalid("flow header protocol"));
                        }
                    }
                }
            }
            _ => return Err(ProfileDataError::Invalid("capture flow ownership")),
        }
        let value = self.joint.canonical(limits)?;
        for slot in &self.joint.slots {
            if slot.kind == CapturedSlotKind::Transport {
                let capture = TransportCapture::from_canonical(&slot.value, limits.value_bytes)?;
                capture.check_context(&self.connection)?;
                if self.profile.user_agent.is_some()
                    && (capture.key.sender != Sender::Client
                        || self
                            .profile
                            .platform
                            .is_some_and(|p| !p.as_str().eq_ignore_ascii_case(&capture.key.os)))
                {
                    return Err(ProfileDataError::Invalid("client transport identity"));
                }
            }
        }
        let structure = self.joint.structural(limits)?;
        let profile = self.profile.canonical(limits.value_bytes)?;
        let flow = self
            .flow
            .as_ref()
            .map(|flow| flow.canonical(limits.value_bytes))
            .transpose()?;
        let bucket = |value, structure: CanonicalValue| -> Result<_, ProfileDataError> {
            let scope = ProfileObservationScope {
                authorized,
                profile: profile.id,
                flow: flow.as_ref().map(|flow| flow.id),
                connection: self.connection.clone(),
                structure: structure.id,
                revision: self.revision,
            }
            .canonical(limits.value_bytes)?;
            Ok(ProfileBucketInput {
                scope,
                structure,
                value,
            })
        };
        let mut buckets = vec![bucket(value, structure)?];
        for slot in &self.joint.slots {
            // Outer observations belong only to their matched connection tuple.
            if matches!(
                slot.kind,
                CapturedSlotKind::TlsOuter | CapturedSlotKind::QuicOuterParameters
            ) {
                continue;
            }
            buckets.push(bucket(
                slot.value.clone(),
                slot.structural(limits.value_bytes)?,
            )?);
        }
        Ok(PreparedProfileCapture {
            profile,
            flow,
            buckets: buckets.into(),
        })
    }
}

#[cfg(test)]
mod tests;
