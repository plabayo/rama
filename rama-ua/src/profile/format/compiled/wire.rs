//! The stored layout of a compiled set. Ids that follow from stored bytes are not
//! stored, and a repeated value names the stored copy that holds its bytes.

use rama_core::{bytes::Bytes, error::BoxError};
use rama_http::{Method, Version};
use serde::{Deserialize, Serialize};

use super::compact::{CompiledCapture, CompiledField, CompiledHeaders};
use crate::profile::{
    analysis::{
        capture::{CaptureOrderPath, NetworkHintVariant},
        order::{
            AnalyzedOrderElement, AnalyzedOrderWeight, ObservedReservedPlacement,
            OrderAnalysisDisposition, PinnedOrderElement,
        },
        profile::AnalyzedProfileComponents,
    },
    evidence::counts::ObservationLosses,
    format::canonical::{CanonicalDomain, ValueId},
    model::{
        identity::{
            ConnectionContext, ConnectionIpFamily, FetchContext, FlowKey, ProfileKey,
            ResumptionContext,
        },
        runtime_hints::RequestInitiator,
    },
};

/// The connection context and flow types are parameters only for older layouts.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireSet<C = ConnectionContext, F = FlowKey, K = ProfileKey> {
    pub(super) classifier_revision: u16,
    /// Distinct header fields of every profile.
    pub(super) fields: Vec<CompiledField>,
    /// Distinct header captures, naming positions in `fields`.
    pub(super) headers: Vec<CompiledHeaders>,
    pub(super) profiles: Vec<WireProfile<C, F, K>>,
}

/// A profile without its id, which is the digest of its key.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireProfile<C = ConnectionContext, F = FlowKey, K = ProfileKey> {
    pub(super) format_version: u16,
    pub(super) classifier_revision: u16,
    pub(super) key: K,
    pub(super) current_day: u32,
    pub(super) horizon: u32,
    pub(super) components: AnalyzedProfileComponents,
    pub(super) scopes: Vec<WireScope<C, F>>,
}

/// A scope without its id or the ids its context repeats from the profile, flow and structure.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireScope<C = ConnectionContext, F = FlowKey> {
    pub(super) authorized: bool,
    pub(super) connection: C,
    pub(super) revision: u16,
    pub(super) flow: Option<F>,
    pub(super) structure: WireValue,
    pub(super) observations: WireObservations,
}

/// The observations selection and replay read; other counters stay in archives.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireObservations {
    pub(super) classifier_revision: u16,
    pub(super) domain: CanonicalDomain,
    pub(super) total: u64,
    pub(super) losses: ObservationLosses,
    /// Positions in `variants`.
    pub(super) sample_values: Vec<u32>,
    pub(super) variants: Vec<WireVariant>,
    pub(super) orders: Vec<WireOrder>,
    pub(super) network_hints: Box<[NetworkHintVariant]>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireVariant {
    pub(super) value: WireCapture,
    pub(super) weight: AnalyzedOrderWeight,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum WireCapture {
    Canonical(WireValue),
    /// The canonical bytes of a compact capture are not stored, so its id is.
    Compact {
        id: ValueId,
        capture: CompiledCapture,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum WireValue {
    /// The first copy of a value; its id is the digest of these bytes.
    Bytes(Bytes),
    /// The value stored as the n-th `Bytes` of the set, in [`for_each_value`] order.
    Stored(u32),
    /// A slot of a stored joint capture, sharing the joint's buffer.
    Slot { joint: u32, slot: u32 },
}

/// Order evidence of the paths replay reads: only the rule derived for it.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireOrder {
    pub(super) path: CaptureOrderPath,
    pub(super) derived: Option<WireRule>,
    pub(super) disposition: OrderAnalysisDisposition,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) enum WireRule {
    Mixture {
        modes: Box<[WireMode]>,
    },
    Sorted {
        elements: Box<[AnalyzedOrderElement]>,
    },
    Relative {
        literals: Box<[AnalyzedOrderElement]>,
        placements: Box<[ObservedReservedPlacement]>,
    },
    Shuffled {
        elements: Box<[AnalyzedOrderElement]>,
        pinned: Box<[PinnedOrderElement]>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct WireMode {
    pub(super) sample_indices: Box<[usize]>,
    pub(super) sample_size: usize,
    pub(super) derived: Option<WireRule>,
    pub(super) disposition: OrderAnalysisDisposition,
}

/// Whether a value may hold the slots other values refer to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ValueRole {
    Joint,
    Other,
}

/// Visit every value of `set` in one fixed order, which numbers the stored values.
pub(super) fn for_each_value(
    set: &mut WireSet,
    mut visit: impl FnMut(ValueRole, &mut WireValue) -> Result<(), BoxError>,
) -> Result<(), BoxError> {
    for profile in &mut set.profiles {
        for scope in &mut profile.scopes {
            visit(ValueRole::Other, &mut scope.structure)?;
            let role = if scope.observations.domain == CanonicalDomain::Joint {
                ValueRole::Joint
            } else {
                ValueRole::Other
            };
            for variant in &mut scope.observations.variants {
                match &mut variant.value {
                    WireCapture::Canonical(value) => visit(role, value)?,
                    WireCapture::Compact { capture, .. } => {
                        for value in capture.values_mut() {
                            visit(ValueRole::Other, value)?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

// Backward compatibility: format versions 4 and 5 store contexts without a transport;
// revisit together with their reading.
/// A connection context as format versions 4 and 5 store it.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
pub(super) struct LegacyConnectionContext {
    pub(super) resumption: ResumptionContext,
    pub(super) early_data: Option<bool>,
    pub(super) token_present: Option<bool>,
    pub(super) ip_family: Option<ConnectionIpFamily>,
}

/// A flow as format versions 4 and 5 store it.
#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
pub(super) enum LegacyFlowKey {
    Http {
        version: Version,
        method: Method,
        initiator: Option<RequestInitiator>,
        fetch: Option<FetchContext>,
        connection: LegacyConnectionContext,
    },
    Other {
        protocol: Box<str>,
        operation: Box<str>,
    },
}

/// Formats 4 through 7 predate verified app templates.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct LiteralKey {
    client: Box<str>,
    version: Option<Box<str>>,
    platform: Option<crate::PlatformKind>,
    device: Option<crate::DeviceKind>,
    user_agent: Option<Box<str>>,
}

#[cfg(test)]
impl From<ProfileKey> for LiteralKey {
    fn from(key: ProfileKey) -> Self {
        Self {
            client: key.client,
            version: key.version,
            platform: key.platform,
            device: key.device,
            user_agent: key.user_agent,
        }
    }
}
impl From<LiteralKey> for ProfileKey {
    fn from(key: LiteralKey) -> Self {
        Self {
            client: key.client,
            version: key.version,
            platform: key.platform,
            device: key.device,
            user_agent: key.user_agent,
            app_templates: Default::default(),
        }
    }
}
pub(super) type LegacyWireSet = WireSet<LegacyConnectionContext, LegacyFlowKey, LiteralKey>;
pub(super) type TransportWireSet = WireSet<ConnectionContext, FlowKey, LiteralKey>;

impl From<LegacyConnectionContext> for ConnectionContext {
    fn from(legacy: LegacyConnectionContext) -> Self {
        Self {
            resumption: legacy.resumption,
            early_data: legacy.early_data,
            token_present: legacy.token_present,
            ip_family: legacy.ip_family,
            transport: None,
        }
    }
}

impl From<LegacyFlowKey> for FlowKey {
    fn from(legacy: LegacyFlowKey) -> Self {
        match legacy {
            LegacyFlowKey::Http {
                version,
                method,
                initiator,
                fetch,
                connection,
            } => Self::Http {
                version,
                method,
                initiator,
                fetch,
                connection: connection.into(),
            },
            LegacyFlowKey::Other {
                protocol,
                operation,
            } => Self::Other {
                protocol,
                operation,
            },
        }
    }
}

impl<C: Into<ConnectionContext>, F: Into<FlowKey>> From<WireSet<C, F, LiteralKey>> for WireSet {
    fn from(legacy: WireSet<C, F, LiteralKey>) -> Self {
        Self {
            classifier_revision: legacy.classifier_revision,
            fields: legacy.fields,
            headers: legacy.headers,
            profiles: legacy
                .profiles
                .into_iter()
                .map(|profile| WireProfile {
                    format_version: profile.format_version,
                    classifier_revision: profile.classifier_revision,
                    key: profile.key.into(),
                    current_day: profile.current_day,
                    horizon: profile.horizon,
                    components: profile.components,
                    scopes: profile
                        .scopes
                        .into_iter()
                        .map(|scope| WireScope {
                            authorized: scope.authorized,
                            connection: scope.connection.into(),
                            revision: scope.revision,
                            flow: scope.flow.map(Into::into),
                            structure: scope.structure,
                            observations: scope.observations,
                        })
                        .collect(),
                })
                .collect(),
        }
    }
}
