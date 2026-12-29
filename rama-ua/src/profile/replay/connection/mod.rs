#[cfg(feature = "tls")]
use std::mem::take;
pub mod compiler;
pub mod transport;

pub mod preparation;

mod h3_settings;
mod h3_startup;
use std::sync::Arc;

pub use h3_settings::H3SettingsReplayEvidence;
#[cfg(not(feature = "tls"))]
use rama_core::telemetry::tracing;
use rama_core::{error::BoxError, extensions::Extension};
use rama_http::proto::{
    h2::frame::EarlyFrame,
    h3::{ClientSettingsProfile, SettingId, Settings},
};
#[cfg(feature = "tls")]
use rama_quic_proto::VarInt;
#[cfg(feature = "tls")]
use rama_tls::ExtensionId;

use crate::profile::{
    capture::{
        http2::{H2Capture, H2CaptureLimits},
        http3::{
            H3ClientSequenceCapture, H3SequenceCaptureLimits,
            bootstrap::{H3BootstrapCapture, H3BootstrapLimits},
        },
        joint::{CaptureLevel, CapturedSlotKind, JointCapture, JointCaptureLimits},
        order::{OrderCaptureLimits, OrderNamespace, OrderedProtocolCapture},
        quic::{QuicFlightCapture, QuicFlightCaptureLimits},
        transport::TransportCapture,
    },
    format::canonical::{CanonicalValue, ProfileDataError},
    replay::request::{
        ProfilePreservationDifference, ProfilePreservationReport, ProfileReplayError,
    },
    selection::{
        DrawDomain, ProfileDraw, ProfileDrawContext, ProfileSeed, variants::ConnectionSelection,
    },
};
#[cfg(feature = "tls")]
use crate::profile::{
    capture::{
        order::ProtocolValue,
        tls::{TlsCapture, TlsCaptureLimits, TlsCaptureTransport, TlsCapturedExtensionValue},
    },
    replay::request::LoweredProfileItem,
};

/// Typed, bounded components decoded from one immutable connection selection.
#[derive(Debug, Clone, Extension)]
#[extension(tags(ua), scope(connection))]
pub struct PreparedConnectionComponents {
    #[cfg(feature = "tls")]
    pub tls: Option<TlsCapture>,
    #[cfg(feature = "tls")]
    pub tls_outer: Option<TlsCapture>,
    pub quic_parameters: Option<OrderedProtocolCapture>,
    pub quic_outer_parameters: Option<OrderedProtocolCapture>,
    pub h3_peer_settings: Option<OrderedProtocolCapture>,
    pub h3_settings_evidence: Option<H3SettingsReplayEvidence>,
    pub quic_versions: Option<OrderedProtocolCapture>,
    pub h2_early_frames: Option<Arc<[EarlyFrame]>>,
    pub quic_first_flight: Option<QuicFlightCapture>,
    pub transport: Option<TransportCapture>,
    pub h3_sequence: Option<H3ClientSequenceCapture>,
    pub h3_bootstrap: Option<H3BootstrapCapture>,
    pub preservation_report: ProfilePreservationReport,
}

#[cfg(feature = "tls")]
fn quic_parameter_length(parameters: &OrderedProtocolCapture) -> Option<u16> {
    let length = parameters.fields.iter().try_fold(0usize, |length, field| {
        let size = match &field.value {
            ProtocolValue::Literal(value) => value.len(),
            ProtocolValue::ConnectionLength(length) => *length,
        };
        let id = VarInt::from_u64(field.id).ok()?;
        let encoded = VarInt::from_u64(u64::try_from(size).ok()?).ok()?;
        length
            .checked_add(id.size())?
            .checked_add(encoded.size())?
            .checked_add(size)
    })?;
    u16::try_from(length).ok()
}

impl PreparedConnectionComponents {
    /// Use the matched outer as the native offer. With `ech_ready`, the selection's
    /// [`ConnectionSelection::ech_ready`], native ECH must preserve the stored inner,
    /// including ordered GREASE slots. Otherwise the selection drew the pair as a
    /// GREASE offer: the outer is sent alone, its ECH extension as GREASE.
    #[cfg(feature = "tls")]
    pub fn use_ech_outer_for_replay(&mut self, ech_ready: bool) -> Result<(), BoxError> {
        let Some(outer) = self.tls_outer.take() else {
            return Ok(());
        };
        let inner = self
            .tls
            .take()
            .ok_or(ProfileDataError::Invalid("ECH replay without inner"))?;
        if ech_ready {
            let mut expected = outer
                .ech_inner_from_outer()
                .map(TlsCapture::with_grease_placeholders)
                .transpose()?;
            if let Some(expected) = &mut expected
                && expected.transport == TlsCaptureTransport::Quic
                && let Some(length) = self
                    .quic_parameters
                    .as_ref()
                    .and_then(quic_parameter_length)
            {
                for extension in &mut expected.extensions {
                    if extension.id == u16::from(ExtensionId::QUIC_TRANSPORT_PARAMETERS) {
                        extension.value = TlsCapturedExtensionValue::ConnectionLength(length);
                    }
                }
            }
            if let Some(expected) = &mut expected {
                let server_name = inner
                    .extensions
                    .iter()
                    .find(|extension| extension.id == u16::from(ExtensionId::SERVER_NAME));
                let mut extensions = take(&mut expected.extensions).into_vec();
                extensions.retain_mut(|extension| {
                    if extension.id != u16::from(ExtensionId::SERVER_NAME) {
                        return true;
                    }
                    match server_name {
                        Some(server_name) => {
                            extension.value = server_name.value.clone();
                            true
                        }
                        None => false,
                    }
                });
                expected.extensions = extensions.into();
            }
            if expected.as_ref() != Some(&inner.with_grease_placeholders()?) {
                self.preservation_report
                    .push(ProfilePreservationDifference::LoweredProfileItem {
                        item: LoweredProfileItem::TlsEchInner,
                    });
            }
        } else if !outer
            .extensions
            .iter()
            .any(|extension| matches!(extension.value, TlsCapturedExtensionValue::EchOuter { .. }))
        {
            return Err(ProfileDataError::Invalid("ECH outer without its extension").into());
        }
        self.tls = Some(outer);
        Ok(())
    }

    /// Compile literal or variance-derived SETTINGS using a connection-scoped draw.
    /// Unanalyzed reserved fields are replayed literally and reported at preparation.
    pub fn h3_client_settings(
        &self,
        draw: &mut ProfileDraw,
    ) -> Result<Option<ClientSettingsProfile>, ProfileDataError> {
        let Some(capture) = &self.h3_peer_settings else {
            return Ok(None);
        };
        if !matches!(capture.namespace, OrderNamespace::Http3Setting) {
            return Err(ProfileDataError::Invalid("HTTP/3 SETTINGS namespace"));
        }
        capture.validate_fields(OrderCaptureLimits::default())?;
        let fields = if let Some(evidence) = &self.h3_settings_evidence {
            evidence.compile(capture, draw)?
        } else {
            capture
                .fields
                .iter()
                .map(|field| Ok((field.id, h3_settings::setting_value(&field.value)?)))
                .collect::<Result<Vec<_>, ProfileDataError>>()?
        };
        let mut settings = Settings::new();
        for (id, value) in fields {
            settings
                .set(SettingId::new(id), value)
                .map_err(|_error| ProfileDataError::Invalid("HTTP/3 SETTINGS value"))?;
        }
        Ok(Some(ClientSettingsProfile(Arc::new(settings))))
    }
}

impl ConnectionSelection {
    /// Prepare input for the built-in HTTP connector's implemented wire compilers.
    /// Unsupported components keep their evidence and are reported as omitted.
    pub fn prepare_for_replay(&self) -> Result<PreparedConnectionComponents, ProfileReplayError> {
        self.prepare_for_replay_with(|_| Ok(()))
            .map(|(prepared, ())| prepared)
    }

    pub fn prepare_for_replay_with<C: compiler::CompiledConnectionProfile>(
        &self,
        compile: impl FnOnce(&mut PreparedConnectionComponents) -> Result<C, BoxError>,
    ) -> Result<(PreparedConnectionComponents, C), ProfileReplayError> {
        let joint =
            JointCapture::from_canonical(&self.effective.capture, JointCaptureLimits::default())?;
        let mut prepared = self.prepare_from_joint(&joint)?;
        let compiled = compile(&mut prepared).map_err(ProfileReplayError::ConnectionCompilation)?;
        let mut report = ProfilePreservationReport::default();
        for slot in &joint.slots {
            check_connection_component(slot.kind, &mut report, &compiled, &prepared);
        }
        if prepared.h3_settings_evidence.is_none()
            && prepared.h3_peer_settings.as_ref().is_some_and(|capture| {
                capture
                    .fields
                    .iter()
                    .any(|field| SettingId::new(field.id).is_reserved())
            })
        {
            report.push(ProfilePreservationDifference::UnanalyzedHttp3ReservedSettings);
        }
        prepared.preservation_report = report.followed_by(prepared.preservation_report);
        Ok((prepared, compiled))
    }

    /// Reproduce this connection's SETTINGS generation independently of request
    /// draws and other layout decisions. A different connection key gives a new draw.
    #[must_use]
    pub fn h3_settings_draw(&self, seed: ProfileSeed) -> ProfileDraw {
        ProfileDraw::new(
            seed,
            ProfileDrawContext {
                profile: self.profile,
                analysis_revision: self.analysis_revision,
                scope: self.effective.scope,
                key: self.draw,
                domain: DrawDomain::Http3Settings,
                slot: 0,
            },
        )
    }

    /// Decode the selected connection tuple once, before a connector consumes it.
    pub fn prepare_components(&self) -> Result<PreparedConnectionComponents, ProfileDataError> {
        let limits = JointCaptureLimits::default();
        let joint = JointCapture::from_canonical(&self.effective.capture, limits)?;
        self.prepare_from_joint(&joint)
    }

    fn prepare_from_joint(
        &self,
        joint: &JointCapture,
    ) -> Result<PreparedConnectionComponents, ProfileDataError> {
        let mut prepared = Self::prepare_joint(joint)?;
        prepared.h3_settings_evidence = self.effective.h3_settings_evidence.clone();
        Ok(prepared)
    }

    fn prepare_joint(
        joint: &JointCapture,
    ) -> Result<PreparedConnectionComponents, ProfileDataError> {
        let limits = JointCaptureLimits::default();
        if joint.level != CaptureLevel::Connection {
            return Err(ProfileDataError::Invalid(
                "connection profile capture level",
            ));
        }
        let orders = OrderCaptureLimits {
            elements: limits.value_bytes,
            bytes: limits.value_bytes,
        };
        let mut prepared = PreparedConnectionComponents {
            #[cfg(feature = "tls")]
            tls: None,
            #[cfg(feature = "tls")]
            tls_outer: None,
            quic_parameters: None,
            quic_outer_parameters: None,
            h3_peer_settings: None,
            h3_settings_evidence: None,
            quic_versions: None,
            h2_early_frames: None,
            quic_first_flight: None,
            transport: None,
            h3_sequence: None,
            h3_bootstrap: None,
            preservation_report: ProfilePreservationReport::default(),
        };
        for slot in &joint.slots {
            match slot.kind {
                CapturedSlotKind::QuicOuterParameters => {
                    prepared.quic_outer_parameters =
                        Some(order(&slot.value, orders, OrderNamespace::QuicParameter)?);
                }
                CapturedSlotKind::QuicParameters => {
                    prepared.quic_parameters =
                        Some(order(&slot.value, orders, OrderNamespace::QuicParameter)?);
                }
                CapturedSlotKind::Http3Settings => {
                    prepared.h3_peer_settings =
                        Some(order(&slot.value, orders, OrderNamespace::Http3Setting)?);
                }
                CapturedSlotKind::QuicVersions => {
                    prepared.quic_versions =
                        Some(order(&slot.value, orders, OrderNamespace::QuicVersion)?);
                }
                CapturedSlotKind::TcpTls
                | CapturedSlotKind::QuicTls
                | CapturedSlotKind::TlsOuter => {
                    #[cfg(feature = "tls")]
                    {
                        let capture = Some(TlsCapture::from_canonical(
                            &slot.value,
                            TlsCaptureLimits::uniform(limits.value_bytes),
                        )?);
                        if slot.kind == CapturedSlotKind::TlsOuter {
                            prepared.tls_outer = capture;
                        } else {
                            prepared.tls = capture;
                        }
                    }

                    // Without TLS support the slot is skipped and admission reports it.
                    #[cfg(not(feature = "tls"))]
                    tracing::debug!(
                        "captured TLS component skipped: TLS support is not compiled in"
                    );
                }
                CapturedSlotKind::Http2EarlyFrames => {
                    let h2 = H2Capture::from_canonical(
                        &slot.value,
                        H2CaptureLimits {
                            frames: limits.value_bytes,
                            settings: limits.value_bytes,
                            bytes: limits.value_bytes,
                        },
                    )?;
                    prepared.h2_early_frames = Some(
                        h2.replay_frames(H2CaptureLimits {
                            frames: limits.value_bytes,
                            settings: limits.value_bytes,
                            bytes: limits.value_bytes,
                        })?
                        .into(),
                    );
                }
                CapturedSlotKind::Transport => {
                    prepared.transport = Some(TransportCapture::from_canonical(
                        &slot.value,
                        limits.value_bytes,
                    )?);
                }
                CapturedSlotKind::QuicFirstFlight => {
                    prepared.quic_first_flight = Some(QuicFlightCapture::from_canonical(
                        &slot.value,
                        QuicFlightCaptureLimits {
                            bytes: limits.value_bytes,
                            ..QuicFlightCaptureLimits::default()
                        },
                    )?);
                }
                CapturedSlotKind::Http3Bootstrap => {
                    prepared.h3_bootstrap = Some(H3BootstrapCapture::from_canonical(
                        &slot.value,
                        H3BootstrapLimits {
                            bytes: limits.value_bytes,
                            ..Default::default()
                        },
                    )?);
                }
                CapturedSlotKind::Http3Sequence => {
                    prepared.h3_sequence = Some(H3ClientSequenceCapture::from_canonical(
                        &slot.value,
                        H3SequenceCaptureLimits {
                            bytes: limits.value_bytes,
                            ..H3SequenceCaptureLimits::default()
                        },
                    )?);
                }
                CapturedSlotKind::Headers
                | CapturedSlotKind::PseudoHeaders
                | CapturedSlotKind::RuntimeMetadata => {
                    return Err(ProfileDataError::Invalid(
                        "request slot in connection profile",
                    ));
                }
            }
        }
        Ok(prepared)
    }
}

fn check_connection_component(
    component: CapturedSlotKind,
    report: &mut ProfilePreservationReport,
    compiled: &impl compiler::CompiledConnectionProfile,
    prepared: &PreparedConnectionComponents,
) {
    // Make this exhaustive so a newly added protocol requires an explicit
    // decision about which backend consumes it before it can be advertised.
    let supported = match component {
        CapturedSlotKind::Http2EarlyFrames | CapturedSlotKind::Http3Settings => true,
        CapturedSlotKind::TcpTls
        | CapturedSlotKind::TlsOuter
        | CapturedSlotKind::QuicTls
        | CapturedSlotKind::QuicParameters
        | CapturedSlotKind::QuicOuterParameters
        | CapturedSlotKind::QuicVersions
        | CapturedSlotKind::Transport
        | CapturedSlotKind::QuicFirstFlight => compiled.supports(component),
        CapturedSlotKind::Http3Bootstrap => {
            // The association also identifies a static initial request. Dynamic
            // insertion recipes additionally resolve its fields in apply_http.
            h3_startup::supports(
                prepared.h3_sequence.as_ref(),
                prepared.h3_bootstrap.as_ref(),
            ) || compiled.supports(component)
        }
        CapturedSlotKind::Http3Sequence => {
            h3_startup::supports(
                prepared.h3_sequence.as_ref(),
                prepared.h3_bootstrap.as_ref(),
            ) || compiled.supports(component)
        }
        CapturedSlotKind::Headers
        | CapturedSlotKind::PseudoHeaders
        | CapturedSlotKind::RuntimeMetadata => false,
    };
    if !supported {
        report.push(ProfilePreservationDifference::UnsupportedConnectionComponent { component });
    }
}

fn order(
    value: &CanonicalValue,
    limits: OrderCaptureLimits,
    expected: OrderNamespace,
) -> Result<OrderedProtocolCapture, ProfileDataError> {
    let captured = OrderedProtocolCapture::from_canonical(value, limits)?;
    if !matches!(
        (captured.namespace, expected),
        (OrderNamespace::QuicParameter, OrderNamespace::QuicParameter)
            | (OrderNamespace::Http3Setting, OrderNamespace::Http3Setting)
            | (OrderNamespace::QuicVersion, OrderNamespace::QuicVersion)
    ) {
        return Err(ProfileDataError::Invalid("connection component namespace"));
    }
    Ok(captured)
}

#[cfg(test)]
mod tests;
