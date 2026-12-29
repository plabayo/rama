//! Index the counted component observations of the same profiles used for HTTP selection.

use super::UserAgentDatabase;
use crate::profile::{
    analysis::profile::PROFILE_CLASSIFIER_REVISION,
    capture::{
        joint::JointCaptureLimits,
        transport::{Opening, Sender, TransportCapture, TransportKey},
    },
    format::canonical::{CanonicalDomain, ValueId},
    selection::{
        DrawDomain, DrawKey, ProfileDraw, ProfileDrawContext, ProfileSeed,
        variants::{ConnectionSelection, SelectedProfile, analyzed_weight},
    },
};
use ahash::HashMap;
use rama_core::extensions::{Extension, Extensions};
use rama_net::{
    client::pool::{PoolPartition, ReuseKey},
    fingerprint::FingerprintError,
    ip::{
        TrafficClass,
        profile::{Family, Header},
    },
    transport::{TransportProtocol, replay::Difference},
};
use rama_tcp::{
    fingerprint::TcpFingerprint,
    userspace::{
        Handshake, Observation as TcpObservation, Policy as TcpPolicy, Role, capture::SavedSyn,
        wire::Flags,
    },
};
use rama_udp::{
    fingerprint::UdpFingerprint,
    userspace::{
        Observation as UdpObservation, ObservedPath, capture::Capture, profile::UdpProfile,
        wire::IpFields,
    },
};
use rama_utils::collections::smallvec::SmallVec;
use std::{
    collections::BTreeMap,
    error::Error as StdError,
    fmt,
    sync::{Arc, OnceLock},
};

const MAX_PER_KEY: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    Missing,
    Conflict,
    Duplicate,
    Limit,
    Invalid,
    Policy(Difference),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "transport profile: {self:?}")
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Policy(diff) => Some(diff),
            _ => None,
        }
    }
}

#[derive(Debug, Eq, PartialEq, Hash)]
enum Signature {
    Tcp(TcpFingerprint),
    Udp(UdpFingerprint),
}

#[derive(Debug)]
struct Entry {
    capture: Arc<TransportCapture>,
    weight: u64,
}

type Signatures = HashMap<Signature, Vec<Arc<TransportCapture>>>;

#[derive(Default, Debug)]
pub(super) struct TransportIndex {
    groups: HashMap<TransportKey, BTreeMap<ValueId, Entry>>,
    overflow: ahash::HashSet<TransportKey>,
    tcp: OnceLock<Result<Signatures, Error>>,
    udp: OnceLock<Result<Signatures, Error>>,
}

impl TransportIndex {
    fn build(db: &UserAgentDatabase) -> Result<Self, Error> {
        let mut index = Self::default();
        for scope in db
            .iter()
            .filter(|p| p.key.user_agent.is_none())
            .filter_map(|p| p.captured.as_ref())
            .flat_map(|p| &p.scopes)
        {
            if scope.observations.domain != CanonicalDomain::Transport {
                continue;
            }
            for v in &scope.observations.variants {
                let value = v.value.canonical().map_err(|_error| Error::Invalid)?;
                let capture = TransportCapture::from_canonical(
                    &value,
                    JointCaptureLimits::default().value_bytes,
                )
                .map_err(|_error| Error::Invalid)?;
                let group = index.groups.entry(capture.key.clone()).or_default();
                let weight = analyzed_weight(&v.weight).map_err(|_error| Error::Invalid)?;
                if let Some(entry) = group.get_mut(&value.id) {
                    entry.weight = entry.weight.checked_add(weight).ok_or(Error::Limit)?;
                    continue;
                }
                if group.len() >= MAX_PER_KEY {
                    index.overflow.insert(capture.key);
                    continue;
                }
                let capture = Arc::new(capture);
                group.insert(value.id, Entry { capture, weight });
            }
        }
        Ok(index)
    }

    // Selection needs only the captured fields. Build fingerprint indexes
    // independently on the first inspection of each protocol.
    fn signatures(&self, protocol: TransportProtocol) -> Result<&Signatures, Error> {
        let index = match protocol {
            TransportProtocol::Tcp => &self.tcp,
            TransportProtocol::Udp => &self.udp,
        };
        index
            .get_or_init(|| {
                let mut signatures = Signatures::default();
                for entry in self
                    .groups
                    .iter()
                    .filter(|(k, _)| k.protocol == protocol)
                    .flat_map(|(_, group)| group.values())
                {
                    let capture = &entry.capture;
                    let signature = match capture.opening {
                        Opening::Tcp { .. } => Signature::Tcp(
                            TcpFingerprint::from_profile(
                                &capture.tcp_policy().ok_or(Error::Invalid)?,
                                if capture.key.sender == Sender::Client {
                                    Role::Active
                                } else {
                                    Role::Passive
                                },
                            )
                            .map_err(|_error| Error::Invalid)?,
                        ),
                        Opening::Udp { .. } => Signature::Udp(
                            UdpFingerprint::from_profile(
                                &capture.udp_policy().ok_or(Error::Invalid)?,
                            )
                            .map_err(|_error| Error::Invalid)?,
                        ),
                    };

                    signatures
                        .entry(signature)
                        .or_default()
                        .push(capture.clone());
                }
                Ok(signatures)
            })
            .as_ref()
            .map_err(|error| *error)
    }
}

impl UserAgentDatabase {
    fn transport_index(&self) -> Result<&TransportIndex, Error> {
        self.transport
            .get_or_init(|| TransportIndex::build(self).map(Box::new))
            .as_deref()
            .map_err(|e| *e)
    }

    /// Standalone selection uses profiles without a User-Agent. A browser
    /// capture participates only in that browser's own joint connection draw.
    fn transport_group(&self, key: &TransportKey) -> Result<&BTreeMap<ValueId, Entry>, Error> {
        let index = self.transport_index()?;
        if index.overflow.contains(key) {
            return Err(Error::Limit);
        }
        index.groups.get(key).ok_or(Error::Missing)
    }

    /// Iterate over distinct named transport variants in the retained observations.
    pub fn transport_variants(&self) -> Result<impl Iterator<Item = &TransportCapture>, Error> {
        Ok(self
            .transport_index()?
            .groups
            .values()
            .flat_map(|group| group.values().map(|entry| entry.capture.as_ref())))
    }

    pub fn select_transport(&self, key: &TransportKey, name: &str) -> Result<Selection, Error> {
        let mut matches = self
            .transport_group(key)?
            .values()
            .filter(|entry| entry.capture.name.as_ref() == name);
        let entry = matches.next().ok_or(Error::Missing)?;
        if matches.next().is_some() {
            return Err(Error::Duplicate);
        }
        Selection::new(entry.capture.clone())
    }

    pub fn draw_transport(
        &self,
        key: &TransportKey,
        seed: ProfileSeed,
        flow: DrawKey,
    ) -> Result<Selection, Error> {
        let group = self.transport_group(key)?;
        let id = key
            .structural(JointCaptureLimits::default().value_bytes)
            .map_err(|_error| Error::Invalid)?
            .id;
        let mut weights = [0; MAX_PER_KEY];
        for (slot, entry) in weights.iter_mut().zip(group.values()) {
            *slot = entry.weight;
        }
        let mut draw = ProfileDraw::new(
            seed,
            ProfileDrawContext {
                profile: id,
                analysis_revision: PROFILE_CLASSIFIER_REVISION,
                scope: id,
                key: flow,
                domain: DrawDomain::Transport,
                slot: 0,
            },
        );
        let i = draw
            .weighted_index(&weights[..group.len()])
            .map_err(|_error| Error::Invalid)?;
        Selection::new(group.values().nth(i).ok_or(Error::Missing)?.capture.clone())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
enum Policy {
    Tcp(Box<TcpPolicy>),
    Udp(UdpProfile),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct Selection {
    original: Arc<TransportCapture>,
    policy: Arc<Policy>,
}

#[derive(Clone, Debug, Extension)]
#[extension(tags(ua))]
struct Published(Selection);

impl Selection {
    pub(crate) fn new(original: Arc<TransportCapture>) -> Result<Self, Error> {
        let policy = match original.opening {
            Opening::Tcp { .. } => {
                Policy::Tcp(Box::new(original.tcp_policy().ok_or(Error::Invalid)?))
            }
            Opening::Udp { .. } => Policy::Udp(original.udp_policy().ok_or(Error::Invalid)?),
        };
        Ok(Self {
            original,
            policy: Arc::new(policy),
        })
    }

    /// Use the transport from this exact joint draw without a second OS draw.
    pub fn paired(
        key: &TransportKey,
        browser: &SelectedProfile,
        connection: &ConnectionSelection,
    ) -> Result<Self, Error> {
        let choice = Self::from_connection(browser, connection)?;
        if choice.original.key != *key {
            return Err(Error::Missing);
        }
        Ok(choice)
    }

    /// Inspect a selected browser's exact association without knowing its OS build.
    pub fn from_connection(
        browser: &SelectedProfile,
        connection: &ConnectionSelection,
    ) -> Result<Self, Error> {
        let capture = connection
            .prepare_components()
            .map_err(|_error| Error::Invalid)?
            .transport
            .ok_or(Error::Missing)?;
        let key = &capture.key;
        if browser.profile_id() != connection.profile
            || connection.effective.context.profile != connection.profile
            || key.sender != Sender::Client
            || browser
                .profile()
                .platform
                .is_some_and(|p| !p.as_str().eq_ignore_ascii_case(&key.os))
        {
            return Err(Error::Conflict);
        }

        capture
            .check_context(&connection.effective.context.connection)
            .map_err(|_error| Error::Conflict)?;
        Self::new(Arc::new(capture))
    }

    pub fn variant(&self) -> &TransportCapture {
        &self.original
    }

    pub fn tcp(&self) -> Result<&TcpPolicy, Error> {
        match self.policy.as_ref() {
            Policy::Tcp(p) => Ok(p),
            Policy::Udp(_) => Err(Error::Conflict),
        }
    }

    pub fn udp(&self) -> Result<&UdpProfile, Error> {
        match self.policy.as_ref() {
            Policy::Udp(p) => Ok(p),
            Policy::Tcp(_) => Err(Error::Conflict),
        }
    }

    pub fn override_tcp(mut self, edit: impl FnOnce(&mut TcpPolicy)) -> Result<Self, Error> {
        let Policy::Tcp(p) = Arc::make_mut(&mut self.policy) else {
            return Err(Error::Conflict);
        };
        edit(p);
        if p.syn.ip_profile.map(Header::family) != Some(self.original.key.family) {
            return Err(Error::Conflict);
        }
        Ok(self)
    }

    pub fn override_udp(mut self, edit: impl FnOnce(&mut UdpProfile)) -> Result<Self, Error> {
        let Policy::Udp(p) = Arc::make_mut(&mut self.policy) else {
            return Err(Error::Conflict);
        };
        edit(p);
        if p.ip.header.family() != self.original.key.family {
            return Err(Error::Conflict);
        }
        Ok(self)
    }

    /// Install before pool lookup. A distinct override cannot reuse a flow
    /// with the old policy. Use a fresh extension fork for each selection.
    pub fn publish(self, ext: &Extensions) -> Result<(), Error> {
        if Self::of(ext).is_some_and(|prior| prior != &self) {
            return Err(Error::Conflict);
        }

        let partition = PoolPartition::new(ReuseKey::new(self.clone()));
        let partition = ext
            .get_ref::<PoolPartition>()
            .map_or_else(|| partition.clone(), |p| p.and(&partition));
        ext.insert(partition);
        ext.insert(Published(self));
        Ok(())
    }

    pub fn of(ext: &Extensions) -> Option<&Self> {
        ext.get_ref::<Published>().map(|published| &published.0)
    }
}

/// Fields compared after the native fingerprint lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ComparedField {
    Native,
    HopLimit,
    Dscp,
    Ecn,
    Ipv4IdNonzero,
    FlowLabelNonzero,
    Mds,
}

/// Every comparison fits inline, including the native signature.
pub type ComparedFields = SmallVec<ComparedField, 10>;

/// Support and contradictions are reported separately: e.g. a hop limit
/// may have changed on the route even for a byte-identical SYN layout.
#[derive(Debug)]
pub struct Candidate<'a> {
    pub variant: &'a TransportCapture,
    pub supporting: ComparedFields,
    pub conflicting: ComparedFields,
    /// A lower value could be explained by an unknown number of routers.
    pub path_dependent: ComparedFields,
}

impl Candidate<'_> {
    fn compare(&mut self, field: ComparedField, same: bool) {
        if same {
            self.supporting.push(field)
        } else {
            self.conflicting.push(field)
        }
    }
}

#[derive(Debug)]
pub enum Matches<'a> {
    Insufficient(FingerprintError),
    NoMatch,
    Conflicting(Vec<Candidate<'a>>),
    Candidates {
        candidates: Vec<Candidate<'a>>,
        ambiguous: bool,
    },
}

impl UserAgentDatabase {
    /// Use the current peer, refusing unverified saved headers.
    pub fn inspect_peer(&self, ext: &Extensions) -> Matches<'_> {
        if let Some(h) = Handshake::extract(ext) {
            return self.inspect_tcp_at(&h.peer, None);
        }
        match ext.get_connection_ref::<SavedSyn>() {
            Some(s) if s.checksum_verified => self.inspect_tcp_at(&s.observation, None),
            Some(_) => Matches::Insufficient(FingerprintError::Invalid),
            None => Matches::Insufficient(FingerprintError::Missing),
        }
    }

    /// Compare at the sender, before any router decrements.
    pub fn inspect_tcp(&self, observation: &TcpObservation) -> Matches<'_> {
        self.inspect_tcp_at(observation, Some(0))
    }

    /// Supply the known hop count, or None for a remote observation
    /// with unknown distance. No initial TTL is guessed.
    pub fn inspect_tcp_at(&self, observation: &TcpObservation, hops: Option<u8>) -> Matches<'_> {
        let role = if observation.header.flags.contains(Flags::ACK) {
            Sender::Server
        } else {
            Sender::Client
        };
        let fp = match TcpFingerprint::compute_from_observation(observation) {
            Ok(fp) => fp,
            Err(e) => return Matches::Insufficient(e),
        };
        let generated = observation.ipv4.map_or_else(
            || observation.flow_label.is_some_and(|v| v != 0),
            |v| v.identification != 0,
        );
        self.compare_transport(
            &Signature::Tcp(fp),
            role,
            hops,
            Fields {
                family: Family::of(observation.source.ip()),
                hop: observation.hop_limit,
                class: TrafficClass::from_bits(observation.traffic_class),
                generated,
                mds: None,
            },
        )
    }

    pub fn inspect_udp(&self, observation: &UdpObservation, sender: Sender) -> Matches<'_> {
        self.inspect_udp_at(observation, sender, Some(0))
    }

    /// See [Self::inspect_tcp_at] for the distance convention.
    pub fn inspect_udp_at(
        &self,
        observation: &UdpObservation,
        sender: Sender,
        hops: Option<u8>,
    ) -> Matches<'_> {
        let fp = match UdpFingerprint::compute_from_observation(observation) {
            Ok(fp) => fp,
            Err(e) => return Matches::Insufficient(e),
        };
        let generated = match observation.header.ip {
            IpFields::V4 { identification, .. } => identification != 0,
            IpFields::V6 { flow_label } => flow_label != 0,
        };
        let mds = match observation.options.replay_options() {
            Ok(Some(settings)) => settings.mds,
            Ok(None) => return Matches::Insufficient(FingerprintError::Disabled),
            Err(_reason) => return Matches::Insufficient(FingerprintError::Unsupported),
        };
        self.compare_transport(
            &Signature::Udp(fp),
            sender,
            hops,
            Fields {
                family: Family::of(observation.header.source.ip()),
                hop: observation.header.hop_limit,
                class: TrafficClass::from_bits(observation.header.traffic_class),
                generated,
                mds,
            },
        )
    }

    pub fn inspect_path(
        &self,
        ext: &Extensions,
        path: impl Into<ObservedPath>,
        sender: Sender,
    ) -> Matches<'_> {
        match Capture::extract(ext, path) {
            Some(Capture::Packet(o)) => self.inspect_udp_at(o, sender, None),
            Some(Capture::Ancillary { .. }) => {
                Matches::Insufficient(FingerprintError::MissingHeaders)
            }
            None => Matches::Insufficient(FingerprintError::Missing),
        }
    }

    fn compare_transport(
        &self,
        signature: &Signature,
        sender: Sender,
        hops: Option<u8>,
        observed: Fields,
    ) -> Matches<'_> {
        let Ok(index) = self.transport_index() else {
            return Matches::Insufficient(FingerprintError::Invalid);
        };
        let protocol = match signature {
            Signature::Tcp(_) => TransportProtocol::Tcp,
            Signature::Udp(_) => TransportProtocol::Udp,
        };
        if index
            .overflow
            .iter()
            .any(|k| k.sender == sender && k.protocol == protocol && k.family == observed.family)
        {
            return Matches::Insufficient(FingerprintError::Truncated);
        }
        let Ok(signatures) = index.signatures(protocol) else {
            return Matches::Insufficient(FingerprintError::Invalid);
        };
        let Some(rows) = signatures.get(signature) else {
            return Matches::NoMatch;
        };
        let mut candidates = Vec::new();
        let mut compatible = 0;
        for row in rows.iter().filter(|v| v.key.sender == sender) {
            let ip = row.ip;
            let mut c = Candidate {
                variant: row,
                supporting: ComparedFields::from([ComparedField::Native]),
                conflicting: ComparedFields::new(),
                path_dependent: ComparedFields::new(),
            };

            if hops.is_none() && observed.hop < ip.hop_limit {
                c.path_dependent.push(ComparedField::HopLimit);
            } else {
                c.compare(
                    ComparedField::HopLimit,
                    observed.hop.checked_add(hops.unwrap_or(0)) == Some(ip.hop_limit),
                );
            }
            c.compare(
                ComparedField::Dscp,
                ip.traffic_class.dscp() == observed.class.dscp(),
            );
            c.compare(
                ComparedField::Ecn,
                ip.traffic_class.ecn() == observed.class.ecn(),
            );
            c.compare(
                match ip.header {
                    Header::V4 { .. } => ComparedField::Ipv4IdNonzero,
                    Header::V6 { .. } => ComparedField::FlowLabelNonzero,
                },
                ip.header.generated() == observed.generated,
            );
            if let Opening::Udp { mds, .. } = row.opening {
                c.compare(ComparedField::Mds, mds == observed.mds);
            }
            if c.conflicting.is_empty() {
                compatible += 1;
            }
            candidates.push(c);
        }
        if candidates.is_empty() {
            Matches::NoMatch
        } else if compatible == 0 {
            Matches::Conflicting(candidates)
        } else {
            Matches::Candidates {
                candidates,
                ambiguous: compatible > 1,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Fields {
    family: Family,
    hop: u8,
    class: TrafficClass,
    generated: bool,
    mds: Option<u16>,
}
