//! Resolve extensions before dialing, listening or binding. Strict
//! verification aborts a mismatched stream before releasing it to the caller.
//!
//! [TcpConnector] and [UdpConnector] read the [Selection] from each flow.
//! [Applied::report] describes adjustments to the requested policy after
//! explicit overrides, along with missing evidence.

use std::{
    collections::BTreeMap,
    error::Error as StdError,
    fmt, io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use rama_core::{
    Service,
    error::BoxError,
    extensions::{Extension, Extensions, ExtensionsRef},
};
use rama_net::{
    ConnectorTargetInputExt, ConnectorTransportProtocolInputExt,
    client::{ConnectRequest, ConnectionError, ConnectionErrorKind, EstablishedClientConnection},
    ip::{
        EcnCodepoint, IpFamily,
        profile::{Header, Path},
    },
    transport::replay::{Difference, Mode, Reason},
};
use rama_tcp::userspace::{Handshake, Listener, Policy, Stack, Stream, profile::Prepared};
use rama_udp::{
    DatagramSocket,
    userspace::{
        Socket, Stack as UdpStack,
        profile::{Prepared as PreparedUdp, TransportFeedback, UdpProfile},
    },
};
use rama_utils::macros::generate_set_and_with;

use super::{
    PreparedConnectionComponents,
    compiler::{
        CompiledConnectionProfile, ConnectionProfileBindings, ConnectionProfileCompiler,
        InstalledConnectionProfile,
    },
};
use crate::profile::{
    capture::{
        joint::CapturedSlotKind,
        transport::{Opening, Sender, TransportCapture, TransportKey},
    },
    replay::request::{ProfilePreservationDifference, ProfilePreservationReport},
    selection::{
        database::transport::{Error, Selection},
        variants::ConnectionSelection,
    },
};

/// Require a matching transport profile on a browser connection and delegate the remaining
/// components to the supplied compiler. Install only with a connector consuming
/// the selected userspace policy. Use `()` for cleartext TCP.
#[derive(Clone, Debug)]
pub struct WithTransport<C, T = TransportKey> {
    pub inner: C,
    pub transport: T,
}

impl<I: ExtensionsRef, C: ConnectionProfileCompiler<I>> ConnectionProfileCompiler<I>
    for WithTransport<C>
{
    type Compiled = WithTransport<C::Compiled, Selection>;

    fn ech_ready(&self, input: &I) -> bool {
        self.inner.ech_ready(input)
    }

    fn compile(
        &self,
        input: &I,
        selection: &ConnectionSelection,
        components: &mut PreparedConnectionComponents,
    ) -> Result<Self::Compiled, BoxError> {
        let capture = components.transport.take().ok_or(Error::Missing)?;
        if capture.key != self.transport || capture.key.sender != Sender::Client {
            return Err(Error::Conflict.into());
        }
        capture.check_context(&selection.effective.context.connection)?;
        let transport = match Selection::of(input.extensions()) {
            Some(choice) if choice.variant() == &capture => choice.clone(),
            Some(_) => return Err(Error::Conflict.into()),
            None => Selection::new(Arc::new(capture))?,
        };
        let inner = self.inner.compile(input, selection, components)?;
        Ok(WithTransport { inner, transport })
    }
}

impl<C: CompiledConnectionProfile> CompiledConnectionProfile for WithTransport<C, Selection> {
    fn supports(&self, component: CapturedSlotKind) -> bool {
        component == CapturedSlotKind::Transport || self.inner.supports(component)
    }
}

#[derive(Clone, Debug, Extension)]
#[extension(tags(ua))]
struct Verified(Option<Applied>);

/// Check the winning attempt, including any selection changed during TLS.
pub(crate) fn finish_transport(
    input: &Extensions,
    conn: &Extensions,
    selection: &ConnectionSelection,
) -> Result<(), BoxError> {
    let Some(applied) = input.get_ref::<Verified>().and_then(|v| v.0.as_ref()) else {
        return Ok(());
    };
    if selection.prepare_components()?.transport.as_ref() != Some(applied.selection.variant()) {
        return Err(Error::Conflict.into());
    }
    let mut applied = applied.clone();
    if let Some(feedback) = &applied.udp_feedback {
        if !feedback.has_sent() {
            return Err(Error::Missing.into());
        }
        for change in feedback.adjustments() {
            let change = ProfilePreservationDifference::Transport(change);
            if !applied.report.differences.contains(&change) {
                applied.report.push(change);
            }
        }
    }
    let mut report = conn
        .get_ref::<ProfilePreservationReport>()
        .cloned()
        .unwrap_or_default();
    for change in &applied.report.differences {
        if !report.differences.contains(change) {
            report.push(change.clone());
        }
    }
    conn.insert(report);
    conn.insert(applied);
    Ok(())
}

impl<I: ExtensionsRef, B: ConnectionProfileBindings<I>> ConnectionProfileBindings<I>
    for WithTransport<B, Result<Selection, Error>>
{
    fn check(&self, input: &I) -> Result<(), BoxError> {
        let selected = self.transport.as_ref().map_err(|e| *e)?;
        if input
            .extensions()
            .get_ref::<Verified>()
            .and_then(|v| v.0.as_ref())
            .map(|a| &a.selection)
            != Some(selected)
        {
            return Err(Error::Missing.into());
        }
        self.inner.check(input)
    }
}

impl<I: ExtensionsRef, C: InstalledConnectionProfile<I>> InstalledConnectionProfile<I>
    for WithTransport<C, Selection>
{
    type Bindings = WithTransport<C::Bindings, Result<Selection, Error>>;

    fn apply(self, extensions: &Extensions) -> Self::Bindings {
        extensions.insert(Verified(None));
        let transport = self
            .transport
            .clone()
            .publish(extensions)
            .map(|()| self.transport);
        WithTransport {
            transport,
            inner: self.inner.apply(extensions),
        }
    }
}

/// Apply the per-flow choice to Rama's native userspace connector before dial.
#[derive(Clone, Debug)]
pub struct TcpConnector {
    stack: Stack,
    local: SocketAddr,
    mtu: u16,
    mode: Mode,
}

impl<I> Service<I> for TcpConnector
where
    I: ExtensionsRef
        + ConnectorTargetInputExt
        + ConnectorTransportProtocolInputExt
        + Send
        + 'static,
{
    type Output = EstablishedClientConnection<Stream, I>;

    type Error = ConnectionError;
    async fn serve(&self, input: I) -> Result<Self::Output, ConnectionError> {
        let plan = Plan::new(input.extensions(), Sender::Client, self.path(), self.mode)?;
        let EstablishedClientConnection { input, conn } = self
            .stack
            .connector(self.local, Some(plan.prepared.policy()))
            .serve(input)
            .await?;
        let conn = plan.finish(conn)?;
        input
            .extensions()
            .insert(Verified(conn.extensions().get_ref::<Applied>().cloned()));
        Ok(EstablishedClientConnection { input, conn })
    }
}

impl TransportCapture {
    /// Apply measured packet classes and intervals when present.
    pub fn tcp_policy(&self) -> Option<Policy> {
        let Opening::Tcp {
            options,
            window,
            ecn,
        } = self.opening
        else {
            return None;
        };
        let mut p = Policy::for_ip(self.ip);
        p.initial_window = window;
        p.ecn = ecn;
        match self.key.sender {
            Sender::Client => p.syn.options = options,
            Sender::Server => p.syn_ack.options = options,
        }
        if let Some(trace) = &self.trace {
            trace.apply(&mut p, options).ok()?;
        }
        Some(p)
    }

    pub fn udp_policy(&self) -> Option<UdpProfile> {
        let Opening::Udp { checksum, apc, mds } = self.opening else {
            return None;
        };
        Some(UdpProfile {
            omit_ipv4_checksum: !checksum,
            apc,
            mds,
            ..UdpProfile::new(self.ip)
        })
    }
}

fn preservation(changes: &[Difference]) -> ProfilePreservationReport {
    ProfilePreservationReport {
        differences: changes
            .iter()
            .copied()
            .map(ProfilePreservationDifference::Transport)
            .collect(),
    }
}

/// Frozen selection and its observed deviations on the established stream.
#[derive(Debug, Clone, Extension)]
#[extension(scope(connection))]
pub struct Applied {
    /// Compare [Selection::variant] with [Selection::tcp] or [Selection::udp]
    /// to inspect explicit overrides before path and negotiation adjustments.
    pub selection: Selection,
    /// Adjustments and missing evidence at bind or establishment. Later datagram
    /// changes are available through the live feedback handle.
    pub report: ProfilePreservationReport,
    /// Live path changes after the QUIC handshake remain inspectable.
    pub udp_feedback: Option<TransportFeedback>,
}

impl Applied {
    fn on_socket(socket: &Socket, choice: &Selection, changes: &[Difference]) -> Self {
        let applied = Self {
            selection: choice.clone(),
            udp_feedback: socket.transport_feedback().cloned(),
            report: preservation(changes),
        };
        socket.extensions().insert(applied.clone());
        applied
    }
}

#[derive(Debug)]
pub enum ConnectError {
    Profile(Error),
    Io(io::Error),
}

impl From<ConnectError> for ConnectionError {
    fn from(error: ConnectError) -> Self {
        let kind = match error {
            ConnectError::Profile(_) => ConnectionErrorKind::InvalidInput,
            ConnectError::Io(_) => ConnectionErrorKind::Unavailable,
        };
        Self::local(error, kind)
    }
}

impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(e) => e.fmt(f),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl StdError for ConnectError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(match self {
            Self::Profile(e) => e,
            Self::Io(e) => e,
        })
    }
}

fn selection(ext: &Extensions, sender: Sender) -> Result<&Selection, ConnectError> {
    let choice = Selection::of(ext).ok_or(ConnectError::Profile(Error::Missing))?;
    if choice.variant().key.sender != sender {
        return Err(ConnectError::Profile(Error::Conflict));
    }
    Ok(choice)
}

#[derive(Debug)]
struct Plan {
    choice: Selection,
    prepared: Prepared,
}

impl Plan {
    fn new(ext: &Extensions, sender: Sender, path: Path, mode: Mode) -> Result<Self, ConnectError> {
        let choice = selection(ext, sender)?;
        let prepared = choice
            .tcp()
            .map_err(ConnectError::Profile)?
            .prepare(path, mode)
            .map_err(|diff| ConnectError::Profile(Error::Policy(diff)))?;
        Ok(Self {
            choice: choice.clone(),
            prepared,
        })
    }

    fn finish(&self, mut stream: Stream) -> Result<Stream, ConnectError> {
        let checked = Handshake::extract(&stream)
            .ok_or(Error::Missing)
            .and_then(|h| self.prepared.verify(h).map_err(Error::Policy));
        match checked {
            Err(error) => {
                stream.abort();
                Err(ConnectError::Profile(error))
            }
            Ok(report) => {
                let mut report = preservation(&report);
                let missing: &[&str] = if self.choice.variant().trace.is_some() {
                    &[
                        "sack_and_window_update_layouts",
                        "reset_and_fin_retry",
                        "ack_frequency",
                        "rto_bounds_backoff_and_retry_limits",
                        "persist_and_silly_window_avoidance",
                        "congestion_control_and_pacing",
                    ]
                } else {
                    &[
                        "established_and_close_layouts",
                        "window_progression",
                        "timing_and_recovery",
                    ]
                };
                for &field in missing {
                    report.push(ProfilePreservationDifference::Transport(Difference::new(
                        "tcp",
                        field,
                        Reason::Missing,
                    )));
                }
                stream.extensions().insert(report.clone());
                stream.extensions().insert(Applied {
                    selection: self.choice.clone(),
                    udp_feedback: None,
                    report,
                });
                Ok(stream)
            }
        }
    }
}

impl TcpConnector {
    /// Build a strict replay endpoint. Supply the route MTU independently
    /// of the stack's packet buffer capacity. Port zero allows ephemeral binds.
    pub fn new(stack: Stack, local: SocketAddr, mtu: u16) -> Self {
        Self {
            stack,
            local,
            mtu,
            mode: Mode::default(),
        }
    }

    generate_set_and_with! {
        /// Choose how to handle an unavailable profile setting.
        pub fn mode(mut self, mode: Mode) -> Self {
            self.mode = mode;
            self
        }
    }

    fn path(&self) -> Path {
        Path {
            family: IpFamily::of(self.local.ip()),
            mtu: self.mtu,
            endpoint: self.stack.packet_capabilities(),
        }
    }

    /// Dial with the selection published on this flow.
    pub async fn connect(
        &self,
        ext: &Extensions,
        peer: SocketAddr,
    ) -> Result<Stream, ConnectError> {
        if self.local.is_ipv4() != peer.is_ipv4() {
            return Err(ConnectError::Profile(Error::Conflict));
        }
        let plan = Plan::new(ext, Sender::Client, self.path(), self.mode)?;
        let stream = self
            .stack
            .connect(self.local, peer, Some(plan.prepared.policy()))
            .await
            .map_err(ConnectError::Io)?;
        plan.finish(stream)
    }

    /// Freeze a default server selection and up to 256 peer IP overrides before bind.
    pub fn listen(
        &self,
        default: &Extensions,
        overrides: &[(IpAddr, &Extensions)],
    ) -> Result<ProfileListener, ConnectError> {
        if overrides.len() > 256 {
            return Err(ConnectError::Profile(Error::Limit));
        }
        let path = self.path();
        let default = Plan::new(default, Sender::Server, path, self.mode)?;
        let mut peers = BTreeMap::new();
        let mut policies = Vec::with_capacity(overrides.len());
        for &(peer, ext) in overrides {
            let plan = Plan::new(ext, Sender::Server, path, self.mode)?;
            policies.push((peer, plan.prepared.policy()));
            if peers.insert(peer, plan).is_some() {
                return Err(ConnectError::Profile(Error::Duplicate));
            }
        }
        let listener = self
            .stack
            .listen_with_peers(self.local, Some(default.prepared.policy()), &policies)
            .map_err(ConnectError::Io)?;
        Ok(ProfileListener {
            listener,
            default,
            peers,
        })
    }
}

/// A default server profile and at most 256 preselected peer IP overrides.
/// The port may be ephemeral. All choices are frozen before binding.
#[derive(Debug)]
pub struct ProfileListener {
    listener: Listener,
    default: Plan,
    peers: BTreeMap<IpAddr, Plan>,
}

impl ProfileListener {
    /// A [ConnectError::Profile] rejects only this flow. Keep accepting
    /// after a peer declines requested options in strict mode. A listener
    /// failure is returned separately as [ConnectError::Io].
    pub async fn accept(&mut self) -> Result<Stream, ConnectError> {
        let stream = self.listener.accept().await.map_err(ConnectError::Io)?;
        let peer = Handshake::extract(&stream)
            .ok_or(ConnectError::Profile(Error::Missing))?
            .peer
            .source
            .ip();
        self.peers
            .get(&peer)
            .unwrap_or(&self.default)
            .finish(stream)
    }
}

/// Build a UDP endpoint. As a connector service this binds a fresh socket for QUIC.
/// QUIC owns packet sizes, pacing, live ECN validation and connection identifiers.
/// ECT(0) permits marking until QUIC disables it. Use a resolved target of
/// the local address family and port zero for concurrent attempts.
#[derive(Clone, Debug)]
pub struct UdpConnector {
    stack: UdpStack,
    local: SocketAddr,
    mtu: u16,
    options_supported: bool,
    mode: Mode,
}

impl Service<ConnectRequest> for UdpConnector {
    type Output = EstablishedClientConnection<Socket, ConnectRequest>;

    type Error = ConnectionError;
    async fn serve(&self, input: ConnectRequest) -> Result<Self::Output, ConnectionError> {
        if !input
            .connector_target()
            .and_then(|t| t.ip_addr())
            .is_some_and(|ip| ip.is_ipv4() == self.local.is_ipv4())
        {
            return Err(ConnectError::Profile(Error::Conflict).into());
        }
        let (conn, applied) = self.bind_quic(input.extensions(), Sender::Client)?;
        input.extensions().insert(Verified(Some(applied)));
        Ok(EstablishedClientConnection { input, conn })
    }
}

impl UdpConnector {
    /// Build a strict replay endpoint with UDP options disabled.
    /// Supply the route MTU independently of the stack's packet buffer capacity.
    pub fn new(stack: UdpStack, local: SocketAddr, mtu: u16) -> Self {
        Self {
            stack,
            local,
            mtu,
            options_supported: false,
            mode: Mode::default(),
        }
    }

    generate_set_and_with! {
        /// Choose how to handle an unavailable profile setting.
        pub fn mode(mut self, mode: Mode) -> Self {
            self.mode = mode;
            self
        }
    }

    generate_set_and_with! {
        /// Enable UDP options only on paths known to support them.
        pub fn options_supported(mut self, supported: bool) -> Self {
            self.options_supported = supported;
            self
        }
    }

    fn path(&self) -> Path {
        Path {
            family: IpFamily::of(self.local.ip()),
            mtu: self.mtu,
            endpoint: self.stack.packet_capabilities(),
        }
    }

    /// Bind one profile per QUIC endpoint. Use distinct sockets for
    /// different server policies, including when serving concurrent peers.
    pub fn bind_quic(
        &self,
        ext: &Extensions,
        sender: Sender,
    ) -> Result<(Socket, Applied), ConnectError> {
        let choice = selection(ext, sender)?;
        let mut policy = *choice.udp().map_err(ConnectError::Profile)?;
        let mut changes = Vec::new();
        let adjust = |d| ConnectError::Profile(Error::Policy(d));

        // RFC 9000 §14 requires DF when available. This stack controls
        // the IPv4 header even when the underlying link would allow fragments.
        if let Header::V4 { dont_fragment, .. } = &mut policy.ip.header
            && !*dont_fragment
        {
            self.mode
                .adjust(&mut changes, "udp", "df", Reason::Unsupported)
                .map_err(adjust)?;
            *dont_fragment = true;
        }

        if !matches!(
            policy.ip.traffic_class.ecn(),
            EcnCodepoint::NotEct | EcnCodepoint::Ect0
        ) {
            self.mode
                .adjust(&mut changes, "udp", "ecn", Reason::Unsupported)
                .map_err(adjust)?;
            policy.ip.traffic_class = policy.ip.traffic_class.with_ecn(EcnCodepoint::NotEct);
        }
        let prepared = policy
            .prepare(self.path(), self.options_supported, self.mode)
            .map_err(adjust)?;
        changes.extend_from_slice(prepared.adjustments());
        let conn = prepared
            .bind_transport(&self.stack, self.local)
            .map_err(ConnectError::Io)?;
        let caps = conn.capabilities();
        let limit = if self.local.is_ipv4() {
            caps.max_payload_ipv4
        } else {
            caps.max_payload_ipv6
        };
        if limit < 1200
            || (self.local.is_ipv6()
                && prepared
                    .socket_options()
                    .send
                    .max_packet_size
                    .is_some_and(|mtu| mtu < 1280))
        {
            return Err(adjust(Difference::new("udp", "mtu", Reason::PathMtu)));
        }
        let applied = Applied::on_socket(&conn, choice, &changes);
        Ok((conn, applied))
    }

    /// Bind the selected UDP socket. Generic senders apply IP generators and
    /// UDP options, with ECN supplied by the datagram transport. Use
    /// [PreparedUdp::send] for the captured ECN default and per-message reports.
    pub fn bind(
        &self,
        ext: &Extensions,
        sender: Sender,
    ) -> Result<(Socket, PreparedUdp, Applied), ConnectError> {
        let choice = selection(ext, sender)?;
        let prepared = choice
            .udp()
            .map_err(ConnectError::Profile)?
            .prepare(self.path(), self.options_supported, self.mode)
            .map_err(|diff| ConnectError::Profile(Error::Policy(diff)))?;
        let socket = prepared
            .bind_transport(&self.stack, self.local)
            .map_err(ConnectError::Io)?;
        let applied = Applied::on_socket(&socket, choice, prepared.adjustments());
        Ok((socket, prepared, applied))
    }
}
