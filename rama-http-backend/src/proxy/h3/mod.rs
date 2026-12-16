//! HTTP/3 MITM relay over an established ingress/egress QUIC connection pair.

use std::{convert::Infallible, pin::pin, sync::Arc, time::Duration};

use rama_core::{
    Layer, Service,
    error::{BoxError, BoxErrorExt as _},
    extensions::{Extension, ExtensionsRef as _, Ingress},
    futures::{FutureExt as _, StreamExt as _, stream::FuturesUnordered},
    graceful::{Cause, Scope, WeakScope, attach_scope},
    io::{Bridge, BridgeIo, QuicIo},
    layer::ArcLayer,
    matcher::Matcher,
    service::service_fn,
    telemetry::tracing,
};
use rama_http::{
    Body, Request, Response,
    datagram::HttpDatagramRelay,
    header::trailer::ForbiddenTrailers,
    io::upgrade::Upgraded,
    layer::{
        remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer},
        upgrade::mitm::UpgradeDispatch,
        validate_request::{BoundAuthority, ValidateRequest as _, ValidateRequestHeaderLayer},
    },
    proto::ext::{HttpDatagrams, Protocol},
};
use rama_http_core::{
    h3::{
        Error, PriorityHandle, client,
        connection::Config,
        qpack::ErrorScope,
        server,
        transport::{self, EarlyData},
    },
    service::RamaHttpService,
};
use rama_http_types::proto::{
    HeaderValueWhitespacePolicy,
    h3::{Code, SettingId, Settings, observation::ObservationLimits},
};
use rama_net::{address::HostWithPort, client::ConnectorTarget, proxy::IoForwardService};
use rama_quic_proto::{Side, VarInt};
use rama_tls::client::TlsServerAuthentication;
use rama_utils::{guard::DropGuard, time::deadline_after};
use tokio::time::Instant;

use super::{
    mitm::{
        DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT, DefaultErrorResponse, ErrorResponse,
        RelayErrorContext, RelayErrorReason,
    },
    upgrade::UpgradeFallback,
};
use crate::{
    client::{ResponseLimits, SendAttempts},
    h3::{clean_close, completed, drain, drained_within},
};

/// Default middleware used by [`Http3MitmRelay`].
pub type DefaultMiddleware = ArcLayer;

mod egress;
pub use egress::Http3EgressService;
use egress::forward_priority;

#[derive(Debug, Clone, Copy, Extension)]
#[extension(tags(http))]
struct Rejected;

/// A relay forwards what origins accept, so the field-section size is its real bound.
const RELAY_MAX_FIELD_LINES: usize = 2048;

/// Relays HTTP/3 between a server connection (ingress) and a client connection (egress) that
/// were established and authenticated before: the HTTP/3 counterpart of
/// [`HttpMitmRelay`](super::mitm::HttpMitmRelay).
///
/// Requests pass through the same HTTP middleware model: hop-by-hop fields are consumed at the
/// boundary and [`Self::with_bound_authority`] checks every request before and after the
/// middleware. Each hop keeps its own QPACK state; egress SETTINGS arrive before
/// the ingress side advertises its own, so Extended CONNECT is offered only when the origin
/// supports it, and ingress field sections are bounded by the origin's limit. Priorities follow
/// each request upstream, CONNECT and Extended CONNECT tunnels are bridged until both
/// directions finish, and middleware selects Capsule/HTTP Datagram semantics with
/// [`HttpDatagrams`]. GOAWAY from either side drains the relay.
///
/// Each hop advertises the other peer's initial SETTINGS in their original order, limited to
/// what this relay implements plus GREASE: values are lowered to the local hop's budgets, an
/// origin's Extended CONNECT grant is dropped unless ingress offers it, and HTTP Datagram
/// grants unless both hops carry datagrams; a client's ENABLE_CONNECT_PROTOCOL grants nothing
/// and is kept. Other settings are dropped and traced. SETTINGS missing the readiness deadline
/// leave the other hop on its own. An explicit [`Config::settings_profile`] on a hop is used
/// as configured instead.
///
/// Field values with outer SP or HTAB are relayed as received in both directions
/// ([`HeaderValueWhitespacePolicy::PRESERVE`]), as origins send them and browsers accept them;
/// see [`Self::with_header_value_whitespace`] for the strict opt-out. A [`HeaderValueWhitespacePolicy`]
/// on the egress connection takes precedence for that hop, and a configuration set with
/// [`Self::with_ingress_config`] or [`Self::with_egress_config`] keeps its own.
///
/// Early requests and server push are disabled on both hops. A relay that
/// fails, or whose serve future is dropped (even before it is first polled), closes both
/// connections with `H3_INTERNAL_ERROR`.
#[derive(Debug, Clone)]
pub struct Http3MitmRelay<M = DefaultMiddleware, P = bool, D = HttpDatagramRelay> {
    middleware: M,
    error_response: ErrorResponse,
    datagram_relay: D,
    upgrade_fallback: UpgradeFallback,
    authority: Option<AuthorityBinding<P>>,
    scope: WeakScope,
    ingress: Config,
    egress: Config,
    settings_timeout: Duration,
    forbidden_trailers: ForbiddenTrailers,
}

#[derive(Debug, Clone)]
enum AuthorityBinding<P> {
    Explicit(BoundAuthority<P>),
    Egress {
        policy: P,
        allow_proxy_connect: bool,
    },
}

impl<P: Clone> AuthorityBinding<P> {
    fn resolve(
        &self,
        extensions: &rama_core::extensions::Extensions,
    ) -> Result<BoundAuthority<P>, BoxError> {
        match self {
            Self::Explicit(authority) => Ok(authority.clone()),
            Self::Egress {
                policy,
                allow_proxy_connect,
            } => {
                let name = extensions
                    .self_get_ref::<TlsServerAuthentication>()
                    .and_then(|authentication| authentication.0.as_ref())
                    .ok_or_else(|| {
                        BoxError::from_static_str(
                            "HTTP/3 relay egress has no authenticated server identity",
                        )
                    })?;
                let port = extensions
                    .self_get_ref::<ConnectorTarget>()
                    .map(|target| target.port())
                    .filter(|&port| port != 0)
                    .ok_or_else(|| {
                        BoxError::from_static_str("HTTP/3 relay egress has no logical target port")
                    })?;
                // The QUIC handshake publishes a clone of the verified name.
                // Keep its shared domain storage when converting it to a host.
                let authority = HostWithPort::new(name.clone().into(), port);
                let binding = BoundAuthority::https(authority, policy.clone());
                Ok(if *allow_proxy_connect {
                    binding.with_proxy_connect()
                } else {
                    binding
                })
            }
        }
    }
}

impl Http3MitmRelay {
    /// Create a relay with default per-hop configurations; ingress offers Extended CONNECT
    /// whenever the origin does. Both hops accept more field lines per section than a
    /// standalone endpoint, so the relay does not refuse messages its peers accept.
    #[must_use]
    pub fn new(scope: impl Into<WeakScope>) -> Self {
        let scope = scope.into();
        let mut ingress = Config {
            extended_connect: true,
            header_value_whitespace: HeaderValueWhitespacePolicy::PRESERVE,
            ..Default::default()
        };
        ingress.decoder.max_field_lines = RELAY_MAX_FIELD_LINES;
        let mut egress = Config {
            header_value_whitespace: HeaderValueWhitespacePolicy::PRESERVE,
            ..Default::default()
        };
        egress.decoder.max_field_lines = RELAY_MAX_FIELD_LINES;
        Self {
            middleware: ArcLayer::new(),
            error_response: ErrorResponse::default(),
            datagram_relay: HttpDatagramRelay::default(),
            upgrade_fallback: UpgradeFallback::new(IoForwardService::new(scope.clone())),
            authority: None,
            scope,
            ingress,
            egress,
            settings_timeout: DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT,
            forbidden_trailers: ForbiddenTrailers::AllowAll,
        }
    }
}

impl<M, P, D> Http3MitmRelay<M, P, D> {
    /// Set the byte relay for accepted upgrades that middleware has not claimed.
    ///
    /// The fallback runs after the handshake response is sent. By default it
    /// forwards bytes in both directions. An explicit upgrade middleware match
    /// takes precedence.
    ///
    /// Accepted, unclaimed HTTP Datagram tunnels use [`Self::with_datagram_fallback`].
    #[must_use]
    pub fn with_upgrade_fallback<F>(mut self, fallback: F) -> Self
    where
        F: Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>>,
    {
        self.upgrade_fallback = UpgradeFallback::new(fallback);
        self
    }

    /// Set the fallback for accepted HTTP Datagram tunnels with no upgrade handler.
    ///
    /// HTTP middleware opts in by marking the outgoing request and putting
    /// [`HttpDatagrams`] on the final acceptance response itself. A response
    /// marker inherited from the request does not select this fallback.
    /// A handler selected by upgrade middleware takes precedence. Tunnels
    /// without a response marker use [`Self::with_upgrade_fallback`] when unclaimed.
    ///
    /// The fallback owns the upgraded bridge and any explicitly transferred
    /// metadata. It can use [`rama_http::datagram::HttpDatagramSession`] to handle
    /// individual datagrams. One fallback can, for example, meter all marked,
    /// unclaimed CONNECT-UDP and CONNECT-IP tunnels. Reject a tunnel with HTTP
    /// middleware before acceptance. See the [datagram fallback policy in the Rama
    /// book](https://ramaproxy.org/book/proxies/mitm.html#http3-datagram-fallback).
    ///
    /// The default relay has a two-minute idle timeout and five-second half-close
    /// timeout. It drains accepted tunnels on graceful shutdown.
    #[must_use]
    pub fn with_datagram_fallback<N>(self, datagram_relay: N) -> Http3MitmRelay<M, P, N> {
        Http3MitmRelay {
            middleware: self.middleware,
            error_response: self.error_response,
            datagram_relay,
            upgrade_fallback: self.upgrade_fallback,
            authority: self.authority,
            scope: self.scope,
            ingress: self.ingress,
            egress: self.egress,
            settings_timeout: self.settings_timeout,
            forbidden_trailers: self.forbidden_trailers,
        }
    }

    /// Compatibility alias for [`Self::with_datagram_fallback`].
    #[must_use]
    pub fn with_datagram_relay<N>(self, datagram_relay: N) -> Http3MitmRelay<M, P, N> {
        self.with_datagram_fallback(datagram_relay)
    }

    /// Bind the relayed connection to its trusted logical origin and policy.
    ///
    /// Mismatches return 421 without opening an upstream request stream. When
    /// the authenticated peer is a forward proxy, [`BoundAuthority::with_proxy_connect`]
    /// admits ordinary CONNECT for a separate tunnel destination over that peer.
    #[inline(always)]
    pub fn with_bound_authority<Q>(self, authority: BoundAuthority<Q>) -> Http3MitmRelay<M, Q, D> {
        self.with_authority_binding(AuthorityBinding::Explicit(authority))
    }

    /// Bind HTTPS requests to the authenticated egress identity and logical target port.
    ///
    /// The relay closes both legs if the egress connection lacks either fact.
    /// Enable `allow_proxy_connect` when the authenticated peer is a forward proxy
    /// that can admit ordinary CONNECT to a separate destination. This replaces
    /// any authority binding previously configured on this relay.
    #[must_use]
    #[inline(always)]
    pub fn with_egress_bound_authority<Q>(
        self,
        policy: Q,
        allow_proxy_connect: bool,
    ) -> Http3MitmRelay<M, Q, D> {
        self.with_authority_binding(AuthorityBinding::Egress {
            policy,
            allow_proxy_connect,
        })
    }

    #[inline(always)]
    fn with_authority_binding<Q>(self, authority: AuthorityBinding<Q>) -> Http3MitmRelay<M, Q, D> {
        Http3MitmRelay {
            middleware: self.middleware,
            error_response: self.error_response,
            datagram_relay: self.datagram_relay,
            upgrade_fallback: self.upgrade_fallback,
            authority: Some(authority),
            scope: self.scope,
            ingress: self.ingress,
            egress: self.egress,
            settings_timeout: self.settings_timeout,
            forbidden_trailers: self.forbidden_trailers,
        }
    }

    /// Customize the status, headers and body of a relay error using the ingress request and
    /// failure reason, as [`HttpMitmRelay::with_error_response`](super::mitm::HttpMitmRelay::with_error_response)
    /// does. The default response is a dated 502 Bad Gateway. A request the origin provably
    /// never processed is still reset with `H3_REQUEST_REJECTED`, so clients may retry it.
    #[must_use]
    pub fn with_error_response(
        mut self,
        f: impl Fn(RelayErrorContext<'_>) -> Response + Send + Sync + 'static,
    ) -> Self {
        self.error_response.set_handler(f);
        self
    }

    /// Set the HTTP middleware between the ingress server and the egress client.
    pub fn with_http_middleware<N>(self, middleware: N) -> Http3MitmRelay<N, P, D> {
        Http3MitmRelay {
            middleware,
            error_response: self.error_response,
            datagram_relay: self.datagram_relay,
            upgrade_fallback: self.upgrade_fallback,
            authority: self.authority,
            scope: self.scope,
            ingress: self.ingress,
            egress: self.egress,
            settings_timeout: self.settings_timeout,
            forbidden_trailers: self.forbidden_trailers,
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// HTTP/3 settings of the ingress (server) side.
        pub fn ingress_config(mut self, config: Config) -> Self {
            self.ingress = config;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Bounded wire observation of the ingress connection and its requests, such as an
        /// inspector exports as an HTTP/3 profile. Disabled by default.
        pub fn ingress_observation(mut self, limits: Option<ObservationLimits>) -> Self {
            self.ingress.observation = limits.map(Box::new);
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// HTTP/3 settings of the egress (client) side.
        pub fn egress_config(mut self, config: Config) -> Self {
            self.egress = config;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// How both hops handle outer SP and HTAB of field values. Defaults to
        /// [`HeaderValueWhitespacePolicy::PRESERVE`], so values are relayed as received;
        /// [`HeaderValueWhitespacePolicy::STRICT`] rejects and trims them as RFC 9114 §4.2
        /// requires. A [`HeaderValueWhitespacePolicy`] on the egress connection takes precedence there.
        pub fn header_value_whitespace(mut self, policy: HeaderValueWhitespacePolicy) -> Self {
            self.ingress.header_value_whitespace = policy;
            self.egress.header_value_whitespace = policy;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// How long both QUIC handshakes, optional client SETTINGS readiness and
        /// the origin's SETTINGS may take, counted from the
        /// moment `serve` is called. Defaults to [`DEFAULT_EAGER_PEER_SETTINGS_TIMEOUT`].
        pub fn settings_timeout(mut self, timeout: Duration) -> Self {
            self.settings_timeout = timeout;
            self
        }
    }

    rama_utils::macros::generate_set_and_with! {
        /// Which trailer fields are forwarded although their definitions forbid them in
        /// trailers. Defaults to [`ForbiddenTrailers::AllowAll`].
        pub fn forbidden_trailers(mut self, forbidden_trailers: ForbiddenTrailers) -> Self {
            self.forbidden_trailers = forbidden_trailers;
            self
        }
    }
}

impl<I, E, M, P, D> Service<Bridge<QuicIo<I>, QuicIo<E>>> for Http3MitmRelay<M, P, D>
where
    I: transport::Connection,
    E: transport::ReserveBiStreams,
    (
        RemoveRequestHeaderLayer,
        M,
        RemoveResponseHeaderLayer,
        ValidateRequestHeaderLayer<Option<BoundAuthority<P>>>,
    ): Layer<
            Http3EgressService<E>,
            Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
        > + Clone,
    M: Send + Sync + 'static + Clone,
    P: Matcher<Request> + Clone,
    D: Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>> + Clone,
{
    type Output = ();
    type Error = BoxError;

    fn serve(
        &self,
        Bridge { ingress, egress }: Bridge<QuicIo<I>, QuicIo<E>>,
    ) -> impl Future<Output = Result<(), BoxError>> + Send + '_ {
        let ingress = ingress.into_inner();
        let egress = egress.into_inner();
        // Guards and the deadline are taken now, so a future dropped or first polled late
        // still closes both hops and cannot renew the readiness budget.
        let settings_deadline = deadline_after(Instant::now(), self.settings_timeout);
        let close_ingress = ingress.clone();
        let close_egress = egress.clone();
        let mut guard = DropGuard::new(move || {
            close_ended(&close_ingress);
            close_ended(&close_egress);
        });
        async move {
            let result = self
                .run(ingress.clone(), egress.clone(), settings_deadline)
                .await;
            if result.is_ok() {
                guard.disarm();
                let code = VarInt::from_u32(Code::H3_NO_ERROR.value() as u32);
                ingress.close(code, b"relay drained");
                egress.close(code, b"relay drained");
            }
            result
        }
    }
}

impl<M, P, D> Http3MitmRelay<M, P, D>
where
    M: Send + Sync + 'static + Clone,
    P: Matcher<Request> + Clone,
    D: Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>> + Clone,
{
    async fn run<I, E>(
        &self,
        ingress: I,
        egress: E,
        settings_deadline: Instant,
    ) -> Result<(), BoxError>
    where
        I: transport::Connection,
        E: transport::ReserveBiStreams,
        (
            RemoveRequestHeaderLayer,
            M,
            RemoveResponseHeaderLayer,
            ValidateRequestHeaderLayer<Option<BoundAuthority<P>>>,
        ): Layer<
                Http3EgressService<E>,
                Service: Service<Request, Output = Response, Error: Into<BoxError>> + Clone,
            > + Clone,
    {
        if ingress.side() != Side::Server || egress.side() != Side::Client {
            return Err(BoxError::from_static_str(
                "HTTP/3 relay requires server ingress and client egress",
            ));
        }
        tokio::time::timeout_at(settings_deadline, async {
            tokio::try_join!(ingress.handshake_confirmed(), egress.handshake_confirmed())
        })
        .await??;
        let authority = self
            .authority
            .as_ref()
            .map(|binding| binding.resolve(egress.extensions()))
            .transpose()?;
        let mut ingress_config = self.ingress.clone();
        let mut egress_config = self.egress.clone();
        // Both handshakes are confirmed and the ingress server holds requests until then.
        if ingress.early_data() != EarlyData::Unavailable
            || egress.early_data() != EarlyData::Unavailable
        {
            tracing::debug!("HTTP/3 relay ignores early data keys after handshake confirmation");
        }
        if egress_config.early_requests {
            tracing::debug!("HTTP/3 relay disables egress early requests");
            egress_config.early_requests = false;
        }
        // As for a byte-stream egress: a limit stamped on the transport wins over the config.
        ResponseLimits::UNSET
            .resolve(None, egress.extensions())
            .apply_h3(&mut egress_config);
        // QPACK state stays independent per hop; push is not relayed.
        if ingress_config.max_pushes != 0 || egress_config.max_pushes != 0 {
            tracing::debug!("HTTP/3 relay disables server push on both hops");
            ingress_config.max_pushes = 0;
            egress_config.max_pushes = 0;
        }
        // Kept alive past the deadline: dropping it would close ingress.
        let receive_config = ingress_config.clone();
        let mut receiving = Box::pin(server::receive_settings(ingress.clone(), &receive_config));
        let received = tokio::time::timeout_at(settings_deadline, &mut receiving)
            .await
            .ok()
            .transpose()?;
        let ingress_datagrams = ingress_config.datagrams.is_some()
            && ingress.datagram_receive_enabled()
            && ingress.max_datagram_size().is_some();
        let egress_datagrams = egress_config.datagrams.is_some()
            && egress.datagram_receive_enabled()
            && egress.max_datagram_size().is_some();
        match (&received, &egress_config.settings_profile) {
            (_, Some(_)) => {}
            (None, None) => {
                tracing::debug!("HTTP/3 relay: client SETTINGS late; egress uses its own");
                if !ingress_datagrams {
                    egress_config.datagrams = None;
                }
            }
            (Some(received), None) => {
                // Reserved client values are inert and kept; a client's Extended CONNECT
                // value grants nothing (RFC 9220 §3).
                let settings = fit_settings(
                    "client",
                    received.peer_settings(),
                    &egress_config,
                    |id| relay_setting_supported(id) || id.is_reserved(),
                    true,
                    // Origin datagrams are only useful when ingress can carry them on.
                    egress_datagrams && ingress_datagrams,
                );
                egress_config = egress_config.try_with_client_settings(Arc::new(settings))?;
            }
        }
        let ingress_extensions = ingress.extensions().clone();
        let egress_extensions = egress.extensions().clone();
        let close_egress = egress.clone();
        let (sender, driver) =
            client::handshake::<Body, _>(egress, egress_config, self.scope.clone())?;
        // Holding a sender keeps the client's clean release from closing egress before this does.
        let held = sender.clone();
        let mut egress_guard = DropGuard::new(move || {
            close_ended(&close_egress);
            drop(held);
        });
        // Refused, the dropped driver closes egress.
        let scope = match self.scope.try_hold() {
            Ok(scope) => scope,
            Err(refused) => {
                return Err(refused.into());
            }
        };
        scope.into_spawn_task(async move {
            let _driver_result = driver.run().await;
        });
        let (received, peer) = {
            let mut origin_settings = pin!(sender.peer_settings());
            let peer = tokio::time::timeout_at(settings_deadline, &mut origin_settings)
                .await
                .ok()
                .transpose()?;
            if let Some(received) = received {
                (received, peer)
            } else {
                // Ingress state needs the client's SETTINGS; its QUIC idle timeout
                // bounds this wait.
                let received = tokio::select! {
                    received = &mut receiving => received?,
                    () = self.scope.cancelled() => {
                        egress_guard.disarm();
                        return Ok(());
                    }
                };
                // The origin may answer while the client is still late.
                let peer = match peer {
                    Some(peer) => Some(peer),
                    None => origin_settings.now_or_never().transpose()?,
                };
                (received, peer)
            }
        };
        // Unknown peer SETTINGS are ignored (RFC 9114 §7.2.4) and never advertised downstream.
        if let Some(peer) = &peer
            && ingress_config.settings_profile.is_none()
        {
            // GREASE is inert and kept, as in the client direction.
            let settings = fit_settings(
                "origin",
                peer,
                &ingress_config,
                |id| relay_setting_supported(id) || id.is_reserved(),
                ingress_config.extended_connect,
                egress_datagrams && ingress_datagrams,
            );
            ingress_config = ingress_config.try_with_server_settings(Arc::new(settings))?;
        } else if let Some(peer) = &peer {
            // Bound ingress input without copying the origin's QPACK state.
            if let Some(limit) = peer.max_field_section_size() {
                ingress_config.decoder.max_field_section_size = ingress_config
                    .decoder
                    .max_field_section_size
                    .min(usize::try_from(limit).unwrap_or(usize::MAX));
            }
            // Plain CONNECT does not depend on this SETTINGS value.
            ingress_config.extended_connect &= peer.enable_connect_protocol();
        } else if ingress_config.settings_profile.is_none() {
            // Without the origin's grants ingress cannot promise them.
            tracing::debug!("HTTP/3 relay: origin SETTINGS late; ingress uses its own");
            ingress_config.extended_connect = false;
            ingress_config.datagrams = None;
        }
        let upstream_draining = sender.closed_or_draining();
        let upstream_draining = pin!(upstream_draining);
        let client = (
            RemoveRequestHeaderLayer::hop_by_hop(),
            self.middleware.clone(),
            RemoveResponseHeaderLayer::hop_by_hop(),
            ValidateRequestHeaderLayer::custom(
                authority.clone().map(BoundAuthority::for_forwarding),
            ),
        )
            .layer(Http3EgressService::new(sender, egress_extensions));
        let trailers = self.forbidden_trailers.clone();
        let error_response = self.error_response.clone();
        let service = RamaHttpService::new(service_fn(move |request: Request| {
            let client = client.clone();
            let authority = authority.clone();
            let trailers = trailers.clone();
            let error_response = error_response.clone();
            async move {
                let request = match authority.validate(request).await {
                    Ok(request) => request,
                    Err(response) => return Ok::<_, Infallible>(response),
                };
                request.extensions().insert(trailers);
                let attempts = request
                    .extensions()
                    .insert_arc(Arc::new(SendAttempts::default()));
                let method = request.method().clone();
                let uri = request.uri().clone();
                let version = request.version();
                let result = client.serve(request).await;
                let response = if attempts.none_processed() {
                    let response: Response = DefaultErrorResponse::new().into();
                    response.extensions().insert(Rejected);
                    response
                } else {
                    match result {
                        Ok(response) => response,
                        Err(error) => {
                            let error: BoxError = error.into();
                            tracing::debug!(%error, "HTTP/3 relay egress request failed");
                            error_response.response(RelayErrorContext {
                                version,
                                method: &method,
                                uri: &uri,
                                reason: RelayErrorReason::RequestFailed,
                            })
                        }
                    }
                };
                Ok(response)
            }
        }));

        // Egress SETTINGS are known before the ingress driver can emit any.
        let close_ingress = ingress.clone();
        let close_timeout = ingress_config.close_drain_timeout;
        let goaway_timeout = ingress_config.goaway_drain_timeout;
        let (mut connection, driver) = received.into_connection(ingress_config)?;
        let mut driver = pin!(driver.run());
        // Declared after the server state, so it closes ingress before that state's clean stop.
        let mut ingress_guard = DropGuard::new(move || close_ended(&close_ingress));
        let mut upstream_draining = upstream_draining;
        let mut cancelled = pin!(self.scope.cancelled());
        let mut hard_shutdown = pin!(self.scope.aborted());
        let forwarding = self.upgrade_fallback.clone();
        let mut requests = FuturesUnordered::new();
        let mut notice = pin!(server::ShutdownNotice::new());
        // The exchange borrows the HTTP/3 state, so the guards see its outcome while it lives.
        let result = async {
            loop {
                tokio::select! {
                    result = &mut driver => return drain(std::future::ready(result), &mut requests, close_timeout, &self.scope).await,
                    _ = &mut hard_shutdown => return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "HTTP/3 relay aborted").into()),
                    _ = &mut cancelled, if !notice.is_announced() => notice.as_mut().announce(&mut connection)?,
                    _ = &mut upstream_draining, if !notice.is_announced() => notice.as_mut().announce(&mut connection)?,
                    () = notice.as_mut().elapsed() => notice.as_mut().shutdown(&mut connection)?,
                    accepted = connection.accept(), if notice.admits() => {
                        let stream = match accepted {
                            Ok(stream) => stream,
                            Err(error) if clean_close(error) => return drain(driver, &mut requests, close_timeout, &self.scope).await,
                            Err(error) => return completed(Err(error)),
                        };
                        let service = service.clone();
                        let extensions = ingress_extensions.clone();
                        let forwarding = forwarding.clone();
                        let datagram_relay = self.datagram_relay.clone();
                        requests.push(async move {
                            let (request, response) = stream.resolve().await?;
                            request.extensions().insert(Ingress(extensions));
                            let mut priority = response.peer_priority();
                            request.extensions().insert(priority.clone());
                            let upgrade = UpgradeDispatch::begin(&request);
                            let extended_connect = upgrade.is_some()
                                && request.extensions().self_contains::<Protocol>();
                            let upgrade_scope = upgrade.as_ref().map(|_| Scope::new());
                            let _abort_upgrade = upgrade_scope.as_ref().map(|scope| {
                                attach_scope(request.extensions(), scope);
                                let weak = scope.clone_weak();
                                DropGuard::new(move || weak.abort(Cause::Reason("HTTP/3 request ended")))
                            });
                            let mut output = match service.serve(request).await {
                                Ok(output) => output,
                                Err(never) => match never {},
                            };
                            if output.extensions().contains::<Rejected>() {
                                return response.reset(Code::H3_REQUEST_REJECTED);
                            }
                            let upstream_priority = output.extensions().get_arc::<PriorityHandle>();
                            let exchange = async move {
                                let fallback = upgrade.and_then(|upgrade| upgrade.finish(&mut output));
                                let datagrams = fallback.is_some() && extended_connect
                                    && output.extensions().self_contains::<HttpDatagrams>();
                                response.send_response(output).await?;
                                if let Some(fallback) = fallback {
                                    let bridge = fallback.await.map_err(|error| {
                                        tracing::debug!(%error, "HTTP/3 relay tunnel upgrade failed");
                                        Error::stream(Code::H3_CONNECT_ERROR, "relay upgrade failed")
                                    })?;
                                    if datagrams {
                                        datagram_relay.serve(bridge)
                                            .await.map_err(|error| {
                                                let error: BoxError = error.into();
                                                tracing::debug!(%error, "HTTP/3 relay datagram tunnel failed");
                                                Error::stream(Code::H3_CONNECT_ERROR, "relay datagram tunnel failed")
                                            })?;
                                    } else {
                                        forwarding.0.serve(bridge).await.map_err(|error| {
                                            tracing::debug!(%error, "HTTP/3 relay tunnel forwarding failed");
                                            Error::stream(Code::H3_CONNECT_ERROR, "relay tunnel failed")
                                        })?;
                                    }
                                }
                                if let Some(scope) = upgrade_scope {
                                    // Selected middleware shares this request's lifetime,
                                    // including priority forwarding and GOAWAY draining.
                                    let drained = scope.drained();
                                    drop(scope);
                                    drained.await;
                                }
                                Ok(())
                            };
                            let mut sending = pin!(exchange);
                            match upstream_priority {
                                Some(handle) => tokio::select! {
                                    result = &mut sending => result,
                                    () = forward_priority(&mut priority, &handle) => sending.await,
                                },
                                None => sending.await,
                            }
                        });
                    }
                    result = requests.next(), if !requests.is_empty() => {
                        if let Some(Err(error)) = result {
                            if clean_close(error) {
                                return drain(driver, &mut requests, close_timeout, &self.scope).await;
                            }
                            if error.scope() == ErrorScope::Connection {
                                return completed(Err(error));
                            }
                            tracing::debug!(%error, "HTTP/3 relay request stream failed");
                        }
                    }
                }
                if !notice.admits() && requests.is_empty() {
                    return tokio::select! {
                        _ = &mut hard_shutdown => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "HTTP/3 relay aborted").into()),
                        result = &mut driver => drain(std::future::ready(result), &mut requests, close_timeout, &self.scope).await,
                        result = drained_within(connection.drained(), goaway_timeout) => match result {
                            Err(error) if clean_close(error) => drain(driver, &mut requests, close_timeout, &self.scope).await,
                            result => completed(result),
                        },
                    };
                }
            }
        }
        .await;
        if result.is_ok() {
            ingress_guard.disarm();
            egress_guard.disarm();
        }
        result
    }
}

/// Resolves once graceful shutdown starts; never without a guard.
/// Close a hop the relay did not drain.
fn close_ended(connection: &impl transport::Connection) {
    let code = VarInt::from_u32(Code::H3_INTERNAL_ERROR.value() as u32);
    connection.close(code, b"relay ended");
}

/// Keep `peer`'s supported SETTINGS in order within the hop's `local` budgets.
///
/// Larger values are lowered and unavailable capability grants dropped; every
/// change is traced, as the other peer never learns about it.
fn fit_settings(
    peer_name: &'static str,
    peer: &Settings,
    local: &Config,
    supported: impl Fn(SettingId) -> bool,
    extended_connect: bool,
    datagrams: bool,
) -> Settings {
    let mut fitted = Settings::new();
    for setting in peer.entries() {
        let ceiling = match setting.id {
            SettingId::QPACK_MAX_TABLE_CAPACITY => Some(local.decoder.max_table_capacity),
            SettingId::QPACK_BLOCKED_STREAMS => Some(local.decoder.max_blocked_streams),
            SettingId::MAX_FIELD_SECTION_SIZE => Some(local.decoder.max_field_section_size as u64),
            SettingId::ENABLE_CONNECT_PROTOCOL => (!extended_connect).then_some(0),
            SettingId::H3_DATAGRAM => (!datagrams).then_some(0),
            _ => None,
        };
        let value = ceiling.map_or(setting.value, |ceiling| setting.value.min(ceiling));
        let is_grant = matches!(
            setting.id,
            SettingId::ENABLE_CONNECT_PROTOCOL | SettingId::H3_DATAGRAM
        );
        if !supported(setting.id) || (is_grant && value != setting.value) {
            tracing::debug!(
                peer = peer_name,
                id = ?setting.id,
                value = setting.value,
                "HTTP/3 relay drops unsupported SETTINGS entry"
            );
            continue;
        }
        if value != setting.value {
            tracing::debug!(
                peer = peer_name,
                id = ?setting.id,
                value = setting.value,
                local = value,
                "HTTP/3 relay lowers SETTINGS value to the local budget"
            );
        }
        // Decoded peer entries are unique and valid; lowering keeps them so.
        if let Err(error) = fitted.set(setting.id, value) {
            tracing::debug!(peer = peer_name, %error, "HTTP/3 relay drops SETTINGS entry");
        }
    }
    fitted
}

// Known semantics implemented by this relay; reserved client values remain inert.
fn relay_setting_supported(id: SettingId) -> bool {
    matches!(
        id,
        SettingId::QPACK_MAX_TABLE_CAPACITY
            | SettingId::QPACK_BLOCKED_STREAMS
            | SettingId::MAX_FIELD_SECTION_SIZE
            | SettingId::ENABLE_CONNECT_PROTOCOL
            | SettingId::H3_DATAGRAM
    )
}

#[cfg(test)]
mod tests;
