use super::HttpUpgradeMitmRelayExtensions;
use std::fmt;
use std::sync::Arc;

use crate::{
    Body, Request, Response, StreamingBody,
    conn::TargetHttpVersion,
    io::upgrade::{OnUpgrade, Upgraded},
    opentelemetry::version_as_protocol_version,
    service::web::response::IntoResponse,
    utils::request_signals_upgrade,
};
use rama_core::{
    Service, bytes,
    combinators::Either,
    error::{BoxError, ErrorExt as _},
    error_sink::{ErrorSink, TracingErrorSink},
    extensions::ExtensionsRef,
    graceful::{WeakScope, enter_scope_with, scope_context},
    io::{Bridge, BridgeIo},
    matcher::service::{ServiceMatch, ServiceMatcher},
    telemetry::tracing::{self, Instrument as _},
};

#[derive(Clone)]
/// Http middleware that can be used by MITM proxies,
/// such as transparent (L4) proxies to relay a HTTP upgrade-request
/// as-is and pipe the upgraded upgrade request on both ends
/// via the upgrade (bridgeIo) svc.
///
/// Matchers and response middleware select protocol metadata with
/// [`HttpUpgradeMitmRelayExtensions`]. Request selections reach the ingress
/// transport and response selections reach the egress transport, after both
/// upgrades succeed. Each upgraded transport otherwise retains its own
/// connection or HTTP/2 stream state.
///
/// See [`HttpUpgradeMitmRelayExtensions`] for an example of selecting metadata.
///
/// A request that signals an upgrade ([`request_signals_upgrade`]) and carries no
/// [`TargetHttpVersion`] is forwarded on its ingress version, so both directions mirror
/// each other as if the relay were not there; nothing else about the request changes.
pub struct HttpUpgradeMitmRelay<M, S> {
    scope: WeakScope,
    nested_matcher_svc: M,
    inner_svc: S,
    error_sink: Arc<dyn ErrorSink>,
}

impl<M, S> HttpUpgradeMitmRelay<M, S> {
    #[inline(always)]
    #[must_use]
    /// Create a new [`HttpUpgradeMitmRelay`].
    pub fn new(scope: impl Into<WeakScope>, nested_matcher_svc: M, inner_svc: S) -> Self {
        let scope = scope.into();
        Self {
            scope,
            nested_matcher_svc,
            inner_svc,
            error_sink: Arc::new(TracingErrorSink::default()),
        }
    }

    /// Set a custom [`ErrorSink`] used to observe errors from the detached
    /// relay task (relay-service failures and upgrade failures on either side).
    ///
    /// Defaults to [`TracingErrorSink::default`] (traces at DEBUG level).
    #[must_use]
    pub fn with_error_sink(mut self, sink: impl ErrorSink) -> Self {
        self.error_sink = Arc::new(sink);
        self
    }
}

impl<M: fmt::Debug, S: fmt::Debug> fmt::Debug for HttpUpgradeMitmRelay<M, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpUpgradeMitmRelay")
            .field("scope", &self.scope)
            .field("nested_matcher_svc", &self.nested_matcher_svc)
            .field("inner_svc", &self.inner_svc)
            .finish()
    }
}

impl<M, S, ReqBody, ModReqBody, ResBody, ModResBody> Service<Request<ReqBody>>
    for HttpUpgradeMitmRelay<M, S>
where
    M: ServiceMatcher<
            Request<ReqBody>,
            Error: IntoResponse,
            ModifiedInput = Request<ModReqBody>,
            Service: ServiceMatcher<
                Response<ResBody>,
                Error: Into<S::Error>,
                ModifiedInput = Response<ModResBody>,
                Service: Service<BridgeIo<Upgraded, Upgraded>, Error: Into<BoxError>>,
            >,
        >,
    S: Service<Request, Output = Response<ResBody>>,
    ReqBody: StreamingBody<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
    ModReqBody: StreamingBody<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
    ResBody: StreamingBody<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
    ModResBody: StreamingBody<Data = bytes::Bytes, Error: Into<BoxError>> + Send + Sync + 'static,
{
    type Output = Response;
    type Error = S::Error;

    async fn serve(&self, req: Request<ReqBody>) -> Result<Self::Output, Self::Error> {
        let ServiceMatch {
            input: req,
            service: maybe_res_svc_matcher,
        } = match self.nested_matcher_svc.match_service(req).await {
            Ok(sm) => sm,
            Err(err) => return Ok(err.into_response()),
        };

        // The handshake response is forwarded as is, so it must stay on the ingress version.
        if request_signals_upgrade(&req) && !req.extensions().contains::<TargetHttpVersion>() {
            req.extensions().insert(TargetHttpVersion(req.version()));
        }

        if let Some(res_svc_matcher) = maybe_res_svc_matcher {
            tracing::debug!("HttpUpgradeMitmRelay: upgrade MITM relay req match made...");

            // Reserve this message's explicit selection before calling inner
            // HTTP middleware, which may append policy/capture metadata. Never
            // inherit a parent's selection or structural upgrade state.
            let ingress_extensions = req
                .extensions()
                .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
                .clone();
            let response_delivery = req
                .extensions()
                .self_get_ref::<OnUpgrade>()
                .and_then(OnUpgrade::response_delivery)
                .cloned();
            let on_upgrade_ingress = req.extensions().get_ref::<OnUpgrade>().cloned();
            // A request admitted before graceful shutdown can still upgrade.
            let request_scope = (response_delivery.is_some()
                && scope_context(req.extensions()).is_some())
            .then(|| enter_scope_with(req.extensions(), &self.scope).map_err(BoxError::from));

            let relay_upgrade_span = tracing::trace_root_span!(
                "upgrade::mitm_relay::serve",
                otel.kind = "server",
                http.request.method = %req.method().as_str(),
                url.full = %req.request_uri(),
                url.path = %req.uri().path_or_root().as_ref(),
                url.query = %req.uri().query_or_empty().as_ref(),
                url.scheme = %req.uri().scheme_str().unwrap_or_default(),
                network.protocol.name = "http",
                network.protocol.version = version_as_protocol_version(req.version()),
            );

            tracing::trace!(
                "HttpUpgradeMitmRelay: matched req flow: request response from inner svc"
            );

            let res = self.inner_svc.serve(req.map(Body::new)).await?;

            tracing::trace!(
                "HttpUpgradeMitmRelay: matched req flow: received res from inner flow... continue match making"
            );

            let ServiceMatch {
                input: res,
                service: maybe_relay_svc,
            } = res_svc_matcher
                .into_match_service(res)
                .await
                .map_err(Into::into)?;

            if let Some(relay_svc) = maybe_relay_svc {
                // Reserve the shared selection before returning the response:
                // outer middleware can still append capture/inspection state
                // before the server completes the ingress upgrade.
                let egress_extensions = res
                    .extensions()
                    .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
                    .clone();
                let upgraded_pair = if let Some(delivery) = response_delivery {
                    let Some(pair) = res
                        .extensions()
                        .self_get_ref::<OnUpgrade>()
                        .and_then(|egress| delivery.reserve_relay(egress))
                    else {
                        return Ok(res.map(Body::new));
                    };
                    Either::A(pair)
                } else {
                    // The request match alone never claims either stream.
                    let egress = res.extensions().get_ref::<OnUpgrade>();
                    let upgrades = on_upgrade_ingress.as_ref().zip(egress);
                    let pair = upgrades.and_then(|(ingress, egress)| ingress.take_pair(egress));
                    let found_both = upgrades.is_some();
                    Either::B(async move {
                        if !found_both {
                            return Err(BoxError::from("upgrade stream unavailable"));
                        }
                        let Some((ingress, egress)) = pair else {
                            return Ok(None);
                        };
                        tokio::try_join!(
                            crate::io::upgrade::receive_upgrade(ingress),
                            crate::io::upgrade::receive_upgrade(egress)
                        )
                        .map(Some)
                    })
                };
                let error_sink = self.error_sink.clone();
                tracing::trace!("HttpUpgradeMitmRelay: spawn relay svc on its own task");

                match request_scope.unwrap_or_else(|| self.scope.try_hold().map_err(BoxError::from))
                {
                    Ok(scope) => {
                        scope.into_spawn_task(async move {
                            tracing::debug!(
                                "HttpUpgradeMitmRelay: spawned task active"
                            );

                            let (ingress_stream, egress_stream) = match upgraded_pair.await {
                                Ok(Some(streams)) => streams,
                                Ok(None) => return,
                                Err(err) => {
                                    // routed to the sink instead of swallowed: the relay
                                    // task is detached, so this is its only error outlet.
                                    error_sink.sink_error(
                                        err.context("mitm relay: upgrade failed on one or both sides"),
                                    );
                                    return;
                                }
                            };

                            ingress_stream.extensions().extend(&ingress_extensions.0);
                            egress_stream.extensions().extend(&egress_extensions.0);

                            tracing::trace!(
                                "HttpUpgradeMitmRelay: relay task: bidirectional upgrade complete: continue serving via upgrade relay svc"
                            );
                            if let Err(err) = relay_svc.serve(Bridge::io(ingress_stream, egress_stream)).await {
                                error_sink.sink_error(err.context("mitm relay handler failed"));
                            }
                        }.instrument(relay_upgrade_span));
                    }
                    Err(refused) => {
                        self.error_sink
                            .sink_error(refused.context("mitm relay not spawned"));
                    }
                }

                Ok(res.map(Body::new))
            } else {
                tracing::debug!(
                    "HttpUpgradeMitmRelay: aborted: req was matched... but no response match"
                );
                Ok(res.map(Body::new))
            }
        } else {
            let res = self.inner_svc.serve(req.map(Body::new)).await?;
            Ok(res.map(Body::new))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Version;
    use crate::io::upgrade::{self, OnUpgrade};
    use rama_core::{
        ServiceInput,
        extensions::{Extension, Extensions},
        matcher::service::MatcherServicePair,
        service::service_fn,
    };
    use std::{convert::Infallible, time::Duration};

    #[derive(Debug, PartialEq, Extension)]
    struct Selected(&'static str);
    #[derive(Debug, Extension)]
    struct MessageOnly;
    #[derive(Debug, Extension)]
    struct Lifetime(#[expect(dead_code, reason = "lifetime probe")] Arc<()>);

    fn upgraded() -> Upgraded {
        Upgraded::new(
            ServiceInput::new(tokio::io::duplex(64).0),
            bytes::Bytes::new(),
        )
    }

    async fn bounded<T>(future: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(3), future)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn transfers_only_explicit_message_local_metadata_to_each_side() {
        for (response_selection, late_ingress_selection) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let (ingress_pending, ingress_upgrade) = upgrade::pending();
            let (egress_pending, egress_upgrade) = upgrade::pending();
            let ingress = upgraded();
            let egress = upgraded();
            let ingress_transport = ingress.extensions().parent().unwrap().clone();
            let egress_transport = egress.extensions().parent().unwrap().clone();
            ingress_pending.fulfill(ingress);
            egress_pending.fulfill(egress);

            let req = Request::new(Body::empty());
            req.extensions().insert(ingress_upgrade);
            req.extensions().insert(MessageOnly);
            if !late_ingress_selection {
                let selected = HttpUpgradeMitmRelayExtensions::default();
                selected.0.insert(Selected("ingress"));
                req.extensions().insert(selected);
            }
            let upstream = service_fn(move |req: Request| {
                if late_ingress_selection {
                    req.extensions()
                        .self_get_ref_or_insert(HttpUpgradeMitmRelayExtensions::default)
                        .0
                        .insert(Selected("ingress"));
                }
                let res = Response::new(Body::empty()).with_extensions(req.extensions().fork());
                res.extensions().insert(egress_upgrade.clone());
                res.extensions().insert(MessageOnly);
                if response_selection {
                    let selected = HttpUpgradeMitmRelayExtensions::default();
                    selected.0.insert(Selected("egress"));
                    res.extensions().insert(selected);
                }
                async { Ok::<_, Infallible>(res) }
            });
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let relay = service_fn(move |bridge: BridgeIo<Upgraded, Upgraded>| {
                tx.send(bridge).unwrap();
                async { Ok::<_, Infallible>(()) }
            });
            let matcher = MatcherServicePair::new(true, MatcherServicePair::new(true, relay));
            let res = HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream)
                .serve(req)
                .await
                .unwrap();
            let Bridge { ingress, egress } = bounded(rx.recv()).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Selected>(),
                Some(&Selected("ingress"))
            );
            assert_eq!(
                egress.extensions().get_ref::<Selected>(),
                response_selection.then_some(&Selected("egress"))
            );
            for stream in [&ingress, &egress] {
                assert!(stream.extensions().get_ref::<MessageOnly>().is_none());
                assert!(stream.extensions().get_ref::<OnUpgrade>().is_none());
                assert!(
                    stream
                        .extensions()
                        .get_ref::<HttpUpgradeMitmRelayExtensions>()
                        .is_none()
                );
            }
            for transport in [ingress_transport, egress_transport] {
                assert!(transport.get_ref::<Selected>().is_none());
            }
            drop(res);
        }
    }

    #[tokio::test]
    async fn forwarded_upgrades_keep_their_version_and_other_requests_none() {
        let get = crate::Method::GET;
        let post = crate::Method::POST;
        // (relay matches, method, upgrade value, extended CONNECT, caller target, egress target)
        let cases = [
            (false, &get, Some(""), false, None, Some(Version::HTTP_11)),
            (
                true,
                &get,
                Some("websocket"),
                false,
                None,
                Some(Version::HTTP_11),
            ),
            (
                false,
                &get,
                Some("websocket"),
                false,
                None,
                Some(Version::HTTP_11),
            ),
            (
                true,
                &get,
                Some("h2c, websocket"),
                false,
                None,
                Some(Version::HTTP_11),
            ),
            (
                false,
                &get,
                Some("test"),
                false,
                None,
                Some(Version::HTTP_11),
            ),
            (
                false,
                &post,
                Some("websocket"),
                false,
                None,
                Some(Version::HTTP_11),
            ),
            (false, &get, None, true, None, Some(Version::HTTP_2)),
            (
                true,
                &get,
                Some("websocket"),
                false,
                Some(Version::HTTP_2),
                Some(Version::HTTP_2),
            ),
            (false, &get, None, false, None, None),
            // a custom matcher selecting an ordinary request
            (true, &get, None, false, None, None),
        ];
        for (matched, method, upgrade, extended, target, expected) in cases {
            let mut req = Request::new(Body::empty());
            *req.method_mut() = method.clone();
            if extended {
                *req.version_mut() = Version::HTTP_2;
                *req.method_mut() = crate::Method::CONNECT;
                req.extensions()
                    .insert(crate::proto::ext::Protocol::from_static("x-tunnel"));
            }
            if let Some(upgrade) = upgrade {
                // An empty value sends only `Connection: upgrade`.
                if !upgrade.is_empty() {
                    req.headers_mut()
                        .insert(crate::header::UPGRADE, upgrade.parse().unwrap());
                }
                req.headers_mut()
                    .insert(crate::header::CONNECTION, "upgrade".parse().unwrap());
            }
            if let Some(version) = target {
                req.extensions().insert(TargetHttpVersion(version));
            }
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let upstream = service_fn(move |req: Request| {
                tx.send(req.extensions().get_ref::<TargetHttpVersion>().map(|t| t.0))
                    .unwrap();
                async { Ok::<_, Infallible>(Response::new(Body::empty())) }
            });
            let relay =
                service_fn(|_: BridgeIo<Upgraded, Upgraded>| async { Ok::<_, Infallible>(()) });
            let matcher = MatcherServicePair::new(matched, MatcherServicePair::new(false, relay));
            HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream)
                .serve(req)
                .await
                .unwrap();
            assert_eq!(
                rx.recv().await.unwrap(),
                expected,
                "matched={matched} {method} upgrade={upgrade:?} extended={extended} target={target:?}"
            );
        }
    }

    #[tokio::test]
    async fn either_upgrade_failure_releases_selected_metadata_and_reports_error() {
        for fail_ingress in [false, true] {
            let (ingress_pending, ingress_upgrade) = upgrade::pending();
            let (egress_pending, egress_upgrade) = upgrade::pending();
            let req = Request::new(Body::empty());
            req.extensions().insert(ingress_upgrade);
            let ingress_lifetime = Arc::new(());
            let ingress_weak = Arc::downgrade(&ingress_lifetime);
            let selected = HttpUpgradeMitmRelayExtensions::default();
            selected.0.insert(Lifetime(ingress_lifetime));
            req.extensions().insert(selected);
            let egress_lifetime = Arc::new(());
            let egress_weak = Arc::downgrade(&egress_lifetime);
            let response_extensions = Extensions::new();
            response_extensions.insert(egress_upgrade);
            let selected = HttpUpgradeMitmRelayExtensions::default();
            selected.0.insert(Lifetime(egress_lifetime));
            response_extensions.insert(selected);
            let upstream = service_fn(move |_: Request| {
                let res = Response::new(Body::empty()).with_extensions(response_extensions.clone());
                async { Ok::<_, Infallible>(res) }
            });
            let relay = service_fn(|_: BridgeIo<Upgraded, Upgraded>| async {
                panic!("a failed upgrade must not invoke the relay");
                #[expect(unreachable_code, reason = "fix the service result type")]
                Ok::<_, Infallible>(())
            });
            let matcher = MatcherServicePair::new(true, MatcherServicePair::new(true, relay));
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let service = HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream)
                .with_error_sink(move |error: BoxError| {
                    tx.send(error.to_string()).unwrap();
                });
            let res = service.serve(req).await.unwrap();
            drop((res, service));
            if fail_ingress {
                egress_pending.fulfill(upgraded());
                drop(ingress_pending);
            } else {
                ingress_pending.fulfill(upgraded());
                drop(egress_pending);
            }
            let error = bounded(rx.recv()).await.unwrap();
            assert!(error.contains("mitm relay: upgrade failed on one or both sides"));
            // Channel closure proves the detached task has finished dropping
            // its selected payloads, rather than racing its error callback.
            assert!(bounded(rx.recv()).await.is_none());
            assert!(ingress_weak.upgrade().is_none());
            assert!(egress_weak.upgrade().is_none());
        }
    }

    #[tokio::test]
    async fn custom_handler_error_reaches_the_configured_sink_once() {
        let (ingress_pending, ingress_upgrade) = upgrade::pending();
        let (egress_pending, egress_upgrade) = upgrade::pending();
        let request = Request::new(Body::empty());
        request.extensions().insert(ingress_upgrade);
        let response_extensions = Extensions::new();
        response_extensions.insert(egress_upgrade);
        let upstream = service_fn(move |_: Request| {
            let response =
                Response::new(Body::empty()).with_extensions(response_extensions.clone());
            async { Ok::<_, Infallible>(response) }
        });
        let relay = service_fn(|_: BridgeIo<Upgraded, Upgraded>| async {
            Err::<(), BoxError>("fixture custom relay error".into())
        });
        let matcher = MatcherServicePair::new(true, MatcherServicePair::new(true, relay));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let service = HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream)
            .with_error_sink(move |error: BoxError| {
                tx.send(format!("{error:?}")).unwrap();
            });
        let response = service.serve(request).await.unwrap();
        drop((response, service));
        ingress_pending.fulfill(upgraded());
        egress_pending.fulfill(upgraded());
        let error = bounded(rx.recv()).await.unwrap();
        assert!(error.contains("mitm relay handler failed"));
        assert!(error.contains("fixture custom relay error"));
        assert!(bounded(rx.recv()).await.is_none());
    }

    #[tokio::test]
    async fn replacing_a_matched_success_pairs_ingress_with_the_final_origin() {
        use crate::{Method, layer::upgrade::mitm::UpgradeDispatch};
        use tokio::io::AsyncReadExt as _;

        let (ingress, ingress_upgrade) = upgrade::pending();
        let request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_3)
            .body(Body::empty())
            .unwrap();
        request.extensions().insert(ingress_upgrade);
        let dispatch = UpgradeDispatch::begin(&request).unwrap();

        let (losing_origin, losing_upgrade) = upgrade::pending();
        let upstream = service_fn(move |_: Request| {
            let response = Response::new(Body::empty());
            response.extensions().insert(losing_upgrade.clone());
            async { Ok::<_, Infallible>(response) }
        });
        let (activated, mut activations) = tokio::sync::mpsc::unbounded_channel();
        let selected = service_fn(move |_: BridgeIo<Upgraded, Upgraded>| {
            activated.send(()).unwrap();
            async { Ok::<_, Infallible>(()) }
        });
        let matcher = MatcherServicePair::new(true, MatcherServicePair::new(true, selected));
        let svc = HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream);
        let retained_response = bounded(svc.serve(request)).await.unwrap();
        drop(svc);

        let (losing_io, mut losing_peer) = tokio::io::duplex(16);
        losing_origin.fulfill(Upgraded::new(
            ServiceInput::new(losing_io),
            bytes::Bytes::new(),
        ));
        let (final_origin, final_upgrade) = upgrade::pending();
        let mut final_response = Response::new(Body::empty());
        final_response.extensions().insert(final_upgrade);
        let fallback = dispatch
            .finish(&mut final_response)
            .expect("the replacement must be allowed to pair with ingress");
        let ingress_stream = upgraded();
        ingress_stream.extensions().insert(Selected("ingress"));
        ingress.fulfill(ingress_stream);
        let final_stream = upgraded();
        final_stream.extensions().insert(Selected("final origin"));
        final_origin.fulfill(final_stream);

        let Bridge {
            ingress,
            egress: origin,
        } = bounded(fallback).await.unwrap();
        assert_eq!(
            ingress.extensions().get_ref::<Selected>(),
            Some(&Selected("ingress"))
        );
        assert_eq!(
            origin.extensions().get_ref::<Selected>(),
            Some(&Selected("final origin"))
        );
        assert!(bounded(activations.recv()).await.is_none());
        let mut buffer = [0];
        assert_eq!(bounded(losing_peer.read(&mut buffer)).await.unwrap(), 0);
        drop(retained_response);
    }

    #[tokio::test]
    async fn graceful_shutdown_keeps_dispatched_upgrades_admitted_during_the_handshake() {
        use crate::{Method, layer::upgrade::mitm::UpgradeDispatch};
        use rama_core::graceful::{Cause, Scope, attach_scope};

        for dispatched in [false, true] {
            let relay_scope = Scope::new();
            let request_scope = Scope::new();
            let (ingress, ingress_upgrade) = upgrade::pending();
            let (origin, origin_upgrade) = upgrade::pending();
            let request = Request::builder()
                .method(Method::CONNECT)
                .version(Version::HTTP_3)
                .body(Body::empty())
                .unwrap();
            request.extensions().insert(ingress_upgrade);
            attach_scope(request.extensions(), &request_scope);
            let dispatch = dispatched.then(|| UpgradeDispatch::begin(&request).unwrap());

            let scope = relay_scope.clone_weak();
            let relay_scope = parking_lot::Mutex::new(Some(relay_scope));
            let upstream = service_fn(move |_: Request| {
                let scope = relay_scope.lock().take().unwrap();
                scope.cancel(Cause::Reason("fixture graceful shutdown"));
                drop(scope);
                let response = Response::new(Body::empty());
                response.extensions().insert(origin_upgrade.clone());
                async { Ok::<_, Infallible>(response) }
            });

            let (outcome, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
            let completed = outcome.clone();
            let selected = service_fn(move |_: BridgeIo<Upgraded, Upgraded>| {
                completed.send(Ok(())).unwrap();
                async { Ok::<_, Infallible>(()) }
            });
            let matcher = MatcherServicePair::new(true, MatcherServicePair::new(true, selected));
            let svc = HttpUpgradeMitmRelay::new(scope, matcher, upstream)
                .with_error_sink(move |error: BoxError| outcome.send(Err(error)).unwrap());
            let mut response = bounded(svc.serve(request)).await.unwrap();
            if let Some(dispatch) = dispatch {
                assert!(dispatch.finish(&mut response).is_none());
            }
            drop(svc);
            ingress.fulfill(upgraded());
            origin.fulfill(upgraded());
            let outcome = bounded(outcomes.recv()).await.unwrap();
            if dispatched {
                outcome.expect("an admitted upgrade can finish after graceful shutdown starts");
            } else {
                let error = outcome.expect_err("graceful shutdown refuses a new detached relay");
                assert!(format!("{error:?}").contains("mitm relay not spawned"));
            }
            assert!(bounded(outcomes.recv()).await.is_none());
        }
    }

    #[tokio::test]
    async fn declining_a_match_leaves_both_upgrade_streams_available() {
        for (request_matches, response_matches) in [(false, true), (true, false)] {
            let (ingress_pending, ingress_upgrade) = upgrade::pending();
            let (egress_pending, egress_upgrade) = upgrade::pending();
            let request = Request::new(Body::empty());
            request.extensions().insert(ingress_upgrade.clone());
            let response_extensions = Extensions::new();
            response_extensions.insert(egress_upgrade);
            let upstream = service_fn(move |_: Request| {
                let response =
                    Response::new(Body::empty()).with_extensions(response_extensions.clone());
                async { Ok::<_, Infallible>(response) }
            });
            let relay = service_fn(|_: BridgeIo<Upgraded, Upgraded>| async {
                Err::<(), BoxError>("an unselected relay ran".into())
            });
            let matcher = MatcherServicePair::new(
                request_matches,
                MatcherServicePair::new(response_matches, relay),
            );
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let service = HttpUpgradeMitmRelay::new(WeakScope::detached(), matcher, upstream)
                .with_error_sink(move |error: BoxError| {
                    tx.send(error).unwrap();
                });
            let response = service.serve(request).await.unwrap();
            drop(service);
            assert!(bounded(rx.recv()).await.is_none());
            let egress = upgrade::handle_upgrade(&response);
            ingress_pending.fulfill(upgraded());
            egress_pending.fulfill(upgraded());
            bounded(ingress_upgrade)
                .await
                .expect("a declined match leaves ingress available");
            bounded(egress)
                .await
                .expect("a declined match leaves egress available");
        }
    }
}
