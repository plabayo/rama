use std::{
    future::poll_fn,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};

use rama_core::{
    ServiceInput,
    bytes::Bytes,
    extensions::{Extension, ExtensionsRef},
    io::Bridge,
};
use tokio::io::AsyncReadExt as _;

use crate::{
    Body, Method, Request, Response, StatusCode, Version, header,
    layer::upgrade::mitm::UpgradeDispatch,
};

use super::{OnUpgrade, Pending, Upgraded, handle_upgrade, pending};

#[derive(Debug, PartialEq, Eq, Extension)]
struct Label(&'static str);

fn tagged(label: &'static str) -> Upgraded {
    let stream = Upgraded::new(ServiceInput::new(tokio::io::duplex(16).0), Bytes::new());
    stream.extensions().insert(Label(label));
    stream
}

fn request() -> (Pending, OnUpgrade, Request<()>) {
    let (pending, upgrade) = pending();
    let request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_3)
        .body(())
        .unwrap();
    request.extensions().insert(upgrade.clone());
    (pending, upgrade, request)
}

fn ingress_upgrade(request: &Request<()>) -> &OnUpgrade {
    request.extensions().self_get_ref::<OnUpgrade>().unwrap()
}

fn response(upgrade: OnUpgrade) -> Response {
    let response = Response::new(Body::empty());
    response.extensions().insert(upgrade);
    response
}

async fn promptly<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(2), future)
        .await
        .expect("upgrade lifetime should be bounded by the fixture")
}

#[tokio::test]
async fn dispatch_waits_for_unpolled_ingress_helpers_until_its_decision() {
    for cancel_helpers in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let first = handle_upgrade(&request);
        let second = handle_upgrade(&request);
        assert!(!ingress_upgrade(&request).has_handled_upgrade());
        drop(first);

        let (origin, egress) = pending();
        let mut response = response(egress);
        if cancel_helpers {
            drop(second);
            let fallback = dispatch.finish(&mut response).unwrap();
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let Bridge { ingress, .. } = promptly(fallback).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
        } else {
            assert!(dispatch.finish(&mut response).is_none());
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let ingress = promptly(second).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
            let origin = promptly(handle_upgrade(&response)).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        }
    }
}

#[tokio::test]
async fn standalone_unpolled_handle_can_be_reacquired() {
    let (pending, _, request) = request();
    drop(handle_upgrade(&request));
    pending.fulfill(tagged("after dropping unused handle"));

    let upgraded = promptly(handle_upgrade(&request)).await.unwrap();
    assert_eq!(
        upgraded.extensions().get_ref::<Label>(),
        Some(&Label("after dropping unused handle"))
    );
}

#[tokio::test]
async fn standalone_cancelled_poll_leaves_the_upgrade_available_to_a_clone() {
    async fn assert_pending_then_cancel(future: impl Future) {
        let mut future = pin!(future);
        assert!(
            poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx)))
                .await
                .is_pending()
        );
    }

    for direct in [false, true] {
        let (pending, upgrade, request) = request();
        assert!(!upgrade.has_handled_upgrade());
        if direct {
            assert_pending_then_cancel(upgrade.clone()).await;
        } else {
            assert_pending_then_cancel(handle_upgrade(&request)).await;
        }
        assert!(!upgrade.has_handled_upgrade());
        pending.fulfill(tagged("after cancelled poll"));

        let upgraded = promptly(upgrade.clone()).await.unwrap();
        assert_eq!(
            upgraded.extensions().get_ref::<Label>(),
            Some(&Label("after cancelled poll"))
        );
        assert!(upgrade.has_handled_upgrade());
        promptly(handle_upgrade(&request))
            .await
            .expect_err("the rescued stream can only be consumed once");
    }
}

#[tokio::test]
async fn active_standalone_waiter_keeps_the_wakeup_and_receives_the_stream() {
    #[derive(Default)]
    struct RecordingWaker(AtomicBool);

    impl Wake for RecordingWaker {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    let (pending, upgrade, request) = request();
    let recorded = Arc::new(RecordingWaker::default());
    let owner_waker = Waker::from(recorded.clone());
    let mut owner_context = Context::from_waker(&owner_waker);
    let mut owner = pin!(upgrade.clone());
    let mut standby_helper = pin!(handle_upgrade(&request));
    assert!(owner.as_mut().poll(&mut owner_context).is_pending());
    assert!(upgrade.has_handled_upgrade());

    let mut standby_context = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        let mut standby = pin!(upgrade.clone());
        assert!(matches!(
            standby.as_mut().poll(&mut standby_context),
            Poll::Ready(Err(_))
        ));
    }
    assert!(matches!(
        standby_helper.as_mut().poll(&mut standby_context),
        Poll::Ready(Err(_))
    ));
    promptly(handle_upgrade(&request))
        .await
        .expect_err("a helper created after the active waiter cannot take the stream");

    assert!(!recorded.0.load(Ordering::Relaxed));
    pending.fulfill(tagged("original waiter"));
    assert!(recorded.0.load(Ordering::Relaxed));
    let upgraded = promptly(owner).await.unwrap();
    assert_eq!(
        upgraded.extensions().get_ref::<Label>(),
        Some(&Label("original waiter"))
    );
    promptly(upgrade)
        .await
        .expect_err("the original waiter consumed the only stream");
}

#[tokio::test]
async fn accepting_a_replacement_releases_the_obsolete_candidate() {
    let (ingress, _, request) = request();
    let dispatch = UpgradeDispatch::begin(&request).unwrap();
    let upgrade = ingress_upgrade(&request);
    let (old_origin, old) = pending();
    let old_pair = upgrade.reserve_relay(&old).unwrap();
    assert!(upgrade.reserve_relay(&old).is_none());
    let old_response = response(old);
    old_origin.fulfill(tagged("obsolete origin"));
    let (final_origin, final_upgrade) = pending();
    let final_pair = upgrade.reserve_relay(&final_upgrade).unwrap();

    assert!(dispatch.finish(&mut response(final_upgrade)).is_none());
    ingress.fulfill(tagged("ingress"));
    final_origin.fulfill(tagged("final origin"));
    let (ingress, origin) = promptly(final_pair).await.unwrap().unwrap();
    assert_eq!(
        ingress.extensions().get_ref::<Label>(),
        Some(&Label("ingress"))
    );
    assert_eq!(
        origin.extensions().get_ref::<Label>(),
        Some(&Label("final origin"))
    );
    assert!(promptly(old_pair).await.unwrap().is_none());
    drop(old_response);
}

#[tokio::test]
async fn a_reserved_response_cannot_transfer_another_requests_ingress() {
    let (first_ingress, _, first_request) = request();
    let first_dispatch = UpgradeDispatch::begin(&first_request).unwrap();
    let first = ingress_upgrade(&first_request);
    let (first_origin, first_upgrade) = pending();
    let first_pair = first.reserve_relay(&first_upgrade).unwrap();

    let (second_ingress, _, second_request) = request();
    let second_dispatch = UpgradeDispatch::begin(&second_request).unwrap();
    let second = ingress_upgrade(&second_request);
    let (second_origin, second_upgrade) = pending();
    let second_pair = second.reserve_relay(&second_upgrade).unwrap();
    assert!(first.reserve_relay(&second_upgrade).is_none());
    let mut accepted = response(second_upgrade);

    assert!(first_dispatch.finish(&mut accepted).is_none());
    first_ingress.fulfill(tagged("first ingress"));
    let intact = promptly(handle_upgrade(&first_request)).await.unwrap();
    assert_eq!(
        intact.extensions().get_ref::<Label>(),
        Some(&Label("first ingress"))
    );
    assert!(promptly(first_pair).await.unwrap().is_none());
    drop((first_origin, first_upgrade));
    assert!(second_dispatch.finish(&mut accepted).is_none());
    second_ingress.fulfill(tagged("second ingress"));
    second_origin.fulfill(tagged("second origin"));
    let (ingress, origin) = promptly(second_pair).await.unwrap().unwrap();
    assert_eq!(
        ingress.extensions().get_ref::<Label>(),
        Some(&Label("second ingress"))
    );
    assert_eq!(
        origin.extensions().get_ref::<Label>(),
        Some(&Label("second origin"))
    );
}

#[tokio::test]
async fn rejected_response_and_cancelled_dispatch_release_waiting_candidates() {
    for cancelled in [false, true] {
        let (_ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let upgrade = ingress_upgrade(&request);
        let (_origin, egress) = pending();
        let pair = upgrade.reserve_relay(&egress).unwrap();
        let mut response = response(egress);
        *response.status_mut() = StatusCode::FORBIDDEN;
        if cancelled {
            drop(dispatch);
        } else {
            assert!(dispatch.finish(&mut response).is_none());
        }
        assert!(promptly(pair).await.unwrap().is_none());
    }
}

#[tokio::test]
async fn unclaimed_final_response_produces_the_default_tunnel() {
    let (ingress, _, request) = request();
    let dispatch = UpgradeDispatch::begin(&request).unwrap();
    let (origin, upgrade) = pending();
    let pair = dispatch.finish(&mut response(upgrade)).unwrap();
    ingress.fulfill(tagged("ingress"));
    origin.fulfill(tagged("origin"));
    let Bridge {
        ingress,
        egress: origin,
    } = promptly(pair).await.unwrap();
    assert_eq!(
        ingress.extensions().get_ref::<Label>(),
        Some(&Label("ingress"))
    );
    assert_eq!(
        origin.extensions().get_ref::<Label>(),
        Some(&Label("origin"))
    );
}

#[tokio::test]
async fn either_peer_drop_releases_the_other_stream_in_a_reserved_pair() {
    for drop_ingress in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let upgrade = ingress_upgrade(&request);
        let (egress, egress_upgrade) = pending();
        let pair = upgrade.reserve_relay(&egress_upgrade).unwrap();
        assert!(dispatch.finish(&mut response(egress_upgrade)).is_none());
        let (stream, mut peer) = tokio::io::duplex(16);
        let upgraded = Upgraded::new(ServiceInput::new(stream), Bytes::new());
        if drop_ingress {
            egress.fulfill(upgraded);
            drop(ingress);
        } else {
            ingress.fulfill(upgraded);
            drop(egress);
        }
        promptly(pair)
            .await
            .expect_err("a missing peer prevents the paired upgrade");
        let mut byte = [0];
        assert_eq!(promptly(peer.read(&mut byte)).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn dropping_a_dispatch_keeps_the_unclaimed_ingress_receiver_available() {
    let (ingress, _, request) = request();
    drop(UpgradeDispatch::begin(&request).unwrap());
    ingress.fulfill(tagged("unclaimed"));
    let upgraded = promptly(handle_upgrade(&request)).await.unwrap();
    assert_eq!(
        upgraded.extensions().get_ref::<Label>(),
        Some(&Label("unclaimed"))
    );
}

#[tokio::test]
async fn http1_fallback_requires_the_same_protocol_in_the_final_switch() {
    for selected in ["websocket", "other"] {
        let (ingress, ingress_upgrade) = pending();
        let request = Request::builder()
            .version(Version::HTTP_11)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, "websocket")
            .body(())
            .unwrap();
        request.extensions().insert(ingress_upgrade);
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let (origin, origin_upgrade) = pending();
        let mut response = Response::builder()
            .version(Version::HTTP_11)
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header(header::CONNECTION, "upgrade")
            .header(header::UPGRADE, selected)
            .body(Body::empty())
            .unwrap();
        response.extensions().insert(origin_upgrade);
        let selected_pair = dispatch.finish(&mut response);
        if selected == "websocket" {
            assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            promptly(selected_pair.unwrap())
                .await
                .expect("a matching switch opens the tunnel");
        } else {
            assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
            assert!(selected_pair.is_none());
        }
    }
}

#[tokio::test]
async fn only_polling_an_upgrade_clone_prevents_fallback_from_taking_it() {
    for poll_direct in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let mut direct = pin!(ingress_upgrade(&request).clone());
        if poll_direct {
            let first = poll_fn(|cx| Poll::Ready(direct.as_mut().poll(cx))).await;
            assert!(first.is_pending());
        }
        let (origin, origin_upgrade) = pending();
        let mut response = response(origin_upgrade);
        let fallback = dispatch.finish(&mut response);
        ingress.fulfill(tagged("ingress"));
        origin.fulfill(tagged("origin"));
        if poll_direct {
            assert!(fallback.is_none());
            let ingress = promptly(direct).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
            let origin = promptly(handle_upgrade(&response)).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        } else {
            let Bridge {
                ingress,
                egress: origin,
            } = promptly(fallback.unwrap()).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
            promptly(direct)
                .await
                .expect_err("the fallback already owns the upgrade");
        }
    }
}

#[tokio::test]
async fn fallback_respects_an_active_standalone_origin_waiter() {
    for cancel_waiter in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let (origin, origin_upgrade) = pending();
        let mut response = response(origin_upgrade.clone());
        let mut waiter = Box::pin(origin_upgrade.clone());
        for _ in 0..2 {
            assert!(
                poll_fn(|cx| Poll::Ready(waiter.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
        }
        promptly(origin_upgrade.clone())
            .await
            .expect_err("an active origin waiter owns the next delivery");

        if cancel_waiter {
            drop(waiter);
            let fallback = dispatch.finish(&mut response).unwrap();
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let Bridge { egress: origin, .. } = promptly(fallback).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        } else {
            assert!(dispatch.finish(&mut response).is_none());
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            promptly(handle_upgrade(&request))
                .await
                .expect("the origin waiter leaves ingress untouched");
            let origin = promptly(waiter).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        }
    }
}

#[tokio::test]
async fn cancelling_an_ingress_waiter_restores_the_stream_at_either_side_of_dispatch() {
    for cancel_before_decision in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let mut waiter = Box::pin(ingress_upgrade(&request).clone());
        assert!(
            poll_fn(|cx| Poll::Ready(waiter.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        assert!(ingress_upgrade(&request).has_handled_upgrade());
        let (origin, egress) = pending();
        let mut response = response(egress);

        if cancel_before_decision {
            drop(waiter);
            assert!(!ingress_upgrade(&request).has_handled_upgrade());
            let fallback = dispatch.finish(&mut response).unwrap();
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let Bridge { ingress, .. } = promptly(fallback).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
        } else {
            assert!(dispatch.finish(&mut response).is_none());
            drop(waiter);
            assert!(!ingress_upgrade(&request).has_handled_upgrade());
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let ingress = promptly(handle_upgrade(&request)).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("ingress"))
            );
            let origin = promptly(handle_upgrade(&response)).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        }
    }
}

#[tokio::test]
async fn fallback_respects_an_unpolled_origin_helper_until_it_is_dropped() {
    for cancel_helper in [false, true] {
        let (ingress, _, request) = request();
        let dispatch = UpgradeDispatch::begin(&request).unwrap();
        let (origin, origin_upgrade) = pending();
        let mut response = Response::new(Body::empty());
        response.set_extensions(request.extensions().fork());
        response.extensions().insert(origin_upgrade);

        let helper = handle_upgrade(&response);
        if cancel_helper {
            drop(helper);
            let fallback = dispatch.finish(&mut response).unwrap();
            ingress.fulfill(tagged("ingress"));
            origin.fulfill(tagged("origin"));
            let Bridge { egress: origin, .. } = promptly(fallback).await.unwrap();
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("origin"))
            );
        } else {
            assert!(dispatch.finish(&mut response).is_none());
            ingress.fulfill(tagged("untouched ingress"));
            origin.fulfill(tagged("awaited origin"));
            let ingress = promptly(handle_upgrade(&request)).await.unwrap();
            let origin = promptly(helper).await.unwrap();
            assert_eq!(
                ingress.extensions().get_ref::<Label>(),
                Some(&Label("untouched ingress"))
            );
            assert_eq!(
                origin.extensions().get_ref::<Label>(),
                Some(&Label("awaited origin"))
            );
        }
    }
}

#[tokio::test]
async fn standalone_child_upgrade_can_be_reacquired_despite_parent_dispatch() {
    let (parent, _, request) = request();
    let dispatch = UpgradeDispatch::begin(&request).unwrap();
    let (child, child_upgrade) = pending();
    let mut child_response = Response::new(Body::empty());
    child_response.set_extensions(request.extensions().fork());
    child_response.extensions().insert(child_upgrade);

    drop(handle_upgrade(&child_response));
    child.fulfill(tagged("child"));
    let child = promptly(handle_upgrade(&child_response)).await.unwrap();
    assert_eq!(child.extensions().get_ref::<Label>(), Some(&Label("child")));

    drop(dispatch);
    parent.fulfill(tagged("parent"));
    let parent = promptly(handle_upgrade(&request)).await.unwrap();
    assert_eq!(
        parent.extensions().get_ref::<Label>(),
        Some(&Label("parent"))
    );
}
