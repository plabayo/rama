//! A failed or cancelled dial drops its create permit. Poll the next
//! checkout at the first opportunity to expose the order of the releases.

#![cfg(feature = "std")]

use parking_lot::Mutex;
use rama_core::extensions::Extensions;
use rama_net::client::pool::{ConnID, ConnectionResult, LruDropPool, Pool};
use std::pin::Pin;
use std::sync::{Arc, mpsc};
use std::task::{Context, Poll, Wake, Waker};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Id;
impl ConnID for Id {}

struct PollOnWake(Mutex<Pin<Box<dyn Future<Output = ()> + Send>>>);

impl Wake for PollOnWake {
    fn wake(self: Arc<Self>) {
        let _poll = self
            .0
            .lock()
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
    }
}

#[test]
fn dropping_a_create_permit_makes_capacity_available_before_waking() {
    let pool = LruDropPool::<Extensions, Id>::try_new(1, 1).unwrap();
    let Poll::Ready(Ok(ConnectionResult::CreatePermit(permit))) =
        std::pin::pin!(pool.get_conn(&Id, &Extensions::new(), None))
            .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("the first checkout should have capacity");
    };

    let (send, receive) = mpsc::channel();
    let waiter = Arc::new(PollOnWake(Mutex::new(Box::pin(async move {
        let result = pool.get_conn(&Id, &Extensions::new(), None).await;
        send.send(result.map(|v| matches!(v, ConnectionResult::CreatePermit(_))))
            .unwrap();
    }))));
    let waker = Waker::from(waiter.clone());
    assert!(
        waiter
            .0
            .lock()
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    drop(permit);
    assert!(
        receive
            .try_recv()
            .expect("waiter did not finish")
            .expect("replacement checkout failed")
    );
}
