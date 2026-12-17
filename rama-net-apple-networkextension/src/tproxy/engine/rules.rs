//! One settings writer per provider generation. A caller may abandon its
//! future, but only the provider completion can release the in-flight slot.
use crate::tproxy::TransparentProxyNetworkRule;
use std::{io, sync::Arc};
use tokio::sync::{Mutex, oneshot, watch};

pub(crate) type Completion = Box<dyn FnOnce(io::Result<()>) + Send>;
pub(crate) type Apply = Arc<dyn Fn(Vec<TransparentProxyNetworkRule>, Completion) + Send + Sync>;

enum State {
    Starting,
    Active(Apply),
    Stopped,
}

#[derive(Clone)]
pub(super) struct RuleUpdates {
    slot: Arc<Mutex<()>>,
    provider: Arc<watch::Sender<State>>,
}

impl Default for RuleUpdates {
    fn default() -> Self {
        Self {
            slot: Arc::default(),
            provider: Arc::new(watch::channel(State::Starting).0),
        }
    }
}

impl RuleUpdates {
    pub(super) fn install(&self, apply: Apply) {
        // Stop may win while the initial settings callback is registering.
        self.provider.send_if_modified(|state| {
            if matches!(state, State::Starting) {
                *state = State::Active(apply);
                true
            } else {
                false
            }
        });
    }

    pub(super) fn stop(&self) {
        self.provider.send_replace(State::Stopped);
    }

    pub(super) async fn replace(&self, rules: Vec<TransparentProxyNetworkRule>) -> io::Result<()> {
        let unavailable =
            || io::Error::new(io::ErrorKind::NotConnected, "rule provider unavailable");
        let mut provider = self.provider.subscribe();
        let apply = match &*provider.borrow() {
            State::Active(apply) => apply.clone(),
            State::Starting | State::Stopped => return Err(unavailable()),
        };
        let permit = tokio::select! {
            biased;
            _ = provider.changed() => return Err(unavailable()),
            permit = self.slot.clone().lock_owned() => permit,
        };
        let (tx, rx) = oneshot::channel();
        apply(
            rules,
            Box::new(move |result| {
                drop(permit);
                _ = tx.send(result);
            }),
        );
        tokio::select! {
            biased;
            _ = provider.changed() => Err(unavailable()),
            result = rx => result.map_err(|_closed| unavailable())?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn cancellation_keeps_slot_until_completion_and_stop_wakes_waiters() {
        let updates = RuleUpdates::default();
        assert_eq!(
            updates.replace(vec![]).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        let (tx, mut rx) = mpsc::unbounded_channel();
        updates.install(Arc::new(move |rules, done| {
            tx.send((rules, done)).unwrap();
        }));
        let submit = || {
            let updates = updates.clone();
            tokio::spawn(async move {
                updates
                    .replace(vec![TransparentProxyNetworkRule::any()])
                    .await
            })
        };
        let first = submit();
        let (rules, finish) = rx.recv().await.unwrap();
        assert_eq!(rules.len(), 1);
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let next = submit();
        tokio::task::yield_now().await;
        assert!(rx.try_recv().is_err());
        finish(Ok(()));
        let (_, finish) = rx.recv().await.unwrap();
        finish(Err(io::Error::other("rejected")));
        assert_eq!(next.await.unwrap().unwrap_err().to_string(), "rejected");
        let active = submit();
        let (_, late) = rx.recv().await.unwrap();
        let waiting = submit();
        tokio::task::yield_now().await;
        updates.stop();
        for task in [active, waiting] {
            assert_eq!(
                task.await.unwrap().unwrap_err().kind(),
                io::ErrorKind::NotConnected
            );
        }
        late(Ok(()));
        updates.install(Arc::new(|_, _| panic!("stopped writer reinstalled")));
        assert_eq!(
            updates.replace(vec![]).await.unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        assert!(rx.try_recv().is_err());
    }
}
