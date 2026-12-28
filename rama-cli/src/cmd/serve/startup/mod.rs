//! Queue accept loops until every constructor has succeeded. Dropping a
//! batch closes its sockets without ever polling the service futures.

#[cfg(any(unix, windows))]
mod handoff;

#[cfg(any(unix, windows))]
use rama::tls::acme::Identity;

use rama::{
    error::{BoxError, BoxErrorExt as _},
    graceful::{Scope, WeakScope},
    net::address::SocketAddress,
    tcp::{proxy::Readiness, server::TcpListener},
};
use std::cell::RefCell;

#[derive(Default)]
struct Batch {
    readiness: Vec<Readiness>,
    tasks: Vec<Box<dyn FnOnce() + Send>>,

    #[cfg(any(unix, windows))]
    transfer: Option<handoff::Transfer>,
}

tokio::task_local! {
    static BATCH: RefCell<Batch>;
}

pub(super) async fn prepare(
    scope: WeakScope,
    #[cfg(any(unix, windows))] handoff: Option<(bool, Option<std::time::Duration>)>,
    build: impl Future<Output = Result<(), BoxError>>,
) -> Result<(), BoxError> {
    let batch = Batch {
        tasks: Vec::new(),
        readiness: Vec::new(),

        #[cfg(any(unix, windows))]
        transfer: if let Some((successor, grace)) = handoff {
            Some(handoff::Transfer::new(scope.clone(), successor, grace).await?)
        } else {
            None
        },
    };
    BATCH
        .scope(RefCell::new(batch), async {
            // The batch is still private. A stop may abandon construction
            // now, but must never abandon a later READY/COMMIT exchange.
            tokio::select! {
                biased;
                _ = scope.cancelled() => return Err(BoxError::from_static_str("shutdown during startup")),
                result = build => result?,
            }
            let batch = BATCH.with(|cell| cell.take());
            if scope.is_cancelled() {
                return Err(BoxError::from_static_str("shutdown during startup"));
            }

            #[cfg(any(unix, windows))]
            if let Some(transfer) = batch.transfer {
                if transfer.is_successor() {
                    for condition in &batch.readiness {
                        condition
                            .wait(&scope, std::time::Duration::from_secs(10))
                            .await?;
                    }
                    for condition in &batch.readiness {
                        condition.check()?;
                    }
                }
                if scope.is_cancelled() {
                    return Err(BoxError::from_static_str(
                        "shutdown before handoff readiness",
                    ));
                }
                transfer.commit(scope).await?;
            }
            for start in batch.tasks {
                start();
            }
            Ok(())
        })
        .await
}

pub(crate) fn is_successor() -> bool {
    #[cfg(any(unix, windows))]
    return BATCH
        .try_with(|batch| {
            batch
                .borrow()
                .transfer
                .as_ref()
                .is_some_and(handoff::Transfer::is_successor)
        })
        .unwrap_or(false);

    #[cfg(not(any(unix, windows)))]
    false
}

#[cfg(any(unix, windows))]
pub(crate) fn track_identity(id: &Identity) -> Result<(), BoxError> {
    BATCH
        .try_with(|cell| {
            if let Some(transfer) = cell.borrow_mut().transfer.as_mut()
                && !transfer
                    .identities
                    .iter()
                    .any(|other| other.shares_worker(id))
            {
                transfer.identities.push(id.clone());
            }
        })
        .map_err(|_access| BoxError::from_static_str("ACME identity outside preparation"))
}

pub(crate) fn require_ready(condition: Readiness) -> Result<(), BoxError> {
    BATCH
        .try_with(|cell| cell.borrow_mut().readiness.push(condition))
        .map_err(|_access| BoxError::from_static_str("readiness outside preparation"))
}

pub(crate) fn defer(start: impl FnOnce() + Send + 'static) -> Result<(), BoxError> {
    // Unit tests may exercise a utility constructor in isolation.
    #[cfg(test)]
    if BATCH.try_with(|_| ()).is_err() {
        start();
        return Ok(());
    }

    BATCH
        .try_with(|cell| cell.borrow_mut().tasks.push(Box::new(start)))
        .map_err(|_access| BoxError::from_static_str("service startup outside preparation"))
}

/// Hold the scope and the unopened accept loop until startup commits.
/// Dropping a failed batch releases both without scheduling a task.
pub(crate) fn defer_spawn<F>(hold: Scope, task: F) -> Result<(), BoxError>
where
    F: Future<Output: Send + 'static> + Send + 'static,
{
    defer(move || {
        hold.into_spawn_task(task);
    })
}

pub(crate) fn replacing() -> bool {
    #[cfg(any(unix, windows))]
    return BATCH
        .try_with(|cell| cell.borrow().transfer.is_some())
        .unwrap_or(false);

    #[cfg(not(any(unix, windows)))]
    false
}

#[cfg(any(unix, windows))]
pub(crate) fn terminal(
    addr: SocketAddress,
    builder: rama::quic::EndpointBuilder,
) -> Result<rama::quic::Endpoint, BoxError> {
    check_handoff_address(addr)?;
    BATCH.with(|cell| {
        cell.borrow_mut()
            .transfer
            .as_mut()
            .ok_or_else(|| BoxError::from_static_str("no active handoff"))?
            .terminal(addr, builder)
    })
}

pub(crate) fn datagram() -> Result<(), BoxError> {
    if replacing() {
        return Err(BoxError::from_static_str(
            "--handoff does not transfer standalone UDP utilities",
        ));
    }
    Ok(())
}

#[cfg(any(unix, windows))]
fn check_handoff_address(addr: SocketAddress) -> Result<(), BoxError> {
    // The successor finds the inherited socket by its declared address.
    if addr.port() == 0
        && BATCH
            .try_with(|cell| cell.borrow().transfer.is_some())
            .unwrap_or(false)
    {
        return Err(BoxError::from_static_str(
            "--handoff requires a fixed listener port",
        ));
    }

    Ok(())
}

pub(crate) async fn bind(addr: SocketAddress, scope: WeakScope) -> Result<TcpListener, BoxError> {
    #[cfg(not(test))]
    BATCH
        .try_with(|_| ())
        .map_err(|_access| BoxError::from_static_str("bind outside preparation"))?;

    #[cfg(any(unix, windows))]
    check_handoff_address(addr)?;

    #[cfg(any(unix, windows))]
    if let Some(listener) = BATCH
        .try_with(|cell| cell.borrow_mut().transfer.as_mut()?.take(addr))
        .ok()
        .flatten()
    {
        return Ok(listener?);
    }
    let listener = TcpListener::bind_address(addr, scope).await?;

    #[cfg(any(unix, windows))]
    if let Ok(Some(result)) =
        BATCH.try_with(|cell| cell.borrow().transfer.as_ref().map(|t| t.track(&listener)))
    {
        result?;
    }
    Ok(listener)
}

#[cfg(windows)]
pub(crate) fn guard_relay<F: Future>(run: F) -> impl Future<Output = F::Output> {
    let readers = BATCH.with(|cell| {
        cell.borrow()
            .transfer
            .as_ref()
            .map(handoff::Transfer::readers)
    });
    async move {
        match readers {
            Some(readers) => readers.run(run).await,
            None => run.await,
        }
    }
}

/// The QUIC relay restores CID routes before starting either direction.
pub(crate) async fn bind_relay(addr: SocketAddress) -> Result<tokio::net::UdpSocket, BoxError> {
    #[cfg(any(unix, windows))]
    check_handoff_address(addr)?;

    #[cfg(any(unix, windows))]
    let retained = BATCH.with(|cell| cell.borrow_mut().transfer.as_mut()?.take_udp(addr));

    #[cfg(not(any(unix, windows)))]
    let retained = None;

    let socket = match retained {
        Some(socket) => socket,
        #[cfg(windows)]
        None if replacing() => handoff::bind_udp(addr)?,
        None => tokio::net::UdpSocket::bind(addr.into_std()).await?,
    };

    #[cfg(any(unix, windows))]
    if let Some(result) = BATCH.with(|cell| {
        cell.borrow()
            .transfer
            .as_ref()
            .map(|t| t.track_udp(&socket))
    }) {
        result?;
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    #[tokio::test]
    async fn only_commit_polls_listener_tasks() {
        for fail in [true, false] {
            let ran = Arc::new(AtomicBool::new(false));
            let scope = Scope::new();
            let result = prepare(
                scope.clone_weak(),
                #[cfg(any(unix, windows))]
                None,
                async {
                    let flag = ran.clone();
                    defer(move || flag.store(true, Ordering::SeqCst))?;
                    tokio::task::yield_now().await;
                    assert!(!ran.load(Ordering::SeqCst));
                    if fail {
                        return Err(BoxError::from_static_str("later bind failed"));
                    }
                    Ok(())
                },
            )
            .await;
            assert_eq!(result.is_err(), fail);
            assert_eq!(ran.load(Ordering::SeqCst), !fail);
        }
    }

    #[tokio::test]
    async fn stop_interrupts_stalled_preparation() {
        let scope = Scope::new();
        let result = prepare(
            scope.clone_weak(),
            #[cfg(any(unix, windows))]
            None,
            async {
                scope.cancel(rama::graceful::Cause::Signal);
                std::future::pending().await
            },
        );
        tokio::time::timeout(std::time::Duration::from_secs(2), result)
            .await
            .unwrap()
            .unwrap_err();
    }

    #[tokio::test]
    async fn cancellation_drops_deferred_tasks_without_polling() {
        let scope = Scope::new();
        let (sent, mut received) = tokio::sync::oneshot::channel();
        let result = prepare(
            scope.clone_weak(),
            #[cfg(any(unix, windows))]
            None,
            async {
                defer_spawn(scope.clone_weak().try_hold()?, async move {
                    sent.send(()).unwrap();
                })?;
                tokio::task::yield_now().await;
                assert!(matches!(
                    received.try_recv(),
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                ));
                scope.cancel(rama::graceful::Cause::Owner);
                Ok(())
            },
        )
        .await;
        result.unwrap_err();
        received.await.unwrap_err();
    }
}
