use std::sync::atomic::AtomicUsize;

use tokio::time::{sleep, timeout};

use super::*;

const A: NonZeroU32 = NonZeroU32::MIN;
const B: NonZeroU32 = A.saturating_add(1);
const C: NonZeroU32 = B.saturating_add(1);
const LIMIT: Duration = Duration::from_secs(5);

fn options() -> SocketOptions {
    let mut options = SocketOptions::default_udp();
    options.address = Some(([127, 0, 0, 1], 0).into());
    options
}

async fn until(mut condition: impl FnMut() -> bool) {
    timeout(LIMIT, async {
        while !condition() {
            sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
}

fn admit<const N: usize>(
    pool: &'static Workers<N>,
    id: NonZeroU32,
) -> oneshot::Receiver<io::Result<Socket>> {
    pool.submit(id, &options(), Domain::IPv4).unwrap()
}

#[tokio::test]
async fn compartment_worker_admission_and_isolation() {
    static POOL: Workers<2> = Workers::new(
        Duration::from_secs(2),
        |id| {
            if id == A {
                STARTED.fetch_add(1, Ordering::Relaxed);
                GATE.1
                    .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
            }
            Ok(())
        },
        Start::spawn,
    );
    static STARTED: AtomicUsize = AtomicUsize::new(0);
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    let first = admit(&POOL, A);
    until(|| STARTED.load(Ordering::Relaxed) == 1).await;
    let mut waiting = Vec::new();
    for _ in 1..QUEUE_LIMIT {
        waiting.push(admit(&POOL, A));
    }
    assert_eq!(
        POOL.submit(A, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let second = admit(&POOL, B);
    let socket = timeout(LIMIT, second).await.unwrap().unwrap().unwrap();
    let held_a = POOL.find(A).unwrap().jobs.lock();
    assert_eq!(
        POOL.submit(C, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let next = admit(&POOL, B);
    drop(held_a);
    timeout(LIMIT, next).await.unwrap().unwrap().unwrap();
    socket.set_nonblocking(true).unwrap();
    let receiver = tokio::net::UdpSocket::from_std(socket.into()).unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender
        .send_to(b"x", receiver.local_addr().unwrap())
        .await
        .unwrap();
    let mut data = [0];
    assert_eq!(
        timeout(LIMIT, receiver.recv(&mut data))
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert_eq!(&data, b"x");
    assert_eq!(STARTED.load(Ordering::Relaxed), 1);

    drop(waiting.remove(0));
    *GATE.0.lock() = true;
    GATE.1.notify_one();
    for reply in std::iter::once(first).chain(waiting) {
        timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn startup_failure_is_shared_and_releases_capacity() {
    static POOL: Workers<1> = Workers::new(
        Duration::from_secs(1),
        |id| {
            if id == A {
                GATE.1
                    .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        },
        Start::spawn,
    );
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    let first = admit(&POOL, A);
    let second = admit(&POOL, A);
    *GATE.0.lock() = true;
    GATE.1.notify_one();
    for reply in [first, second] {
        let error = timeout(LIMIT, reply).await.unwrap().unwrap().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
    }
    timeout(LIMIT, admit(&POOL, B))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[test]
fn failed_start_continues_notifying_after_a_caller_waker_panics() {
    use std::{
        sync::Arc,
        task::{Context, Wake, Waker},
    };

    struct PanicOnDrop;
    impl Drop for PanicOnDrop {
        fn drop(&mut self) {
            panic!("panic payload destructor");
        }
    }

    struct PanicWaker;
    impl Wake for PanicWaker {
        fn wake(self: Arc<Self>) {
            std::panic::panic_any(PanicOnDrop);
        }
    }

    static POOL: Workers<1> = Workers::new(Duration::ZERO, |_| Ok(()), |_| Ok(()));
    let mut first = admit(&POOL, A);
    let mut second = admit(&POOL, A);
    let waker = Waker::from(Arc::new(PanicWaker));
    assert!(
        std::pin::Pin::new(&mut first)
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    POOL.find(A).unwrap().fail(&io::Error::from_raw_os_error(5));
    assert_eq!(
        first.try_recv().unwrap().unwrap_err().raw_os_error(),
        Some(5)
    );
    assert_eq!(
        second.try_recv().unwrap().unwrap_err().raw_os_error(),
        Some(5)
    );
    assert!(POOL.find(A).is_none());
}

#[tokio::test]
async fn cold_start_releases_both_locks_and_owns_only_one_launch() {
    static LAUNCH: Mutex<Option<Start>> = Mutex::new(None);
    static POOL: Workers<1> = Workers::new(
        Duration::from_secs(2),
        |_| Ok(()),
        |start| {
            assert!(POOL.start.try_lock().is_some());
            assert!(start.slot.jobs.try_lock().is_some());
            assert!(LAUNCH.lock().replace(start).is_none());
            Ok(())
        },
    );
    let first = admit(&POOL, A);
    let unrelated = tokio::spawn(async { 42 });
    let second = admit(&POOL, A);
    assert_eq!(unrelated.await.unwrap(), 42);
    LAUNCH.lock().take().unwrap().spawn().unwrap();
    for reply in [first, second] {
        timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_opens_survive_retirement_races_and_concurrent_startup() {
    static POOL: Workers<1> = Workers::new(Duration::from_millis(2), |_| Ok(()), Start::spawn);
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        callers.spawn(async {
            for _ in 0..80 {
                let reply = admit(&POOL, A);
                timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
                sleep(Duration::from_millis(2)).await;
            }
        });
    }
    while let Some(result) = callers.join_next().await {
        result.unwrap();
    }
    until(|| POOL.find(A).is_none()).await;
    timeout(LIMIT, admit(&POOL, B))
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
