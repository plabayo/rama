use super::*;
use std::sync::atomic::AtomicUsize;
use tokio::time::{Instant, sleep, timeout};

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

async fn admit<const N: usize>(
    pool: &'static Workers<N>,
    id: NonZeroU32,
) -> oneshot::Receiver<io::Result<Socket>> {
    let deadline = Instant::now() + LIMIT;
    let options = options();
    loop {
        match pool.submit(id, &options, Domain::IPv4) {
            Ok(reply) => return reply,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                sleep(Duration::from_millis(1)).await;
            }
            Err(error) => panic!("{error}"),
        }
    }
}

#[tokio::test]
async fn compartment_worker_admission_and_isolation() {
    static POOL: Workers<2> = Workers::new(Duration::from_secs(2), |id| {
        if id == A {
            STARTED.fetch_add(1, Ordering::Relaxed);
            GATE.1
                .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
        }
        Ok(())
    });
    static STARTED: AtomicUsize = AtomicUsize::new(0);
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());

    let first = admit(&POOL, A).await;
    until(|| STARTED.load(Ordering::Relaxed) == 1).await;
    let mut waiting = Vec::new();
    for _ in 1..QUEUE_LIMIT {
        waiting.push(admit(&POOL, A).await);
    }
    assert_eq!(
        POOL.submit(A, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    let second = admit(&POOL, B).await;
    let socket = timeout(LIMIT, second).await.unwrap().unwrap().unwrap();
    let held_a = POOL.find(A).unwrap().jobs.lock();
    assert_eq!(
        POOL.submit(A, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!(
        POOL.submit(C, &options(), Domain::IPv4).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    let start = Instant::now();
    let next = loop {
        match POOL.submit(B, &options(), Domain::IPv4) {
            Ok(next) => break next,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock && start.elapsed() < LIMIT => {
                thread::yield_now();
            }
            Err(error) => panic!("{error}"),
        }
    };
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
    static POOL: Workers<1> = Workers::new(Duration::from_secs(1), |id| {
        if id == A {
            GATE.1
                .wait_while_for(&mut GATE.0.lock(), |ready| !*ready, LIMIT);
            return Err(io::Error::from_raw_os_error(5));
        }
        Ok(())
    });
    static GATE: (Mutex<bool>, Condvar) = (Mutex::new(false), Condvar::new());
    let first = admit(&POOL, A).await;
    let second = admit(&POOL, A).await;
    *GATE.0.lock() = true;
    GATE.1.notify_one();
    for reply in [first, second] {
        let error = timeout(LIMIT, reply).await.unwrap().unwrap().unwrap_err();
        assert_eq!(error.raw_os_error(), Some(5));
    }
    timeout(LIMIT, admit(&POOL, B).await)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admitted_opens_survive_retirement_races_and_concurrent_startup() {
    static POOL: Workers<1> = Workers::new(Duration::from_millis(2), |_| Ok(()));
    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        callers.spawn(async {
            for _ in 0..80 {
                let reply = admit(&POOL, A).await;
                timeout(LIMIT, reply).await.unwrap().unwrap().unwrap();
                sleep(Duration::from_millis(2)).await;
            }
        });
    }
    while let Some(result) = callers.join_next().await {
        result.unwrap();
    }
    until(|| POOL.find(A).is_none()).await;
    timeout(LIMIT, admit(&POOL, B).await)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
#[cfg(windows)]
async fn native_current_compartment_is_inline_and_invalid_id_fails_closed() {
    use std::{future::poll_fn, task::Poll};

    let original = current();
    let mut options = options();
    options.compartment = Some(NonZeroU32::new(original).unwrap());
    options.try_build_socket(Domain::IPv4).unwrap();
    let mut build = std::pin::pin!(options.try_build_socket_async(Domain::IPv4));
    poll_fn(|cx| {
        assert!(build.as_mut().poll(cx).is_ready());
        Poll::Ready(())
    })
    .await;

    let mut options = options.clone();
    options.compartment = NonZeroU32::new(u32::MAX);
    let error = options.try_build_socket(Domain::IPv4).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    assert!(error.to_string().contains("try_build_socket_async"));
    let error = timeout(LIMIT, options.try_build_socket_async(Domain::IPv4))
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.raw_os_error().is_some());
    assert_eq!(current(), original);
}
