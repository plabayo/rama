use std::{convert::Infallible, future, sync::mpsc};

use rama::{
    graceful::WeakScope,
    net::apple::networkextension::{
        UdpFlow, UdpFlowSender, UdpFlowSocket,
        tproxy::{
            BoxedTransparentProxyEngine, FlowAction, SessionFlowAction, TransparentProxyConfig,
            TransparentProxyEngineBuilder, TransparentProxyFlowMeta, TransparentProxyFlowProtocol,
            TransparentProxyHandler,
        },
    },
};

use super::*;

#[derive(Clone)]
struct Capture(mpsc::SyncSender<UdpFlowSender>);

impl TransparentProxyHandler for Capture {
    fn transparent_proxy_config(&self) -> TransparentProxyConfig {
        TransparentProxyConfig::new()
    }

    async fn match_udp_flow(
        &self,
        _: WeakScope,
        meta: TransparentProxyFlowMeta,
    ) -> FlowAction<impl Service<UdpFlow, Output = (), Error = Infallible>> {
        let tx = self.0.clone();
        FlowAction::Intercept {
            meta,
            service: service_fn(move |flow: UdpFlow| {
                let tx = tx.clone();
                async move {
                    let socket = UdpFlowSocket::new(flow);
                    tx.send(socket.create_sender()).unwrap();
                    let result = future::pending::<Result<(), Infallible>>().await;
                    drop(socket);
                    result
                }
            }),
        }
    }
}

#[divan::bench(args = [64, 1200])]
fn ne_boxed_reply(bencher: divan::Bencher, len: usize) {
    let (tx, rx) = mpsc::sync_channel(1);
    let engine = TransparentProxyEngineBuilder::new(move |_| {
        future::ready(Ok::<_, Infallible>(Capture(tx.clone())))
    })
    .without_udp_idle_timeout()
    .build()
    .unwrap();
    let engine = BoxedTransparentProxyEngine::from(engine);
    let payload = vec![0xa5; len];
    let count = Arc::new(AtomicUsize::new(0));
    let delivered = count.clone();
    let action = engine.new_udp_session(
        TransparentProxyFlowMeta::new(TransparentProxyFlowProtocol::Udp),
        Arc::new(move |payload, peer| {
            assert_eq!(black_box(payload).len(), len);
            assert!(peer.is_some());
            delivered.fetch_add(1, Ordering::Relaxed);
        }),
        Arc::new(|_| {}),
        Arc::new(|| {}),
    );
    assert!(
        matches!(&action, SessionFlowAction::Intercept(_)),
        "expected intercepted flow"
    );
    let SessionFlowAction::Intercept(mut session) = action else {
        return;
    };
    session.activate();
    let mut sender = rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let packet = SendDatagram::new(([0, 0, 0, 0], 0), &payload)
        .with_source_ip([127, 0, 0, 1].into())
        .with_source_port(53);
    let mut cx = Context::from_waker(Waker::noop());
    let mut send = || assert_matches!(sender.poll_send(&mut cx, &packet), Poll::Ready(Ok(())));
    send();
    assert_eq!(count.load(Ordering::Relaxed), 1);
    if std::env::var_os("RAMA_UDP_PACKET_LATENCY").is_some() {
        latency(&format!("NE boxed bytes={len} send"), &mut || {
            let started = Instant::now();
            send();
            started.elapsed()
        });
    }
    bencher.bench_local(send);
}
