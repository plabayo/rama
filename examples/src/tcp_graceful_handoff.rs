//! Replace a TCP server while an accepted connection remains open.
//!
//! `cargo run -p rama-examples --features tcp --bin tcp_graceful_handoff`
//!
//! The parent keeps accepting until the child confirms readiness. A private
//! control channel avoids a public control endpoint.
//! The parent also acts as a test client and supervisor for this demonstration.

#[cfg(any(unix, windows))]
#[expect(
    clippy::print_stdout,
    reason = "demonstrate when each generation accepts a connection"
)]
mod demo {
    use rama::{
        error::BoxError,
        graceful::{Cause, Scope},
        service::service_fn,
        tcp::{
            TcpStream,
            server::{
                TcpListener,
                handoff::{Inventory, Pending},
            },
        },
    };
    use std::{env, io, net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream as ClientStream,
        task::spawn_blocking,
    };

    cfg_select! {
        unix => {
            use std::{
                io::Read,
                os::{fd::OwnedFd, unix::net::UnixStream},
                process::Stdio,
            };
            use tokio::process::Command;
        }
        windows => {
            use rama::{graceful::windows::Request, net::socket::handoff::{Command, Control}};
        }
    }

    const TIMEOUT: Duration = Duration::from_secs(10);

    fn serve(listener: TcpListener, scope: &Scope, generation: u8) {
        scope.spawn_task(
            listener.serve(service_fn(move |mut stream: TcpStream| async move {
                while stream.read_u8().await.is_ok() {
                    stream.write_u8(generation).await?;
                }
                Ok::<_, io::Error>(())
            })),
        );
    }

    async fn child(addr: SocketAddr, fail: bool) -> Result<(), BoxError> {
        let scope = Scope::new().with_grace(TIMEOUT);
        #[cfg(windows)]
        let mut stop = Request::Stop.subscribe()?;
        let weak = scope.clone_weak();
        let (ready, mut sockets) =
            spawn_blocking(move || Pending::receive(Pending::control()?, TIMEOUT, &weak)).await??;
        if fail {
            return Ok(());
        }
        let listener = sockets
            .take_tcp(addr)
            .ok_or_else(|| io::Error::from(io::ErrorKind::AddrNotAvailable))?;
        drop(sockets);
        spawn_blocking(move || ready.ready()).await??;
        serve(listener, &scope, 2);
        // The supervisor drops its last copy to stop this example.
        #[cfg(unix)]
        spawn_blocking(|| io::stdin().read(&mut [0])).await??;
        #[cfg(windows)]
        stop.recv().await;
        scope.cancel(Cause::Owner);
        scope.join().await?;
        Ok(())
    }

    async fn probe(stream: &mut ClientStream) -> io::Result<u8> {
        stream.write_u8(0).await?;
        stream.read_u8().await
    }

    async fn parent() -> Result<(), BoxError> {
        let scope = Scope::new().with_grace(TIMEOUT);
        let listener = TcpListener::bind_address("127.0.0.1:0", scope.clone_weak()).await?;
        let addr = listener.local_addr()?;
        let mut inventory = Inventory::capture(&[&listener], scope.clone_weak())?;
        serve(listener, &scope, 1);
        let mut existing = ClientStream::connect(addr).await?;
        assert_eq!(probe(&mut existing).await?, 1);
        for mode in ["fail", "ready"] {
            #[cfg(unix)]
            let (channel, supervisor, mut process) = {
                let (channel, child_socket) = UnixStream::pair()?;
                let supervisor = channel.try_clone()?;
                let mut command = Command::new(env::current_exe()?);
                command
                    .args([mode, &addr.to_string()])
                    .stdin(Stdio::from(OwnedFd::from(child_socket)))
                    .kill_on_drop(true);
                let process = command.spawn()?;
                (channel, supervisor, process)
            };
            #[cfg(windows)]
            let (mut process, channel) = spawn_blocking(move || {
                let mut cmd = Command::new(env::current_exe()?);
                cmd.args([mode, &addr.to_string()]);
                Control::spawn(&mut cmd, TIMEOUT, || false)
            })
            .await??;

            let handoff = spawn_blocking(move || {
                let result = inventory.offer(channel, TIMEOUT);
                (inventory, result)
            });
            let requests = async {
                for _ in 0..100 {
                    let generation = probe(&mut ClientStream::connect(addr).await?).await?;
                    assert!(generation == 1 || (mode == "ready" && generation == 2));
                }
                Ok::<_, io::Error>(())
            };
            let (result, probes) = tokio::join!(handoff, requests);
            let (returned, result) = result?;
            inventory = returned;
            probes?;
            if mode == "fail" {
                assert!(result.is_err() && !scope.is_cancelled());
                assert_eq!(probe(&mut ClientStream::connect(addr).await?).await?, 1);
                println!("failed successor left generation 1 accepting");
            } else {
                result?;
                assert_eq!(probe(&mut existing).await?, 1);
                existing.shutdown().await?;
                scope.join().await?;
                assert_eq!(probe(&mut ClientStream::connect(addr).await?).await?, 2);
                println!(
                    "existing connection drained on generation 1, new connection on generation 2"
                );
                cfg_select! {
                    unix => {
                        drop(supervisor);
                        assert!(process.wait().await?.success());
                    }
                    windows => {
                        Request::Stop.send(process.id())?;
                        assert!(process.wait()?.success());
                    }
                }
                break;
            }
            cfg_select! {
                unix => {
                    drop(supervisor);
                    assert!(process.wait().await?.success());
                }
                windows => {
                    assert!(process.wait()?.success());
                }
            }
        }
        Ok(())
    }

    pub(super) async fn run() -> Result<(), BoxError> {
        let mut args = env::args().skip(1);
        match (args.next(), args.next()) {
            (Some(mode), Some(addr)) => child(addr.parse()?, mode == "fail").await,
            _ => tokio::time::timeout(TIMEOUT * 3, parent()).await?,
        }
    }
}

#[cfg(any(unix, windows))]
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), rama::error::BoxError> {
    demo::run().await
}

#[cfg(not(any(unix, windows)))]
fn main() -> Result<(), &'static str> {
    Err("TCP handoff requires Unix or Windows")
}
