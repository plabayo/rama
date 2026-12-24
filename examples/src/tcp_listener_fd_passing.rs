//! Pass a bound TCP listener to a worker using a private Unix socket.
//!
//! The parent binds once and never accepts. The child receives its own descriptor
//! for the same socket, including queued connections. For a live replacement with
//! a readiness handshake, rollback and draining, see `tcp_graceful_handoff`.
//!
//! # Run the example
//!
//! ```sh
//! cargo run -p rama-examples --bin tcp_listener_fd_passing --features=http-full
//! ```
//!
//! # Expected output
//!
//! - Parent binds to a free port on 127.0.0.1
//! - Parent spawns child process
//! - Parent sends listener FD via Unix socket
//! - Child receives FD and starts serving
//! - Parent waits for the worker to exit
//! - Run the curl command printed by the child
//!
//! This only works on Unix systems (Linux, macOS, BSDs).

#![cfg_attr(
    target_family = "unix",
    expect(
        clippy::unwrap_used,
        reason = "example: panic-on-error is the standard pattern for demos"
    )
)]

#[cfg(target_family = "unix")]
mod unix_example {
    use std::{
        convert::Infallible,
        env,
        io::{self, Read as _, Write as _},
        os::{
            fd::{AsFd, AsRawFd, OwnedFd},
            unix::net::UnixStream,
        },
        process::{Command, Stdio},
        time::Duration,
    };

    use rama::{
        error::BoxError,
        graceful::{Cause, Scope},
        http::Request,
        http::server::HttpServer,
        http::service::web::response::Json,
        net::socket::unix::{recv_fds, send_fds},
        service::service_fn,
        tcp::server::TcpListener,
        telemetry::tracing::{
            self,
            level_filters::LevelFilter,
            subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt},
        },
    };
    use serde_json::json;

    const ROLE_ENV: &str = "RAMA_FD_ROLE";

    pub(crate) fn run() {
        tracing::subscriber::registry()
            .with(fmt::layer())
            .with(
                EnvFilter::builder()
                    .with_default_directive(LevelFilter::INFO.into())
                    .from_env_lossy(),
            )
            .init();

        if env::var(ROLE_ENV).as_deref() == Ok("child") {
            child_process().unwrap();
        } else {
            parent_process().unwrap();
        }
    }

    fn parent_process() -> Result<(), BoxError> {
        // Only the worker needs a Tokio runtime.
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        tracing::info!("✓ Listening on {addr}");

        // Only the child inherits the other end of the control stream.
        let (mut stream, child_stream) = UnixStream::pair()?;

        // Spawn child process
        tracing::info!("\nSpawning child process...");
        let exe = env::current_exe()?;
        let mut child = Command::new(exe)
            .env(ROLE_ENV, "child")
            .stdin(Stdio::from(OwnedFd::from(child_stream)))
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;

        tracing::info!("✓ Child spawned (PID: {})", child.id());

        send_fds(&stream, b'F', &[listener.as_fd()])?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reply = [0];
        stream.read_exact(&mut reply)?;
        if reply != *b"R" {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        drop(listener);
        let status = child.wait()?;
        if !status.success() {
            return Err(io::Error::other(format!("worker exited with {status}")).into());
        }

        Ok(())
    }

    fn child_process() -> Result<(), BoxError> {
        let mut stream = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
        let (tag, fds) = recv_fds(&stream)?;
        let [fd] = <[OwnedFd; 1]>::try_from(fds).map_err(|fds| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected one listener, received {} descriptors", fds.len()),
            )
        })?;
        if tag != b'F' {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }
        tracing::info!("✓ Received FD: {}", fd.as_raw_fd());

        // Reconstruct std listener from the owned FD
        let std_listener = std::net::TcpListener::from(fd);
        let addr = std_listener.local_addr()?;
        tracing::info!("✓ Reconstructed listener on {addr}");

        tokio::runtime::Runtime::new()?.block_on(async {
            let scope = Scope::new().with_default_signal();
            let listener =
                TcpListener::try_from_std_tcp_listener(std_listener, scope.clone_weak())?;
            stream.write_all(b"R")?;
            tracing::info!("Worker ready, try curl http://{addr}");
            tracing::info!("Will serve for 10 seconds, then exit\n");

            let http_service = HttpServer::auto(scope.clone_weak()).service(service_fn(
                move |_req: Request| async move {
                    Ok::<_, Infallible>(Json(json!({
                        "message": "Hello from child process!",
                        "pid": std::process::id(),
                        "listener": addr.to_string()
                    })))
                },
            ));

            // Shutdown after 10 seconds
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(10)).await;
                tracing::info!("\n=== Child shutting down ===");
                scope.cancel(Cause::Owner);
            });

            listener.serve(http_service).await;
            tracing::info!("✓ Child shutdown complete\n");

            Ok(())
        })
    }
}

#[cfg(target_family = "unix")]
use unix_example::run;

#[cfg(not(target_family = "unix"))]
fn run() {
    rama::telemetry::tracing::info!(
        "tcp_listener_fd_passing example is Unix-only (requires SCM_RIGHTS)"
    );
}

fn main() {
    run()
}
