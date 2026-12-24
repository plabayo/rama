use crate::address::SocketAddress;
use rama_core::error::{BoxError, error_chain};
use rama_utils::rng::{HasherRng, Rng as _};
use std::io;

const MAX_ATTEMPTS: usize = 64;

/// Bind several sockets, such as TCP and UDP, to a single port.
///
/// Only the port changes. The caller chooses the address family and whether
/// an IPv6 wildcard socket also accepts IPv4 connections.
///
/// An explicit port is tried once. For port zero the OS cannot pick a port
/// for both protocols, so try a bounded number of random dynamic ports (49152–65535).
/// Random picks avoid walking through a contiguous block of excluded ports.
///
/// `bind` should return all sockets together, dropping any partially bound
/// sockets on failure. Preserve the underlying I/O error in the error chain
/// so a port conflict can be retried.
pub async fn bind_shared_port<T, F>(
    address: SocketAddress,
    mut bind: impl FnMut(SocketAddress) -> F,
) -> Result<T, BoxError>
where
    F: Future<Output = Result<T, BoxError>>,
{
    if address.port() != 0 {
        return bind(address).await;
    }

    let mut rng = HasherRng::new();
    let mut remaining = MAX_ATTEMPTS;

    loop {
        let candidate = address.with_port(rng.next_range(49152..65536) as u16);
        remaining -= 1;

        match bind(candidate).await {
            Err(error) if remaining > 0 && bind_conflict(&error) => {}
            result => return result,
        }
    }
}

fn bind_conflict(error: &BoxError) -> bool {
    error_chain(error.as_ref()).any(|cause| {
        cause.downcast_ref::<io::Error>().is_some_and(|error| {
            error.kind() == io::ErrorKind::AddrInUse
                // Winsock reports excluded and exclusively held ports as WSAEACCES.
                || (cfg!(windows) && error.raw_os_error() == Some(10013))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama_core::error::ErrorExt as _;
    use std::future::ready;

    #[test]
    fn held_and_reserved_ports_are_bind_conflicts() {
        let held = io::Error::from(io::ErrorKind::AddrInUse).context("bind");
        assert!(bind_conflict(&held));

        let denied = io::Error::from(io::ErrorKind::PermissionDenied).into();
        assert!(!bind_conflict(&denied));

        let excluded = io::Error::from_raw_os_error(10013).context("bind");
        assert_eq!(bind_conflict(&excluded), cfg!(windows));
    }

    #[tokio::test]
    async fn tries_another_dynamic_port_on_conflict() {
        let mut attempts = 0;
        let address = SocketAddress::local_ipv6(0);

        let bound = bind_shared_port(address, |candidate| {
            assert_eq!(candidate.ip_addr(), address.ip_addr());
            assert!(candidate.port() >= 49152);
            attempts += 1;

            if attempts == 1 {
                return ready(Err(
                    io::Error::from(io::ErrorKind::AddrInUse).context("bind UDP")
                ));
            }

            ready(Ok(candidate))
        })
        .await
        .unwrap();

        assert_eq!(attempts, 2);
        assert!(bound.port() >= 49152);
    }

    #[tokio::test]
    async fn only_retries_dynamic_port_conflicts_and_bounds_the_number_of_attempts() {
        for (port, kind, expected) in [
            (443, io::ErrorKind::AddrInUse, 1),
            (0, io::ErrorKind::AddrNotAvailable, 1),
            (0, io::ErrorKind::AddrInUse, MAX_ATTEMPTS),
        ] {
            let mut attempts = 0;
            let address = SocketAddress::local_ipv4(port);

            let error = bind_shared_port(address, |candidate| {
                if port != 0 {
                    assert_eq!(candidate, address);
                }

                attempts += 1;
                ready(Err::<(), _>(io::Error::from(kind).into()))
            })
            .await
            .unwrap_err();

            assert_eq!(attempts, expected);
            assert_eq!(error.downcast_ref::<io::Error>().unwrap().kind(), kind);
        }
    }
}
