//! Discover the loopback ports of a test worker on FreeBSD, where Rama's
//! native process socket query is unavailable. See [sockstat(1)].
//!
//! [sockstat(1)]: https://man.freebsd.org/cgi/man.cgi?query=sockstat

use super::{ProcessSocket, SocketAddr, TransportProtocol};

#[cfg(target_os = "freebsd")]
use std::{io, process::Command};

#[cfg(target_os = "freebsd")]
pub(super) fn listening_sockets(pid: u32) -> io::Result<Vec<ProcessSocket>> {
    let output = Command::new("/usr/bin/sockstat").arg("-46ln").output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }

    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| worker_socket(line, pid))
        .collect())
}

fn worker_socket(line: &str, pid: u32) -> Option<ProcessSocket> {
    // Numeric UID, command, PID, descriptor, protocol, local and foreign addresses.
    let mut fields = line.split_ascii_whitespace();
    if fields.nth(2)?.parse::<u32>().ok()? != pid {
        return None;
    }

    let protocol = match fields.nth(1)? {
        "tcp4" | "tcp6" => TransportProtocol::Tcp,
        "udp4" | "udp6" => TransportProtocol::Udp,
        _ => return None,
    };

    let (host, port) = fields.next()?.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let ip = host.parse().ok()?;
    let local_addr = SocketAddr::new(ip, port.parse().ok()?);
    local_addr.ip().is_loopback().then_some(ProcessSocket {
        protocol,
        local_addr,
    })
}

#[test]
fn loopback_endpoints_belong_to_the_expected_worker() {
    let line = "1001 rama 123 9 tcp4 127.0.0.1:8080 *:*";
    assert!(worker_socket(line, 12).is_none());
    let tcp = worker_socket(line, 123).unwrap();
    assert_eq!(tcp.protocol, TransportProtocol::Tcp);
    assert_eq!(tcp.local_addr.to_string(), "127.0.0.1:8080");

    for local in ["::1:443", "[::1]:443"] {
        let line = format!("1001 rama 123 8 udp6 {local} *:*");
        let udp = worker_socket(&line, 123).unwrap();
        assert_eq!(udp.protocol, TransportProtocol::Udp);
        assert_eq!(udp.local_addr.to_string(), "[::1]:443");
    }
}
