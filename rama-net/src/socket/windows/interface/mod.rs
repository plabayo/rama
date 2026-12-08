use std::{io, num::NonZeroU32, os::windows::io::AsRawSocket as _};

use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
    getsockopt, setsockopt,
};

use crate::socket::{SocketOptions, core::Socket, opts::Domain};

pub(in crate::socket) struct UnicastInterface {
    level: i32,
    option: i32,
    value: u32,
    check_v6_only: bool,
}

impl UnicastInterface {
    pub(in crate::socket) fn for_options(
        options: &SocketOptions,
        domain: Domain,
    ) -> io::Result<Option<Self>> {
        let Some(index) = options.interface_index else {
            return Ok(None);
        };
        let mut interface = Self::new(domain, index)?;
        if domain == Domain::IPv6 {
            if options.only_v6 == Some(false) {
                return Err(dual_stack_error());
            }
            // Winsock defaults to IPv6-only. A best-effort request may be refused.
            interface.check_v6_only =
                options.only_v6.is_none() && options.only_v6_best_effort == Some(false);
        }
        Ok(Some(interface))
    }

    fn new(domain: Domain, index: NonZeroU32) -> io::Result<Self> {
        let index = index.get();
        let (level, option, value) = match domain {
            Domain::IPv4 if index <= 0x00ff_ffff => (IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
            Domain::IPv4 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Windows IPv4 unicast interface indexes must fit in 24 bits",
                ));
            }
            Domain::IPv6 => (IPPROTO_IPV6, IPV6_UNICAST_IF, index),
            Domain::Unix => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "interface index binding requires an IP socket",
                ));
            }
        };
        Ok(Self {
            level,
            option,
            value,
            check_v6_only: false,
        })
    }

    pub(in crate::socket) fn apply(&self, socket: &Socket) -> io::Result<()> {
        if self.check_v6_only && !socket.only_v6()? {
            return Err(dual_stack_error());
        }
        // SAFETY: socket is borrowed and both options read an initialized DWORD.
        if unsafe {
            setsockopt(
                socket.as_raw_socket() as _,
                self.level,
                self.option,
                (&raw const self.value).cast(),
                size_of::<u32>() as i32,
            )
        } == SOCKET_ERROR
        {
            // SAFETY: this reads the error from the preceding Winsock call.
            return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
        }
        Ok(())
    }
}

#[inline(always)]
fn dual_stack_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "interface index binding is unsupported for dual-stack Windows sockets",
    )
}

pub(in crate::socket) fn bound_ipv6_interface(socket: &Socket) -> io::Result<u32> {
    let mut index = 0u32;
    let mut len = size_of::<u32>() as i32;
    // SAFETY: the borrowed socket and writable option buffer are valid for this call.
    if unsafe {
        getsockopt(
            socket.as_raw_socket() as _,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            (&raw mut index).cast(),
            &raw mut len,
        )
    } == SOCKET_ERROR
    {
        // SAFETY: this reads the error from the preceding Winsock call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(index)
}

#[cfg(test)]
mod tests;
