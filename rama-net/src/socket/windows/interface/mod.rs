use std::{io, net::SocketAddr, num::NonZeroU32, os::windows::io::AsRawSocket as _};

use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET_ERROR, WSAGetLastError,
    setsockopt,
};

use crate::socket::{core::Socket, opts::Domain};

pub(in crate::socket) struct UnicastInterface {
    level: i32,
    option: i32,
    value: u32,
}

impl UnicastInterface {
    pub(in crate::socket) fn new(domain: Domain, index: NonZeroU32) -> io::Result<Self> {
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
        })
    }

    pub(in crate::socket) fn apply(&self, socket: &Socket) -> io::Result<()> {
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
pub(in crate::socket) fn scope_link_local(
    address: SocketAddr,
    index: Option<NonZeroU32>,
) -> SocketAddr {
    match (address, index) {
        (SocketAddr::V6(mut addr), Some(index))
            if addr.scope_id() == 0 && addr.ip().is_unicast_link_local() =>
        {
            addr.set_scope_id(index.get());
            addr.into()
        }
        _ => address,
    }
}

#[cfg(test)]
mod tests;
