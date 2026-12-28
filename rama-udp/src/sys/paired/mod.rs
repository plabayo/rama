//! [`PairedSocket`], in a module of its own so that only its constructor sets its fields.

use std::{
    io::{self, IoSliceMut},
    ops::Deref,
};

use tokio::net::UdpSocket;

cfg_select! {
    target_os = "linux" => {
        mod registration;
        pub(crate) use registration::Reader;
        use registration::Registration;
    }
    _ => {
        type Registration = UdpSocket;
    }
}

use super::{RecvMeta, Transmit, UdpSocketState};

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod no_errqueue;
#[cfg(windows)]
mod windows;

/// A socket together with the platform state created for it.
///
/// Receives and sends go through this pairing: Windows state holds entry points that
/// belong to the provider of the socket it was created for.
#[derive(Debug)]
pub(crate) struct PairedSocket {
    // Safety invariant: `state` was created by `UdpSocketState::new` for this `io`, which
    // stays open and is never replaced while `state` lives.
    io: Registration,
    state: UdpSocketState,
}

impl PairedSocket {
    #[inline(always)]
    pub(crate) fn new(io: UdpSocket, setup: super::SocketSetup) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let io = Registration::Tokio(io);
        let state = UdpSocketState::new((&io).into(), setup)?;
        // Safety invariant: `state` was just created for `io`, and both move in together.
        Ok(Self { io, state })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn shared(io: std::net::UdpSocket, setup: super::SocketSetup) -> io::Result<Self> {
        let state = UdpSocketState::new((&io).into(), setup)?;
        Ok(Self {
            io: Registration::shared(io),
            state,
        })
    }

    pub(crate) fn state(&self) -> &UdpSocketState {
        &self.state
    }

    #[cfg(target_vendor = "apple")]
    #[inline(always)]
    pub(crate) fn discard(&self, _limit: usize) -> io::Result<usize> {
        super::imp::discard(&(&self.io).into())
    }

    #[cfg(not(windows))]
    pub(crate) fn recv(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        self.state.recv(&(&self.io).into(), bufs, meta)
    }

    #[cfg(not(windows))]
    pub(crate) fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.state.try_send(&(&self.io).into(), transmit)
    }
}

impl Deref for PairedSocket {
    type Target = Registration;

    fn deref(&self) -> &Registration {
        &self.io
    }
}
