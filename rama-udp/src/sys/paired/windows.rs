use super::*;

impl PairedSocket {
    #[inline(always)]
    pub(crate) fn discard(&self, _limit: usize) -> io::Result<usize> {
        // SAFETY: this is the open socket the state was created for, by the field invariant.
        unsafe { self.state.discard(&(&self.io).into()) }
    }

    pub(crate) fn recv(
        &self,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        // SAFETY: `recv` needs the open socket the state was created for: `self.io`, by
        // the field invariant, borrowed for the call.
        unsafe { self.state.recv(&(&self.io).into(), bufs, meta) }
    }

    pub(crate) fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // SAFETY: `try_send` needs the open socket the state was created for: `self.io`, by
        // the field invariant, borrowed for the call.
        unsafe { self.state.try_send(&(&self.io).into(), transmit) }
    }
}
