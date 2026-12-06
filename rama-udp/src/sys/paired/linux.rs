use super::*;
use crate::sys::unix::linux::errqueue;
use rama_net::ip::icmp::IcmpErrorReport;

impl PairedSocket {
    /// Hold the error queue on for one more ICMP error receiver.
    pub(crate) fn acquire_icmp_reports(&self) -> io::Result<()> {
        self.state.icmp_reports().acquire(&self.io)
    }

    /// Release what [`Self::acquire_icmp_reports`] took.
    pub(crate) fn release_icmp_reports(&self) {
        self.state.icmp_reports().release(&self.io);
    }

    /// The next queued report, or `WouldBlock`.
    pub(crate) fn recv_icmp_report(&self) -> io::Result<IcmpErrorReport> {
        errqueue::recv(&self.io)
    }
    #[inline(always)]
    pub(crate) fn discard(&self, limit: usize) -> io::Result<usize> {
        self.state.discard(&(&self.io).into(), limit)
    }

    #[cfg(target_os = "linux")]
    #[inline(always)]
    pub(crate) fn try_send_batch(&self, transmits: &[Transmit<'_>]) -> io::Result<usize> {
        self.state.try_send_batch(&(&self.io).into(), transmits)
    }
}
