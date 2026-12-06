use super::*;
use rama_net::ip::icmp::IcmpErrorReport;

#[expect(
    clippy::unused_self,
    reason = "the same methods as on Linux, where the socket holds the error queue"
)]
impl PairedSocket {
    /// Refused: ICMP error reports need the Linux socket error queue.
    pub(crate) fn acquire_icmp_reports(&self) -> io::Result<()> {
        Err(icmp_reports_unsupported())
    }

    /// Nothing can be acquired, so nothing is released.
    pub(crate) fn release_icmp_reports(&self) {}

    /// Refused, as [`Self::acquire_icmp_reports`] is.
    pub(crate) fn recv_icmp_report(&self) -> io::Result<IcmpErrorReport> {
        Err(icmp_reports_unsupported())
    }
}

fn icmp_reports_unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "ICMP error reports need the Linux socket error queue",
    )
}
