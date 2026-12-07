use std::{ffi::CStr, io, mem, os::fd::AsFd, str::FromStr, sync::OnceLock};

use crate::sys::{cmsg, imp::get_socket_option};

// Support for UDP GSO has been added to linux kernel in version 4.18
// https://github.com/torvalds/linux/commit/cb586c63e3fc5b227c51fd8c4cb40b34d3750645
const SUPPORTED_SINCE: KernelVersion = KernelVersion {
    version: 4,
    major_revision: 18,
};

/// Return the supported segment count and whether the socket has a default segment size.
pub(crate) fn probe(socket: &impl AsFd) -> (usize, bool) {
    if !SUPPORTED_BY_CURRENT_KERNEL.get_or_init(supported_by_current_kernel) {
        return (1, false);
    }

    // UDP_SEGMENT's getter appeared with the setter in Linux 4.18. Reading it leaves
    // the socket-wide segment size alone for anyone holding a duplicate descriptor.
    match get_socket_option(socket, libc::SOL_UDP, libc::UDP_SEGMENT) {
        Ok(default) => (64, default != 0),
        Err(_e) => {
            crate::log::debug!(
                "failed to read `UDP_SEGMENT` socket option ({_e}); setting `max_gso_segments = 1`"
            );
            (1, false)
        }
    }
}

#[inline(always)]
pub(crate) fn set_segment_size(
    encoder: &mut cmsg::Encoder<'_, libc::msghdr>,
    segment_size: u16,
) -> io::Result<()> {
    encoder.push(libc::SOL_UDP, libc::UDP_SEGMENT, segment_size)
}

// Avoid calling `supported_by_current_kernel` for each socket by using `OnceLock`.
static SUPPORTED_BY_CURRENT_KERNEL: OnceLock<bool> = OnceLock::new();

fn supported_by_current_kernel() -> bool {
    match kernel_version_string() {
        Ok(release) => supported_by_kernel_release(&release),
        Err(_e) => {
            crate::log::warn!("GSO disabled: uname returned {_e}");
            false
        }
    }
}

/// Whether `release`, as `uname` reports it, is at or past the kernel that
/// added UDP GSO.
///
/// Separate from [`supported_by_current_kernel`] so the boundary is decided
/// by a release string a test can choose, rather than by whichever kernel
/// the tests happen to run on.
fn supported_by_kernel_release(release: &str) -> bool {
    let Some(kernel_version) = KernelVersion::from_str(release) else {
        crate::log::warn!("GSO disabled: failed to parse kernel version ({release})");
        return false;
    };

    if kernel_version < SUPPORTED_SINCE {
        crate::log::info!("GSO disabled: kernel too old ({release}); need 4.18+");
        return false;
    }

    true
}

fn kernel_version_string() -> io::Result<String> {
    // SAFETY: `mem::zeroed` needs all-zero bytes to be a valid `utsname`: its fields are
    // `c_char` arrays (plus a domain-name array on some libcs).
    let mut n: libc::utsname = unsafe { mem::zeroed() };
    // SAFETY: `uname(2)` writes one `utsname` through its pointer: `n` is a live,
    // exclusive local of that type.
    let r = unsafe { libc::uname(&raw mut n) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    // `c_char` is `i8` or `u8` depending on the target.
    let release = n.release.map(|c| c.to_ne_bytes()[0]);
    let release = CStr::from_bytes_until_nul(&release)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(release.to_string_lossy().into_owned())
}

// https://www.linfo.org/kernel_version_numbering.html
#[derive(Eq, PartialEq, Ord, PartialOrd, Debug)]
struct KernelVersion {
    version: u8,
    major_revision: u8,
}

impl KernelVersion {
    fn from_str(release: &str) -> Option<Self> {
        let mut split = release
            .split_once('-')
            .map(|pair| pair.0)
            .unwrap_or(release)
            .split('.');

        let version = u8::from_str(split.next()?).ok()?;
        let major_revision = u8::from_str(split.next()?).ok()?;

        Some(Self {
            version,
            major_revision,
        })
    }
}

#[cfg(test)]
mod tests;
