// Shared process socket inspection also works outside NetworkExtension hosts.
#[doc(inline)]
pub use rama_net::process::{ProcessSocket, listening_sockets};

use std::{
    ffi::{OsStr, c_int, c_void},
    io,
    mem::size_of,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    ptr,
};

/// Top level sysctl namespace for kernel related information.
///
/// This constant is used as the first component in a sysctl MIB (Management
/// Information Base) array when querying kernel state.
///
/// # See also
///
/// - `sysctl(3)`
/// - Darwin headers: `<sys/sysctl.h>`
pub const CTL_KERN: libc::c_int = 1;

/// Maximum size (in bytes) of the combined argument (`argv`) and environment
/// (`envp`) buffer for a process.
///
/// This value is typically queried via `sysctl` and used to allocate a buffer
/// large enough to hold process arguments when calling `KERN_PROCARGS2`.
/// # See also
///
/// - `KERN_PROCARGS2`
/// - `sysctl(3)`
pub const KERN_ARGMAX: libc::c_int = 8;

/// Sysctl selector used to retrieve the raw argument and environment block
/// of a process.
///
/// # See also
///
/// - `sysctl(3)`
/// - Apple DTS notes on process argument retrieval
pub const KERN_PROCARGS2: libc::c_int = 49;

/// Maximum buffer size to use with `proc_pidpath`.
///
/// This value is defined as `4 * MAXPATHLEN` to safely accommodate:
///
/// - long filesystem paths
/// - symbolic links
/// - internal kernel path expansions
///
/// # See also
///
/// - `proc_pidpath` (libproc)
/// - `<libproc.h>`
pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4 * libc::MAXPATHLEN as usize;

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AuditToken {
    val: [u32; 8],
}

// Apple's `audit_token_t` is 32 bytes on every shipping macOS. If the
// SDK ever changes the layout, this assert breaks the build before
// our struct silently returns a wrong PID. Any change here also needs
// matching updates to the C shim `src/process_shim.c`.
const _: () = assert!(size_of::<AuditToken>() == 32);

impl AuditToken {
    /// Resolve the executable using the full audit token, avoiding PID reuse.
    /// Returns `None` if the process disappeared. Sandbox denial remains an error.
    /// The path is a snapshot and cannot establish the binary's identity.
    pub fn executable_path(&self) -> io::Result<Option<PathBuf>> {
        let mut token = *self;
        let mut buf = [0_u8; PROC_PIDPATHINFO_MAXSIZE];
        // SAFETY: AuditToken has the C layout of audit_token_t. Both pointers
        // are exclusively borrowed for this call and the size fits in u32.
        let written = unsafe {
            proc_pidpath_audittoken(&raw mut token, buf.as_mut_ptr().cast(), buf.len() as u32)
        };
        decode_process_path(&buf, written)
    }

    pub const BYTE_LEN: usize = size_of::<Self>();

    #[must_use]
    pub const fn from_raw_words(val: [u32; 8]) -> Self {
        Self { val }
    }

    /// Inverse of [`Self::as_bytes`]: `bytes` holds the eight words in native byte order.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::BYTE_LEN {
            return None;
        }
        let mut val = [0_u32; 8];
        let (words, _) = bytes.as_chunks::<{ size_of::<u32>() }>();
        for (word, chunk) in val.iter_mut().zip(words) {
            *word = u32::from_ne_bytes(*chunk);
        }
        Some(Self { val })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; Self::BYTE_LEN] {
        // SAFETY: `&*p` with `p: *const [u8; BYTE_LEN]` needs `p` non-null, aligned,
        // dereferenceable for `BYTE_LEN` initialized bytes, and unmutated for the borrow.
        // - `p` derives from `&self`, so it is non-null and live for the returned
        //   lifetime (tied to `&self`); `AuditToken` has no `UnsafeCell`, so nothing
        //   mutates it while borrowed.
        // - `[u8; N]` has alignment 1 and `BYTE_LEN == size_of::<Self>()`.
        // - `Self` is `repr(C)` with the single field `[u32; 8]` (Reference: `repr(C)`
        //   layout; arrays have no padding), so all 32 bytes are initialized and every
        //   byte value is a valid `u8`.
        unsafe { &*ptr::from_ref::<Self>(self).cast::<[u8; Self::BYTE_LEN]>() }
    }

    /// Resolve the audit token to a process id via libbsm.
    ///
    /// We don't extract `val[N]` directly: Apple treats
    /// `audit_token_t`'s internal layout as opaque and only commits
    /// to the `audit_token_to_*` macros/functions in `<bsm/libbsm.h>`.
    /// Calling those macros requires C — they read fields whose
    /// indices Apple may renumber. We therefore compile a tiny C shim
    /// (`__rama_audit_token_to_pid`, see `build.rs`) that takes
    /// `(const uint8_t*, size_t)` and uses `audit_token_to_pid()`
    /// internally; that keeps the libbsm header as the single source
    /// of truth for the layout, and the Rust→C call passes only
    /// pointer + length so there is no aggregate-passing ABI
    /// dependency either. Returns `-1` on a malformed input length.
    #[must_use]
    pub fn pid(&self) -> i32 {
        let bytes = self.as_bytes();
        // SAFETY: `__rama_audit_token_to_pid(const uint8_t *bytes, size_t len)` (this
        // crate's `src/process_shim.c`) only reads `len` bytes from a non-null `bytes`
        // and keeps no pointer after returning. `bytes` is a live `&[u8; 32]`, so it is
        // non-null and readable for exactly `bytes.len()` bytes for the whole call.
        unsafe { __rama_audit_token_to_pid(bytes.as_ptr(), bytes.len()) }
    }
}

unsafe extern "C" {
    // `int32_t __rama_audit_token_to_pid(const uint8_t *bytes, size_t len)`.
    fn __rama_audit_token_to_pid(bytes: *const u8, len: usize) -> i32;
}

#[link(name = "proc")]
unsafe extern "C" {
    // Both path queries take a caller-owned output buffer (see <libproc.h>).
    fn proc_pidpath_audittoken(
        token: *mut AuditToken,
        buffer: *mut c_void,
        buffersize: u32,
    ) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
}

// The `buffersize` argument of `proc_pidpath` is a `uint32_t`.
const _: () = assert!(PROC_PIDPATHINFO_MAXSIZE <= u32::MAX as usize);

fn last_os_error_as_absent() -> io::Result<Option<PathBuf>> {
    match io::Error::last_os_error().raw_os_error() {
        Some(code) if code == libc::ESRCH || code == libc::ENOENT => Ok(None),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Query the executable path for a process ID on macOS.
///
/// The target process is externally managed by the kernel, so the returned
/// path may already be stale by the time the caller observes it. Treat the
/// result as a best-effort, racy snapshot — not a security boundary.
pub fn pid_path(pid: i32) -> io::Result<Option<PathBuf>> {
    if pid <= 0 {
        return Ok(None);
    }

    let mut buf = [0_u8; PROC_PIDPATHINFO_MAXSIZE];
    // SAFETY: `proc_pidpath` writes at most `buffersize` bytes to `buffer` and keeps
    // no pointer after returning. `buf` is a live, exclusively borrowed allocation
    // of `buf.len()` bytes; the const assert above makes `buf.len() as u32` lossless.
    let written = unsafe { proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    decode_process_path(&buf, written)
}

fn decode_process_path(buf: &[u8], written: c_int) -> io::Result<Option<PathBuf>> {
    if written <= 0 {
        return last_os_error_as_absent();
    }

    // Both libproc calls return the path length excluding the trailing NUL.
    let path = buf
        .get(..written as usize)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid libproc path length"))?;
    Ok(Some(PathBuf::from(OsStr::from_bytes(path))))
}

/// Query the required size with `None`, or read the process arguments into `out`.
fn read_procargs(pid: i32, out: Option<&mut [u8]>) -> io::Result<usize> {
    let mut mib = [CTL_KERN, KERN_PROCARGS2, pid];
    let (ptr, mut out_len) = out.map_or((ptr::null_mut(), 0), |buf| {
        (buf.as_mut_ptr().cast(), buf.len())
    });
    // SAFETY: sysctl reads the three MIB components and either reports the
    // required length for a null pointer or writes into the borrowed slice.
    // The length and buffer remain valid for the call. No pointers are retained.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            ptr,
            &raw mut out_len,
            ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Ok(out_len)
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Query the argument vector for a process ID on macOS.
///
/// The target process is externally managed by the kernel, so its PROCARGS2
/// buffer may be malformed, truncated, or already stale by the time the
/// caller observes it (the parser is defensive against all of those). Treat
/// the result as a best-effort, racy snapshot — not a security boundary.
///
/// # Cost
///
/// Each lookup queries the size of the process's argument and environment
/// block before allocating a temporary buffer. This takes two syscalls and
/// can still be expensive for large environments. Avoid per-packet lookups.
pub fn pid_arguments(pid: i32) -> io::Result<Vec<String>> {
    if pid <= 0 {
        return Ok(Vec::new());
    }

    match read_arguments(pid) {
        Err(err) if matches!(err.raw_os_error(), Some(libc::ESRCH | libc::ENOENT)) => {
            Ok(Vec::new())
        }
        result => result,
    }
}

fn read_arguments(pid: i32) -> io::Result<Vec<String>> {
    let size = read_procargs(pid, None)?;
    // XNU can return just the tail of a larger block after exec. Leave one
    // spare byte so a full buffer signals possible truncation.
    let mut buf = vec![0_u8; size + 1];
    let buf_len = read_procargs(pid, Some(&mut buf))?;
    if buf_len >= buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "process arguments changed during lookup",
        ));
    }
    let buf = &buf[..buf_len];

    let Some(argc) = buf.first_chunk::<{ size_of::<c_int>() }>() else {
        return Ok(Vec::new());
    };
    let argc = (c_int::from_ne_bytes(*argc).max(0) as usize).min(4096);
    if argc == 0 {
        return Ok(Vec::new());
    }

    let mut cursor = size_of::<c_int>();
    while cursor < buf_len && buf[cursor] != 0 {
        cursor += 1;
    }
    while cursor < buf_len && buf[cursor] == 0 {
        cursor += 1;
    }

    let mut args = Vec::with_capacity(argc);
    while cursor < buf_len && args.len() < argc {
        let start = cursor;
        while cursor < buf_len && buf[cursor] != 0 {
            cursor += 1;
        }
        if start == cursor {
            break;
        }

        args.push(String::from_utf8_lossy(&buf[start..cursor]).into_owned());
        while cursor < buf_len && buf[cursor] == 0 {
            cursor += 1;
        }
    }

    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::{
        AuditToken, PROC_PIDPATHINFO_MAXSIZE, decode_process_path, pid_arguments, pid_path,
    };
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn process_path_retains_only_the_reported_bytes() {
        let mut buf = [0; PROC_PIDPATHINFO_MAXSIZE];
        let raw = b"/bin/\xff";
        buf[..raw.len()].copy_from_slice(raw);
        let path = decode_process_path(&buf, raw.len() as i32)
            .unwrap()
            .unwrap();
        assert_eq!(path.as_os_str().as_bytes(), raw);
        assert!(path.capacity() < buf.len());
        assert_eq!(
            decode_process_path(&buf, buf.len() as i32 + 1)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn audit_token_rejects_invalid_byte_length() {
        assert!(AuditToken::from_bytes(&[]).is_none());
        assert!(AuditToken::from_bytes(&[0_u8; AuditToken::BYTE_LEN - 1]).is_none());
    }

    #[test]
    fn audit_token_roundtrips_bytes() {
        let token = AuditToken::from_raw_words([1, 2, 3, 4, 5, 6, 7, 8]);
        let decoded = AuditToken::from_bytes(token.as_bytes()).expect("decode audit token");
        assert_eq!(token, decoded);
        assert_eq!(&token.as_bytes()[4..8], &2_u32.to_ne_bytes());
    }

    #[test]
    fn audit_token_pid_accepts_exact_length() {
        // The shim returns -1 only for a wrong length; a zeroed token is well-formed.
        assert_ne!(AuditToken::from_raw_words([0; 8]).pid(), -1);
    }

    #[test]
    fn non_positive_pids_are_absent() {
        assert!(pid_path(0).unwrap().is_none());
        assert!(pid_path(-1).unwrap().is_none());
        assert!(pid_arguments(0).unwrap().is_empty());
    }

    #[test]
    #[expect(deprecated, reason = "libc marks Darwin Mach APIs deprecated")]
    fn executable_path_checks_token_identity() {
        let mut words = [0_u32; 8];
        let mut count = 8;
        // SAFETY: mach_task_self takes no arguments and returns our task port.
        let task = unsafe { libc::mach_task_self() };
        // SAFETY: TASK_AUDIT_TOKEN (mach/task_info.h) writes eight words
        // to the supplied buffer for our own task port.
        let result =
            unsafe { libc::task_info(task, 15, words.as_mut_ptr().cast(), &raw mut count) };
        assert_eq!(result, 0);
        assert_eq!(count, 8);
        let token = AuditToken::from_raw_words(words);
        assert_eq!(
            token.executable_path().unwrap(),
            pid_path(token.pid()).unwrap()
        );
        // A stale PID version must never resolve to the current process.
        words[7] ^= 1;
        assert!(!matches!(
            AuditToken::from_raw_words(words).executable_path(),
            Ok(Some(_))
        ));
    }

    #[test]
    fn current_process_path_is_available() {
        let current = std::process::id() as i32;
        let path = pid_path(current)
            .expect("read process path")
            .expect("current process path");
        assert!(
            path.is_absolute(),
            "path should be absolute: {}",
            path.display()
        );
    }

    #[test]
    fn current_process_arguments_are_available() {
        let current = std::process::id() as i32;
        let args = pid_arguments(current).expect("read process arguments");
        assert!(!args.is_empty(), "current process should expose argv");
        assert_eq!(
            args[0],
            std::env::args_os().next().unwrap().to_string_lossy()
        );
    }
}
