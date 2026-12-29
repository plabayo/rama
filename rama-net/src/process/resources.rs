//! Safe, current-process-only access to platform counters.
//! No caller-supplied PID, file names, network addresses or untrusted format strings.
use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::FILETIME,
    System::{
        ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
        Threading::{GetCurrentProcess, GetProcessHandleCount, GetProcessTimes},
    },
};

/// Point-in-time counters for this process. Unsupported or failed queries
/// leave individual fields empty. CPU times are cumulative across threads.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub resident_bytes: Option<u64>,
    pub peak_resident_bytes: Option<u64>,
    pub user_cpu_ms: Option<u64>,
    pub kernel_cpu_ms: Option<u64>,
    pub threads: Option<u32>,
    pub open_descriptors: Option<u32>,
    pub open_handles: Option<u32>,
}

/// Read current process counters synchronously. May enumerate descriptors
/// and read procfs. Sample periodically off the request path.
/// Darwin, Linux, Android and the BSDs provide CPU and peak memory
/// counters. Other fields depend on the platform and process permissions.
/// Unsupported platforms return an empty snapshot.
pub fn resources() -> Resources {
    platform()
}

#[cfg(not(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
fn platform() -> Resources {
    Resources::default()
}

#[cfg(any(
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn platform() -> Resources {
    let mut result = Resources::default();
    // SAFETY: libc's Unix rusage fields are integers or
    // integer timevals. All admit zero. ABI padding (including libc's
    // MaybeUninit padding wrappers) has no initialization requirement.
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: RUSAGE_SELF needs one writable rusage. No pointers are retained.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) } == 0 {
        let ms = |t: libc::timeval| -> Option<u64> {
            u64::try_from(t.tv_sec)
                .ok()?
                .checked_mul(1000)?
                .checked_add(u64::try_from(t.tv_usec).ok()? / 1000)
        };
        result.user_cpu_ms = ms(usage.ru_utime);
        result.kernel_cpu_ms = ms(usage.ru_stime);
        let scale = if cfg!(target_vendor = "apple") {
            1
        } else {
            rama_utils::octets::kib_u64(1)
        };
        result.peak_resident_bytes = u64::try_from(usage.ru_maxrss)
            .ok()
            .and_then(|n| n.checked_mul(scale));
    }
    // Reading the directory opens one transient descriptor itself.
    let fd_dir = if cfg!(any(target_os = "linux", target_os = "android")) {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    result.open_descriptors = std::fs::read_dir(fd_dir).ok().and_then(|mut dir| {
        dir.try_fold(0u32, |n, entry| {
            entry.map(|e| {
                n.saturating_add(u32::from(
                    e.file_name()
                        .as_encoded_bytes()
                        .iter()
                        .all(u8::is_ascii_digit),
                ))
            })
        })
        .ok()?
        .checked_sub(1)
    });
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Ok(status) = std::fs::read("/proc/self/status") {
        read_status(&status, &mut result);
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: proc_taskinfo contains only signed and unsigned integers.
        let mut task: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let Ok(size) = i32::try_from(size_of::<libc::proc_taskinfo>()) else {
            return result;
        };
        let Ok(pid) = i32::try_from(std::process::id()) else {
            return result;
        };
        // SAFETY: PROC_PIDTASKINFO writes at most size bytes into this aligned
        // proc_taskinfo during the call. Only accept a complete record.
        if unsafe {
            libc::proc_pidinfo(pid, libc::PROC_PIDTASKINFO, 0, (&raw mut task).cast(), size)
        } == size
        {
            result.resident_bytes = Some(task.pti_resident_size);
            result.threads = task.pti_threadnum.try_into().ok();
        }
    }
    result
}

// A process name can contain arbitrary bytes. Decode only numeric fields.
#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn read_status(status: &[u8], result: &mut Resources) {
    for line in status.split(|b| *b == b'\n') {
        if let Some(raw) = line
            .strip_prefix(b"VmRSS:")
            .and_then(|v| v.strip_suffix(b" kB"))
        {
            result.resident_bytes = str::from_utf8(raw.trim_ascii())
                .ok()
                .and_then(|value| value.parse::<u64>().ok())
                .and_then(|kb| kb.checked_mul(rama_utils::octets::kib_u64(1)));
        } else if let Some(raw) = line.strip_prefix(b"Threads:") {
            result.threads = str::from_utf8(raw.trim_ascii())
                .ok()
                .and_then(|v| v.parse().ok());
        }
    }
}

/// Read counters from the current process pseudo-handle.
#[cfg(windows)]
fn platform() -> Resources {
    let mut result = Resources::default();
    let Ok(size) = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS>()) else {
        return result;
    };
    let mut memory = PROCESS_MEMORY_COUNTERS {
        cb: size,
        ..Default::default()
    };
    let mut handles = 0;
    let [mut start, mut end, mut kernel, mut user] = [FILETIME::default(); 4];
    // SAFETY: no inputs. The returned pseudo-handle refers to this
    // process for its lifetime and must not be closed.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the live pseudo-handle permits querying its own memory.
    // cb and size both equal the full size of this initialized, aligned,
    // exclusively borrowed PROCESS_MEMORY_COUNTERS. No pointer is retained.
    if unsafe { GetProcessMemoryInfo(process, &raw mut memory, size) } != 0 {
        result.resident_bytes = Some(memory.WorkingSetSize as u64);
        result.peak_resident_bytes = Some(memory.PeakWorkingSetSize as u64);
    }
    // SAFETY: the same query handle is valid. The local u32 is writable
    // exclusively for the synchronous call. Ignore it on failure.
    if unsafe { GetProcessHandleCount(process, &raw mut handles) } != 0 {
        result.open_handles = Some(handles);
    }
    // SAFETY: the same handle permits this query. The four distinct
    // initialized FILETIMEs remain live and exclusively writable until
    // return. Read only CPU times on success, never the undefined exit time.
    if unsafe {
        GetProcessTimes(
            process,
            &raw mut start,
            &raw mut end,
            &raw mut kernel,
            &raw mut user,
        )
    } != 0
    {
        let ms = |t: FILETIME| {
            ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) / 10_000
        };
        result.user_cpu_ms = Some(ms(user));
        result.kernel_cpu_ms = Some(ms(kernel));
    }
    result
}

#[test]
fn status_fields_are_independent() {
    let mut r = Resources::default();
    read_status(b"Name:\t\xff\nVmRSS:\t 12 kB\nThreads: 4\n", &mut r);
    assert_eq!(r.resident_bytes, Some(12 * 1024));
    assert_eq!(r.threads, Some(4));
    read_status(b"VmRSS: 18446744073709551615 kB\nThreads: -1", &mut r);
    assert_eq!(r.resident_bytes, None);
    assert_eq!(r.threads, None);
    read_status(b"VmRSS: 15 MB\nThreads: 1", &mut r);
    assert_eq!(r.resident_bytes, None);
    assert_eq!(r.threads, Some(1));
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
#[test]
fn own_process_counters() {
    let snapshot = resources();
    assert!(snapshot.peak_resident_bytes.unwrap() > 0);
    assert!(snapshot.user_cpu_ms.is_some());
    if let Some(count) = snapshot.open_handles.or(snapshot.open_descriptors) {
        assert!(count > 0);
    }
}
