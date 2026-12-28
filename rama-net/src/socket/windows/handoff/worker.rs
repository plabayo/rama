//! Start an installed worker without inheriting the caller's handle table.
//!
//! On stable Rust the Windows Command builder cannot independently suppress
//! STARTF_USESTDHANDLES and handle inheritance. Leave the startup slots to
//! Windows, then install redirections over the authenticated worker pipe.

use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    io,
    os::windows::{
        ffi::OsStrExt as _,
        io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
        process::ExitStatusExt as _,
    },
    path::{Path, PathBuf},
    process::ExitStatus,
    ptr,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Console::GetConsoleCP,
    System::Threading::{
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetExitCodeProcess, INFINITE,
        PROCESS_INFORMATION, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
    },
};

/// A trusted native worker. Supply an absolute executable path, never a
/// shell or wrapper. The worker uses the parent's working directory and
/// environment with the supplied overrides. No handles are inherited.
#[derive(Debug)]
pub struct Command {
    program: PathBuf,
    args: Vec<OsString>,
    env: Vec<(OsString, OsString)>,
}

impl Command {
    /// Select the worker executable.
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            program: path.as_ref().to_owned(),
            args: Vec::new(),
            env: Vec::new(),
        }
    }

    /// Append a literal argument using Windows C runtime quoting.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_owned());
        self
    }

    /// Append literal arguments.
    pub fn args(&mut self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> &mut Self {
        for arg in args {
            self.arg(arg);
        }
        self
    }

    /// Override a variable in the child's environment. Use ASCII names.
    /// Values and inherited variables retain their native encoding.
    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        // A caller can retry handoff with the same command. Keep only the
        // latest pipe address, even after many failed launches.
        let key = key.as_ref();
        let value = value.as_ref().to_owned();
        if let Some((_, slot)) = self
            .env
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
        {
            *slot = value;
        } else {
            self.env.push((key.to_owned(), value));
        }
        self
    }

    fn environment(&self) -> io::Result<Vec<u16>> {
        if self.env.iter().any(|(key, _)| {
            !key.as_encoded_bytes().is_ascii() || key.as_encoded_bytes().contains(&b'=')
        }) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut entries = BTreeMap::new();
        for (key, value) in std::env::vars_os().chain(self.env.iter().cloned()) {
            // Windows retains per-drive working directories under names
            // such as "=C:". Only subsequent equals signs are separators.
            if key.is_empty() || key.encode_wide().skip(1).any(|c| c == b'=' as u16) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let mut entry: Vec<u16> = key
                .encode_wide()
                .chain([b'=' as u16])
                .chain(value.encode_wide())
                .collect();
            if entry.contains(&0) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            entry.push(0);
            entries.insert(key.to_ascii_uppercase(), entry);
        }
        let mut block: Vec<u16> = entries.into_values().flatten().collect();
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        Ok(block)
    }

    /// Launch without a control channel. For handoff use [super::Control::spawn].
    pub fn spawn(&self) -> io::Result<Child> {
        let mut path: Vec<u16> = self.program.as_os_str().encode_wide().collect();
        if !self.program.is_absolute()
            || self.program.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat")
            })
            || path
                .last()
                .is_some_and(|&unit| unit == b'.' as u16 || unit == b' ' as u16)
            || path.contains(&0)
            || path.contains(&QUOTE)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut line = vec![QUOTE];
        line.extend_from_slice(&path);
        line.push(QUOTE);
        path.push(0);
        for arg in &self.args {
            append_arg(&mut line, arg);
        }
        if line.len() >= 32767 || line.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        line.push(0);
        let env = self.environment()?;
        let startup = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // Keep a console worker attached to its supervisor. A service or
        // detached parent should never open a new console on replacement.
        // SAFETY: this parameterless query returns the attached console's
        // input code page or zero on failure. It acquires no resources.
        let flags = if unsafe { GetConsoleCP() } == 0 {
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
        } else {
            CREATE_UNICODE_ENVIRONMENT
        };
        // SAFETY: path and the exclusively mutable command line are terminated
        // UTF-16. env is a double-terminated Unicode environment block. All
        // buffers and the initialized startup record stay live until return.
        // Null optional parameters request default security and current directory.
        // The exclusive output record has the required size and alignment.
        // Windows copies the inputs synchronously and retains no references.
        if unsafe {
            CreateProcessW(
                path.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                flags,
                env.as_ptr().cast(),
                ptr::null(),
                &raw const startup,
                &raw mut info,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful CreateProcessW transfers a live primary thread
        // handle with a single CloseHandle obligation, consumed here.
        let thread = unsafe { OwnedHandle::from_raw_handle(info.hThread) };
        // SAFETY: the distinct process handle is also live. This is the
        // only owner responsible for closing it after supervision.
        let process = unsafe { OwnedHandle::from_raw_handle(info.hProcess) };
        drop(thread);
        Ok(Child {
            process,
            pid: info.dwProcessId,
        })
    }
}

const QUOTE: u16 = b'"' as u16;
const SLASH: u16 = b'\\' as u16;

// Backslashes are literal except before a quote. Double every such run,
// including the one before our closing delimiter, and escape literal quotes.
fn append_arg(line: &mut Vec<u16>, arg: &OsStr) {
    line.extend([b' ' as u16, QUOTE]);
    let mut slashes = 0;
    for unit in arg.encode_wide() {
        if unit == QUOTE {
            line.extend(std::iter::repeat_n(SLASH, slashes + 1));
        }
        line.push(unit);
        slashes = if unit == SLASH { slashes + 1 } else { 0 };
    }
    line.extend(std::iter::repeat_n(SLASH, slashes));
    line.push(QUOTE);
}

/// A process handle. Dropping it leaves the worker running.
#[derive(Debug)]
pub struct Child {
    process: OwnedHandle,
    pid: u32,
}

impl AsRawHandle for Child {
    fn as_raw_handle(&self) -> RawHandle {
        self.process.as_raw_handle()
    }
}

impl Child {
    /// Process identifier assigned at creation.
    pub fn id(&self) -> u32 {
        self.pid
    }

    /// Request termination. Call [Self::wait] to observe exit.
    pub fn kill(&mut self) -> io::Result<()> {
        // SAFETY: the live process handle returned by CreateProcessW grants
        // termination rights. The call consumes neither handle nor ownership.
        if unsafe { TerminateProcess(self.as_raw_handle(), 1) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn status(&self, ms: u32) -> io::Result<Option<ExitStatus>> {
        // SAFETY: this process handle is synchronizable and remains owned
        // through the wait. The wait does not register any borrowed memory.
        match unsafe { WaitForSingleObject(self.as_raw_handle(), ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0;
                // SAFETY: the exited process is still open for query and code
                // is an exclusive DWORD output for this call only.
                if unsafe { GetExitCodeProcess(self.as_raw_handle(), &raw mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(Some(ExitStatus::from_raw(code)))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Check for exit without waiting.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.status(0)
    }

    /// Wait at most the given time, capped below the Windows infinite sentinel.
    pub fn wait_timeout(&self, timeout: Duration) -> io::Result<Option<ExitStatus>> {
        self.status(timeout.as_millis().min(u128::from(INFINITE - 1)) as u32)
    }

    /// Wait for termination.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        self.status(INFINITE)?.ok_or(io::ErrorKind::TimedOut.into())
    }
}
