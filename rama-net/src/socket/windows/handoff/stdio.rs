//! Private bootstrap, before the socket inventory. The parent never passes
//! handle numbers from its own table. All records have the same size across
//! architectures. Reject unknown versions before touching any standard slot.

use super::{Child, Control};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::windows::io::{AsHandle as _, AsRawHandle, BorrowedHandle, IntoRawHandle as _},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
    Storage::FileSystem::{FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType},
    System::{
        Console::{
            GetConsoleMode, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle,
        },
        Threading::GetCurrentProcess,
    },
};

#[repr(u8)]
enum BootstrapVersion {
    V1 = 1,
}

// Neither sentinel is a usable duplicated file handle. Stdin is deliberately
// disconnected so a new worker never competes for supervisor input.
const NULL_DEVICE: u64 = 0;
const CONSOLE: u64 = u64::MAX;

fn output(source: BorrowedHandle<'_>, child: &Child) -> io::Result<u64> {
    let source = source.as_raw_handle();
    // SAFETY: this synchronous query only inspects the borrowed handle.
    match unsafe { GetFileType(source) } {
        FILE_TYPE_CHAR => {
            let mut mode = 0;
            // SAFETY: the source remains borrowed and mode is an exclusive
            // DWORD output for this call. NUL is not a console.
            if unsafe { GetConsoleMode(source, &raw mut mode) } != 0 {
                return Ok(CONSOLE);
            }
            return Ok(NULL_DEVICE);
        }
        FILE_TYPE_DISK | FILE_TYPE_PIPE => {}
        _ => return Ok(NULL_DEVICE),
    }
    let mut copy = ptr::null_mut();
    // SAFETY: this parameterless query returns a borrowed pseudo-handle.
    let current = unsafe { GetCurrentProcess() };
    // SAFETY: source stays borrowed in the calling process. The child's
    // process handle grants PROCESS_DUP_HANDLE. The exclusive output slot
    // receives a non-inheritable handle in the child's table only. If the
    // bootstrap fails the launcher reaps that process and its handles.
    if unsafe {
        DuplicateHandle(
            current,
            source,
            child.as_raw_handle(),
            &raw mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(copy as usize as u64)
}

pub(super) fn send(pipe: &mut Control, child: &Child) -> io::Result<()> {
    let slots = [
        NULL_DEVICE,
        output(io::stdout().as_handle(), child)?,
        output(io::stderr().as_handle(), child)?,
    ];
    pipe.write_all(&[BootstrapVersion::V1 as u8])?;
    for slot in slots {
        pipe.write_all(&slot.to_le_bytes())?;
    }
    Ok(())
}

fn read_slots(mut input: impl Read) -> io::Result<[u64; 3]> {
    let mut version = [0];
    input.read_exact(&mut version)?;
    if version != [BootstrapVersion::V1 as u8] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut slots = [0; 3];
    for slot in &mut slots {
        let mut bytes = [0; 8];
        input.read_exact(&mut bytes)?;
        *slot = u64::from_le_bytes(bytes);
        if *slot != CONSOLE && usize::try_from(*slot).is_err() {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if slots[0] != NULL_DEVICE {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(slots)
}

pub(super) fn receive(pipe: &mut Control) -> io::Result<()> {
    let slots = read_slots(pipe)?;
    for (id, slot) in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        .into_iter()
        .zip(slots)
    {
        let raw = match slot {
            NULL_DEVICE | CONSOLE => {
                let input = id == STD_INPUT_HANDLE;
                OpenOptions::new()
                    .read(input || slot == CONSOLE)
                    .write(!input)
                    .open(if slot == CONSOLE { "CONOUT$" } else { "NUL" })?
                    .into_raw_handle()
            }
            value => value as usize as _,
        };
        // SAFETY: the PID-verified parent uses DuplicateHandle into this
        // process before sending a file or pipe record. Device handles were
        // opened here and relinquished by File. The process owns the slots
        // until exit. Never close the previous startup values, whose ownership
        // is unknown. A failed bootstrap terminates the worker.
        if unsafe { SetStdHandle(id, raw) } == 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_version_and_truncated_slots() {
        for input in [&[0xff][..], &[1; 24][..]] {
            assert!(
                matches!(read_slots(input), Err(e) if matches!(e.kind(), io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof))
            );
        }
    }
}
