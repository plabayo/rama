use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::Child,
    ptr,
};
use windows_sys::Win32::System::JobObjects::*;

/// Retain the job in the supervisor, never in the worker being replaced.
pub(super) fn contain(child: &Child) -> io::Result<OwnedHandle> {
    // SAFETY: null attributes and name create a private non-inheritable job.
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returned a fresh CloseHandle obligation
    // and this is its only owner.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: job is live. The class selects the initialized limits record
    // whose exact size fits in a DWORD. The call copies it before returning.
    if unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both owned handles stay open for the entire call. Assignment
    // consumes neither and the job is retained until test teardown.
    if unsafe { AssignProcessToJobObject(job.as_raw_handle(), child.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

#[test]
fn executable_swap_and_stop_during_drain() {
    use super::{WAIT, WorkerLog, Workers, echo, local, socket_setup, upgrade, wait_until};
    use rama::graceful::windows::Request;
    use std::{fs, net::TcpStream, process::Command};

    let dir = rama::utils::fs::tempdir().unwrap();
    let exe = dir.path().join("worker.exe");
    let previous = dir.path().join("previous.exe");
    let file = dir.path().join("echo.roto");
    let log = dir.path().join("echo.log");
    let _diagnostics = WorkerLog(&log);
    let listener = local();
    let addr = listener.local_addr().unwrap();
    fs::write(&file, format!(r#"fn main() {{ serve.echo().bind("{addr}").mode("tcp").timeout_grace(time.seconds(60)).start(); }}"#)).unwrap();
    fs::copy(env!("CARGO_BIN_EXE_rama"), &exe).unwrap();
    let guard = socket_setup();
    drop(listener);
    let mut group = Workers::new(
        Command::new(&exe)
            .args(["serve", "--handoff", "--graceful", "60", "-f"])
            .arg(&file)
            .env("RUST_LOG", "info")
            .stderr(fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    group.wait_for_sockets(&[addr], &[]);
    drop(guard);
    let mut retained = TcpStream::connect(addr).unwrap();
    retained.set_read_timeout(Some(WAIT)).unwrap();
    echo(&mut retained);

    // Keep serving when the original path is temporarily unavailable.
    fs::rename(&exe, &previous).unwrap();
    upgrade(group.0.id()).unwrap();
    wait_until(|| {
        fs::read_to_string(&log)
            .unwrap()
            .contains("successor failed")
    });
    echo(&mut retained);
    fs::copy(env!("CARGO_BIN_EXE_rama"), &exe).unwrap();
    upgrade(group.0.id()).unwrap();
    let mut next = None;
    wait_until(|| {
        let text = fs::read_to_string(&log).unwrap();
        next = text
            .lines()
            .find(|line| line.contains("successor ready, draining"))
            .and_then(|line| {
                line.split_once("pid=")?
                    .1
                    .split_whitespace()
                    .next()?
                    .parse()
                    .ok()
            });
        next.is_some()
    });
    echo(&mut retained);
    Request::Stop.send(group.0.id()).unwrap();
    wait_until(|| group.0.try_wait().unwrap().is_some());
    let mut fresh = TcpStream::connect(addr).unwrap();
    fresh.set_read_timeout(Some(WAIT)).unwrap();
    echo(&mut fresh);
    drop(fresh);
    Request::Stop.send(next.unwrap()).unwrap();
    wait_until(|| {
        fs::read_to_string(&log)
            .unwrap()
            .contains("graceful shutdown complete")
    });
    wait_until(|| {
        TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(100)).is_err()
    });
}
