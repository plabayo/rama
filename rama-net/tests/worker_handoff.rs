//! Exercise the real child process boundary twice, including command quoting,
//! per-generation environment replacement, and pipe and NUL redirections.
#![cfg(all(windows, feature = "std"))]

use rama_net::socket::handoff::{Command, Control};
use std::{
    env,
    fs::File,
    io::{self, Write as _},
    os::windows::io::AsRawHandle as _,
    process::Stdio,
    time::Duration,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_CHAR, FILE_TYPE_PIPE, GetFileType};

const GENERATION: &str = "RAMA_HANDOFF_TEST_GENERATION";
const ARGS: [&str; 5] = ["", "two words", "a\\\"b", "trailing slash\\", "🍀"];
const TEST: &str = "worker_bootstrap";
const WAIT: Duration = Duration::from_secs(10);

#[test]
fn worker_bootstrap() -> io::Result<()> {
    let exe = env::current_exe()?;
    let Some(generation) = env::var_os(GENERATION) else {
        // The intermediate process behaves like a supervisor-launched worker.
        let result = std::process::Command::new(exe)
            .args(["--exact", TEST])
            .env(GENERATION, "parent")
            // cmd.exe records per-drive working directories this way.
            .env("=Z:", r"Z:\worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()?;
        assert!(result.status.success());
        let output = String::from_utf8_lossy(&result.stdout);
        assert!(
            output.contains("worker-one") && output.contains("worker-two"),
            "{output}"
        );
        return Ok(());
    };

    let next = if generation == "parent" {
        "one"
    } else {
        let _pipe = Control::connect()?;
        assert!(env::args_os().skip(3).eq(ARGS));
        assert!(env::vars_os().any(|(key, value)| key == "=Z:" && value == r"Z:\worker"));
        let slots = [
            (io::stdin().as_raw_handle(), FILE_TYPE_CHAR),
            (io::stdout().as_raw_handle(), FILE_TYPE_PIPE),
            (io::stderr().as_raw_handle(), FILE_TYPE_CHAR),
        ];
        let files = (0..256)
            .map(|_| File::open("NUL"))
            .collect::<io::Result<Vec<_>>>()?;
        for (raw, expected) in slots {
            assert!(files.iter().all(|file| file.as_raw_handle() != raw));
            // SAFETY: the installed standard handles remain open for the
            // duration of this synchronous query, which only inspects them.
            assert_eq!(unsafe { GetFileType(raw) }, expected);
        }
        writeln!(io::stdout(), "worker-{}", generation.to_string_lossy())?;
        if generation == "two" {
            return Ok(());
        }
        assert_eq!(generation, "one");
        "two"
    };

    let mut command = Command::new(exe);
    command
        .args(["--exact", TEST])
        .args(ARGS)
        .env(GENERATION, next);
    let (mut child, _pipe) = Control::spawn(&mut command, WAIT, || false)?;
    let Some(status) = child.wait_timeout(WAIT)? else {
        child.kill()?;
        child.wait()?;
        return Err(io::ErrorKind::TimedOut.into());
    };
    assert!(status.success());
    Ok(())
}
