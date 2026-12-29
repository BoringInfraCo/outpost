//! Bounded fixed-utility subprocess helper.
//!
//! Only fixed absolute binaries with fixed arguments, minimal environment,
//! no shell, capped stdout, and a timeout that kills and reaps the child.
//! Never used for discovered binaries (SECURITY_AND_PRIVACY.md).

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Default stdout cap for posture utilities (4 KiB is ample for these tools).
pub const DEFAULT_STDOUT_CAP: usize = 4 * 1024;
/// Default posture utility timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProcessError {
    #[error("binary path must be absolute")]
    NotAbsolute,
    #[error("binary unavailable")]
    Unavailable,
    #[error("utility exited unsuccessfully")]
    ExitFailure,
    #[error("utility timed out")]
    Timeout,
    #[error("utility output exceeded cap")]
    OutputCapExceeded,
    #[error("utility io error")]
    Io,
}

impl ProcessError {
    /// Stable redacted reason code (no paths or output captured).
    pub fn reason_code(&self) -> &'static str {
        match self {
            ProcessError::NotAbsolute => "utility_not_absolute",
            ProcessError::Unavailable => "utility_unavailable",
            ProcessError::ExitFailure => "utility_failed",
            ProcessError::Timeout => "utility_timeout",
            ProcessError::OutputCapExceeded => "utility_output_capped",
            ProcessError::Io => "utility_io_error",
        }
    }
}

/// Run a fixed absolute binary with fixed args under a timeout and stdout cap.
/// Returns trimmed stdout. The child is always waited/reaped before returning.
pub fn run_bounded(
    binary: &str,
    args: &[&str],
    timeout: Duration,
    stdout_cap: usize,
) -> Result<String, ProcessError> {
    if !Path::new(binary).is_absolute() {
        return Err(ProcessError::NotAbsolute);
    }
    if !Path::new(binary).is_file() {
        return Err(ProcessError::Unavailable);
    }

    let mut command = Command::new(binary);
    command
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(ProcessError::Unavailable);
        }
        Err(_) => return Err(ProcessError::Io),
    };

    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(ProcessError::Io);
    };

    let cap = stdout_cap.max(1);
    let (tx, rx) = mpsc::channel::<Result<Vec<u8>, ProcessError>>();
    let reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = (&mut stdout).take(cap as u64 + 1);
        let result = match limited.read_to_end(&mut buf) {
            Ok(_) if buf.len() > cap => Err(ProcessError::OutputCapExceeded),
            Ok(_) => Ok(buf),
            Err(_) => Err(ProcessError::Io),
        };
        let _ = tx.send(result);
    });

    let deadline = Instant::now() + timeout;
    let mut reader_result: Option<Result<Vec<u8>, ProcessError>> = None;
    let mut timed_out = false;

    loop {
        if reader_result.is_none()
            && let Ok(res) = rx.try_recv()
        {
            reader_result = Some(res);
        }
        if let Some(Err(ProcessError::OutputCapExceeded)) = reader_result {
            let _ = child.kill();
            let _ = child.wait();
            let _ = reader.join();
            return Err(ProcessError::OutputCapExceeded);
        }

        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err(ProcessError::Io);
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    if timed_out {
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader.join();
        return Err(ProcessError::Timeout);
    }

    // Child exited. Reap status (try_wait already reaped; wait is a safe no-op).
    let status = match child.wait() {
        Ok(status) => status,
        Err(_) => {
            let _ = reader.join();
            return Err(ProcessError::Io);
        }
    };

    // Bound the wait for buffered output to drain after exit.
    let mut waited = 0u32;
    while reader_result.is_none() && waited < 500 {
        if let Ok(res) = rx.try_recv() {
            reader_result = Some(res);
            break;
        }
        thread::sleep(Duration::from_millis(2));
        waited += 1;
    }
    let _ = reader.join();
    if reader_result.is_none()
        && let Ok(res) = rx.try_recv()
    {
        reader_result = Some(res);
    }

    if !status.success() {
        return Err(ProcessError::ExitFailure);
    }
    let bytes = match reader_result {
        Some(Ok(b)) => b,
        Some(Err(e)) => return Err(e),
        None => return Err(ProcessError::Io),
    };
    String::from_utf8(bytes)
        .map(|s| s.trim().to_string())
        .map_err(|_| ProcessError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_sleep() -> &'static str {
        // Fixed system utility path, present on macOS and Linux.
        "/bin/sleep"
    }

    fn fixed_echo() -> &'static str {
        "/bin/echo"
    }

    #[test]
    fn rejects_relative_binary() {
        assert_eq!(
            run_bounded("sleep", &["1"], Duration::from_millis(50), 1024),
            Err(ProcessError::NotAbsolute)
        );
    }

    #[test]
    fn missing_binary_is_unavailable() {
        assert_eq!(
            run_bounded(
                "/nonexistent/outpost-does-not-exist",
                &[],
                Duration::from_millis(50),
                1024
            ),
            Err(ProcessError::Unavailable)
        );
    }

    #[test]
    fn timeout_kills_and_reaps_child() {
        let started = Instant::now();
        let res = run_bounded(
            fixed_sleep(),
            &["5"],
            Duration::from_millis(120),
            DEFAULT_STDOUT_CAP,
        );
        assert_eq!(res, Err(ProcessError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn captures_stdout_and_rejects_overflow() {
        let out = run_bounded(fixed_echo(), &["hello"], Duration::from_secs(2), 1024).unwrap();
        assert_eq!(out, "hello");

        let big = "x".repeat(4096);
        let res = run_bounded(fixed_echo(), &[&big], Duration::from_secs(2), 128);
        assert_eq!(res, Err(ProcessError::OutputCapExceeded));
    }

    #[test]
    fn nonzero_exit_is_failure() {
        // /bin/sleep with an invalid argument exits non-zero.
        let res = run_bounded(
            fixed_sleep(),
            &["not-a-number"],
            Duration::from_secs(2),
            1024,
        );
        assert_eq!(res, Err(ProcessError::ExitFailure));
    }
}
