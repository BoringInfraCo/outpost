//! Blocking/async client helpers for protocol v1 over the local Unix socket.
//!
//! One request per connection, bounded read/write deadlines. No TCP fallback
//! and no path/SQL parameters in requests.

use std::path::Path;
use std::time::Duration;

use tokio::net::UnixStream;

use crate::Error;
use crate::framing::{read_frame, write_frame};
use crate::protocol::{PROTOCOL_VERSION, READ_DEADLINE_SECS, Request, Response, socket_path};

/// Call a daemon method on the default socket path.
pub async fn call(method: &str, params: serde_json::Value) -> Result<Response, Error> {
    call_at(&socket_path(), method, params).await
}

/// Call a daemon method at an explicit socket path (tests/isolated dev).
pub async fn call_at(
    path: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<Response, Error> {
    let deadline = Duration::from_secs(READ_DEADLINE_SECS);
    let stream = tokio::time::timeout(deadline, UnixStream::connect(path))
        .await
        .map_err(|_| Error::Timeout)??;
    #[cfg(target_os = "macos")]
    verify_bundled_peer(&stream)?;
    let mut stream = stream;

    let request = Request {
        protocol_version: PROTOCOL_VERSION,
        request_id: uuid_like_id(),
        method: method.to_string(),
        params,
    };
    request.validate().map_err(Error::Protocol)?;

    tokio::time::timeout(deadline, write_frame(&mut stream, &request))
        .await
        .map_err(|_| Error::Timeout)??;
    let response: Response = tokio::time::timeout(deadline, read_frame(&mut stream))
        .await
        .map_err(|_| Error::Timeout)??;
    if response.request_id != request.request_id || response.protocol_version != PROTOCOL_VERSION {
        return Err(Error::PeerValidation("unexpected IPC response".into()));
    }
    if cfg!(target_os = "macos")
        && method == "status.get"
        && response.ok
        && std::env::current_exe()?
            .parent()
            .is_some_and(|p| p.ends_with("Contents/MacOS"))
        && response.result.as_ref().is_none_or(|v| {
            v["status_contract"] != 2 || v["generation"] != serde_json::json!(response.generation)
        })
    {
        return Err(Error::PeerValidation("incompatible daemon status".into()));
    }
    Ok(response)
}

/// Blocking client helper (CLI/synchronous adapters). Creates a small
/// current-thread runtime per call.
pub fn call_blocking(method: &str, params: serde_json::Value) -> Result<Response, Error> {
    call_blocking_at(&socket_path(), method, params)
}

pub fn call_blocking_at(
    path: &Path,
    method: &str,
    params: serde_json::Value,
) -> Result<Response, Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Error::Io)?;
    rt.block_on(call_at(path, method, params))
}

fn uuid_like_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("cli-{:x}-{}", nanos, std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid_like_id_is_valid_request_id() {
        let id = uuid_like_id();
        let req = Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: id,
            method: "status.get".into(),
            params: serde_json::json!({}),
        };
        assert!(req.validate().is_ok());
    }
}

/// Restrict packaged CLI and MCP connections before writing even a scan request.
#[cfg(target_os = "macos")]
fn verify_bundled_peer(stream: &UnixStream) -> Result<(), Error> {
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    let exe = std::env::current_exe()?;
    let Some(dir) = exe.parent().filter(|d| d.ends_with("Contents/MacOS")) else {
        return Ok(());
    };
    let reject = || Error::PeerValidation("wrong daemon; use this bundle’s session daemon".into());
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
    let mut path = [0u8; 4096];
    // Both buffers remain live and are sized for the corresponding Darwin call.
    unsafe {
        if libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        ) != 0
            || pid <= 0
            || libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) <= 0
        {
            return Err(reject());
        }
    }
    let end = path.iter().position(|&b| b == 0).ok_or_else(reject)?;
    if stream.peer_cred()?.uid() != unsafe { libc::geteuid() }
        || Path::new(std::ffi::OsStr::from_bytes(&path[..end])) != dir.join("outpost-daemon")
    {
        return Err(reject());
    }
    Ok(())
}
