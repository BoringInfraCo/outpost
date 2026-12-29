//! Protocol v1: length-prefixed JSON over a private Unix domain socket.
//!
//! Daemon validates peer effective UID, caps frames at 1 MiB, enforces a 5s
//! read deadline. No TCP fallback, no eval/SQL/filesystem path parameters.

use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u64 = 1;
pub const MAX_FRAME: usize = 1 << 20; // 1 MiB
pub const READ_DEADLINE_SECS: u64 = 5;
pub const MAX_REQUEST_ID_LEN: usize = 128;
pub const MAX_METHOD_LEN: usize = 64;
pub const MAX_PARAMS_BYTES: usize = 64 * 1024;

/// Default socket path. `OUTPOST_SOCKET` overrides it for isolated local
/// development and tests; same-user attackers can already manipulate the
/// environment (same-UID threat is not a strong boundary).
pub fn socket_path() -> std::path::PathBuf {
    std::env::var_os("OUTPOST_SOCKET")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| std::path::PathBuf::from("/tmp/outpost-daemon.sock"))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub protocol_version: u64,
    pub request_id: String,
    pub method: String,
    pub params: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub protocol_version: u64,
    pub request_id: String,
    pub ok: bool,
    pub generation: Option<u64>,
    pub observed_at: Option<chrono::DateTime<chrono::Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtocolError>,
}

/// Result of peer-UID validation on a connected Unix socket.
/// Moved here from the former stub `server` module (deleted in the RC
/// closure audit); the live daemon server constructs and checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolError {
    InvalidRequest,
    UnsupportedVersion,
    Denied,
    Unavailable,
    Busy,
    Timeout,
    NotFound,
    CoverageUnknown,
    Internal,
}

impl Request {
    /// Validate envelope constraints before dispatch. Method-specific params
    /// are validated by the daemon with strict typed structs.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        if self.request_id.is_empty() || self.request_id.len() > MAX_REQUEST_ID_LEN {
            return Err(ProtocolError::InvalidRequest);
        }
        if !self
            .request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err(ProtocolError::InvalidRequest);
        }
        if self.method.is_empty() || self.method.len() > MAX_METHOD_LEN {
            return Err(ProtocolError::InvalidRequest);
        }
        if !self
            .method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
        {
            return Err(ProtocolError::InvalidRequest);
        }
        if !self.params.is_object() {
            return Err(ProtocolError::InvalidRequest);
        }
        if serde_json::to_vec(&self.params)
            .map(|v| v.len() > MAX_PARAMS_BYTES)
            .unwrap_or(true)
        {
            return Err(ProtocolError::InvalidRequest);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn valid() -> Request {
        Request {
            protocol_version: PROTOCOL_VERSION,
            request_id: "req-1".into(),
            method: "status.get".into(),
            params: json!({}),
        }
    }

    #[test]
    fn accepts_valid_request() {
        assert!(valid().validate().is_ok());
    }

    #[test]
    fn rejects_unknown_fields() {
        let parsed: Result<Request, _> = serde_json::from_value(json!({
            "protocol_version": 1,
            "request_id": "r1",
            "method": "status.get",
            "params": {},
            "sql": "select 1"
        }));
        assert!(parsed.is_err());
    }

    #[test]
    fn rejects_bad_version_method_and_params() {
        let mut r = valid();
        r.protocol_version = 2;
        assert_eq!(r.validate(), Err(ProtocolError::UnsupportedVersion));

        let mut r = valid();
        r.method = "status.get; rm".into();
        assert_eq!(r.validate(), Err(ProtocolError::InvalidRequest));

        let mut r = valid();
        r.params = json!(["not", "object"]);
        assert_eq!(r.validate(), Err(ProtocolError::InvalidRequest));

        let mut r = valid();
        r.request_id = "bad id".into();
        assert_eq!(r.validate(), Err(ProtocolError::InvalidRequest));
    }
}
