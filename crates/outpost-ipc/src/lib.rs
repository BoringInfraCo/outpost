//! Outpost local IPC: authenticated Unix domain socket, length-prefixed JSON protocol v1.
//!
//! Daemon validates peer effective UID, caps frames at 1 MiB, enforces a 5s
//! read deadline. No TCP fallback, no eval/SQL/filesystem path parameters.

pub mod client;
pub mod framing;
pub mod protocol;

pub use protocol::{PeerInfo, ProtocolError, Request, Response, socket_path};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("protocol: {0:?}")]
    Protocol(ProtocolError),
    #[error("peer validation: {0}")]
    PeerValidation(String),
    #[error("framing: {0}")]
    Framing(String),
    #[error("not implemented: {0}")]
    NotImplemented(String),
    #[error("timeout")]
    Timeout,
}

impl Error {
    pub fn protocol(code: ProtocolError) -> Self {
        Error::Protocol(code)
    }
}
