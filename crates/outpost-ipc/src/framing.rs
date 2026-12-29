//! Length-prefixed JSON framing for protocol v1.
//!
//! Frame format: 4-byte big-endian length prefix (excluding the prefix itself),
//! followed by UTF-8 JSON payload. Max frame size is 1 MiB.

use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::Error;
use crate::protocol::MAX_FRAME;

/// Read a single frame from the stream: 4-byte length prefix + JSON payload.
pub async fn read_frame<S: tokio::io::AsyncRead + Unpin, T: DeserializeOwned>(
    stream: &mut S,
) -> Result<T, Error> {
    // Read 4-byte length prefix.
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes).await.map_err(Error::Io)?;
    let payload_len = u32::from_be_bytes(len_bytes) as usize;

    if payload_len > MAX_FRAME {
        return Err(Error::Framing(format!(
            "frame too large: {payload_len} bytes"
        )));
    }
    if payload_len == 0 {
        return Err(Error::Framing("empty payload".into()));
    }

    // Read the JSON payload.
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).await.map_err(Error::Io)?;

    let value: T = serde_json::from_slice(&payload).map_err(Error::Serialization)?;
    Ok(value)
}

/// Write a single frame to the stream: 4-byte length prefix + JSON payload.
pub async fn write_frame<S: tokio::io::AsyncWrite + Unpin, T: Serialize>(
    stream: &mut S,
    value: &T,
) -> Result<(), Error> {
    let payload = serde_json::to_vec(value).map_err(Error::Serialization)?;
    if payload.len() > MAX_FRAME {
        return Err(Error::Framing(format!(
            "frame too large: {} bytes",
            payload.len()
        )));
    }

    let len = payload.len() as u32;
    stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(Error::Io)?;
    stream.write_all(&payload).await.map_err(Error::Io)?;
    stream.flush().await.map_err(Error::Io)?;
    Ok(())
}
