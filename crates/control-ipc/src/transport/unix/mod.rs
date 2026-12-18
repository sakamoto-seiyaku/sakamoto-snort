//! Linux and Android filesystem socket transport.
mod connect;
mod deadline;
mod server;

pub use server::{ControlServer, uid_socket_path};

pub use deadline::{write_socket_frame, SocketFrameReader};

use super::{ClientError, ControlTransport, RequestFrame, ResponseFrame, Timeouts};
use crate::client::ControlClient;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug)]
pub struct UnixControlTransport {
    path: PathBuf,
}

impl UnixControlTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl ControlTransport for UnixControlTransport {
    fn exchange(
        &self,
        request: &RequestFrame,
        timeouts: Timeouts,
    ) -> Result<ResponseFrame, ClientError> {
        let stream = connect_socket(&self.path, timeouts.connect)?;
        write_socket_frame(&stream, timeouts.write, request)?;
        let reply = SocketFrameReader::new(stream)
            .read(timeouts.read)?
            .ok_or_else(|| ClientError::Transport(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
        serde_json::from_slice(&reply).map_err(|error| ClientError::Protocol(error.to_string()))
    }
}

// Keep the path-based constructors with the adapter, outside the portable client.
impl ControlClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_timeouts(path, Timeouts::default())
    }

    pub fn with_timeouts(path: impl Into<PathBuf>, timeouts: Timeouts) -> Self {
        Self::with_transport_and_timeouts(Arc::new(UnixControlTransport::new(path)), timeouts)
    }
}

/// Connect with a finite admission deadline even when the listen queue is full.
pub fn connect_socket(
    path: &Path,
    timeout: Duration,
) -> io::Result<std::os::unix::net::UnixStream> {
    connect::unix_connect(path, timeout)
}
