//! One synchronous exchange per request. Platform adapters own connection and I/O deadlines.
use crate::protocol::FrameError;
pub use crate::protocol::{RequestFrame, ResponseFrame};
use std::time::Duration;
use std::{fmt, io};

// The socket layout and nonblocking flags are specific to Linux and Android.
#[cfg(all(unix, any(target_os = "linux", target_os = "android")))]
pub mod unix;

pub trait ControlTransport: Send + Sync {
    /// Deliver one bounded reply. The client checks its version and interprets the outcome.
    fn exchange(
        &self,
        request: &RequestFrame,
        timeouts: Timeouts,
    ) -> Result<ResponseFrame, ClientError>;
}

#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub connect: Duration,
    pub read: Duration,
    pub write: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        let timeout = Duration::from_secs(10);
        Self {
            connect: timeout,
            read: timeout,
            write: timeout,
        }
    }
}

#[derive(Debug)]
pub enum ClientError {
    Transport(io::Error),
    Protocol(String),
    Remote { code: String, message: String },
}

impl fmt::Display for ClientError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(out, "transport: {error}"),
            Self::Protocol(message) => write!(out, "protocol: {message}"),
            Self::Remote { code, message } => write!(out, "{code}: {message}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<io::Error> for ClientError {
    fn from(error: io::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<FrameError> for ClientError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Io(error) => Self::Transport(error),
            other => Self::Protocol(other.to_string()),
        }
    }
}
