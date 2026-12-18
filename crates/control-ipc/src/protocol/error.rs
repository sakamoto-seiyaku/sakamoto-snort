use super::MAX_FRAME_BYTES;
use serde::{Deserialize, Serialize};
use std::{fmt, io};

#[derive(Debug, Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct ControlError {
    pub code: String,
    pub message: String,
}

impl ControlError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ControlError {}

#[derive(Debug)]
pub enum FrameError {
    Io(io::Error),
    TooLarge,
    Unterminated,
    Json(serde_json::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(out, "{error}"),
            Self::TooLarge => write!(out, "frame exceeds {MAX_FRAME_BYTES} bytes"),
            Self::Unterminated => out.write_str("frame has no terminating LF"),
            Self::Json(error) => write!(out, "{error}"),
        }
    }
}
