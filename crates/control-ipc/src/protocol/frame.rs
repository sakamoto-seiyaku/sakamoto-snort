use super::{ControlRequest, ControlResponse, FrameError};
use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};

/// Bytes before the terminating LF, on both requests and responses.
/// Sized to carry >= 10,000-domain rule documents cleanly over UDS.
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Deserialize, Serialize)]
pub struct RequestFrame {
    pub protocol_version: u32,
    #[serde(flatten)]
    pub request: ControlRequest,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ResponseFrame {
    pub protocol_version: u32,
    #[serde(flatten)]
    pub response: ControlResponse,
}

/// Read exactly one bounded frame without consuming the next frame.
pub fn read_frame(reader: &mut impl BufRead) -> Result<Option<Vec<u8>>, FrameError> {
    let mut frame = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result.map_err(FrameError::Io)?,
        };
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Unterminated)
            };
        }
        let end = available.iter().position(|byte| *byte == b'\n');
        let count = end.unwrap_or(available.len());
        if count > MAX_FRAME_BYTES - frame.len() {
            return Err(FrameError::TooLarge);
        }
        frame.extend_from_slice(&available[..count]);
        reader.consume(count + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(Some(frame));
        }
    }
}

pub fn write_frame(writer: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    struct Bounded(Vec<u8>);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > MAX_FRAME_BYTES - self.0.len() {
                return Err(io::Error::from(io::ErrorKind::FileTooLarge));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut frame = Bounded(Vec::new());
    serde_json::to_writer(&mut frame, value).map_err(|error| {
        if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
            FrameError::TooLarge
        } else {
            FrameError::Json(error)
        }
    })?;
    frame.0.push(b'\n');
    writer.write_all(&frame.0).map_err(FrameError::Io)
}
