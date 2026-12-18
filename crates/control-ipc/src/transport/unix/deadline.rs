use crate::protocol::{read_frame, write_frame, FrameError};
use serde::Serialize;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let duration = deadline.saturating_duration_since(Instant::now());
    if duration.is_zero() {
        Err(io::Error::from(io::ErrorKind::TimedOut))
    } else {
        Ok(duration)
    }
}

fn timeout_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::WouldBlock {
        io::Error::from(io::ErrorKind::TimedOut)
    } else {
        error
    }
}

struct DeadlineStream {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for DeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(bytes).map_err(timeout_error)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(bytes).map_err(timeout_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Keep read-ahead between frames, but give each frame its own deadline.
pub struct SocketFrameReader(BufReader<DeadlineStream>);

impl SocketFrameReader {
    pub fn new(stream: UnixStream) -> Self {
        Self(BufReader::new(DeadlineStream {
            stream,
            deadline: Instant::now(),
        }))
    }

    pub fn read(&mut self, timeout: Duration) -> Result<Option<Vec<u8>>, FrameError> {
        self.0.get_mut().deadline = Instant::now() + timeout;
        read_frame(&mut self.0)
    }
}

pub fn write_socket_frame(
    stream: &UnixStream,
    timeout: Duration,
    value: &impl Serialize,
) -> Result<(), FrameError> {
    let deadline = Instant::now() + timeout;
    let stream = stream.try_clone().map_err(FrameError::Io)?;
    write_frame(&mut DeadlineStream { stream, deadline }, value)
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use crate::protocol::MAX_FRAME_BYTES;
    use std::thread;

    #[test]
    fn read_deadline_does_not_restart_on_progress() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let writer = thread::spawn(move || {
            for _ in 0..20 {
                if writer.write_all(b" ").is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(15));
            }
        });
        let started = Instant::now();
        let mut reader = SocketFrameReader::new(reader);
        assert!(matches!(reader.read(Duration::from_millis(100)),
            Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::TimedOut));
        assert!(started.elapsed() < Duration::from_millis(280));
        drop(reader);
        writer.join().unwrap();
    }

    #[test]
    fn blocked_writer_respects_frame_deadline() {
        let (writer, _reader) = UnixStream::pair().unwrap();
        let started = Instant::now();
        assert!(
            matches!(write_socket_frame(&writer, Duration::from_millis(100),
            &"x".repeat(MAX_FRAME_BYTES - 2)),
            Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
