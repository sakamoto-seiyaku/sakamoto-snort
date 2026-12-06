//! Versioned local control protocol and synchronous Unix socket client.
#![deny(unsafe_op_in_unsafe_fn)]

pub mod cli;
mod connect;
pub mod rule_model;

pub use rule_model::*;

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

pub const PROTOCOL_VERSION: u32 = 1;
/// Bytes before the terminating LF, on both requests and responses.
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeProfile {
    Root,
    Vpn,
    LinuxHost,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Android,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkContext {
    Wifi,
    Mobile,
    Vpn,
}

impl NetworkContext {
    pub fn platform_id(self) -> u32 {
        match self {
            Self::Wifi => 1,
            Self::Mobile => 2,
            Self::Vpn => 4,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ControlRuntimeStatus {
    pub platform: Platform,
    pub state: RuntimeState,
    pub profile: RuntimeProfile,
    pub generation: u64,
    pub protection_running: bool,
    pub core_ready: bool,
    pub adapter_available: bool,
    pub health: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub policy_active_revision: Option<u64>,
    pub policy_effective_rules: Option<u32>,
    pub logical_hits: Option<u64>,
    pub actual_drops: Option<u64>,
}

impl ControlRuntimeStatus {
    pub fn stopped(platform: Platform, profile: RuntimeProfile, generation: u64) -> Self {
        Self {
            platform,
            profile,
            generation,
            state: RuntimeState::Stopped,
            health: "unknown".into(),
            protection_running: false,
            core_ready: false,
            adapter_available: false,
            error_code: None,
            error_message: None,
            policy_active_revision: None,
            policy_effective_rules: None,
            logical_hits: None,
            actual_drops: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Health {
    pub protocol_version: u32,
    pub backend: String,
    pub server_pid: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivityKind {
    #[default]
    Connections,
    Dns,
}

pub const DEFAULT_ACTIVITY_PAGE_LIMIT: usize = 25;
pub const MAX_ACTIVITY_PAGE_LIMIT: usize = 100;

fn default_activity_page_limit() -> usize {
    DEFAULT_ACTIVITY_PAGE_LIMIT
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ActivityPageParams {
    #[serde(default)]
    pub kind: ActivityKind,
    #[serde(default)]
    pub keyword: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default = "default_activity_page_limit")]
    pub limit: usize,
}

impl Default for ActivityPageParams {
    fn default() -> Self {
        Self {
            kind: ActivityKind::Connections,
            keyword: None,
            offset: 0,
            limit: DEFAULT_ACTIVITY_PAGE_LIMIT,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActivityItem {
    pub id: String,
    pub kind: ActivityKind,
    pub timestamp_us: u64,
    pub uid: u32,
    pub network: u32,
    pub family: u8,
    pub protocol: u8,
    pub direction: u8,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qtype: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rcode: Option<u16>,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default)]
    pub packets: [u64; 2],
    #[serde(default)]
    pub bytes: [u64; 2],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ActivityPageResponse {
    pub schema: u32,
    pub source: String,
    pub kind: ActivityKind,
    pub keyword: String,
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
    pub has_more: bool,
    pub items: Vec<ActivityItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum ControlRequest {
    #[serde(rename = "health.ping")]
    Ping,
    Status,
    #[serde(rename = "runtime.start")]
    Start(#[serde(default)] StartParams),
    #[serde(rename = "runtime.stop")]
    Stop,
    #[serde(rename = "runtime.pause")]
    Pause,
    #[serde(rename = "runtime.resume")]
    Resume,
    #[serde(rename = "rules.export")]
    RulesExport,
    #[serde(rename = "rules.import")]
    RulesImport {
        expected_saved_revision: u64,
        document: Value,
    },
    #[serde(rename = "rules.clear")]
    RulesClear {
        expected_saved_revision: u64,
    },
    #[serde(rename = "rules.set_dns")]
    RulesSetDns {
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u32>,
    },
    #[serde(rename = "rules.set_network_gate")]
    RulesSetNetworkGate {
        expected_saved_revision: u64,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    },
    #[serde(rename = "observations.query")]
    Observations(#[serde(default)] ObservationsQueryParams),
    #[serde(rename = "observations.activity_page")]
    ActivityPage(#[serde(default)] ActivityPageParams),
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartParams {
    pub profile: Option<RuntimeProfile>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
pub struct ObservationsQueryParams {
    #[serde(default)]
    pub cursor: u32,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct RequestFrame {
    pub protocol_version: u32,
    #[serde(flatten)]
    pub request: ControlRequest,
}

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

#[derive(Debug, Deserialize, Serialize)]
pub struct ResponseFrame {
    pub protocol_version: u32,
    #[serde(flatten)]
    pub response: ControlResponse,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlResponse {
    Ok { result: Value },
    Error { error: ControlError },
}

impl From<Result<Value, ControlError>> for ControlResponse {
    fn from(result: Result<Value, ControlError>) -> Self {
        match result {
            Ok(result) => Self::Ok { result },
            Err(error) => Self::Error { error },
        }
    }
}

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
        self.stream.set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(bytes).map_err(timeout_error)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(remaining(self.deadline)?))?;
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
        Self(BufReader::new(DeadlineStream { stream, deadline: Instant::now() }))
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

pub fn decode_request(bytes: &[u8]) -> Result<ControlRequest, ControlError> {
    // Check the version before interpreting any v1 method or parameters.
    #[derive(Deserialize)]
    struct Header {
        protocol_version: u32,
        method: String,
        #[serde(default)]
        params: Option<serde::de::IgnoredAny>,
    }
    let invalid = |e: serde_json::Error| ControlError::new("invalid_request", e.to_string());
    let header: Header = serde_json::from_slice(bytes).map_err(invalid)?;
    if header.protocol_version != PROTOCOL_VERSION {
        return Err(ControlError::new(
            "unsupported_version",
            "expected control protocol version 1",
        ));
    }
    // A unit decode of the method tag distinguishes an unknown method from
    // invalid known parameters without duplicating the list of method names.
    let tag = serde_json::json!({"method": header.method});
    if matches!(
        serde_json::from_value::<ControlRequest>(tag),
        Ok(ControlRequest::Unknown)
    ) {
        return Err(ControlError::new(
            "unknown_method",
            "unknown control method",
        ));
    }
    if header.method == "runtime.start" && header.params.is_none() {
        return Ok(ControlRequest::Start(StartParams::default()));
    }
    if header.method == "observations.query" && header.params.is_none() {
        return Ok(ControlRequest::Observations(ObservationsQueryParams::default()));
    }
    if header.method == "observations.activity_page" && header.params.is_none() {
        return Ok(ControlRequest::ActivityPage(ActivityPageParams::default()));
    }
    let frame: RequestFrame = serde_json::from_slice(bytes).map_err(invalid)?;
    Ok(frame.request)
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

#[derive(Clone, Debug)]
pub struct ControlClient {
    path: PathBuf,
    timeouts: Timeouts,
}

impl ControlClient {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self::with_timeouts(path, Timeouts::default())
    }

    pub fn with_timeouts(path: impl Into<PathBuf>, timeouts: Timeouts) -> Self {
        Self {
            path: path.into(),
            timeouts,
        }
    }

    fn call<T: DeserializeOwned>(&self, request: ControlRequest) -> Result<T, ClientError> {
        let stream = connect_socket(&self.path, self.timeouts.connect)?;
        write_socket_frame(
            &stream,
            self.timeouts.write,
            &RequestFrame {
                protocol_version: PROTOCOL_VERSION,
                request,
            },
        )?;
        let reply = SocketFrameReader::new(stream).read(self.timeouts.read)?
            .ok_or_else(|| ClientError::Transport(io::Error::from(io::ErrorKind::UnexpectedEof)))?;
        let frame: ResponseFrame = serde_json::from_slice(&reply)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        if frame.protocol_version != PROTOCOL_VERSION {
            return Err(ClientError::Protocol(format!(
                "unsupported reply version {}",
                frame.protocol_version
            )));
        }
        match frame.response {
            ControlResponse::Ok { result } => serde_json::from_value(result)
                .map_err(|error| ClientError::Protocol(error.to_string())),
            ControlResponse::Error {
                error: ControlError { code, message },
            } => Err(ClientError::Remote { code, message }),
        }
    }

    pub fn ping(&self) -> Result<Health, ClientError> {
        self.call(ControlRequest::Ping)
    }
    pub fn status(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Status)
    }
    pub fn start(
        &self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Start(StartParams { profile }))
    }
    pub fn stop(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Stop)
    }
    pub fn pause(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Pause)
    }
    pub fn resume(&self) -> Result<ControlRuntimeStatus, ClientError> {
        self.call(ControlRequest::Resume)
    }
    pub fn rules_export(&self) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesExport)
    }
    pub fn rules_export_reply(&self) -> Result<RulesExportReply, ClientError> {
        self.call(ControlRequest::RulesExport)
    }
    pub fn rules_import(
        &self,
        expected_saved_revision: u64,
        document: Value,
    ) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesImport {
            expected_saved_revision,
            document,
        })
    }
    pub fn rules_import_reply(
        &self,
        expected_saved_revision: u64,
        document: &RuleDocument,
    ) -> Result<RulesImportReply, ClientError> {
        let value = serde_json::to_value(document)
            .map_err(|error| ClientError::Protocol(error.to_string()))?;
        self.rules_import_value_reply(expected_saved_revision, value)
    }
    pub fn rules_import_value_reply(
        &self,
        expected_saved_revision: u64,
        document: Value,
    ) -> Result<RulesImportReply, ClientError> {
        self.call(ControlRequest::RulesImport {
            expected_saved_revision,
            document,
        })
    }
    pub fn rules_clear(&self, expected_saved_revision: u64) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesClear {
            expected_saved_revision,
        })
    }
    pub fn rules_clear_reply(
        &self,
        expected_saved_revision: u64,
    ) -> Result<RulesClearReply, ClientError> {
        self.call(ControlRequest::RulesClear {
            expected_saved_revision,
        })
    }
    pub fn rules_set_dns(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u32>,
    ) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        })
    }
    pub fn rules_set_dns_reply(
        &self,
        expected_saved_revision: u64,
        enabled: bool,
        address: Option<String>,
        port: Option<u32>,
    ) -> Result<RulesSetDnsReply, ClientError> {
        self.call(ControlRequest::RulesSetDns {
            expected_saved_revision,
            enabled,
            address,
            port,
        })
    }
    pub fn rules_set_network_gate(
        &self,
        expected_saved_revision: u64,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<Value, ClientError> {
        self.call(ControlRequest::RulesSetNetworkGate {
            expected_saved_revision,
            uid,
            network_context,
            blocked,
        })
    }
    pub fn rules_set_network_gate_reply(
        &self,
        expected_saved_revision: u64,
        uid: u32,
        network_context: NetworkContext,
        blocked: bool,
    ) -> Result<RulesSetNetworkGateReply, ClientError> {
        self.call(ControlRequest::RulesSetNetworkGate {
            expected_saved_revision,
            uid,
            network_context,
            blocked,
        })
    }
    pub fn observations(&self, cursor: u32) -> Result<Value, ClientError> {
        self.call(ControlRequest::Observations(ObservationsQueryParams { cursor }))
    }
    pub fn activity_page(
        &self,
        params: ActivityPageParams,
    ) -> Result<ActivityPageResponse, ClientError> {
        self.call(ControlRequest::ActivityPage(params))
    }
}

/// Connect with a finite admission deadline even when the listen queue is full.
pub fn connect_socket(
    path: &Path,
    timeout: Duration,
) -> io::Result<std::os::unix::net::UnixStream> {
    connect::unix_connect(path, timeout)
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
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
        assert!(matches!(write_socket_frame(&writer, Duration::from_millis(100),
            &"x".repeat(MAX_FRAME_BYTES - 2)),
            Err(FrameError::Io(error)) if error.kind() == io::ErrorKind::TimedOut));
        assert!(started.elapsed() < Duration::from_millis(500));
    }
}
