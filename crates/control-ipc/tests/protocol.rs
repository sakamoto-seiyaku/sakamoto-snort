use sakamoto_control_ipc::{
    connect_socket, decode_request, read_frame, write_frame, ClientError, ControlClient,
    ControlRequest, FrameError, ResponseFrame, Timeouts, MAX_FRAME_BYTES,
};
use serde_json::json;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;

#[test]
fn decode_versions_methods_and_exact_unsigned_64bit() {
    let request = br#"{"protocol_version":1,"method":"rules.import","params":{"expected_saved_revision":18446744073709551615,"document":{"id":18446744073709551615}}}"#;
    let ControlRequest::RulesImport {
        expected_saved_revision,
        document,
    } = decode_request(request).unwrap()
    else {
        panic!("wrong method");
    };
    assert_eq!(expected_saved_revision, u64::MAX);
    assert_eq!(document["id"].as_u64(), Some(u64::MAX));
    let ControlRequest::Start(params) =
        decode_request(br#"{"protocol_version":1,"method":"runtime.start","params":{}}"#).unwrap()
    else {
        panic!("wrong method");
    };
    assert!(params.profile.is_none());
    assert!(
        matches!(decode_request(br#"{"protocol_version":1,"method":"runtime.start"}"#).unwrap(),
        ControlRequest::Start(params) if params.profile.is_none())
    );
    for (input, code) in [
        (
            r#"{"protocol_version":2,"method":"future","params":42}"#,
            "unsupported_version",
        ),
        (
            r#"{"protocol_version":1,"method":"rules.future"}"#,
            "unknown_method",
        ),
        (
            r#"{"protocol_version":1,"method":"rules.future","params":{"count":5}}"#,
            "unknown_method",
        ),
        (
            r#"{"protocol_version":1,"method":"observations.query","params":{"cursor":-1}}"#,
            "invalid_request",
        ),
        (
            r#"{"protocol_version":1,"protocol_version":1,"method":"status"}"#,
            "invalid_request",
        ),
    ] {
        assert_eq!(
            decode_request(input.as_bytes()).unwrap_err().code,
            code,
            "{input}"
        );
    }
    assert_eq!(decode_request(b"\xff").unwrap_err().code, "invalid_request");
}

#[test]
fn frame_bounds_include_exact_limit_and_do_not_consume_next_line() {
    let mut exact = vec![b'x'; MAX_FRAME_BYTES];
    exact.extend_from_slice(b"\n{}\n");
    let mut reader = BufReader::with_capacity(257, Cursor::new(exact));
    assert_eq!(
        read_frame(&mut reader).unwrap().unwrap().len(),
        MAX_FRAME_BYTES
    );
    assert_eq!(read_frame(&mut reader).unwrap().unwrap(), b"{}");
    assert!(read_frame(&mut reader).unwrap().is_none());
    assert!(matches!(
        read_frame(&mut Cursor::new(vec![b'x'; MAX_FRAME_BYTES + 1])),
        Err(FrameError::TooLarge)
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(b"{}")),
        Err(FrameError::Unterminated)
    ));
    let mut output = Vec::new();
    assert!(matches!(
        write_frame(&mut output, &"x".repeat(MAX_FRAME_BYTES)),
        Err(FrameError::TooLarge)
    ));
    assert!(output.is_empty());
}

struct SocketPath(PathBuf);

impl SocketPath {
    fn new(test: &str) -> Self {
        Self(std::env::temp_dir().join(format!("s344-protocol-{}-{test}.sock", std::process::id())))
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn client_round_trips_and_distinguishes_remote_and_protocol_errors() {
    let path = SocketPath::new("roundtrip");
    let listener = UnixListener::bind(&path.0).unwrap();
    let worker = std::thread::spawn(move || {
        for (request_kind, reply) in [
            (
                "ping",
                json!({"protocol_version":1,"outcome":"ok","result":{"protocol_version":1,"backend":"linux_host","server_pid":12}}),
            ),
            (
                "status",
                json!({"protocol_version":1,"outcome":"error","error":{"code":"busy","message":"wait"}}),
            ),
            (
                "status",
                json!({"protocol_version":2,"outcome":"ok","result":null}),
            ),
            (
                "status",
                json!({"protocol_version":1,"outcome":"ok","result":null}),
            ),
        ] {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            let decoded = decode_request(&request).unwrap();
            assert!(matches!(
                (request_kind, decoded),
                ("ping", ControlRequest::Ping) | ("status", ControlRequest::Status)
            ));
            let frame: ResponseFrame = serde_json::from_value(reply).unwrap();
            write_frame(&mut stream, &frame).unwrap();
        }
    });
    let client = ControlClient::new(&path.0);
    assert_eq!(client.ping().unwrap().server_pid, 12);
    assert!(matches!(client.status(), Err(ClientError::Remote { code, .. }) if code == "busy"));
    assert!(matches!(client.status(), Err(ClientError::Protocol(_))));
    assert!(matches!(client.status(), Err(ClientError::Protocol(_))));
    worker.join().unwrap();
}

#[test]
fn client_read_deadline_is_a_transport_error() {
    let path = SocketPath::new("timeout");
    let listener = UnixListener::bind(&path.0).unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
        stream.write_all(b"{").unwrap();
        std::thread::sleep(Duration::from_millis(100));
    });
    let client = ControlClient::with_timeouts(
        &path.0,
        Timeouts {
            read: Duration::from_millis(30),
            ..Timeouts::default()
        },
    );
    assert!(matches!(client.ping(), Err(ClientError::Transport(error))
        if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)));
    worker.join().unwrap();
}

#[test]
fn connect_deadline_applies_to_a_full_listen_queue() {
    let path = SocketPath::new("admission");
    let _listener = UnixListener::bind(&path.0).unwrap();
    let mut pending = Vec::new();
    // std listens with a finite backlog; retain every connection to saturate it.
    for _ in 0..8192 {
        match connect_socket(&path.0, Duration::from_millis(15)) {
            Ok(stream) => pending.push(stream),
            Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
                assert!(!pending.is_empty());
                return;
            }
            Err(error) => panic!("unexpected admission error: {error}"),
        }
    }
    panic!("listen backlog was not bounded");
}

#[test]
fn observations_cursor_defaults_to_zero() {
    for frame in [
        br#"{"protocol_version":1,"method":"observations.query"}"#.as_slice(),
        br#"{"protocol_version":1,"method":"observations.query","params":{}}"#,
    ] {
        assert!(matches!(
            sakamoto_control_ipc::decode_request(frame),
            Ok(sakamoto_control_ipc::ControlRequest::Observations(params)) if params.cursor == 0
        ));
    }
}

#[test]
fn activity_page_request_decodes_defaults_and_filters() {
    use sakamoto_control_ipc::{
        decode_request, ActivityKind, ControlRequest, DEFAULT_ACTIVITY_PAGE_LIMIT,
    };
    for frame in [
        br#"{"protocol_version":1,"method":"observations.activity_page"}"#.as_slice(),
        br#"{"protocol_version":1,"method":"observations.activity_page","params":{}}"#,
    ] {
        assert!(matches!(
            decode_request(frame),
            Ok(ControlRequest::ActivityPage(params))
                if params.kind == ActivityKind::Connections
                    && params.keyword.is_none()
                    && params.offset == 0
                    && params.limit == DEFAULT_ACTIVITY_PAGE_LIMIT
        ));
    }
    let dns_frame = br#"{"protocol_version":1,"method":"observations.activity_page","params":{"kind":"dns","keyword":"example.com","offset":20,"limit":50}}"#;
    let Ok(ControlRequest::ActivityPage(params)) = decode_request(dns_frame) else {
        panic!("expected ActivityPage request");
    };
    assert_eq!(params.kind, ActivityKind::Dns);
    assert_eq!(params.keyword.as_deref(), Some("example.com"));
    assert_eq!(params.offset, 20);
    assert_eq!(params.limit, 50);
}
