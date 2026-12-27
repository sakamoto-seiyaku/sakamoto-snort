use sakamoto_control_ipc::{
    connect_socket, decode_request, read_frame, write_frame, ClientError, ControlClient,
    ControlRequest, FrameError, ResponseFrame, RuleDocumentV2, Timeouts, MAX_FRAME_BYTES,
};
use serde_json::json;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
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
    check_read_deadline("timeout-partial", Duration::from_millis(120), true);
}

#[test]
fn client_read_deadline_without_response_is_a_transport_error() {
    check_read_deadline("timeout-silent", Duration::from_millis(40), false);
}

fn check_read_deadline(name: &str, read: Duration, partial_frame: bool) {
    let path = SocketPath::new(name);
    let listener = UnixListener::bind(&path.0).unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (sent_tx, sent_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let request = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
        assert!(matches!(
            decode_request(&request).unwrap(),
            ControlRequest::Ping
        ));
        if partial_frame {
            stream.write_all(b"{").unwrap();
            stream.flush().unwrap();
            sent_tx.send(()).unwrap();
        }
        // Keep the response open until the client reports its own deadline.
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    });
    ready_rx.recv().unwrap();
    let client = ControlClient::with_timeouts(
        &path.0,
        Timeouts {
            read,
            ..Timeouts::default()
        },
    );
    assert!(matches!(client.ping(), Err(ClientError::Transport(error))
        if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)));
    if partial_frame {
        assert!(
            sent_rx.try_recv().is_ok(),
            "partial frame not sent before timeout"
        );
    }
    done_tx.send(()).unwrap();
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

#[test]
fn typed_rules_client_roundtrips_all_five_endpoints_and_conflict_receipts() {
    use sakamoto_control_ipc::{
        ControlResponse, DnsEndpointState, NetworkContext, RuleConfigResultCode, RuleDocument,
        RuleOperationErrorKind, RulesDocumentReply, RulesMutationReply, RulesVppDocumentReply,
        PROTOCOL_VERSION, RULE_CONFIG_COMPILE, RULE_CONFIG_CONFLICT, RULE_CONFIG_OK,
    };
    let ok_frame = |value: serde_json::Value| ResponseFrame {
        protocol_version: PROTOCOL_VERSION,
        response: ControlResponse::Ok { result: value },
    };

    let path = SocketPath::new("typed-rules");
    let listener = UnixListener::bind(&path.0).unwrap();
    let high_rev = 18_446_744_073_709_551_610u64;
    let worker = std::thread::spawn(move || {
        // 1. rules.export -> Vpp reply with full u64 revision and saved/active DNS
        {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert!(matches!(
                decode_request(&req).unwrap(),
                ControlRequest::RulesExport
            ));
            let reply = RulesDocumentReply::Vpp(RulesVppDocumentReply {
                generation: 9,
                saved_revision: high_rev,
                active_revision: high_rev,
                result: RULE_CONFIG_OK,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                active_versions: vec!["18364758544493051906".into()],
                dns: Some(DnsEndpointState {
                    enabled: true,
                    address: Some("1.1.1.1".into()),
                    port: 53,
                }),
                dns_spec: None,
                dns_assoc_enforcement_enabled: false,
                dns_spec_applied: false,
                dns_spec_digest: None,
                forward_protection_enabled: false,
                over_budget_fail_closed: true,
                active_dns: Some(DnsEndpointState {
                    enabled: false,
                    address: None,
                    port: 0,
                }),
                configuration: Some(RuleDocumentV2::empty()),
                export_error: None,
            });
            write_frame(
                &mut stream,
                &ok_frame(serde_json::to_value(reply).unwrap()),
            )
            .unwrap();
        }
        // 2. rules.import -> RevisionConflict receipt
        {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert!(matches!(
                decode_request(&req).unwrap(),
                ControlRequest::RulesImport { expected_saved_revision, .. }
                    if expected_saved_revision == high_rev
            ));
            let reply = RulesDocumentReply::Vpp(RulesVppDocumentReply {
                generation: 9,
                saved_revision: high_rev + 1,
                active_revision: high_rev + 1,
                result: RULE_CONFIG_CONFLICT,
                save_error: RULE_CONFIG_CONFLICT,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                active_versions: vec![],
                dns: None,
                dns_spec: None,
                dns_assoc_enforcement_enabled: false,
                dns_spec_applied: false,
                dns_spec_digest: None,
                forward_protection_enabled: false,
                over_budget_fail_closed: true,
                active_dns: None,
                configuration: Some(RuleDocumentV2::empty()),
                export_error: None,
            });
            write_frame(
                &mut stream,
                &ok_frame(serde_json::to_value(reply).unwrap()),
            )
            .unwrap();
        }
        // 3. rules.clear -> compile error receipt
        {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert!(matches!(
                decode_request(&req).unwrap(),
                ControlRequest::RulesClear { expected_saved_revision }
                    if expected_saved_revision == high_rev + 1
            ));
            let reply = RulesMutationReply {
                generation: 9,
                saved_revision: high_rev + 2,
                active_revision: high_rev + 1,
                result: RULE_CONFIG_COMPILE,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_COMPILE,
                error_index: 3,
                compiler_status: 11,
                saved_rule_count: 0,
                active_rule_count: 1,
                dns: None,
                active_dns: None,
                ..RulesMutationReply::default()
            };
            write_frame(
                &mut stream,
                &ok_frame(serde_json::to_value(reply).unwrap()),
            )
            .unwrap();
        }
        // 4. rules.set_dns -> ok
        {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert!(matches!(
                decode_request(&req).unwrap(),
                ControlRequest::RulesSetDns { enabled: true, port: Some(5353), .. }
            ));
            let reply = RulesMutationReply {
                generation: 9,
                saved_revision: high_rev + 3,
                active_revision: high_rev + 3,
                result: RULE_CONFIG_OK,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                saved_rule_count: 0,
                active_rule_count: 0,
                dns: Some(DnsEndpointState {
                    enabled: true,
                    address: Some("9.9.9.9".into()),
                    port: 5353,
                }),
                active_dns: Some(DnsEndpointState {
                    enabled: true,
                    address: Some("9.9.9.9".into()),
                    port: 5353,
                }),
                ..RulesMutationReply::default()
            };
            write_frame(
                &mut stream,
                &ok_frame(serde_json::to_value(reply).unwrap()),
            )
            .unwrap();
        }
        // 5. rules.set_network_gate -> ok
        {
            let (mut stream, _) = listener.accept().unwrap();
            let req = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert!(matches!(
                decode_request(&req).unwrap(),
                ControlRequest::RulesSetNetworkGate {
                    subject: Some(ref s),
                    network_context: NetworkContext::Wifi,
                    blocked: true,
                    ..
                } if s == "linux.uid:10042"
            ));
            let reply = RulesMutationReply {
                generation: 9,
                saved_revision: high_rev + 4,
                active_revision: high_rev + 4,
                result: RULE_CONFIG_OK,
                save_error: RULE_CONFIG_OK,
                compile_error: RULE_CONFIG_OK,
                error_index: u32::MAX,
                compiler_status: 0,
                saved_rule_count: 1,
                active_rule_count: 1,
                dns: None,
                active_dns: None,
                ..RulesMutationReply::default()
            };
            write_frame(
                &mut stream,
                &ok_frame(serde_json::to_value(reply).unwrap()),
            )
            .unwrap();
        }
    });

    let client = ControlClient::new(&path.0);
    let export = client.rules_export_reply().unwrap();
    let vpp = export.check_ok().unwrap();
    assert_eq!(vpp.saved_revision, high_rev);
    assert_eq!(vpp.dns.as_ref().unwrap().address.as_deref(), Some("1.1.1.1"));
    assert!(!vpp.active_dns.as_ref().unwrap().enabled);

    let import = client
        .rules_import_reply(high_rev, &RuleDocument::empty())
        .unwrap();
    let conflict = import.check_ok().unwrap_err();
    assert_eq!(conflict.kind, RuleOperationErrorKind::RevisionConflict);
    assert_eq!(conflict.result, RuleConfigResultCode::Conflict);

    let cleared = client.rules_clear_reply(high_rev + 1).unwrap();
    assert!(!cleared.is_applied());
    let compile_err = cleared.check_ok().unwrap_err();
    assert_eq!(compile_err.kind, RuleOperationErrorKind::CompileFailed);
    assert_eq!(compile_err.error_index, 3);
    assert_eq!(compile_err.compiler_status, 11);

    let dns_set = client
        .rules_set_dns_reply(high_rev + 2, true, Some("9.9.9.9".into()), Some(5353))
        .unwrap();
    assert!(dns_set.check_ok().is_ok());
    assert!(dns_set.is_applied());
    assert_eq!(dns_set.active_dns.as_ref().unwrap().port, 5353);

    let gate = client
        .rules_set_network_gate_reply(high_rev + 3, "linux.uid:10042", NetworkContext::Wifi, true)
        .unwrap();
    assert!(gate.check_ok().is_ok());
    assert_eq!(gate.saved_rule_count, 1);

    worker.join().unwrap();
}
