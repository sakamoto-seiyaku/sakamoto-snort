use sakamoto_control_ipc::transport::{ControlTransport, RequestFrame, ResponseFrame, Timeouts};
use sakamoto_control_ipc::{
    ClientError, ControlClient, ControlError, ControlRequest, ControlResponse, PROTOCOL_VERSION,
};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;

struct TestTransport;

impl ControlTransport for TestTransport {
    fn exchange(
        &self,
        request: &RequestFrame,
        timeouts: Timeouts,
    ) -> Result<ResponseFrame, ClientError> {
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
        let response = match &request.request {
            ControlRequest::Observations(params) => {
                assert_eq!(timeouts.connect, Duration::from_secs(1));
                assert_eq!(timeouts.read, Duration::from_secs(2));
                assert_eq!(timeouts.write, Duration::from_secs(3));
                ControlResponse::Ok {
                    result: json!({"cursor": params.cursor}),
                }
            }
            ControlRequest::Ping => {
                assert_eq!(timeouts.read, Timeouts::default().read);
                ControlResponse::Ok {
                    result: json!({"protocol_version": 1, "backend": "test", "server_pid": 42}),
                }
            }
            ControlRequest::Status => ControlResponse::Error {
                error: ControlError::new("busy", "wait"),
            },
            ControlRequest::RulesExport => {
                return Ok(ResponseFrame {
                    protocol_version: PROTOCOL_VERSION + 1,
                    response: ControlResponse::Ok { result: json!({}) },
                });
            }
            _ => panic!("unexpected request: {request:?}"),
        };
        Ok(ResponseFrame {
            protocol_version: PROTOCOL_VERSION,
            response,
        })
    }
}

#[test]
fn injected_transport_leaves_version_and_outcome_checks_to_client() {
    let client = ControlClient::with_transport(Arc::new(TestTransport));
    assert_eq!(client.ping().unwrap().server_pid, 42);
    assert!(matches!(
        client.status(),
        Err(ClientError::Remote { code, message }) if code == "busy" && message == "wait"
    ));
    assert!(matches!(
        client.rules_export(),
        Err(ClientError::Protocol(_))
    ));
}

#[test]
fn injected_transport_receives_request_parameters_and_individual_timeouts() {
    let client = ControlClient::with_transport_and_timeouts(
        Arc::new(TestTransport),
        Timeouts {
            connect: Duration::from_secs(1),
            read: Duration::from_secs(2),
            write: Duration::from_secs(3),
        },
    );
    assert_eq!(client.observations(17).unwrap(), json!({"cursor": 17}));
}
