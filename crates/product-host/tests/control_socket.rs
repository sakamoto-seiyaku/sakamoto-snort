use sakamoto_control_ipc::{
    read_frame, ControlClient, ControlError, ControlRequest, RuntimeState,
    MAX_FRAME_BYTES,
};
use sakamoto_control_ipc::transport::unix::ControlServer;
use sakamoto_product_core_lib::observation::{Attribution, FlowRecord};
use sakamoto_product_core_lib::observation_store::ObservationStore;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// Prevent a sibling thread's fork()..execve() from transiently duplicating an
// O_CLOEXEC listener FD across drop(stale) -> ControlServer::bind() under load.
static FORK_GUARD: RwLock<()> = RwLock::new(());

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("s344-{}-{label}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

use std::os::unix::fs::DirBuilderExt;

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn backend(_: ControlRequest) -> Result<Value, ControlError> {
    Err(ControlError::new(
        "not_supported_in_transport_test",
        "transport test",
    ))
}

#[test]
fn binding_reuses_only_defunct_sockets_and_cleanup_keeps_replacement_inode() {
    let tmp = Scratch::new("bind");
    let path = tmp.0.join("control.sock");
    fs::write(&path, "keep").unwrap();
    assert!(ControlServer::bind(&path, "test", &[], backend).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
    fs::remove_file(&path).unwrap();

    let _fork = FORK_GUARD.read().unwrap();
    let stale = UnixListener::bind(&path).unwrap();
    assert!(ControlServer::bind(&path, "test", &[], backend).is_err());
    drop(stale);
    let mut server = ControlServer::bind(&path, "test", &[], backend).unwrap();
    drop(_fork);
    assert_eq!(
        fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(ControlServer::bind(&path, "test", &[], backend).is_err());
    assert_eq!(ControlClient::new(&path).ping().unwrap().backend, "test");

    let first = ExclusiveConnection::new(&path);
    fs::rename(&path, tmp.0.join("old.sock")).unwrap();
    let _replacement = UnixListener::bind(&path).unwrap();
    assert!(server.shutdown());
    assert!(path.exists());
    first.assert_closed();
}

#[test]
fn cleanup_uses_the_pinned_directory_and_rejects_an_unsafe_ancestor() {
    let tmp = Scratch::new("parent");
    let parent = tmp.0.join("parent");
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let path = parent.join("control.sock");
    let mut server = ControlServer::bind(&path, "test", &[], backend).unwrap();
    let moved = tmp.0.join("moved");
    fs::rename(&parent, &moved).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let _replacement = UnixListener::bind(&path).unwrap();
    assert!(server.shutdown());
    assert!(path.exists());
    assert!(!moved.join("control.sock").exists());
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
    let nested = parent.join("nested");
    fs::DirBuilder::new().mode(0o700).create(&nested).unwrap();
    assert!(ControlServer::bind(&nested.join("control.sock"), "test", &[], backend).is_err());
}

struct ExclusiveConnection(UnixStream);

impl ExclusiveConnection {
    fn new(path: &std::path::Path) -> Self {
        let mut stream = UnixStream::connect(path).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for _ in 0..2 {
            stream
                .write_all(b"{\"protocol_version\":1,\"method\":\"health.ping\"}\n")
                .unwrap();
            let reply = read_frame(&mut BufReader::new(&stream)).unwrap().unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&reply).unwrap()["result"]["protocol_version"],
                1
            );
        }
        Self(stream)
    }

    fn assert_closed(self) {
        assert!(read_frame(&mut BufReader::new(self.0)).unwrap().is_none());
    }
}

#[test]
fn clients_can_overlap_and_an_overlong_frame_is_rejected_and_closed() {
    let tmp = Scratch::new("clients");
    let path = tmp.0.join("control.sock");
    let _server = ControlServer::bind(&path, "test", &[], backend).unwrap();
    let idle = ExclusiveConnection::new(&path);
    std::thread::scope(|scope| {
        let clients: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    assert_eq!(ControlClient::new(&path).ping().unwrap().backend, "test");
                })
            })
            .collect();
        for thread in clients {
            thread.join().unwrap();
        }
    });
    let mut large = UnixStream::connect(&path).unwrap();
    large
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    large.write_all(&vec![b'x'; MAX_FRAME_BYTES + 1]).unwrap();
    let mut reader = BufReader::new(large);
    let response: Value =
        serde_json::from_slice(&read_frame(&mut reader).unwrap().unwrap()).unwrap();
    assert_eq!(response["error"]["code"], "frame_too_large");
    assert!(read_frame(&mut reader).unwrap().is_none());
    drop(idle);
}

struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

#[test]
fn real_cli_daemon_reads_committed_sqlite_offline_and_cleans_up_on_both_signals() {
    let tmp = Scratch::new("signal");
    let binary = env!("CARGO_BIN_EXE_sakamoto-product-core-host");
    let socket = tmp.0.join("control.sock");
    let ready = tmp.0.join("ready");
    let db = tmp.0.join("overall.json");
    let at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64;
    let mut observation = ObservationStore::open(&db).unwrap();
    observation
        .consume(
            &[FlowRecord {
                generation: 5,
                slot: 1,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: at,
                first_seen: 1,
                last_seen: 1,
                packets: [2, 0],
                bytes: [128, 0],
                ended: true,
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: at,
                        policy_generation: 5,
                        policy_revision: 1,
                        policy_hash: 9,
                        uid: 42,
                        winner: 65537,
                        name: "s344-offline".into(),
                        declared_action: 1,
                        actual_action: 1,
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                ..Default::default()
            }],
            at,
        )
        .unwrap();
    observation.flush().unwrap();
    drop(observation);
    assert_eq!(
        ObservationStore::query_saved(&db).unwrap()["packets"],
        json!([2, 0])
    );

    for signal in ["-INT", "-TERM"] {
        let mut daemon = {
            let _fork = FORK_GUARD.write().unwrap();
            Daemon(
                Command::new(binary)
                    .arg("serve-control")
                    .arg("--socket")
                    .arg(&socket)
                    .arg("--observation-store")
                    .arg(&db)
                    .arg("--ready-file")
                    .arg(&ready)
                    .spawn()
                    .unwrap(),
            )
        };
        let client = ControlClient::new(&socket);
        let deadline = Instant::now() + Duration::from_secs(4);
        while !ready.exists() && Instant::now() < deadline {
            assert!(daemon.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            fs::read_to_string(&ready).unwrap().trim(),
            daemon.0.id().to_string()
        );
        assert_eq!(client.ping().unwrap().server_pid, daemon.0.id());
        assert_eq!(client.status().unwrap().state, RuntimeState::Stopped);
        let exported = client.rules_export().expect("offline rules.export succeeds");
        assert_eq!(exported["stage"], "vpp");
        assert_eq!(exported["result"], 0);
        assert!(exported["saved_revision"].as_u64().unwrap_or(0) >= 1);
        assert_eq!(exported["active_revision"], 0);
        let observation = client.observations(7).unwrap();
        assert_eq!(observation["capture_state"], "stopped");
        assert_eq!(
            observation["consumer"]["persistent"]["packets"],
            json!([2, 0])
        );

        let output = {
            let child = {
                let _fork = FORK_GUARD.write().unwrap();
                Command::new(binary)
                    .args(["control", "--socket"])
                    .arg(&socket)
                    .arg("status")
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .unwrap()
            };
            child.wait_with_output().unwrap()
        };
        assert!(output.status.success());
        assert_eq!(
            serde_json::from_slice::<Value>(&output.stdout).unwrap()["state"],
            "stopped"
        );

        let mut killer = {
            let _fork = FORK_GUARD.write().unwrap();
            Command::new("kill")
                .args([signal, &daemon.0.id().to_string()])
                .spawn()
                .unwrap()
        };
        assert!(killer.wait().unwrap().success());
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "daemon did not exit for {signal}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!socket.exists());
        fs::remove_file(&ready).unwrap();
    }
}

#[test]
fn shutdown_drains_an_rpc_already_dispatched() {
    let tmp = Scratch::new("drain");
    let path = tmp.0.join("control.sock");
    let (entered, wait) = std::sync::mpsc::channel();
    let (finish, pending) = std::sync::mpsc::channel();
    let pending = std::sync::Mutex::new(pending);
    let mut server = ControlServer::bind(&path, "test", &[], move |_| {
        entered.send(()).unwrap();
        pending
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        Ok(json!({"saved":true}))
    })
    .unwrap();
    let client = ControlClient::new(&path);
    let rpc = std::thread::spawn(move || client.rules_export());
    wait.recv_timeout(Duration::from_secs(1)).unwrap();
    let shutdown = std::thread::spawn(move || server.shutdown());
    finish.send(()).unwrap();
    assert_eq!(rpc.join().unwrap().unwrap()["saved"], true);
    assert!(shutdown.join().unwrap());
    assert!(!path.exists());
}
