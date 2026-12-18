use sakamoto_control_ipc::transport::unix::ControlServer;
use sakamoto_product_core_lib::RequestDispatcher;
use nsh_engine::EngineConfig;
use nsh_testing::{DialogAnswer, Headless};
use sakamoto_control_ipc::{
    ControlError, ControlRequest, ControlRuntimeStatus, Platform, RuntimeProfile, RuntimeState,
};
use sakamoto_product_core_lib::control::{ControlBackend, ControlResult};
use sakamoto_product_core_lib::dns_observation::DnsRecord;
use sakamoto_product_core_lib::observation::{Attribution, FlowRecord, TargetNames};
use sakamoto_product_store::ObservationStore;
use sakamoto_product_core_lib::{
    export_rule_config, prepare_rule_import, DirectRule, DnsConfig, Domains, RuleConfigStatus,
    MAX_CONFIG_RULES,
};
use sakamoto_ui::{
    app_root, ControlClient, HostAction, HostActionError, HostActionResult, HostActions,
    PermissionRequirement, ProfileOption, ProfileSelector, Timeouts, UiCapabilities, UiContext,
};
use serde_json::{json, Value};
use std::fs;
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static TEST_LOCK: Mutex<()> = Mutex::new(());
static RUN_SEQ: AtomicU64 = AtomicU64::new(1);

struct SocketHarness {
    dir: PathBuf,
    sock: PathBuf,
    server: Option<ControlServer>,
}

impl SocketHarness {
    fn start(backend: MockBackend) -> Self {
        let dir = make_trusted_test_dir();
        let sock = dir.join("c.sock");
        let uid = fs::metadata(&dir).expect("stat test dir").uid();
        let backend = Mutex::new(backend);
        let server = ControlServer::bind(&sock, "test", &[uid], move |req| {
            backend.lock().unwrap().dispatch(req)
        })
        .expect("bind real ControlServer");
        Self {
            dir,
            sock,
            server: Some(server),
        }
    }
}

impl Drop for SocketHarness {
    fn drop(&mut self) {
        self.server.take();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn make_trusted_test_dir() -> PathBuf {
    let seq = RUN_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("s338-ui-{pid}-{seq}"));
    let _ = fs::remove_dir_all(&root);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .expect("create test socket dir");
    fs::canonicalize(&root).expect("canonicalize test socket dir")
}

#[derive(Clone)]
struct SharedBackendState {
    inner: Arc<Mutex<BackendData>>,
}

struct BackendData {
    status: ControlRuntimeStatus,
    saved_revision: u64,
    active_revision: u64,
    rules: Vec<DirectRule>,
    rule_names: Vec<(String, String)>,
    domains: Domains,
    list_names: Vec<(String, String)>,
    dns: DnsConfig,
    next_rule_version: u64,
    start_profiles: Vec<Option<RuntimeProfile>>,
}

impl SharedBackendState {
    fn new(platform: Platform, profile: RuntimeProfile) -> Self {
        let mut status = ControlRuntimeStatus::stopped(platform, profile, 0);
        status.health = "stopped".to_string();
        status.policy_active_revision = Some(0);
        status.policy_effective_rules = Some(0);
        Self {
            inner: Arc::new(Mutex::new(BackendData {
                status,
                saved_revision: 0,
                active_revision: 0,
                rules: Vec::new(),
                rule_names: Vec::new(),
                domains: Domains::default(),
                list_names: Vec::new(),
                dns: DnsConfig::default(),
                next_rule_version: 1,
                start_profiles: Vec::new(),
            })),
        }
    }

    fn set_fault(&self, code: &str, message: &str) {
        let mut g = self.inner.lock().unwrap();
        g.status.state = RuntimeState::Error;
        g.status.health = "error".to_string();
        g.status.error_code = Some(code.to_string());
        g.status.error_message = Some(message.to_string());
    }

    fn bump_external_revision(&self) {
        let mut g = self.inner.lock().unwrap();
        g.saved_revision += 1;
        g.active_revision = g.saved_revision;
        g.status.policy_active_revision = Some(g.active_revision);
    }

    fn rule_count(&self) -> usize {
        self.inner.lock().unwrap().rules.len()
    }

    fn dns_config(&self) -> DnsConfig {
        self.inner.lock().unwrap().dns
    }

    fn start_profiles(&self) -> Vec<Option<RuntimeProfile>> {
        self.inner.lock().unwrap().start_profiles.clone()
    }
}

struct MockBackend {
    state: SharedBackendState,
    db_path: PathBuf,
}

impl MockBackend {
    fn new(state: SharedBackendState, db_path: PathBuf) -> Self {
        Self { state, db_path }
    }

    fn dns_json(cfg: DnsConfig) -> Value {
        let address = match cfg.family {
            4 => Some(
                std::net::Ipv4Addr::new(
                    cfg.address[0],
                    cfg.address[1],
                    cfg.address[2],
                    cfg.address[3],
                )
                .to_string(),
            ),
            6 => Some(std::net::Ipv6Addr::from(cfg.address).to_string()),
            _ => None,
        };
        json!({"enabled": cfg.enabled != 0, "address": address, "port": cfg.port})
    }

    fn build_rule_config_status(data: &BackendData, result: u32) -> Box<RuleConfigStatus> {
        let mut st = Box::new(RuleConfigStatus::default());
        st.generation = data.status.generation;
        st.saved_revision = data.saved_revision;
        st.active_revision = data.active_revision;
        st.result = result;
        st.error_index = u32::MAX;
        st.count = data.rules.len() as u32;
        st.active_count = data.rules.len() as u32;
        for (i, rule) in data.rules.iter().enumerate() {
            st.rules[i] = *rule;
            st.active_versions[i] = rule.version;
            if let Some((name, source)) = data.rule_names.get(i) {
                let nb = name.as_bytes();
                let sb = source.as_bytes();
                st.metadata.rules[i].name[..nb.len().min(63)]
                    .copy_from_slice(&nb[..nb.len().min(63)]);
                st.metadata.rules[i].source[..sb.len().min(127)]
                    .copy_from_slice(&sb[..sb.len().min(127)]);
            }
        }
        st.domains = data.domains;
        for (i, (name, source)) in data.list_names.iter().enumerate() {
            let nb = name.as_bytes();
            let sb = source.as_bytes();
            st.metadata.lists[i].name[..nb.len().min(63)].copy_from_slice(&nb[..nb.len().min(63)]);
            st.metadata.lists[i].source[..sb.len().min(127)]
                .copy_from_slice(&sb[..sb.len().min(127)]);
        }
        st.dns = data.dns;
        st.active_dns = data.dns;
        st
    }

    fn export_reply(data: &BackendData, result: u32) -> Value {
        let st = Self::build_rule_config_status(data, result);
        let (configuration, export_error) = match export_rule_config(&st)
            .and_then(|text| serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()))
        {
            Ok(doc) => (doc, Value::Null),
            Err(err) => (Value::Null, Value::String(err)),
        };
        json!({
            "stage": "vpp",
            "generation": st.generation,
            "saved_revision": st.saved_revision,
            "active_revision": st.active_revision,
            "result": st.result,
            "save_error": 0,
            "compile_error": 0,
            "error_index": u32::MAX,
            "compiler_status": 0,
            "dns": Self::dns_json(st.dns),
            "active_dns": Self::dns_json(st.active_dns),
            "configuration": configuration,
            "export_error": export_error,
        })
    }

    fn mutation_reply(data: &BackendData, result: u32) -> Value {
        json!({
            "generation": data.status.generation,
            "saved_revision": data.saved_revision,
            "active_revision": data.active_revision,
            "result": result,
            "save_error": 0,
            "compile_error": 0,
            "error_index": u32::MAX,
            "compiler_status": 0,
            "saved_rule_count": data.rules.len(),
            "active_rule_count": data.rules.len(),
            "dns": Self::dns_json(data.dns),
            "active_dns": Self::dns_json(data.dns),
        })
    }
}

impl ControlBackend for MockBackend {
    fn status(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        Ok(self.state.inner.lock().unwrap().status.clone())
    }

    fn start(
        &mut self,
        profile: Option<RuntimeProfile>,
    ) -> Result<ControlRuntimeStatus, ControlError> {
        let mut g = self.state.inner.lock().unwrap();
        g.start_profiles.push(profile);
        if let Some(p) = profile {
            g.status.profile = p;
        }
        g.status.state = RuntimeState::Running;
        g.status.generation += 1;
        g.status.core_ready = true;
        g.status.adapter_available = true;
        g.status.protection_running = true;
        g.status.health = "healthy".to_string();
        g.status.error_code = None;
        g.status.error_message = None;
        Ok(g.status.clone())
    }

    fn stop(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        let mut g = self.state.inner.lock().unwrap();
        g.status.state = RuntimeState::Stopped;
        g.status.protection_running = false;
        g.status.health = "stopped".to_string();
        Ok(g.status.clone())
    }

    fn pause(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        let mut g = self.state.inner.lock().unwrap();
        g.status.state = RuntimeState::Stopped;
        g.status.protection_running = false;
        g.status.health = "paused".to_string();
        Ok(g.status.clone())
    }

    fn resume(&mut self) -> Result<ControlRuntimeStatus, ControlError> {
        let mut g = self.state.inner.lock().unwrap();
        g.status.state = RuntimeState::Running;
        g.status.protection_running = true;
        g.status.health = "healthy".to_string();
        Ok(g.status.clone())
    }

    fn active_core(&mut self) -> Option<&mut sakamoto_product_core_lib::ProductCore> {
        None
    }

    fn observation_store(&self) -> &Path {
        &self.db_path
    }

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        match request {
            ControlRequest::RulesExport => {
                let g = self.state.inner.lock().unwrap();
                Ok(Self::export_reply(&g, 0))
            }
            ControlRequest::RulesImport {
                expected_saved_revision,
                document,
            } => {
                let mut g = self.state.inner.lock().unwrap();
                if expected_saved_revision != g.saved_revision {
                    return Ok(Self::export_reply(&g, 2)); // CONFLICT
                }
                let text = document.to_string();
                let req = match prepare_rule_import(&text, expected_saved_revision) {
                    Ok(r) => r,
                    Err(error) => return Ok(json!({"stage": "prepare", "error": error})),
                };
                let count = req.count as usize;
                if count > MAX_CONFIG_RULES {
                    return Ok(Self::export_reply(&g, 7)); // EXHAUSTED
                }
                let mut rules = Vec::with_capacity(count);
                let mut rule_names = Vec::with_capacity(count);
                for i in 0..count {
                    let mut rule = req.rules[i];
                    if rule.version == 0 {
                        rule.version = g.next_rule_version;
                        g.next_rule_version += 1;
                    }
                    let name = cstr_prefix(&req.metadata.rules[i].name);
                    let source = cstr_prefix(&req.metadata.rules[i].source);
                    rules.push(rule);
                    rule_names.push((name, source));
                }
                let mut list_names = Vec::with_capacity(req.domains.list_count as usize);
                for i in 0..req.domains.list_count as usize {
                    list_names.push((
                        cstr_prefix(&req.metadata.lists[i].name),
                        cstr_prefix(&req.metadata.lists[i].source),
                    ));
                }
                g.rules = rules;
                g.rule_names = rule_names;
                g.domains = req.domains;
                g.list_names = list_names;
                g.saved_revision += 1;
                g.active_revision = g.saved_revision;
                g.status.policy_active_revision = Some(g.active_revision);
                g.status.policy_effective_rules = Some(g.rules.len() as u32);
                Ok(Self::export_reply(&g, 0))
            }
            ControlRequest::RulesClear {
                expected_saved_revision,
            } => {
                let mut g = self.state.inner.lock().unwrap();
                if expected_saved_revision != g.saved_revision {
                    return Ok(Self::mutation_reply(&g, 2));
                }
                g.rules.clear();
                g.rule_names.clear();
                g.domains = Domains::default();
                g.list_names.clear();
                g.saved_revision += 1;
                g.active_revision = g.saved_revision;
                g.status.policy_active_revision = Some(g.active_revision);
                g.status.policy_effective_rules = Some(0);
                Ok(Self::mutation_reply(&g, 0))
            }
            ControlRequest::RulesSetDns {
                expected_saved_revision,
                enabled,
                address,
                port,
            } => {
                let mut g = self.state.inner.lock().unwrap();
                if expected_saved_revision != g.saved_revision {
                    return Ok(Self::mutation_reply(&g, 2));
                }
                let mut dns = DnsConfig::default();
                if enabled {
                    let ip: IpAddr = address
                        .as_deref()
                        .unwrap_or("")
                        .parse()
                        .map_err(|_| ControlError::new("invalid_argument", "bad dns ip"))?;
                    dns.enabled = 1;
                    dns.port = port.unwrap_or(53);
                    match ip {
                        IpAddr::V4(v4) => {
                            dns.family = 4;
                            dns.address[..4].copy_from_slice(&v4.octets());
                        }
                        IpAddr::V6(v6) => {
                            dns.family = 6;
                            dns.address = v6.octets();
                        }
                    }
                }
                g.dns = dns;
                g.saved_revision += 1;
                g.active_revision = g.saved_revision;
                g.status.policy_active_revision = Some(g.active_revision);
                Ok(Self::mutation_reply(&g, 0))
            }
            ControlRequest::RulesSetNetworkGate {
                expected_saved_revision,
                uid,
                network_context,
                blocked,
            } => {
                let mut g = self.state.inner.lock().unwrap();
                if expected_saved_revision != g.saved_revision {
                    return Ok(Self::mutation_reply(&g, 2));
                }
                let mut rule = DirectRule {
                    version: g.next_rule_version,
                    uid,
                    network_context: network_context.platform_id(),
                    ifindex: u32::MAX,
                    action: if blocked { 2 } else { 1 },
                    source_port_last: 65535,
                    destination_port_last: 65535,
                    ..Default::default()
                };
                g.next_rule_version += 1;
                let mut kept_rules = Vec::new();
                let mut kept_names = Vec::new();
                let data = &mut *g;
                for (r, n) in data.rules.drain(..).zip(data.rule_names.drain(..)) {
                    if !(r.uid == uid && r.network_context == network_context.platform_id()) {
                        kept_rules.push(r);
                        kept_names.push(n);
                    }
                }
                rule.priority = 100;
                kept_rules.push(rule);
                kept_names.push((format!("gate_{uid}"), "network-gate".into()));
                g.rules = kept_rules;
                g.rule_names = kept_names;
                g.saved_revision += 1;
                g.active_revision = g.saved_revision;
                g.status.policy_active_revision = Some(g.active_revision);
                g.status.policy_effective_rules = Some(g.rules.len() as u32);
                Ok(Self::mutation_reply(&g, 0))
            }
            other => {
                let store = self.observation_store().to_owned();
                sakamoto_product_core_lib::control::dispatch_management(other, None, &store)
            }
        }
    }
}

fn cstr_prefix(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn populate_sample_sqlite(db_path: &Path) {
    let mut store = ObservationStore::open(db_path).expect("open sqlite observation store");
    store.begin_generation(7).expect("begin generation");
    let base_us = 1_700_000_000_000_000u64;
    let flows: Vec<FlowRecord> = (0..32u32)
        .map(|i| {
            let mut tn = TargetNames::default();
            tn.available = true;
            tn.sni.name = Some(if i % 3 == 0 {
                format!("ads-{i}.tracker.example")
            } else {
                format!("api-{i}.service.example")
            });
            FlowRecord {
                generation: 7,
                slot: i,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: base_us + u64::from(i) * 1000,
                first_seen: 1,
                last_seen: 2,
                packets: [4, 2],
                bytes: [400, 200],
                ended: true,
                blocked: i % 5 == 0,
                end_reason: if i % 5 == 0 { 2 } else { 1 },
                uid: 10080 + (i % 3),
                network: 1,
                family: 4,
                protocol: 6,
                origin_device_direction: 3,
                ports: [40000 + (i as u16), 443],
                addresses: vec![10, 0, 0, 2, 93, 184, 216, (10 + i) as u8],
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: base_us + u64::from(i) * 1000,
                        policy_generation: 7,
                        policy_revision: 1,
                        policy_hash: 11,
                        uid: 10080 + (i % 3),
                        winner: 65537 + u64::from(i % 2),
                        name: if i % 5 == 0 {
                            "drop_tracker".into()
                        } else {
                            "allow_https".into()
                        },
                        declared_action: if i % 5 == 0 { 2 } else { 1 },
                        actual_action: if i % 5 == 0 { 2 } else { 1 },
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                target_names: Some(tn),
                ..Default::default()
            }
        })
        .collect();
    store.consume(&flows, base_us + 100_000).unwrap();

    let domains = [
        "ads.example.com",
        "metrics.tracker.net",
        "api.sakamoto.dev",
        "cdn.example.org",
        "telemetry.sample.io",
        "auth.service.test",
    ];
    let dns_rows: Vec<DnsRecord> = domains
        .iter()
        .enumerate()
        .map(|(i, domain)| DnsRecord {
            generation: 7,
            owner: 0,
            token: (i as u64) + 1,
            incarnation: 0,
            activity_utc_us: base_us + (i as u64) * 1000,
            uid: 10080,
            network: 1,
            slot: u32::MAX,
            id: 100 + i as u16,
            query_flags: 0x0100,
            qtype: 1,
            qclass: 1,
            source_port: 50000 + i as u16,
            resolver_port: 53,
            family: 4,
            protocol: 17,
            direction: 3,
            availability: 9,
            caller: 1,
            coverage: 1,
            declared_action: if i % 2 == 0 { 2 } else { 1 },
            actual_action: if i % 2 == 0 { 2 } else { 1 },
            domain_available: true,
            stage: 1,
            source_address: [10, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            resolver_address: [1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            rule_name: if i % 2 == 0 {
                "dns_drop".into()
            } else {
                "dns_allow".into()
            },
            name: (*domain).to_string(),
            ..Default::default()
        })
        .collect();
    store.consume_dns(&dns_rows, base_us + 200_000).unwrap();
    store.flush().unwrap();
    store.close().unwrap();
}

#[derive(Default)]
struct TestHost {
    events: Mutex<Vec<String>>,
}

impl HostActions for TestHost {
    fn execute(&self, action: HostAction) -> Result<HostActionResult, HostActionError> {
        self.events.lock().unwrap().push(action.0.into());
        Ok(HostActionResult::Completed)
    }
}

fn desktop_context(socket: &Path, timeout_secs: u64) -> UiContext {
    let timeout = Duration::from_secs(timeout_secs);
    UiContext {
        client: Arc::new(ControlClient::with_timeouts(
            socket,
            Timeouts {
                connect: timeout,
                read: timeout,
                write: timeout,
            },
        )),
        capabilities: UiCapabilities {
            host_name: "Linux 桌面 / 守护服务",
            description: "Headless desktop",
            endpoint: socket.display().to_string(),
            connected_label: "Unix Socket 已连接",
            unavailable_guidance: "请检查守护服务。",
            fault_guidance: "请检查日志。",
            health_ping: true,
            selector: None,
            permissions: &[],
            reconnect: None,
        },
        host_actions: Arc::new(TestHost::default()),
        refresh_interval: None,
    }
}

fn mobile_context(socket: &Path, host: Arc<TestHost>) -> UiContext {
    let mut context = desktop_context(socket, 3);
    context.host_actions = host;
    context.capabilities.host_name = "Android 独立后台服务 (:runtime)";
    context.capabilities.description = "Headless mobile";
    context.capabilities.reconnect = Some(HostAction("ensure_runtime_service"));
    context.capabilities.selector = Some(ProfileSelector {
        title: "Android 运行模式 (仅移动端)",
        description: "请选择运行模式。",
        options: &[
            ProfileOption {
                profile: RuntimeProfile::Root,
                label: "Root 模式 (NFQUEUE)",
                prepare: Some(HostAction("ensure_runtime_service")),
            },
            ProfileOption {
                profile: RuntimeProfile::Vpn,
                label: "VPN 模式 (免 Root)",
                prepare: Some(HostAction("prepare_vpn")),
            },
        ],
    });
    context.capabilities.permissions = &[PermissionRequirement {
        code: "root_authorization_required",
        title: "需要恢复 Root / KernelSU 授权",
        guidance: "请检查权限。",
        matches_message: None,
        prompt: None,
    }];
    context
}

fn start_headless_app(context: UiContext) -> Headless {
    let mut app =
        Headless::start(EngineConfig::new(app_root(context))).expect("start headless NSH app");
    app.set_viewport(nsh_core::Size::new(
        nsh_core::Points(430.0),
        nsh_core::Points(960.0),
    ))
    .ok();
    app
}

#[test]
fn slice1_unreachable_service_renders_clear_guidance() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = make_trusted_test_dir();
    let missing_sock = dir.join("missing.sock");
    let mut app = start_headless_app(desktop_context(&missing_sock, 2));
    app.wait_for_within("text:/后台服务不可达/", Duration::from_secs(5))
        .expect("should display unreachable alert");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn slice1_status_faults_lifecycle_and_platform_profile_toggle() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Android, RuntimeProfile::Root);
    state.set_fault(
        "root_authorization_required",
        "KernelSU root authorization missing",
    );
    let db_dir = make_trusted_test_dir();
    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_dir.join("obs.json")));

    let host = Arc::new(TestHost::default());
    let host_events = &host.events;
    let mut app = start_headless_app(mobile_context(&harness.sock, host.clone()));

    // Android shows fault banner for root_authorization_required + profile selector.
    app.wait_for_within(
        "text:/需要恢复 Root / KernelSU 授权/",
        Duration::from_secs(5),
    )
    .expect("root fault alert shown");
    assert!(
        app.shows("Android 运行模式 (仅移动端)"),
        "Android mode must show profile toggle"
    );

    // Switch to VPN profile, refresh status to confirm polling never resets user choice, then Start.
    app.press("text:/VPN 模式/").expect("select VPN profile");
    app.press("立即刷新")
        .expect("refresh status while VPN profile selected");
    app.wait(Duration::from_millis(200)).ok();
    app.press("启动防护").expect("press Start");
    app.wait_for_within("running / healthy", Duration::from_secs(5))
        .expect("running state rendered");
    assert!(
        app.shows("logical_hits=0 · actual_drops=0"),
        "Tab 1 should display logical_hits and actual_drops"
    );
    assert!(
        host_events
            .lock()
            .unwrap()
            .iter()
            .any(|e| e == "prepare_vpn"),
        "VPN profile start should request VPN permission via host hook"
    );
    assert_eq!(state.start_profiles(), vec![Some(RuntimeProfile::Vpn)]);

    // Pause -> Resume -> Stop lifecycle over real UDS.
    app.press("暂停拦截").expect("press Pause");
    app.wait_for_within("paused / paused", Duration::from_secs(5))
        .expect("paused state rendered");

    app.press("恢复拦截").expect("press Resume");
    app.wait_for_within("running / healthy", Duration::from_secs(5))
        .expect("resumed state rendered");

    app.press("停止防护").expect("press Stop");
    app.wait_for_within("stopped / stopped", Duration::from_secs(5))
        .expect("stopped state rendered");

    // Verify Linux hides Android-only profile selector.
    let second = SharedBackendState::new(Platform::Linux, RuntimeProfile::LinuxHost);
    let desktop = SocketHarness::start(MockBackend::new(second, db_dir.join("desktop.json")));
    let mut linux_app = start_headless_app(desktop_context(&desktop.sock, 3));
    linux_app
        .wait_for_within("Unix Socket 已连接", Duration::from_secs(5))
        .expect("linux connected");
    assert!(
        !linux_app.shows("Android 运行模式 (仅移动端)"),
        "Linux must NOT render Android Root/VPN profile toggle"
    );

    // Mounting another root must not replace the first root's client or action sink.
    state.set_fault("root_authorization_required", "first endpoint only");
    app.press("立即刷新").expect("refresh first root");
    app.wait_for_within(
        "text:/需要恢复 Root / KernelSU 授权/",
        Duration::from_secs(5),
    )
    .expect("first root still reads its own endpoint");
    state.set_fault("endpoint_failure", "first endpoint reconnected");
    app.press("重新连接 / 刷新").expect("reconnect first root");
    app.wait_for_within("text:/first endpoint reconnected/", Duration::from_secs(5))
        .expect("reconnect refresh completed");
    assert!(host_events
        .lock()
        .unwrap()
        .iter()
        .any(|e| e == "ensure_runtime_service"));
    assert!(linux_app.shows("stopped / stopped"));

    let _ = fs::remove_dir_all(&db_dir);
}

#[test]
fn slice2_rules_crud_gate_preset_conflict_and_clear_confirmation() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Linux, RuntimeProfile::LinuxHost);
    let db_dir = make_trusted_test_dir();
    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_dir.join("obs.json")));

    let mut app = start_headless_app(desktop_context(&harness.sock, 3));
    app.wait_for_within("Unix Socket 已连接", Duration::from_secs(5))
        .expect("connected");

    // Switch to Tab 2: 规则管理
    app.answer_dialogs_myself();
    app.press("规则管理").expect("switch to rules tab");
    app.wait_for_within("权威规则集 (VPP)", Duration::from_secs(5))
        .expect("rules tab rendered");

    // Create a user rule via form
    app.press("新增规则").expect("open create rule form");
    app.wait_for_within("规则名称（必填，如 拦截广告端口）", Duration::from_secs(5))
        .expect("create form visible");
    app.type_text("规则名称（必填，如 拦截广告端口）", "block_example")
        .expect("type rule name");
    app.clear("*").expect("clear default dst cidr");
    app.type_text(
        "目标 IP 或 CIDR（如 * 或 93.184.216.34/32）",
        "93.184.216.34/32",
    )
    .expect("type dst cidr");
    app.press("保存规则").expect("save rule");
    app.wait_for_within("text:/block_example/", Duration::from_secs(5))
        .expect("new rule persisted and rendered");
    assert_eq!(state.rule_count(), 1);

    // Apply preset pack (safe merge preserves existing user rule)
    app.press("应用标准规则包")
        .expect("apply sakamoto-standard-v1 preset");
    app.wait_for_within("text:/sakamoto-standard-v1/", Duration::from_secs(5))
        .expect("preset merged");
    assert!(
        state.rule_count() > 1 && state.rule_count() <= 256,
        "preset pack should preserve user rule and stay <= 256"
    );

    // App-level Network Gate toggle (Wi-Fi / Mobile / VPN)
    app.type_text("目标应用 UID（例如 10042）", "10123")
        .expect("type app uid");
    app.press("阻止 Wi-Fi").expect("submit network gate block");
    app.wait_for_within("text:/UID 10123/", Duration::from_secs(5))
        .expect("network gate saved");

    // Simulate external revision bump -> trigger conflict banner & reload recovery
    state.bump_external_revision();
    app.press("应用标准规则包")
        .expect("trigger expected_saved_revision conflict");
    app.wait_for_within("text:/修订号冲突|CONFLICT/", Duration::from_secs(5))
        .expect("conflict banner shown");
    app.press("重新加载规则").expect("reload latest rules");
    app.wait_for_within("text:/saved_revision=4/", Duration::from_secs(5))
        .expect("reloaded latest bumped revision");
    assert!(
        !app.shows("修订号冲突"),
        "conflict banner must be cleared after reload"
    );

    // Clear all rules requires explicit confirmation dialog
    app.press("清空全部规则")
        .expect("open clear confirm dialog");
    app.wait(Duration::from_millis(200)).ok();
    let dlg = app
        .pending_dialog()
        .expect("confirm dialog must be pending");
    assert!(dlg.title.as_deref().unwrap_or("").contains("确认清空"));
    app.answer_dialog(DialogAnswer::Press("取消".into()))
        .expect("cancel clear");
    app.wait(Duration::from_millis(200)).ok();
    assert!(state.rule_count() > 0, "cancel must not clear rules");

    app.press("清空全部规则")
        .expect("re-open clear confirm dialog");
    app.wait(Duration::from_millis(200)).ok();
    assert!(
        app.pending_dialog().is_some(),
        "confirm dialog must reopen before clear"
    );
    app.answer_dialog(DialogAnswer::Press("确认清空".into()))
        .expect("confirm clear");
    app.wait_for_within("text:/已清空|0\\/256 条/", Duration::from_secs(5))
        .expect("rules cleared");
    assert_eq!(state.rule_count(), 0);

    let _ = fs::remove_dir_all(&db_dir);
}

#[test]
fn slice3_activity_pagination_quick_rule_and_settings_dns_json() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Linux, RuntimeProfile::LinuxHost);
    let db_dir = make_trusted_test_dir();
    let db_path = db_dir.join("obs.json");
    populate_sample_sqlite(&db_path);
    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_path));

    let mut app = start_headless_app(desktop_context(&harness.sock, 3));
    app.wait_for_within("Unix Socket 已连接", Duration::from_secs(5))
        .expect("connected");

    // Switch to Tab 3: 活动记录
    app.press("活动记录").expect("switch to activity tab");
    app.wait_for_within("text:/共 32 条/", Duration::from_secs(5))
        .expect("paginated connection records loaded");

    // Paginate to page 2
    app.press("下一页").expect("next page");
    app.wait_for_within("text:/第 2\\/2 页/", Duration::from_secs(5))
        .expect("second page rendered");

    // Switch to DNS queries and filter by keyword
    app.press("DNS 查询 (DNS)").expect("switch to DNS kind");
    app.wait_for_within("text:/共 6 条/", Duration::from_secs(5))
        .expect("DNS records loaded");
    app.type_text("按域名 / IP / 端口 / UID / 规则过滤", "ads.example.com")
        .expect("type DNS keyword");
    app.press("筛选").expect("apply filter");
    app.wait_for_within("text:/ads\\.example\\.com/", Duration::from_secs(5))
        .expect("filtered DNS row shown");

    // Quick DROP from activity row -> creates valid rule merged via rules.import
    app.press("快捷拦截 (DROP)").expect("press quick DROP");
    app.wait_for_within("text:/已添加快捷规则|快捷规则/", Duration::from_secs(5))
        .expect("quick rule merged via rules.import");
    assert_eq!(state.rule_count(), 1, "quick rule persisted in backend");
    assert!(
        app.shows("权威规则集 (VPP)"),
        "quick rule opens the Rules tab"
    );

    // Switch to Tab 4: 设置
    app.press("设置").expect("switch to settings tab");
    app.wait_for_within("DNS 策略配置 (ADR-0007)", Duration::from_secs(5))
        .expect("settings tab rendered");

    // Verify default is system resolver, then save custom DNS proxy
    assert_eq!(state.dns_config().enabled, 0);
    app.press("label:启用自定义 DNS 代理")
        .expect("toggle custom DNS switch");
    app.wait_for_within(
        "上游 DNS IP（IPv4/IPv6，如 1.1.1.1 或 9.9.9.9）",
        Duration::from_secs(5),
    )
    .expect("DNS address input visible");
    app.type_text("上游 DNS IP（IPv4/IPv6，如 1.1.1.1 或 9.9.9.9）", "1.1.1.1")
        .expect("type upstream DNS IP");
    app.press("保存 DNS 配置").expect("save DNS config");
    app.wait_for_within("text:/已启用可选自定义 DNS 代理/", Duration::from_secs(5))
        .expect("DNS config saved");
    app.wait_for_within("代理 1.1.1.1:53", Duration::from_secs(5))
        .expect("saved/active DNS rendered");
    assert_eq!(state.dns_config().enabled, 1);
    assert_eq!(state.dns_config().port, 53);

    // JSON export & invalid import validation (error_index)
    app.press("导出 JSON")
        .expect("export sakamoto-config-v1 JSON");
    app.wait_for_within("text:/导出|saved_revision/", Duration::from_secs(5))
        .expect("JSON exported");

    app.clear("text:/sakamoto-config-v1/").ok();
    app.type_text(
        "在此查看导出的 JSON，或粘贴待导入的 sakamoto-config-v1 JSON",
        r#"{"format":"sakamoto-config-v1","rules":[{"name":"bad","source":"test","definition":"not valid rule"}],"groups":[],"edges":[],"bindings":[],"lists":[]}"#,
    )
    .expect("type invalid JSON rule");
    app.press("校验并导入 JSON").expect("submit invalid JSON");
    app.wait_for_within("text:/error_index|规则 #0/", Duration::from_secs(5))
        .expect("validation error reports error_index");

    // Diagnostics ping
    app.press("运行健康检查 (health.ping)").expect("press Ping");
    app.wait_for_within("text:/server_pid=/", Duration::from_secs(5))
        .expect("ping diagnostics updated with server_pid");

    let _ = fs::remove_dir_all(&db_dir);
}
