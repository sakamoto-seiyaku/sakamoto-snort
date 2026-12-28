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
use sakamoto_product_core_lib::{DnsConfig, PolicyAuthority};
use sakamoto_ui::{
    app_root, ControlClient, HostAction, HostActionError, HostActionResult, HostActions,
    PermissionRequirement, ProfileOption, ProfileSelector, Timeouts, UiCapabilities, UiContext,
};
use std::fs;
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
    policy: PolicyAuthority,
    policy_root: PathBuf,
    start_profiles: Vec<Option<RuntimeProfile>>,
}

impl Drop for BackendData {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.policy_root);
    }
}

impl SharedBackendState {
    fn new(platform: Platform, profile: RuntimeProfile) -> Self {
        let policy_root = make_trusted_test_dir();
        let policy = PolicyAuthority::open(
            policy_root.join("canonical-policy.json"),
            policy_root.join("skimg2"),
        )
        .expect("init test PolicyAuthority");
        let mut status = ControlRuntimeStatus::stopped(platform, profile, 0);
        status.health = "stopped".to_string();
        status.policy_active_revision = Some(policy.saved_revision());
        status.policy_effective_rules = Some(0);
        Self {
            inner: Arc::new(Mutex::new(BackendData {
                status,
                policy,
                policy_root,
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
        let rev = g.policy.saved_revision();
        let _ = g.policy.set_dns_simple(rev, false, None, None, None);
        g.status.policy_active_revision = Some(g.policy.saved_revision());
    }

    fn rule_count(&self) -> usize {
        let g = self.inner.lock().unwrap();
        g.policy.config().saved_rule_count()
    }

    fn dns_config(&self) -> DnsConfig {
        let g = self.inner.lock().unwrap();
        g.policy
            .config()
            .dns
            .to_c_dns_config()
            .unwrap_or_default()
    }

    fn start_profiles(&self) -> Vec<Option<RuntimeProfile>> {
        self.inner.lock().unwrap().start_profiles.clone()
    }
}

struct MockBackend {
    state: SharedBackendState,
    db_path: PathBuf,
    fallback_policy: PolicyAuthority,
    fallback_root: PathBuf,
}

impl Drop for MockBackend {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.fallback_root);
    }
}

impl MockBackend {
    fn new(state: SharedBackendState, db_path: PathBuf) -> Self {
        let fallback_root = make_trusted_test_dir();
        let fallback_policy = PolicyAuthority::open(
            fallback_root.join("canonical-policy.json"),
            fallback_root.join("skimg2"),
        )
        .expect("init fallback PolicyAuthority");
        Self {
            state,
            db_path,
            fallback_policy,
            fallback_root,
        }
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

    fn policy_authority_and_core(
        &mut self,
    ) -> (
        &mut PolicyAuthority,
        Option<&mut sakamoto_product_core_lib::ProductCore>,
    ) {
        (&mut self.fallback_policy, None)
    }

    fn observation_store(&self) -> &Path {
        &self.db_path
    }

    fn app_catalog(
        &mut self,
        params: &sakamoto_control_ipc::AppsCatalogParams,
    ) -> Result<sakamoto_control_ipc::AppsCatalogReply, ControlError> {
        use sakamoto_control_ipc::{
            compute_catalog_revision, filter_and_page_catalog, AppCatalogItem, AppCatalogKind,
            AppCatalogSource, AppsCatalogReply,
        };
        let items = vec![
            AppCatalogItem {
                uid: 10080,
                subject: "android.app:com.example.browser".into(),
                subject_id: sakamoto_control_ipc::subject::subject_id(
                    "android.app:com.example.browser",
                ),
                package: Some("com.example.browser".into()),
                label: "测试浏览器".into(),
                kind: AppCatalogKind::App,
                user_id: Some(0),
                profile: Some("personal".into()),
                available: true,
            },
            AppCatalogItem {
                uid: 10123,
                subject: "android.app:com.example.mail".into(),
                subject_id: sakamoto_control_ipc::subject::subject_id(
                    "android.app:com.example.mail",
                ),
                package: Some("com.example.mail".into()),
                label: "示例邮件".into(),
                kind: AppCatalogKind::App,
                user_id: Some(0),
                profile: Some("personal".into()),
                available: true,
            },
        ];
        let revision = compute_catalog_revision(&items);
        let platform = self.state.inner.lock().unwrap().status.platform;
        let snapshot = AppsCatalogReply {
            platform,
            revision,
            generated_at_us: 1_700_000_000_000,
            source: AppCatalogSource::Passwd,
            stale: false,
            truncated: false,
            total: items.len() as u32,
            items,
        };
        filter_and_page_catalog(snapshot, params)
    }

    fn management(&mut self, request: ControlRequest) -> ControlResult {
        let store = self.observation_store().to_owned();
        let is_export = matches!(request, ControlRequest::RulesExport);
        let mut g = self.state.inner.lock().unwrap();
        let mut res = sakamoto_product_core_lib::control::dispatch_management(
            request,
            None,
            &mut g.policy,
            &store,
        );
        if is_export {
            if let Ok(serde_json::Value::Object(ref mut map)) = res {
                map.insert(
                    "dns_spec_applied".to_string(),
                    serde_json::Value::Bool(g.status.protection_running),
                );
            }
        }
        g.status.policy_active_revision = Some(g.policy.saved_revision());
        g.status.policy_effective_rules = Some(g.policy.config().saved_rule_count() as u32);
        let fwd_enabled = g.policy.forward_protection_enabled();
        g.status.forward_protection_enabled = Some(fwd_enabled);
        g.status.over_budget_fail_closed = Some(g.policy.over_budget_fail_closed());
        g.status.forward_hook_state = Some(if matches!(g.status.profile, RuntimeProfile::Vpn) {
            "not_applicable_in_vpn_mode".to_string()
        } else if fwd_enabled {
            "active".to_string()
        } else {
            "inactive".to_string()
        });
        res
    }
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
    app.wait_for_within("权威规则集 (SKIMG002)", Duration::from_secs(5))
        .expect("rules tab rendered");
    app.wait_for_within("text:/已索引 2 项/", Duration::from_secs(5))
        .expect("apps catalog loaded into rule picker");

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

    // Apply curated 18k sakamoto-standard pack (safe merge preserves existing user rule)
    app.press("应用标准规则包")
        .expect("apply sakamoto-standard preset");
    app.wait_for_within("text:/标准规则模式已启用/", Duration::from_secs(5))
        .expect("standard pack merged");
    assert!(
        state.rule_count() == 4,
        "standard pack (3 rules) + user rule (1) should equal 4, got {}",
        state.rule_count()
    );

    // App-level Network Gate toggle (Wi-Fi / Mobile / VPN) via App Directory picker chip
    app.press("示例邮件 (10123)").expect("pick app from catalog");
    app.press("阻止 Wi-Fi").expect("submit network gate block");
    app.wait_for_within("text:/示例邮件 \\(UID 10123\\)/", Duration::from_secs(5))
        .expect("network gate saved with friendly app label");

    // Simulate external revision bump -> trigger conflict banner & reload recovery
    state.bump_external_revision();
    app.press("应用标准规则包")
        .expect("trigger expected_saved_revision conflict");
    app.wait_for_within("text:/修订号冲突|CONFLICT/", Duration::from_secs(5))
        .expect("conflict banner shown");
    app.press("重新同步 / Resync").expect("resync latest rules");
    app.wait_for_within("text:/saved_revision=5/", Duration::from_secs(5))
        .expect("reloaded latest bumped revision");
    assert!(
        !app.shows("版本修订冲突"),
        "conflict banner must be cleared after resync"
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
    app.wait_for_within("text:/已清空|0\\/65536 条/", Duration::from_secs(5))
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
    app.press("丢弃 (DROP)").expect("press quick DROP");
    app.wait_for_within("text:/已添加快捷规则|快捷规则/", Duration::from_secs(5))
        .expect("quick rule merged via rules.import");
    assert_eq!(state.rule_count(), 1, "quick rule persisted in backend");
    assert!(
        app.shows("权威规则集 (SKIMG002)"),
        "quick rule opens the Rules tab"
    );

    // Switch to Tab 4: 设置
    app.press("设置").expect("switch to settings tab");
    app.wait_for_within("加密 DNS 与解析策略 (DoT / DoH / ADR-0007)", Duration::from_secs(5))
        .expect("settings tab rendered");

    // Apply one-click encrypted DNS preset (Cloudflare DoT) then verify saved strategy
    app.press("应用所选加密 DNS 预设")
        .expect("apply encrypted DoT preset");
    app.wait_for_within("text:/已应用加密 DNS 预设/", Duration::from_secs(5))
        .expect("encrypted DNS preset saved");

    // Verify custom UDP DNS proxy toggle and save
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
    app.wait_for_within("text:/已启用可选自定义 UDP DNS 代理/", Duration::from_secs(5))
        .expect("DNS config saved");
    assert_eq!(state.dns_config().enabled, 1);
    assert_eq!(state.dns_config().port, 53);

    // JSON export & invalid import validation (error_index)
    app.press("导出 JSON")
        .expect("export sakamoto-config-v2 JSON");
    app.wait_for_within("text:/导出|saved_revision/", Duration::from_secs(5))
        .expect("JSON exported");

    app.clear("text:/sakamoto-config-v2/").ok();
    app.type_text(
        "在此查看导出的 JSON，或粘贴待导入的 sakamoto-config-v2 JSON",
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

#[test]
fn slice4_dns_preset_initial_sync_and_lifecycle_refreshes_applied_state() {
    use sakamoto_control_ipc::{build_dns_preset, DnsPresetMode};

    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Linux, RuntimeProfile::Root);
    // Pre-populate non-default Google DoH while runtime is stopped (offline).
    {
        let mut g = state.inner.lock().unwrap();
        g.status.state = RuntimeState::Stopped;
        g.status.protection_running = false;
        g.status.health = "stopped".to_string();
        let google_doh = build_dns_preset("google", DnsPresetMode::Doh).unwrap();
        let rev = g.policy.saved_revision();
        let reply = g
            .policy
            .set_dns_spec(rev, google_doh, None)
            .expect("seed google DoH");
        assert!(reply.saved_revision > rev, "seed google DoH: {reply:?}");
    }

    let db_dir = make_trusted_test_dir();
    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_dir.join("obs.json")));
    let mut app = start_headless_app(desktop_context(&harness.sock, 2));

    // Spec P1-3: Offline initial load on Tab 1 shows saved Google DoH as 待启动; starting
    // runtime must automatically refresh rules snapshot so Tab 1 updates to 已生效.
    app.wait_for_within("text:/待启动/", Duration::from_secs(5))
        .expect("offline DNS shows 待启动 on Tab 1");
    app.press("启动防护").expect("start runtime on Tab 1");
    app.wait_for_within("text:/已生效/", Duration::from_secs(5))
        .expect("starting runtime refreshes dns_spec_applied to 已生效 on Tab 1");

    // Spec P1-2: Switch to Tab 4; initial load must have synced preset chips to Google DoH
    // rather than default Cloudflare DoT, so pressing apply keeps Google DoH!
    app.press("设置").expect("switch to Settings tab");
    app.wait_for_within("text:/Google Public DNS.*DoH/", Duration::from_secs(5))
        .expect("Settings shows saved Google DoH");
    app.press("应用所选加密 DNS 预设")
        .expect("apply currently selected preset without clicking chips");
    app.wait_for_within("text:/已应用加密 DNS 预设: Google Public DNS/", Duration::from_secs(5))
        .expect("re-applying selected preset must preserve Google DoH, not overwrite with Cloudflare");

    // Reverse lifecycle check: Stop runtime on Tab 1 must immediately refresh dns_spec_applied to 待启动.
    app.press("状态开关").expect("switch back to Status tab");
    app.press("停止防护").expect("stop runtime on Tab 1");
    app.wait_for_within("text:/待启动/", Duration::from_secs(5))
        .expect("stopping runtime refreshes dns_spec_applied back to 待启动");

    let _ = fs::remove_dir_all(&db_dir);
}

#[test]
fn slice5_phase_d_v3_rules_activity_prefill_settings_and_status() {
    use sakamoto_control_ipc::protocol_catalog::{
        l7_protocol_catalog_bit, l7_protocol_id_from_name, PROTOCOL_ID_ECH_SEEN,
    };
    use sakamoto_control_ipc::{PolicyRuleV2, RuleActionV2, RuleDirectionV2};

    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Linux, RuntimeProfile::LinuxHost);

    // Seed a foreign-platform (Android) rule so we verify cross-platform preservation across UI edits.
    {
        let mut g = state.inner.lock().unwrap();
        let mut doc = g
            .policy
            .export_document(None)
            .vpp()
            .unwrap()
            .configuration
            .clone()
            .expect("initial v2 doc");
        let mut foreign = PolicyRuleV2::new("android_only_keep", "user");
        foreign.subject = Some("android.app:com.example.keep".into());
        foreign.direction = RuleDirectionV2::Outbound;
        foreign.action = RuleActionV2::Block;
        foreign.foreign_platform_inactive = true;
        doc.rules.push(foreign);
        let rev = g.policy.saved_revision();
        let text = serde_json::to_string(&doc).expect("serialize v2");
        let reply = g.policy.import_document(&text, rev, None);
        assert!(
            reply.vpp().unwrap().saved_revision > rev,
            "seed foreign rule: {reply:?}"
        );
        g.status.policy_active_revision = Some(g.policy.saved_revision());
        g.status.policy_effective_rules = Some(g.policy.config().saved_rule_count() as u32);
    }

    // Seed V3 activity records: one Forward TLS+ECH rate-limited LAN flow (uid=u32::MAX) + one plain HTTP flow.
    let db_dir = make_trusted_test_dir();
    let db_path = db_dir.join("obs-v3.json");
    {
        let mut store = ObservationStore::open(&db_path).expect("open obs store");
        store.begin_generation(9).expect("begin generation");
        let base_us = 1_710_000_000_000_000u64;
        let tls_bit = l7_protocol_catalog_bit(l7_protocol_id_from_name("tls").unwrap()).unwrap();
        let http_bit = l7_protocol_catalog_bit(l7_protocol_id_from_name("http").unwrap()).unwrap();
        let ech_bit = l7_protocol_catalog_bit(PROTOCOL_ID_ECH_SEEN).unwrap();

        let mut tn_tls = TargetNames::default();
        tn_tls.available = true;
        tn_tls.sni.name = Some("ech-edge.example.org".into());

        let mut tn_http = TargetNames::default();
        tn_http.available = true;
        tn_http.sni.name = Some("plain.example.net".into());

        let flows = vec![
            FlowRecord {
                generation: 9,
                slot: 1,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: base_us + 2000,
                first_seen: 1,
                last_seen: 2,
                packets: [8, 4],
                bytes: [1600, 800],
                ended: true,
                blocked: false,
                end_reason: 1,
                uid: u32::MAX,
                network: 1,
                family: 4,
                protocol: 6,
                origin_device_direction: 2, // FORWARD
                ports: [51234, 443],
                addresses: vec![192, 168, 43, 10, 93, 184, 216, 34],
                subject_id: sakamoto_control_ipc::subject::subject_id("device.ip:192.168.43.10"),
                subject_kind: 3, // SUBJECT_KIND_DEVICE
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: base_us + 2000,
                        policy_generation: 9,
                        policy_revision: 1,
                        policy_hash: 22,
                        uid: u32::MAX,
                        winner: 65538,
                        name: "lan_rate_cap".into(),
                        declared_action: 1,
                        actual_action: 2,
                        protocol_set: (1u64 << tls_bit) | (1u64 << ech_bit),
                        protocols_available: true,
                        scope_id: 7,
                        scope_drop_reason: 1, // rate_limited
                        subject_kind: 3, // SUBJECT_KIND_DEVICE
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                target_names: Some(tn_tls),
                ..Default::default()
            },
            FlowRecord {
                generation: 9,
                slot: 2,
                incarnation: 1,
                sequence: 1,
                activity_utc_us: base_us + 1000,
                first_seen: 1,
                last_seen: 2,
                packets: [4, 2],
                bytes: [400, 200],
                ended: true,
                blocked: false,
                end_reason: 1,
                uid: 10080,
                network: 1,
                family: 4,
                protocol: 6,
                origin_device_direction: 3, // OUTBOUND
                ports: [40001, 80],
                addresses: vec![10, 0, 0, 2, 93, 184, 216, 35],
                attribution: [
                    Attribution {
                        valid: true,
                        segment: 1,
                        activity_utc_us: base_us + 1000,
                        policy_generation: 9,
                        policy_revision: 1,
                        policy_hash: 22,
                        uid: 10080,
                        winner: 65537,
                        name: "allow_http".into(),
                        declared_action: 1,
                        actual_action: 1,
                        protocol_set: 1u64 << http_bit,
                        protocols_available: true,
                        ..Default::default()
                    },
                    Attribution::default(),
                ],
                target_names: Some(tn_http),
                ..Default::default()
            },
        ];
        store.consume(&flows, base_us + 10_000).unwrap();
        store.flush().unwrap();
        store.close().unwrap();
    }

    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_path));
    let mut app = start_headless_app(desktop_context(&harness.sock, 3));
    app.wait_for_within("Unix Socket 已连接", Duration::from_secs(5))
        .expect("connected");

    // 1. Tab 1 Status: V3 posture overview card renders
    app.wait_for_within("V3 运行态势概览", Duration::from_secs(5))
        .expect("V3 posture card visible on Tab 1");
    app.wait_for_within("text:/DNS-IP 关联执法：默认关闭/", Duration::from_secs(5))
        .expect("DNS-IP assoc default off visible on Tab 1");

    // 2. Tab 2 Activity: L7/ECH/scope_drop_reason/FWD rendered, zero 4294967295, L7 filter + one-click prefill
    app.press("活动记录").expect("switch to activity tab");
    app.wait_for_within("text:/共 2 条/", Duration::from_secs(5))
        .expect("2 V3 flows loaded");
    app.wait_for_within("text:/ech-edge\\.example\\.org/", Duration::from_secs(5))
        .expect("ECH flow visible");
    app.wait_for_within("text:/限速丢包/", Duration::from_secs(2))
        .expect("Activity row must display 限速丢包 badge");
    app.wait_for_within("text:/FWD/", Duration::from_secs(2))
        .expect("Activity row must display FWD direction");
    assert!(app.shows("TLS"), "TLS visible");
    assert!(app.shows("ECH"), "ECH visible");
    assert!(
        !app.shows("text:/4294967295/"),
        "u32::MAX sentinel 4294967295 must never leak into Activity UI"
    );

    // Filter by L7 protocol chip (TLS) -> narrows from 2 to 1
    app.press("TLS").expect("press TLS L7 filter chip");
    app.wait_for_within("text:/共 1 条/", Duration::from_secs(5))
        .expect("L7 TLS filter narrowed results to 1");

    // One-click "以此创建规则" prefills Tab 3 V3 rule editor and switches to Tab 3
    app.press("以此创建规则")
        .expect("open prefilled V3 rule editor from activity");
    app.wait_for_within("text:/新增 V3 规则/", Duration::from_secs(5))
        .expect("switched to Tab 3 with V3 editor open");
    app.wait_for_within("text:/当前未开启热点\\/网关转发防护/", Duration::from_secs(5))
        .expect("Forward direction hint visible when forward protection is off");

    // Save the pre-filled V3 rule
    app.press("保存规则").expect("save prefilled V3 rule");
    app.wait_for_within("text:/规则已保存并编译/", Duration::from_secs(5))
        .expect("prefilled V3 rule saved");

    // Verify backend persisted Forward + TLS + ECH AND preserved foreign Android rule untouched!
    let created_rule_name = {
        let g = state.inner.lock().unwrap();
        let exported = g.policy.export_document(None);
        let doc = exported
            .vpp()
            .unwrap()
            .configuration
            .as_ref()
            .expect("exported v2 doc");
        assert_eq!(doc.rules.len(), 2, "foreign rule + prefilled V3 rule");
        assert!(
            doc.rules
                .iter()
                .any(|r| r.name == "android_only_keep" && r.foreign_platform_inactive),
            "foreign platform rule must be preserved untouched"
        );
        let created = doc
            .rules
            .iter()
            .find(|r| r.name != "android_only_keep")
            .expect("created V3 rule");
        assert_eq!(created.direction, RuleDirectionV2::Forward);
        assert!(created.l7_protocols.iter().any(|p| p == "tls"));
        assert!(created.ech_only);
        created.name.clone()
    };
    app.wait_for_within("非当前平台（已保留未激活）", Duration::from_secs(5))
        .expect("foreign rule clearly annotated on Tab 3");

    // 3. Non-UID canonical subject network gate (linux.svc:sshd)
    app.type_text(
        "目标应用主体或 UID（如 linux.app:org.mozilla.firefox / linux.svc:sshd / 10042）",
        "linux.svc:sshd",
    )
    .expect("type canonical linux.svc subject");
    app.press("阻止 Wi-Fi")
        .expect("block Wi-Fi for linux.svc:sshd");
    app.wait_for_within("text:/linux\\.svc:sshd.*Wi-Fi 已阻止/", Duration::from_secs(5))
        .expect("non-UID canonical subject network gate saved");

    // 4. Tab 4 Settings: toggle DNS-IP assoc enforcement & Forward Protection, verify export v2
    app.press("设置").expect("switch to Settings tab");
    app.wait_for_within("热点 / 网关转发防护", Duration::from_secs(5))
        .expect("Forward protection card visible on Tab 4");

    app.press("label:DNS-IP 关联执法")
        .expect("enable DNS-IP association enforcement");
    app.wait_for_within("text:/DNS-IP 关联执法已开启/", Duration::from_secs(5))
        .expect("DNS-IP assoc enforcement enabled");
    assert!(
        state
            .inner
            .lock()
            .unwrap()
            .policy
            .export_document(None)
            .vpp()
            .unwrap()
            .dns_assoc_enforcement_enabled,
        "backend must persist dns_assoc_enforcement_enabled=true"
    );

    app.press("label:热点 / 网关转发防护")
        .expect("enable forward protection");
    app.wait_for_within("text:/热点 \\/ 网关转发防护已开启/", Duration::from_secs(5))
        .expect("forward protection enabled");
    assert!(
        state.inner.lock().unwrap().policy.forward_protection_enabled(),
        "backend must persist forward_protection_enabled=true"
    );

    // Export sakamoto-config-v2 JSON and verify actual JSON body (not card title!)
    app.press("导出 JSON").expect("export config-v2");
    app.wait_for_within("text:/\"schema\": 4/", Duration::from_secs(5))
        .expect("exported JSON body must contain \"schema\": 4");
    app.wait_for_within("text:/android_only_keep/", Duration::from_secs(5))
        .expect("exported JSON body must retain foreign rule");
    app.wait_for_within(&format!("text:/{created_rule_name}/"), Duration::from_secs(5))
        .expect("exported JSON body must contain saved V3 rule");

    // Back to Tab 1 Status -> verify DNS-IP assoc & Forward Protection status updated live!
    app.press("状态开关").expect("switch back to Status tab");
    app.wait_for_within("text:/DNS-IP 关联执法：已开启/", Duration::from_secs(5))
        .expect("Tab 1 updated DNS-IP assoc status");
    app.wait_for_within("text:/已开启/", Duration::from_secs(5))
        .expect("Tab 1 updated forward protection status");

    let _ = fs::remove_dir_all(&db_dir);
}

#[test]
fn policy_authority_resource_scope_by_id_edit_and_disable_roundtrip() {
    use sakamoto_control_ipc::{ResourceScopeRefV2, RulesDocumentReply, TargetPlatform};
    use sakamoto_ui::rules::{upsert_rule_v2, RateUnit, RuleForm};

    let tmp_dir = std::env::temp_dir().join(format!(
        "sakamoto-scope-rt-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let mut authority =
        PolicyAuthority::open(tmp_dir.join("canonical-policy.json"), tmp_dir.join("skimg2"))
            .expect("open PolicyAuthority");

    let export_v2 = |auth: &PolicyAuthority| -> (u64, sakamoto_control_ipc::RuleDocumentV2) {
        match auth.export_document(None) {
            RulesDocumentReply::Vpp(vpp) => (vpp.saved_revision, vpp.configuration.unwrap()),
            other => panic!("expected Vpp export reply, got {other:?}"),
        }
    };

    let (rev0, initial_doc) = export_v2(&authority);

    // 1. Create a rule with inline Resource Scope via RuleForm.
    let mut create_form = RuleForm::default();
    create_form.name = "scoped-rate-rule".into();
    create_form.dport_text = "443".into();
    create_form.set_scope_enabled(true);
    create_form.scope_rate_unit = RateUnit::Kbps;
    create_form.scope_rate_text = "512".into();
    create_form.scope_burst_text = "128".into();
    create_form.scope_quota_text = "100".into();
    create_form.scope_max_conns_text = "64".into();

    let created_doc =
        upsert_rule_v2(&initial_doc, None, &create_form, TargetPlatform::Linux).unwrap();
    let created_json = created_doc.to_pretty_json().unwrap();
    let rev1 = match authority.import_document(&created_json, rev0, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(
                vpp.result, 0,
                "initial inline resource scope must persist cleanly: save_error={}",
                vpp.save_error
            );
            vpp.saved_revision
        }
        other => panic!("initial import failed: {other:?}"),
    };

    // 2. Backend exports persisted rule as top-level `doc.scopes` + `ResourceScopeRefV2::ById`.
    let (_, exported1) = export_v2(&authority);
    assert_eq!(exported1.rules.len(), 1);
    assert_eq!(exported1.scopes.len(), 1);
    assert!(matches!(
        exported1.rules[0].resource_scope,
        Some(ResourceScopeRefV2::ById { .. })
    ));

    // 3. Re-open rule in RuleForm -> exact rate/burst/quota/max_conns must backfill!
    let mut edit_form =
        RuleForm::from_v2_rule_in_doc_for_platform(&exported1, 0, TargetPlatform::Linux).unwrap();
    assert!(edit_form.scope_enabled);
    assert_eq!(edit_form.scope_id, None);
    assert_eq!(edit_form.scope_named_id, None);
    assert_eq!(edit_form.scope_rate_text, "512");
    assert_eq!(edit_form.scope_burst_text, "128");
    assert_eq!(edit_form.scope_quota_text, "100");
    assert_eq!(edit_form.scope_max_conns_text, "64");

    // 4. Modify rate limit (512 -> 1024 KB/s) and save back through PolicyAuthority.
    edit_form.scope_rate_text = "1024".into();
    let modified_doc =
        upsert_rule_v2(&exported1, Some(0), &edit_form, TargetPlatform::Linux).unwrap();
    let modified_json = modified_doc.to_pretty_json().unwrap();
    let rev2 = match authority.import_document(&modified_json, rev1, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(
                vpp.result, 0,
                "re-saving edited ById resource scope must NOT fail with scope_id conflict: save_error={}",
                vpp.save_error
            );
            vpp.saved_revision
        }
        other => panic!("re-save failed: {other:?}"),
    };

    let (_, exported2) = export_v2(&authority);
    assert_eq!(
        exported2.scopes.len(),
        1,
        "must not leak orphaned scopes after re-save"
    );
    assert_eq!(exported2.scopes[0].rate_bps, 1024 * 1024);
    assert_eq!(exported2.scopes[0].quota_bytes, 100 * 1024 * 1024);
    assert_eq!(exported2.scopes[0].max_conns, 64);

    // 5. Re-open and disable Resource Scope -> saves cleanly with zero orphan scopes.
    let mut disable_form =
        RuleForm::from_v2_rule_in_doc_for_platform(&exported2, 0, TargetPlatform::Linux).unwrap();
    disable_form.set_scope_enabled(false);
    let disabled_doc =
        upsert_rule_v2(&exported2, Some(0), &disable_form, TargetPlatform::Linux).unwrap();
    let disabled_json = disabled_doc.to_pretty_json().unwrap();
    match authority.import_document(&disabled_json, rev2, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(
                vpp.result, 0,
                "disabling previously persisted resource scope must succeed: save_error={}",
                vpp.save_error
            );
        }
        other => panic!("disable scope failed: {other:?}"),
    }

    let (_, exported3) = export_v2(&authority);
    assert!(exported3.rules[0].resource_scope.is_none());
    assert!(
        exported3.scopes.is_empty(),
        "disabling sole-owner scope must leave zero orphan scopes"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn policy_authority_shared_by_id_scope_roundtrip() {
    use sakamoto_control_ipc::{
        PolicyRuleV2, ResourceScopeRefV2, RulesDocumentReply, ScopeEntry, TargetPlatform,
    };
    use sakamoto_ui::rules::{delete_rule_v2, upsert_rule_v2, RuleForm};

    let tmp_dir = std::env::temp_dir().join(format!(
        "sakamoto-shared-scope-rt-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::create_dir_all(&tmp_dir);
    let mut authority =
        PolicyAuthority::open(tmp_dir.join("canonical-policy.json"), tmp_dir.join("skimg2"))
            .expect("open PolicyAuthority");

    let export_v2 = |auth: &PolicyAuthority| -> (u64, sakamoto_control_ipc::RuleDocumentV2) {
        match auth.export_document(None) {
            RulesDocumentReply::Vpp(vpp) => (vpp.saved_revision, vpp.configuration.unwrap()),
            other => panic!("expected Vpp export reply, got {other:?}"),
        }
    };

    let (rev0, mut doc) = export_v2(&authority);
    doc.scopes.push(ScopeEntry {
        scope_id: 11,
        mode: 0,
        flags: 0,
        rate_bps: 256 * 1024,
        burst_bytes: 64 * 1024,
        quota_bytes: 20 * 1024 * 1024,
        max_conns: 32,
    });
    let mut r0 = PolicyRuleV2::new("shared-alpha", "user");
    r0.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 11 });
    let mut r1 = PolicyRuleV2::new("shared-beta", "user");
    r1.resource_scope = Some(ResourceScopeRefV2::ById { scope_id: 11 });
    doc.rules.push(r0);
    doc.rules.push(r1);

    let rev1 = match authority.import_document(&doc.to_pretty_json().unwrap(), rev0, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(vpp.result, 0, "seed shared scope doc: {}", vpp.save_error);
            vpp.saved_revision
        }
        other => panic!("seed shared scope failed: {other:?}"),
    };

    // 1. Rename rule #0 without detaching -> preserves shared ById reference on both rules.
    let (_, exported1) = export_v2(&authority);
    let shared_id = match exported1.rules[0].resource_scope {
        Some(ResourceScopeRefV2::ById { scope_id }) => scope_id,
        ref other => panic!("expected ById on rule #0, got {other:?}"),
    };
    let mut rename_form =
        RuleForm::from_v2_rule_in_doc_for_platform(&exported1, 0, TargetPlatform::Linux).unwrap();
    assert_eq!(rename_form.scope_named_id, Some(shared_id));
    assert_eq!(rename_form.scope_shared_ref_count, 2);
    rename_form.name = "shared-alpha-renamed".into();
    let renamed_doc =
        upsert_rule_v2(&exported1, Some(0), &rename_form, TargetPlatform::Linux).unwrap();
    let rev2 = match authority.import_document(&renamed_doc.to_pretty_json().unwrap(), rev1, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(vpp.result, 0, "rename preserving ById: {}", vpp.save_error);
            vpp.saved_revision
        }
        other => panic!("rename failed: {other:?}"),
    };
    let (_, exported2) = export_v2(&authority);
    assert_eq!(exported2.scopes.len(), 1);
    assert_eq!(
        exported2.rules[0].resource_scope,
        exported2.rules[1].resource_scope
    );

    // 2. Detach rule #0 to an independent inline scope -> rule #1 keeps original shared scope.
    let mut detach_form =
        RuleForm::from_v2_rule_in_doc_for_platform(&exported2, 0, TargetPlatform::Linux).unwrap();
    detach_form.detach_shared_scope_to_inline();
    detach_form.scope_rate_text = "1024".into();
    let detached_doc =
        upsert_rule_v2(&exported2, Some(0), &detach_form, TargetPlatform::Linux).unwrap();
    let rev3 = match authority.import_document(&detached_doc.to_pretty_json().unwrap(), rev2, None)
    {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(
                vpp.result, 0,
                "detach shared scope to independent inline: {}",
                vpp.save_error
            );
            vpp.saved_revision
        }
        other => panic!("detach failed: {other:?}"),
    };
    let (_, exported3) = export_v2(&authority);
    assert_eq!(
        exported3.scopes.len(),
        2,
        "detached rule and remaining rule should now have two distinct scopes"
    );
    assert_ne!(
        exported3.rules[0].resource_scope,
        exported3.rules[1].resource_scope
    );

    // 3. Delete both rules -> both scopes are pruned with zero leaks.
    let after_del0 = delete_rule_v2(&exported3, 0).unwrap();
    let after_del1 = delete_rule_v2(&after_del0, 0).unwrap();
    match authority.import_document(&after_del1.to_pretty_json().unwrap(), rev3, None) {
        RulesDocumentReply::Vpp(vpp) => {
            assert_eq!(vpp.result, 0, "delete both rules: {}", vpp.save_error);
        }
        other => panic!("delete both failed: {other:?}"),
    }
    let (_, exported4) = export_v2(&authority);
    assert!(exported4.rules.is_empty());
    assert!(
        exported4.scopes.is_empty(),
        "deleting all referencing rules must leave zero orphan scopes"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn slice6_h4_over_budget_degraded_banner_and_settings_conflict_resync() {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let state = SharedBackendState::new(Platform::Linux, RuntimeProfile::LinuxHost);
    {
        let mut g = state.inner.lock().unwrap();
        g.status.state = RuntimeState::Running;
        g.status.core_ready = true;
        g.status.adapter_available = true;
        g.status.protection_running = true;
        g.status.health = "degraded".into();
        g.status.over_budget_fail_closed = Some(true);
        g.status.queue_overflow_observed = Some(true);
        g.status.queue_overflow_count = Some(7);
        g.status.reassembly_fail_closed_drops = Some(3);
        g.status.ct_fastpath_degraded = Some(true);
        g.status.protection_degraded = Some(true);
        g.status.protection_degraded_summary =
            Some("queue_overflow=7; ct_fastpath_degraded".into());
    }
    let db_dir = make_trusted_test_dir();
    let harness = SocketHarness::start(MockBackend::new(state.clone(), db_dir.join("obs.json")));
    let mut app = start_headless_app(desktop_context(&harness.sock, 3));

    // 1. Status tab surfaces the protection_degraded banner, causes, and counters,
    //    and suppresses the duplicate generic `runtime_degraded` fault banner.
    app.wait_for_within("text:/防护已降级/", Duration::from_secs(5))
        .expect("degraded banner visible on status tab");
    app.wait_for_within("text:/队列溢出 7 次/", Duration::from_secs(5))
        .expect("human-readable queue overflow cause");
    app.wait_for_within("text:/Root CT Fastpath 已降级/", Duration::from_secs(5))
        .expect("human-readable ct-fastpath degraded cause");
    app.wait_for_within("text:/重组\\/SNI 超预算 Fail-Closed 拦截 3 次/", Duration::from_secs(5))
        .expect("reassembly_fail_closed_drops counter visible");
    assert!(
        app.wait_for_within("text:/告警: 运行时处于降级状态/", Duration::from_millis(200))
            .is_err(),
        "duplicate generic runtime_degraded fault banner must be suppressed while 2B banner is active"
    );

    // 2. Switch to Settings tab -> global degraded strip remains visible and
    //    Over-Budget Fail-Closed toggle defaults to ON.
    app.press("设置").expect("open settings tab");
    app.wait_for_within("text:/防护已降级:/", Duration::from_secs(5))
        .expect("global degraded strip visible outside status tab");
    app.wait_for_within("text:/超预算防绕过严格拦截/", Duration::from_secs(5))
        .expect("over-budget card visible");
    app.wait_for_within("text:/已开启（默认：超预算 Fail-Closed 阻断）/", Duration::from_secs(5))
        .expect("over-budget fail-closed defaults to enabled");

    // Toggle OFF cleanly via rules.set_over_budget_fail_closed.
    app.press("label:超预算防绕过严格拦截")
        .expect("disable over-budget fail-closed");
    app.wait_for_within("text:/已关闭（超预算放行且不晋升 Fastpath）/", Duration::from_secs(5))
        .expect("over-budget switched to open/no-fastpath");
    assert!(
        !state.inner.lock().unwrap().policy.over_budget_fail_closed(),
        "policy authority must persist over_budget_fail_closed=false"
    );

    // 3. External revision bump -> CAS conflict surfaces one-click Resync button in Settings.
    state.bump_external_revision();
    app.press("label:超预算防绕过严格拦截")
        .expect("trigger CAS revision conflict on over-budget toggle");
    app.wait_for_within("text:/重新同步 \\/ Resync/", Duration::from_secs(5))
        .expect("settings conflict resync button visible");
    app.press("重新同步 / Resync")
        .expect("press one-click resync in settings");
    app.wait_for_within("text:/已关闭（超预算放行且不晋升 Fastpath）/", Duration::from_secs(5))
        .expect("resync refreshed revision and kept authoritative state");

    // Retry enabling after resync succeeds cleanly.
    app.press("label:超预算防绕过严格拦截")
        .expect("enable over-budget after resync");
    app.wait_for_within("text:/已开启（默认：超预算 Fail-Closed 阻断）/", Duration::from_secs(5))
        .expect("over-budget re-enabled cleanly");
    assert!(
        state.inner.lock().unwrap().policy.over_budget_fail_closed(),
        "policy authority must persist over_budget_fail_closed=true"
    );
    let _ = fs::remove_dir_all(&db_dir);
}
