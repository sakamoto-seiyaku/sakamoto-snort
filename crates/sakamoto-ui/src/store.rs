//! Unified reactive state store for Sakamoto 4-Tab NSH UI.
//!
//! All state lives in copyable NSH [`Signal`]s owned by the root [`crate::App`]
//! component. Every IPC call runs asynchronously off the UI thread via
//! [`crate::ipc`] so rendering and touch/keyboard input never stall.

use crate::config::{current_config, PlatformMode};
use crate::ipc::{
    self, DiagnosticsSnapshot, DnsUpstreamState, IpcError, IpcErrorKind, RulesSnapshot,
    StatusSnapshot,
};
use crate::rules::{
    delete_rule, merge_quick_rule_from_activity, merge_standard_preset, upsert_rule,
    validate_import_json, RuleForm,
};
use nsh_core::prelude::*;
use std::future::Future;
use sakamoto_control_ipc::{
    ActivityItem, ActivityKind, ActivityPageParams, ActivityPageResponse, NetworkContext,
};
use std::time::Duration;

/// Active top-level navigation tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTab {
    Status,
    Rules,
    Activity,
    Settings,
}

impl AppTab {
    pub const ALL: [AppTab; 4] = [
        AppTab::Status,
        AppTab::Rules,
        AppTab::Activity,
        AppTab::Settings,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            AppTab::Status => "status",
            AppTab::Rules => "rules",
            AppTab::Activity => "activity",
            AppTab::Settings => "settings",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            AppTab::Status => "状态开关",
            AppTab::Rules => "规则管理",
            AppTab::Activity => "活动记录",
            AppTab::Settings => "设置",
        }
    }
}

/// Android runtime profile choice (hidden on Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AndroidProfile {
    Root,
    Vpn,
}

impl AndroidProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            AndroidProfile::Root => "root",
            AndroidProfile::Vpn => "vpn",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            AndroidProfile::Root => "Root 模式 (NFQUEUE)",
            AndroidProfile::Vpn => "VPN 模式 (免 Root)",
        }
    }
}

/// Root reactive store handle (all fields are `Copy` signals).
#[derive(Clone, Copy)]
pub struct AppStore {
    root_owner: Owner,
    pub platform: PlatformMode,
    pub refresh_interval_ms: Option<u64>,
    pub active_tab: Signal<AppTab>,

    // --- Tab 1: Status ---
    pub status: Signal<Option<StatusSnapshot>>,
    pub status_busy: Signal<bool>,
    pub status_feedback: Signal<Option<String>>,
    pub android_profile: Signal<AndroidProfile>,
    android_profile_user_selected: Signal<bool>,
    pub auto_refresh: Signal<bool>,

    // --- Tab 2: Rules ---
    pub rules: Signal<Option<RulesSnapshot>>,
    pub rules_busy: Signal<bool>,
    pub rules_feedback: Signal<Option<String>>,
    pub rules_error: Signal<Option<IpcError>>,
    pub editor_open: Signal<bool>,
    pub editor_index: Signal<Option<usize>>,
    pub form: Signal<RuleForm>,
    pub gate_uid: Signal<String>,
    pub gate_feedback: Signal<Option<String>>,

    // --- Tab 3: Activity ---
    pub activity_kind: Signal<ActivityKind>,
    pub activity_keyword: Signal<String>,
    pub activity_offset: Signal<usize>,
    pub activity_limit: Signal<usize>,
    pub activity_page: Signal<Option<ActivityPageResponse>>,
    pub activity_busy: Signal<bool>,
    pub activity_feedback: Signal<Option<String>>,
    pub activity_error: Signal<Option<IpcError>>,

    // --- Tab 4: Settings ---
    pub dns_enabled: Signal<bool>,
    pub dns_address: Signal<String>,
    pub dns_port: Signal<String>,
    pub dns_saved: Signal<DnsUpstreamState>,
    pub dns_active: Signal<DnsUpstreamState>,
    pub dns_dirty: Signal<bool>,
    pub dns_feedback: Signal<Option<String>>,
    pub json_buffer: Signal<String>,
    pub json_dirty: Signal<bool>,
    pub json_feedback: Signal<Option<String>>,
    pub json_error: Signal<Option<String>>,
    pub diagnostics: Signal<Option<DiagnosticsSnapshot>>,
    pub settings_busy: Signal<bool>,
}

impl AppStore {
    pub fn new() -> Self {
        let cfg = current_config();
        let store = Self {
            root_owner: Owner::current(),
            platform: cfg.platform,
            refresh_interval_ms: cfg.refresh_interval_ms,
            active_tab: signal(AppTab::Status),

            status: signal(None),
            status_busy: signal(false),
            status_feedback: signal(None),
            android_profile: signal(AndroidProfile::Root),
            android_profile_user_selected: signal(false),
            auto_refresh: signal(cfg.refresh_interval_ms.is_some()),

            rules: signal(None),
            rules_busy: signal(false),
            rules_feedback: signal(None),
            rules_error: signal(None),
            editor_open: signal(false),
            editor_index: signal(None),
            form: signal(RuleForm::default()),
            gate_uid: signal(String::new()),
            gate_feedback: signal(None),

            activity_kind: signal(ActivityKind::Connections),
            activity_keyword: signal(String::new()),
            activity_offset: signal(0),
            activity_limit: signal(20),
            activity_page: signal(None),
            activity_busy: signal(false),
            activity_feedback: signal(None),
            activity_error: signal(None),

            dns_enabled: signal(false),
            dns_address: signal(String::new()),
            dns_port: signal("53".to_string()),
            dns_saved: signal(DnsUpstreamState::default()),
            dns_active: signal(DnsUpstreamState::default()),
            dns_dirty: signal(false),
            dns_feedback: signal(None),
            json_buffer: signal(String::new()),
            json_dirty: signal(false),
            json_feedback: signal(None),
            json_error: signal(None),
            diagnostics: signal(None),
            settings_busy: signal(false),
        };

        // Initial non-blocking load of status and diagnostics
        store.refresh_status();
        store.run_diagnostics();

        // Bounded periodic status refresh when configured
        if let Some(interval_ms) = cfg.refresh_interval_ms.filter(|&ms| ms >= 500) {
            let s = store;
            set_interval(Duration::from_millis(interval_ms), move || {
                if s.auto_refresh.get_untracked() && !s.status_busy.get_untracked() {
                    s.refresh_status();
                }
            });
        }

        store
    }

    /// Spawns an async UI/IPC task under the root `App` owner so transient
    /// conditional subtrees (`when`, `each`, error banners) unmounting never
    /// cancel in-flight control IPC operations.
    pub fn spawn_task(self, future: impl Future<Output = ()> + 'static) {
        self.root_owner.run(|| {
            spawn(future);
        });
    }

    pub fn select_tab(self, tab: AppTab) {
        self.active_tab.set(tab);
        match tab {
            AppTab::Status => self.refresh_status(),
            AppTab::Rules => {
                if self.rules.get_untracked().is_none() {
                    self.refresh_rules();
                }
            }
            AppTab::Activity => {
                if self.activity_page.get_untracked().is_none() {
                    self.refresh_activity();
                }
            }
            AppTab::Settings => {
                self.run_diagnostics();
                if self.rules.get_untracked().is_none() {
                    self.refresh_rules();
                }
            }
        }
    }

    // ==================== Tab 1: Status & Lifecycle ====================

    pub fn refresh_status(self) {
        if self.status_busy.get_untracked() {
            return;
        }
        self.status_busy.set(true);
        self.spawn_task(async move {
            let snap = ipc::fetch_status().await;
            // Respect explicit user profile choice in Tab 1: only sync from runtime
            // snapshot before the user manually selects a profile.
            if !self.android_profile_user_selected.get_untracked() {
                if let Some(rt) = &snap.runtime {
                    match rt.profile {
                        sakamoto_control_ipc::RuntimeProfile::Vpn => {
                            self.android_profile.set(AndroidProfile::Vpn);
                        }
                        sakamoto_control_ipc::RuntimeProfile::Root => {
                            self.android_profile.set(AndroidProfile::Root);
                        }
                        sakamoto_control_ipc::RuntimeProfile::LinuxHost => {}
                    }
                }
            }
            self.status.set(Some(snap));
            self.status_busy.set(false);
        });
    }

    pub fn trigger_start(self) {
        if self.status_busy.get_untracked() {
            return;
        }
        self.status_busy.set(true);
        self.status_feedback.set(Some("正在启动防火墙运行时…".into()));
        let profile = if self.platform.is_android() {
            Some(self.android_profile.get_untracked().as_str().to_string())
        } else {
            None
        };
        self.spawn_task(async move {
            // On Android, invoke host hook first to ensure `:runtime` service / VPN consent.
            if self.platform.is_android() {
                if let Some(cb) = current_config().host_action {
                    let action = if profile.as_deref() == Some("vpn") {
                        "prepare_vpn"
                    } else {
                        "ensure_runtime_service"
                    };
                    let hook_res = blocking(move || cb(action)).await;
                    match hook_res {
                        Ok(Ok(_)) => {}
                        Ok(Err(msg)) => {
                            self.status_feedback
                                .set(Some(format!("宿主前置准备未完成: {msg}")));
                            self.status_busy.set(false);
                            return;
                        }
                        Err(e) => {
                            self.status_feedback
                                .set(Some(format!("宿主准备调用异常: {e}")));
                            self.status_busy.set(false);
                            return;
                        }
                    }
                }
            }
            match ipc::start_runtime(profile).await {
                Ok(rt) => {
                    self.status
                        .set(Some(StatusSnapshot::from_runtime(rt, self.platform)));
                    self.status_feedback.set(Some("已提交启动指令".into()));
                }
                Err(err) => {
                    let prev_rt = self.status.get_untracked().and_then(|s| s.runtime);
                    self.status_feedback
                        .set(Some(format!("启动失败: {}", err.display_text())));
                    self.status.set(Some(StatusSnapshot::from_action_error(
                        prev_rt.as_ref(),
                        err,
                        self.platform,
                    )));
                }
            }
            self.status_busy.set(false);
        });
    }

    pub fn trigger_pause(self) {
        self.run_lifecycle_op("正在暂停拦截…", "已暂停", || async {
            ipc::pause_runtime().await
        });
    }

    pub fn trigger_resume(self) {
        self.run_lifecycle_op("正在恢复拦截…", "已恢复", || async {
            ipc::resume_runtime().await
        });
    }

    pub fn trigger_stop(self) {
        self.run_lifecycle_op("正在停止防火墙运行时…", "已停止", || async {
            ipc::stop_runtime().await
        });
    }

    fn run_lifecycle_op<F, Fut>(self, pending_msg: &'static str, ok_msg: &'static str, op: F)
    where
        F: FnOnce() -> Fut + 'static,
        Fut: std::future::Future<Output = Result<sakamoto_control_ipc::ControlRuntimeStatus, IpcError>>
            + 'static,
    {
        if self.status_busy.get_untracked() {
            return;
        }
        self.status_busy.set(true);
        self.status_feedback.set(Some(pending_msg.into()));
        self.spawn_task(async move {
            match op().await {
                Ok(rt) => {
                    self.status
                        .set(Some(StatusSnapshot::from_runtime(rt, self.platform)));
                    self.status_feedback.set(Some(ok_msg.into()));
                }
                Err(err) => {
                    let prev_rt = self.status.get_untracked().and_then(|s| s.runtime);
                    self.status_feedback
                        .set(Some(format!("操作失败: {}", err.display_text())));
                    self.status.set(Some(StatusSnapshot::from_action_error(
                        prev_rt.as_ref(),
                        err,
                        self.platform,
                    )));
                }
            }
            self.status_busy.set(false);
        });
    }

    pub fn set_android_profile(self, profile: AndroidProfile) {
        self.android_profile_user_selected.set(true);
        self.android_profile.set(profile);
        self.status_feedback
            .set(Some(format!("已选择运行模式: {}", profile.label())));
    }

    pub fn reconnect_service(self) {
        if self.platform.is_android() {
            if let Some(cb) = current_config().host_action {
                self.spawn_task(async move {
                    let _ = blocking(move || cb("ensure_runtime_service")).await;
                    self.refresh_status();
                    self.run_diagnostics();
                });
                return;
            }
        }
        self.refresh_status();
        self.run_diagnostics();
    }

    // ==================== Tab 2: Authoritative Rules ====================

    fn apply_rules_snapshot(self, snap: RulesSnapshot, force_sync_editors: bool) {
        if let Some(dns) = &snap.dns {
            self.dns_saved.set(dns.clone());
            if force_sync_editors || !self.dns_dirty.get_untracked() {
                self.dns_enabled.set(dns.enabled);
                self.dns_address
                    .set(dns.address.clone().unwrap_or_default());
                self.dns_port.set(if dns.port == 0 {
                    "53".to_string()
                } else {
                    dns.port.to_string()
                });
                self.dns_dirty.set(false);
            }
        }
        if let Some(active_dns) = &snap.active_dns {
            self.dns_active.set(active_dns.clone());
        } else if let Some(dns) = &snap.dns {
            self.dns_active.set(dns.clone());
        }
        if force_sync_editors || !self.json_dirty.get_untracked() {
            self.json_buffer.set(snap.raw_json.clone());
            self.json_dirty.set(false);
        }
        self.rules.set(Some(snap));
    }

    pub fn refresh_rules(self) {
        if self.rules_busy.get_untracked() {
            return;
        }
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.spawn_task(async move {
            match ipc::export_rules().await {
                Ok(snap) => {
                    self.apply_rules_snapshot(snap, false);
                    self.rules_error.set(None);
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub fn open_new_rule_editor(self) {
        self.editor_index.set(None);
        self.form.set(RuleForm::default());
        self.editor_open.set(true);
        self.rules_feedback.set(None);
    }

    pub fn open_edit_rule_editor(self, index: usize) {
        let Some(snap) = self.rules.get_untracked() else {
            return;
        };
        let Some(entry) = snap.document.rules.get(index) else {
            return;
        };
        match RuleForm::from_entry(entry) {
            Ok(form) => {
                self.editor_index.set(Some(index));
                self.form.set(form);
                self.editor_open.set(true);
                self.rules_error.set(None);
            }
            Err(err) => {
                self.rules_feedback.set(Some(format!("无法编辑该规则: {err}")));
            }
        }
    }

    pub fn close_rule_editor(self) {
        self.editor_open.set(false);
        self.editor_index.set(None);
    }

    pub fn submit_rule_editor(self) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.rules_error.set(Some(IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再提交".into(),
                error_index: None,
            }));
            return;
        };
        let (expected_rev, current_doc) = (snap.saved_revision, snap.document);
        let edit_index = self.editor_index.get_untracked();
        let form = self.form.get_untracked();
        let next_doc = match upsert_rule(&current_doc, edit_index, &form) {
            Ok(doc) => doc,
            Err(msg) => {
                self.rules_error.set(Some(IpcError {
                    kind: IpcErrorKind::InvalidInput,
                    code: "rule_form_invalid".into(),
                    message: msg,
                    error_index: None,
                }));
                return;
            }
        };

        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在提交规则至 VPP…".into()));
        self.spawn_task(async move {
            match ipc::import_rules(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.apply_rules_snapshot(updated, false);
                    self.editor_open.set(false);
                    self.editor_index.set(None);
                    self.rules_feedback.set(Some(format!(
                        "规则已保存并编译 (saved_revision={rev})"
                    )));
                    self.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub fn delete_rule_at(self, index: usize) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            return;
        };
        let next_doc = match delete_rule(&snap.document, index) {
            Ok(doc) => doc,
            Err(msg) => {
                self.rules_feedback.set(Some(msg));
                return;
            }
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.spawn_task(async move {
            match ipc::import_rules(expected_rev, next_doc).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.apply_rules_snapshot(updated, false);
                    self.rules_feedback
                        .set(Some(format!("已删除规则 (saved_revision={rev})")));
                    self.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub fn clear_all_rules(self) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.rules_error.set(Some(IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再清空".into(),
                error_index: None,
            }));
            return;
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback.set(Some("正在清空 VPP 规则…".into()));
        self.spawn_task(async move {
            match ipc::clear_rules(expected_rev).await {
                Ok(outcome) => {
                    self.rules_feedback.set(Some(format!(
                        "已清空全部规则 (saved_revision={})",
                        outcome.saved_revision
                    )));
                    // Re-export authoritative state after clear
                    match ipc::export_rules().await {
                        Ok(snap) => {
                            self.apply_rules_snapshot(snap, false);
                        }
                        Err(err) => self.rules_error.set(Some(err)),
                    }
                    self.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub fn apply_standard_preset(self) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.rules_error.set(Some(IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再应用标准规则包".into(),
                error_index: None,
            }));
            return;
        };
        let (expected_rev, current_doc) = (snap.saved_revision, snap.document);
        let (merged, added_rules, added_lists) = match merge_standard_preset(&current_doc) {
            Ok(v) => v,
            Err(reason) => {
                self.rules_error.set(Some(IpcError {
                    kind: IpcErrorKind::InvalidInput,
                    code: "preset_capacity_exceeded".into(),
                    message: reason,
                    error_index: None,
                }));
                return;
            }
        };
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.rules_feedback
            .set(Some("正在安全合并 sakamoto-standard-v1 标准规则包…".into()));
        self.spawn_task(async move {
            match ipc::import_rules(expected_rev, merged).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.apply_rules_snapshot(updated, false);
                    self.rules_feedback.set(Some(format!(
                        "已合并标准规则包 sakamoto-standard-v1（新增 {added_rules} 条规则、{added_lists} 个域名列表，saved_revision={rev}）"
                    )));
                    self.refresh_status();
                }
                Err(err) => {
                    self.rules_error.set(Some(err));
                    self.rules_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
        });
    }

    pub fn apply_network_gate(self, uid_raw: String, ctx: NetworkContext, blocked: bool) {
        if self.rules_busy.get_untracked() {
            return;
        }
        let uid = match uid_raw.trim().parse::<u32>() {
            Ok(u) if u != u32::MAX => u,
            _ => {
                self.gate_feedback
                    .set(Some("请输入有效的应用 UID（非负整数）".into()));
                return;
            }
        };
        let Some(snap) = self.rules.get_untracked() else {
            let err = IpcError {
                kind: IpcErrorKind::Unavailable,
                code: "rules_not_loaded".into(),
                message: "权威规则快照尚未加载，请先刷新规则后再修改网络门控".into(),
                error_index: None,
            };
            self.gate_feedback.set(Some(err.display_text()));
            self.rules_error.set(Some(err));
            return;
        };
        let expected_rev = snap.saved_revision;
        self.rules_busy.set(true);
        self.rules_error.set(None);
        self.gate_feedback.set(Some("正在更新应用级网络门控…".into()));
        self.spawn_task(async move {
            match ipc::set_network_gate(expected_rev, uid, ctx, blocked).await {
                Ok(outcome) => {
                    let verb = if blocked { "已阻止" } else { "已放行" };
                    self.gate_feedback.set(Some(format!(
                        "UID {uid} {} {} (saved_revision={})",
                        crate::rules::network_context_label(ctx),
                        verb,
                        outcome.saved_revision
                    )));
                    match ipc::export_rules().await {
                        Ok(snap) => self.apply_rules_snapshot(snap, false),
                        Err(err) => {
                            self.gate_feedback.set(Some(format!(
                                "门控已提交但刷新规则快照失败: {}",
                                err.display_text()
                            )));
                            self.rules_error.set(Some(err));
                        }
                    }
                    self.refresh_status();
                }
                Err(err) => {
                    self.gate_feedback.set(Some(err.display_text()));
                    self.rules_error.set(Some(err));
                }
            }
            self.rules_busy.set(false);
        });
    }

    // ==================== Tab 3: Activity & Quick Rules ====================

    pub fn refresh_activity(self) {
        if self.activity_busy.get_untracked() {
            return;
        }
        let kind = self.activity_kind.get_untracked();
        let kw = self.activity_keyword.get_untracked();
        let offset = self.activity_offset.get_untracked();
        let limit = self.activity_limit.get_untracked();
        let params = ActivityPageParams {
            kind,
            keyword: (!kw.trim().is_empty()).then(|| kw.trim().to_string()),
            offset,
            limit,
        };
        self.activity_busy.set(true);
        self.activity_error.set(None);
        self.spawn_task(async move {
            match ipc::fetch_activity_page(params).await {
                Ok(page) => {
                    self.activity_page.set(Some(page));
                    self.activity_error.set(None);
                }
                Err(err) => {
                    self.activity_error.set(Some(err));
                }
            }
            self.activity_busy.set(false);
        });
    }

    pub fn set_activity_kind(self, kind: ActivityKind) {
        if self.activity_kind.get_untracked() != kind {
            self.activity_kind.set(kind);
            self.activity_offset.set(0);
        }
        self.refresh_activity();
    }

    pub fn apply_activity_search(self) {
        self.activity_offset.set(0);
        self.refresh_activity();
    }

    pub fn clear_activity_search(self) {
        self.activity_keyword.set(String::new());
        self.activity_offset.set(0);
        self.refresh_activity();
    }

    pub fn prev_activity_page(self) {
        let offset = self.activity_offset.get_untracked();
        let limit = self.activity_limit.get_untracked();
        if offset > 0 {
            self.activity_offset.set(offset.saturating_sub(limit));
            self.refresh_activity();
        }
    }

    pub fn next_activity_page(self) {
        let Some(page) = self.activity_page.get_untracked() else {
            return;
        };
        if page.has_more {
            let next = page.offset.saturating_add(page.limit);
            self.activity_offset.set(next);
            self.refresh_activity();
        }
    }

    pub fn create_quick_rule(self, item: ActivityItem, allow: bool) {
        if self.activity_busy.get_untracked() || self.rules_busy.get_untracked() {
            return;
        }
        self.rules_busy.set(true);
        self.activity_feedback
            .set(Some("正在读取权威规则版本并提交快捷规则…".into()));
        self.spawn_task(async move {
            // Always fetch fresh authoritative revision before merging quick rule
            let snap = match ipc::export_rules().await {
                Ok(s) => s,
                Err(err) => {
                    self.activity_feedback
                        .set(Some(format!("读取当前规则失败: {}", err.display_text())));
                    self.rules_busy.set(false);
                    return;
                }
            };
            let (merged, rule_name) = match merge_quick_rule_from_activity(&snap.document, &item, allow) {
                Ok(v) => v,
                Err(msg) => {
                    self.activity_feedback
                        .set(Some(format!("生成快捷规则失败: {msg}")));
                    self.rules_busy.set(false);
                    return;
                }
            };
            match ipc::import_rules(snap.saved_revision, merged).await {
                Ok(updated) => {
                    let rev = updated.saved_revision;
                    self.apply_rules_snapshot(updated, false);
                    self.activity_feedback.set(Some(format!(
                        "已创建快捷规则「{rule_name}」(saved_revision={rev})"
                    )));
                    self.refresh_status();
                }
                Err(err) => {
                    self.activity_feedback
                        .set(Some(format!("提交快捷规则失败: {}", err.display_text())));
                }
            }
            self.rules_busy.set(false);
        });
    }

    // ==================== Tab 4: Settings & Diagnostics ====================

    pub fn save_dns_settings(self) {
        if self.settings_busy.get_untracked() || self.rules_busy.get_untracked() {
            return;
        }
        let enabled = self.dns_enabled.get_untracked();
        let addr_raw = self.dns_address.get_untracked();
        let port_raw = self.dns_port.get_untracked();

        let (address, port) = if enabled {
            let trimmed = addr_raw.trim();
            if trimmed.parse::<std::net::IpAddr>().is_err() {
                self.dns_feedback
                    .set(Some("自定义 DNS 代理必须填写有效的 IPv4 或 IPv6 地址".into()));
                return;
            }
            let parsed_port = match port_raw.trim() {
                "" => 53u16,
                s => match s.parse::<u16>() {
                    Ok(p) if p >= 1 => p,
                    _ => {
                        self.dns_feedback
                            .set(Some("DNS 端口必须在 1..65535 之间".into()));
                        return;
                    }
                },
            };
            (Some(trimmed.to_string()), Some(parsed_port))
        } else {
            (None, None)
        };

        self.settings_busy.set(true);
        self.rules_busy.set(true);
        self.dns_feedback.set(Some("正在提交 DNS 配置…".into()));
        self.spawn_task(async move {
            let expected_rev = match ipc::export_rules().await {
                Ok(s) => {
                    let rev = s.saved_revision;
                    self.apply_rules_snapshot(s, false);
                    rev
                }
                Err(err) => {
                    self.dns_feedback
                        .set(Some(format!("读取权威规则版本失败，已中止 DNS 保存: {}", err.display_text())));
                    self.rules_busy.set(false);
                    self.settings_busy.set(false);
                    return;
                }
            };
            match ipc::set_dns_config(expected_rev, enabled, address, port).await {
                Ok(outcome) => {
                    if let Some(dns) = outcome.dns.clone() {
                        self.dns_saved.set(dns);
                    }
                    if let Some(active_dns) = outcome.active_dns.clone() {
                        self.dns_active.set(active_dns);
                    } else if let Some(dns) = outcome.dns.clone() {
                        self.dns_active.set(dns);
                    }
                    self.dns_dirty.set(false);
                    let mode_desc = if enabled {
                        "已启用可选自定义 DNS 代理"
                    } else {
                        "已恢复系统默认 DNS 解析器"
                    };
                    self.dns_feedback.set(Some(format!(
                        "{mode_desc} (saved_revision={})",
                        outcome.saved_revision
                    )));
                    if let Ok(snap) = ipc::export_rules().await {
                        self.apply_rules_snapshot(snap, true);
                    }
                    self.refresh_status();
                }
                Err(err) => {
                    self.dns_feedback
                        .set(Some(format!("DNS 保存失败: {}", err.display_text())));
                }
            }
            self.rules_busy.set(false);
            self.settings_busy.set(false);
        });
    }

    pub fn export_json_config(self) {
        if self.settings_busy.get_untracked() || self.rules_busy.get_untracked() {
            return;
        }
        self.settings_busy.set(true);
        self.rules_busy.set(true);
        self.json_error.set(None);
        self.json_feedback.set(Some("正在从 VPP 导出配置…".into()));
        self.spawn_task(async move {
            match ipc::export_rules().await {
                Ok(snap) => {
                    let count = snap.document.rules.len();
                    let rev = snap.saved_revision;
                    self.apply_rules_snapshot(snap, true);
                    self.json_feedback.set(Some(format!(
                        "已导出 sakamoto-config-v1（{count} 条规则，saved_revision={rev}）"
                    )));
                }
                Err(err) => {
                    self.json_error.set(Some(err.display_text()));
                    self.json_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
            self.settings_busy.set(false);
        });
    }

    pub fn import_json_config(self) {
        if self.settings_busy.get_untracked() || self.rules_busy.get_untracked() {
            return;
        }
        let Some(snap) = self.rules.get_untracked() else {
            self.json_error
                .set(Some("权威规则快照尚未加载，请先点击“从 VPP 导出当前配置”后再导入".into()));
            self.json_feedback.set(None);
            return;
        };
        let raw = self.json_buffer.get_untracked();
        let doc = match validate_import_json(&raw) {
            Ok(doc) => doc,
            Err(err) => {
                let msg = match err.error_index {
                    Some(idx) => format!("[error_index={idx}] {}", err.message),
                    None => err.message,
                };
                self.json_error.set(Some(msg));
                self.json_feedback.set(None);
                return;
            }
        };
        let expected_rev = snap.saved_revision;
        self.settings_busy.set(true);
        self.rules_busy.set(true);
        self.json_error.set(None);
        self.json_feedback.set(Some("正在校验并导入配置至 VPP…".into()));
        self.spawn_task(async move {
            match ipc::import_rules(expected_rev, doc).await {
                Ok(updated) => {
                    let count = updated.document.rules.len();
                    let rev = updated.saved_revision;
                    self.apply_rules_snapshot(updated, true);
                    self.json_error.set(None);
                    self.json_feedback.set(Some(format!(
                        "导入成功（{count} 条规则，saved_revision={rev}）"
                    )));
                    self.refresh_status();
                }
                Err(err) => {
                    self.json_error.set(Some(err.display_text()));
                    self.json_feedback.set(None);
                }
            }
            self.rules_busy.set(false);
            self.settings_busy.set(false);
        });
    }

    pub fn run_diagnostics(self) {
        self.spawn_task(async move {
            let diag = ipc::run_diagnostics().await;
            self.diagnostics.set(Some(diag));
        });
    }
}
