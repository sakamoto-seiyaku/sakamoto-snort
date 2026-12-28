use crate::client::{RulesSnapshot, StatusSnapshot};
use crate::features::{activity, rules, settings, status};
use crate::navigation::{tab_bar, AppTab};
use crate::{HostAction, UiContext};
use nsh_base::theme;
use nsh_core::element::{AnyValue, PropError, PropSpec, Root, TsTypes};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{
    ActivityItem, AppCatalogItem, AppsCatalogParams, AppsCatalogReply, StandardRuleAction,
    TargetPlatform,
};
use std::future::Future;
use std::sync::Arc;

/// Action chosen when creating a one-tap quick rule from Activity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QuickRuleAction {
    Allow,
    Reject,
    Drop,
    Shadow,
}

impl QuickRuleAction {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Allow => "允许",
            Self::Reject => "拒绝",
            Self::Drop => "丢弃",
            Self::Shadow => "观察",
        }
    }

    pub(crate) const fn slug(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Reject => "reject",
            Self::Drop => "drop",
            Self::Shadow => "shadow",
        }
    }
}

/// Bind the context to this root, not to the thread that happens to mount it.
pub fn app_root(context: UiContext) -> Root {
    let context = Arc::new(context);
    Root::new::<HostRoot>(move || HostProps {
        context: Some(context.clone()),
        setup: None,
    })
}

/// Bind the context to this root and invoke a host setup callback on the NSH
/// engine thread when the root component mounts (for example, Linux desktop
/// tray registration and window-close interception).
pub fn app_root_with_setup(
    context: UiContext,
    setup: Arc<dyn Fn() + Send + Sync>,
) -> Root {
    let context = Arc::new(context);
    Root::new::<HostRoot>(move || HostProps {
        context: Some(context.clone()),
        setup: Some(setup.clone()),
    })
}

// NSH initializes props before applying the factory's value. This Rust-only
// payload has no script-visible fields or slots.
#[derive(Clone)]
struct HostProps {
    context: Option<Arc<UiContext>>,
    setup: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl PartialEq for HostProps {
    fn eq(&self, other: &Self) -> bool {
        let ctx_eq = match (&self.context, &other.context) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        let setup_eq = match (&self.setup, &other.setup) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        ctx_eq && setup_eq
    }
}

impl Props for HostProps {
    fn initial() -> Self {
        Self {
            context: None,
            setup: None,
        }
    }
    fn spec(_: &mut TsTypes) -> Vec<PropSpec> {
        Vec::new()
    }
    fn set(&mut self, name: &str, _: Option<AnyValue>) -> Result<bool, PropError> {
        Err(PropError(format!("unknown host prop: {name}")))
    }
    fn set_slot(&mut self, _: &str, _: Option<Slot>) -> bool {
        false
    }
    fn set_children(&mut self, _: Children) -> bool {
        false
    }
}

struct HostRoot;
impl Component for HostRoot {
    type Props = HostProps;
    type Event = NoEvent;

    fn view(props: HostProps, _: Scope<NoEvent>) -> impl IntoElement {
        let context = props.context.expect("app_root must supply a UI context");
        provide_context(context.as_ref().clone());
        if let Some(setup) = props.setup.as_ref() {
            setup();
        }
        app()
    }
}

#[component]
pub fn App() -> impl IntoElement {
    let context = use_context::<UiContext>().expect("mount App with app_root");
    let stores = Stores {
        status: status::Store::new(&context),
        rules: rules::Store::new(),
        activity: activity::Store::new(),
        settings: settings::Store::new(),
    };
    let app = Coordinator {
        root_owner: Owner::current(),
        active_tab: signal(AppTab::Status),
        context: stored(Arc::new(context)),
        stores: stored(stores),
        apps_catalog: signal(None),
        apps_busy: signal(false),
        apps_error: signal(None),
    };
    stores.status.start_refresh(app);
    stores.rules.ensure_loaded(app);
    app.run_diagnostics();
    root_shell(app)
}

#[derive(Clone, Copy)]
struct Stores {
    status: status::Store,
    rules: rules::Store,
    activity: activity::Store,
    settings: settings::Store,
}

/// Only this coordinator can reach multiple feature stores.
#[derive(Clone, Copy)]
pub(crate) struct Coordinator {
    root_owner: Owner,
    active_tab: Signal<AppTab>,
    context: Stored<Arc<UiContext>>,
    stores: Stored<Stores>,
    apps_catalog: Signal<Option<AppsCatalogReply>>,
    apps_busy: Signal<bool>,
    apps_error: Signal<Option<String>>,
}

impl Coordinator {
    pub(crate) fn context(self) -> Arc<UiContext> {
        self.context.get()
    }

    // Keep requests alive when a transient banner, dialog or tab unmounts.
    pub(crate) fn spawn_task(self, future: impl Future<Output = ()> + 'static) {
        self.root_owner.run(|| {
            spawn(future);
        });
    }

    pub(crate) fn active_tab(self) -> AppTab {
        self.active_tab.get()
    }

    pub(crate) fn select_tab(self, tab: AppTab) {
        self.active_tab.set(tab);
        let stores = self.stores.get();
        match tab {
            AppTab::Status => {
                self.refresh_status();
                stores.rules.ensure_loaded(self);
            }
            AppTab::Rules => {
                stores.rules.ensure_loaded(self);
                self.ensure_apps_loaded();
            }
            AppTab::Activity => {
                stores.activity.ensure_loaded(self);
                self.ensure_apps_loaded();
            }
            AppTab::Settings => {
                self.run_diagnostics();
                stores.rules.ensure_loaded(self);
            }
        }
    }

    pub(crate) fn refresh_status(self) {
        self.stores.get().status.refresh_status(self);
    }
    pub(crate) fn status_snapshot(self) -> Option<StatusSnapshot> {
        self.stores.get().status.snapshot()
    }
    pub(crate) fn status_busy(self) -> bool {
        self.stores.get().status.busy()
    }
    pub(crate) fn run_diagnostics(self) {
        self.stores.get().settings.run_diagnostics(self);
    }
    pub(crate) fn refresh_rules_snapshot(self) {
        self.stores.get().rules.refresh_rules(self);
    }

    pub(crate) async fn host_action(self, action: HostAction) -> Result<(), String> {
        let host = self.context().host_actions.clone();
        blocking(move || host.execute(action))
            .await
            .map_err(|e| format!("宿主准备调用异常: {e}"))?
            .map(|_| ())
            .map_err(|e| format!("宿主前置准备未完成: {e}"))
    }

    pub(crate) fn reconnect_service(self) {
        self.spawn_task(async move {
            if let Some(action) = self.context().capabilities.reconnect {
                if let Err(message) = self.host_action(action).await {
                    self.stores.get().status.report(message);
                }
            }
            self.refresh_status();
            self.run_diagnostics();
            self.refresh_rules_snapshot();
        });
    }

    pub(crate) fn rules_busy(self) -> bool {
        self.stores.get().rules.busy()
    }
    pub(crate) fn rules_snapshot(self) -> Option<RulesSnapshot> {
        self.stores.get().rules.snapshot()
    }
    pub(crate) fn rules_feedback(self) -> Option<String> {
        self.stores.get().rules.feedback()
    }
    pub(crate) fn rules_error(self) -> Option<crate::client::IpcError> {
        self.stores.get().rules.error()
    }
    pub(crate) fn standard_action(self) -> StandardRuleAction {
        self.stores.get().rules.standard_action()
    }
    pub(crate) fn set_standard_action(self, action: StandardRuleAction) {
        self.stores.get().rules.set_standard_action(action);
    }
    pub(crate) fn apply_standard_mode(self, action: StandardRuleAction) {
        self.stores.get().rules.apply_standard_mode(self, action);
    }
    pub(crate) fn disable_standard_mode(self) {
        self.stores.get().rules.disable_standard_mode(self);
    }
    pub(crate) fn saved_revision(self) -> Option<u64> {
        self.stores.get().rules.saved_revision()
    }
    pub(crate) fn begin_rules(self) -> bool {
        self.stores.get().rules.begin()
    }
    pub(crate) fn finish_rules(self) {
        self.stores.get().rules.finish_and_drain(self);
    }

    /// One-click resync after a CAS `revision_conflict` across Rules / Activity / Settings:
    /// clears conflict markers, preserves active form/JSON drafts, and refreshes both
    /// authoritative `rules.export` and `status`.
    pub(crate) fn resync_after_conflict(self) {
        let stores = self.stores.get();
        stores.rules.clear_conflict_state();
        stores.rules.mark_preserve_editor_on_resync();
        stores.settings.clear_conflict_state();
        stores.activity.clear_conflict_state();
        stores
            .rules
            .report("正在重新同步最新修订号与运行状态（当前表单输入已保留）…".into());
        self.refresh_rules_snapshot();
        self.refresh_status();
    }

    pub(crate) fn apply_rules_snapshot(self, snapshot: RulesSnapshot, force: bool) {
        let stores = self.stores.get();
        stores.settings.sync_editors(&snapshot, force);
        stores.rules.replace(snapshot);
    }

    pub(crate) fn ensure_apps_loaded(self) {
        if self.apps_catalog.with_untracked(Option::is_none) && !self.apps_busy.get_untracked() {
            self.refresh_apps_catalog(false);
        }
    }

    pub(crate) fn refresh_apps_catalog(self, force_refresh: bool) {
        if self.apps_busy.get_untracked() {
            return;
        }
        self.apps_busy.set(true);
        self.apps_error.set(None);
        self.spawn_task(async move {
            const PAGE_LIMIT: u32 = 2048;
            const MAX_FETCH_ITEMS: usize = 4096;
            const MAX_ATTEMPTS: usize = 2;
            let mut attempt = 0usize;
            loop {
                attempt += 1;
                let first_params = AppsCatalogParams {
                    keyword: None,
                    refresh: force_refresh && attempt == 1,
                    offset: 0,
                    limit: PAGE_LIMIT,
                };
                match self.context().fetch_apps_catalog(first_params).await {
                    Ok(mut combined) => {
                        let target_total = (combined.total as usize).min(MAX_FETCH_ITEMS);
                        let mut last_page_truncated = combined.truncated;
                        let mut partial_err: Option<String> = None;
                        let mut revision_drifted = false;
                        while combined.items.len() < target_total {
                            let next_offset = combined.items.len() as u32;
                            let next_params = AppsCatalogParams {
                                keyword: None,
                                refresh: false,
                                offset: next_offset,
                                limit: PAGE_LIMIT,
                            };
                            match self.context().fetch_apps_catalog(next_params).await {
                                Ok(page) if page.revision != combined.revision => {
                                    revision_drifted = true;
                                    break;
                                }
                                Ok(page) if !page.items.is_empty() => {
                                    combined.stale |= page.stale;
                                    last_page_truncated = page.truncated;
                                    combined.items.extend(page.items);
                                }
                                Ok(page) => {
                                    last_page_truncated = page.truncated;
                                    break;
                                }
                                Err(err) => {
                                    partial_err = Some(err.display_text());
                                    break;
                                }
                            }
                        }
                        if revision_drifted && attempt < MAX_ATTEMPTS {
                            continue;
                        }
                        combined.truncated = last_page_truncated
                            || revision_drifted
                            || combined.items.len() < combined.total as usize;
                        self.apps_catalog.set(Some(combined));
                        self.apps_error.set(partial_err);
                        break;
                    }
                    Err(err) => {
                        self.apps_error.set(Some(err.display_text()));
                        break;
                    }
                }
            }
            self.apps_busy.set(false);
        });
    }

    pub(crate) fn apps_busy(self) -> bool {
        self.apps_busy.get()
    }

    pub(crate) fn apps_error(self) -> Option<String> {
        self.apps_error.get()
    }

    pub(crate) fn matching_apps(self, query: &str, max_items: usize) -> Vec<AppCatalogItem> {
        self.apps_catalog.with(|opt| {
            let Some(reply) = opt else {
                return Vec::new();
            };
            filter_catalog_items(&reply.items, query, max_items)
        })
    }

    pub(crate) fn apps_total_count(self) -> u32 {
        self.apps_catalog
            .with(|opt| opt.as_ref().map_or(0, |reply| reply.total))
    }

    pub(crate) fn apps_catalog_snapshot(self) -> Option<AppsCatalogReply> {
        self.apps_catalog.get()
    }

    pub(crate) fn subject_display_inline(
        self,
        subject: Option<&str>,
        raw_uid: Option<u32>,
    ) -> String {
        let catalog = self.apps_catalog.get();
        crate::shared::formatting::format_subject_inline(subject, raw_uid, catalog.as_ref())
    }

    pub(crate) fn subject_gate_label(self, subject: &str) -> String {
        let catalog = self.apps_catalog.get();
        crate::shared::formatting::format_network_gate_subject_label(subject, catalog.as_ref())
    }

    pub(crate) fn open_rule_editor_from_activity(self, item: ActivityItem) {
        let prefill = rules::RulePrefill::from_activity(&item, TargetPlatform::current());
        let stores = self.stores.get();
        stores.rules.open_prefilled_rule_editor(prefill);
        self.select_tab(AppTab::Rules);
    }

    pub(crate) fn create_quick_rule_action(
        self,
        item: ActivityItem,
        action: QuickRuleAction,
    ) {
        let stores = self.stores.get();
        if stores.activity.busy() || !self.begin_rules() {
            return;
        }
        stores.activity.set_quick_rule_conflict(false);
        stores.activity.report("正在读取权威规则版本并提交…".into());
        self.spawn_task(async move {
            match rules::submit_quick_rule_action(&self.context(), item, action).await {
                Ok((snapshot, name)) => {
                    let message = format!(
                        "已创建快捷规则「{name}」(saved_revision={})",
                        snapshot.saved_revision
                    );
                    self.apply_rules_snapshot(snapshot, false);
                    stores.rules.report(message);
                    self.refresh_status();
                    if self.active_tab.get_untracked() == AppTab::Activity {
                        self.select_tab(AppTab::Rules);
                    }
                    stores.activity.clear_feedback();
                }
                Err(err) => {
                    stores.activity.set_quick_rule_conflict(err.is_conflict);
                    stores.activity.report(err.message);
                }
            }
            self.finish_rules();
        });
    }
}

fn root_shell(store: Coordinator) -> impl IntoElement {
    view()
        .flex_1()
        .bg(move || theme().background)
        .pt_safe_area_plus(px(10.0))
        .pb_safe_area_plus(px(8.0))
        .child(header_bar(store))
        .child(global_degraded_strip(store))
        .child(
            view()
                .flex_1()
                .child(when(
                    move || store.active_tab() == AppTab::Status,
                    move || status::status_tab(store.stores.get().status, store),
                ))
                .child(when(
                    move || store.active_tab() == AppTab::Rules,
                    move || rules::rules_tab(store.stores.get().rules, store),
                ))
                .child(when(
                    move || store.active_tab() == AppTab::Activity,
                    move || activity::activity_tab(store.stores.get().activity, store),
                ))
                .child(when(
                    move || store.active_tab() == AppTab::Settings,
                    move || settings::settings_tab(store.stores.get().settings, store),
                )),
        )
        .child(tab_bar(store))
}

fn header_bar(store: Coordinator) -> impl IntoElement {
    view()
        .flex_row()
        .items_center()
        .justify_between()
        .px_4()
        .py_2()
        .border_b_1()
        .border_color(move || theme().border)
        .child(
            view()
                .gap_1()
                .child(
                    text("Sakamoto 防火墙")
                        .text_lg()
                        .font_weight(FontWeight::BOLD)
                        .text_color(move || theme().foreground),
                )
                .child(
                    text(store.context().capabilities.host_name)
                        .text_xs()
                        .text_color(move || theme().muted_foreground),
                ),
        )
        .child(
            view()
                .px_2()
                .py_1()
                .rounded(move || theme().radius)
                .bg(move || theme().secondary)
                .child(
                    text(move || match store.status_snapshot() {
                        Some(snap) if snap.connected => match snap.runtime {
                            Some(rt) => format!(
                                "{} · {}",
                                crate::shared::formatting::runtime_state_label(&rt),
                                rt.health
                            ),
                            None => "已连接".to_string(),
                        },
                        Some(_) => "未连接".to_string(),
                        None => "连接中…".to_string(),
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().secondary_foreground),
                ),
        )
}

fn global_degraded_strip(store: Coordinator) -> impl IntoElement {
    when(
        move || {
            store.active_tab() != AppTab::Status
                && store
                    .status_snapshot()
                    .and_then(|snap| snap.protection_degraded)
                    .is_some()
        },
        move || {
            view()
                .flex_row()
                .items_center()
                .justify_between()
                .flex_wrap()
                .gap_2()
                .px_4()
                .py_2()
                .border_b_1()
                .border_color(move || theme().destructive)
                .bg(move || theme().card)
                .child(
                    text(move || {
                        store
                            .status_snapshot()
                            .and_then(|snap| snap.protection_degraded)
                            .map(|a| format!("防护已降级: {}", a.compact_summary()))
                            .unwrap_or_else(|| "防护已降级".to_string())
                    })
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(move || theme().destructive),
                )
                .child(crate::shared::widgets::secondary_button(
                    "查看状态与诊断",
                    move || false,
                    move || {
                        store.select_tab(AppTab::Status);
                        store.refresh_status();
                    },
                ))
        },
    )
}

/// Filter `apps.catalog` entries by keyword. Only entries with a valid numeric
/// UID (`valid_uid(Some(item.uid))`, excluding sentinel `u32::MAX` / `4294967295`)
/// participate in numeric UID string matching so searching `"4294967295"` never
/// matches unrelated UID-less system/service entries.
pub(crate) fn filter_catalog_items(
    items: &[AppCatalogItem],
    query: &str,
    max_items: usize,
) -> Vec<AppCatalogItem> {
    let needle = query.trim().to_ascii_lowercase();
    items
        .iter()
        .filter(|item| {
            if needle.is_empty() {
                return true;
            }
            item.label.to_ascii_lowercase().contains(&needle)
                || item
                    .package
                    .as_deref()
                    .is_some_and(|pkg| pkg.to_ascii_lowercase().contains(&needle))
                || item.subject.to_ascii_lowercase().contains(&needle)
                || crate::shared::formatting::valid_uid(Some(item.uid))
                    .is_some_and(|u| u.to_string().contains(&needle))
        })
        .take(max_items)
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use sakamoto_control_ipc::AppCatalogKind;

    #[test]
    fn app_search_filters_sentinel_uid_4294967295_while_keeping_valid_uids() {
        let items = vec![
            AppCatalogItem {
                uid: u32::MAX,
                subject: "linux.svc:sshd.service".into(),
                subject_id: 1,
                package: Some("sshd.service".into()),
                label: "OpenSSH Server".into(),
                kind: AppCatalogKind::Service,
                user_id: None,
                profile: None,
                available: true,
            },
            AppCatalogItem {
                uid: u32::MAX,
                subject: "linux.app:org.mozilla.firefox".into(),
                subject_id: 2,
                package: Some("org.mozilla.firefox".into()),
                label: "Firefox".into(),
                kind: AppCatalogKind::App,
                user_id: None,
                profile: None,
                available: true,
            },
            AppCatalogItem {
                uid: 0,
                subject: "linux.uid:0".into(),
                subject_id: 3,
                package: None,
                label: "root".into(),
                kind: AppCatalogKind::System,
                user_id: None,
                profile: None,
                available: true,
            },
            AppCatalogItem {
                uid: 10123,
                subject: "android.app:com.example.mail".into(),
                subject_id: 4,
                package: Some("com.example.mail".into()),
                label: "示例邮件".into(),
                kind: AppCatalogKind::App,
                user_id: Some(0),
                profile: None,
                available: true,
            },
        ];

        assert!(
            filter_catalog_items(&items, "4294967295", 20).is_empty(),
            "searching sentinel UID 4294967295 must not match UID-less services/apps"
        );
        assert!(filter_catalog_items(&items, "429496", 20).is_empty());

        let uid_hits = filter_catalog_items(&items, "10123", 20);
        assert_eq!(uid_hits.len(), 1);
        assert_eq!(uid_hits[0].subject, "android.app:com.example.mail");

        let root_hits = filter_catalog_items(&items, "0", 20);
        assert!(root_hits.iter().any(|i| i.subject == "linux.uid:0"));
        assert!(!root_hits.iter().any(|i| i.subject == "linux.svc:sshd.service"));

        let name_hits = filter_catalog_items(&items, "sshd", 20);
        assert_eq!(name_hits.len(), 1);
        assert_eq!(name_hits[0].subject, "linux.svc:sshd.service");
    }
}
