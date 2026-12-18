use crate::client::{RulesSnapshot, StatusSnapshot};
use crate::features::{activity, rules, settings, status};
use crate::navigation::{tab_bar, AppTab};
use crate::{HostAction, UiContext};
use nsh_base::theme;
use nsh_core::element::{AnyValue, PropError, PropSpec, Root, TsTypes};
use nsh_core::prelude::*;
use sakamoto_control_ipc::ActivityItem;
use std::future::Future;
use std::sync::Arc;

/// Bind the context to this root, not to the thread that happens to mount it.
pub fn app_root(context: UiContext) -> Root {
    let context = Arc::new(context);
    Root::new::<HostRoot>(move || HostProps(Some(context.clone())))
}

// NSH initializes props before applying the factory's value. This Rust-only
// payload has no script-visible fields or slots.
#[derive(Clone)]
struct HostProps(Option<Arc<UiContext>>);

impl PartialEq for HostProps {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }
}

impl Props for HostProps {
    fn initial() -> Self {
        Self(None)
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
        let context = props.0.expect("app_root must supply a UI context");
        provide_context(context.as_ref().clone());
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
    };
    stores.status.start_refresh(app);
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
            AppTab::Status => self.refresh_status(),
            AppTab::Rules => stores.rules.ensure_loaded(self),
            AppTab::Activity => stores.activity.ensure_loaded(self),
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
        });
    }

    pub(crate) fn rules_busy(self) -> bool {
        self.stores.get().rules.busy()
    }
    pub(crate) fn saved_revision(self) -> Option<u64> {
        self.stores.get().rules.saved_revision()
    }
    pub(crate) fn begin_rules(self) -> bool {
        self.stores.get().rules.begin()
    }
    pub(crate) fn finish_rules(self) {
        self.stores.get().rules.finish();
    }

    pub(crate) fn apply_rules_snapshot(self, snapshot: RulesSnapshot, force: bool) {
        let stores = self.stores.get();
        stores.settings.sync_editors(&snapshot, force);
        stores.rules.replace(snapshot);
    }

    pub(crate) fn create_quick_rule(self, item: ActivityItem, allow: bool) {
        let stores = self.stores.get();
        if stores.activity.busy() || !self.begin_rules() {
            return;
        }
        stores.activity.report("正在读取权威规则版本并提交…".into());
        self.spawn_task(async move {
            match rules::submit_quick_rule(&self.context(), item, allow).await {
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
                Err(message) => stores.activity.report(message),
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
