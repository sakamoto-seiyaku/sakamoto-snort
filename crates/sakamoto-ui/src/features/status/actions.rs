use super::Store;
use crate::{app::Coordinator, client::StatusSnapshot, HostAction, ProfileOption};
use nsh_core::prelude::set_interval;
use std::time::Duration;

#[derive(Clone, Copy)]
pub(super) enum Lifecycle {
    Start,
    Pause,
    Resume,
    Stop,
}

impl Store {
    pub(crate) fn start_refresh(self, app: Coordinator) {
        self.refresh_status(app);
        if let Some(interval) = app
            .context()
            .refresh_interval
            .filter(|d| *d >= Duration::from_millis(500))
        {
            set_interval(interval, move || {
                if self.auto_refresh.get_untracked() {
                    self.refresh_status(app);
                }
            });
        }
    }

    pub(crate) fn refresh_status(self, app: Coordinator) {
        if self.status_busy.get_untracked() {
            self.pending_refresh.set(true);
            return;
        }
        self.pending_refresh.set(false);
        self.status_busy.set(true);
        app.spawn_task(async move {
            let ctx = app.context();
            let snap = ctx.fetch_status().await;
            if !self.user_selected.get_untracked() {
                if let (Some(rt), Some(selector)) = (&snap.runtime, ctx.capabilities.selector) {
                    if let Some(option) = selector.options.iter().find(|p| p.profile == rt.profile)
                    {
                        self.profile.set(Some(*option));
                    }
                }
            }
            self.status.set(Some(snap));
            self.finish_and_drain(app);
        });
    }

    fn finish_and_drain(self, app: Coordinator) {
        self.status_busy.set(false);
        if self.pending_refresh.get_untracked() {
            self.pending_refresh.set(false);
            self.refresh_status(app);
        }
    }

    pub(super) fn select_profile(self, option: ProfileOption) {
        self.user_selected.set(true);
        self.profile.set(Some(option));
        self.report(format!("已选择运行模式: {}", option.label));
    }

    pub(super) fn request_permission(self, app: Coordinator, action: HostAction) {
        app.spawn_task(async move {
            if let Err(message) = app.host_action(action).await {
                self.report(message);
            }
        });
    }

    pub(super) fn run(self, app: Coordinator, op: Lifecycle) {
        if self.status_busy.get_untracked() {
            return;
        }
        let (pending, ok) = match op {
            Lifecycle::Start => ("正在启动防火墙运行时…", "已提交启动指令"),
            Lifecycle::Pause => ("正在暂停拦截…", "已暂停"),
            Lifecycle::Resume => ("正在恢复拦截…", "已恢复"),
            Lifecycle::Stop => ("正在停止防火墙运行时…", "已停止"),
        };
        self.status_busy.set(true);
        self.report(pending.into());
        let selected = self.profile.get_untracked();
        app.spawn_task(async move {
            let ctx = app.context();
            let result = match op {
                Lifecycle::Start => {
                    if let Some(action) = selected.and_then(|p| p.prepare) {
                        if let Err(message) = app.host_action(action).await {
                            self.report(message);
                            self.finish_and_drain(app);
                            return;
                        }
                    }
                    ctx.start_runtime(selected.map(|p| p.profile)).await
                }
                Lifecycle::Pause => ctx.pause_runtime().await,
                Lifecycle::Resume => ctx.resume_runtime().await,
                Lifecycle::Stop => ctx.stop_runtime().await,
            };
            match result {
                Ok(rt) => {
                    self.status
                        .set(Some(StatusSnapshot::from_runtime(rt, &ctx.capabilities)));
                    self.report(ok.into());
                    app.refresh_rules_snapshot();
                }
                Err(err) => {
                    let previous = self.status.get_untracked().and_then(|s| s.runtime);
                    let prefix = if matches!(op, Lifecycle::Start) {
                        "启动失败"
                    } else {
                        "操作失败"
                    };
                    self.report(format!("{prefix}: {}", err.display_text()));
                    self.status.set(Some(StatusSnapshot::from_action_error(
                        previous.as_ref(),
                        err,
                        &ctx.capabilities,
                    )));
                }
            }
            self.finish_and_drain(app);
        });
    }
}
