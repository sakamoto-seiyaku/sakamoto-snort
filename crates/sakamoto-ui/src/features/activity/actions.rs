use super::Store;
use crate::app::Coordinator;
use sakamoto_control_ipc::{ActivityKind, ActivityPageParams};

impl Store {
    pub(crate) fn ensure_loaded(self, app: Coordinator) {
        if self.activity_page.with_untracked(Option::is_none) {
            self.refresh_activity(app);
        }
    }

    pub(super) fn refresh_activity(self, app: Coordinator) {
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
            subject: None,
            l7_protocol: None,
            offset,
            limit,
        };
        self.activity_busy.set(true);
        self.activity_error.set(None);
        app.spawn_task(async move {
            match app.context().fetch_activity_page(params).await {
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

    pub(super) fn set_activity_kind(self, app: Coordinator, kind: ActivityKind) {
        if self.activity_kind.get_untracked() != kind {
            self.activity_kind.set(kind);
            self.activity_offset.set(0);
        }
        self.refresh_activity(app);
    }

    pub(super) fn apply_activity_search(self, app: Coordinator) {
        self.activity_offset.set(0);
        self.refresh_activity(app);
    }

    pub(super) fn clear_activity_search(self, app: Coordinator) {
        self.activity_keyword.set(String::new());
        self.activity_offset.set(0);
        self.refresh_activity(app);
    }

    pub(super) fn prev_activity_page(self, app: Coordinator) {
        let offset = self.activity_offset.get_untracked();
        let limit = self.activity_limit.get_untracked();
        if offset > 0 {
            self.activity_offset.set(offset.saturating_sub(limit));
            self.refresh_activity(app);
        }
    }

    pub(super) fn next_activity_page(self, app: Coordinator) {
        let Some(page) = self.activity_page.get_untracked() else {
            return;
        };
        if page.has_more {
            let next = page.offset.saturating_add(page.limit);
            self.activity_offset.set(next);
            self.refresh_activity(app);
        }
    }
}
