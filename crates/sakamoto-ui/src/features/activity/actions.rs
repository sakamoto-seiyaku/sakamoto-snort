use super::Store;
use crate::app::Coordinator;
use sakamoto_control_ipc::{
    l7_protocol_id_from_name, l7_protocol_key_from_id, ActivityItem, ActivityKind,
    ActivityPageParams,
};

/// Normalize user-entered L7 protocol filter tokens (aliases like `postgres` ->
/// `postgresql`, `ssl` -> `tls`, `ftp_control` -> `ftp-control`, handshake
/// signal tokens `ech` / `quic_v2` / `grpc`, etc.).
pub(crate) fn normalize_l7_filter_input(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    match lower.as_str() {
        "ech" | "ech-seen" | "ech_seen" => return Some("ech".to_string()),
        "quic-v2" | "quic_v2" | "quic-v2-seen" | "quic_v2_seen" => {
            return Some("quic_v2".to_string())
        }
        "grpc" | "grpc-seen" | "grpc_seen" => return Some("grpc".to_string()),
        "postgres" | "pg" | "pgsql" => return Some("postgresql".to_string()),
        "http/2" | "h2" => return Some("http2".to_string()),
        "ws" | "wss" => return Some("websocket".to_string()),
        "wg" => return Some("wireguard".to_string()),
        _ => {}
    }
    if let Some(canonical) = l7_protocol_id_from_name(&lower).and_then(l7_protocol_key_from_id) {
        return Some(canonical.to_string());
    }
    Some(lower)
}

/// Pure helper that constructs `ActivityPageParams` from current filter state.
pub(crate) fn build_activity_page_params(
    kind: ActivityKind,
    keyword: &str,
    l7_protocol: &str,
    offset: usize,
    limit: usize,
) -> ActivityPageParams {
    let kw = keyword.trim();
    ActivityPageParams {
        kind,
        keyword: (!kw.is_empty()).then(|| kw.to_string()),
        subject: None,
        l7_protocol: normalize_l7_filter_input(l7_protocol),
        offset,
        limit,
    }
}

impl Store {
    pub(crate) fn ensure_loaded(self, app: Coordinator) {
        if self.activity_page.with_untracked(Option::is_none) {
            self.refresh_activity(app);
        }
    }

    pub(super) fn refresh_activity(self, app: Coordinator) {
        if self.activity_busy.get_untracked() {
            self.pending_refresh.set(true);
            return;
        }
        self.pending_refresh.set(false);
        let kind = self.activity_kind.get_untracked();
        let kw = self.activity_keyword.get_untracked();
        let l7 = self.activity_l7_filter.get_untracked();
        let offset = self.activity_offset.get_untracked();
        let limit = self.activity_limit.get_untracked();
        let params = build_activity_page_params(kind, &kw, &l7, offset, limit);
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
            if self.pending_refresh.get_untracked() {
                self.pending_refresh.set(false);
                self.refresh_activity(app);
            }
        });
    }

    pub(super) fn set_activity_kind(self, app: Coordinator, kind: ActivityKind) {
        if self.activity_kind.get_untracked() != kind {
            self.activity_kind.set(kind);
            self.activity_offset.set(0);
        }
        self.refresh_activity(app);
    }

    pub(super) fn set_l7_filter(self, app: Coordinator, l7_key: &str) {
        self.activity_l7_filter.set(l7_key.to_string());
        self.activity_offset.set(0);
        self.refresh_activity(app);
    }

    pub(super) fn apply_activity_search(self, app: Coordinator) {
        self.activity_offset.set(0);
        self.refresh_activity(app);
    }

    pub(super) fn clear_activity_search(self, app: Coordinator) {
        self.activity_keyword.set(String::new());
        self.activity_l7_filter.set(String::new());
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

    pub(super) fn open_rule_builder_from_item(self, app: Coordinator, item: ActivityItem) {
        app.open_rule_editor_from_activity(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_filter_params_carry_l7_protocol_and_keyword() {
        let params = build_activity_page_params(
            ActivityKind::Connections,
            " example.com ",
            " QUIC ",
            20,
            20,
        );
        assert_eq!(params.kind, ActivityKind::Connections);
        assert_eq!(params.keyword.as_deref(), Some("example.com"));
        assert_eq!(params.l7_protocol.as_deref(), Some("quic"));
        assert_eq!(params.offset, 20);
        assert_eq!(params.limit, 20);

        let cleared = build_activity_page_params(ActivityKind::Dns, "  ", "", 0, 20);
        assert_eq!(cleared.keyword, None);
        assert_eq!(cleared.l7_protocol, None);

        // Alias normalization: postgres -> postgresql, ssl -> tls, ftp_control -> ftp-control,
        // quic-v2 -> quic_v2, ech-seen -> ech.
        assert_eq!(
            normalize_l7_filter_input(" postgres ").as_deref(),
            Some("postgresql")
        );
        assert_eq!(normalize_l7_filter_input("SSL").as_deref(), Some("tls"));
        assert_eq!(
            normalize_l7_filter_input("ftp_control").as_deref(),
            Some("ftp-control")
        );
        assert_eq!(
            normalize_l7_filter_input("quic-v2").as_deref(),
            Some("quic_v2")
        );
        assert_eq!(
            normalize_l7_filter_input("ech-seen").as_deref(),
            Some("ech")
        );
    }
}
