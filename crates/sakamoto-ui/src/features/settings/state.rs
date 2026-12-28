use crate::client::{DiagnosticsSnapshot, DnsUpstreamState, RulesSnapshot};
use nsh_core::prelude::*;
use sakamoto_control_ipc::{
    detect_dns_preset, format_dns_config_spec, DnsConfigSpec, DnsPresetMode,
};

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) dns_enabled: Signal<bool>,
    pub(super) dns_address: Signal<String>,
    pub(super) dns_port: Signal<String>,
    pub(super) dns_saved: Signal<DnsUpstreamState>,
    pub(super) dns_active: Signal<DnsUpstreamState>,
    pub(super) dns_saved_spec: Signal<Option<DnsConfigSpec>>,
    pub(super) dns_assoc_enforcement: Signal<bool>,
    pub(super) dns_spec_applied: Signal<bool>,
    pub(super) dns_spec_digest: Signal<Option<String>>,
    pub(super) dns_preset_id: Signal<String>,
    pub(super) dns_preset_mode: Signal<DnsPresetMode>,
    pub(super) dns_spec_text: Signal<String>,
    pub(super) dns_spec_dirty: Signal<bool>,
    pub(super) dns_dirty: Signal<bool>,
    pub(super) dns_feedback: Signal<Option<String>>,
    pub(super) dns_conflict: Signal<bool>,
    pub(super) forward_protection_enabled: Signal<bool>,
    pub(super) forward_feedback: Signal<Option<String>>,
    pub(super) forward_error: Signal<Option<String>>,
    pub(super) forward_conflict: Signal<bool>,
    pub(super) over_budget_fail_closed: Signal<bool>,
    pub(super) over_budget_feedback: Signal<Option<String>>,
    pub(super) over_budget_error: Signal<Option<String>>,
    pub(super) over_budget_conflict: Signal<bool>,
    pub(super) json_buffer: Signal<String>,
    pub(super) json_dirty: Signal<bool>,
    pub(super) json_feedback: Signal<Option<String>>,
    pub(super) json_error: Signal<Option<String>>,
    pub(super) json_conflict: Signal<bool>,
    pub(super) diagnostics: Signal<Option<DiagnosticsSnapshot>>,
}

impl Store {
    pub(crate) fn new() -> Self {
        Self {
            dns_enabled: signal(false),
            dns_address: signal(String::new()),
            dns_port: signal("53".to_string()),
            dns_saved: signal(DnsUpstreamState::default()),
            dns_active: signal(DnsUpstreamState::default()),
            dns_saved_spec: signal(None),
            dns_assoc_enforcement: signal(false),
            dns_spec_applied: signal(false),
            dns_spec_digest: signal(None),
            dns_preset_id: signal("cloudflare".to_string()),
            dns_preset_mode: signal(DnsPresetMode::Dot),
            dns_spec_text: signal("off".to_string()),
            dns_spec_dirty: signal(false),
            dns_dirty: signal(false),
            dns_feedback: signal(None),
            dns_conflict: signal(false),
            forward_protection_enabled: signal(false),
            forward_feedback: signal(None),
            forward_error: signal(None),
            forward_conflict: signal(false),
            over_budget_fail_closed: signal(true),
            over_budget_feedback: signal(None),
            over_budget_error: signal(None),
            over_budget_conflict: signal(false),
            json_buffer: signal(String::new()),
            json_dirty: signal(false),
            json_feedback: signal(None),
            json_error: signal(None),
            json_conflict: signal(false),
            diagnostics: signal(None),
        }
    }

    pub(crate) fn clear_conflict_state(self) {
        let mut snapshot = SettingsConflictSnapshot {
            dns_conflict: self.dns_conflict.get_untracked(),
            dns_feedback: self.dns_feedback.get_untracked(),
            forward_conflict: self.forward_conflict.get_untracked(),
            forward_error: self.forward_error.get_untracked(),
            over_budget_conflict: self.over_budget_conflict.get_untracked(),
            over_budget_error: self.over_budget_error.get_untracked(),
            json_conflict: self.json_conflict.get_untracked(),
            json_error: self.json_error.get_untracked(),
        };
        snapshot.clear_conflicted_cards();
        self.dns_conflict.set(snapshot.dns_conflict);
        self.dns_feedback.set(snapshot.dns_feedback);
        self.forward_conflict.set(snapshot.forward_conflict);
        self.forward_error.set(snapshot.forward_error);
        self.over_budget_conflict.set(snapshot.over_budget_conflict);
        self.over_budget_error.set(snapshot.over_budget_error);
        self.json_conflict.set(snapshot.json_conflict);
        self.json_error.set(snapshot.json_error);
    }

    pub(crate) fn sync_editors(self, snap: &RulesSnapshot, force_sync_editors: bool) {
        let custom_udp_enabled = match &snap.dns_spec {
            Some(DnsConfigSpec::Off) | Some(DnsConfigSpec::Program { .. }) => false,
            Some(DnsConfigSpec::SimpleUdp { .. }) => true,
            None => snap.dns.as_ref().is_some_and(|d| d.enabled),
        };
        if let Some(dns) = &snap.dns {
            self.dns_saved.set(dns.clone());
            if force_sync_editors || !self.dns_dirty.get_untracked() {
                self.dns_enabled.set(custom_udp_enabled);
                self.dns_address.set(if custom_udp_enabled {
                    dns.address.clone().unwrap_or_default()
                } else {
                    String::new()
                });
                self.dns_port.set(if !custom_udp_enabled || dns.port == 0 {
                    "53".to_string()
                } else {
                    dns.port.to_string()
                });
                self.dns_dirty.set(false);
            }
        }
        let saved_spec_changed = self
            .dns_saved_spec
            .with_untracked(|prev| prev.as_ref() != snap.dns_spec.as_ref());
        self.dns_saved_spec.set(snap.dns_spec.clone());
        self.dns_assoc_enforcement
            .set(snap.dns_assoc_enforcement_enabled);
        self.dns_spec_applied.set(snap.dns_spec_applied);
        self.dns_spec_digest.set(snap.dns_spec_digest.clone());
        self.forward_protection_enabled
            .set(snap.forward_protection_enabled);
        self.over_budget_fail_closed
            .set(snap.over_budget_fail_closed);
        if let Some(spec) = &snap.dns_spec {
            if force_sync_editors || saved_spec_changed {
                if let Some((preset_id, mode)) = detect_dns_preset(spec) {
                    self.dns_preset_id.set(preset_id.to_string());
                    self.dns_preset_mode.set(mode);
                }
            }
            if force_sync_editors || !self.dns_spec_dirty.get_untracked() {
                self.dns_spec_text.set(format_dns_config_spec(spec));
                self.dns_spec_dirty.set(false);
            }
        } else if force_sync_editors || !self.dns_spec_dirty.get_untracked() {
            self.dns_spec_text.set("off".to_string());
            self.dns_spec_dirty.set(false);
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
    }
}

/// Pure production state-transition snapshot executed by `Store::clear_conflict_state`
/// so unit tests exercise the exact per-card conflict clearing logic directly.
struct SettingsConflictSnapshot {
    dns_conflict: bool,
    dns_feedback: Option<String>,
    forward_conflict: bool,
    forward_error: Option<String>,
    over_budget_conflict: bool,
    over_budget_error: Option<String>,
    json_conflict: bool,
    json_error: Option<String>,
}

impl SettingsConflictSnapshot {
    fn clear_conflicted_cards(&mut self) {
        if self.dns_conflict {
            self.dns_feedback = None;
            self.dns_conflict = false;
        }
        if self.forward_conflict {
            self.forward_error = None;
            self.forward_conflict = false;
        }
        if self.over_budget_conflict {
            self.over_budget_error = None;
            self.over_budget_conflict = false;
        }
        if self.json_conflict {
            self.json_error = None;
            self.json_conflict = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_conflict_state_clears_only_conflicted_cards_preserving_other_validation_errors() {
        let mut snap = SettingsConflictSnapshot {
            dns_conflict: false,
            dns_feedback: Some("无效 DNS 端口".into()),
            forward_conflict: false,
            forward_error: Some("FORWARD 参数校验失败".into()),
            over_budget_conflict: true,
            over_budget_error: Some("修订号冲突，请重新同步".into()),
            json_conflict: false,
            json_error: Some("JSON 语法错误: line 3".into()),
        };

        snap.clear_conflicted_cards();

        assert!(!snap.over_budget_conflict);
        assert!(snap.over_budget_error.is_none());
        assert_eq!(snap.dns_feedback.as_deref(), Some("无效 DNS 端口"));
        assert_eq!(
            snap.forward_error.as_deref(),
            Some("FORWARD 参数校验失败")
        );
        assert_eq!(snap.json_error.as_deref(), Some("JSON 语法错误: line 3"));
    }
}
