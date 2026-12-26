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
    pub(super) forward_protection_enabled: Signal<bool>,
    pub(super) forward_feedback: Signal<Option<String>>,
    pub(super) forward_error: Signal<Option<String>>,
    pub(super) json_buffer: Signal<String>,
    pub(super) json_dirty: Signal<bool>,
    pub(super) json_feedback: Signal<Option<String>>,
    pub(super) json_error: Signal<Option<String>>,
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
            forward_protection_enabled: signal(false),
            forward_feedback: signal(None),
            forward_error: signal(None),
            json_buffer: signal(String::new()),
            json_dirty: signal(false),
            json_feedback: signal(None),
            json_error: signal(None),
            diagnostics: signal(None),
        }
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
