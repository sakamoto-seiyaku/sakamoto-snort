use crate::client::{DiagnosticsSnapshot, DnsUpstreamState, RulesSnapshot};
use nsh_core::prelude::*;

#[derive(Clone, Copy)]
pub(crate) struct Store {
    pub(super) dns_enabled: Signal<bool>,
    pub(super) dns_address: Signal<String>,
    pub(super) dns_port: Signal<String>,
    pub(super) dns_saved: Signal<DnsUpstreamState>,
    pub(super) dns_active: Signal<DnsUpstreamState>,
    pub(super) dns_dirty: Signal<bool>,
    pub(super) dns_feedback: Signal<Option<String>>,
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
            dns_dirty: signal(false),
            dns_feedback: signal(None),
            json_buffer: signal(String::new()),
            json_dirty: signal(false),
            json_feedback: signal(None),
            json_error: signal(None),
            diagnostics: signal(None),
        }
    }

    pub(crate) fn sync_editors(self, snap: &RulesSnapshot, force_sync_editors: bool) {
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
    }
}
