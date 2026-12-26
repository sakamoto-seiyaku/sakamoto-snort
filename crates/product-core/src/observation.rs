//! Session-backed live and saved observation queries.
pub use sakamoto_product_observation::*;
use crate::{vapi as ffi, ErrorCode, ProductCore, ProductError, Status};

/// Saved-history branch of the shared activity query. It has no native session
/// and cannot start capture or an observation consumer.
pub fn saved_observation_page_value(path: &std::path::Path) -> serde_json::Value {
    let mut reply = serde_json::json!({
        "schema": 1, "capture_state": "stopped", "persistent_history": true,
        "current_flows": {"source":"vpp", "state":"stopped", "entries":[],
            "done":true, "next_cursor":0},
        "health": {"source":"vpp", "state":"unavailable", "reason":"capture_stopped"},
        "vpp": {"source":"vpp", "state":"stopped", "protection_running":false},
        "policy_source": {"source":"vpp", "state":"unavailable", "reason":"capture_stopped"},
        "fact_availability": unavailable_activity_facts(),
    });
    match crate::observation_store::ObservationStore::query_saved(path) {
        Ok(persistent) => {
            reply["consumer"] = serde_json::json!({"source":"rust_saved_store", "live":false,
                "query_fresh":true, "query_error":null, "store_error":null, "persistent":persistent});
            crate::history::annotate(&mut reply["consumer"], Err("capture_stopped"));
        }
        Err(error) => {
            reply["error"] = if error == "observation_history_unavailable" {
                "history_unavailable".into()
            } else { "history_query_failed".into() };
            reply["consumer"] = serde_json::json!({"source":"rust_saved_store", "live":false,
                "query_fresh":false, "query_error":error, "persistent":null});
        }
    }
    reply
}

/// Saved-history branch of the shared activity query rendered as JSON text for
/// CLI and C FFI text boundaries.
pub fn saved_observation_page_json(path: &std::path::Path) -> String {
    saved_observation_page_value(path).to_string()
}

fn unavailable_activity_facts() -> serde_json::Value {
    serde_json::json!({"target_names":"per_record", "recognition_sequence":"per_record",
        "recognition_payload_packets":"per_record"})
}

impl ProductCore {
    /// Register known `subject_id -> subject` and `uid -> subject` entries on
    /// the live observation consumer's SQLite store for human-readable attribution.
    pub fn register_observation_subjects(
        &self,
        subjects: Vec<(u64, String)>,
        uid_subjects: Vec<(u32, String)>,
    ) {
        if let Some(obs) = self.observation.as_ref() {
            obs.register_subjects(subjects, uid_subjects);
        } else {
            if let Ok(mut pending) = self.pending_observation_subjects.lock() {
                pending.extend(subjects);
            }
            if let Ok(mut pending) = self.pending_observation_uids.lock() {
                pending.extend(uid_subjects);
            }
        }
    }

    pub fn query_live_flows(&mut self, cursor: u32) -> Result<LiveFlowPage, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut page = LiveFlowPage::default();
        let code = unsafe { ffi::sakamoto_product_session_flow_query(
            session.as_ptr(), self.generation, cursor, &mut page) };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        Ok(page)
    }

    pub fn observation_page_value(&mut self, cursor: u32) -> serde_json::Value {
        self.observation_page_value_with_policy(cursor, None)
    }

    pub fn observation_page_value_with_policy(
        &mut self,
        cursor: u32,
        policy: Option<&crate::PolicyAuthority>,
    ) -> serde_json::Value {
        let mut reply = self.observation_value_with_policy(policy);
        reply["fact_availability"] = unavailable_activity_facts();
        reply["current_flows"] = match self.query_live_flows(cursor) {
            Ok(page) => page.json(),
            Err(error) => serde_json::json!({"source":"vpp","error":format!("{error:?}")}),
        };
        let runtime = self.query();
        let diagnostics = if runtime.is_ok() {
            self.query_diagnostics().ok()
        } else {
            None
        };
        reply["capture_state"] = match &runtime {
            Ok(status) if status.protection_running => "running",
            Ok(_) => "not_running",
            Err(_) => "unavailable",
        }.into();
        let live_active_rev = runtime.as_ref().map_or(0, |s| s.policy_active_revision);
        let live_active_count = runtime.as_ref().map_or(0, |s| s.policy_l4_rule_count);
        let live_gen = runtime.as_ref().map_or(self.generation, |s| s.generation);
        reply["vpp"] = match runtime {
            Ok(status) => {
                let d = diagnostics.as_ref();
                serde_json::json!({
                    "source":"vpp","generation":status.generation,
                    "core_ready":status.core_ready,
                    "adapter_available":status.adapter_available,
                    "protection_running":status.protection_running,
                    "graph_enabled":status.product_graph_enabled,
                    "graph_accepting":status.product_graph_accepting,
                    "policy_requested_revision":status.policy_requested_revision.to_string(),
                    "policy_active_revision":status.policy_active_revision.to_string(),
                    "policy_generation":status.policy_generation.to_string(),
                    "policy_snapshot_hash":status.policy_snapshot_hash.to_string(),
                    "policy_last_apply_status_code":status.policy_last_apply_status_code,
                    "policy_rule_count":status.policy_l4_rule_count,
                    "logical_hits":status.policy_l4_match_records,
                    "policy_drops":status.policy_drop_records,
                    "root_input_packets":d.map_or(0, |x| x.root_nfqueue_input_packets),
                    "root_output_packets":d.map_or(0, |x| x.root_nfqueue_output_packets),
                    "root_verdict_attempts":d.map_or(0, |x| x.root_nfqueue_verdict_attempts),
                    "root_verdict_failed_definite":d.map_or(0, |x| x.root_nfqueue_verdict_failed_definite),
                    "root_verdict_outcome_unknown":d.map_or(0, |x| x.root_nfqueue_verdict_outcome_unknown),
                    "root_graph_submit_fail_opens":d.map_or(0, |x| x.root_nfqueue_graph_submit_fail_opens),
                    "vpn_tun_ingress_packets":d.map_or(0, |x| x.vpn_tun_ingress_packets),
                    "vpn_tun_write_completions":d.map_or(0, |x| x.vpn_tun_write_completions),
                    "vpn_infrastructure_faults":d.map_or(0, |x| x.vpn_infrastructure_faults),
                    "error_detail":status.error_detail,
                })
            }
            Err(error) => serde_json::json!({"source":"vpp","error":format!("{error:?}")}),
        };
        reply["policy_source"] = if let Some(auth) = policy {
            serde_json::json!({
                "source":"rust_canonical",
                "generation":live_gen,
                "saved_revision":auth.saved_revision().to_string(),
                "active_revision":live_active_rev.to_string(),
                "saved_rule_version":auth.config().saved_rule_version().to_string(),
                "active_rule_version":if live_active_rev == auth.saved_revision() {
                    auth.config().saved_rule_version().to_string()
                } else {
                    "0".to_string()
                },
                "result":0,
                "save_error":0,
                "compile_error":auth.last_compile_error(),
                "compiler_status":auth.last_compile_error(),
                "error_index":u32::MAX,
                "saved_rule_count":auth.config().saved_rule_count(),
                "active_rule_count":live_active_count,
            })
        } else {
            serde_json::json!({
                "source":"vpp",
                "generation":live_gen,
                "saved_revision":live_active_rev.to_string(),
                "active_revision":live_active_rev.to_string(),
                "saved_rule_version":"0",
                "active_rule_version":"0",
                "result":0,
                "save_error":0,
                "compile_error":0,
                "compiler_status":0,
                "error_index":u32::MAX,
                "saved_rule_count":live_active_count,
                "active_rule_count":live_active_count,
            })
        };
        reply
    }

    pub fn observation_page_json(&mut self, cursor: u32) -> String {
        self.observation_page_value(cursor).to_string()
    }

    pub fn query_observation_health(&mut self) -> Result<ObservationHealth, ProductError> {
        let session = self.session.ok_or(ProductError::Native {
            code: ErrorCode::Disconnected,
            status: Status::empty(self.generation),
        })?;
        let mut health = ObservationHealth::default();
        let code = unsafe {
            ffi::sakamoto_product_session_observation_query(
                session.as_ptr(),
                self.generation,
                &mut health,
            )
        };
        if code != 0 {
            return Err(ProductError::Native {
                code: ErrorCode::from_raw(code),
                status: Status::empty(self.generation),
            });
        }
        Ok(health)
    }

    pub fn start_observation(&mut self) -> Result<(), String> {
        let path = self.api_path.with_file_name("observation.json");
        self.start_observation_at(&path)
    }

    pub fn start_observation_at(&mut self, path: &std::path::Path) -> Result<(), String> {
        self.start_observation_at_with_boot_count(path, None)
    }

    pub fn start_observation_at_with_boot_count(&mut self, path: &std::path::Path,
        boot_count: Option<u32>) -> Result<(), String> {
        if self.observation.is_none() {
            let owners = self.query().map_err(|error| format!("{error:?}"))?
                .product_graph_worker_count;
            let pending_subjects = self
                .pending_observation_subjects
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            let pending_uids = self
                .pending_observation_uids
                .lock()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            let obs = crate::observation_service::ObservationService::start_for_owners_with_boot_count_and_subjects(
                &self.api_path,
                self.generation,
                path,
                owners,
                boot_count,
                pending_subjects,
                pending_uids,
            )?;
            if let Ok(mut guard) = self.pending_observation_subjects.lock() {
                guard.clear();
            }
            if let Ok(mut guard) = self.pending_observation_uids.lock() {
                guard.clear();
            }
            self.observation = Some(obs);
        }
        Ok(())
    }

    pub fn observation_value(&mut self) -> serde_json::Value {
        self.observation_value_with_policy(None)
    }

    pub fn observation_value_with_policy(
        &mut self,
        policy: Option<&crate::PolicyAuthority>,
    ) -> serde_json::Value {
        let health = self.query_observation_health();
        let mut overview = self.observation.as_ref().map(|s| s.snapshot());
        if let Some(ref mut snapshot) = overview {
            let source = if crate::history::needs_source(snapshot) {
                crate::history::live_source(self, policy)
            } else {
                Err("no_historical_rule_reference")
            };
            crate::history::annotate(snapshot, source);
        }
        match health {
            Ok(health) => serde_json::json!({ "schema": 1, "health": health,
                "consumer": overview, "persistent_history": true }),
            Err(error) => serde_json::json!({ "schema": 1, "error": format!("{error:?}"),
                "consumer": overview, "persistent_history": true }),
        }
    }

    pub fn observation_json(&mut self) -> String {
        self.observation_value().to_string()
    }

    /// Controlled ingestion pause for bounded-loss validation. The packet
    /// producer and normal health query remain live; this creates no replay.
    pub fn pause_observation(&mut self, pause: bool) -> Result<(), String> {
        self.observation
            .as_ref()
            .ok_or("consumer_not_started")?
            .pause(pause);
        Ok(())
    }

    pub fn activity_page(
        &mut self,
        params: sakamoto_control_ipc::ActivityPageParams,
    ) -> Option<Result<sakamoto_control_ipc::ActivityPageResponse, String>> {
        self.observation.as_ref().map(|s| s.activity_page(params))
    }
}

#[cfg(test)]
mod live_flow_query_tests {
    use super::*;

    #[test]
    fn ordered_recognition_reaches_saved_query_without_inventing_legacy_facts() {
        let mut wire = vec![0u8; 1688];
        wire[..2].copy_from_slice(&1688u16.to_le_bytes());
        wire[2] = 13; wire[3] = 1;
        wire[16..24].copy_from_slice(&61u64.to_le_bytes());
        wire[24..32].copy_from_slice(&9u64.to_le_bytes());
        wire[32..40].copy_from_slice(&1u64.to_le_bytes());
        wire[56..64].copy_from_slice(&12u64.to_le_bytes());
        wire[64..72].copy_from_slice(&7u64.to_le_bytes());
        wire[112] = 4;
        wire[120..128].copy_from_slice(&1_000_000u64.to_le_bytes());
        wire[480+1024] = 1;
        // Three real submissions (ORIG=1, REPLY=2) among nineteen total packets.
        // FTP precedes HTTP even though its catalog bit is greater.
        wire[1512..1516].copy_from_slice(&1u32.to_le_bytes());
        wire[1516..1520].copy_from_slice(&2u32.to_le_bytes());
        wire[1520] = 2; wire[1521] = 3; wire[1522] = 1;
        wire[1528..1532].copy_from_slice(&1008u32.to_le_bytes());
        wire[1532] = 1; wire[1533] = 2;
        wire[1536..1540].copy_from_slice(&1002u32.to_le_bytes());
        wire[1540] = 3; wire[1541] = 1;
        let record = FlowRecord::decode(&wire).expect("normal v13 recognition facts");
        let mut page = LiveFlowPage { generation: 61, owner_count: 1, count: 1, ..Default::default() };
        page.entries[0].recognition.0.copy_from_slice(&wire[1512..]);
        assert_eq!(page.json()["entries"][0]["recognition"], serde_json::to_value(&record.recognition).unwrap());
        let mut old_json = serde_json::to_value(&record).unwrap();
        old_json.as_object_mut().unwrap().remove("recognition");
        assert!(serde_json::from_value::<FlowRecord>(old_json).unwrap().recognition.is_none());
        let root = std::env::temp_dir().join(format!("s61-query-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(61).unwrap();
        store.consume(&[record], 1_000_000).unwrap();
        store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let rows = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let fact = &rows.values().next().unwrap()["record"]["recognition"];
        assert_eq!(fact["state"], "identified");
        assert_eq!(fact["payload_packets"], serde_json::json!([1, 2]));
        assert_eq!(fact["sequence"], serde_json::json!([
            {"id":1008,"payload_packet":1,"flow_direction":2},
            {"id":1002,"payload_packet":3,"flow_direction":1}
        ]));
        assert_eq!(fact["stop_reason"], 3);
        let mut legacy = wire[..1512].to_vec();
        legacy[..2].copy_from_slice(&1512u16.to_le_bytes()); legacy[2] = 12;
        assert_eq!(serde_json::to_value(FlowRecord::decode(&legacy).unwrap()).unwrap()["recognition"], serde_json::Value::Null);
        // Missing live schema is unavailable, and is never projected as unidentified.
        assert!(LiveFlowEntry::default().json()["recognition"].is_null());
        wire[1520] = 0; wire[1521] = 0;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "detecting");
        wire[1521] = 1;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "unidentified");
        // A mapped result remains identified while recognition continues.
        wire[1520] = 1; wire[1521] = 0;
        assert_eq!(FlowRecord::decode(&wire).unwrap().recognition.unwrap().state, "identified");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn target_names_survive_normal_decode_commit_and_saved_query() {
        let mut wire = vec![0u8; 1512];
        wire[..2].copy_from_slice(&1512u16.to_le_bytes());
        wire[2] = 12; wire[3] = 1; wire[16..24].copy_from_slice(&33u64.to_le_bytes());
        wire[24..32].copy_from_slice(&7u64.to_le_bytes());
        wire[32..40].copy_from_slice(&1u64.to_le_bytes());
        wire[56..64].copy_from_slice(&2u64.to_le_bytes()); wire[112] = 4;
        wire[120..128].copy_from_slice(&1_000_000u64.to_le_bytes());
        // Existing producer target layout: request index, kind, reason, Host, CONNECT,
        // port, name length, address, name; source occupies the former tail padding.
        let request = 480 + 288;
        wire[request..request+8].copy_from_slice(&4u64.to_le_bytes());
        wire[request+8] = 1;
        wire[request+14..request+16].copy_from_slice(&12u16.to_le_bytes());
        wire[request+32..request+44].copy_from_slice(b"allowed.test");
        wire[request+286] = 4;
        let denied = 480 + 576;
        wire[denied+8] = 1;
        wire[denied+14..denied+16].copy_from_slice(&12u16.to_le_bytes());
        wire[denied+32..denied+44].copy_from_slice(b"blocked.test");
        wire[denied+286] = 5;
        let rule = 480 + 864;
        wire[rule+32..rule+40].copy_from_slice(&33u64.to_le_bytes());
        wire[rule+40..rule+48].copy_from_slice(&91u64.to_le_bytes());
        wire[rule+56..rule+64].copy_from_slice(&u64::MAX.to_le_bytes());
        wire[rule+73] = 2; wire[rule+75] = 1;
        wire[rule+76..rule+85].copy_from_slice(b"deny rule");
        wire[480+1024] = 1; // new fact schema present
        wire[480+1025] = 0; // a later unavailable request invalidated current eligibility
        let record = FlowRecord::decode(&wire).expect("new normal observation version");
        let mut numeric_names = serde_json::to_value(&record.target_names).unwrap();
        numeric_names["denied_rule"]["winner"] = serde_json::json!(u64::MAX);
        assert_eq!(serde_json::from_value::<TargetNames>(numeric_names).unwrap().denied_rule.winner,
            "18446744073709551615");
        let mut page = LiveFlowPage { generation: 33, owner_count: 1, count: 1,
            ..Default::default() };
        page.entries[0].target_names.0.copy_from_slice(&wire[480..1512]);
        assert_eq!(page.json()["entries"][0]["target_names"], serde_json::to_value(&record.target_names).unwrap());
        let mut legacy = wire[..456].to_vec();
        legacy[..2].copy_from_slice(&456u16.to_le_bytes()); legacy[2] = 8;
        assert!(FlowRecord::decode(&legacy).unwrap().target_names.is_none());
        let mut old_json = serde_json::to_value(&record).unwrap();
        old_json.as_object_mut().unwrap().remove("target_names");
        assert!(serde_json::from_value::<FlowRecord>(old_json).unwrap().target_names.is_none());

        let root = std::env::temp_dir().join(format!("s331-names-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(33).unwrap(); store.consume(&[record], 1_000_000).unwrap();
        store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let names = &recent.values().next().unwrap()["record"]["target_names"];
        assert_eq!(names["request"]["name"], "allowed.test");
        assert_eq!(names["request"]["source"], 4);
        assert_eq!(names["request"]["index"], 4);
        assert_eq!(names["request_available"], false);
        assert_eq!(names["denied"]["name"], "blocked.test");
        assert_eq!(names["denied_rule"]["winner"], "18446744073709551615");
        assert_eq!(names["denied_rule"]["policy_revision"], "91");
        assert_eq!(names["denied_rule"]["name"], "deny rule");
        assert!(names["denied_rule"].get("uid").is_none());
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(34).unwrap();
        let mut record = FlowRecord::decode(&wire).unwrap();
        record.generation = 34;
        // Maximum producer names and rule metadata must still commit under the
        // existing per-row and database budgets. No new domain aggregate is made.
        let n = record.target_names.as_mut().unwrap();
        let maximum_name = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63),
            "c".repeat(63), "d".repeat(61));
        for target in [&mut n.sni, &mut n.request, &mut n.denied] {
            target.kind = 1; target.name = Some(maximum_name.clone());
        }
        n.denied_rule.name = "r".repeat(63);
        n.denied_rule.policy_generation = "34".into();
        n.denied_rule.policy_revision = u64::MAX.to_string();
        n.denied_rule.policy_hash = u64::MAX.to_string();
        n.denied_rule.declared_action = 2;
        record.packets = [10, 10];
        record.recognition = Some(Recognition { state: "identified".into(), payload_packets: [10, 10],
            stop_reason: 1, sequence: (0..20).map(|i| RecognitionResult {
                id: 1001 + i, payload_packet: (i + 1) as u8, flow_direction: (i % 2 + 1) as u8,
            }).collect() });
        record.bytes = [1000, 1000]; record.family = 6; record.protocol = 6; record.addresses = vec![255; 32];
        record.policy_revision = u64::MAX; record.winner = u64::MAX;
        record.attribution = std::array::from_fn(|_| Attribution {
            segment: 1, activity_utc_us: 1_000_000, policy_generation: 34, policy_revision: u64::MAX,
            policy_hash: u64::MAX, winner: u64::MAX, name: "r".repeat(63),
            uid: u32::MAX, network: u32::MAX, declared_action: 1, actual_action: 1,
            valid: true, protocols_available: true, protocol_set: protocol_mask(),
            ..Default::default()
        });
        println!("maximum named recognition record JSON bytes={}", serde_json::to_vec(&record).unwrap().len());
        let expected = serde_json::to_value(&record).unwrap();
        store.consume(&[record], 2_000_000).unwrap(); store.close().unwrap(); drop(store);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        assert_eq!(reply["consumer"]["persistent"]["recent_count"], 2);
        assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([12,10]));
        let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
        let maximum = recent.values().find(|r| r["record"]["generation"] == 34).unwrap();
        assert_eq!(maximum["record"]["recognition"], expected["recognition"]);
        assert_eq!(maximum["record"]["target_names"], expected["target_names"]);
        let old = recent.values().find(|r| r["record"]["generation"] == 33).unwrap();
        assert!(old["record"]["recognition"].is_null());
        assert_eq!(old["record"]["target_names"]["request"]["name"], "allowed.test");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_reads_committed_history_without_starting_a_generation() {
        let root = std::env::temp_dir().join(format!("s330-saved-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(17).unwrap();
        store.consume(&[FlowRecord {
            generation: 17, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 100, last_seen: 200, activity_utc_us: 1_000_000,
            packets: [2, 1], bytes: [120, 60], ended: true,
            ..Default::default()
        }, FlowRecord {
            generation: 17, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 100, last_seen: 200, activity_utc_us: 1_000_000,
            blocked: true, packets: [1, 0], bytes: [60, 0], ended: true, end_reason: 2,
            attribution: [Attribution {
                segment: 1, activity_utc_us: 1_000_000, policy_generation: 17,
                policy_revision: 1, policy_hash: 1, uid: 42, winner: 65537,
                declared_action: 2, actual_action: 2, valid: true,
                ..Default::default()
            }, Attribution::default()],
            ..Default::default()
        }], 1_000_000).unwrap();
        store.consume_dns(&[crate::dns_observation::DnsRecord {
            generation: 17, token: 1, mono_us: 100, activity_utc_us: 1_000_000,
            policy_generation: 17, policy_revision: 1, policy_hash: 1,
            uid: 42, network: u32::MAX, slot: u32::MAX,
            id: 1, query_flags: 0x0100, qtype: 1, qclass: 1,
            source_port: 40000, resolver_port: 53, family: 4, protocol: 17,
            direction: 3, availability: 1, coverage: 1,
            declared_action: 1, actual_action: 1, stage: 1,
            source_address: [192,168,1,2,0,0,0,0,0,0,0,0,0,0,0,0],
            resolver_address: [192,168,1,53,0,0,0,0,0,0,0,0,0,0,0,0],
            name: "example.com".into(), ..Default::default()
        }], 1_000_000).unwrap();
        store.close().unwrap();
        let before = store.query();
        drop(store);
        let bytes = std::fs::read(path.with_extension("sqlite3")).unwrap();
        for _ in 0..2 {
            let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
            assert_eq!(reply["capture_state"], "stopped");
            assert_eq!(reply["current_flows"]["state"], "stopped");
            assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([3, 1]));
            assert_eq!(reply["consumer"]["persistent"]["blocked"]["packets"], serde_json::json!([1, 0]));
            assert_eq!(reply["consumer"]["persistent"]["dns"]["retained_count"], 1);
            let recent = reply["consumer"]["persistent"]["recent"].as_object().unwrap();
            assert_eq!(recent.len(), 2);
            for (key, baseline) in before["recent"].as_object().unwrap() {
                let saved = &recent[key]["record"];
                for field in ["generation", "owner", "slot", "incarnation", "sequence",
                    "first_seen", "last_seen", "packets", "bytes", "blocked", "ended"] {
                    assert_eq!(saved[field], baseline["record"][field], "{key}:{field}");
                }
            }
            let blocked = recent.values().find(|row| row["record"]["blocked"] == true).unwrap();
            assert_eq!(blocked["record"]["attribution"][0]["winner"], 65537);
            assert_eq!(blocked["record"]["attribution"][0]["interpretation"]["conditions"]["status"], "unavailable");
            assert_eq!(reply["consumer"]["persistent"]["coverage"]["recoveries"], before["coverage"]["recoveries"]);
            assert_eq!(reply["consumer"]["persistent"]["open_session"], false);
            assert_eq!(reply["fact_availability"]["target_names"], "per_record");
            assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), bytes);
        }
        let mut restarted = crate::observation_store::ObservationStore::open(&path).unwrap();
        restarted.begin_generation(18).unwrap();
        restarted.consume(&[FlowRecord {
            generation: 18, slot: 0, incarnation: 3, sequence: 1,
            first_seen: 1, last_seen: 2, activity_utc_us: 2_000_000,
            packets: [1, 0], bytes: [60, 0], ended: true,
            ..Default::default()
        }], 2_000_000).unwrap();
        restarted.close().unwrap();
        drop(restarted);
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let history = &reply["consumer"]["persistent"];
        assert_eq!(history["packets"], serde_json::json!([4, 1]));
        assert_eq!(history["dns"], before["dns"]);
        let rows = history["recent"].as_object().unwrap();
        assert_eq!(rows.len(), 3);
        let generations: std::collections::BTreeSet<_> = rows.values()
            .map(|row| row["record"]["generation"].as_u64().unwrap()).collect();
        assert_eq!(generations, [17, 18].into_iter().collect());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_reports_interrupted_coverage_without_recovering_the_store() {
        let root = std::env::temp_dir().join(format!("s330-interrupted-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        store.begin_generation(19).unwrap();
        store.flush().unwrap();
        let recoveries = store.query()["coverage"]["recoveries"].clone();
        drop(store); // No close: the committed session remains open.
        let bytes = std::fs::read(path.with_extension("sqlite3")).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        let persistent = &reply["consumer"]["persistent"];
        assert_eq!(persistent["open_session"], true);
        assert_eq!(persistent["coverage"]["incomplete"], true);
        assert_eq!(persistent["coverage"]["recoveries"], recoveries);
        assert_eq!(persistent["visibility"], "saved_committed");
        assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), bytes);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_query_distinguishes_missing_empty_busy_and_corrupt_history() {
        let root = std::env::temp_dir().join(format!("s330-errors-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let query = || serde_json::from_str::<serde_json::Value>(&saved_observation_page_json(&path)).unwrap();
        assert_eq!(query()["error"], "history_unavailable");
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        let mut store = crate::observation_store::ObservationStore::open(&path).unwrap();
        assert_eq!(query()["consumer"]["query_error"], "observation_store_busy");
        store.close().unwrap();
        drop(store);
        let empty = query();
        assert!(empty.get("error").is_none());
        assert_eq!(empty["consumer"]["persistent"]["recent_count"], 0);
        assert_eq!(empty["consumer"]["persistent"]["packets"], serde_json::json!([0, 0]));
        std::fs::write(path.with_extension("sqlite3"), b"broken SQLite history").unwrap();
        assert_eq!(query()["error"], "history_query_failed");
        assert_eq!(std::fs::read(path.with_extension("sqlite3")).unwrap(), b"broken SQLite history");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saved_legacy_history_does_not_create_a_database() {
        let root = std::env::temp_dir().join(format!("s330-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("overall.json");
        let legacy = br#"{"schema":1,"baselines":{},"recent":{},"minutes":{},
            "totals":{"packets":[0,0],"bytes":[0,0]},"ended":0,"accepted":0,
            "rejected":0,"gaps":0,"clock_changes":0,"open_session":false,
            "recoveries":0,"first_activity_us":null,"last_activity_us":null}"#;
        std::fs::write(&path, legacy).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&saved_observation_page_json(&path)).unwrap();
        assert!(reply.get("error").is_none(), "{reply}");
        assert_eq!(reply["consumer"]["persistent"]["packets"], serde_json::json!([0, 0]));
        assert_eq!(reply["consumer"]["persistent"]["storage"], "legacy_json");
        assert!(!path.with_extension("sqlite3").exists());
        assert_eq!(std::fs::read(&path).unwrap(), legacy);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn native_page_layout_and_published_facts_keep_their_identity() {
        assert_eq!(std::mem::size_of::<LiveFlowAttribution>(), 160);
        assert_eq!(std::mem::size_of::<LiveFlowEntry>(), 1720);
        assert_eq!(std::mem::size_of::<LiveFlowPage>(), 29288);
        let mut page = LiveFlowPage { generation: 19, owner_count: 2,
            count: 1, scanned: 2, next_cursor: 2,
            ..LiveFlowPage::default() };
        page.capacity[..2].copy_from_slice(&[1024, 1024]);
        page.active[0] = 1;
        page.entries[0] = LiveFlowEntry {
            incarnation: 7, worker: 0, slot: 1, family: 4, protocol: 17,
            ports: [44000, 53], protocols: 1, protocols_available: 1,
            packets: [2, 1], bytes: [200, 100], ..LiveFlowEntry::default()
        };
        page.entries[0].addresses[12..16].copy_from_slice(&[10, 1, 2, 3]);
        page.entries[0].addresses[28..32].copy_from_slice(&[10, 4, 5, 6]);
        page.entries[0].winner = u64::MAX;
        page.entries[0].attribution[0].valid = 1;
        page.entries[0].attribution[0].winner = u64::MAX;
        let view = page.json();
        assert_eq!(view["generation"], 19);
        assert_eq!(view["next_cursor"], 2);
        assert_eq!(view["entries"][0]["canonical_a"], "10.1.2.3");
        assert_eq!(view["entries"][0]["canonical_b"], "10.4.5.6");
        assert_eq!(view["entries"][0]["packets"], serde_json::json!([2, 1]));
        assert_eq!(view["entries"][0]["winner"], u64::MAX.to_string());
        assert_eq!(view["entries"][0]["attribution"][0]["winner"], u64::MAX.to_string());
        let (id, key) = protocol_label(0).unwrap();
        assert_eq!(view["entries"][0]["protocol_labels"][0]["id"], id);
        assert_eq!(view["entries"][0]["protocol_labels"][0]["key"], key);
        page.entries[0].protocols = 0;
        page.entries[0].protocols_available = 0;
        let unknown = page.json();
        assert_eq!(unknown["entries"][0]["protocols_available"], false);
        assert!(unknown["entries"][0]["protocol_labels"].as_array().unwrap().is_empty());
    }

    #[test]
    fn third_owner_is_visible_in_flow_and_observation_status() {
        let mut page = LiveFlowPage { generation: 7, owner_count: 3,
            count: 1, scanned: 1, ..LiveFlowPage::default() };
        page.capacity[..3].copy_from_slice(&[1024, 1024, 1024]);
        page.active[2] = 1;
        page.entries[0].worker = 2;
        let visible = page.json();
        assert_eq!(visible["owner_count"], 3);
        assert_eq!(visible["active"], serde_json::json!([0, 0, 1]));
        assert_eq!(visible["entries"][0]["worker"], 2);

        let mut health = ObservationHealth { owners: 3, ..ObservationHealth::default() };
        health.blocked_active[2] = 1;
        health.channels[4].attempted = 9;
        let status = serde_json::to_value(health).unwrap();
        assert_eq!(status["blocked_active"], serde_json::json!([0, 0, 1]));
        assert_eq!(status["channels"].as_array().unwrap().len(), 6);
        assert_eq!(status["channels"][4]["attempted"], 9);
    }

    #[test]
    fn observation_value_and_json_wrappers_are_identical_for_live_and_saved_paths() {
        let root = std::env::temp_dir().join(format!(
            "sakamoto-obs-value-eq-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // 1. Missing store
        let missing = root.join("missing.json");
        let missing_val = saved_observation_page_value(&missing);
        let missing_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&missing)).unwrap();
        assert_eq!(missing_val, missing_json);
        assert_eq!(missing_val["error"], "history_unavailable");

        // 2. Valid saved store
        let valid = root.join("valid.json");
        {
            let mut db = crate::observation_store::ObservationStore::open(&valid).unwrap();
            db.consume(
                &[FlowRecord {
                    generation: 3,
                    slot: 1,
                    incarnation: 1,
                    sequence: 1,
                    activity_utc_us: 1_700_000_000_000_000,
                    first_seen: 1,
                    last_seen: 1,
                    packets: [4, 2],
                    bytes: [512, 256],
                    ended: true,
                    ..Default::default()
                }],
                1_700_000_000_000_000,
            )
            .unwrap();
            db.flush().unwrap();
        }
        let valid_val = saved_observation_page_value(&valid);
        let valid_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&valid)).unwrap();
        assert_eq!(valid_val, valid_json);
        assert_eq!(valid_val["capture_state"], "stopped");
        assert_eq!(valid_val["consumer"]["persistent"]["packets"], serde_json::json!([4, 2]));

        // 3. Corrupt store
        let corrupt = root.join("corrupt.json");
        std::fs::write(&corrupt, b"not-sqlite-or-json").unwrap();
        let corrupt_val = saved_observation_page_value(&corrupt);
        let corrupt_json: serde_json::Value =
            serde_json::from_str(&saved_observation_page_json(&corrupt)).unwrap();
        assert_eq!(corrupt_val, corrupt_json);
        assert_eq!(corrupt_val["error"], "history_query_failed");

        // 4. Disconnected ProductCore value vs json equivalence (page 0 & non-zero cursor)
        let mut core = crate::ProductCore::disconnected_for_test(9);
        assert_eq!(
            core.observation_value(),
            serde_json::from_str::<serde_json::Value>(&core.observation_json()).unwrap()
        );
        for cursor in [0u32, 256u32] {
            let page_val = core.observation_page_value(cursor);
            let page_json: serde_json::Value =
                serde_json::from_str(&core.observation_page_json(cursor)).unwrap();
            assert_eq!(page_val, page_json);
            assert_eq!(page_val["capture_state"], "unavailable");
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn r1_pending_observation_subjects_flush_on_start_and_digest_tracks_changes() {
        let mut core = crate::ProductCore::disconnected_for_test(11);
        let subj = "android.app:com.example.early";
        let sid = sakamoto_control_ipc::subject::subject_id(subj);

        // Registering before observation starts must buffer subjects/UIDs instead of dropping them!
        core.register_observation_subjects(
            vec![(sid, subj.to_string())],
            vec![(10150, subj.to_string())],
        );
        assert_eq!(core.pending_observation_subjects.lock().unwrap().len(), 1);
        assert_eq!(core.pending_observation_uids.lock().unwrap().len(), 1);

        // Subject map digest tracks changes cleanly.
        assert!(core.subject_map_digest_changed(0x1111));
        core.last_subject_map_digest = Some(0x1111);
        assert!(!core.subject_map_digest_changed(0x1111));
        assert!(core.subject_map_digest_changed(0x2222));
    }
}
