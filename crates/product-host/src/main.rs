mod app_catalog;
mod linux_control;

use sakamoto_product_core_lib::{
    CanonicalDnsConfig, Diagnostics, ErrorCode, PolicyAuthority, ProductCore, ProductError, Status,
};
use std::env;
use std::path::{Path, PathBuf};

fn print_status(label: &str, status: &Status) {
    println!("{label}.code={:?}", status.code);
    println!("{label}.code_value={}", status.code.raw());
    println!("{label}.abi_version={}", status.abi_version);
    println!("{label}.api_version={}", status.api_version);
    println!("{label}.generation={}", status.generation);
    println!("{label}.core_ready={}", status.core_ready);
    println!("{label}.adapter_available={}", status.adapter_available);
    println!("{label}.protection_running={}", status.protection_running);
    println!("{label}.plugin_loaded={}", status.plugin_loaded);
    println!("{label}.vapi_handle_live={}", status.vapi_handle_live);
    println!("{label}.generation_live={}", status.generation_live);
    println!("{label}.artifact_id={}", status.artifact_id);
    println!("{label}.api_identity={}", status.api_identity);
    println!("{label}.vpp_revision={}", status.vpp_revision);
    println!("{label}.flow_owners={}", status.product_graph_worker_count);
    println!("{label}.vpp_workers={}", status.product_graph_vpp_worker_count);
    println!("{label}.main_core={}", status.product_graph_vpp_main_core);
    for owner in 0..(status.product_graph_worker_count as usize).min(62) {
        println!("{label}.owner.{owner}.thread_index={}",
            status.product_graph_vpp_owner_thread_index[owner]);
        println!("{label}.owner.{owner}.actual_core={}",
            status.product_graph_vpp_owner_core[owner]);
    }
    println!(
        "{label}.policy_requested_revision={}",
        status.policy_requested_revision
    );
    println!(
        "{label}.policy_active_revision={}",
        status.policy_active_revision
    );
    println!("{label}.policy_generation={}", status.policy_generation);
    println!(
        "{label}.policy_snapshot_identity={}",
        status.policy_snapshot_identity
    );
    println!("{label}.error_detail={}", status.error_detail);
    println!("{label}.logical_hits={}", status.policy_l4_match_records);
    println!("{label}.actual_drops={}", status.policy_drop_records);
    println!("{label}.effective_rules={}", status.policy_l4_rule_count);
}

fn print_diagnostics(label: &str, diag: &Diagnostics) {
    println!("{label}.code={:?}", diag.code);
    println!("{label}.code_value={}", diag.code.raw());
    println!("{label}.abi_version={}", diag.abi_version);
    println!("{label}.api_version={}", diag.api_version);
    println!("{label}.generation={}", diag.generation);
    println!("{label}.error_detail={}", diag.error_detail);
    println!("{label}.root_nfqueue_queue_id={}", diag.root_nfqueue_queue_id);
    println!("{label}.root_nfqueue_lane_count={}", diag.root_nfqueue_lane_count);
    println!("{label}.root_nfqueue_input_packets={}", diag.root_nfqueue_input_packets);
    println!("{label}.root_nfqueue_output_packets={}", diag.root_nfqueue_output_packets);
    println!("{label}.root_nfqueue_verdict_attempts={}", diag.root_nfqueue_verdict_attempts);
    println!("{label}.root_nfqueue_verdict_succeeded={}", diag.root_nfqueue_verdict_succeeded);
    println!("{label}.vpn_tun_ingress_packets={}", diag.vpn_tun_ingress_packets);
    println!("{label}.vpn_tun_write_completions={}", diag.vpn_tun_write_completions);
    println!("{label}.vpn_infrastructure_faults={}", diag.vpn_infrastructure_faults);
    println!("{label}.product_graph_hash_seed={}", diag.product_graph_hash_seed);
    println!("{label}.product_graph_handoff_credits={}", diag.product_graph_handoff_credits);
    println!("{label}.product_graph_obligation_debt={}", diag.product_graph_obligation_debt);
    println!("{label}.product_graph_buffer_debt={}", diag.product_graph_buffer_debt);
    println!("{label}.product_graph_handoff_debt={}", diag.product_graph_handoff_debt);
    println!("{label}.policy_l4_no_match_records={}", diag.policy_l4_no_match_records);
    println!("{label}.winner_version={}", diag.policy_l4_last_match_rule_id);
    println!("{label}.winner_revision={}", diag.policy_l4_last_match_revision);
    println!("{label}.winner_action={}", diag.policy_l4_last_match_action);
    println!("{label}.evaluation={}", diag.policy_l4_last_evaluation_result);
    println!("{label}.verdict={}", diag.policy_l4_last_evaluation_verdict);
    println!("{label}.view_active={}", diag.policy_l4_view_active);
    println!("{label}.view_rule_count={}", diag.policy_l4_view_rule_count);
}

fn usage() -> ! {
    eprintln!(
        "usage: sakamoto-product-core-host <query|diagnostics|dashboard-query|rule-query|rule-clear|rule-export|skimg2-clear|dns-query> <api-socket> <generation> [cursor]\n       sakamoto-product-core-host saved-history <observation-store-path>\n       sakamoto-product-core-host rule-import <api-socket> <generation> <expected-saved> <json-file>\n       sakamoto-product-core-host rule-dns <api-socket> <generation> <expected-saved> (off|<ip> [port])\n       sakamoto-product-core-host rule-dns-spec <api-socket> <generation> <expected-saved> <json-file>\n       sakamoto-product-core-host skimg2-publish <api-socket> <generation> <filename> [max-bytes]\n       sakamoto-product-core-host dns-set <api-socket> <generation> <revision> (off|<ip> [port])\n       sakamoto-product-core-host dns-set-spec <api-socket> <generation> <revision> <json-file>"
    );
    eprintln!("       sakamoto-product-core-host {}", linux_control::USAGE);
    eprintln!("       sakamoto-product-core-host {}", sakamoto_control_ipc::cli::USAGE);
    std::process::exit(2);
}

fn cli_policy_paths(socket: &str) -> (PathBuf, PathBuf) {
    let base_dir = Path::new(socket)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let policy_path = env::var_os("SAKAMOTO_POLICY_CONFIG_PATH")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("canonical-policy.json"));
    let skimg2_dir = env::var_os("SAKAMOTO_PRODUCT_SKIMG2_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| base_dir.join("skimg2"));
    (policy_path, skimg2_dir)
}

fn open_policy_authority_from_env(socket: &str) -> Option<PolicyAuthority> {
    let (policy_path, _skimg2_dir) = cli_policy_paths(socket);
    if std::fs::symlink_metadata(&policy_path).is_err() {
        return None;
    }
    PolicyAuthority::open_read_only(policy_path).ok()
}

fn main() {
    let mut arguments = env::args().skip(1);
    let command = arguments.next().unwrap_or_else(|| usage());
    match command.as_str() {
        "serve-control" => std::process::exit(linux_control::run(arguments)),
        "control" => std::process::exit(sakamoto_control_ipc::cli::run(arguments)),
        _ => {}
    }

    let Some(socket) = arguments.next() else {
        usage()
    };
    if command == "saved-history" {
        if arguments.next().is_some() { usage(); }
        println!("dashboard.response={}",
            sakamoto_product_core_lib::observation::saved_observation_page_json(Path::new(&socket)));
        return;
    }
    let Some(generation) = arguments.next() else {
        usage()
    };
    let remaining: Vec<String> = arguments.collect();
    let generation: u64 = generation.parse().unwrap_or_else(|_| usage());
    let (mut core, connected) = match ProductCore::connect(Path::new(&socket), generation) {
        Ok(value) => value,
        Err(error) => {
            print_error(error);
            std::process::exit(1);
        }
    };
    print_status("connect", &connected);
    if command == "diagnostics" {
        if !remaining.is_empty() {
            usage();
        }
        match core.query_diagnostics() {
            Ok(diag) => {
                print_diagnostics("diagnostics", &diag);
                return;
            }
            Err(error) => {
                print_error(error);
                std::process::exit(1);
            }
        }
    }
    if command == "observation-query" {
        let policy = open_policy_authority_from_env(&socket);
        println!(
            "observation.response={}",
            core.observation_value_with_policy(policy.as_ref())
        );
        return;
    }
    if command == "dashboard-query" {
        if remaining.len() > 1 { usage(); }
        let cursor = remaining.first().map(|s| s.parse().unwrap_or_else(|_| usage())).unwrap_or(0);
        let policy = open_policy_authority_from_env(&socket);
        println!(
            "dashboard.response={}",
            core.observation_page_value_with_policy(cursor, policy.as_ref())
        );
        return;
    }
    if command == "observation-serve" {
        use std::io::{BufRead, Write};
        let store = remaining
            .first()
            .map(Path::new)
            .map(|p| p.to_owned())
            .unwrap_or_else(|| Path::new(&socket).with_file_name("observation.json"));
        if let Err(error) = core.start_observation_at(&store) {
            eprintln!("observation.start={error}");
            std::process::exit(1);
        }
        println!("observation.ready={generation}");
        std::io::stdout().flush().unwrap();
        for line in std::io::stdin().lock().lines() {
            let line = line.unwrap_or_default();
            let command = line.trim();
            match command {
                "pause" => {
                    core.pause_observation(true).unwrap();
                    println!("observation.paused=true");
                }
                "resume" => {
                    core.pause_observation(false).unwrap();
                    println!("observation.paused=false");
                }
                "query" => {
                    let policy = open_policy_authority_from_env(&socket);
                    println!(
                        "observation.response={}",
                        core.observation_value_with_policy(policy.as_ref())
                    );
                }
                "dashboard" => {
                    let policy = open_policy_authority_from_env(&socket);
                    println!(
                        "dashboard.response={}",
                        core.observation_page_value_with_policy(0, policy.as_ref())
                    );
                }
                "quit" => break,
                _ if command.starts_with("dashboard ") => {
                    match command[10..].parse::<u32>() {
                        Ok(cursor) => {
                            let policy = open_policy_authority_from_env(&socket);
                            println!(
                                "dashboard.response={}",
                                core.observation_page_value_with_policy(cursor, policy.as_ref())
                            );
                        }
                        Err(_) => println!("dashboard.error=invalid_cursor"),
                    }
                }
                _ => println!("observation.error=unknown_command"),
            }
            std::io::stdout().flush().unwrap();
        }
        return;
    }
    if command == "skimg2-publish" {
        if remaining.is_empty() || remaining.len() > 2 {
            usage();
        }
        let max_bytes = if remaining.len() == 2 {
            remaining[1].parse::<u64>().unwrap_or_else(|_| usage())
        } else {
            20 * 1024 * 1024
        };
        match core.skimg2_publish(&remaining[0], max_bytes) {
            Ok(res) => {
                println!(
                    "skimg2.generation={}\nskimg2.active_revision={}\nskimg2.epoch={}\nskimg2.snapshot_hash={}\nskimg2.rule_count={}\nskimg2.domain_count={}\nskimg2.scope_count={}",
                    res.generation,
                    res.active_revision,
                    res.epoch,
                    res.snapshot_hash,
                    res.rule_count,
                    res.domain_count,
                    res.scope_count
                );
            }
            Err(e) => {
                print_error(e);
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "skimg2-clear" {
        if !remaining.is_empty() {
            usage();
        }
        match core.skimg2_clear() {
            Ok(()) => println!("skimg2.cleared=1"),
            Err(e) => {
                print_error(e);
                std::process::exit(1);
            }
        }
        return;
    }
    if command == "dns-query" || command == "dns-set" || command == "dns-set-spec" {
        let status = if command == "dns-query" {
            if !remaining.is_empty() {
                usage();
            }
            core.query_dns_config()
        } else if command == "dns-set-spec" {
            if remaining.len() != 2 {
                usage();
            }
            let rev = remaining[0].parse::<u64>().unwrap_or_else(|_| usage());
            let text = std::fs::read_to_string(&remaining[1]).unwrap_or_else(|_| usage());
            let spec: sakamoto_control_ipc::DnsConfigSpec =
                serde_json::from_str(&text).unwrap_or_else(|_| usage());
            let dns = CanonicalDnsConfig::from_spec(spec);
            let c_dns = dns.to_c_dns_config().unwrap_or_else(|_| usage());
            core.apply_dns_config(rev, &c_dns)
        } else {
            if remaining.len() < 2 || remaining.len() > 3 {
                usage();
            }
            let rev = remaining[0].parse::<u64>().unwrap_or_else(|_| usage());
            let dns = if remaining[1] == "off" {
                CanonicalDnsConfig::Off
            } else {
                let port = remaining
                    .get(2)
                    .map(|p| p.parse::<u32>().unwrap_or_else(|_| usage()));
                CanonicalDnsConfig::from_simple_ip(true, Some(&remaining[1]), port)
                    .unwrap_or_else(|_| usage())
            };
            let c_dns = dns.to_c_dns_config().unwrap_or_else(|_| usage());
            core.apply_dns_config(rev, &c_dns)
        };
        match status {
            Ok(st) => {
                let state = CanonicalDnsConfig::endpoint_state_from_c(&st.dns);
                println!(
                    "dns.generation={}\ndns.revision={}\ndns.result={}\ndns.enabled={}\ndns.address={}\ndns.port={}",
                    st.generation,
                    st.active_revision,
                    st.error_code,
                    state.enabled,
                    state.address.as_deref().unwrap_or("unselected"),
                    state.port
                );
                if st.error_code != 0 {
                    std::process::exit(1);
                }
            }
            Err(e) => {
                print_error(e);
                std::process::exit(1);
            }
        }
        return;
    }
    let open_cli_policy_rw = || -> PolicyAuthority {
        let (policy_path, skimg2_dir) = cli_policy_paths(&socket);
        PolicyAuthority::open(policy_path, skimg2_dir).unwrap_or_else(|err| {
            eprintln!("policy authority init failed: {err}");
            std::process::exit(1);
        })
    };
    let open_cli_policy_ro = || -> PolicyAuthority {
        let (policy_path, _skimg2_dir) = cli_policy_paths(&socket);
        PolicyAuthority::open_read_only(policy_path).unwrap_or_else(|err| {
            eprintln!("policy authority read-only init failed: {err}");
            std::process::exit(1);
        })
    };
    if command == "rule-import" || command == "rule-export" {
        use std::io::Read;
        let reply = if command == "rule-import" && remaining.len() == 2 {
            let mut policy = open_cli_policy_rw();
            let revision = remaining[0].parse::<u64>().unwrap_or_else(|_| usage());
            let file = std::fs::File::open(&remaining[1]).unwrap_or_else(|_| usage());
            let mut text = String::new();
            file.take(sakamoto_control_ipc::MAX_RULE_IMPORT_BYTES as u64 + 1)
                .read_to_string(&mut text)
                .unwrap_or_else(|_| usage());
            policy.import_document(&text, revision, Some(&mut core))
        } else if command == "rule-export" && remaining.is_empty() {
            let policy = open_cli_policy_ro();
            policy.export_document(Some(&mut core))
        } else {
            usage()
        };
        let response = serde_json::to_string(&reply).expect("serialize import reply");
        println!("import.response={response}");
        let value: serde_json::Value =
            serde_json::from_str(&response).expect("structured import reply");
        if value["stage"] != "vpp" || value["result"] != 0 || !value["export_error"].is_null() {
            std::process::exit(1);
        }
        return;
    }
    if command == "sni-query" {
        if remaining.len() != 3 {
            usage();
        }
        let worker = remaining[0].parse().unwrap_or_else(|_| usage());
        let slot = remaining[1].parse().unwrap_or_else(|_| usage());
        let incarnation = remaining[2].parse().unwrap_or_else(|_| usage());
        match core.query_sni(worker, slot, incarnation) {
            Ok(s) => {
                println!("sni.code=0\nsni.generation={}\nsni.worker={}\nsni.slot={}\nsni.incarnation={}\nsni.result={}\nsni.stop={}\nsni.attempts={}\nsni.bytes={}\nsni.work={}\nsni.cache_bytes={}\nsni.protocols={}\nsni.protocols_available={}\nsni.name={}",
                    s.generation,s.worker,s.slot,s.incarnation,s.result,s.stop,s.attempts,s.bytes,
                    s.work,s.cache_bytes,s.protocols,s.protocols_available,
                    String::from_utf8_lossy(&s.name[..s.name_length as usize]));
            }
            Err(e) => {
                print_error(e);
                std::process::exit(1);
            }
        }
        return;
    }
    if command.starts_with("rule-") {
        let number = |index: usize| -> u64 {
            remaining
                .get(index)
                .and_then(|s| s.parse().ok())
                .unwrap_or_else(|| usage())
        };
        match command.as_str() {
            "rule-query" if remaining.is_empty() => {
                let policy = open_cli_policy_ro();
                let doc = policy.export_document(Some(&mut core));
                println!("{}", serde_json::to_string(&doc).expect("serialize"));
            }
            "rule-clear" if remaining.len() == 1 => {
                let mut policy = open_cli_policy_rw();
                let reply = policy.clear_rules(number(0), Some(&mut core));
                println!("{}", serde_json::to_string(&reply).expect("serialize"));
                if reply.result != 0 {
                    std::process::exit(1);
                }
            }
            "rule-dns" if remaining.len() == 2 || remaining.len() == 3 => {
                let mut policy = open_cli_policy_rw();
                let rev = number(0);
                let enabled = remaining[1] != "off";
                let addr = if enabled {
                    Some(remaining[1].as_str())
                } else {
                    None
                };
                let port = if remaining.len() == 3 {
                    Some(u32::try_from(number(2)).unwrap_or_else(|_| usage()))
                } else {
                    None
                };
                let reply = policy
                    .set_dns_simple(rev, enabled, addr, port, Some(&mut core))
                    .unwrap_or_else(|err| {
                        eprintln!("dns: {err}");
                        usage()
                    });
                println!("{}", serde_json::to_string(&reply).expect("serialize"));
                if reply.result != 0 {
                    std::process::exit(1);
                }
            }
            "rule-dns-spec" if remaining.len() == 2 => {
                let mut policy = open_cli_policy_rw();
                let rev = number(0);
                let text = std::fs::read_to_string(&remaining[1]).unwrap_or_else(|_| usage());
                let spec: sakamoto_control_ipc::DnsConfigSpec =
                    serde_json::from_str(&text).unwrap_or_else(|err| {
                        eprintln!("dns spec json: {err}");
                        usage()
                    });
                let reply = policy
                    .set_dns_spec(rev, spec, Some(&mut core))
                    .unwrap_or_else(|err| {
                        eprintln!("dns spec: {err}");
                        usage()
                    });
                println!("{}", serde_json::to_string(&reply).expect("serialize"));
                if reply.result != 0 {
                    std::process::exit(1);
                }
            }
            _ => usage(),
        }
    } else if command != "query" || !remaining.is_empty() {
        usage();
    }
    let queried = match core.query() {
        Ok(status) => status,
        Err(error) => {
            print_error(error);
            std::process::exit(1);
        }
    };
    print_status("query", &queried);
    if queried.code != ErrorCode::Ok || !queried.core_ready {
        eprintln!("product core management is not ready");
        std::process::exit(1);
    }
}

fn print_error(error: ProductError) {
    eprintln!("product core error: {error:?}");
}
