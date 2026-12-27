# Local control IPC v1

The NSH UI and CLI use the same synchronous [Rust client](../../crates/control-ipc/src/lib.rs). The local socket carries control and observation only; VPP owns packet processing as a stateless `SKIMG002` `mmap` executor while the privileged Rust control plane (`PolicyAuthority`, [ADR-0011](../adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md), [ADR-0014](../adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)) owns the canonical persistent `sakamoto-config-v2` rule source and offline/online compilation.

## Requests and replies

Send one UTF-8 JSON object followed by LF. The limit is 8 MiB before LF, in either direction. An authorized request over the limit receives `frame_too_large` and the connection closes. Requests and replies are ordered on a connection; the standard client uses a new connection per call. Its connect timeout defaults to 10 seconds. On both ends, reading and writing each have a separate 10-second default deadline measured for the whole frame with a monotonic clock. Partial progress does not reset the deadline. A client timeout does not cancel a mutation already admitted; query saved state before retrying.

```json
{"protocol_version":1,"method":"health.ping"}
{"protocol_version":1,"outcome":"ok","result":{"protocol_version":1,"backend":"android","server_pid":12345}}
{"protocol_version":1,"outcome":"error","error":{"code":"vpn_permission_required","message":"Authorize Android VPN before starting"}}
```

| Method | Parameters | Result |
| --- | --- | --- |
| `health.ping` | — | Protocol version, backend (`android` or `linux_host`), server PID |
| `status` | — | [Runtime status](#runtime-status), refreshed against the current generation |
| `runtime.start` | Optional `profile`: `root`, `vpn` or `linux_host` | Latest runtime status |
| `runtime.stop`, `runtime.pause`, `runtime.resume` | — | Latest runtime status; pause is stopped with health `paused` |
| `rules.export` | — | Rule-source receipt, including `saved_revision`, `active_revision` (`0` when offline), `dns`, optional full `dns_spec`, `dns_spec_applied` (bool), optional `dns_spec_digest` (FNV-1a 64-bit hex digest of normalized DNS config), `over_budget_fail_closed` (bool, default `true`), and the canonical `configuration` document (`sakamoto-config-v2`, `schema = 4`) |
| `rules.import` | `expected_saved_revision` (u64), `document` (JSON object: canonical `sakamoto-config-v2` `schema = 4` or legacy `sakamoto-config-v1` which is losslessly upgraded on import) | Import receipt with preparation, compile-before-commit validation, and VPP `SKIMG002`/`SKDNS001` publish outcome (works offline and online) |
| `rules.clear` | `expected_saved_revision` | Clears rules, scopes, graph, and domain lists while preserving saved DNS configuration (works offline and online) |
| `rules.set_dns` | `expected_saved_revision`, `enabled`, IP `address` and optional `port` (default 53) when enabled | Updates simple UDP DNS upstream and returns saved and active DNS endpoints (works offline and online) |
| `rules.set_dns_spec` | `expected_saved_revision`, `spec` (`DnsConfigSpec` JSON: `off`, `simple_udp`, or multi-endpoint `program` with Plain/DoT/DoH Keep-Alive endpoints, routes and exceptions), optional `assoc_enforcement_enabled` (bool, default `false` when omitted) | Validates via the shared C route validator, persists `current.dns` + `canonical-policy.json`, toggles optional DNS-IP association enforcement, and publishes live DNS routing when online |
| `rules.set_network_gate` | `expected_saved_revision`, `subject` (canonical [Application Subject](#application-subject-and-subject_id)) or legacy `uid` (u32), `network_context` (`wifi`, `mobile`, `vpn`), `blocked` | Updates first-class per-subject network gate and recompiles/publishes `SKIMG002` (works offline and online) |
| `rules.set_forward_protection` | `expected_saved_revision`, `enabled` (bool, default `false`) | Persists optional hotspot / tethering / gateway `FORWARD` chain protection setting in `canonical-policy.json` and reconciles live `FORWARD` hooks when running |
| `rules.set_over_budget_fail_closed` | `expected_saved_revision`, `enabled` (bool, default `true`) | Persists datapath fragment / SNI over-budget fail-closed setting in `canonical-policy.json` and applies it live to VPP when running |
| `apps.catalog` | Optional `refresh` (bool, default `false`), `keyword` (UTF-8 <= 64B), `offset` (u32, default 0), `limit` (u32, default 500, clamped `1..=2048`) | Bounded, paginated cross-platform [Application Subject](#application-subject-and-subject_id) directory (`platform`, `revision`, `generated_at_us`, `source`, `stale`, `truncated`, `total`, `items`) served from local `.desktop` / Flatpak / Snap / `systemd` / `/etc/passwd` + `sock_diag` discovered apps (Linux) or `PackageManager` single-flight cache (Android) without blocking lifecycle queues |
| `observations.query` | Optional `cursor` (u32, defaults to 0; `params` may be omitted) | [Live flow page or saved history](#live-flows-and-saved-history) |
| `observations.activity_page` | Optional `kind` (`connections` or `dns`, default `connections`), `keyword`, `subject` (canonical subject filter), `l7_protocol` (SVI protocol name or signal filter), `offset` (default 0), `limit` (default 25, clamped `1..=100`) | Bounded paginated SQLite activity page (`source`, `kind`, `total`, `offset`, `limit`, `has_more`, `items`) carrying `subject`, `subject_id`, `l7_protocols`, `ech_seen`, `quic_v2_seen`, `grpc_seen`, `scope_id`, `scope_drop_reason`, and `ct_fastpath`, well within the 8 MiB frame limit |

Send parameters inside `params`. All `rules.*` operations work both while protection is running (live hot-publish to VPP) and while stopped/paused (offline save and `SKIMG002`/`SKDNS001` precompilation with `active_revision: 0`, activating immediately on startup). Inspect the receipt even on a delivered RPC: for example, `result: 2` means a configuration conflict, and a compile failure rejects the mutation without modifying saved disk state. The CLI exits nonzero for both RPC errors and rejected rule receipts. Wire integers retain full `u64` precision in Rust.

### Application Subject and `subject_id`

Cross-platform rule targeting, network gates, `apps.catalog`, and activity attribution share a single canonical `Application Subject` string grammar (max 160 bytes, [ADR-0014](../adr/0014-control-cross-platform-subject-config-v2-and-v3-capability-alignment.md)):

| Platform / Scope | Canonical prefix | Example |
| --- | --- | --- |
| Android application | `android.app:<package>` | `android.app:org.mozilla.firefox` |
| Android UID fallback | `android.uid:<uid>` | `android.uid:10123` |
| Linux desktop / packaged app | `linux.app:<app_id>` | `linux.app:org.mozilla.firefox` |
| Linux systemd service | `linux.svc:<unit>` | `linux.svc:nginx.service` |
| Linux user / UID | `linux.uid:<uid>` | `linux.uid:1000` |
| Gateway / hotspot client IP or CIDR | `device.ip:<ip>`, `subnet:<cidr>` | `device.ip:192.168.43.12`, `subnet:192.168.43.0/24` |
| Windows (portable cross-platform schema) | `win.pkg:<pfn>`, `win.svc:<svc>`, `win.exe:<path>`, `win.sys:system` | `win.pkg:Mozilla.Firefox` |

Every canonical subject maps deterministically to a non-zero 64-bit FNV-1a `subject_id` (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`; hash value `0` is folded to `1` so `0` unambiguously means unresolved). Rules whose subject belongs to another OS are preserved across sync/export and marked `foreign_platform_inactive: true` without generating invalid local datapath entries.

### Canonical rule document (`sakamoto-config-v2`) and `Resource Scope`

`rules.export` emits `format: "sakamoto-config-v2"`, `schema: 4` (supporting up to 65,536 rules, 1,024 named resource scopes, 262,144 domain entries, 8 DNS endpoints, 8 DNS routes, and 32 DNS exceptions). Importing a legacy `sakamoto-config-v1` document succeeds losslessly and upgrades it to `sakamoto-config-v2`.

- **Structured `PolicyRuleV2`**: targets optional `subject` (canonical string), `direction` (`any`, `inbound`, `outbound`, `forward`), `transport` (`any`, `tcp`, `udp`, `icmp`, `icmpv6`, or raw IP proto), `src_ip_selector` / `dst_ip_selector` (CIDRs and/or IP lists), `src_ports` / `dst_ports`, `domain_selector` (`list_names`, inline `domains`, optional `sni_absent`), L7 filters (`l7_protocols`, `ech_only`, `quic_v2`, `grpc`), `action` (`allow`, `block`, `reject`), `observe`, optional `network_gate`, and optional `resource_scope` (`ById { scope_id }` or inline `{ mode, rate_bps, burst_bytes, quota_bytes, max_conns, flags }`).
- **`Resource Scope` enforcement**: compiled into the `SKIMG002` `resource_scopes` section for token-bucket rate limiting (`rate_bps` / `burst_bytes`), byte quota accounting (`quota_bytes`), and concurrent connection capping (`max_conns`). Exceeded flows record `scope_id` and `scope_drop_reason` in activity observations.
- **DNS and `FORWARD` toggles**: top-level `dns.assoc_enforcement_enabled` defaults to `false` (observation-only unless explicitly enabled); top-level `forward_protection_enabled` defaults to `false` so hotspot / gateway `FORWARD` hooks are never attached unless explicitly enabled.

### SVI L7 protocol catalog (43 protocols + 3 handshake signals)

The VPP C datapath classifies 43 application protocols (`bit 0..=42`, stable IDs `1001..=1020` and `2001..=2023`) plus 3 handshake-signal flags (`bit 43..=45`, IDs `3001..=3003`):

- **Core protocols (20, IDs `1001..=1020`)**: `dns`, `http`, `tls`, `quic` (alias `http3`), `ssh`, `mdns`, `smtp`, `ftp-control` (alias `ftp`), `ftp-data`, `ftps`, `openvpn`, `wireguard`, `socks4`, `socks5`, `rdp`, `stun`, `rtp`, `rtcp`, `sip`, `dtls`.
- **Extended protocols (23, IDs `2001..=2023`)**: `mqtt`, `http2`, `redis` (alias `resp`), `mysql`, `postgresql` (alias `postgres`), `smb`, `ntp`, `bgp`, `modbus`, `bittorrent`, `ldap`, `snmp`, `syslog`, `memcached`, `amqp`, `irc`, `imap`, `pop3`, `kerberos`, `tftp`, `dhcp`, `rtsp`, `websocket`.
- **Handshake signals (3, IDs `3001..=3003`)**: `ech-seen` (`ech_seen`), `quic-v2-seen` (`quic_v2_seen`), `grpc-seen` (`grpc_seen`). (Canonical catalog: [`resources/application-protocol-catalog/catalog.tsv`](../../resources/application-protocol-catalog/catalog.tsv); `http3` maps to `quic` and `grpc` is tracked as the `grpc-seen` signal rather than a separate protocol ID.)

`observations.activity_page` items expose `l7_protocols: string[]` alongside boolean `ech_seen`, `quic_v2_seen`, and `grpc_seen`, and accept `l7_protocol` filtering by any protocol or signal name above.

### Runtime status

These fields are always present in successful `status` and lifecycle replies (with optional V3 fields omitted when null):

| Field | Type and meaning |
| --- | --- |
| `platform` | `linux` or `android` |
| `state` | `stopped`, `starting`, `running`, `stopping` or `error` |
| `profile` | `linux_host`, `root` or `vpn` |
| `generation` | u64, runtime generation |
| `health` | String, platform health label; pause reports `paused` |
| `protection_running` | Boolean, packet protection active |
| `core_ready` | Boolean, Product Core ready |
| `adapter_available` | Boolean, current adapter available |
| `error_code`, `error_message` | String or null, last runtime diagnostic |
| `policy_active_revision` | u64 or null, active policy revision |
| `policy_effective_rules` | u32 or null, effective L4 rules |
| `logical_hits`, `actual_drops` | u64 or null, native L4 match and drop record counts |
| `ct_fastpath` | Optional object (`enabled`, `slot_mask`, `epoch`, `max_epoch`, `degraded_reason`) reporting Root `ct-fastpath` dynamic slot and epoch state ([ADR-0012](../adr/0012-datapath-root-ct-fastpath-and-local-reject.md)) |
| `forward_protection_enabled` | Optional bool (default `false`), whether hotspot / gateway `FORWARD` chain protection is enabled in persisted policy |
| `forward_hook_state` | Optional string reporting live `FORWARD` hook state: `inactive` (runtime stopped / controller absent), `active` (FORWARD hooks attached), `disabled` (running with FORWARD disabled), `unattached` (Linux policy enabled while base NFQUEUE hooks are not attached), `not_applicable_in_vpn_mode` (Android VPN profile), or `degraded:<err>` (Linux or Android Root hook update error) |
| `over_budget_fail_closed` | Optional bool (default `true`), whether datapath fragment / SNI over-budget conditions fail closed (drop) rather than failing open |
| `queue_overflow_observed`, `queue_overflow_count`, `reassembly_fail_closed_drops` | Optional bool and u64 counters reporting datapath queue-overflow observation/count and fragment/reassembly fail-closed drops. Note: under ABI v8 both `queue_overflow_count` and `reassembly_fail_closed_drops` are carried in `u32`-saturated status slots (saturating at `u32::MAX` when projected through `sakamoto_product_status_t`). |
| `ct_fastpath_degraded` | Optional bool reporting whether datapath or host `ct-fastpath` is degraded |
| `protection_degraded`, `protection_degraded_summary` | Optional bool and `"; "`-separated reason summary (`queue_overflow=<count>`, `ct_fastpath_degraded`, `forward_hook_degraded`, `datapath_degraded`) whenever datapath overflow/degradation, `FORWARD` hook degradation, or `ct-fastpath` degradation is active |

Android refreshes lifecycle state as needed and projects compact lifecycle metadata from `RuntimeService`, while the Rust control server enriches live `Running` status once through its active session slot (avoiding double VAPI queries). A Linux VPP transport failure retires the session; status clears readiness and policy counters and reports `product_core_query_failed` in `error_code` when an attached session fails its query.

### Live flows and saved history

On a live session, query cursor 0 for current flows with activity and consumer history. While `current_flows.done` is false, send exactly the returned `current_flows.next_cursor`, even if `entries` was empty. Each page returns up to 16 flows and can scan up to 256 slots. Cursors are positions in a changing live table, not a snapshot. A nonzero live cursor returns only `schema` and `current_flows`; history is not repeated. Stop when `done` is true.

Without a live session, any cursor returns committed saved history without starting capture or changing storage. SQLite is primary (`storage: "sqlite"`); if no SQLite database exists but a legacy JSON store is present, the query falls back to `storage: "legacy_json"` with `visibility: "saved_committed"`. Expect `capture_state: "stopped"`, an empty `current_flows.entries`, `done: true`, `next_cursor: 0`, and `consumer.source: "rust_saved_store"`. If history does not exist or cannot be read, the successful RPC result has `error: "history_unavailable"` or `error: "history_query_failed"`, respectively, and `consumer.persistent: null`. A still-running Linux daemon switches to this path after detecting VPP loss.

Historical detail queries also enforce storage-side per-section entry limits independent of the IPC frame budget, setting section `*_query_truncated` flags when more stored entries exist. If the serialized reply would still exceed the IPC byte budget, it returns `history_truncated: true` and `history_omitted_sections` naming the omitted detail. Omitted maps are empty (DNS uses `query_truncated: true`); if the marker names `persistent` or `consumer`, that block as a whole is unavailable in the reply. The flow cursor is independent of historical detail and cannot retrieve storage-truncated or budget-omitted sections.

### Error codes

| Where | Envelope `error.code` |
| --- | --- |
| Framing and request | `frame_too_large`, `invalid_frame`, `invalid_request`, `unsupported_version`, `unknown_method`, `unauthorized` |
| General dispatch | `invalid_argument`, `internal_error`, `unsupported`, `server_stopping`, `server_busy` |
| Management | `management_unavailable`, `observation_query_failed`, `rule_request_failed`, `stale_session`, `catalog_unavailable` |
| Linux lifecycle | `vpp_not_ready`, `vpp_connect_failed`, `vpp_hook_failed`, `vpp_hook_interrupted`, `vpp_rollback_failed`, `runtime_not_ready`, `observation_start_failed` |
| Android dispatch and permissions | `android_dispatch_failed`, `request_superseded`, `notification_required`, `vpn_permission_required`, `root_authorization_required` |
| Android lifecycle fallback | `runtime_start_failed`, `runtime_pause_failed`, `runtime_stop_failed` |

Android also forwards the platform runtime diagnostic verbatim when a lifecycle operation fails with one (non-exhaustive examples include `cleanup_failed`, `runtime_state_persistence_unavailable`, `foreground_service_start_failed`, and `product_core_owner_unverified`). That diagnostic vocabulary and successful rule receipt status codes are separate from the fixed IPC codes. Socket I/O failure, timeout, or an oversized frame from an unauthorized peer can close the connection without an envelope. With unwinding enabled (dev/test), panic containment in Rust dispatch and at the Android FFI reply encoder returns `internal_error`; workspace Release uses `panic = "abort"`.

## Start the platform host before connecting

On Linux, point `--socket` into a dedicated service-owned directory:

```sh
sakamoto-product-core-host serve-control \
  --socket "$XDG_RUNTIME_DIR/sakamoto/control.sock" \
  --observation-store "$HOME/.local/state/sakamoto/observation/overall.json"

sakamoto-product-core-host control --socket "$XDG_RUNTIME_DIR/sakamoto/control.sock" status
```

Use `--vpp-socket PATH --generation N` to attach to an existing VPP instance. Control-only Host VPP supports live management without claiming packet protection; historical ingestion starts only for an active adapter graph. Without a stop hook the daemon cannot stop or pause an externally supervised instance; exiting the control daemon does not stop it. To manage VPP, configure `--start-command` and `--stop-command` with trusted local supervisor commands. Hooks receive `SAKAMOTO_VPP_SOCKET` and `SAKAMOTO_GENERATION`. A start hook must return after launching VPP independently; a stop hook must verify and stop that generation. Managed restarts increment the generation (default initial generation: 1). The daemon writes its PID to `--ready-file` atomically after binding, and exits on SIGINT or SIGTERM. A service manager should treat the ready file as a startup receipt and monitor the process for liveness.

Each hook has eight seconds to finish. On timeout, or when shutdown interrupts an active command, the daemon signals the hook's process group and allows up to 500 ms to reap the child. Failure diagnostics distinguish signal and reap outcomes.

The [systemd unit](../../packaging/systemd/sakamoto-control.service) runs the privileged control launcher (`/usr/libexec/sakamoto/sakamoto-control-launch`) configured via `/etc/default/sakamoto`. In `auto` mode it manages the verified VPP runtime + `product_core_plugin.so` + NFQUEUE hooks (where `sakamoto-product-core-host` overrides `SAKAMOTO_FORWARD_PROTECTION` from persisted policy `rules.set_forward_protection`, default `false`, and exports zero-eBPF `sock_diag` TSV paths `SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP` / `SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED`) when `/usr/lib/sakamoto/vpp` is installed and falls back to offline saved-history mode otherwise, publishes mode-0600 per-UID endpoints under `/run/sakamoto` (`0711`) for authorized local desktop users, and runs idempotent `ExecStopPost` teardown (`sakamoto-vpp-stop --cleanup-only`) so zero NFQUEUE chains remain after normal stop or abnormal exit. It expects `/usr/bin/sakamoto-product-core-host` (which locates its matching private VPP libraries under `/usr/lib/sakamoto/vpp/lib` via ELF `DT_RUNPATH` without modifying global `/etc/ld.so.conf.d`). Debian 13 and Ubuntu 26.04 LTS amd64 DEB packaging lives under `packaging/deb/`.

On Android, the same-package UI sends `RuntimeControlProtocol.ACTION_CONTROL_LISTEN` with Intent protocol version 1 to `RuntimeService` while the app is visible. Connect to `filesDir/product-control/control.sock`. Listening does not request permissions or start protection. Start/resume requires a visible ongoing notification and already-authorized Root or VPN access. A profile switch stops the old capture first. The Rust control server owns a lock-protected active session slot (`Arc<Mutex<ProductCore>>`) managed via `sakamoto_product_control_server_attach_session` and `sakamoto_product_control_server_detach_session`:
- **Direct Rust management dispatch**: `health.ping`, all `rules.*` methods, `observations.query`, and `observations.activity_page` execute directly on the Rust control-server worker thread without bouncing through Java or the Android lifecycle queue. When a session is attached (`Running`), live VPP rule/DNS mutations and live flow pages run directly in Rust; when detached (`Stopped` / `Paused` / `Error`), `health.ping`, offline `rules.*` viewing/editing/precompilation via `PolicyAuthority`, and persisted SQLite observations/activity pages are all served directly from disk without requiring VPP to be running.
- **Direct non-lifecycle platform dispatch**: `apps.catalog` (Android `IPC_APPS_CATALOG = 7`), Root `ct-fastpath` epoch switching (`IPC_SET_CT_FASTPATH_EPOCH = 6`), and Root `FORWARD` chain reconciliation (`IPC_SET_FORWARD_PROTECTION = 8`) bypass the Android lifecycle queue inside `dispatchControl` so none blocks behind or deadlocks with `start`/`stop`/`pause`/`resume`; `ApplicationCatalogSnapshot` enforces a single-flight 60s TTL, 3s bounded wait, 4096-entry cap, and stale-cache fallback.
- **Minimal lifecycle seam**: only `status` and `runtime.*` (`runtime.start`, `runtime.stop`, `runtime.pause`, `runtime.resume`) cross into `RuntimeService`'s lifecycle queue via event-driven completion (no polling loop). `RuntimeService` attaches the active session once protection is ready and synchronously detaches it — atomically clearing the slot and draining any in-flight management call — before stopping, pausing, switching Runtime Profile, handling fatal failure, or destroying the session handle.
- **Single control endpoint**: legacy Android rule/observation/SNI Intent actions and Java rule/management classes (`RuleConfiguration`, `AndroidManagementCommands`, `nativeRuleConfig`, `nativeCompleteRuleConfig`) are retired. Stop/pause can leave an idle endpoint available while Android keeps the service alive. The same listener is present in Debug and Release.

For an independent Android client, build `sakamoto-control` from `sakamoto-control-ipc` with `cargo build --locked --offline --release -p sakamoto-control-ipc --target aarch64-linux-android` and set Cargo's target linker to the project's Android API 31 NDK clang. In device tests execute it under the package UID, not under `adb shell`.

## Socket ownership

The listener publishes a mode-0600 socket from a private staging directory. Filesystem access denial occurs before any RPC. For a connected peer outside the allowed UID set, `SO_PEERCRED` rejects its first frame that completes within the frame size and read deadlines as `unauthorized` without decoding it; oversized or timed-out unauthorized frames close the connection directly. Android allows only the service UID. Linux defaults to the owner UID; when supplied, repeatable `--allowed-uid UID` sets the exact allowlist. Only a root Linux supervisor can publish extra per-UID endpoints `<socket>.uid-<UID>`, each owned by that UID and still mode 0600.

The parent must be owned by the listener UID, with no group write or other read/write permission. Ancestors must be trusted; root-owned sticky `/tmp` is allowed as an ancestor but not as the socket parent. Android also accepts system-owned and per-app UID/GID data ancestors that do not grant world-write access. Paths passed to the socket publisher must not traverse symlinks. Shutdown closes idle connections, allows a bounded drain for dispatched replies, and checks the bound device/inode before unlinking from the pinned parent directory to prevent path-redirect and cross-directory unlinks (processes running as the same UID with write access to the listener's directory share that local trust boundary).
