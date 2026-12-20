# Local control IPC v1

The NSH UI and CLI use the same synchronous [Rust client](../../crates/control-ipc/src/lib.rs). The local socket carries control and observation only; VPP owns packet processing as a stateless `SKIMG002` `mmap` executor while the privileged Rust control plane (`PolicyAuthority`, [ADR-0011](../adr/0011-control-rust-canonical-policy-authority-and-skimg2-cutover.md)) owns the canonical persistent rule source and offline/online compilation.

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
| `rules.export` | — | Rule-source receipt, including `saved_revision`, `active_revision` (`0` when offline), `dns`, optional full `dns_spec`, `dns_spec_applied` (bool), optional `dns_spec_digest` (FNV-1a 64-bit hex digest of normalized DNS config), and the reusable `configuration` document |
| `rules.import` | `expected_saved_revision` (u64), `document` (JSON object) | Import receipt with preparation, compile-before-commit validation, and VPP publish outcome (works offline and online) |
| `rules.clear` | `expected_saved_revision` | Clears rules, graph and domain lists while preserving saved DNS configuration (works offline and online) |
| `rules.set_dns` | `expected_saved_revision`, `enabled`, IP `address` and optional `port` (default 53) when enabled | Updates simple UDP DNS upstream and returns saved and active DNS endpoints (works offline and online) |
| `rules.set_dns_spec` | `expected_saved_revision`, `spec` (`DnsConfigSpec` JSON: `off`, `simple_udp`, or multi-endpoint `program` with Plain/DoT/DoH endpoints, routes and exceptions) | Validates via the shared C route validator, persists `current.dns` + `canonical-policy.json`, and publishes live DNS routing when online |
| `rules.set_network_gate` | `expected_saved_revision`, `uid`, `network_context` (`wifi`, `mobile`, `vpn`), `blocked` | Updates first-class network gate and recompiles/publishes `SKIMG002` (works offline and online) |
| `apps.catalog` | Optional `refresh` (bool, default `false`), `keyword` (UTF-8 <= 64B), `offset` (u32, default 0), `limit` (u32, default 500, max 2048) | Bounded, paginated cross-platform UID/application directory (`platform`, `revision`, `generated_at_us`, `source`, `stale`, `truncated`, `total`, `items`) served from local `/etc/passwd` (Linux) or `PackageManager` single-flight cache (Android) without blocking lifecycle queues |
| `observations.query` | Optional `cursor` (u32, defaults to 0; `params` may be omitted) | [Live flow page or saved history](#live-flows-and-saved-history) |
| `observations.activity_page` | Optional `kind` (`connections` or `dns`, default `connections`), `keyword`, `offset` (default 0), `limit` (default 25, clamped `1..=100`) | Bounded paginated SQLite activity page (`source`, `kind`, `total`, `offset`, `limit`, `has_more`, `items`) well within the 8 MiB frame limit |

Send parameters inside `params`. All `rules.*` operations work both while protection is running (live hot-publish to VPP) and while stopped/paused (offline save and `SKIMG002`/`SKDNS001` precompilation with `active_revision: 0`, activating immediately on startup). Inspect the receipt even on a delivered RPC: for example, `result: 2` means a configuration conflict, and a compile failure rejects the mutation without modifying saved disk state. The CLI exits nonzero for both RPC errors and rejected rule receipts. Wire integers retain full `u64` precision in Rust; the existing rule document format preserves its established version representation.

### Runtime status

These fields are always present in successful `status` and lifecycle replies:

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

The [systemd unit](../../packaging/systemd/sakamoto-control.service) runs the privileged control launcher (`/usr/libexec/sakamoto/sakamoto-control-launch`) configured via `/etc/default/sakamoto`. In `auto` mode it manages the verified VPP runtime + `product_core_plugin.so` + NFQUEUE hooks when `/usr/lib/sakamoto/vpp` is installed and falls back to offline saved-history mode otherwise, publishes mode-0600 per-UID endpoints under `/run/sakamoto` (`0711`) for authorized local desktop users, and runs idempotent `ExecStopPost` teardown (`sakamoto-vpp-stop --cleanup-only`) so zero NFQUEUE chains remain after normal stop or abnormal exit. It expects `/usr/bin/sakamoto-product-core-host` and its matching VPP libraries registered via `/etc/ld.so.conf.d/sakamoto.conf`. Debian 13 and Ubuntu 26.04 LTS amd64 DEB packaging lives under `packaging/deb/`.

On Android, the same-package UI sends `RuntimeControlProtocol.ACTION_CONTROL_LISTEN` with Intent protocol version 1 to `RuntimeService` while the app is visible. Connect to `filesDir/product-control/control.sock`. Listening does not request permissions or start protection. Start/resume requires a visible ongoing notification and already-authorized Root or VPN access. A profile switch stops the old capture first. The Rust control server owns a lock-protected active session slot (`Arc<Mutex<ProductCore>>`) managed via `sakamoto_product_control_server_attach_session` and `sakamoto_product_control_server_detach_session`:
- **Direct Rust management dispatch**: `health.ping`, all `rules.*` methods, `observations.query`, and `observations.activity_page` execute directly on the Rust control-server worker thread without bouncing through Java or the Android lifecycle queue. When a session is attached (`Running`), live VPP rule/DNS mutations and live flow pages run directly in Rust; when detached (`Stopped` / `Paused` / `Error`), `health.ping`, offline `rules.*` viewing/editing/precompilation via `PolicyAuthority`, and persisted SQLite observations/activity pages are all served directly from disk without requiring VPP to be running.
- **Direct read-only platform queries**: `apps.catalog` (Android `IPC_APPS_CATALOG = 7`) and Root `ct-fastpath` epoch switching (`IPC_SET_CT_FASTPATH_EPOCH = 6`) bypass the Android lifecycle queue inside `dispatchControl` so neither blocks behind or deadlocks with `start`/`stop`/`pause`/`resume`; `ApplicationCatalogSnapshot` enforces a single-flight 60s TTL, 3s bounded wait, 4096-entry cap, and stale-cache fallback.
- **Minimal lifecycle seam**: only `status` and `runtime.*` (`runtime.start`, `runtime.stop`, `runtime.pause`, `runtime.resume`) cross into `RuntimeService`'s lifecycle queue via event-driven completion (no polling loop). `RuntimeService` attaches the active session once protection is ready and synchronously detaches it — atomically clearing the slot and draining any in-flight management call — before stopping, pausing, switching Runtime Profile, handling fatal failure, or destroying the session handle.
- **Single control endpoint**: legacy Android rule/observation/SNI Intent actions and Java rule/management classes (`RuleConfiguration`, `AndroidManagementCommands`, `nativeRuleConfig`, `nativeCompleteRuleConfig`) are retired. Stop/pause can leave an idle endpoint available while Android keeps the service alive. The same listener is present in Debug and Release.

For an independent Android client, build `sakamoto-control` from `sakamoto-control-ipc` with `cargo build --locked --offline --release -p sakamoto-control-ipc --target aarch64-linux-android` and set Cargo's target linker to the project's Android API 31 NDK clang. In device tests execute it under the package UID, not under `adb shell`.

## Socket ownership

The listener publishes a mode-0600 socket from a private staging directory. Filesystem access denial occurs before any RPC. For a connected peer outside the allowed UID set, `SO_PEERCRED` rejects its first frame that completes within the frame size and read deadlines as `unauthorized` without decoding it; oversized or timed-out unauthorized frames close the connection directly. Android allows only the service UID. Linux defaults to the owner UID; when supplied, repeatable `--allowed-uid UID` sets the exact allowlist. Only a root Linux supervisor can publish extra per-UID endpoints `<socket>.uid-<UID>`, each owned by that UID and still mode 0600.

The parent must be owned by the listener UID, with no group write or other read/write permission. Ancestors must be trusted; root-owned sticky `/tmp` is allowed as an ancestor but not as the socket parent. Android also accepts system-owned and per-app UID/GID data ancestors that do not grant world-write access. Paths passed to the socket publisher must not traverse symlinks. Shutdown closes idle connections, allows a bounded drain for dispatched replies, and checks the bound device/inode before unlinking from the pinned parent directory to prevent path-redirect and cross-directory unlinks (processes running as the same UID with write access to the listener's directory share that local trust boundary).
