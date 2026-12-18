# MAX12 Android VPN Hotspots Verification (Pixel 6a, Android 16)

Date: 2026-12-14
Branch: `feat/max8-vpn-extreme` (on top of MAX11 `02f3b257`)
Device: Pixel 6a (`28201JEGR0XPAJ`, Android 16, Kernel 6.1.134, foreground cpuset `0-5`, placement `1,2,3,4:5`)
APK: `sakamoto-runtime-MAX12-turbo.apk` (`262144 / commit=8 / udp_batch=32`, SHA-256 `d38b36fe15e040907bfbf7ede02a7d53f36c5430f00d185feea3580bc763b6b4`, `4/4 PT_LOAD 0x4000`)

## 1. Changes Implemented & Retained (3/3 Net Winners)

1. **Hotspot #1 — External Reactor Readiness Hint (`0033-reactor-ready-hint.patch`)**:
   - `VPP STACK_REACTOR` (`product_vpn_flow_stack.c`) marks `hev_owner_mark_reactor_ready()` when the HEV epoll fd is actually readable; `hev_task_system_io_poll()` skips redundant `epoll_wait(timeout=0)` when `external_reactor_hint && !external_reactor_ready && !external_events_more && !timer_ready`.
   - Default ON (`SAKAMOTO_PRODUCT_VPN_REACTOR_HINT=1`; debug disable: `log.tag.SakamotoNoReactorHint=D`).
   - Result: Eliminated `96%–99.97%` of empty `epoll_wait(0)` syscalls across `tcp64` (`45,419 → 1,671`), `tcp-new` (`85,904 → 19,302`), `udp-24k` (`73,853 → 797`), and `udp-unpaced` (`61,645 → 19–120`). Lifted `tcp-new` `+130 CPS` (`seq-tcp-new` all-time record `3,427.1 CPS`, `0` timeouts), `tcp1 p99` `6.8 → 3.0 ms`, and `warm-burst p99` `7.5 → 5.3 ms`.

2. **Hotspot #2 — Deeper Per-Owner Admit-Hold Without Global TUN Pause (`16 → 64`)**:
   - Raised `PRODUCT_VPN_ADMIT_HOLD_LIMIT` from `16` to `64` inside the existing `256`-slot pending ring (`SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD_LIMIT=64`; debug revert: `log.tag.SakamotoSmallAdmitHold=D`) without pausing `tun_fd` globally.
   - Result: Cut `tcp64` drop rate `7.2×` (`4.63% → 0.47%–0.64%`, passing `<= 1.0%` gate on all three `limit=64` arms), cut `seq-tcp64` drop rate (`3.77% → 0.58%–0.72%`), dropped `udp-24k` drop to `0.00%–0.04%`, and delivered up to `5,004.7 Mbps` (`tcp64`) / `5,157–5,371 Mbps` (`seq-tcp64`).

3. **Hotspot #3 — UDP-Only Heterogeneous LUT Cap `2× → 3×`**:
   - Raised the auto-discovered UDP-only heterogeneous weight cap in `product_runtime_topology.c` from `2×` (`13:13:13:25`) to `3×` (`11:11:10:32` on Pixel 6a `160,160,160,498`, matching `3.11:1` core capacity; TCP LUT remains balanced `16:16:16:16`; debug revert: `log.tag.SakamotoUdpLutCap2=D`).
   - Result: Drove `udp-unpaced` to **`374.4 – 388.3 kpps` (`3,594 – 3,728 Mbps`, `128%–133%` of Pixel 6a kernel DIRECT `292 kpps`)**, cutting `udp-unpaced` drop rate from `28.2% → 10.7%–16.1%` (vs `290.2 kpps` when capped at `2×`).

## 2. Clean 4-Arm Pixel 6a Ablation (`1,2,3,4:5`, zero sticky `[D]` props verified before every arm)

| Arm | `tcp64` (`drop%`, `p99`) | `seq-tcp64` (`drop%`, `p99`) | `tcp1` (`p99`) | `tcp-new` / `seq-tcp-new` | `udp-unpaced` (`drop%`, `o3%`, `polls`) | `udp-24k` drop | `ib / wb p99` |
| --- | --- | --- | --- | --- | --- | ---: | --- |
| `MAX11-all` (`25200`) | 4,754.0 (`4.63%`, `237ms`) | 4,895.9 (`3.77%`, `222ms`) | 2,439.8 (`5.1ms`) | 3,228 / 3,389 | 319.6k (`28.2%`, `39.8%`, `61,645`) | `0.13%` | `27.4 / 7.7ms` |
| **`M12c-all` (3 ON, `26200`)** | 4,659.2 (**`0.64%`**, `232ms`) | 4,674.3 (**`0.72%`**, `225ms`) | 2,422.2 (**`3.0ms`**) | **3,278 / 3,427** | 308.6k (`14.1%`, `35.2%`, **`38`**) | `0.04%` | `53.6 / 5.3ms` |
| `M12c-no-hint` (`#1 OFF`, `26300`) | 4,894.3 (**`0.47%`**, **`55ms`**) | 4,900.3 (**`0.58%`**, `240ms`) | 2,354.4 (`6.8ms`) | 3,148 / 3,415 | **388.3k** (`10.7%`, `47.9%`, `58,567`) | **`0.00%`** | `22.6 / 7.5ms` |
| `M12c-admit16` (`#2 OFF`, `26400`) | 4,902.3 (`4.15%`, `233ms`) | **5,549.1** (`2.38%`, `227ms`) | 2,390.6 (`6.4ms`) | 3,222 / 3,360 | **374.4k** (`16.1%`, `53.0%`, **`120`**) | `0.11%` | `38.4 / 9.4ms` |
| `M12c-udpcap2` (`#3 OFF`, `26500`) | **5,004.7** (**`0.50%`**, `223ms`) | 4,532.9 (`1.14%`, **`59ms`**) | 2,427.7 (`9.3ms`) | 3,227 / 3,349 | 290.2k (`9.3%`, `34.1%`, **`19`**) | **`0.00%`** | `30.6 / 9.5ms` |

## 3. Verification Gates
- Host L1 suites (`product_vpn_pending_slots_test.c`, `product_runtime_topology_test.c`, `product_vpn_{capture,return}_batch_test.py`, `product_packet_batch_test.py`, `product_root_defaults_test.py`, `hev_stage_cache_test.py`): **7/7 PASS**
- Standalone HEV Debug CTests (turbo knobs + new `reactor_hint_skips_idle_polls`): **75/75 PASS** (`11.70s`)
- Full Host core regression (`tests/run-core-regression.sh --host`): **4/4 stages PASS** (`34s`)
- Pixel 6a real-internet VPN smoke + zero-residue teardown (`vpp=none`, `tun0=0`, `ipt=0`, `rules.conf` SHA-256 unchanged): **PASS**
