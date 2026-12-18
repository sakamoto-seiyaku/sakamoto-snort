# 2026-12-14 Pixel 6a Root NFQUEUE GSO Real-Silicon Acceptance & VPN `tcp64` Admit-Hold Polish

- Branch / Worktree: `feat/v3-vpp2610-svi` (`build-output/v3-vpp2610-svi-wt`, on top of `4ae1bf1e`)
- Device: Google Pixel 6a (`28201JEGR0XPAJ`, Android 16, kernel `6.1.134-android14-11`, Tensor `4×A55 + 2×A76 + 2×X1`, KernelSU)
- APK: `build-output/v3-perfmax/apks/sakamoto-runtime-UNIFIED-3in1-v4.apk` (SHA-256 `f8423cce8208c3150e6c77f8fd6e64a19b6c097a32da1e6fcf8f4a63494c87e7`, `4/4 PT_LOAD` 16 KiB aligned, 0 C++/LPI/panic symbols)

## 1. Pixel 6a Root NFQUEUE `GSO=1` vs `GSO=0` Real-Silicon Acceptance (PASS)

- Topology: `runtimeWorkerCpuIds=4,5`, 2 IPv4 NFQUEUE lanes (`176:177`), isolated `mx4host <-> mx4peer` veth (`10.251.99.0/30`), client executed under real app UID `12632`, original `rules.conf` untouched (SHA-256 `06cb7eb1...`).
- Kernel verification: Android 16 kernel `6.1.134` accepted `NFQA_CFG_F_GSO` (`flags=13`, `copy_range=65531`), zero `ENOBUFS` on bulk runs, zero `ingress_envelope_rejected`, zero `graph_submit_fail_opens`, zero `runtime_drops`.
- Evidence: `build-output/v3-perfmax/pixel-root-gso-acceptance/summary.json`

| Scenario | DIRECT (no VPP) | Root `GSO=0` | Root `GSO=1` (default) | `GSO=1` vs `GSO=0` |
|---|---:|---:|---:|---|
| `tcp1-bulk` | `25,689.6 Mbps` | `602.3 Mbps` (`10.52 s/GiB`, `896,743 msgs/GiB`, `p50 6.2 ms`) | `18,029.7 Mbps` (`0.54 s/GiB`, `35,635 msgs/GiB`, `p50 1.1 ms`, `p99 12.8 ms`, `140,064 skb_gso`, `99.98%` full policy eval, `0.01%` bypass) | **`29.93×` throughput**, **`19.5×` less CPU/GiB**, **`25.2×` fewer msgs/GiB** |
| `tcp16-bulk` | `6,709.9 Mbps` | `349.9 Mbps` (`13.37 s/GiB`, `813,157 msgs/GiB`, `p50 50.9 ms`, `p99 60.3 ms`) | `4,997.9 Mbps` (`0.89 s/GiB`, `40,002 msgs/GiB`, `p50 6.1 ms`, `p99 15.2 ms`, `44,600 skb_gso`, `99.94%` full policy eval, `0.00%` bypass, `74.5%` DIRECT) | **`14.28×` throughput**, **`15.0×` less CPU/GiB**, **`20.3×` fewer msgs/GiB** |
| `udp-24k` | `23,972 pps` | `23,985 pps` (`1.99 s` CPU, `p50 24.1 ms`) | `23,973 pps` (`2.00 s` CPU, `p50 24.1 ms`, unused loans `2.17%`) | Parity (zero regression) |
| `tcp-new` | `2,868 CPS` | `1,504.8 CPS` (`p99 98.5 ms`) | `2,889.3 CPS` (`p99 27.9 ms`, `0 ENOBUFS`) | Parity with DIRECT |
| VPP PSS | — | `95.2 MiB` | `99.7–99.9 MiB` | `+4.6 MiB` demand-paged staging |

## 2. Android Non-Root VPN `tcp64` Admit-Hold Polish (`v4`)

### Code Changes (`+31 / -6`)
- `src/product/vpp/product_vpn_pending_slots.h`: expand per-owner `PRODUCT_VPN_ADMIT_HOLD_LIMIT` from `64U` to `128U` inside the existing 256-slot TUN pending ring.
- `src/product/vpp/product_vpn_tun_adapter.c`: softly tighten `tun_primary_hint()` capture bound to `2` (from `8`) when any owner is within `8` slots of `limit`, without pausing healthy siblings or spinning proactive credit wakeups.
- `src/product/vpp/product_packet_graph.c`: expand `product_packet_graph_retry_admit()` retry budget to `2 × PRODUCT_PACKET_BATCH_SIZE` (`64`) with mid-loop primary batch publish at `32`.
- `app/android-runtime/src/debug/java/com/sakamoto/snort/androidruntime/RuntimeDebugFaultHooks.java`: add debug ablation tags `SakamotoAdmitHold64` and `SakamotoNoRootGso`.
- `tests/host/product_vpn_pending_slots_test.c`: cover both `limit=64` override and default `128` boundary.

### Pixel 6a Same-Port Apples-to-Apples (`1,2,3,4:5`, `--port-base 26800`)
Evidence: `build-output/v3-perfmax/unified-3in1-pixel/vpn-quick` (`v1`) vs `build-output/v3-perfmax/pixel-unified-v4-sameport/vpn-1234_5` (`v4`).

| Cell | `v1` (`4ae1bf1e`) | `v4` (`lim=128, bound=2, retry=64`) | Delta |
|---|---|---|---|
| `tcp64` | `4,369.5 Mbps`, drop **`1.378%`** (`1,994`, FAIL), `p99 228.1 ms` | `4,052.1 Mbps`, drop **`0.047%`** (`62`, **PASS**), `p99 238.1 ms` (`4,295–5,042 Mbps` / `61–80 ms` across `27200/27600`) | **Drops `-96.9%` (`<= 1%` PASS)** |
| `seq-tcp64` | `4,137.6 Mbps`, drop **`1.035%`** (`1,458`, FAIL), `p99 243.4 ms` | **`4,550.9 Mbps`**, drop **`0.005%`** (`7`, **PASS**), **`p99 61.1 ms`** | **`+10.0%` Mbps, `-99.5%` drops, `-74.9%` p99** |
| `tcp1` | `2,363.1 Mbps` (`p99 5.2 ms`) | `2,402.8 Mbps` (`p99 4.7 ms`) | `+1.7%` |
| `tcp-new` | `3,199.4 CPS` (`p99 94.8 ms`, `0 to`) | **`3,309.4 CPS`** (`p99 61.2 ms`, `0 to`) | **`+3.4%` CPS, `-35.4%` p99** |
| `udp-24k` | `23.98 kpps`, drop `0.001%` (`1`) | `23.99 kpps`, drop **`0.000%`** (`0`) | Zero drop |
| `udp-unpaced` | `385.71 kpps`, drop `11.044%` (`191,623`), `p99 18.3 ms` | **`369.38 kpps`** (`126.5%` DIRECT), drop **`3.835%`** (`58,932`), `p99 18.5 ms` | **Wasted drops `-69.2%`** |
| `warm-burst` | `p50 7.7 ms`, `p99 7.9 ms` | **`p50 6.5 ms`, `p99 7.7 ms`** | Lower latency |

## 3. Gates & Hygiene
- Host core regression (`tests/run-core-regression.sh --host`): 4/4 stages PASS.
- L1 tests (`product_vpn_pending_slots_test`, `product_vpn_{capture,return}_batch_test.py`, `product_packet_batch_test.py`, `vpn_packet_profile_test.py`): PASS.
- Pixel 6a zero-residue teardown verified (`vpp=none`, `tun0=0`, `mx4=0`, `iptables=0`, `nfq=0`, all debug tags reset to `[I]`).
