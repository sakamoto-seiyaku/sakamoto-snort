# V3 Datapath Performance Milestone & Multi-SoC Baseline (`master` @ `cd9fdc16`)

- **Date**: 2026-12-18
- **Mainline Base**: `cd9fdc16ae0cf1ac045bf59f7d15c3ca2ac5d5ba` (`master`, unifying the 676-file modular layout refactor `e3df6c8c..1a00f7bf` with `feat/v3-vpp2610-svi` Cut 1b–13c `29215044`, independently audited `PASS: 0 P0 / 0 P1 / 0 P2`)
- **Hard Architectural Invariants Maintained**:
  - VPP-native C datapath (`v26.10`), zero C++ / Snort legacy code (`ADR-0001`).
  - Zero eBPF, zero VPP graph bypass (100% ingress and return traffic traverses VPP policy/flow/scope/observation graph; `ADR-0006` updated only to allow congestion-gated owner-local TUN TX spillover while keeping single-thread TUN RX and single-owner flow affinity).
  - Android 16 KiB ELF compliance (`13/13` `.so` `PT_LOAD p_align >= 0x4000`, `0 DF_STATIC_TLS`, `0 R_AARCH64_IRELATIVE`, ARM64 `-moutline-atomics`, ThinLTO, isolated `-fno-lto` HW CRC32C).
  - Strict layer boundaries (`B01-B10 strict`: `0 rejected, 0 baseline`) and test inventory (`206 top-level + 93 fixture sources; root=148, hev=75`).

---

## 1. Major Optimization Arc Summary (Cut 1b → Cut 13c)

- **Cut 1b–3g**: SKIMG002 `SCOPE` resource limiting & live-flow reconciliation; VPP whole-frame enqueue batching; frame-coalesced expiry & observation clocks; 3-stage wave prefetch & plan-hit fast path (`-50.7%` host owner HW PMU `cycles/pkt`).
- **Cut 4a–5c**: `sizeof(product_flow_entry_t)` shrunk `744 B → 256 B` (`-65.6%`, `dTLB` miss `-98.5%` on 8K flows); lazy demand-paged flow arenas; `policy_recog_rev` decoupling; Root NFQ `OWNER_ALIGN` & verdict batching; ARM64 `-moutline-atomics` + ThinLTO.
- **Cut 6-Pre–7c**: Runtime ISA/kernel capability probing (`show product caps`); 3-mode Root NFQ steering (`lane_local_symmetric` default fixing Android `iptables --queue-balance` 99.9% remote handoff); 4-tier Linux `TUNSETOFFLOAD` cascade; lazy pre-protected TCP socket pool + `TCP_NODELAY`; zero-branch NEON/SSE2 fused checksum-copy; bounded GSO `copy_range=4096` + L2-resident 8 KiB staging + safe `NFQNL_MSG_VERDICT_BATCH`; parallel `wyhash` + runtime-dispatched HW CRC32C (`arm64-crc32` / `sse4.2` / Slicing-by-8); tight 4-class lwIP slab; pure Netfilter Epoch `ct mark` fastpath (`R-NFT` + `R-IPT-CONNMARK`).
- **Cut 8a–10c**: Android Non-Root VPN zero-copy stack (return UDP `recvmmsg` into VPP buffer, ingress UDP `ref_count` borrow + owner-local ingress completion, Direct TCP `readv` zero-copy `PBUF_CUSTOM` + `0041`–`0043` patches, VPP per-thread buffer-pool cache trimming).
- **Cut 11a–13c**: Congestion-gated owner-local TUN TX spillover; per-worker cacheline policy/credit counters; zero-spin Android VPP busy-path wake latch (`0019`); `_Thread_local` TLSDESC replacing `pthread_getspecific` (`0044`); idle arena/BSS/Rust `Overview` boxing (`-43 MiB` combined VPP + `RuntimeService` idle memory); Android `libvnet.so` slimming (`-902 KiB`); clean Clang PGO (`__llvm_profile_reset_counters`); VPP `clib_file_main_t` pool lock + atomic `pending_free_count` (`0009`).

---

## 2. Verified Performance Baseline & Exact Test Conditions

### 2.1 Host Linux x86_64 (AMD Ryzen 5 5600, Linux 6.6, VPP v26.10)
- **Full Host Regression (`tests/run-core-regression.sh --host`, `cd9fdc16`)**: **`274/274 PASS`** (`0 FAIL / 0 BLOCKED / 0 TIMEOUT`, `fixtures_executed=72/72`, 75/75 HEV standalone PASS).
- **Live Root NFQUEUE Heavy Gate (`unshare -Urn`, `cd9fdc16`)**: **PASS** — `bulk_16flow = 12,172.74 Mbps` (quiet-host range `15.7–17.7 Gbps`), `nfq_remote = 0`, `revocation_leaked_bytes = 0`, UDP `5000/5000` & `2211+2789==5000` exact, `0` errors/enobufs/fail_open.
- **Host Cut 7a Ct-Fastpath (`unshare -Urn`, `df3decfd` same datapath)**:
  - `nftables` (`R-NFT`): **`32.42 Gbps`** (`99.48%` bypass, `0` revocation leak, `0` scoped promotions).
  - `iptables` (`R-IPT-CONNMARK`): **`31.64 Gbps`** (`99.47%` bypass, `0` revocation leak, `0` scoped promotions).

### 2.2 Pixel 6a (`28201JEGR0XPAJ`, Tensor G1, Android 16 / Linux `6.1.134`, `1,2,3,4:5`)
- **Non-Root VPN (12-window `max6_vpn_campaign.py --mode quick`, `MTU=10000`, `4` owners + `1` `tun_io`)**:
  - `cd9fdc16` (`PGO=OFF`): `tcp64 = 7,176.34 Mbps`, `seq-tcp64 = 7,133.45 Mbps`, `udp-unpaced = 434.8k rx pps` (`4,173.94 Mbps`), `tcp-new = 3,561.8 cps`, `seq-tcp-new = 3,594.4 cps`, `idle PSS = 85.13 MiB` (`0` corruption).
  - Cut 13c `PGO=USE + ThinLTO` (`7c7a4d96` same datapath): `tcp64 = 7,394.7 Mbps` (`PSS 87.60 MiB`), `seq-tcp64 = 7,517.2 Mbps` (`PSS 87.52 MiB`), `udp-unpaced = 424.5k pps` (`owner 5.08 us/pkt`), `tcp-new = 3,602.7 cps`, `idle VPP PSS = 85.21 MiB` (`idle_cpu_pct = 0.19%`, strict `Loops == Epolls` zero-spin).
- **Root NFQUEUE + Cut 7a Ct-Fastpath (`root-w2-gso1`, `cpus=4,5`, `df3decfd` same datapath)**:
  - `tcp1-bulk`: **`24.87 → 29.47 Gbps`** (`+18.5%`), VPP CPU **`0.309 → 0.0007 s/GiB`** (`-99.8%`), **`99.988%` bypass** (`506k → 68` NFQ pkts).
  - `tcp16-bulk`: **`5.42 → 29.15 Gbps`** (`5.37×`), VPP CPU **`0.602 → 0.0022 s/GiB`** (`-99.6%`), **`99.294%` bypass**.
  - Atomic revocation: immediate 100% NFQ recapture (`235,205` pkts, `0` promotions, `0` corrupt, zero residue).

### 2.3 OnePlus 13 (`9e255120` / `PJZ110`, Snapdragon 8 Elite SM8750 Oryon v2, Android 16 / Linux `6.6.119`, `cd9fdc16`, `PGO=OFF`)
- **Hardware & Runtime Conditions**:
  - CPU topology: `cpu0..5` 6× Oryon Perf (`hwmax 3.53 GHz`, `cap=792`), `cpu6..7` 2× Oryon Prime (`hwmax 4.32 GHz`, `cap=1024`).
  - `show product caps`: `arch=aarch64 android=1 kernel=6.6 page_size=4096 isa=neon,crc32,pmull,aes,sha2,atomics crc32c=arm64-crc32 nfq_steering=lane_local_symmetric` (confirms SM8750 ARMv8.7-A with no SVE/SVE2).
  - **Frequency Constraint During Capture**: Device ran a third-party scheduler keeping `policy0` (`cpu0..5`) at `conservative 748.8 MHz` (`21.2%` of max) and `policy6` (`cpu6..7`) at `conservative 1,017.6 MHz` (`23.5%` of max) throughout the CLI benchmark. All OP13 figures below reflect this **21%–24% low-clock state**.
- **Non-Root VPN (`1,2,3,4:5`, locked `748.8 / 1,017.6 MHz`, `0` corruption)**:
  - `tcp64`: **`6,561.4 Mbps`** (`4.897 s/GiB`, **`p99 = 14.6 ms`**, `PSS 97.56 MiB`, `3.30 GB` ZC = `99.92%`).
  - `seq-tcp64`: **`6,479.5 Mbps`** (`4.849 s/GiB`, `PSS 91.90 MiB`).
  - `tcp1`: **`1,548.9 Mbps`** (`5.823 s/GiB`, `PSS 85.64 MiB`).
  - `tcp-new` / `seq-tcp-new`: **`3,378.3` / `3,439.1 cps`** (`PSS 140.2 / 147.3 MiB`).
  - `udp-12k` / `udp-24k`: `11,995` / `23,872 pps` (`78.3` / **`56.6 s/GiB`**).
  - `udp-unpaced`: `164.9k pps` (`1,583.0 Mbps`, `658.8k` RX ZC pkts, `0` fallbacks).
  - `idle`: **`idle_cpu_pct = 0.00%`**, `PSS = 99.06 MiB`.
- **Root NFQUEUE (`root-w2-gso1`, `cpus=4,5`, locked `748.8 MHz`, `0` enobufs/drops/corrupt, zero residue)**:
  - Bare-kernel Direct (`UID=2000`, `748.8 MHz`): `tcp1 = 15,747.9 Mbps`, `tcp16 = 8,087.6 Mbps`, `tcp-new = 3,690.0 cps`.
  - Root NFQ `w2`: `tcp1 = 13,153.4 Mbps` (`0.59 s/GiB`), **`tcp16 = 14,913.8 Mbps` (`0.38 s/GiB`, `PSS 77.56 MiB`)**, `udp-24k = 23,994 pps` (`0.62 s/GiB`), **`udp-48k = 47,960 pps` (`0.37 s/GiB`, `0.06s` CPU)**, **`remote = 0.0%`** across all 6 scenarios.
  - Root NFQ `w1` (`cpu=4`): `tcp1 = 12,509.3 Mbps` (`0.59 s/GiB`), `udp-24k = 23,992 pps`.
- **Root Cut 7a Ct-Fastpath Verification (High-Bit `0xf0000000`, Bidirectional `UID=10628`, locked `748.8 MHz`)**:
  - `tcp1`: `12,980.2 → 14,423.6 Mbps` (`+11.1%`), VPP CPU **`2.45 → 0.03 s` (`0.5404 → 0.0060 s/GiB`, `-98.9%`)**, NFQ pkts **`153,343 → 89` (`99.94%` bypass)**.
  - `tcp16`: `5,071.9 → 6,986.0 Mbps` (`+37.7%`), VPP CPU **`1.72 → 0.04 s` (`0.9705 → 0.0164 s/GiB`, `-98.3%`)**, NFQ pkts **`86,822 → 535` (`99.38%` bypass)**.
  - Revoked `tcp1`: `146,108` pkts 100% recaptured (`0` promotions, `0` corrupt, zero residue).

---

## 3. Recorded Cross-Vendor Engineering Note: Dynamic Android `ct mark` Priority-Slot Probing

Real-silicon inspection of OnePlus 13 (`PJZ110`, Qualcomm SM8750 + ColorOS Android 16) revealed a vendor `conntrack` bit allocation difference vs stock Pixel AOSP:

- **Observed Vendor `ct mark` Usage on OnePlus 13 (`iptables -t mangle/filter -S`)**:
  - `0x000fffff` (`bits 0..19`): `connmark_mangle_INPUT` / `connmark_mangle_OUTPUT` (`-m connmark --mark 0x0/0xfffff -j CONNMARK --save-mark --nfmask 0xfffff --ctmask 0xfffff`, `netd` netid).
  - `0x03000000` (`bits 24..25`): `st_clear_detect` / `st_penalty_*`.
  - `0x07e00000` (`bits 21..26`) & `0x08000000` (`bit 27`): Sakamoto DNS TCP mark & Orphan TCP mark (`RootNfqueueFirewallController.java`).
  - **`0xf0000000` (`bits 28..31`) & `0x00100000` (`bit 20`)**: **100% free on both Pixel 6a and OnePlus 13**.
- **Deferred Follow-Up Design (for when production Android `ct-fastpath` control plane is enabled)**:
  - At Root hook installation in `RootNfqueueFirewallController`, parse existing non-Sakamoto `mangle` + `filter` `connmark`/`CONNMARK` masks across IPv4/IPv6, union with Sakamoto's reserved `0x0fe00000`, and select the first collision-free slice in priority order:
    1. **Priority Slot 1 (Preferred)**: `0xf0000000` (`bit 31` `ALLOW` + `bits 28..30` rolling epoch `1..7`; already verified end-to-end on OnePlus 13 at `99.94%` bypass).
    2. **Priority Slot 2 (Fallback)**: `0x001fffff` (`bit 20` `ALLOW` + `bits 0..19` epoch `1..1048575`; when high 4 bits are occupied and low 21 bits are clean).
    3. **Fail-Closed Fallback**: automatically disable Android `ct-fastpath` if neither slice is clean (`0` mark collision, full NFQ inspection).
