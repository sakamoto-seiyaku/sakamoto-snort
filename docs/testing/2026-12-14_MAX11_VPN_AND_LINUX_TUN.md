# MAX11 Real-Silicon & Linux 6.6 Validation: Android VPN Extreme + Linux TUN VNET/MQ

Date: 2026-12-14
Branches / Worktrees:
- Route A (Linux TUN): `feat/max11-a-linux-tun` @ `674de0fe` (`build-output/wt-max11-a-linux-tun`)
- Route B (Android non-Root VPN): `feat/max8-vpn-extreme` (`build-output/wt-max8-vpn`, on top of MAX10v2 `71b6bd81`)

---

## 1. Route A — Linux TUN (`IFF_VNET_HDR + IFF_MULTI_QUEUE`) (`674de0fe`)

### Changes Verified
1. **Linux jumbo lwIP RX window (`59,640 B`, 2-MSS ACK threshold + `0029-reopen-receive-window.patch`)**: unlocks kernel RX TCP GSO coalescing on Linux TUN while preserving Android/small-MTU defaults (`32,768 B` / `4 MSS`).
2. **Linux TX commit boundary `6 MSS` (`59,690 B <= 65,536 B`) & fused VNET RX copy+checksum (`product_linux_tun_vnet.c`)**.
3. **Same-loop credit accounting fix (`product_vpn_tun_adapter.c`)**: prevents `product_vpn_tun_tail_node` (VPP INPUT node) from double-spending `handoff_credits[0]` before `product-packet-admit` (VPP INTERNAL node) executes in the same VPP main loop (`tun-vnet-1q` `runtime_drops: 239 -> 0`).
4. **Multi-threaded `--load-workers` in `linux_nfq_load.c` and `linux_tun_vnet_gate.py`**.

### Linux 6.6 `unshare -Urn` Real VPP `v26.10` Results (13/13 PASS, 0 drops, 0 leaks, 100% SHA-256)

| Gate | Arm | MAX10 (`42a75cfb`) | MAX11 (`674de0fe`) | Gain |
| --- | --- | ---: | ---: | ---: |
| `--load-workers 1` (IPv4) | `tun-mq-vnet-4q` bulk | `2.494 Gbps` | **`16.754 Gbps`** | **`6.72x`** |
| `--load-workers 1` (IPv4) | `tun-mq-vnet-4q` duplex | `5.616 Gbps` | **`15.045 Gbps`** | **`2.68x`** |
| `--load-workers 1` (IPv4) | `tun-mq-vnet-2q` duplex | `3.933 Gbps` | **`14.203 Gbps`** | **`3.61x`** |
| `--load-workers 1` (IPv4) | `tun-vnet-1q` bulk / duplex | — | **`9.257 / 12.462 Gbps`** | `0 drops` |
| `--load-workers 4` (IPv4) | `tun-mq-vnet-4q` bulk / duplex | — | **`13.782 / 17.084 Gbps`** (peak `20.173`) | `0 drops` |
| `--load-workers 4` (IPv6) | `tun-mq-vnet-2q` bulk / duplex | — | **`6.463 / 9.240 Gbps`** | `0 drops` |

---

## 2. Route B — Android Non-Root VPN (`feat/max8-vpn-extreme`)

### Changes Verified (All 6 Kept by Real-Silicon Ablation)
- **B1 (`third_party/hev/`)**:
  - `0030-direct-multi-mss.patch`: contiguous multi-MSS `tcp_write` (`SAKAMOTO_PRODUCT_HEV_MULTI_MSS_WRITE=1`, debug `SakamotoSingleMssWrite`).
  - `0031-ack-reactor.patch`: ACK-driven single-runnable reactor (`SAKAMOTO_PRODUCT_HEV_ACK_REACTOR=1`, debug `SakamotoLegacyReactor`), cutting active-flow empty `epoll_wait` polls by `98.0%` (`48,337 -> 986` on Pixel 6a `tcp1`).
  - `0032-detached-fin-timers.patch`: owner-local deadline wheel moving dormant standalone `LAST_ACK` FINs off the active lwIP timer scan while preserving retransmission and strict 2MSL.
- **B2 (`src/product/vpp/`)**:
  - `#1A` Window-batched primary credit reservation & consumer batch return (`SAKAMOTO_PRODUCT_VPN_WINDOW_CREDIT=1`, debug `SakamotoPerPktCredit`, `48 -> 1` CAS per full window).
  - `#1B` Bounded 32-slot IO-worker capture buffer index cache (`SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE=1`, debug `SakamotoNoCaptureBufCache`), reducing wasted capture buffer allocations from `30k–186k` to **`0` (100% eliminated)**.
  - `#3A` Protocol-split 64-slot Owner LUT (`SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT=1`, debug `SakamotoUnifiedLut`): auto-generates balanced TCP (`16:16:16:16`) and capacity-weighted UDP (`13:13:13:25`) on heterogeneous Pixel 6a (`160,160,160,498`).

### Pixel 6a (`28201JEGR0XPAJ`, Android 16, `1,2,3,4:5`, `port_base=25200`) Real-Silicon Ablation

| Arm | `tcp64` | `seq-tcp64` | `seq-tcp-new` (`p99` / `to`) | `udp-unpaced` (`p50`/`p99`) | `idle-burst p99` |
| --- | ---: | ---: | ---: | ---: | ---: |
| `MAX10v2-def` (`71b6bd81`) | 4,931.7 Mbps | 4,857.3 Mbps | 3,260.3 CPS (`86.0ms` / `14`) | 277.99 kpps (`8.1/19.1ms`) | 27.2 ms |
| **`m11-all-25200` (ALL ON)** | **4,754.0 Mbps** | **4,895.9 Mbps** | **3,388.9 CPS (`57.3ms` / `1`)** | **319.62 kpps (`0.9/23.5ms`)** | **27.4 ms** |
| `m11-all-26000` (first run) | **4,951.8 Mbps** | 4,645.0 Mbps | **3,410.0 CPS (`60.8ms` / `2`)** | 317.90 kpps | — |
| `m11-no-split` (disable `#3A`) | 4,591.5 Mbps | 4,624.7 Mbps | 3,100.8 CPS (`100.8ms` / `3`) | 311.83 kpps (`0.8/16.1ms`) | 33.2 ms |
| `m11-no-b1` (disable B1) | 4,401.8 Mbps | 5,009.8 Mbps | 3,257.4 CPS (`82.1ms` / `5`) | 309.52 kpps (`1.0/9.7ms`) | 32.1 ms |
| `m11-no-b2-batch` (disable `#1A+#1B`) | 4,645.6 Mbps | 4,890.7 Mbps | 3,197.8 CPS (`97.9ms` / `7`) | 320.38 kpps (`1.7/38.7ms`) | 26.6 ms |
| `m11-no-buf-cache` (disable `#1B`) | 4,514.2 Mbps | 4,962.0 Mbps | 3,135.6 CPS (`96.6ms` / `9`) | 319.22 kpps (`1.0/36.0ms`) | 47.1 ms |

### Real-Device & Host Gates
- Real-internet Pixel 6a VPN smoke (`1.1.1.1:443` TCP OK) + clean zero-residue teardown (`vpp=none`, `tun0` absent, `iptables=0`, `rules.conf` SHA256 `06cb7eb1eb1515ce78f93265bc864b4ef319887848055dd6c2683cebe4b3e9c2`).
- `tests/run-core-regression.sh --host`: 4/4 stages PASS.
- Standalone HEV Debug CTests (turbo knobs): 75/75 PASS.
- Host VPP batch, capture/return, root defaults, and topology unit tests: PASS.
