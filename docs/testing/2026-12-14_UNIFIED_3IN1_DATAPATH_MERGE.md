# Unified 3-in-1 Datapath Baseline (`feat/v3-vpp2610-svi`)

- Date: 2026-12-14
- Branch: `feat/v3-vpp2610-svi` (worktree `build-output/v3-vpp2610-svi-wt`)
- Merged branches (zero feature cuts, full policy/graph/SVI/CT preservation):
  1. **Android Non-Root VPN MAX8–MAX12** (`feat/max8-vpn-extreme` @ `ad4edea4`):
     - `DirectConnect` (`syscall(__NR_connect)` on already `VpnService.protect()+bindSocket()`ed sockets), `TieredRing`, `UDP_SEGMENT` (UDP GSO), HTTP lazy cold-slot split, ACK-driven HEV TCP scheduler (`0028`), direct UDP output (`0029`), multi-MSS `tcp_write` (`0030`), ACK reactor (`0031`), detached FIN deadline wheel (`0032`), reactor ready-hint (`0033`), capacity-aware hybrid owner-local TUN return, 64-slot per-owner admit-hold, 32-slot capture buffer index cache, window-batched primary credits, protocol-split Owner LUT (TCP equal / UDP 3× heterogeneous cap).
  2. **Linux Root NFQUEUE GSO + Multi-Queue** (`feat/nfq-multiqueue-linux` @ `1b472a2f`, ancestor of `feat/max11-a-linux-tun`):
     - `NFQA_CFG_F_GSO` (default ON, VPP buffers kept at `2048 B`, loan-bound demand-paged `mmap` `72 KiB` staging slots), adaptive receive loans (`2 -> 4 -> 8 -> 16`), 1–4 queues/family with owner-aligned `nft jhash`, zero-sudo `unshare -Urn` matrix gate (`tests/benchmark/linux_nfq_matrix_gate.py`).
  3. **Linux TUN `IFF_VNET_HDR` + `IFF_MULTI_QUEUE`** (`feat/max11-a-linux-tun` @ `674de0fe`):
     - `product_linux_tun_vnet.{h,c}` RX GSO logical segmentation (fused `copy_sum16`), post-policy TX same-flow GSO coalescing, 1–4 TUN queues, Linux jumbo lwIP RX window (`59,640 B`) + `6 MSS` TX commit (`0034-direct-push-boundary.patch`, `0035-reopen-receive-window.patch`), zero-sudo `unshare -Urn` IPv4/IPv6 gate (`tests/benchmark/linux_tun_vnet_gate.py`).
- HEV Patch Stack Alignment:
  - 35 sequential zero-fuzz patches in `third_party/hev/patches/series.json` (`0001`–`0035`); Linux TUN `0028`/`0029` renumbered to `0034`/`0035` and `0034` cleanly composed with `0030-direct-multi-mss.patch`.
- Unified TUN Adapter Semantics (`src/product/vpp/product_vpn_tun_adapter.{h,c}`):
  - Multi-queue `tun_lane_t` array + per-owner `results[]` ring (`tun_totals()` aggregation).
  - Single-lane raw TUN (`!tun.mq && framing == RAW_IP`, Android VPN) keeps capacity-aware hybrid `owner_local_return` and 64-slot `admit_hold`.
  - Multi-queue / `LINUX_VNET_HDR` TUN routes return through per-lane TX GSO coalescer and disables raw single-lane `admit_hold` / `owner_local_return`.

## Unified Verification Evidence (Same Merged Tree)

### 1. Host Regression, HEV Standalone & Unit/Contract Suites
- `tests/run-core-regression.sh --host`: **4/4 stages PASS** (`38s`, 23/23 CTests, 11/11 Python contracts, all Rust crates).
- Targeted suites: **6/6 PASS** (`hev_stage_cache_test.py` 35 patches, `product_root_defaults_test.py`, `product_vpn_return_batch_test.py`, `product_vpn_capture_batch_test.py`, `product_packet_batch_test.py`, `vpn_packet_profile_test.py` incl. Java Broker Ordering+Shutdown).
- Standalone CTests: `product_linux_tun_vnet_test.c` PASS, `sakamoto-product-flow-http-test` PASS, `sakamoto-product-vpn-pending-slots-test` PASS, **75/75 HEV standalone Debug CTests** (turbo knobs `262144/8/32`) PASS.

### 2. Unified Host VPP `v26.10` Plugin + Linux 6.6 `unshare -Urn` Real-Kernel Gates (14/14 PASS)
- Build: `tools/product/build-host-artifact.sh` (`98/98` targets, 0 C warnings in `src/product/vpp/`, 32 published files).
- **Linux Root NFQUEUE GSO+MQ** (`build-output/v3-perfmax/unified-3in1-gates/nfq-matrix/comparison.md`, **5/5 PASS**):
  - `gso0-1`: bulk `977.0 Mbps` (`8.96 s/GiB`)
  - `gso1-1`: bulk `11,271.1 Mbps` (`0.77 s/GiB`)
  - `gso1-2`: bulk **`16,219.2 Mbps`** (`95.6%` of DIRECT `16,956.7 Mbps`, `16.6×` vs `gso0-1`), duplex `7,921.8 Mbps`, **`100.00%` local** (`1,434,760/0`)
  - `gso1-4`: mixed UDP `40,330 rps`
  - All arms: `0` ENOBUFS, `0/0` fail-open/bypass, `0/0` ID/hook gaps, `0` leaked bytes on live revocation.
- **Linux TUN `IFF_VNET_HDR` + `IFF_MULTI_QUEUE`** (`build-output/v3-perfmax/unified-3in1-gates/tun-vnet-{v4,v6}`, **9/9 PASS**, `--load-workers 4`):
  - IPv4 `tun-raw-1q`: bulk `4.519` / duplex `4.455 Gbps`
  - IPv4 `tun-vnet-1q`: bulk `8.187` / duplex `10.305 Gbps`
  - IPv4 `tun-mq-vnet-2q`: bulk `8.753` / duplex `11.262 Gbps`
  - IPv4 `tun-mq-vnet-4q`: bulk **`15.151 Gbps`** / duplex **`21.502 Gbps`**
  - IPv6 `tun-mq-vnet-2q`: bulk `8.203` / duplex `10.709 Gbps`
  - All arms: `0` drops, `0` malformed, `0` loan/credit debt, `0` leaked bytes on live revocation, 100% SHA-256.

### 3. Unified Android ARM64 NDK r29 Turbo APK + Pixel 6a (`28201JEGR0XPAJ`, Android 16) Real-Silicon Verification
- Artifact: `build-output/v3-perfmax/apks/sakamoto-runtime-UNIFIED-3in1.apk` (SHA-256 `9f91038bdd720949515548cdcc192d4718f01fdfcab9b2a3d8e9cacbd2a7b181`, `4/4 PT_LOAD 0x4000` 16 KiB aligned, 0 C++/LPI/panic symbols).
- **Pixel 6a VPN `--mode quick` (`1,2,3,4:5`, zero `[D]` debug tags)** (`build-output/v3-perfmax/unified-3in1-pixel/compare-vs-max12/report.md`):
  - `udp-unpaced`: **`385.71 kpps` (`3,702.8 Mbps`, `132%` of DIRECT `292 kpps`, proj `477.8k pps`, `udp_gso fallback=0`)**
  - `udp-24k`: `23,984` (`99.999%` delivery, `vpp_s_gib -14.5%` vs `m12c-all-on`)
  - `seq-tcp-new`: **`3,396.3 CPS`** (`0` timeout, `0` errors, `p99 62.7 ms`)
  - `tcp64`: `4,369.5 Mbps` (`p50 11.7 ms`, `p99 228.1 ms`, `RSS 123.24 / PSS 119.4 MiB`, `0` write_failed/timeouts/errors/corruption)
  - `tcp1`: `2,363.1 Mbps` (A55 `owner2`, `0` drops, `p99 5.2 ms`)
  - `idle`: `PSS 110.98 MiB`, `idle_cpu 0.195%`; `idle-burst last_us 24.9 ms` (`-53.5%` vs `m12c-all-on`).
- **Pixel 6a Real External Internet Smokes + Zero-Residue Audit**:
  - VPN (`gen=4098`, `vpn-flow-stack`): `1.1.1.1:80` -> `HTTP/1.1 301 Moved Permanently (Server: cloudflare)`, `1.1.1.1:443` `rc=0`.
  - Root NFQUEUE GSO (`gen=4099`, `root-nfqueue-tcp-udp-echo-dualstack-q2w2`): `1.1.1.1:80` -> `HTTP/1.1 301 (cloudflare)`, `1.1.1.1:443` `rc=0`; `/proc/net/netfilter/nfnetlink_queue` verified queues `176..179` (`copy_range=65531`, `0` drops, `13/13` returns).
  - Teardown audit: `vpp=none`, `tun0=0`, `mx4=0`, `ipt=0`, `nfq_lines=0`, `rules.conf` SHA-256 `06cb7eb1eb1515ce78f93265bc864b4ef319887848055dd6c2683cebe4b3e9c2` intact.
