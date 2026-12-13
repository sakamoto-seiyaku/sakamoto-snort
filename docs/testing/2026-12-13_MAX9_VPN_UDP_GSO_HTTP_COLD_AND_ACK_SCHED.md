# MAX9 Android VPN Extreme Optimization: `UDP_SEGMENT`, HTTP Lazy Cold, and ACK-Driven HEV TCP Scheduling

- Date: 2026-12-13
- Branch / Worktree: `feat/max8-vpn-extreme` (based on `80724afb`)
- Device: Pixel 6a (`28201JEGR0XPAJ`, Android 16, kernel `6.1.134`, `1,2,3,4:5` 4-owner + 1-TUN-IO topology)
- Combined APK: `sakamoto-runtime-MAX9-combined.apk` (`SHA256: f9a9acd315dbcbc3ef4ef3b7600fd6aa7b67d9ff842c5e76e7e95372862dff11`, 4/4 `PT_LOAD 0x4000`)

## 1. Retained MAX9 Optimizations (Enabled by Default)

1. **`UDP_SEGMENT` (UDP GSO) on Connected Upstream UDP Sockets** (`third_party/hev/product/hev-owner-udp-fast.inc`)
   - Coalesces contiguous same-size connected UDP segments into zero-copy scatter-gather `sendmsg(..., UDP_SEGMENT)` calls while preserving FIFO ordering and sparse single-packet zero-cmsg overhead.
   - Automatic per-socket permanent fallback to `sendmmsg` on `ENOPROTOOPT` / `EINVAL` / `EMSGSIZE`.
   - Runtime control: `SAKAMOTO_PRODUCT_VPN_UDP_SEGMENT` (default `1`), debug override `log.tag.SakamotoNoUdpSegment=D`.
2. **Compact HTTP Prefix Pre-Filter + On-Demand 4 KiB Cold Slot** (`src/product/vpp/product_flow_http.c`, `src/product/vpp/product_http_target.c`)
   - Replaces the `'A'..'Z'` first-byte eager cold-slot acquisition with a compact method-prefix check before acquiring the 4,096 B HTTP parser cold slot, keeping a bounded 16 B prefix fallback for unknown/extension methods.
   - Runtime control: `SAKAMOTO_PRODUCT_HTTP_LAZY_COLD` (default `1`), debug override `log.tag.SakamotoEagerHttpCold=D`.
3. **ACK-Driven HEV TCP Readiness Scheduler** (`third_party/hev/patches/0028-direct-tcp-readiness.patch`, `third_party/hev/product/hev-owner.c`)
   - Replaces blind poll/continuation churn with direct ACK-driven readiness signaling and zero-window suppression.
   - Runtime control: `SAKAMOTO_PRODUCT_VPN_TCP_ACK_SCHED` (default `1`), debug override `log.tag.SakamotoNoAckSched=D`.

## 2. Eliminated Candidate

- **`BrokerConc2` (`VpnSocketBroker` 2-thread concurrency)**: Eliminated after Pixel 6a A/B (`b2-broker2` vs `b2-all-on`). Although 20–100 ms broker waits fell (`299 -> 29`), Java thread contention regressed `tcp-new` (`3,127.0 -> 3,045.8 CPS`), increased timeouts (`12 -> 18`, `seq 15 -> 21`), and slowed `warm-burst p99` (`6.7 -> 9.4 ms`).
- **Owner Weighting (`15:15:15:19` Damped vs `16:16:16:16` Equal)**: Default damped capacity weighting (`15:15:15:19`) is retained because the combined run achieved higher `tcp64` (`5,057.1` vs `4,902.4 Mbps`), higher `udp-unpaced` (`310.97` vs `300.05 kpps`), and lower `tcp-new p99` (`51.1` vs `61.7 ms`). Equal weighting remains selectable for testing via `SAKAMOTO_PRODUCT_OWNER_WEIGHTS` or debug tag `SakamotoEqualWeights`.

## 3. Pixel 6a Measured Results (`1,2,3,4:5`, Quick Suite)

| Metric | MAX7v4-turbo (`a6dfd7cc`) | MAX8 (`DirectConnect+TieredRing`) | MAX9 Combined (`max9-damped`) | MAX9 Equal (`max9-equal`) |
| --- | ---: | ---: | ---: | ---: |
| `tcp64` goodput (Mbps) | 4,190.1 | 4,763.6 | **5,057.1** (proj 5,918.3) | 4,902.4 |
| `seq-tcp64` goodput (Mbps) | 4,007.1 (MAX6v2) | 4,580+ | **4,852.0** | 4,943.6 |
| `tcp64` VPP CPU / GiB (s) | ~5.6 | ~5.0 | **4.698** | 4.711 |
| `tcp64` PSS (MiB) | 126.8 | 119.7 | **119.3** | 119.6 |
| `tcp1` goodput (Mbps) | 2,343.4 | 2,330.1 | 2,407.7 (little core) | **2,950.7** (mid core) |
| `tcp-new` / `seq-tcp-new` (CPS) | 2,468.0 | 3,105.2 / 3,263.6 | **3,068.3 / 3,195.1** | 3,169.1 / 3,148.5 |
| `tcp-new` p99 (ms) | ~109 | 65.2 | **51.1** | 61.7 |
| `tcp-new` VPP PSS (MiB) | 217.5 | 235.0 | **152.3** (`-82.7 MiB`) | 152.8 |
| `udp-unpaced` (kpps / Mbps) | 148.3 / 1,424 | 138.3 / 1,328 | **310.97 / 2,985** (`+125%`) | 300.05 / 2,880 |
| `udp-24k` delivery (pps) | 23,950 | 23,970 | **23,972 (99.88%)** | 23,987 (99.95%) |
| `idle` PSS / CPU% | 110.7 MiB | 110.6 MiB | **110.47 MiB / 0.194%** | 110.78 MiB / 0.193% |
| `idle-burst` p99 first (ms) | 45.9 | 19.5 | **8.9** (0 errors) | 16.1 (0 errors) |

## 4. Verification Summary

- Host regression: `tests/run-core-regression.sh --host` PASS (4/4 stages: Rust workspace, 17/17 CTests, Android shell contracts, 11/11 Python contracts).
- Host C targets: 104/104 compiled cleanly with `-Wall -Wextra -Werror`; `sakamoto-product-flow-http-test` & `sakamoto-product-http-policy-integration-test` PASS.
- HEV standalone Debug CTests (turbo knobs + `UDP_SEGMENT` + ACK sched): **70/70 PASS** (11.26 s).
- Pixel 6a real external internet smoke check under MAX9-combined VPN: `1.1.1.1:80` returned `HTTP/1.1 301 Moved Permanently` (`Server: cloudflare`), `1.1.1.1:443` `RC443=0`.
- Teardown hygiene verified on Pixel 6a: `vpp=none`, `tun0=absent`, no residual `mx4` netns or `sakamoto` iptables rules.
