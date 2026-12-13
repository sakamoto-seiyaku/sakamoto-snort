# MAX8 Android VPN Real-Device Elimination: `DirectConnect` & `TieredRing`

- **Date**: 2026-12-13
- **Device**: Pixel 6a (`28201JEGR0XPAJ`, Android 16, kernel `6.1.134-android14-11`)
- **Topology**: `1,2,3,4:5` (4 VPP owner threads on CPU 1..4 + dedicated TUN I/O on CPU 5)
- **Baseline**: `MAX7v4-turbo` (`a6dfd7cc`, `TCP_SND_BUF=262144`, `COMMIT_MSS=8`, `UDP_BATCH_SIZE=32`)

## 1. Retained Winners (Enabled by Default, Runtime Toggleable)

### 1.1 `DirectConnect` (`SAKAMOTO_PRODUCT_VPN_DIRECT_CONNECT`, default `1`)
- **Mechanism**: Every upstream TCP/UDP socket created by an HEV owner is first authorized by Java `VpnSocketBroker` via `VpnService.protect(fd)` and `Network.bindSocket(fd)` before reaching `connect()`. On Linux/Android, `owner_connect_protected()` in `third_party/hev/product/hev-owner.c` invokes `syscall(__NR_connect, fd, addr, len)` directly on that already-authorized socket, bypassing Bionic `libnetd_client.so`'s two synchronous `/dev/socket/fwmarkd` IPCs (`ON_CONNECT` + `ON_CONNECT_COMPLETE`).
- **Measured Effect on Pixel 6a (`1,2,3,4:5`)**:
  - Upstream `connect()` wall latency: `675.7 µs -> 124.6 µs` (**-81.6%**, **5.42×** faster)
  - VPP CPU per new connection: `~782 µs -> 594.8 µs` (**-24.0%**)
  - `tcp-new` (10s concurrent): `2,461.9 -> 3,161.9 CPS` (**+28.4%**), `p99 109.1 -> 49.8 ms` (**-54.4%**)
  - `seq-tcp-new`: `2,481.9 -> 3,263.6 CPS` (**+31.5%**, reaching **84.2%** of DIRECT `3,875.7 CPS`), `p99 94.4 -> 41.1 ms` (**-56.5%**)
  - `idle-burst p99`: `41.8 -> 19.5 ms` (**-53.3%**)
  - `udp-24k p99`: `23.8 -> 6.9 ms` (**-71.0%**)
  - Real external internet smoke under active VPN: `1.1.1.1:80` returned `HTTP/1.1 301 Moved Permanently` (`Server: cloudflare`), `1.1.1.1:443` succeeded cleanly, zero-residue stop verified.
- **Platform Semantics & Rollback**:
  - Does **not** bypass `VpnService.protect()`, `Network.bindSocket()`, seccomp, or Sakamoto policy/DPI enforcement.
  - Because it skips Bionic `libnetd_client` `ON_CONNECT` / `ON_CONNECT_COMPLETE`, Android `INetdEventListener` (e.g., enterprise MDM `NetworkLogger`) will not receive outer connect notifications for these sockets. Additional platform matrices (Always-on VPN Lockdown, Work Profile, IPv6 link-local `fe80::`, underlay handover) should be validated before commercial MDM deployments.
  - Instant rollback / A-B disable: `SAKAMOTO_PRODUCT_VPN_DIRECT_CONNECT=0` (or `setprop log.tag.SakamotoNoDirectConnect D` on debug APK).

### 1.2 `TieredRing` (`SAKAMOTO_PRODUCT_VPN_TCP_TIERED_RING`, default `1`)
- **Mechanism**: Each owner grants the full `256 KiB` Direct TCP ring to its first 2 active TCP sessions (preserving full single/dual-stream high-BDP throughput) and caps subsequent concurrent sessions at `128 KiB` (allocated once at session creation; never resized live).
- **Measured Effect on Pixel 6a (`1,2,3,4:5`)**:
  - `tcp64` Process PSS: `126.84 -> 119.57 MiB` (**-7.3 MiB**), `ring_peak 17.2 -> 9.6 MiB`
  - `tcp-new` `ring_peak`: `74.5 -> 24.5 MiB` (**-67.1%**)
  - `tcp64` throughput: up to `4,745.9 Mbps` (no single-stream `tcp1` regression)
  - Instant rollback / A-B disable: `SAKAMOTO_PRODUCT_VPN_TCP_TIERED_RING=0` (or `setprop log.tag.SakamotoNoTieredRing D` on debug APK).

## 2. Eliminated MAX8 Experiments (Removed from Tree)

| Candidate | Pixel 6a (`1,2,3,4:5`) Measured Result | Disposition |
|---|---|---|
| `SakamotoWidePrimary` (`primary_credits 48/64 -> 96/128`) | `tcp64 4,613.8 -> 4,509.0 Mbps`, `p99 231.4 -> 454.2 ms`, `pause_pending_full 63 -> 870` | **Eliminated** |
| `SakamotoShardGuard` (capture cap by min owner remaining credit) | `udp-unpaced 150.7 -> 120.0 kpps (-20.4%)`, `tcp64 p50 5.6 -> 13.3 ms` | **Eliminated** |
| `SakamotoSocketReserve` (pre-protected owner socket pool) | `98.2%` hit rate (`9,487h/178m`), yet `tcp-new` regressed both alone (`2,535.9 -> 2,399.9 CPS`) and with `DirectConnect` (`3,161.9 -> 2,958.9 CPS`, `seq 3,263.6 -> 3,028.8 CPS`, `+18.5 MiB` PSS) because async `VpnSocketBroker` already overlaps `protect()+bindSocket()` with inner TCP handshake | **Eliminated** |
