# Sakamoto Firewall `v0.1.0-preview` Installation & Quickstart Guide

> 中文版：[`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) | Release Notes: [`RELEASE_NOTES_v0.1.0-preview.md`](RELEASE_NOTES_v0.1.0-preview.md) | Diagnostics & Feedback: [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)

Sakamoto Firewall is an on-device personal firewall for Android and Linux built on a single shared `VPP Packet Runtime` (VPP `v26.10` native C datapath with zero C++ code and zero `libstdc++`/`libc++` linkage across the datapath and control backend; the Linux GTK4 shell binary itself has zero direct `DT_NEEDED` C++ runtime dependency, with only system GTK4/Mesa GUI libraries pulling transitive `libstdc++`), a persistent privileged `Local Product Backend`, and a decoupled pure-Rust native `NSH` 4-Tab `Product UI`.

---

## 1. Supported Environments

### Android

- **OS & Architecture**: **Android 13+** on `arm64-v8a` recommended (`minSdk=31` / Android 12+, `targetSdk=36`; all 13 native `.so` libraries satisfy 16 KiB page alignment with Release PGO optimization; verified on Pixel 6a running Android 16, OnePlus 13 `9e255120` pending supplemental verification).
- **Mutually Exclusive `Runtime Profile` Options**:
  - **`vpn` (Unrooted)**: Works without root (zero `su` checks or dependencies) via Android `VpnService` and the flow-owner-local `VPN Flow Stack` (direct egress without an external proxy), with zero-restart hot TUN DNS reattach on underlay network changes.
  - **`root` (NFQUEUE)**: Uses kernel NFQUEUE and `iptables` hooks; requires a **KernelSU** superuser grant. Intercepts third-party apps device-wide while symmetrically exempting Sakamoto's own UID and core system UIDs (`0` root, `1000` system, `1051` netd, `1001` radio, `1027` nfc) on both INPUT and OUTPUT to prevent loops, supports `ct-fastpath` acceleration, and supports optional hotspot / tethering `FORWARD` chain protection (disabled by default).

### Linux (`Linux Host Firewall`)

- **Distributions & Architecture**: `amd64` on **Debian 13 (trixie)** (`libc6 >= 2.39`) and **Ubuntu 26.04 LTS (resolute)** (`libc6 >= 2.43`).
- **System Requirements**: `systemd`, GTK 4.14+ (`libgtk-4-1 >= 4.14`), and `nftables` or `iptables` NFQUEUE support.
- **Zero-eBPF App Attribution & System Tray**: Uses Netlink `sock_diag` + `.desktop` / Flatpak / Snap / `systemd` application attribution; the native GTK4 desktop shell provides a system tray icon and hides to the tray by default when the window is closed (without stopping background protection).

---

## 2. Installation & In-Place Upgrade

All packages are distributed via direct download (no app store required). Verify checksums in the download directory before installing:

```bash
sha256sum -c SHA256SUMS
```

### 2.1 Android Installation & In-Place Upgrade

1. **First-Time Install**:
   - Sideload `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` directly via your device's file manager (grant temporary "Install unknown apps" permission when prompted); or
   - Install from a host over USB:
     ```bash
     adb install -r sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk
     ```
     (Inside the repository workspace, use `./dev/adb install -r ...`.)
2. **In-Place Upgrade (Important: Do NOT Uninstall First)**:
   - Upgrade same-key builds in place with `adb install -r` or by opening the newer APK directly.
   - **Never uninstall before upgrading**: uninstalling deletes your local `sakamoto-config-v2` policy store and SQLite `Activity Store` history and **resets your KernelSU root grant**. If you accidentally uninstall and see `root_authorization_required` in `root` profile, re-enable superuser access for Sakamoto inside the KernelSU manager.
3. **Signing Key Cutover Note**:
   - The preview APK uses the preview/RC signing key. When migrating later to an offline production-signed release APK, Android blocks cross-signature in-place upgrades. Export your `sakamoto-config-v2` JSON backup in **Tab 4 (Settings)** first (legacy `sakamoto-config-v1` backups also import losslessly), then perform a clean install and import it back (see [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)).

### 2.2 Linux DEB Installation, Service Activation & Upgrade

1. **Install the Distribution-Specific `.deb` Package**:
   ```bash
   # Debian 13 (trixie)
   sudo apt install ./sakamoto-firewall_0.1.0~preview+debian13_amd64.deb

   # Ubuntu 26.04 LTS (resolute)
   sudo apt install ./sakamoto-firewall_0.1.0~preview+ubuntu2604_amd64.deb
   ```
2. **Review Authorized Desktop UID Allowlist in `/etc/default/sakamoto` (Decision 1B)**:
   - On a fresh install via `sudo apt install` or `pkexec`, `postinst` follows least privilege and populates `root` plus the installing desktop user's UID (e.g., `SAKAMOTO_ALLOWED_UIDS=0,1000`). Pure-root installs without `SUDO_UID`/`PKEXEC_UID` default to `SAKAMOTO_ALLOWED_UIDS=0` (root only).
   - Check a desktop user's numeric UID with `id -u` (commonly `1000`). To authorize additional desktop administrators, explicitly add comma-separated UIDs in `/etc/default/sakamoto`:
     ```ini
     SAKAMOTO_ALLOWED_UIDS="0,1000"
     ```
   - The control service publishes a dedicated mode-`0600` Unix domain socket under `/run/sakamoto/` for each allowlisted UID and verifies peer identity with `SO_PEERCRED`.
3. **Start the Background Service Explicitly**:
   - On a fresh install, DEB `postinst` runs `systemctl enable sakamoto-control.service` (enabling it for future boots) and `systemctl try-restart`, so the service is **not started immediately** during installation; even after the service starts, VPP/NFQUEUE packet interception remains inactive until you click **Start** (`启动防护`) in the UI. Once `/etc/default/sakamoto` is reviewed, start the service immediately with:
     ```bash
     sudo systemctl start sakamoto-control.service
     ```
     (Or run `sudo systemctl enable --now sakamoto-control.service` to ensure both boot enablement and immediate start.)
   - After editing `/etc/default/sakamoto`, apply changes with `sudo systemctl restart sakamoto-control.service`.
4. **Launch the Native Desktop `Product UI`**:
   - Open **Sakamoto Firewall** from your desktop application launcher, or run:
     ```bash
     sakamoto-ui-linux
     ```
   - Closing the main window hides the UI to the system tray by default (use the tray menu to restore the window or quit the UI cleanly without disrupting background protection).
5. **In-Place Upgrade**:
   - Run `sudo apt install ./sakamoto-firewall_<new-version>_amd64.deb` directly; `/etc/default/sakamoto` and persistent state under `/var/lib/sakamoto` (`policy/canonical-policy.json` and SQLite history) are preserved, and any obsolete `/etc/ld.so.conf.d/sakamoto.conf` from earlier previews is removed automatically in favor of private `DT_RUNPATH`.

---

## 3. 4-Tab Quickstart

Android and Linux share the same pure-Rust native `NSH` 4-Tab `Product UI`, strictly decoupled from the background protection service (closing or force-killing the UI does not stop active protection).

### Tab 1: Overview / Status (`状态开关`)

1. **Select `Runtime Profile` (Android only)**:
   - Choose `vpn` (`VPN 模式 (免 Root)`) or `root` (`Root 模式 (NFQUEUE)`). Linux automatically uses `linux_host` and hides this selector.
2. **Grant Required Permissions (Android only)**:
   - If a fault banner appears on first start, use its action buttons to grant notification permission (required for the independent `:runtime` foreground service) or Android `VpnService` consent. For `root`, confirm superuser access in KernelSU.
3. **Lifecycle Controls, Degraded-Protection Alerts & Live Counters**:
   - Use **Start** (`启动防护`), **Pause** (`暂停拦截`), **Resume** (`恢复拦截`), and **Stop** (`停止防护`).
   - Inspect live `Runtime Health`, Unix socket connectivity, session generation, active policy revision, effective rule count, optional `FORWARD` protection hook state, and live `logical_hits` / `actual_drops` / `queue_overflow_count` / `reassembly_fail_closed_drops` counters.
   - Whenever queue overflow, `ct-fastpath` degradation, `FORWARD` hook degradation, or datapath degradation is active (`protection_degraded = true`), a prominent **Protection Degraded** (`防护已降级`) banner appears at the top of Tab 1 (and as a global strip on other tabs) with human-readable causes and quick refresh/diagnostics actions.

### Tab 2: Rules (`规则管理`)

1. **One-Tap Standard Preset Pack & Structured `sakamoto-config-v2` Policy**:
   - Click **Apply Standard Rule Pack** (`应用标准规则包`) to safely merge the built-in `sakamoto-standard-v1` preset without overwriting existing custom rules. The V3 `PolicyAuthority` supports up to `65,536` structured `PolicyRuleV2` entries, `1,024` `Resource Scope` definitions, and `262,144` domain entries compiled into atomic `SKIMG002` images both offline and online.
2. **Cross-Platform Subjects, 43 SVI L7 Protocols & `Resource Scope` Controls**:
   - Browse the local `apps.catalog` directory to target canonical cross-platform `Application Subject` identifiers (`android.app:<pkg>`, `linux.app:<id>`, `linux.svc:<unit>`, `linux.uid:<uid>`, and hotspot client `device.ip:` / `subnet:`).
   - Create custom `ALLOW` / `BLOCK` / `REJECT` rules matching IP CIDRs, ports, domains, **43 SVI L7 application protocols** (core `1001..=1020` such as `dns`, `http`, `tls`, `quic` (alias `http3`), `ssh`, `openvpn`, `wireguard`, `socks5`, `rdp`, `dtls`, and extended `2001..=2023` such as `mqtt`, `http2`, `redis`, `mysql`, `postgresql`, `smb`, `bittorrent`, `websocket`), **`ECH` (`ech-seen`) / `QUIC v2` (`quic-v2-seen`) / `gRPC` (`grpc-seen`) handshake signals**, and **`Resource Scope`** limits (token-bucket `rate_bps`/`burst_bytes`, byte `quota_bytes`, and concurrent `max_conns`).
   - Use the **`Network Gate`** card to block an application per `Network Context` (`Wi-Fi`, `Mobile`, `VPN`) via highest-priority DROP rules.
   - Use **Clear All Rules** (`清空全部规则`, protected by a confirmation dialog) to wipe rules, scopes, and domain lists while keeping DNS settings intact.

### Tab 3: Activity (`活动记录`)

1. **Paginated SQLite History**:
   - Switch between **Connections** (`连接记录 (Connections)`) and **DNS** (`DNS 查询 (DNS)`) backed by the bounded local SQLite `Activity Store`. Connection entries display attributed application subjects, classified SVI L7 protocols, `ECH` / `QUIC v2` / `gRPC` flags, and `Resource Scope` enforcement drop reasons.
2. **Search & One-Tap Quick Rules**:
   - Filter by domain, IP, port, application `subject`, or `l7_protocol` and page forward/backward.
   - Each entry provides quick actions (**Create Rule from Entry** (`以此创建规则`), **Allow** (`允许 (ALLOW)`), **Reject** (`拒绝 (REJECT)`), **Drop** (`丢弃 (DROP)`), and **Shadow** (`观察 (SHADOW)`)) to prefill the rule builder or create a matching rule immediately from observed traffic.

### Tab 4: Settings (`设置`)

1. **Encrypted DNS (DoT / DoH Keep-Alive Reuse) & Optional `Domain-IP Association` Enforcement**:
   - Uses the **system default resolver** by default (direct pass-through).
   - Configure either a simple UDP upstream or multi-endpoint encrypted DNS routing (Plain / **DoT** / **DoH** with persistent TLS Keep-Alive connection reuse, per-domain routing, and bypass exceptions).
   - Toggle optional **`Domain-IP Association`** enforcement (`SAKAMOTO-333`, **disabled by default** so association data remains observation-only until you opt in).
2. **Over-Budget Fail-Closed Toggle (Default ON) & Optional Hotspot / Gateway `FORWARD` Protection**:
   - **Over-Budget Anti-Bypass Strict Blocking (Decision 2B)**: Enabled by default (`over_budget_fail_closed = true`) to drop packets when IP fragment reassembly or TLS ClientHello inspection exceeds budget limits, preventing fragmentation/oversized-handshake bypass. Disabling it in Tab 4 permits over-budget traffic for unusual networks while **never promoting it to `ct-fastpath`**. All policy mutations are CAS-protected; if a revision conflict occurs, click the one-click **Resync** (`重新同步 / Resync`) action to refresh revisions without overwriting unsaved form edits.
   - **Optional Hotspot / Gateway `FORWARD` Protection**: Toggle **`FORWARD` Protection** (**disabled by default** so no `FORWARD` hooks are attached unless explicitly enabled). When enabled on Android Root or Linux Host, `FORWARD` hooks attach dynamically to protect tethered/routed client traffic and cleanly detach on disable or stop.
3. **JSON Rule Import / Export (`sakamoto-config-v2`, Legacy `sakamoto-config-v1` Compatible)**:
   - Export the canonical `sakamoto-config-v2` (`schema = 4`) document for backup or cross-platform transfer, or paste edited `sakamoto-config-v2` / legacy `sakamoto-config-v1` JSON to validate and import (compile-before-commit validation rejects invalid input without mutating disk state; rules targeting another OS are preserved as `foreign_platform_inactive`).
4. **Control Diagnostics (`health.ping`)**:
   - Run **`health.ping`** (`运行健康检查 (health.ping)`) to verify the local control socket path, backend identity, IPC protocol version, and server PID.

---

## 4. Misblock Recovery & Emergency Teardown

### 4.1 Fast Misblock Recovery

- **Immediate Full Connectivity Recovery**: Open **Tab 1 (Status)** and click **Pause** (`暂停拦截`) or **Stop** (`停止防护`) to let all traffic flow unimpeded.
- **Targeted Unblock**:
  1. Open **Tab 3 (Activity)** and filter for the blocked domain, IP, application subject, or L7 protocol;
  2. Click **Allow** (`允许 (ALLOW)`) on the blocked entry (or click **Create Rule from Entry** (`以此创建规则`) to fine-tune the rule before saving); or
  3. Open **Tab 2 (Rules)** to edit or delete the offending custom rule, adjust its `Resource Scope`, or turn off the matching `Network Gate` switch.

### 4.2 Emergency Teardown & Clean Removal

If the UI is unresponsive or you need guaranteed zero-residue cleanup:

#### Android

1. **UI Stop or System Force Stop**: Prefer tapping **Stop** (`停止防护`) in Tab 1 (note: the `:runtime` persistent foreground notification displays status only and has no inline stop button). If the UI is unresponsive, open Android **App info → Force stop**.
2. **System VPN Disconnect (`vpn` profile)**: Open Android **Settings → Network & internet → VPN** and disconnect Sakamoto VPN.
3. **ADB Emergency Service Stop**:
   ```bash
   adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService
   ```
   (Inside the repository workspace, use `./dev/adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService`.) Stopping removes `SAKAMOTO_PRODUCT_OUTPUT` / `SAKAMOTO_PRODUCT_INPUT` (and `FORWARD` when enabled) `iptables` chains in `root` profile and tears down the local `tun` interface in `vpn` profile.

#### Linux

1. **Stop the systemd Service** (`ExecStopPost` automatically invokes idempotent cleanup):
   ```bash
   sudo systemctl stop sakamoto-control.service
   ```
2. **Manual Idempotent Zero-Residue Cleanup** (clears any leftover NFQUEUE hooks and runtime sockets):
   ```bash
   sudo /usr/libexec/sakamoto/sakamoto-vpp-stop --cleanup-only
   ```
3. **Uninstall Behavior (`apt remove` vs `apt purge`)**:
   - **Keep configuration & history (`apt remove`)**:
     ```bash
     sudo apt remove sakamoto-firewall
     ```
     Stops/disables the service, cleans up NFQUEUE hooks, and removes binaries while **preserving** `/etc/default/sakamoto` and `/var/lib/sakamoto` (saved `policy/canonical-policy.json` and SQLite `Activity Store`).
   - **Wipe all local state (`apt purge`)**:
     ```bash
     sudo apt purge sakamoto-firewall
     ```
     Removes the package and **permanently deletes** `/etc/default/sakamoto`, `/var/lib/sakamoto`, and `/run/sakamoto`.

---

## 5. Privacy & Data Boundary

- **100% On-Device Processing**: All packet inspection, 43-protocol SVI L7 classification, rule compilation, and encrypted DNS filtering happen locally inside the `VPP Packet Runtime`.
- **Bounded Local Storage ([`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md))**: Connection and DNS observations are written exclusively to a local embedded SQLite `Activity Store` managed by the `Local Product Backend`, with bounded retention and automatic space reclamation that never backpressures packets.
- **Zero Cloud Accounts, Zero Telemetry, Zero Background Upload**: No registration, no analytics, and no automatic upload of rules, DNS queries, or traffic logs to any remote server.
- **User-Controlled Export Only**: Exported `sakamoto-config-v2` JSON (or legacy `sakamoto-config-v1` backups) and manually collected diagnostics leave your device only if you scrub and share them yourself (see [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)).

---

## 6. Known `v0.1.0-preview` Tech Preview Boundaries

1. **DoH Transport Scope**: Built-in encrypted DNS supports Plain UDP, DoT (TLS Keep-Alive), and HTTP/1.1 Keep-Alive DoH; HTTP/2- or HTTP/3-only DoH endpoints are out of scope for this preview release.
2. **Conservative Opt-In Defaults (`Domain-IP Association` & `FORWARD`)**: Both `Domain-IP Association` (`SAKAMOTO-333`) enforcement and hotspot / gateway `FORWARD` chain protection default to disabled until explicitly enabled in Tab 4 (Settings).
3. **Android Preview/RC Signing Key**: `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` is signed with the preview/RC key until offline production keystore cutover (see [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)).
4. **Linux Service Is Not Started Immediately on Fresh Install**: DEB `postinst` runs `systemctl enable` and `try-restart` (enabled for next boot, but not started immediately during installation), and VPP/NFQUEUE capture stays inactive until you review `/etc/default/sakamoto` (`SAKAMOTO_ALLOWED_UIDS`), start `sakamoto-control.service` (`sudo systemctl start sakamoto-control.service`), and trigger protection in the UI.
5. **Android `vpn` Async UID Attribution Window**: Per [`ADR-0008`](../adr/0008-platform-android-vpn-async-uid.md), asynchronous system UID resolution in `vpn` profile has a brief initial-packet window.
