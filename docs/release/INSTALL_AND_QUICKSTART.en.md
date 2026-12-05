# Sakamoto Firewall `v0.1.0-preview` Installation & Quickstart Guide

> 中文版：[`INSTALL_AND_QUICKSTART.zh-CN.md`](INSTALL_AND_QUICKSTART.zh-CN.md) | Release Notes: [`RELEASE_NOTES_v0.1.0-preview.md`](RELEASE_NOTES_v0.1.0-preview.md) | Diagnostics & Feedback: [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)

Sakamoto Firewall is an on-device personal firewall for Android and Linux built on a single shared `VPP Packet Runtime` (VPP-native C datapath), a persistent privileged `Local Product Backend`, and a decoupled pure-Rust native `NSH` 4-Tab `Product UI`.

---

## 1. Supported Environments

### Android

- **OS & Architecture**: **Android 13+** on `arm64-v8a` recommended (`minSdk=31` / Android 12+, `targetSdk=36`; verified on Pixel 6a running Android 16).
- **Mutually Exclusive `Runtime Profile` Options**:
  - **`vpn` (Unrooted)**: Works without root via Android `VpnService` and the flow-owner-local `VPN Flow Stack` (direct egress without an external proxy).
  - **`root` (NFQUEUE)**: Uses kernel NFQUEUE and `iptables` hooks; requires a **KernelSU** superuser grant.

### Linux (`Linux Host Firewall`)

- **Distributions & Architecture**: `amd64` on **Debian 13 (trixie)** (`libc6 >= 2.39`) and **Ubuntu 26.04 LTS (resolute)** (`libc6 >= 2.43`).
- **System Requirements**: `systemd`, GTK 4.14+ (`libgtk-4-1 >= 4.14`), and `nftables` or `iptables` NFQUEUE support.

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
   - **Never uninstall before upgrading**: uninstalling deletes your local `RuleConfiguration` and SQLite `Activity Store` history and **resets your KernelSU root grant**. If you accidentally uninstall and see `root_authorization_required` in `root` profile, re-enable superuser access for Sakamoto inside the KernelSU manager.
3. **Signing Key Cutover Note**:
   - The preview APK uses the preview/RC signing key. When migrating later to an offline production-signed release APK, Android blocks cross-signature in-place upgrades. Export your `sakamoto-config-v1` JSON backup in **Tab 4 (Settings)** first, then perform a clean install and import it back (see [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)).

### 2.2 Linux DEB Installation, Service Activation & Upgrade

1. **Install the Distribution-Specific `.deb` Package**:
   ```bash
   # Debian 13 (trixie)
   sudo apt install ./sakamoto-firewall_0.1.0+debian13_amd64.deb

   # Ubuntu 26.04 LTS (resolute)
   sudo apt install ./sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb
   ```
2. **Configure Allowed Desktop UID(s) in `/etc/default/sakamoto`**:
   - Check your desktop user's numeric UID with `id -u` (commonly `1000`).
   - Review `/etc/default/sakamoto` and configure `SAKAMOTO_ALLOWED_UIDS`. It defaults to `auto` (root plus local login users with UID `1000..59999`), or you can explicitly restrict it to your desktop UID:
     ```ini
     SAKAMOTO_ALLOWED_UIDS="1000"
     ```
   - The control service publishes a dedicated mode-`0600` Unix domain socket under `/run/sakamoto/` for each authorized UID and verifies peer identity with `SO_PEERCRED`.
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
5. **In-Place Upgrade**:
   - Run `sudo apt install ./sakamoto-firewall_<new-version>_amd64.deb` directly; `/etc/default/sakamoto` and persistent state under `/var/lib/sakamoto` are preserved.

---

## 3. 4-Tab Quickstart

Android and Linux share the same pure-Rust native `NSH` 4-Tab `Product UI`, strictly decoupled from the background protection service (closing or force-killing the UI does not stop active protection).

### Tab 1: Status (`状态开关`)

1. **Select `Runtime Profile` (Android only)**:
   - Choose `vpn` (`VPN 模式 (免 Root)`) or `root` (`Root 模式 (NFQUEUE)`). Linux automatically uses `linux_host` and hides this selector.
2. **Grant Required Permissions (Android only)**:
   - If a fault banner appears on first start, use its action buttons to grant notification permission (required for the independent `:runtime` foreground service) or Android `VpnService` consent. For `root`, confirm superuser access in KernelSU.
3. **Lifecycle Controls & Live Counters**:
   - Use **Start** (`启动防护`), **Pause** (`暂停拦截`), **Resume** (`恢复拦截`), and **Stop** (`停止防护`).
   - Inspect live `Runtime Health`, Unix socket connectivity, session generation, active policy revision, effective rule count, and live `logical_hits` / `actual_drops` counters.

### Tab 2: Rules (`规则管理`)

1. **One-Tap Standard Preset Pack**:
   - Click **Apply Standard Rule Pack** (`应用标准规则包`) to safely merge the built-in `sakamoto-standard-v1` preset without overwriting existing custom rules (VPP authoritative `RuleConfiguration` enforces a cap of `<= 256` `Policy Rule` entries and `256` domain entries).
2. **Custom Rules & `Network Gate`**:
   - Click **Add Rule** (`新增规则`) to create custom `ALLOW` / `DROP` rules matched by application UID, direction, protocol, network context, CIDR, port, and priority; the rule list provides **Edit `#N`** (`编辑 #N`) and **Delete `#N`** (`删除 #N`) actions (there is no per-rule toggle switch in the list). Domain-based rules are managed via **Apply Standard Rule Pack** (`sakamoto-standard-v1`), **Tab 3 (Activity)** Quick Allow/Block actions on DNS items, or **Tab 4 (Settings)** `sakamoto-config-v1` JSON import.
   - Use the **`Network Gate`** card to block an application per `Network Context` (`Wi-Fi`, `Mobile`, `VPN`) via highest-priority DROP rules.
   - Use **Clear All Rules** (`清空全部规则`, protected by a confirmation dialog) to wipe rules and domain lists while keeping DNS settings intact.

### Tab 3: Activity (`活动记录`)

1. **Paginated SQLite History**:
   - Switch between **Connections** (`连接记录 (Connections)`) and **DNS** (`DNS 查询 (DNS)`) backed by the bounded local SQLite `Activity Store`.
2. **Search & One-Tap Quick Rules**:
   - Filter by domain, IP, port, UID, or rule name and page forward/backward.
   - Click **Quick Allow** (`快捷允许 (ALLOW)`) or **Quick Block** (`快捷拦截 (DROP)`) on any observed entry to create a matching rule immediately.

### Tab 4: Settings (`设置`)

1. **DNS Configuration**:
   - Uses the **system default resolver** by default (direct pass-through).
   - Optionally enable the custom `DNS Proxy` toggle and configure an upstream IPv4/IPv6 resolver address and port (default `53`), then click **Save DNS Settings** (`保存 DNS 配置`).
2. **JSON Rule Import / Export (`sakamoto-config-v1`)**:
   - Export the authoritative VPP `RuleConfiguration` as `sakamoto-config-v1` JSON for backup or migration, or paste edited JSON to validate and import (validation errors report the exact `error_index` and reject invalid input).
3. **Control Diagnostics (`health.ping`)**:
   - Run **`health.ping`** (`运行健康检查 (health.ping)`) to verify the local control socket path, backend identity, IPC protocol version, and server PID.

---

## 4. Misblock Recovery & Emergency Teardown

### 4.1 Fast Misblock Recovery

- **Immediate Full Connectivity Recovery**: Open **Tab 1 (Status)** and click **Pause** (`暂停拦截`) or **Stop** (`停止防护`) to let all traffic flow unimpeded.
- **Targeted Unblock**:
  1. Open **Tab 3 (Activity)** and filter for the blocked domain, IP, or application UID;
  2. Click **Quick Allow** (`快捷允许 (ALLOW)`) on the blocked entry; or
  3. Open **Tab 2 (Rules)** to edit or delete the offending custom rule, or turn off the matching `Network Gate` switch.

### 4.2 Emergency Teardown & Clean Removal

If the UI is unresponsive or you need guaranteed zero-residue cleanup:

#### Android

1. **UI Stop or System Force Stop**: Prefer tapping **Stop** (`停止防护`) in Tab 1 (note: the `:runtime` persistent foreground notification displays status only and has no inline stop button). If the UI is unresponsive, open Android **App info → Force stop**.
2. **System VPN Disconnect (`vpn` profile)**: Open Android **Settings → Network & internet → VPN** and disconnect Sakamoto VPN.
3. **ADB Emergency Service Stop**:
   ```bash
   adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService
   ```
   (Inside the repository workspace, use `./dev/adb shell am stopservice com.sakamoto.snort.androidruntime/.RuntimeService`.) Stopping removes `SAKAMOTO_PRODUCT_OUTPUT` / `SAKAMOTO_PRODUCT_INPUT` `iptables` chains in `root` profile and tears down the local `tun` interface in `vpn` profile.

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
     Stops/disables the service, cleans up NFQUEUE hooks, and removes binaries while **preserving** `/etc/default/sakamoto` and `/var/lib/sakamoto` (saved `rules.conf` and SQLite `Activity Store`).
   - **Wipe all local state (`apt purge`)**:
     ```bash
     sudo apt purge sakamoto-firewall
     ```
     Removes the package and **permanently deletes** `/etc/default/sakamoto`, `/etc/ld.so.conf.d/sakamoto.conf`, `/var/lib/sakamoto`, and `/run/sakamoto`.

---

## 5. Privacy & Data Boundary

- **100% On-Device Processing**: All packet inspection, rule compilation, and DNS filtering happen locally inside the `VPP Packet Runtime`.
- **Bounded Local Storage ([`ADR-0004`](../adr/0004-control-sqlite-bounded-observation.md))**: Connection and DNS observations are written exclusively to a local embedded SQLite `Activity Store` managed by the `Local Product Backend`, with bounded retention and automatic space reclamation that never backpressures packets.
- **Zero Cloud Accounts, Zero Telemetry, Zero Background Upload**: No registration, no analytics, and no automatic upload of rules, DNS queries, or traffic logs to any remote server.
- **User-Controlled Export Only**: Exported `sakamoto-config-v1` JSON or manually collected diagnostics leave your device only if you scrub and share them yourself (see [`FEEDBACK_AND_DIAGNOSTICS.md`](FEEDBACK_AND_DIAGNOSTICS.md)).

---

## 6. Known `v0.1.0-preview` Tech Preview Limitations

1. **Advanced DNS UI Not Yet Exposed in Tab 4**: Tab 4 currently exposes switching between the system default resolver and an optional custom IPv4/IPv6 upstream resolver (`IP:port`). Advanced DoT, DoH, and multi-upstream ordered-routing UI editing are not yet exposed in Tab 4, and HTTP/2- or HTTP/3-only DoH endpoints are out of scope for v1.
2. **`Domain-IP Association` Enforcement Deferred**: `Domain-IP Association` (`SAKAMOTO-333`) records are collected as bounded observation facts only and are not yet enforced for automatic blocking.
3. **Android Preview/RC Signing Key**: `sakamoto-firewall_0.1.0-preview_android_arm64-rc.apk` is signed with the preview/RC key until offline production keystore cutover (see [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)).
4. **Linux Service Is Not Started Immediately on Fresh Install**: DEB `postinst` runs `systemctl enable` and `try-restart` (enabled for next boot, but not started immediately during installation), and VPP/NFQUEUE capture stays inactive until you review `/etc/default/sakamoto` (`SAKAMOTO_ALLOWED_UIDS`), start `sakamoto-control.service` (`sudo systemctl start sakamoto-control.service`), and trigger protection in the UI.
5. **Android `vpn` Async UID Attribution Window**: Per [`ADR-0008`](../adr/0008-platform-android-vpn-async-uid.md), asynchronous system UID resolution in `vpn` profile has a brief initial-packet window.
