# S339 V1 Cross-Platform Joint Acceptance (Linux & Android)

- **Date**: 2026-12-05
- **Ticket**: `SAKAMOTO-339` (joint v1 release-candidate qualification across Android and Linux)
- **Verdict**: `PASS_WITH_EXPLICIT_LIMITS` (v1 preview/RC release gate satisfied within the documented platform, signing, and environment boundaries below)
- **Binary & Qualification Source Commit**: `6a901f7205ee143b9efbaee67523a0b9a3a86d98` (rebased onto `a5f4c2bd282f4fc4da9c81690ffbffc4dba6613e` after `SAKAMOTO-340` release-bundle doc/tool merge; zero C/Rust/Android binary changes between `6a901f72` and `a5f4c2bd`)
- **Independent Fail-Closed Verifier**: [`tests/evidence/s339_v1_joint_acceptance.py`](../../tests/evidence/s339_v1_joint_acceptance.py)
- **Related Release & Gate Records**:
  - Android release gate & signing record: [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)
  - Preview release bundle notes: [`RELEASE_NOTES_v0.1.0-preview.md`](../release/RELEASE_NOTES_v0.1.0-preview.md)
  - Earlier foundation baseline: [`2026-09-13_FOUNDATION_JOINT_ACCEPTANCE.md`](2026-09-13_FOUNDATION_JOINT_ACCEPTANCE.md)

> Local paths under `build-output/` are retained local evidence identifiers on the qualification workstation, not tracked repository files. Every verdict below was independently cross-checked by [`s339_v1_joint_acceptance.py`](../../tests/evidence/s339_v1_joint_acceptance.py) against local artifacts, SHA-256 digests, logs, and structured JSON witnesses.

---

## 1. Qualified Artifact Witness Matrix

| Artifact | Target / Role | SHA-256 | Evidence Origin |
| --- | --- | --- | --- |
| `product_core_plugin.so` | Host `VPP Packet Runtime` plugin (`product.abi.version=7`, `product.api.identity=product_core.api/1.0.0@2aca3025`, `product.host.evidence=OFF`) | `520258cd6d20d5e45ec58f291eac79d90bb121cc39af875ad41abb4b64bcd250` | `build-output/s339-joint-acceptance/product-vpp-host/lib/vpp_plugins/product_core_plugin.so` |
| `sakamoto-product-core-host` | Rust `Local Product Backend` (`rust.core.profile=release`) | `ed76550c678198835c5fa051415aef65882b174ea5a9ed1421c073ea42453aca` | `product-vpp-artifact.properties` (`rust.core.sha256`) & DEB payload |
| `sakamoto-firewall_0.1.0+debian13_amd64.deb` | Debian 13 (trixie) `amd64` `Linux Host Firewall` + GTK4 `NSH` `Product UI` | `9271d09355a5c65cfd794b6cbda5dc5fc9f425fa7ce6956bb98ce34b87515ba1` | `build-output/s339-joint-acceptance/deb/` |
| `sakamoto-firewall_0.1.0+ubuntu2604_amd64.deb` | Ubuntu 26.04 LTS (resolute) `amd64` `Linux Host Firewall` + GTK4 `NSH` `Product UI` | `447b042e54477b025336e809da6021f266ce4fe4ce8071862b68e21a7443ee2e` | `build-output/s339-joint-acceptance/deb/` |
| `sakamoto-runtime-release-candidate.apk` | Android `arm64-v8a` preview/RC APK (`versionCode=1796481790`, APK Signature Scheme v3) | `1043fc7c68a8f29e7d7a6989b415ea9fefae7e4c48c7d8bb483750a15aa51c2b` | `build-output/s59-android-release/rc/` |
| `sakamoto-runtime-release.apk` | Android `arm64-v8a` ephemeral-key release-signing gate APK (`versionCode=1796481802`, v3) | `cd50579b2251059afab677fdec3db34f7884c4383fd8fe529393fb8fb42c6778` | `build-output/s59-android-release/final-release/` |
| `libproduct_core_plugin.so` (unstripped) | Offline native crash symbolication baseline (verified zero test fault markers) | `80482325178345a460fb1ed1dcb483e0a5932268a8789828234768bd148a8f02` | `build-output/s59-android-release/release-symbols/` |
| `android-exported-rules.json` | Real Pixel 6a Tab 4 exported `sakamoto-config-v1` JSON (verbatim from `root-tab4-export.xml`) | `b080242eb638acb27482fde0ac3ecae4f7f3cddb9b4da4603d71546caa536e10` | `build-output/s339-joint-acceptance/android-exported-rules.json` |

Previous Linux DEB baseline used for real in-place upgrade testing (`0f0e89fb`, `build-output/s334-linux-deb/`):
- Debian 13 baseline DEB: `f50ac4975749250cc7e12bb0e0bc655e00838d4b17f7e14c5f492cfd40a38f26` (plugin `d82dda9c70ea534650fe0fe81b33f2f82f60f64041b09c35c58f7c4107e21781`, host core `0ffd906ac3f69338cb44f899d6abd074de79a68efdcb66ed50d8c2dc1326a68e`)
- Ubuntu 26.04 baseline DEB: `135565e45862aae1f1d3492bf3c477118504ca2e7ffafd564b9363703b312ad4` (same baseline plugin and host core)

---

## 2. Linux Host Firewall & DEB Packaging Matrix

Both refreshed `6a901f72` `.deb` packages were built and verified inside clean official `debian:trixie` and `ubuntu:26.04` containers via [`packaging/deb/docker-build-and-verify.sh`](../../packaging/deb/docker-build-and-verify.sh) (`build-output/s339-joint-acceptance/deb/logs/verify-{debian13,ubuntu2604}.log`):

| Clean-Container Check | Debian 13 (trixie) | Ubuntu 26.04.1 LTS |
| --- | --- | --- |
| `apt-get install` `.deb` & desktop entry validation | PASS | PASS |
| `ldd` zero missing shared libraries across all binaries & VPP plugin | PASS | PASS |
| `systemd-analyze verify sakamoto-control.service` | PASS | PASS |
| Root socket & per-UID non-root `0600` socket (`SO_PEERCRED`) permissions | PASS (`uid=1000`) | PASS (`uid=1001`) |
| Non-root UDS `runtime.start`, `rules.import`, `observations.activity_page` | PASS | PASS |
| Non-root `/usr/bin/sakamoto-ui-linux` (`NSH` GTK4 `Product UI`) under `xvfb-run` | PASS | PASS |
| Background firewall survival after UI exit ([ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md)) | PASS | PASS |
| NFQUEUE hook teardown (`sakamoto-nfqueue-hooks verify-clean`) zero residue | PASS | PASS |
| `SIGTERM` clean stop, upgrade preservation, `dpkg -r` & `dpkg --purge` cleanup | PASS | PASS |

### Joint Check A — Populated `Activity Store` & Custom `Policy Rule` In-Place DEB Upgrade (`0f0e89fb → 6a901f72`)

Executed in clean `debian:trixie` and `ubuntu:26.04` containers with an isolated `veth` peer namespace (`10.253.99.1/30 ↔ 10.253.99.2/30`, UDP/TCP echo + UDP:53 DNS responder) so real NFQUEUE packets flowed through the `VPP Packet Runtime` and populated SQLite before `dpkg -i` upgrade (`build-output/s339-joint-acceptance/joint-checks.json`):

| Verification Point | Debian 13 (`uid=1000`) | Ubuntu 26.04.1 LTS (`uid=1001`) |
| --- | --- | --- |
| Pre-upgrade install (`0f0e89fb`) & real traffic (3 UDP allow, 2 TCP allow w/ port reuse, 1 DNS allow, 3 custom-rule UDP blocks) | `0` deny leaks (`logical_hits=3`, `actual_drops=3`) | `0` deny leaks (`logical_hits=3`, `actual_drops=3`) |
| `overall.sqlite3` size & SHA-256 preserved byte-for-byte across `dpkg -i` | `77,824 B` (`5b38f9d5...`), identical | `73,728 B` (`efa4bb14...`), identical |
| `rules.conf` SHA-256 & `/etc/default/sakamoto` sentinel preserved across `dpkg -i` | `31d0ecbf...`, identical; conffile preserved | `ff3684dd...`, identical; conffile preserved |
| Binary upgrade confirmed (`product_core_plugin.so` & `sakamoto-product-core-host`) | `d82dda9c... → 520258cd...`; `0ffd906a... → ed76550c...` | `d82dda9c... → 520258cd...`; `0ffd906a... → ed76550c...` |
| Post-upgrade `saved_store` `observations.activity_page` (`connections` & `dns`) | `connections=1`, `dns=2`, items identical | `connections=1`, `dns=2`, items identical |
| Post-upgrade persistent overview & custom rule attribution (`S339 Upgrade Custom UDP Block`) | `accepted=17, packets=30, blocked_packets=3`, attribution preserved | `accepted=17, packets=30, blocked_packets=3`, attribution preserved |
| Preserved `RuleConfiguration` (`sakamoto-standard-v1` + custom rule + 2 domain lists) | 3 rules, 2 lists (`sakamoto-ads-v1`, `sakamoto-trackers-v1`) | 3 rules, 2 lists (`sakamoto-ads-v1`, `sakamoto-trackers-v1`) |
| Post-upgrade `/usr/bin/sakamoto-ui-linux` (`xvfb-run`), live enforcement & NFQUEUE cleanup | UI clean, `0` deny leaks, `verify-clean` PASS | UI clean, `0` deny leaks, `verify-clean` PASS |

---

## 3. Joint Check B — Cross-Platform Android → Linux `sakamoto-config-v1` Portability

To verify cross-platform `RuleConfiguration` interoperability ([ADR-0003](../adr/0003-control-unified-rule-priority-and-ownership.md)), the real JSON payload exported from Android Tab 4 on Pixel 6a (`build-output/s59-android-release/pixel6a-acceptance/root-tab4-export.xml`, verified verbatim as `android-exported-rules.json`, SHA-256 `b080242e...`) was imported via non-root UDS `rules.import` into the upgraded `6a901f72` Linux `Local Product Backend` on both target distributions:

- **Android Export Contents**: `format=sakamoto-config-v1`, 4 `Policy Rule` entries (`""`, `"标准拦截：常见广告域名"`, `"标准拦截：遥测与追踪域名"`, `"S59Block18082"`), 2 domain lists (`sakamoto-ads-v1` with 10 entries, `sakamoto-trackers-v1` with 10 entries; 20 entries total).
- **Debian 13 & Ubuntu 26.04 Results** (identical on both distros):
  - `rules.import` compiled and activated cleanly (`active_revision=3`, `saved_revision=3`, `policy_effective_rules=3`, zero `save_error`/`compile_error`).
  - `rules.export` roundtrip returned all 4 `Policy Rule` definitions losslessly and both domain lists byte-identically (`roundtrip_rules_lossless=true`, `roundtrip_lists_identical=true`).
  - Adding a Linux-side custom `Policy Rule` on top of the imported Android configuration succeeded (`augmented_linux_rules_count=5`, `augmented_active_revision=4`).

---

## 4. Android Dual-Profile Qualification & Live Pixel 6a Read-Only Attestation

Android v1 qualification reuses the retained S59 Pixel 6a (`28201JEGR0XPAJ`, Android 16) release-gate evidence (`build-output/s59-android-release/`, documented in [`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)) and pairs it with a live S339 read-only ADB attestation confirming the physical device still matches the clean post-acceptance state:

- **Release Build Hygiene & Signatures**:
  - `rc/apksigner-verify.txt` and `final-release/apksigner-verify.txt` both report `Verifies` under APK Signature Scheme v3.
  - `release-symbols/libproduct_core_plugin.so` (`80482325...`) passes binary scan with zero test fault-hook or debug-activity markers.
  - On-device negative security checks (`neg-debug-activity.txt`, `neg-run-as.txt`) confirm `DebugControlActivity` does not exist and `run-as` is rejected (`package not debuggable`).
- **Pixel 6a Dual `Runtime Profile` Acceptance (`acceptance-result.json`)**:
  - In-place upgrade preserved `overall.sqlite3`, `overall.json`, `rules.conf` byte-for-byte (`hashes_identical=true`) and retained KernelSU (`u:r:ksu:s0`, `app_uid=12632`).
  - **`root` `Runtime Profile` (`generation=3234`)**: 27 active `iptables` chains → `0` residual chains after stop; HTTP allow (`1`), HTTP domain/port block (`0` leaks), DNS allow (`rcode=0`, `1`), DNS block (`rcode=5`, `0` leaks), SQLite `denied_domain_conns_flipped=0` (live & post-stop), ADR-0002 UI kill survival (`ui_pid 16484 → 18595` while `runtime_pid=16510` & `vpp_pid=16890` unchanged, `enforced_while_ui_dead=true`).
  - **`vpn` `Runtime Profile` (`generation=3235`)**: `tun0` active → `[]` residual TUN interfaces and `0` iptables chains after stop; `rules_preserved_on_switch=true`; HTTP/DNS allow & block (`0` leaks, `rcode=5`); SQLite `denied_domain_conns_flipped=0` (live & post-stop).
  - **Cumulative Leak & Restoration Audit**: `http_allow_unexpected=0`, `http_block_total=0`, `dns_blocked_leaks=0`; `files_restored_byte_for_byte=true`, `final_state=stopped`, `final_may_be_active=false`.
- **Core Regression (`core-regression/device.p88zswab/device-result.json`)**: `root` (`gen=3232`) and `vpn` (`gen=3233`) both `PASS` with all 6 verification booleans `true` and `original_bytes_unchanged=true`.
- **S339 Live Read-Only Pixel 6a ADB Attestation (`joint-checks.json`)**:
  - `./dev/adb -s 28201JEGR0XPAJ` verified `adb_state=device`, installed APK SHA-256 `1043fc7c...` matching retained RC APK, `runtime-state/snapshot.properties` (`state=stopped`, `mayBeActive=false`, `generation=3235`, `pid=-1`), `0` residual `sakamoto_product` iptables chains, `[]` residual `tun` interfaces, KernelSU `u:r:ksu:s0`, and exact SHA-256 match on all three restored data files (`overall.sqlite3` `563858ea...`, `overall.json` `75a715a4...`, `rules.conf` `06cb7eb1...`).

### S59 Full-Release Contract → V1 Preview Gate Correspondence

| S59 Contract Gate ([`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md) §2) | V1 Preview Qualification Evidence & Status | Remaining Release Boundary |
| --- | --- | --- |
| **Gate #1 — Fail-closed external signing entry** (`build-final-release-apk.sh`) | **PASS (pipeline verified)**: missing/invalid keystore/alias/pass inputs exit non-zero (`tests/android/s59-v1-release-gate-contract-test.sh`); ephemeral-key `final-release` APK (`cd50579b...`) produced and ephemeral key destroyed. | Preview APK (`1043fc7c...`) uses RC key until offline production keystore cutover. |
| **Gate #2 — Zero-backdoor static release hygiene** (`check_release_hygiene.py`) | **PASS**: `0/24` Release DEX markers, `0/30` VPP markers, `0` Rust test markers vs Debug baseline; unstripped `libproduct_core_plugin.so` (`80482325...`) scanned clean in S339 verifier; Host release artifact verified `product.host.evidence=OFF`, `rust.core.profile=release`. | None for v1 preview. |
| **Gate #3 — VPP release profile contract** (`s196-android-vpp-release-profile-contract-test.sh`) | **PASS**: `android-api31-arm64` release profile disables server multiarch & IPsec and enables Android idle profile; Host VPP plugin (`520258cd...`) verified `product.abi.version=7`, `product_core.api/1.0.0@2aca3025`. | Formal throughput/CPU/power release gates remain separate. |
| **Gate #4 — APK signature integrity** (`apksigner verify`) | **PASS**: both `rc` (`1043fc7c...`) and `final-release` (`cd50579b...`) report `Verifies` under APK Signature Scheme v3 (`apksigner-verify.txt`), re-checked by S339 verifier. | Production keystore signature verified at offline cutover. |
| **Gate #5 — Dual `Runtime Profile` Pixel 6a acceptance & zero-residue restoration** (`s59-v1-release-acceptance.py`) | **PASS**: in-place `install -r` preserved SQLite/rules/KernelSU; `DebugControlActivity` & `run-as` rejected; `root` (`gen=3234`) & `vpn` (`gen=3235`) passed HTTP/DNS allow/block with `0` leaks, ADR-0002 UI kill survival, `0` residual chains/TUN, byte-for-byte restoration + S339 live read-only ADB attestation & cross-platform Linux DEB Joint Checks A/B. | Single physical device (Pixel 6a Android 16); broader OEM matrix & cellular handover separate. |

---

## 5. Independent Re-Verification

Re-run the fail-closed verifier (1 positive + 13 negative mutation self-tests, plus full verification of retained artifacts) without touching the device:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B tests/evidence/s339_v1_joint_acceptance.py \
  --self-test \
  --s339-dir build-output/s339-joint-acceptance \
  --s59-dir build-output/s59-android-release \
  --s334-dir build-output/s334-linux-deb \
  --output build-output/s339-joint-acceptance/verification-result.json
```

Verified output: `status=PASS`, `1 positive + 13 fail-closed negative cases` passed (including symlinked text witness, tampered host binary, and integer-`0` boolean coercion checks), zero missing or symlinked witnesses.

---

## 6. Explicit Qualification Limits

This report qualifies the `v0.1.0-preview` cross-platform release candidate under the following explicit boundaries (not silently waived):

1. **Android Production Signing Keystore**: Preview/RC distribution uses the RC signing key (`1043fc7c...`); the release-signing pipeline itself was verified with an ephemeral keystore (`cd50579b...`), while offline production keystore cutover remains a separate operator release step ([`ANDROID_V1_RELEASE_GATE.md`](../product/ANDROID_V1_RELEASE_GATE.md)).
2. **Android Device Matrix**: Real-device qualification covers Pixel 6a (Android 16, `arm64-v8a`, KernelSU). Broader OEM/API-level compatibility, cellular handover, and long-term battery/thermal budgets remain separate.
3. **Linux Execution Environment**: Debian 13 and Ubuntu 26.04 `.deb` packages were verified in clean Docker containers with `systemd-analyze verify`, `xvfb-run` GTK4 launch, and real NFQUEUE traffic over an isolated `veth` netns. Real bare-metal `systemd` PID 1 boot, physical Wi-Fi/Wired/Mobile interface switching, and desktop Wayland/X11 compositor diversity remain unproved here.
4. **Deferred Protocol & UI Capabilities**: Tab 4 does not yet expose advanced DoT/DoH or ordered multi-upstream DNS routing editors (H2/H3-only DoH endpoints are out of scope); `Domain-IP Association` (`SAKAMOTO-333`) remains observation-only without automated enforcement; the real 24-hour TCP `ESTABLISHED` expiry/reuse test and formal throughput/CPU release gates remain separate.
