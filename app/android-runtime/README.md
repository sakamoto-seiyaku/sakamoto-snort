# Android Runtime incubator

Current capabilities and qualification are mapped in [the current mainline](../../docs/current/README.md).
The stage/build instructions below remain the Android entrypoint. For current
observation verification, use the [core regression runner](../../tests/README.md)
and the shared Rust query API.

> **Current state:** Legacy ADR-0008 (now [ADR-0001](../../docs/adr/0001-arch-vpp-c-datapath-no-cpp.md)) removed the C++ daemon and its APK artifact.
> S171-S196 now provide the VPP-native Product Core runtime and lifecycle
> contract. `build-debug-apk.sh` stages `libvpp_runtime.so` with
> `libproduct_core_plugin.so`; current acceptance boundaries are recorded in
> `docs/testing/SAKAMOTO_195_RECOVERY_ACCEPTANCE_DOSSIER.md`.

`app/android-runtime/` is the forward implementation slice for SAKAMOTO-67.
It is separate from `experiments/vpp-nfq-poc/android/vpn-lite/`, which remains
migration evidence and a disposable harness.

`RuntimeService` is the sole lifecycle authority. The [Debug source set](src/debug/)
contains `DebugControlActivity` and its probes. The Activity sends
versioned lifecycle and online rule requests and reads the runtime and observation
projections. Root and VPN select one profile-owned VPP
core directory and one artifact identity contract; only one profile can be
active at a time. S171-S196 evidence covers the current Root/VPN Product Core
adapter and lifecycle contracts; release/OEM/long-soak claims remain separate.

The build refuses to claim core readiness when the packaged VPP binary hash or
generated-VAPI control identity does not match the manifest. Adapter readiness
is reported from the Product Core VAPI status and is not inferred from plugin
presence alone.

The default build input is `build-output/android-vpp-runtime/stage`. When that
stage is incomplete, the repository-local staging boundary consumes the pinned
VPP source and stages only the VPP core, diagnostics CLI, client libraries, and
generated-VAPI build inputs. The experiment tree remains migration evidence;
its packet Adapter artifacts are not packaged or promoted by this app. An
explicit stage path is checked but never supplemented implicitly.

Build a Debug APK from a pinned, clean VPP stage:

```sh
export SAKAMOTO_VPP_SOURCE_DIR=/path/to/pinned/vpp
export SAKAMOTO_VPP_STAGE_DIR=/path/to/clean/android-vpp-stage
export SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR="$PWD/build-output/android-product-debug"
app/android-runtime/scripts/build-debug-apk.sh --stage-only
app/android-runtime/scripts/build-debug-apk.sh --apk-only
```

For a Release build with local test signing, set
`SAKAMOTO_ANDROID_PRODUCT_STAGE_DIR` to a separate output directory and run both
commands with [`build-release-candidate-apk.sh`](scripts/build-release-candidate-apk.sh).
Use [`build-final-release-apk.sh`](scripts/build-final-release-apk.sh) with the
release signing inputs for final signing. Both release variants omit the Debug
Activity, launcher entry and probes. The Release Java source set makes the
fault-hook calls compile out; the native stage disables the C and Rust hooks.
APK assembly holds a shared stage lock from validation through native copy and
requires matching fault settings. Rebuild older stages before packaging them.

Native CMake/Ninja, Rust and JNI intermediates persist below
`build-output/product-build-cache/android/`; the owned Product distribution is
still assembled separately and atomically published. Repeated builds and new
evidence directories reuse that cache. See the
[cache constraints and real reuse check](../../docs/agents/build-cache.md).
APK-only builds also retain validated Java/DEX outputs in the separate `apk/`
cache. Packaging, version-code allocation and signing run for each APK.

Host contract coverage is in `tests/android/android-runtime-contract-test.sh`.
Use [the APK hygiene check](../../tests/android/check_release_hygiene.py) to
compare a Release Candidate and a Debug APK. Pass the exact unstripped Release
plugin emitted by `--stage-only` when `SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR`
is set; the check matches it to the packaged plugin before checking its symbols
and disassembly.

Root and VPN share one [VPP-owned rule configuration](../../docs/interfaces/T01_RULE_CONFIGURATION.md).
The Activity uses PackageManager and LauncherApps to display applications by full Linux UID;
network access controls read and change the online RuleConfiguration. The service stores the
selected runtime profile separately from rules and from the running profile snapshot.
