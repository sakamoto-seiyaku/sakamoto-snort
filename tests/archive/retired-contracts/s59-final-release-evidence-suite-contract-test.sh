#!/usr/bin/env bash
# Scope: static + `--preflight` contract for s59-final-release-evidence-suite.sh only.
# The full device/host S71 chain invoked by that runner still references retired C++
# targets (snort-host-tests / snort-build-ndk / dev/dev-deploy.sh) and is NOT an active
# VPP-native final release gate until rebuilt under current Plane tracking.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
suite="$repo_root/tests/device/s59-final-release-evidence-suite.sh"
release_gate="$repo_root/docs/archived/product/ANDROID_L4_RELEASE_GATE.md"

[[ -f "$suite" ]]
[[ -x "$suite" ]]
grep -q 'SAKAMOTO-59-final-release-evidence-suite' "$suite"
grep -q -- '--preflight' "$suite"
grep -q 'S59_FINAL_PREFLIGHT_ONLY' "$suite"
grep -q 'kv "preflightOnly" "1"' "$suite"
grep -q 'final_signed_release_apk_evidence_preflight_only' "$suite"
grep -q 'not_claimed_preflight_only' "$suite"
grep -q 'kv "deviceAccess" "not_attempted_in_preflight"' "$suite"
grep -q 'kv "apkBuild" "not_attempted_in_preflight"' "$suite"
grep -q 'export ADB="${repo_root}/dev/adb"' "$suite"
grep -q 'device_contract' "$suite"
grep -q 'source "${repo_root}/dev/dev-android-device-lib.sh"' "$suite"
grep -q 'require_adb_device' "$suite"
grep -q 'build-final-release-apk.sh' "$suite"
grep -q 'sakamoto-runtime-release.apk' "$suite"
grep -q 'ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE' "$suite"
grep -q 'ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS' "$suite"
grep -q 'ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE' "$suite"
grep -q 'ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE' "$suite"
grep -q 'S55_APK_VARIANT=final-release' "$suite"
grep -q 'S58_APK_VARIANT=final-release' "$suite"
grep -q 'S59_APK_VARIANT=final-release' "$suite"
grep -q 'S71_APK_VARIANT=final-release' "$suite"
grep -q 'ANDROID_RUNTIME_APK_VARIANT=final-release' "$suite"
grep -q 'S55_BUILD_APK=0' "$suite"
grep -q 'S58_BUILD_APK=0' "$suite"
grep -q 'S59_BUILD_APK=0' "$suite"
grep -q 'S71_RUN_HOST=1' "$suite"
grep -q 'S71_RUN_ROOT=1' "$suite"
grep -q 'S71_RUN_VPN=1' "$suite"
grep -q 'S71_RUN_LIFECYCLE=1' "$suite"
grep -q 'S69_PRODUCT_BUILD_APK=0' "$suite"
grep -q 'S70_BUILD_APK=0' "$suite"
grep -q 'S71_EXPECTED_APK_SHA256="$FINAL_APK_SHA256"' "$suite"
grep -q 'S59_FINAL_EVIDENCE_COMPLETE=1' "$suite"
grep -q 'S59_FINAL_EVIDENCE_COMPLETE=0' "$suite"
grep -q 'assert_log_has' "$suite"
grep -q 'assert_log_has_literal' "$suite"
grep -q 'apkVariant=final-release' "$suite"
grep -q 'FINAL_APK_SHA256' "$suite"
grep -Fq 'apk.sha256=$FINAL_APK_SHA256' "$suite"
grep -Fq 'matrix[.]result=PASS' "$suite"
grep -Fq 'matrix[.]s55TransportEvidence=claimed' "$suite"
grep -Fq 'matrix[.]s58VpnProductWorkflowEvidence=claimed' "$suite"
grep -Fq 'releaseStatus=final_signed_release_apk_evidence' "$suite"
grep -Fq 'matrix[.]s59ReleaseBudgetProbe=claimed_final_signed_release_budget' "$suite"
grep -Fq 'matrix[.]s71Done=not_claimed' "$suite"
grep -Fq 'host_runtime_contract[.]result=PASS' "$suite"
grep -Fq 'root[.]gate=PASS' "$suite"
grep -Fq 'vpn[.]gate=PASS' "$suite"
grep -Fq 'lifecycle[.]gate=PASS' "$suite"
grep -q 'tests/device/s55-product-vpn-transport-matrix.sh' "$suite"
grep -q 'tests/device/s58-vpn-l4-product-workflow-matrix.sh' "$suite"
grep -q 'tests/device/s59-release-budget-probe.sh' "$suite"
grep -q 'tests/device/s71-dual-profile-closure-gate.sh' "$suite"
grep -q 'matrix.s59FinalReleaseEvidence' "$suite"
grep -q 'claimed_final_signed_release_apk_evidence' "$suite"
grep -q 'partial_final_signed_release_apk_evidence' "$suite"
grep -q 's59Done" "not_claimed' "$suite"

preflight_dir="$(mktemp -d)"
trap 'rm -rf "$preflight_dir"' EXIT
preflight_output="$preflight_dir/preflight.log"
preflight_results_root="$preflight_dir/results"

RESULTS_ROOT="$preflight_results_root" \
RUN_ID=contract-preflight \
"$suite" --preflight >"$preflight_output"

grep -q '^preflightOnly=1$' "$preflight_output"
grep -q '^releaseStatus=final_signed_release_apk_evidence_preflight_only$' "$preflight_output"
grep -q '^finalEvidenceClaim=not_claimed$' "$preflight_output"
grep -q '^matrix.s59FinalReleaseEvidence=not_claimed_preflight_only$' "$preflight_output"
grep -q '^s59Done=not_claimed$' "$preflight_output"
grep -q '^deviceAccess=not_attempted_in_preflight$' "$preflight_output"
grep -q '^apkBuild=not_attempted_in_preflight$' "$preflight_output"
grep -q 'sameShaContract=every APK-consuming child matrix must report' "$preflight_output"
grep -q 'S55_APK_VARIANT=final-release S55_BUILD_APK=0' "$preflight_output"
grep -Fq 'S71_EXPECTED_APK_SHA256=$FINAL_APK_SHA256' "$preflight_output"
[[ ! -e "$preflight_results_root" ]]

build_line="$(grep -n 'run_logged build_final_release_apk' "$suite" | cut -d: -f1)"
device_lib_line="$(grep -n 'source "${repo_root}/dev/dev-android-device-lib.sh"' "$suite" | cut -d: -f1)"
[[ "$build_line" -lt "$device_lib_line" ]]

grep -q 'bash tests/device/s59-final-release-evidence-suite.sh' "$release_gate"
grep -q 'bash tests/device/s59-final-release-evidence-suite.sh --preflight' "$release_gate"
grep -q 'without building/signing an APK, touching a device, or claiming final' "$release_gate"
grep -q 'matrix.s59FinalReleaseEvidence=not_claimed_preflight_only' "$release_gate"

echo "s59 final release evidence suite static contract: PASS"
