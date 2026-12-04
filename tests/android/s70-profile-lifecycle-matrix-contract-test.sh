#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
matrix="$repo_root/tests/device/s70-profile-lifecycle-matrix.sh"

[[ -f "$matrix" ]]
grep -q 'SAKAMOTO-70-profile-lifecycle' "$matrix"
grep -q './dev/adb' "$matrix"
grep -q 'S70_MATRIX_LOGGING' "$matrix"
grep -q 'matrix.log' "$matrix"
grep -q 'S70_APK_VARIANT' "$matrix"
grep -q 'ANDROID_RUNTIME_APK_VARIANT' "$matrix"
grep -q 'build-debug-apk.sh' "$matrix"
grep -q 'sakamoto-runtime-debug.apk' "$matrix"
scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT
for variant in release-candidate final-release; do
  for selector in S70_APK_VARIANT ANDROID_RUNTIME_APK_VARIANT; do
    status=0
    message="$(env -u S70_APK_VARIANT -u ANDROID_RUNTIME_APK_VARIANT \
      "$selector=$variant" RESULT_DIR="$scratch/not-created" bash "$matrix" 2>&1)" || status=$?
    [[ "$status" == 1 && ! -e "$scratch/not-created" ]]
    grep -Fxq "S70 requires the Debug APK (DebugControlActivity); got variant: $variant" <<<"$message"
  done
done
aapt2="${SAKAMOTO_ANDROID_AAPT2:-/home/js/android/lineage/prebuilts/sdk/tools/linux/bin/aapt2}"
release_apk="${S70_CONTRACT_RELEASE_APK:-$scratch/release-candidate.apk}"
if [[ -z "${S70_CONTRACT_RELEASE_APK:-}" ]]; then
  android_jar="${SAKAMOTO_ANDROID_ANDROID_JAR:-/home/js/android/lineage/prebuilts/sdk/36/public/android.jar}"
  "$aapt2" link -I "$android_jar" -o "$release_apk" \
    --manifest "$repo_root/app/android-runtime/src/main/AndroidManifest.xml"
fi
cat >"$scratch/adb" <<'EOF'
#!/usr/bin/env bash
touch "$S70_UNEXPECTED_ADB"
if [[ "$*" == "devices" ]]; then
  # Let the device library select this sentinel instead of probing a real adb.
  printf 'List of devices attached\n\n'
  exit 0
fi
exit 1
EOF
chmod +x "$scratch/adb"
status=0
message="$(S70_APK_VARIANT=debug APK="$release_apk" RESULT_DIR="$scratch/not-created" \
  SAKAMOTO_ADB="$scratch/adb" S70_UNEXPECTED_ADB="$scratch/adb-called" \
  bash "$matrix" 2>&1)" || status=$?
[[ "$status" == 1 && ! -e "$scratch/not-created" && ! -e "$scratch/adb-called" ]]
grep -Fxq "S70 requires the Debug APK: DebugControlActivity is absent from the APK launcher manifest: $release_apk" <<<"$message"
grep -q 'app_file_cat' "$matrix"
grep -q 'adb_su' "$matrix"
grep -q 'runtimeStart true --es runtimeProfile "$profile"' "$matrix"
grep -q 'start_profile root' "$matrix"
grep -q 'start_profile vpn' "$matrix"
grep -q 'switch_root_to_vpn' "$matrix"
grep -q 'switch_vpn_to_root' "$matrix"
grep -q 'activity_recreate_does_not_stop_runtime' "$matrix"
grep -q 'app_process_death_keeps_runtime' "$matrix"
grep -q 'kill -KILL $app_pid' "$matrix"
grep -q 'appProcessDeath.result' "$matrix"
grep -q 'process_pid "${PACKAGE}:runtime"' "$matrix"
grep -q 'pause_cleanup' "$matrix"
grep -q 'runtimePause true' "$matrix"
grep -q 'errorCode=user_pause' "$matrix"
grep -Fq 'RULE_CONFIGURATION_PATH="files/rule-configuration/rules.conf"' "$matrix"
grep -Fq 'PROFILE_PREFERENCE_PATH="files/selected-runtime-profile"' "$matrix"
grep -Fq 'rule_request "Allow UDP" "$root_generation" "$RESULT_DIR/root-start/rule.submitted"' "$matrix"
grep -Fq 'rule_request "Query" "$root_generation" "$RESULT_DIR/root-start/rule.online"' "$matrix"
grep -Fq 'grep -Fxq "present=1" "$rule_applied"' "$matrix"
grep -Fq 'snapshot_value_from activeRevision <"$rule_applied"' "$matrix"
grep -Fq 'snapshot_value_from activeRuleVersion <"$rule_applied"' "$matrix"
grep -Fq 'record_rule_configuration "${RESULT_DIR}/root-start/rules.conf"' "$matrix"
for stage in switch-root-to-vpn switch-vpn-to-root pause; do
  grep -Fq "assert_rule_configuration_preserved \"\${RESULT_DIR}/$stage/rules.conf\"" "$matrix"
done
grep -Fq 'assert_live_rule_preserved "$vpn_generation" "$RESULT_DIR/switch-root-to-vpn/rule.online"' "$matrix"
grep -Fq 'assert_live_rule_preserved "$root2_generation" "$RESULT_DIR/switch-vpn-to-root/rule.online"' "$matrix"
grep -Fq 'assert_live_rule_preserved "$fault_generation" "$RESULT_DIR/fault-start/rule.after-pause"' "$matrix"
grep -Fq 'wait_profile_preference vpn "$RESULT_DIR/pause/profile-before.saved"' "$matrix"
grep -Fq 'wait_profile_preference vpn "$RESULT_DIR/pause/profile-reopened.saved"' "$matrix"
grep -Fq 'ui_point "$RESULT_DIR/pause/reopened.ui.xml" "VPN" spinner' "$matrix"
grep -q 'pause.lastSuccessfulPolicyPreserved' "$matrix"
grep -q 'runtimeCleanupFault true' "$matrix"
grep -q 'errorCode=cleanup_failed' "$matrix"
grep -Fq 'kv "cleanupFault.result" "PASS"' "$matrix"
grep -q 'reason.userPause' "$matrix"
grep -q 'user_pause' "$matrix"
grep -q 'runtime_crash_restart' "$matrix"
grep -q 'kill -KILL $crash_pid' "$matrix"
grep -q 'automatic-new-owner' "$matrix"
grep -q 'restartAfterCrash.result' "$matrix"
grep -q 'doze_baseline' "$matrix"
grep -q 'cmd deviceidle force-idle' "$matrix"
grep -q 'cmd deviceidle unforce' "$matrix"
grep -q 'reboot_baseline' "$matrix"
grep -q 'adb_cmd reboot' "$matrix"
grep -q 'adb_cmd wait-for-device' "$matrix"
grep -q 'reboot.manualRestart' "$matrix"
grep -q 'ro.boot.bootreason' "$matrix"
grep -q 'S70_RUN_REBOOT' "$matrix"
grep -q 'assert_no_tun0_residue' "$matrix"
grep -q 'assert_tun0_present' "$matrix"
grep -q 'assert_no_connectivity_residue' "$matrix"
grep -q 'assert_no_native_residue' "$matrix"
grep -q 'matrix.s70Done' "$matrix"

echo "s70 profile lifecycle matrix static contract: PASS"
