#!/usr/bin/env bash
set -euo pipefail

# SAKAMOTO-70 product RuntimeService profile lifecycle evidence matrix.
#
# Covers the product DebugControlActivity/RuntimeService path for clean
# Root↔VPN profile switch, user pause cleanup, Activity recreation survival,
# bounded cleanup-fault reason, runtime crash/restart, short Doze baseline,
# and reboot baseline inventory. A forced reboot is not run by default.

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "${script_dir}/../.." && pwd)"

PACKAGE="${PACKAGE:-com.sakamoto.snort.androidruntime}"
ACTIVITY="${ACTIVITY:-${PACKAGE}/.DebugControlActivity}"
RESULTS_ROOT="${RESULTS_ROOT:-${repo_root}/build-output/s70-profile-lifecycle-matrix}"
RUN_ID="${RUN_ID:-$(date +%Y%m%d-%H%M%S)}"
RESULT_DIR="${RESULT_DIR:-${RESULTS_ROOT}/${RUN_ID}}"
S70_APK_VARIANT="${S70_APK_VARIANT:-${ANDROID_RUNTIME_APK_VARIANT:-debug}}"
if [[ "$S70_APK_VARIANT" != debug ]]; then
  echo "S70 requires the Debug APK (DebugControlActivity); got variant: $S70_APK_VARIANT" >&2
  exit 1
fi
explicit_apk="${APK:-}"
APK="${explicit_apk:-${repo_root}/app/android-runtime/build/outputs/sakamoto-runtime-debug.apk}"
S70_BUILD_SCRIPT="${S70_BUILD_SCRIPT:-app/android-runtime/scripts/build-debug-apk.sh}"
S70_BUILD_APK="${S70_BUILD_APK:-1}"
S70_INSTALL_APK="${S70_INSTALL_APK:-1}"
S70_CLEANUP_ON_EXIT="${S70_CLEANUP_ON_EXIT:-1}"
S70_DOZE_FORCE_IDLE="${S70_DOZE_FORCE_IDLE:-1}"
S70_RUN_REBOOT="${S70_RUN_REBOOT:-0}"
STATE_PATH="files/runtime-state/snapshot.properties"
RULE_CONFIGURATION_PATH="files/rule-configuration/rules.conf"
RULE_STATUS_PATH="files/product-state/rule-config.properties"
PROFILE_PREFERENCE_PATH="files/selected-runtime-profile"
UI_DUMP="/data/local/tmp/s70-ui-$$.xml"
rule_backup=""
profile_backup=""

require_debug_apk() {
  local aapt2="${SAKAMOTO_ANDROID_AAPT2:-/home/js/android/lineage/prebuilts/sdk/tools/linux/bin/aapt2}"
  local badging
  [[ -f "$APK" ]] || {
    echo "missing APK: $APK" >&2
    return 1
  }
  if ! badging="$("$aapt2" dump badging "$APK")"; then
    echo "S70 cannot inspect APK manifest: $APK" >&2
    return 1
  fi
  if ! grep -Fq "launchable-activity: name='${PACKAGE}.DebugControlActivity'" <<<"$badging"; then
    echo "S70 requires the Debug APK: DebugControlActivity is absent from the APK launcher manifest: $APK" >&2
    return 1
  fi
}

# Check a supplied artifact before building, logging, or initializing adb.
if [[ -n "$explicit_apk" ]]; then
  require_debug_apk
fi

mkdir -p "$RESULT_DIR"
if [[ "${S70_MATRIX_LOGGING:-0}" != "1" ]]; then
  export S70_MATRIX_LOGGING=1
  exec > >(tee "${RESULT_DIR}/matrix.log") 2>&1
fi

kv() {
  printf '%s=%s\n' "$1" "$2"
}

section() {
  printf '\n## %s\n' "$1"
}

read_snapshot() {
  app_file_cat "$STATE_PATH" | tr -d '\r' || true
}

app_file_path() {
  printf '/data/user/0/%s/%s\n' "$PACKAGE" "$1"
}

app_file_cat() {
  local relative_path="$1"
  adb_cmd shell run-as "$PACKAGE" cat "$relative_path" 2>/dev/null \
    || adb_su "cat $(shell_single_quote "$(app_file_path "$relative_path")") 2>/dev/null" \
    || true
}

snapshot_value_from() {
  local key="$1"
  awk -F= -v key="$key" '$1 == key { print $2; found=1 } END { if (!found) exit 1 }'
}

wait_for_snapshot() {
  local out_file="$1"
  local attempts="${2:-45}"
  shift 2
  local state=""
  for _ in $(seq 1 "$attempts"); do
    state="$(read_snapshot)"
    printf '%s\n' "$state" >"$out_file"
    local matched=1
    local pattern
    for pattern in "$@"; do
      if ! grep -Fxq "$pattern" <<<"$state"; then
        matched=0
        break
      fi
    done
    if [[ "$matched" == "1" ]]; then
      printf '%s\n' "$state"
      return 0
    fi
    sleep 1
  done
  return 1
}

pid_alive() {
  local pid="$1"
  [[ "$pid" =~ ^[0-9]+$ && "$pid" != 0 ]] || return 1
  adb_su "kill -0 $pid" >/dev/null 2>&1
}

process_pid() {
  local process_name="$1"
  adb_cmd shell pidof "$process_name" 2>/dev/null | tr -d '\r' | awk '{ print $1 }'
}

vpp_pid() {
  # The Product lifecycle projection deliberately does not expose a live PID.
  # Read the kernel process table and require exactly one package-owned VPP.
  adb_su 'ps -A -o PID,ARGS' | tr -d '\r' |
    awk -v profiles="$(app_file_path files/profiles)" '
      $1 ~ /^[1-9][0-9]*$/ && $2 ~ /(^|\/)libvpp_runtime[.]so$/ && $3 == "-c" &&
        ($4 == profiles "/root/vpp/startup.conf" || $4 == profiles "/vpn/vpp/startup.conf") {
          pid=$1; ++owners
        }
    END { if (owners != 1) exit 1; print pid }'
}

assert_pid_gone() {
  local pid="$1"
  local out_file="$2"
  for _ in $(seq 1 20); do
    if ! pid_alive "$pid"; then
      printf 'pid=%s\nalive=false\n' "$pid" >"$out_file"
      return 0
    fi
    sleep 1
  done
  printf 'pid=%s\nalive=true\n' "$pid" >"$out_file"
  return 1
}

assert_no_tun0_residue() {
  local out_file="$1"
  adb_cmd shell su 0 ip link show tun0 >"$out_file" 2>&1 || true
  if grep -Eq '^[0-9]+: tun0[:@]' "$out_file"; then
    return 1
  fi
  return 0
}

assert_tun0_present() {
  local out_file="$1"
  adb_cmd shell dumpsys connectivity >"$out_file" 2>&1
  grep -Eq "VPN:${PACKAGE}" "$out_file"
  grep -Eq "InterfaceName: tun0" "$out_file"
}

assert_no_connectivity_residue() {
  local out_file="$1"
  adb_cmd shell dumpsys connectivity >"$out_file" 2>&1
  ! grep -Eq "VPN:${PACKAGE}|InterfaceName: tun0" "$out_file"
}

assert_no_native_residue() {
  local out_file="$1"
  local native=""
  native="$(adb_cmd shell pidof sucre-snortd libsucre_snortd.so libvpp_runtime.so vpp hev-socks5-tunnel 2>/dev/null \
    | tr -d '\r' || true)"
  printf '%s\n' "$native" >"$out_file"
  [[ -z "$native" ]]
}

record_rule_configuration() {
  local output="$1"
  app_file_cat "$RULE_CONFIGURATION_PATH" >"$output"
  [[ -s "$output" ]]
}

assert_rule_configuration_preserved() {
  local output="$1"
  record_rule_configuration "$output"
  cmp "${RESULT_DIR}/root-start/rules.conf" "$output"
}

read_ui() {
  adb_cmd shell uiautomator dump "$UI_DUMP" >/dev/null
  adb_cmd exec-out cat "$UI_DUMP" >"$1"
}

ui_point() {
  python3 - "$@" <<'PY'
import re
import sys
import xml.etree.ElementTree as ET

path, label, scope = sys.argv[1:]
tree = ET.parse(path)
roots = (tree.findall(".//*[@class='android.widget.Spinner']")
         if scope == "spinner" else [tree.getroot()])
for root in roots:
    for node in root.iter("node"):
        if node.get("enabled") == "true" and node.get("text") == label:
            x1, y1, x2, y2 = map(int, re.findall(r"\d+", node.get("bounds")))
            if x2 > x1 and y2 - y1 >= 40:
                print((x1 + x2) // 2, (y1 + y2) // 2)
                sys.exit(0)
sys.exit(1)
PY
}

tap_ui_text() {
  local label="$1" evidence="$2" point x y
  for _ in {1..5}; do
    read_ui "$evidence"
    if point="$(ui_point "$evidence" "$label" any)"; then
      read -r x y <<<"$point"
      adb_cmd shell input tap "$x" "$y" >/dev/null
      return
    fi
  done
  echo "Missing visible control: $label ($evidence)" >&2
  return 1
}

open_controls() {
  # NEW_TASK | CLEAR_TASK: recreate the Activity without stopping :runtime.
  adb_cmd shell am start -f 0x10008000 -n "$ACTIVITY"
}

rule_request() {
  local label="$1" generation="$2" output="$3"
  local old observed state key
  old="$(app_file_cat "$RULE_STATUS_PATH" | tr -d '\r' | snapshot_value_from queryElapsedMillis || true)"
  open_controls >"$output.intent.log"
  tap_ui_text "$label" "$output.ui.xml"
  for _ in {1..20}; do
    state="$(app_file_cat "$RULE_STATUS_PATH" | tr -d '\r')"
    printf '%s\n' "$state" >"$output"
    observed="$(snapshot_value_from queryElapsedMillis <<<"$state" || true)"
    if [[ -n "$observed" && "$observed" != "$old" ]] \
        && grep -Fxq "generation=$generation" <<<"$state"; then
      for key in transportCode result saveError compileError; do
        grep -Fxq "$key=0" <<<"$state" || { cat "$output" >&2; return 1; }
      done
      return
    fi
    sleep 1
  done
  cat "$output" >&2
  return 1
}

rule_identity() {
  grep -E '^(savedRevision|activeRevision|savedRuleVersion|activeRuleVersion|present|uid|action)=' "$1"
}

assert_live_rule_preserved() {
  local generation="$1" output="$2"
  rule_request "Query" "$generation" "$output"
  rule_identity "$output" >"$output.identity"
  cmp "$RESULT_DIR/root-start/rule.identity" "$output.identity"
}

wait_profile_preference() {
  local wanted="$1" output="$2" saved
  for _ in {1..10}; do
    saved="$(app_file_cat "$PROFILE_PREFERENCE_PATH" | tr -d '\r')"
    printf '%s\n' "$saved" >"$output"
    [[ "$saved" != "$wanted" ]] || return 0
    sleep 1
  done
  return 1
}

isolate_rule_configuration() {
  local directory pending backup
  directory="$(shell_single_quote "$(app_file_path files/rule-configuration)")"
  pending="$(adb_su "mktemp -d $(shell_single_quote "$(app_file_path files)")/.s70-rules.XXXXXXXX" | tr -d '\r')"
  backup="$(shell_single_quote "$pending")"
  adb_su "if [ -e $directory ]; then mv -- $directory $backup/; fi"
  rule_backup="$pending"
  kv "rules.recoveryDirectory" "$rule_backup"
}

restore_rule_configuration() {
  local directory backup
  directory="$(shell_single_quote "$(app_file_path files/rule-configuration)")"
  backup="$(shell_single_quote "$rule_backup")"
  adb_su "rm -rf -- $directory && if [ -e $backup/rule-configuration ]; then mv -- $backup/rule-configuration $directory; fi" || return 1
  rule_backup=""
  adb_su "rmdir -- $backup"
}

backup_profile_preference() {
  local target saved
  target="$(shell_single_quote "$(app_file_path "$PROFILE_PREFERENCE_PATH")")"
  saved="$(shell_single_quote "$rule_backup/selected-runtime-profile")"
  profile_backup="$(adb_su "if [ -e $target ]; then cp -p -- $target $saved && echo present; else echo absent; fi" | tr -d '\r')"
  [[ "$profile_backup" == "present" || "$profile_backup" == "absent" ]]
  kv "profile.preferenceOriginal" "$profile_backup"
}

restore_profile_preference() {
  local target saved pending
  target="$(shell_single_quote "$(app_file_path "$PROFILE_PREFERENCE_PATH")")"
  saved="$(shell_single_quote "$rule_backup/selected-runtime-profile")"
  pending="$(shell_single_quote "$rule_backup/selected-runtime-profile.restore")"
  if [[ "$profile_backup" == "present" ]]; then
    adb_su "cp -p -- $saved $pending && mv -fT -- $pending $target &&
            cmp -s -- $saved $target && rm -- $saved" || return 1
  else
    adb_su "rm -f -- $target && [ ! -e $target ]" || return 1
  fi
  kv "profile.preferenceRestore" "PASS ($profile_backup)"
  profile_backup=""
}

disable_cleanup_fault() {
  adb_cmd shell am start -n "$ACTIVITY" --ez runtimeCleanupFault false >/dev/null 2>&1 || true
}

cleanup() {
  local result=$? safe_to_restore_rules=0
  adb_cmd shell rm -f "$UI_DUMP" >/dev/null 2>&1 || true
  if [[ -n "$rule_backup" ]]; then
    if [[ "$S70_CLEANUP_ON_EXIT" == "1" ]]; then
      disable_cleanup_fault
      if stop_runtime "$RESULT_DIR/exit-stop" >/dev/null &&
          assert_no_native_residue "$RESULT_DIR/exit-stop/native-residue" &&
          adb_cmd shell am force-stop "$PACKAGE" >/dev/null; then
        safe_to_restore_rules=1
      fi
    fi
    if [[ -n "$profile_backup" ]] && ! restore_profile_preference; then
      echo "Profile preference restoration failed ($profile_backup); recovery directory: $rule_backup" >&2
      result=1
    fi
    if [[ "$safe_to_restore_rules" == "1" && -z "$profile_backup" ]]; then
      restore_rule_configuration || result=1
    fi
    if [[ -n "$rule_backup" ]]; then
      echo "Saved RuleConfiguration recovery directory: $rule_backup" >&2
      result=1
    fi
  fi
  exit "$result"
}
root_firewall() {
  adb_cmd shell "su -c '$1'" | tr -d '\r'
}

read_root_mangle() {
  root_firewall 'set -e; echo "# ipv4"; iptables -w -t mangle -S; echo "# ipv6"; ip6tables -w -t mangle -S'
}

seed_legacy_root_hooks() {
  # RETURN-only chains are inert. Duplicate jumps exercise complete removal
  # without putting active traffic into an obsolete queue.
  root_firewall 'set -e; for tool in iptables ip6tables; do
    for hook in OUTPUT INPUT; do
      if [ "$hook" = OUTPUT ]; then chain=SAKAMOTO_PRODUCT_S176_OUTPUT;
      else chain=SAKAMOTO_PRODUCT_S178_INPUT; fi;
      "$tool" -w -t mangle -N "$chain";
      "$tool" -w -t mangle -A "$chain" -j RETURN;
      "$tool" -w -t mangle -A "$hook" -j "$chain";
      "$tool" -w -t mangle -A "$hook" -j "$chain";
    done;
  done'
  read_root_mangle >"$1"
  [[ "$(grep -cE '^-A (INPUT|OUTPUT) -j SAKAMOTO_PRODUCT_S17(6|8)_' "$1")" == 8 ]]
}

assert_root_hooks_running() {
  local output="$1" hook
  read_root_mangle >"$output" || return 1
  if grep -Eq 'SAKAMOTO_PRODUCT_S17(6|8)_' "$output"; then
    echo "Legacy Root hooks survived startup" >&2
    return 1
  fi
  for hook in OUTPUT INPUT; do
    [[ "$(grep -Fxc -- "-N SAKAMOTO_PRODUCT_$hook" "$output")" == 2 ]] || return 1
    [[ "$(grep -Fxc -- "-A $hook -j SAKAMOTO_PRODUCT_$hook" "$output")" == 2 ]] || return 1
  done
}

assert_root_hooks_gone() {
  read_root_mangle >"$1" || return 1
  if grep -F 'SAKAMOTO_PRODUCT' "$1"; then
    echo "Product Root chains survived stop" >&2
    return 1
  fi
}

start_profile() {
  local profile="$1"
  local out_dir="$2"
  mkdir -p "$out_dir"
  adb_cmd shell am start -n "$ACTIVITY" --ez runtimeStart true --es runtimeProfile "$profile" \
    >"${out_dir}/start.intent.log" 2>&1
  wait_for_snapshot "${out_dir}/snapshot.running" 45 \
    "state=running" "profile=${profile}" "health=ok" "coreHealth=ok" \
    || {
      cat "${out_dir}/snapshot.running" >&2
      return 1
    }
  if [[ "$profile" == root ]]; then
    assert_root_hooks_running "$out_dir/production-hooks.txt"
  fi
}

stop_runtime() {
  local out_dir="$1"
  mkdir -p "$out_dir"
  adb_cmd shell am start -n "$ACTIVITY" --ez runtimeStop true \
    >"${out_dir}/stop.intent.log" 2>&1
  wait_for_snapshot "${out_dir}/snapshot.stopped" 30 \
    "state=stopped" "mayBeActive=false" "adapterReadiness=unavailable" \
    || {
      cat "${out_dir}/snapshot.stopped" >&2
      return 1
    }
}

pause_runtime() {
  local out_dir="$1"
  mkdir -p "$out_dir"
  adb_cmd shell am start -n "$ACTIVITY" --ez runtimePause true \
    >"${out_dir}/pause.intent.log" 2>&1
  wait_for_snapshot "${out_dir}/snapshot.paused" 30 \
    "state=stopped" "mayBeActive=false" "adapterReadiness=unavailable" \
    "errorCode=user_pause" \
    || {
      cat "${out_dir}/snapshot.paused" >&2
      return 1
    }
}

section "matrix_contract"
kv "matrix" "SAKAMOTO-70-profile-lifecycle"
kv "resultDir" "${RESULT_DIR#${repo_root}/}"
kv "adbWrapper" "./dev/adb"
kv "package" "$PACKAGE"
kv "activity" "$ACTIVITY"
kv "apkVariant" "$S70_APK_VARIANT"
kv "s70Done" "not_claimed"

section "build_install"
if [[ "$S70_BUILD_APK" == "1" ]]; then
  kv "build.command" "bash $S70_BUILD_SCRIPT"
  (cd "$repo_root" && bash "$S70_BUILD_SCRIPT") \
    >"${RESULT_DIR}/build-apk.log" 2>&1
  kv "build.result" "PASS"
fi
if [[ -z "$explicit_apk" || "$S70_BUILD_APK" == "1" ]]; then
  require_debug_apk
fi
export ADB="${repo_root}/dev/adb"
source "${repo_root}/dev/dev-android-device-lib.sh"
require_adb_device
kv "device" "$(adb_target_desc)"
trap cleanup EXIT
kv "apk" "${APK#${repo_root}/}"
local_apk_hash="$(sha256sum "$APK" | awk '{print $1}')"
kv "apk.local.sha256" "$local_apk_hash"
if [[ "$S70_INSTALL_APK" == "1" ]]; then
  adb_cmd install -r "$APK" >"${RESULT_DIR}/install.log" 2>&1
  kv "install.result" "PASS"
fi
installed_apk="$(adb_cmd shell pm path "$PACKAGE" | tr -d '\r')"
[[ "$installed_apk" == package:*/base.apk && "$installed_apk" != *$'\n'* ]]
installed_hash="$(adb_cmd shell sha256sum "$(shell_single_quote "${installed_apk#package:}")" | awk '{print $1}')"
kv "apk.device.sha256" "$installed_hash"
[[ "$installed_hash" == "$local_apk_hash" ]]
disable_cleanup_fault
stop_runtime "$RESULT_DIR/initial-stop" >/dev/null
assert_no_native_residue "$RESULT_DIR/initial-stop/native-residue"
adb_cmd shell am force-stop "$PACKAGE" >/dev/null
isolate_rule_configuration
backup_profile_preference

section "root_start"
seed_legacy_root_hooks "$RESULT_DIR/legacy.before-start"
root_state="$(start_profile root "${RESULT_DIR}/root-start")"
printf '%s\n' "$root_state" | grep -Fxq "adapterReadiness=root-nfqueue-tcp-udp-echo-dualstack-q2w2"
root_pid="$(vpp_pid)"
root_generation="$(printf '%s\n' "$root_state" | snapshot_value_from generation)"
pid_alive "$root_pid"
adb_cmd shell run-as "$PACKAGE" cat files/logs/runtime-service.log | tr -d '\r' |
  awk -v generation="$root_generation" '
    $3 == "generation=" generation {
      if ($2 == "product_root_prelaunch_cleanup=clean") { print; clean = NR }
      if ($2 == "product_core_launch=started") { print; launch = NR }
      if ($2 == "product_root_nfqueue_hook_install=installed") { print; hooks = NR }
    }
    END { exit !(clean && clean < launch && launch < hooks) }
  ' | tee "$RESULT_DIR/root-start/legacy-cleanup-order.log"
kv "root.legacyCleanupBeforeVpp" "PASS"
kv "root.start" "PASS"
kv "root.legacyCleanupOnStart" "PASS"
kv "root.pid" "$root_pid"
kv "root.generation" "$root_generation"
section "online_rule_baseline"
rule_request "Query" "$root_generation" "$RESULT_DIR/root-start/rule.before"
grep -Fxq "present=0" "$RESULT_DIR/root-start/rule.before"
rule_request "Allow UDP" "$root_generation" "$RESULT_DIR/root-start/rule.submitted"
rule_request "Query" "$root_generation" "$RESULT_DIR/root-start/rule.online"
rule_applied="$RESULT_DIR/root-start/rule.online"
grep -Fxq "present=1" "$rule_applied"
grep -Fxq "action=1" "$rule_applied"
rule_revision="$(snapshot_value_from activeRevision <"$rule_applied")"
rule_version="$(snapshot_value_from activeRuleVersion <"$rule_applied")"
[[ "$rule_revision" =~ ^[1-9][0-9]*$ && "$rule_version" =~ ^[1-9][0-9]*$ ]]
[[ "$rule_revision" != "$(snapshot_value_from activeRevision <"$RESULT_DIR/root-start/rule.before")" ]]
grep -Fxq "savedRevision=$rule_revision" "$rule_applied"
grep -Fxq "savedRuleVersion=$rule_version" "$rule_applied"
rule_identity "$RESULT_DIR/root-start/rule.submitted" >"$RESULT_DIR/root-start/rule.submitted.identity"
rule_identity "$rule_applied" >"$RESULT_DIR/root-start/rule.identity"
cmp "$RESULT_DIR/root-start/rule.submitted.identity" "$RESULT_DIR/root-start/rule.identity"
record_rule_configuration "${RESULT_DIR}/root-start/rules.conf"
kv "rules.activeRevision" "$rule_revision"
kv "rules.activeRuleVersion" "$rule_version"

section "switch_root_to_vpn"
seed_legacy_root_hooks "$RESULT_DIR/legacy.before-switch"
vpn_state="$(start_profile vpn "${RESULT_DIR}/switch-root-to-vpn")"
vpn_pid="$(vpp_pid)"
vpn_generation="$(printf '%s\n' "$vpn_state" | snapshot_value_from generation)"
[[ "$vpn_pid" != "$root_pid" ]]
assert_pid_gone "$root_pid" "${RESULT_DIR}/switch-root-to-vpn/root-pid.after-switch"
assert_root_hooks_gone "$RESULT_DIR/switch-root-to-vpn/mangle.after-root-stop"
assert_tun0_present "${RESULT_DIR}/switch-root-to-vpn/tun0.running"
assert_rule_configuration_preserved "${RESULT_DIR}/switch-root-to-vpn/rules.conf"
assert_live_rule_preserved "$vpn_generation" "$RESULT_DIR/switch-root-to-vpn/rule.online"
kv "switch.rootToVpn" "PASS"
kv "root.legacyCleanupOnStop" "PASS"
kv "vpn.pid" "$vpn_pid"
kv "vpn.generation" "$vpn_generation"

section "activity_recreate_does_not_stop_runtime"
adb_cmd shell input keyevent KEYCODE_HOME >/dev/null 2>&1 || true
sleep 1
adb_cmd shell am start -n "$ACTIVITY" >"${RESULT_DIR}/activity-recreate.intent.log" 2>&1
sleep 2
recreated_state="$(read_snapshot)"
printf '%s\n' "$recreated_state" >"${RESULT_DIR}/activity-recreate.snapshot"
grep -Fxq "state=running" <<<"$recreated_state"
grep -Fxq "profile=vpn" <<<"$recreated_state"
recreated_pid="$(vpp_pid)"
recreated_generation="$(printf '%s\n' "$recreated_state" | snapshot_value_from generation)"
[[ "$recreated_pid" == "$vpn_pid" && "$recreated_generation" == "$vpn_generation" ]]
pid_alive "$vpn_pid"
kv "activity.recreateKeepsRuntime" "PASS"

section "app_process_death_keeps_runtime"
mkdir -p "${RESULT_DIR}/app-process-death"
app_pid="$(process_pid "$PACKAGE" || true)"
[[ "$app_pid" =~ ^[0-9]+$ ]] || {
  kv "appProcessDeath.result" "UNAVAILABLE"
  kv "appProcessDeath.reason" "main_app_process_not_found"
  exit 1
}
service_pid_before="$(process_pid "${PACKAGE}:runtime" || true)"
kv "appProcessDeath.appPid" "$app_pid"
kv "appProcessDeath.runtimeServicePidBefore" "${service_pid_before:-UNKNOWN}"
adb_su "kill -KILL $app_pid" \
  >"${RESULT_DIR}/app-process-death.kill.log" 2>&1
assert_pid_gone "$app_pid" "${RESULT_DIR}/app-process-death/app-pid.after-kill"
pid_alive "$vpn_pid"
service_pid_after="$(process_pid "${PACKAGE}:runtime" || true)"
kv "appProcessDeath.runtimeServicePidAfter" "${service_pid_after:-UNKNOWN}"
if [[ -n "$service_pid_before" ]]; then
  [[ "$service_pid_after" == "$service_pid_before" ]]
fi
assert_tun0_present "${RESULT_DIR}/app-process-death/tun0.after-app-kill"
adb_cmd shell am start -n "$ACTIVITY" >"${RESULT_DIR}/app-process-death/query.intent.log" 2>&1
sleep 2
app_death_state="$(read_snapshot)"
printf '%s\n' "$app_death_state" >"${RESULT_DIR}/app-process-death/snapshot.after-query"
grep -Fxq "state=running" <<<"$app_death_state"
grep -Fxq "profile=vpn" <<<"$app_death_state"
[[ "$(vpp_pid)" == "$vpn_pid" ]]
[[ "$(printf '%s\n' "$app_death_state" | snapshot_value_from generation)" == "$vpn_generation" ]]
kv "appProcessDeath.result" "PASS"

section "switch_vpn_to_root"
root2_state="$(start_profile root "${RESULT_DIR}/switch-vpn-to-root")"
root2_pid="$(vpp_pid)"
root2_generation="$(printf '%s\n' "$root2_state" | snapshot_value_from generation)"
[[ "$root2_pid" != "$vpn_pid" ]]
assert_pid_gone "$vpn_pid" "${RESULT_DIR}/switch-vpn-to-root/vpn-pid.after-switch"
assert_no_tun0_residue "${RESULT_DIR}/switch-vpn-to-root/tun0.after-switch"
assert_no_connectivity_residue "${RESULT_DIR}/switch-vpn-to-root/connectivity.after-switch"
assert_rule_configuration_preserved "${RESULT_DIR}/switch-vpn-to-root/rules.conf"
assert_live_rule_preserved "$root2_generation" "$RESULT_DIR/switch-vpn-to-root/rule.online"
kv "switch.vpnToRoot" "PASS"
kv "root2.pid" "$root2_pid"
kv "root2.generation" "$root2_generation"

section "select_profile_without_switching"
mkdir -p "$RESULT_DIR/pause"
# Select VPN while Root runs, so neither the running profile nor its fallback
# can satisfy the persisted selection readback after reopening.
open_controls >"$RESULT_DIR/pause/profile-select.intent.log"
for _ in {1..10}; do
  read_ui "$RESULT_DIR/pause/profile-before.ui.xml"
  if ui_point "$RESULT_DIR/pause/profile-before.ui.xml" "VPN" spinner >/dev/null ||
      ui_point "$RESULT_DIR/pause/profile-before.ui.xml" "Root" spinner >/dev/null; then
    break
  fi
done
if ui_point "$RESULT_DIR/pause/profile-before.ui.xml" "VPN" spinner >/dev/null; then
  tap_ui_text "VPN" "$RESULT_DIR/pause/profile-menu.ui.xml"
  tap_ui_text "Root" "$RESULT_DIR/pause/profile-root.ui.xml"
  wait_profile_preference root "$RESULT_DIR/pause/profile-root.saved"
fi
tap_ui_text "Root" "$RESULT_DIR/pause/profile-menu.ui.xml"
tap_ui_text "VPN" "$RESULT_DIR/pause/profile-vpn.ui.xml"
wait_profile_preference vpn "$RESULT_DIR/pause/profile-before.saved"
grep -Fxq "profile=root" <<<"$(read_snapshot)"

section "pause_cleanup"
paused_state="$(pause_runtime "${RESULT_DIR}/pause")"
grep -Fxq "profile=root" <<<"$paused_state"
grep -Fxq "pid=-1" <<<"$paused_state"
grep -Fxq "errorCode=user_pause" <<<"$paused_state"
assert_pid_gone "$root2_pid" "${RESULT_DIR}/pause/root-pid.after-stop"
assert_no_tun0_residue "${RESULT_DIR}/pause/tun0.after-stop"
assert_no_connectivity_residue "${RESULT_DIR}/pause/connectivity.after-stop"
assert_no_native_residue "${RESULT_DIR}/pause/native-residue.after-stop"
kv "pause.result" "PASS"
kv "pause.profilePreserved" "root"
kv "reason.userPause" "user_pause"
assert_rule_configuration_preserved "${RESULT_DIR}/pause/rules.conf"
wait_profile_preference vpn "$RESULT_DIR/pause/profile-after.saved"
previous_service_pid="$(process_pid "${PACKAGE}:runtime" || true)"
adb_cmd shell am force-stop "$PACKAGE" >/dev/null
if [[ -n "$previous_service_pid" ]]; then
  assert_pid_gone "$previous_service_pid" "$RESULT_DIR/pause/runtime-service.after-stop"
fi
adb_cmd shell am start -n "$ACTIVITY" >"$RESULT_DIR/pause/reopen.intent.log"
for _ in {1..10}; do
  read_ui "$RESULT_DIR/pause/reopened.ui.xml"
  if ui_point "$RESULT_DIR/pause/reopened.ui.xml" "VPN" spinner >/dev/null; then
    break
  fi
done
ui_point "$RESULT_DIR/pause/reopened.ui.xml" "VPN" spinner >/dev/null
wait_profile_preference vpn "$RESULT_DIR/pause/profile-reopened.saved"
grep -Fxq "state=stopped" <<<"$(read_snapshot)"
kv "pause.preferenceReopened" "vpn"

section "cleanup_fault_reason"
fault_state="$(start_profile root "${RESULT_DIR}/fault-start")"
fault_pid="$(vpp_pid)"
fault_generation="$(printf '%s\n' "$fault_state" | snapshot_value_from generation)"
assert_live_rule_preserved "$fault_generation" "$RESULT_DIR/fault-start/rule.after-pause"
kv "pause.lastSuccessfulPolicyPreserved" "PASS"
adb_cmd shell am start -n "$ACTIVITY" --ez runtimeCleanupFault true \
  >"${RESULT_DIR}/cleanup-fault.enable.intent.log" 2>&1
adb_cmd shell am start -n "$ACTIVITY" --ez runtimeStop true \
  >"${RESULT_DIR}/cleanup-fault.stop.intent.log" 2>&1
wait_for_snapshot "${RESULT_DIR}/cleanup-fault.snapshot.error" 20 \
  "state=error" "errorCode=cleanup_failed" "mayBeActive=true" \
  || {
    cat "${RESULT_DIR}/cleanup-fault.snapshot.error" >&2
    exit 1
  }
disable_cleanup_fault
adb_cmd shell am start -n "$ACTIVITY" --ez runtimeStop true \
  >"${RESULT_DIR}/cleanup-fault.recover-stop.intent.log" 2>&1 || true
mkdir -p "${RESULT_DIR}/cleanup-fault"
assert_pid_gone "$fault_pid" "${RESULT_DIR}/cleanup-fault/root-pid.after-recover-stop"
kv "reason.cleanupFault" "cleanup_failed"
kv "cleanupFault.result" "PASS"
# The cleanup-fault section intentionally exercises an erroring stop through
# the visible Activity. Start the crash/restart section from a fresh Activity
# launch so a delivered top-instance intent cannot hide the lifecycle request.
adb_cmd shell am force-stop "$PACKAGE" >/dev/null

section "runtime_crash_restart"
crash_state="$(start_profile root "${RESULT_DIR}/crash-start")"
crash_pid="$(vpp_pid)"
adb_su "kill -KILL $crash_pid" \
  >"${RESULT_DIR}/runtime-crash.kill.log" 2>&1
crash_recovered=0
crash_mode=""
crash_recovered_pid=""
mkdir -p "${RESULT_DIR}/runtime-crash"
for _ in $(seq 1 30); do
  state="$(read_snapshot)"
  process_alive=0
  if pid_alive "$crash_pid"; then
    process_alive=1
  fi
  {
    echo "crashedPid=$crash_pid"
    echo "processAlive=$process_alive"
    printf '%s\n' "$state"
  } >"${RESULT_DIR}/runtime-crash/snapshot"
  if [[ "$process_alive" == "0" ]]; then
    if grep -Fxq "state=running" <<<"$state" \
        && grep -Fxq "profile=root" <<<"$state" \
        && grep -Fxq "health=ok" <<<"$state" \
        && grep -Fxq "coreHealth=ok" <<<"$state"; then
      candidate_pid="$(vpp_pid || true)"
      if [[ "$candidate_pid" =~ ^[0-9]+$ && "$candidate_pid" != "$crash_pid" ]]; then
        crash_recovered=1
        crash_mode="automatic-new-owner"
        crash_recovered_pid="$candidate_pid"
        break
      fi
    fi
  fi
  sleep 1
done
if [[ "$crash_recovered" != "1" ]]; then
  kv "crash.result" "FAIL"
  cat "${RESULT_DIR}/runtime-crash/snapshot" >&2
  exit 1
fi
printf 'crashRecoveryMode=%s\ncrashRecoveredPid=%s\n' \
  "$crash_mode" "$crash_recovered_pid" >>"${RESULT_DIR}/runtime-crash/snapshot"
stop_runtime "${RESULT_DIR}/runtime-crash/auto-owner-stop" >/dev/null
assert_no_native_residue "${RESULT_DIR}/runtime-crash/native-residue.after-recovery"
restart_state="$(start_profile root "${RESULT_DIR}/restart-after-crash")"
restart_pid="$(vpp_pid)"
pid_alive "$restart_pid"
stop_runtime "${RESULT_DIR}/restart-after-crash-stop" >/dev/null
assert_pid_gone "$restart_pid" "${RESULT_DIR}/restart-after-crash/root-pid.after-stop"
assert_no_native_residue "${RESULT_DIR}/restart-after-crash/native-residue.after-stop"
kv "crash.mode" "$crash_mode"
kv "crash.result" "PASS"
kv "restartAfterCrash.result" "PASS"

section "doze_baseline"
mkdir -p "${RESULT_DIR}/doze"
doze_state="$(start_profile root "${RESULT_DIR}/doze-start")"
doze_pid="$(vpp_pid)"
adb_cmd shell dumpsys deviceidle >"${RESULT_DIR}/doze.before" 2>&1 || true
kv "doze.forceIdleRequested" "$S70_DOZE_FORCE_IDLE"
if [[ "$S70_DOZE_FORCE_IDLE" == "1" ]]; then
  set +e
  adb_cmd shell cmd deviceidle force-idle >"${RESULT_DIR}/doze.force-idle.log" 2>&1
  doze_force_rc=$?
  set -e
  kv "doze.forceIdleRc" "$doze_force_rc"
  sleep 3
  adb_cmd shell dumpsys deviceidle >"${RESULT_DIR}/doze.during" 2>&1 || true
  adb_cmd shell cmd deviceidle unforce >"${RESULT_DIR}/doze.unforce.log" 2>&1 || true
  adb_cmd shell dumpsys deviceidle >"${RESULT_DIR}/doze.after" 2>&1 || true
  if [[ "$doze_force_rc" == "0" ]]; then
    after_doze_state="$(read_snapshot)"
    printf '%s\n' "$after_doze_state" >"${RESULT_DIR}/doze.snapshot.after"
    grep -Fxq "state=running" <<<"$after_doze_state"
    grep -Fxq "profile=root" <<<"$after_doze_state"
    [[ "$(vpp_pid)" == "$doze_pid" ]]
    pid_alive "$doze_pid"
    kv "doze.result" "PASS"
  else
    kv "doze.result" "UNAVAILABLE"
  fi
else
  kv "doze.result" "SKIPPED"
fi
stop_runtime "${RESULT_DIR}/doze-stop" >/dev/null
assert_no_native_residue "${RESULT_DIR}/doze/native-residue.after-stop"

section "reboot_baseline"
adb_cmd shell getprop sys.boot_completed >"${RESULT_DIR}/reboot.sys_boot_completed" 2>&1 || true
adb_cmd shell getprop ro.boot.bootreason >"${RESULT_DIR}/reboot.bootreason" 2>&1 || true
adb_cmd shell cat /proc/uptime >"${RESULT_DIR}/reboot.uptime" 2>&1 || true
kv "reboot.defaultForced" "$S70_RUN_REBOOT"
if [[ "$S70_RUN_REBOOT" == "1" ]]; then
  mkdir -p "${RESULT_DIR}/reboot"
  reboot_state="$(start_profile root "${RESULT_DIR}/reboot-start")"
  reboot_pid="$(vpp_pid)"
  kv "reboot.prePid" "$reboot_pid"
  adb_cmd reboot >"${RESULT_DIR}/reboot.command.log" 2>&1 || true
  sleep 5
  adb_cmd wait-for-device >"${RESULT_DIR}/reboot.wait-for-device.log" 2>&1
  boot_completed=0
  for _ in $(seq 1 90); do
    if [[ "$(adb_cmd shell getprop sys.boot_completed 2>/dev/null | tr -d '\r\n')" == "1" ]]; then
      boot_completed=1
      break
    fi
    sleep 2
  done
  [[ "$boot_completed" == "1" ]] || {
    kv "reboot.result" "FAIL_BOOT_TIMEOUT"
    exit 1
  }
  adb_cmd shell getprop sys.boot_completed >"${RESULT_DIR}/reboot.after.sys_boot_completed" 2>&1 || true
  adb_cmd shell getprop ro.boot.bootreason >"${RESULT_DIR}/reboot.after.bootreason" 2>&1 || true
  adb_cmd shell cat /proc/uptime >"${RESULT_DIR}/reboot.after.uptime" 2>&1 || true
  assert_no_native_residue "${RESULT_DIR}/reboot/native-residue.after-boot"
  adb_cmd shell am start -n "$ACTIVITY" >"${RESULT_DIR}/reboot.query.intent.log" 2>&1
  recovered_inactive=0
  for _ in $(seq 1 45); do
    state="$(read_snapshot)"
    printf '%s\n' "$state" >"${RESULT_DIR}/reboot/snapshot.after-query"
    if grep -Fxq "mayBeActive=false" <<<"$state" \
        && grep -Fxq "pid=-1" <<<"$state"; then
      recovered_inactive=1
      break
    fi
    sleep 1
  done
  [[ "$recovered_inactive" == "1" ]] || {
    kv "reboot.result" "FAIL_RECOVERY"
    cat "${RESULT_DIR}/reboot/snapshot.after-query" >&2
    exit 1
  }
  reboot_restart_state="$(start_profile root "${RESULT_DIR}/reboot-manual-restart")"
  reboot_restart_pid="$(vpp_pid)"
  pid_alive "$reboot_restart_pid"
  stop_runtime "${RESULT_DIR}/reboot-manual-restart-stop" >/dev/null
  assert_pid_gone "$reboot_restart_pid" "${RESULT_DIR}/reboot/root-pid.after-manual-stop"
  assert_no_native_residue "${RESULT_DIR}/reboot/native-residue.after-manual-stop"
  kv "reboot.bootCompleted" "PASS"
  kv "reboot.recoveredInactive" "PASS"
  kv "reboot.manualRestart" "PASS"
  kv "reboot.result" "PASS"
else
  kv "reboot.result" "BASELINE_RECORDED"
fi

section "final_cleanup"
final_state="$(stop_runtime "${RESULT_DIR}/final-cleanup")"
grep -Fxq "state=stopped" <<<"$final_state"
assert_no_tun0_residue "${RESULT_DIR}/final-cleanup/tun0.after-stop"
assert_no_connectivity_residue "${RESULT_DIR}/final-cleanup/connectivity.after-stop"
assert_no_native_residue "${RESULT_DIR}/final-cleanup/native-residue.after-stop"
assert_root_hooks_gone "$RESULT_DIR/final-cleanup/mangle.after-stop"
adb_cmd shell am force-stop "$PACKAGE" >/dev/null
restore_profile_preference
restore_rule_configuration
kv "finalCleanup.result" "PASS"

section "matrix_result"
kv "matrix.result" "PASS"
kv "matrix.s70Done" "not_claimed"
