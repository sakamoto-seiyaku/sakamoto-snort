#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
lifecycle_contract="$repo_root/docs/interfaces/ANDROID_RUNTIME_LIFECYCLE_CONTRACT.md"
service="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeService.java"
recovery_policy="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/RuntimeRecoveryPolicy.java"
runtime_contract="$repo_root/tests/android/AndroidRuntimeContractTest.java"
manifest="$repo_root/app/android-runtime/src/main/AndroidManifest.xml"

grep -q 'Start/recovery authorization unavailable' "$lifecycle_contract"
grep -q 'root_authorization_required' "$lifecycle_contract"
grep -q 'RuntimeRecoveryPolicy.recoverable("root_authorization_required") == false' "$lifecycle_contract"
grep -q 'KernelSU live revocation' "$lifecycle_contract"
grep -q 'KernelSU platform boundary' "$lifecycle_contract"
grep -q 'without requiring destructive live allowlist mutation' "$lifecycle_contract" || \
  grep -q '不再要求破坏性 live allowlist mutation 真机脚本' "$lifecycle_contract"
grep -q 'fresh manual recovery' "$lifecycle_contract"

grep -q 'root_authorization_required' "$service"
grep -q '<queries>' "$manifest"
grep -q 'android:name="me.weishu.kernelsu"' "$manifest"
grep -q 'public boolean recoverable(String code)' "$recovery_policy"
grep -q 'runtime_start_failed' "$recovery_policy"
grep -q 'recoverable("root_authorization_required")' "$runtime_contract"
grep -q 'permission failures are surfaced to the user instead of auto-restarted' "$runtime_contract"

echo "s54 root permission boundary static contract: PASS"
