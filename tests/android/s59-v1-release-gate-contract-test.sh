#!/usr/bin/env bash
set -euo pipefail

# SAKAMOTO-59 / SAKAMOTO-352 contract test:
# Verifies Android v1 release gate documentation, fail-closed signing entrypoint,
# release hygiene & acceptance script presence/syntax, and absence of committed
# keystore or signing secret material.

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
final_script="$repo_root/app/android-runtime/scripts/build-final-release-apk.sh"
rc_script="$repo_root/app/android-runtime/scripts/build-release-candidate-apk.sh"
hygiene_script="$repo_root/tests/android/check_release_hygiene.py"
acceptance_script="$repo_root/tests/device/s59-v1-release-acceptance.py"
gate_doc="$repo_root/docs/product/ANDROID_V1_RELEASE_GATE.md"
product_readme="$repo_root/docs/product/README.md"

fail() {
  echo "S59 release gate contract FAILED: $*" >&2
  exit 1
}

for path in "$final_script" "$rc_script" "$hygiene_script" "$acceptance_script" "$gate_doc" "$product_readme"; do
  [[ -f "$path" ]] || fail "missing required release gate artifact: $path"
done

# 1. Syntax checks on scripts (without leaving __pycache__ bytecode in checkout)
bash -n "$final_script" || fail "syntax error in $final_script"
bash -n "$rc_script" || fail "syntax error in $rc_script"
PYTHONDONTWRITEBYTECODE=1 python3 -B -c \
  "import pathlib, sys; compile(pathlib.Path(sys.argv[1]).read_text('utf-8'), sys.argv[1], 'exec')" \
  "$hygiene_script" || fail "syntax error in $hygiene_script"
PYTHONDONTWRITEBYTECODE=1 python3 -B -c \
  "import pathlib, sys; compile(pathlib.Path(sys.argv[1]).read_text('utf-8'), sys.argv[1], 'exec')" \
  "$acceptance_script" || fail "syntax error in $acceptance_script"

# 2. Fail-closed verification: build-final-release-apk.sh must reject missing env vars
# and must never create a keystore or fallback signing artifact.
tmp_dir="$(mktemp -d)"
trap 'rm -rf -- "$tmp_dir"' EXIT

if env -u ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE \
       -u ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS \
       -u ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE \
       -u ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out" \
       bash "$final_script" --apk-only >"$tmp_dir/fail1.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded without signing inputs"
fi
grep -q "missing final release signing input: ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE" "$tmp_dir/fail1.log" || \
  fail "unexpected fail-closed message when keystore env var is unset: $(cat "$tmp_dir/fail1.log")"
[[ ! -e "$tmp_dir/out" ]] || fail "fail-closed signing check unexpectedly created output directory"

# Also reject non-existent keystore, unset alias, missing/nonexistent store pass, and nonexistent key pass
if env ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE="$tmp_dir/nonexistent.jks" \
       ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS="prod" \
       ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE="$tmp_dir/nonexistent.pass" \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out2" \
       bash "$final_script" --apk-only >"$tmp_dir/fail2.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded with nonexistent keystore"
fi
grep -q "missing final release signing keystore" "$tmp_dir/fail2.log" || \
  fail "unexpected error for missing keystore file: $(cat "$tmp_dir/fail2.log")"
[[ ! -e "$tmp_dir/nonexistent.jks" ]] || fail "build-final-release-apk.sh fabricated a keystore file"

dummy_ks="$tmp_dir/dummy.jks"
dummy_pass="$tmp_dir/dummy.pass"
: > "$dummy_ks"
: > "$dummy_pass"

if env -u ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS \
       -u ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE \
       ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE="$dummy_ks" \
       ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE="$dummy_pass" \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out3" \
       bash "$final_script" --apk-only >"$tmp_dir/fail3.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded without signing alias"
fi
grep -q "missing final release signing input: ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS" "$tmp_dir/fail3.log" || \
  fail "unexpected error for missing alias: $(cat "$tmp_dir/fail3.log")"

if env -u ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE \
       -u ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE \
       ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE="$dummy_ks" \
       ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS="prod" \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out4" \
       bash "$final_script" --apk-only >"$tmp_dir/fail4.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded without store pass file env"
fi
grep -q "missing final release signing input: ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE" "$tmp_dir/fail4.log" || \
  fail "unexpected error for missing store pass env: $(cat "$tmp_dir/fail4.log")"

if env ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE="$dummy_ks" \
       ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS="prod" \
       ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE="$tmp_dir/no-store.pass" \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out5" \
       bash "$final_script" --apk-only >"$tmp_dir/fail5.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded with nonexistent store pass file"
fi
grep -q "missing final release signing store password file" "$tmp_dir/fail5.log" || \
  fail "unexpected error for nonexistent store pass file: $(cat "$tmp_dir/fail5.log")"

if env ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE="$dummy_ks" \
       ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS="prod" \
       ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE="$dummy_pass" \
       ANDROID_RUNTIME_RELEASE_KEY_PASS_FILE="$tmp_dir/no-key.pass" \
       SAKAMOTO_ANDROID_APK_OUTPUT_DIR="$tmp_dir/out6" \
       bash "$final_script" --apk-only >"$tmp_dir/fail6.log" 2>&1; then
  fail "build-final-release-apk.sh unexpectedly succeeded with nonexistent key pass file"
fi
grep -q "missing final release signing key password file" "$tmp_dir/fail6.log" || \
  fail "unexpected error for nonexistent key pass file: $(cat "$tmp_dir/fail6.log")"

# 3. Release manifest must stay zero-backdoor (no DebugControlActivity, no debuggable=true)
main_manifest="$repo_root/app/android-runtime/src/main/AndroidManifest.xml"
grep -q "MainActivity" "$main_manifest" || fail "main manifest missing MainActivity"
if grep -q "DebugControlActivity" "$main_manifest"; then
  fail "main manifest must not declare DebugControlActivity"
fi
if grep -q 'android:debuggable="true"' "$main_manifest"; then
  fail "main manifest must not set android:debuggable=true"
fi

# 4. Release gate doc must document required sections and must not contain placeholders
for needle in \
  "SAKAMOTO-59" \
  "build-final-release-apk.sh" \
  "build-release-candidate-apk.sh" \
  "check_release_hygiene.py" \
  "apksigner verify" \
  "s59-v1-release-acceptance.py" \
  "ANDROID_RUNTIME_RELEASE_SIGNING_KEYSTORE" \
  "ANDROID_RUNTIME_RELEASE_SIGNING_ALIAS" \
  "ANDROID_RUNTIME_RELEASE_STORE_PASS_FILE" \
  "DebugControlActivity" \
  "Pixel 6a"; do
  grep -q "$needle" "$gate_doc" || fail "release gate doc missing required token: $needle"
done

if grep -q "PENDING_UPDATE" "$gate_doc"; then
  fail "release gate doc still contains PENDING_UPDATE placeholder"
fi

grep -q "ANDROID_V1_RELEASE_GATE.md" "$product_readme" || \
  fail "docs/product/README.md does not link ANDROID_V1_RELEASE_GATE.md"

# 5. Repository hygiene: ensure no production/ephemeral keystore or signing pass files are tracked
if git -C "$repo_root" ls-files | grep -E '\.(jks|keystore|p12|pfx)$|signing.*pass' >/dev/null; then
  fail "tracked keystore or signing password files found in repository"
fi

echo "PASS: SAKAMOTO-59 Android v1 release gate contract verified"
