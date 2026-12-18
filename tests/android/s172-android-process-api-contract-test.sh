#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck source=../../tools/product/toolchain-env.sh
source "$repo_root/tools/product/toolchain-env.sh"
build_script="$repo_root/app/android-runtime/scripts/build-debug-apk.sh"
build_scripts=("$build_script" "$repo_root/app/android-runtime/scripts/lib/"*.sh "$repo_root/tools/product/toolchain-env.sh")
supervisor="$repo_root/app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/VppProcessSupervisor.java"

test -f "$build_script"
android_jar="${SAKAMOTO_S172_ANDROID_JAR:-${ANDROID_JAR:-}}"
if [[ -z "$android_jar" ]]; then
  android_jar="$(sakamoto_resolve_android_jar)"
fi
test -f "$android_jar"
sakamoto_resolve_jdk
java_home="$JDK_JAVA_HOME"
java_bin="$JDK_JAVA_BIN"
javac_bin="$JDK_JAVAC_BIN"

# A partial SDK can supply D8 even when it lacks aapt2 and dexdump.
resolve_sdk_d8() {
  local dir
  if [[ -n "${SAKAMOTO_ANDROID_BUILD_TOOLS:-${ANDROID_BUILD_TOOLS:-}}" ]]; then
    sakamoto_resolve_android_build_tools || return 1
    dir="$SAKAMOTO_ANDROID_BUILD_TOOLS"
  else
    sakamoto_resolve_android_sdk_root || return 1
    dir="$(_sakamoto_pick_highest_dir "$ANDROID_SDK_ROOT/build-tools" lib/d8.jar)" ||
      dir="$(_sakamoto_pick_highest_dir "$ANDROID_SDK_ROOT/build-tools" d8)" || return 1
  fi
  if [[ -f "$dir/lib/d8.jar" ]]; then
    d8_jar="$dir/lib/d8.jar"
  else
    d8="$(SAKAMOTO_ANDROID_BUILD_TOOLS="$dir" sakamoto_resolve_android_build_tool d8)"
  fi
}

d8_jar="${SAKAMOTO_S172_D8_JAR:-${D8_JAR:-${SAKAMOTO_ANDROID_D8_JAR:-}}}"
d8="${SAKAMOTO_S172_D8:-${SAKAMOTO_ANDROID_D8:-}}"
if [[ -z "$d8_jar" && -z "$d8" ]] && ! resolve_sdk_d8 2>/dev/null; then
  # As in sakamoto_resolve_android_jar, HOME may be a temporary host gate.
  account_home="$(getent passwd "$EUID" | cut -d: -f6)" || account_home=""
  for tree in "${ANDROID_BUILD_TOP:-}" "${HOME:-}/android/lineage" "$account_home/android/lineage"; do
    if [[ -n "$tree" && -f "$tree/prebuilts/sdk/tools/linux/lib/d8.jar" ]]; then
      d8_jar="$tree/prebuilts/sdk/tools/linux/lib/d8.jar"
      break
    fi
  done
fi
if [[ -n "$d8_jar" ]]; then
  [[ -f "$d8_jar" ]] || { echo "D8 jar not found: $d8_jar" >&2; exit 1; }
  d8_command=("$java_bin" -cp "$d8_jar" com.android.tools.r8.D8)
elif [[ -x "$d8" ]]; then
  d8_command=("$d8")
else
  echo "D8 not found: set SAKAMOTO_S172_D8_JAR or SAKAMOTO_S172_D8." >&2
  exit 1
fi

# The API boundary is enforced by javac's Android boot class path.  There is
# no DEX parser or artifact-text gate in either the builder or this contract.
if rg -n -i 'dexdump|check-android-process-api|javap_bin|class_dump' \
    "$build_script" "$repo_root/app/android-runtime/scripts"; then
  echo "the Android build still contains a removed artifact parser/gate" >&2
  exit 1
fi
test ! -e "$repo_root/app/android-runtime/scripts/check-android-process-api.py"
test ! -e "$repo_root/app/android-runtime/scripts/check-android-process-api.sh"

# Keep the production seam explicit and reviewable: one JDK is selected, its
# java.home supplies every JDK tool, and Android's jar is the only boot-class-
# path input.  The LambdaMetafactory class is a compiler-only signature needed
# to lower Java 8 lambdas; it is not packaged.
# Match literal build-script expressions, without expanding them here.
# shellcheck disable=SC2016
{
  grep -Fq 'launcher="$(command -v java)"' "${build_scripts[@]}"
  grep -Fq 'java_home="$("$launcher" -XshowSettings:properties -version' "${build_scripts[@]}"
  grep -Fq 'JDK_JAVA_BIN="$JDK_JAVA_HOME/bin/java"' "${build_scripts[@]}"
  grep -Fq 'JDK_JAVAC_BIN="$JDK_JAVA_HOME/bin/javac"' "${build_scripts[@]}"
  grep -Fq 'javac_support_jar' "${build_scripts[@]}"
  grep -Fq 'javac_classpath="$android_jar:$javac_support_jar' "${build_scripts[@]}"
  grep -Fq -- '-source 8 -target 8' "${build_scripts[@]}"
  grep -Fq -- '-bootclasspath "$android_jar"' "${build_scripts[@]}"
  grep -Fq -- '-classpath "$javac_classpath"' "${build_scripts[@]}"
  grep -Fq -- '-verbose' "${build_scripts[@]}"
  grep -Fq 'javac.verbose.log' "${build_scripts[@]}"
  grep -Fq 'if ((${#d8_outputs[@]} != 1))' "${build_scripts[@]}"
  grep -Fq 'D8 produced unexpected classes*.dex output' "${build_scripts[@]}"
}

grep -Fq 'new ProcessBuilder(vpp.getPath()' "$supervisor"
grep -Fq 'process.getOutputStream().close();' "$supervisor"

base_dir="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-172-process-api.XXXXXX")"
trap 'rm -rf -- "$base_dir"' EXIT
work_dir="$base_dir/path with spaces"
classes_dir="$work_dir/classes"
dex_dir="$work_dir/dex"
mkdir -p "$classes_dir" "$dex_dir"

jimage_bin="$java_home/bin/jimage"
jar_bin="$java_home/bin/jar"
for tool_path in "$java_bin" "$javac_bin" "$jimage_bin" "$jar_bin"; do
  test -x "$tool_path"
done
test -f "$java_home/lib/modules"

mkdir -p "$work_dir/javac-support"
"$jimage_bin" extract --dir="$work_dir/javac-support" \
  --include "glob:**/java/lang/invoke/LambdaMetafactory.class" \
  "$java_home/lib/modules" >/dev/null
"$jar_bin" cf "$work_dir/javac-support.jar" \
  -C "$work_dir/javac-support/java.base" \
  java/lang/invoke/LambdaMetafactory.class
# NSH uses Java 17. Only its compiled classes join the app's ordinary class path.
nsh_stage="$work_dir/nsh-java"
python3 -B "$repo_root/app/android-runtime/scripts/stage-nsh-java.py" \
  --manifest "$repo_root/crates/sakamoto-ui-android/Cargo.toml" --output "$nsh_stage"
mapfile -t nsh_sources < <(find "$nsh_stage" -type f -name '*.java' -print | sort)
((${#nsh_sources[@]} > 0))
"$javac_bin" -encoding UTF-8 -Xlint:-options --release 17 \
  -classpath "$android_jar" -d "$classes_dir" "${nsh_sources[@]}"
javac_classpath="$android_jar:$work_dir/javac-support.jar:$classes_dir"

# This function is deliberately the same javac seam as the product builder:
# Java 8 syntax/bytecode, Android public stubs as boot classes, and the
# compiler-only LambdaMetafactory support on the ordinary class path.  It makes
# every positive and negative compile below use the same boundary.
compile_android_java() {
  "$javac_bin" -encoding UTF-8 -Xlint:-options -source 8 -target 8 \
    -bootclasspath "$android_jar" -classpath "$javac_classpath" "$@"
}

# The complete Android source tree must compile with the same boundary.  Keep
# verbose output as evidence that Process was loaded from android.jar; this is
# a test observation, not a product-build gate on javac's unstable log text.
mapfile -t sources < <(find "$repo_root/app/android-runtime/src/main/java" \
  "$repo_root/app/android-runtime/src/release/java" \
  -type f -name '*.java' -print | sort)
((${#sources[@]} > 0))
if ! compile_android_java -verbose -d "$classes_dir" "${sources[@]}" \
    >"$work_dir/javac.log" 2>&1; then
  cat "$work_dir/javac.log" >&2
  exit 1
fi
grep -Fq "$android_jar(/java/lang/Process.class)" "$work_dir/javac.log"
if grep -Fq '/modules/java.base/java/lang/Process.class' "$work_dir/javac.log"; then
  echo "complete Android source compile used host java.base for Process" >&2
  exit 1
fi

# Exercise the supported Process surface directly.  These methods are API 1
# or API 26 and therefore compile for the product's API-31 minimum.
printf '%s\n' \
  'import java.util.concurrent.TimeUnit;' \
  '' \
  'final class LegalProcessApi {' \
  '  static boolean alive(Process process) {' \
  '    return process.isAlive();' \
  '  }' \
  '' \
  '  static int waitFor(Process process) throws InterruptedException {' \
  '    return process.waitFor();' \
  '  }' \
  '' \
  '  static boolean waitForBounded(Process process) throws InterruptedException {' \
  '    return process.waitFor(1L, TimeUnit.MILLISECONDS);' \
  '  }' \
  '' \
  '  static void destroy(Process process) {' \
  '    process.destroy();' \
  '  }' \
  '}' >"$work_dir/LegalProcessApi.java"
compile_android_java -d "$classes_dir" "$work_dir/LegalProcessApi.java"

# D8 is still the official Java-to-DEX step.  The product intentionally keeps
# a single-dex output policy, but no DEX bytes are inspected here.
mapfile -t class_files < <(find "$classes_dir" -type f -name '*.class' -print | sort)
((${#class_files[@]} > 0))
"${d8_command[@]}" --lib "$android_jar" \
  --min-api 31 --output "$dex_dir" "${class_files[@]}"
mapfile -t dex_outputs < <(find "$dex_dir" -mindepth 1 -maxdepth 1 -print | sort)
test "${#dex_outputs[@]}" -eq 1
test "${dex_outputs[0]}" = "$dex_dir/classes.dex"

compile_rejected_source() {
  local label="$1"
  local expected_symbol="$2"
  local source_file="$3"
  local output_dir="$4"
  local log_file="$5"
  mkdir -p "$output_dir"
  if compile_android_java -d "$output_dir" "$source_file" >"$log_file" 2>&1; then
    echo "$label unexpectedly compiled against Android public stubs" >&2
    exit 1
  fi
  grep -Fq 'cannot find symbol' "$log_file"
  grep -Eq "symbol:[[:space:]]+${expected_symbol}" "$log_file"
}

# Each forbidden source must fail at the source/API boundary itself.  Assert
# the javac diagnostic identifies the missing class or method, so a typo or an
# unrelated syntax error cannot satisfy this contract.
cat >"$work_dir/BadProcessPid.java" <<'EOF'
final class BadProcessPid {
  static long value(Process process) {
    return process.pid();
  }
}
EOF
compile_rejected_source "Process.pid()" 'method pid\(\)' \
  "$work_dir/BadProcessPid.java" "$work_dir/bad-pid" "$work_dir/bad-pid.log"

cat >"$work_dir/BadProcessToHandle.java" <<'EOF'
final class BadProcessToHandle {
  static Object value(Process process) {
    return process.toHandle();
  }
}
EOF
compile_rejected_source "Process.toHandle()" 'method toHandle\(\)' \
  "$work_dir/BadProcessToHandle.java" "$work_dir/bad-to-handle" \
  "$work_dir/bad-to-handle.log"

cat >"$work_dir/BadProcessHandle.java" <<'EOF'
final class BadProcessHandle {
  ProcessHandle value;
}
EOF
compile_rejected_source "ProcessHandle" 'class ProcessHandle' \
  "$work_dir/BadProcessHandle.java" "$work_dir/bad-process-handle" \
  "$work_dir/bad-process-handle.log"

echo "sakamoto-172 Android Process API contract: PASS (Android javac boundary + D8 single-dex)"
