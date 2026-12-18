#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.
# Stage variables are scoped by the caller and shared across sourced functions.
# shellcheck disable=SC2154

# Stage the exact Git tree named by the checked revision, not the contents of
# a mutable working directory. Share the APK helper's exclusions and rewrites.
stage_nsh_java_sources() {
  local output_dir="$1" revision="$2"
  python3 -B - "$repo_root/app/android-runtime/scripts/stage-nsh-java.py" \
    "${CARGO_HOME:-$HOME/.cargo}/git/db" "$revision" "$output_dir" <<'PYTHON'
import io
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile

helper, databases, revision, output = sys.argv[1:]
rules = runpy.run_path(helper)
for db in sorted(Path(databases).glob("nsh-*")):
    git = ["git", "--no-replace-objects", "--git-dir", str(db)]
    tree = f"{revision}:crates/nsh-platform-android/java"
    if subprocess.run([*git, "cat-file", "-e", tree], stderr=subprocess.DEVNULL).returncode == 0:
        break
else:
    raise SystemExit(f"missing offline NSH Java sources at {revision} in {databases}")

archive = subprocess.check_output([*git, "archive", "--format=tar", tree])
out = Path(output)
if out.exists():
    shutil.rmtree(out)
with tarfile.open(fileobj=io.BytesIO(archive)) as files:
    for entry in files:
        path = Path(entry.name)
        if not entry.isfile() or path.suffix != ".java" or path.name in rules["EXCLUDED_FILES"]:
            continue
        if path.is_absolute() or ".." in path.parts:
            raise SystemExit(f"invalid NSH Java source path: {path}")
        content = files.extractfile(entry).read().decode("utf-8")
        target = out / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rules["strip_dev_hooks"](entry.name, content), encoding="utf-8")
PYTHON
}

compile_android_java_sources() {
  local android_jar="$1"
  local classes_dir="$2"
  local javac_support_dir="$3"
  local javac_support_jar="$4"
  local nsh_java_stage="$5"
  local source_sets="$6"
  local variant_source_set="$7"
  local nsh_javac_log="$8"
  local javac_log="$9"
  local verbose_mode="${10:-0}"

  local -a nsh_java_sources=()
  local -a android_java_sources=()
  mapfile -t nsh_java_sources < <(find "$nsh_java_stage" -type f -name '*.java' -print | sort)
  ((${#nsh_java_sources[@]} > 0)) || die "NSH Android Java runtime source tree is empty"
  mapfile -t android_java_sources < <(
    find "$source_sets/main/java" "$source_sets/$variant_source_set/java" -type f -name '*.java' -print | sort
  )
  ((${#android_java_sources[@]} > 0)) || die "Android Java source tree is empty"

  mkdir -p -- "$classes_dir" "$javac_support_dir"
  # Android's platform stub omits LambdaMetafactory.metafactory, which javac
  # needs solely to lower Java-8 lambdas.  Add that compiler-only signature
  # from this JDK's module image on the ordinary compiler class path while
  # keeping every Android API class, including java.lang.Process, on the sole
  # Android boot class path. The support class is never packaged.
  "$JDK_JIMAGE_BIN" extract --dir="$javac_support_dir" \
    --include "glob:**/java/lang/invoke/LambdaMetafactory.class" \
    "$JDK_JAVA_HOME/lib/modules" >/dev/null || \
    die "cannot extract the javac LambdaMetafactory support class"
  [[ -f "$javac_support_dir/java.base/java/lang/invoke/LambdaMetafactory.class" ]] || \
    die "javac LambdaMetafactory support class was not extracted"
  "$JDK_JAR_BIN" cf "$javac_support_jar" -C "$javac_support_dir/java.base" \
    java/lang/invoke/LambdaMetafactory.class || \
    die "cannot package the javac LambdaMetafactory support class"

  if ! "$JDK_JAVAC_BIN" -encoding UTF-8 -Xlint:-options --release 17 \
      -classpath "$android_jar" \
      -d "$classes_dir" "${nsh_java_sources[@]}" >"$nsh_javac_log" 2>&1; then
    if [[ "$verbose_mode" == 1 ]]; then
      sed -n '1,160p' "$nsh_javac_log" >&2
      tail -160 "$nsh_javac_log" >&2
      die "NSH Android Java compilation failed; see $nsh_javac_log"
    fi
    cat "$nsh_javac_log" >&2
    die "NSH Android Java compilation failed"
  fi

  local javac_classpath="$android_jar:$javac_support_jar:$classes_dir"
  local -a extra_flags=()
  if [[ "$verbose_mode" == 1 ]]; then
    extra_flags=(-verbose)
  fi
  # -source/-target select Java language/class-file compatibility only.  The
  # boot class path must explicitly point at Android's platform stub or JDK17
  # java.base can leak host-only methods into the generated class files. The
  # verbose log is diagnostic evidence only; its format is not a build gate.
  if ! "$JDK_JAVAC_BIN" -encoding UTF-8 -Xlint:-options -source 8 -target 8 \
      -bootclasspath "$android_jar" -classpath "$javac_classpath" \
      "${extra_flags[@]}" -d "$classes_dir" "${android_java_sources[@]}" >"$javac_log" 2>&1; then
    if [[ "$verbose_mode" == 1 ]]; then
      sed -n '1,160p' "$javac_log" >&2
      tail -160 "$javac_log" >&2
      die "Android Java compilation failed; see $javac_log"
    fi
    cat "$javac_log" >&2
    die "Android Java compilation failed"
  fi

  COMPILED_NSH_JAVA_COUNT="${#nsh_java_sources[@]}"
  COMPILED_ANDROID_JAVA_COUNT="${#android_java_sources[@]}"
}

check_java_only() {
  local android_jar
  android_jar="$(resolve_android_jar_path)"
  resolve_jdk_toolchain

  local source_sets="$repo_root/app/android-runtime/src"
  local variant_source_set="release"
  if [[ "$build_variant" == debug ]]; then
    variant_source_set="debug"
  fi

  local check_dir="$1"
  local nsh_java_stage="$check_dir/nsh-java"
  local classes_dir="$check_dir/classes"
  local javac_support_dir="$check_dir/javac-support"
  local javac_support_jar="$check_dir/javac-support.jar"
  local nsh_javac_log="$check_dir/nsh-javac.log"
  local javac_log="$check_dir/javac.log"

  local nsh_git_rev
  nsh_git_rev="$(nsh_java_revision)"
  stage_nsh_java_sources "$nsh_java_stage" "$nsh_git_rev"
  compile_android_java_sources \
    "$android_jar" "$classes_dir" "$javac_support_dir" "$javac_support_jar" \
    "$nsh_java_stage" "$source_sets" "$variant_source_set" \
    "$nsh_javac_log" "$javac_log" 0

  local -a class_files=()
  mapfile -t class_files < <(find "$classes_dir" -type f -name '*.class' -print | sort)
  ((${#class_files[@]} > 0)) || die "Android Java compilation produced no classes"

  echo "mode=check-java"
  echo "variant=$build_variant"
  echo "sourceSet=$variant_source_set"
  echo "nshJavaSources=$COMPILED_NSH_JAVA_COUNT"
  echo "androidJavaSources=$COMPILED_ANDROID_JAVA_COUNT"
  echo "compiledClasses=${#class_files[@]}"
}

# Outputs consumed by the next stage.
# shellcheck disable=SC2034
resolve_d8() {
  [[ -f "$java_home/lib/modules" ]] || \
    die "JDK module image is missing from java.home: $java_home/lib/modules"
  if [[ -f "$d8_jar" ]]; then
    d8_command=("$java_bin" -cp "$d8_jar" com.android.tools.r8.D8)
    d8_identity="$d8_jar"
  else
    d8_command=("$d8")
    d8_identity="$d8"
  fi
}

compile_apk_bytecode() {
  local classes_dir
  local javac_log
  local javac_support_dir
  local javac_support_jar
  local -a class_files
  local -a d8_outputs
  local -a bytecode_state_command
  local bytecode_cache
  local nsh_javac_log
  prepare_bytecode_cache_command
  if [[ "$PRODUCT_BUILD_CACHE_STATE" == "hot" ]] && "${bytecode_state_command[@]}" check; then
    echo "bytecodeCompile=reuse"
  else
    echo "bytecodeCompile=javac+d8"
    # Failed or changed input builds cannot retain classes from deleted sources.
    rm -rf -- "$bytecode_cache"
    mkdir -p -- "$classes_dir" "$dex_dir"
    javac_support_dir="$bytecode_cache/javac-support"
    javac_support_jar="$bytecode_cache/javac-support.jar"
    nsh_javac_log="$bytecode_cache/nsh-javac.verbose.log"
    javac_log="$bytecode_cache/javac.verbose.log"
    compile_android_java_sources \
      "$android_jar" "$classes_dir" "$javac_support_dir" "$javac_support_jar" \
      "$nsh_java_stage" "$source_sets" "$variant_source_set" \
      "$nsh_javac_log" "$javac_log" 1
    mapfile -t class_files < <(find "$classes_dir" -type f -name '*.class' -print | sort)
    ((${#class_files[@]} > 0)) || die "Android Java compilation produced no classes"

    "${d8_command[@]}" --lib "$android_jar" --min-api "$android_api" \
      --output "$dex_dir" "${class_files[@]}"
    mapfile -t d8_outputs < <(find "$dex_dir" -mindepth 1 -maxdepth 1 -print | sort)
    if ((${#d8_outputs[@]} != 1)) || [[ "${d8_outputs[0]:-}" != "$dex_dir/classes.dex" ]]; then
      printf 'D8 output must contain only classes.dex; found:\n' >&2
      printf '  %s\n' "${d8_outputs[@]:-<none>}" >&2
      die "D8 produced unexpected classes*.dex output"
    fi

    "${bytecode_state_command[@]}" record
  fi
}
