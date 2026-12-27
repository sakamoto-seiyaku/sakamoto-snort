#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.
# Stage variables are scoped by the caller and shared across sourced functions.
# shellcheck disable=SC2154

validate_vpp_stage() {
  local runtime_library runtime_artifact header tool
  local stage_host_tools
  local stage_manifest
  local stage_marker
  local stage_path
  local forbidden_stage_path
  local source_head
  local source_status
  local measured_vpp_runtime_payload_bytes
  local measured_vpp_runtime_closure_sha256
  [[ -n "$vpp_source_dir" ]] || \
    die "stage-only requires SAKAMOTO_VPP_SOURCE_DIR at the pinned revision"
  [[ -d "$vpp_source_dir" ]] || \
    die "VPP source directory is missing: $vpp_source_dir"
  stage_dir="$(realpath -e "$stage_dir" 2>/dev/null)" || \
    die "VPP stage directory cannot be canonicalized: $stage_dir"
  case "${stage_dir,,}" in
    *experiments*|*poc*) die "stage-only refuses experiment/POC VPP inputs" ;;
  esac
  validate_product_stage_symlinks "$stage_dir"
  stage_marker="$stage_dir/.sakamoto-android-vpp-stage"
  stage_manifest="$stage_dir/android-vpp-stage.properties"
  [[ -f "$stage_marker" && ! -L "$stage_marker" ]] || \
    die "VPP stage is missing its owned marker"
  [[ "$(<"$stage_marker")" == "sakamoto-android-vpp-stage/v1" ]] || \
    die "VPP stage has an invalid owned marker"
  [[ -f "$stage_manifest" && ! -L "$stage_manifest" ]] || \
    die "VPP stage manifest is missing"
  require_stage_manifest_line() {
    local expected_line="$1"
    local value
    value="$(strict_manifest_value "$stage_manifest" "${expected_line%%=*}")"
    [[ "$value" == "${expected_line#*=}" ]] || die "VPP stage manifest mismatch: $expected_line"
  }
  require_stage_manifest_line "schema=sakamoto-android-vpp-stage/v1"
  require_stage_manifest_line "revision=$expected_revision"
  require_stage_manifest_line "profile=android-api31-arm64"
  require_stage_manifest_line "api=31"
  require_stage_manifest_line "abi=arm64-v8a"
  require_stage_manifest_line "binary=bin/vpp"
  require_stage_manifest_line "libraries=lib"
  require_stage_manifest_line "headers=include"
  require_stage_manifest_line "hostTools=host-tools"
  vpp_patch_series_count="$(strict_manifest_value "$stage_manifest" patchSeriesCount)"
  vpp_patch_series_sha256="$(strict_manifest_value "$stage_manifest" patchSeriesSha256)"
  vpp_core_patch_series_count="$(strict_manifest_value "$stage_manifest" corePatchSeriesCount)"
  vpp_core_patch_series_sha256="$(strict_manifest_value "$stage_manifest" corePatchSeriesSha256)"
  vpp_profile="$(strict_manifest_value "$stage_manifest" profile)"
  vpp_runtime_payload_bytes="$(strict_manifest_value "$stage_manifest" runtimePayloadBytes)"
  vpp_runtime_closure_sha256="$(strict_manifest_value "$stage_manifest" runtimeClosureSha256)"
  [[ "$vpp_patch_series_count" =~ ^[1-9][0-9]*$ ]] || \
    die "VPP stage manifest has an invalid patch series count"
  [[ "$vpp_patch_series_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "VPP stage manifest has an invalid patch series hash"
  [[ "$vpp_patch_series_count" == "$expected_vpp_patch_series_count" ]] || \
    die "VPP stage manifest has an unexpected patch series count"
  [[ "$vpp_patch_series_sha256" == "$expected_vpp_patch_series_sha256" ]] || \
    die "VPP stage manifest has an unexpected patch series hash"
  [[ "$vpp_core_patch_series_count" == \
       "$expected_vpp_core_patch_series_count" ]] || \
    die "VPP stage manifest has an unexpected common-core patch count"
  [[ "$vpp_core_patch_series_sha256" == \
       "$expected_vpp_core_patch_series_sha256" ]] || \
    die "VPP stage manifest has an unexpected common-core patch hash"
  [[ "$vpp_profile" == android-api31-arm64 ]] || \
    die "VPP stage manifest has an unexpected profile"
  [[ "$vpp_runtime_payload_bytes" =~ ^[1-9][0-9]*$ ]] || \
    die "VPP stage manifest has an invalid runtime payload size"
  [[ "$vpp_runtime_closure_sha256" =~ ^[[:xdigit:]]{64}$ ]] || \
    die "VPP stage manifest has an invalid runtime closure hash"
  measured_vpp_runtime_payload_bytes="$(
    du -sb -- "$stage_dir/bin" "$stage_dir/lib" |
      awk '{ total += $1 } END { print total }'
  )"
  [[ "$vpp_runtime_payload_bytes" == "$measured_vpp_runtime_payload_bytes" ]] || \
    die "VPP stage runtime payload size does not match its artifact closure"
  measured_vpp_runtime_closure_sha256="$(
    {
      sha256sum <"$stage_dir/bin/vpp"
      for runtime_artifact in "${vpp_runtime_libraries[@]}"; do
        sha256sum <"$stage_dir/lib/$runtime_artifact"
      done
    } | awk '{ print $1 }' | sha256sum | awk '{ print $1 }'
  )"
  [[ "$vpp_runtime_closure_sha256" == "$measured_vpp_runtime_closure_sha256" ]] || \
    die "VPP stage runtime closure hash does not match its artifacts"
  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*nfqueue*|*hev*|*sucre*)
        forbidden_stage_path="$stage_path"
        die "stage-only refuses POC/experiment artifact: $forbidden_stage_path"
        ;;
    esac
  done < <(cd "$stage_dir" && find . -mindepth 1 -print0)
  stage_include_dir="$stage_dir/include"
  stage_host_tools="$stage_dir/host-tools"
  [[ -d "$stage_include_dir" ]] || die "VPP stage include directory is missing"
  [[ -x "$stage_host_tools/vppapigen" ]] || \
    die "VPP stage host tool vppapigen is missing"
  [[ -f "$stage_host_tools/vapi_c_gen.py" &&
     -f "$stage_host_tools/vapi_cpp_gen.py" ]] || \
    die "VPP stage VAPI generators are missing"
  for header in \
    vppinfra/clib.h \
    vlib/vlib.h \
    vlibapi/api.h \
    vlibmemory/api.h \
    vnet/plugin/plugin.h \
    vnet/vnet.h \
    vpp/app/version.h; do
    [[ -f "$stage_include_dir/$header" ]] || \
      die "VPP stage include is missing: $header"
  done
  for runtime_library in "${vpp_runtime_libraries[@]}"; do
    [[ -f "$stage_dir/lib/$runtime_library" ||
       -L "$stage_dir/lib/$runtime_library" ]] || \
      die "VPP stage runtime library is missing: $runtime_library"
  done
  vpp_source_dir="$(realpath -e "$vpp_source_dir" 2>/dev/null)" || \
    die "VPP source directory cannot be canonicalized"
  case "${vpp_source_dir,,}" in
    *experiments*|*poc*) die "stage-only refuses experiment/POC VPP inputs" ;;
  esac
  [[ -d "$ndk_root" ]] || die "Android NDK directory is missing: $ndk_root"
  [[ "$android_api" == "31" ]] || \
    die "only Android API 31 is supported by the product stage"

  if ! command -v git >/dev/null 2>&1; then
    die "git is required to audit the pinned VPP checkout"
  fi
  if ! source_head="$(git -C "$vpp_source_dir" rev-parse HEAD 2>/dev/null)"; then
    die "VPP source directory is not a Git checkout: $vpp_source_dir"
  fi
  [[ "$source_head" == "$expected_revision" ]] || \
    die "VPP source checkout is not at pinned revision $expected_revision"
  source_status="$(git -C "$vpp_source_dir" status --porcelain 2>/dev/null)" || \
    die "cannot inspect VPP source checkout status: $vpp_source_dir"
  [[ -z "$source_status" ]] || \
    die "VPP source checkout must be clean: $vpp_source_dir"

  [[ -f "$vpp_source_dir/src/cmake/VPPConfig.cmake" ]] || \
    die "pinned VPP CMake integration is missing"
  vpp_apigen="$stage_host_tools/vppapigen"
  vapi_c_gen="$stage_host_tools/vapi_c_gen.py"
  vapi_cpp_gen="$stage_host_tools/vapi_cpp_gen.py"

  [[ -f "$toolchain_file" ]] || \
    die "Android NDK CMake toolchain is missing: $toolchain_file"
  [[ -x "$android_clang" ]] || \
    die "Android arm64 clang is missing: $android_clang"
  [[ -x "$llvm_ar" ]] || die "Android LLVM archiver is missing: $llvm_ar"
  [[ -x "$llvm_readelf" ]] || die "Android LLVM readelf is missing: $llvm_readelf"
  [[ -x "$llvm_strip" ]] || die "Android LLVM strip is missing: $llvm_strip"
  for tool in cmake ninja cargo rustc file readelf; do
    command -v "$tool" >/dev/null 2>&1 || die "required build tool is missing: $tool"
  done

  [[ -f "$stage_dir/lib/libvapiclient.so" ]] || \
    die "VPP stage is missing the VAPI client library"
  if ! compgen -G "$stage_dir/lib/*.so" >/dev/null; then
    die "VPP stage has no core shared libraries"
  fi
}

cmake_android_toolchain_matches() {
  local cmake_build_dir="$1"
  local expected_ndk="$2"
  local expected_toolchain="$3"
  local expected_abi="${4:-arm64-v8a}"
  local expected_api="${5:-${android_api:-31}}"
  local audit_dir="$repo_root/tools/product"
  PYTHONDONTWRITEBYTECODE=1 "$python_bin" -B - \
    "$cmake_build_dir" "$expected_ndk" "$expected_toolchain" "$expected_abi" "$expected_api" "$audit_dir" <<'PY'
from pathlib import Path
import os
import re
import shutil
import sys

# Exit codes:
#   0  = confirmed effective toolchain match
#   10 = confirmed toolchain mismatch (caller may reset narrow slot subdir)
#   2  = inspection / permission / parse / tool failure (caller must NOT delete cache)
# Precedence invariant: ANY inspection error ALWAYS dominates mismatch (exit 2, never delete).
MISMATCH_RC = 10
INSPECT_ERR_RC = 2

build_dir = Path(sys.argv[1])
expected_abi = sys.argv[4].strip()
expected_api = sys.argv[5].strip()
audit_dir = sys.argv[6]
if audit_dir not in sys.path:
    sys.path.insert(0, audit_dir)

try:
    import ninja_cmd_audit as nca
except Exception as exc:
    sys.stderr.write(f"failed importing ninja_cmd_audit from {audit_dir}: {exc}\n")
    raise SystemExit(INSPECT_ERR_RC)

try:
    expected_ndk = Path(sys.argv[2]).resolve()
    expected_toolchain = Path(sys.argv[3]).resolve()
except OSError as exc:
    sys.stderr.write(f"toolchain path resolution error: {exc}\n")
    raise SystemExit(INSPECT_ERR_RC)

cache_path = build_dir / "CMakeCache.txt"
rules_path = build_dir / "CMakeFiles" / "rules.ninja"
ninja_path = build_dir / "build.ninja"
try:
    has_required = cache_path.is_file() and rules_path.is_file() and ninja_path.is_file()
except OSError as exc:
    sys.stderr.write(f"failed inspecting CMake/Ninja metadata paths: {exc}\n")
    raise SystemExit(INSPECT_ERR_RC)
if not has_required:
    sys.stderr.write(f"incomplete CMake/Ninja metadata in {build_dir}; refusing mismatch reset\n")
    raise SystemExit(INSPECT_ERR_RC)

_ABI_TARGET_RES = {
    "arm64-v8a": re.compile(r"^aarch64-(?:none-)?linux-android(\d+)$"),
    "armeabi-v7a": re.compile(r"^armv7a?-(?:none-)?linux-androideabi(\d+)$"),
    "x86_64": re.compile(r"^x86_64-(?:none-)?linux-android(\d+)$"),
    "x86": re.compile(r"^i686-(?:none-)?linux-android(\d+)$"),
}
target_re = _ABI_TARGET_RES.get(expected_abi)
if target_re is None or not expected_api.isdigit():
    sys.stderr.write(f"unsupported expected ABI/API: abi={expected_abi!r} api={expected_api!r}\n")
    raise SystemExit(INSPECT_ERR_RC)

try:
    expected_sysroot = (expected_ndk / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "sysroot").resolve()
except OSError as exc:
    sys.stderr.write(f"failed resolving canonical NDK sysroot: {exc}\n")
    raise SystemExit(INSPECT_ERR_RC)

inspection_errors: list[str] = []
mismatch_reasons: list[str] = []


def resolve_path_checked(raw: str, *, base_dir: Path | None = None) -> Path | None:
    try:
        p = Path(raw)
        if not p.is_absolute() and base_dir is not None:
            p = base_dir / p
        return p.resolve()
    except OSError as exc:
        inspection_errors.append(f"failed resolving path {raw!r}: {exc}")
        return None


def norm_rel_path(raw: str, base_dir: Path) -> str | None:
    resolved = resolve_path_checked(raw, base_dir=base_dir)
    if resolved is None:
        return None
    try:
        return resolved.relative_to(build_dir.resolve()).as_posix()
    except ValueError:
        return resolved.as_posix()


def is_under_expected_ndk(resolved: Path) -> bool:
    return resolved == expected_ndk or expected_ndk in resolved.parents


def check_executable_identity(
    raw: str,
    *,
    label: str,
    cwd: Path | None = None,
    env_path_override: str | None = None,
    env_path_unset: bool = False,
    use_default_path: bool = False,
    allow_missing_foreign: bool = False,
) -> bool:
    """Validate an executable using the command's own cwd & PATH against expected NDK.

    - Missing/non-executable/unresolvable commands ALWAYS record an inspection error (exit 2)
      unless `allow_missing_foreign=True` (strictly for CMakeCache metadata of an uninstalled NDK;
      NEVER for effective compiler/linker/archiver executables!).
    - Confirmed real executables outside expected NDK record a mismatch (exit 10).
    """
    eff_cwd = cwd if cwd is not None else build_dir
    resolved, err = nca.resolve_stage_executable(
        raw,
        eff_cwd,
        env_path_override=env_path_override,
        env_path_unset=env_path_unset,
        use_default_path=use_default_path,
    )
    if resolved is None:
        if allow_missing_foreign and "/" in raw:
            cand = resolve_path_checked(raw, base_dir=eff_cwd)
            if cand is not None and not is_under_expected_ndk(cand):
                mismatch_reasons.append(f"{label} outside expected NDK: {raw} -> {cand}")
                return False
        inspection_errors.append(f"{label}: {err}")
        return False
    if not is_under_expected_ndk(resolved):
        mismatch_reasons.append(f"{label} outside expected NDK: {raw} -> {resolved}")
        return False
    return True


def is_canonical_ndk_sysroot(raw: str, *, base_dir: Path | None = None) -> bool | None:
    if not raw:
        return False
    resolved = resolve_path_checked(raw, base_dir=base_dir)
    if resolved is None:
        return None
    return resolved == expected_sysroot


def target_matches(triple: str) -> bool:
    m = target_re.match(triple.strip())
    return bool(m and m.group(1) == expected_api)


def arch_override_compatible(flag: str) -> bool:
    if expected_abi == "arm64-v8a":
        if flag in (
            "-m32", "-m16", "-mx32", "-mthumb", "-marm",
            "-mbig-endian", "-EB", "-mbe8", "-mbe32",
            "-Wl,-EB", "-Wl,--be8", "-mgeneral-regs-only",
        ):
            return False
        if flag in ("-m64", "-mlittle-endian", "-EL", "-Wl,-EL"):
            return True
        if flag.startswith("-arch "):
            return flag.split(" ", 1)[1].strip() in ("arm64", "aarch64")
        if flag.startswith("-march="):
            val = flag.split("=", 1)[1].lower()
            return val.startswith(("armv8", "armv9"))
        if flag.startswith("-mabi="):
            # Per NDK Clang `-###`, AArch64 default effective target ABI is `aapcs` (LP64).
            return flag.split("=", 1)[1].lower() in ("lp64", "aapcs")
        if flag.startswith("-mcpu="):
            return True
        return False
    return False


def check_audit_sysroots_and_targets(
    audit: nca.DriverAudit,
    *,
    cwd: Path,
    require_target: bool = False,
    require_sysroot: bool = False,
    is_compile_stage: bool = False,
) -> None:
    if audit.wrapper_errors:
        inspection_errors.append(f"wrapper error in Android build command: {audit.wrapper_errors}")
    if audit.response_files:
        inspection_errors.append(f"opaque response file in Android build command: {audit.response_files}")
    if audit.unresolved_shell_tokens:
        inspection_errors.append(f"unresolved shell expansion in Android build command: {audit.unresolved_shell_tokens}")
    if audit.opaque_forwarded:
        inspection_errors.append(f"opaque forwarded option in Android build command: {audit.opaque_forwarded}")
    if audit.unknown_flags:
        inspection_errors.append(f"unrecognized compiler/linker flag in Android build command: {audit.unknown_flags}")
    if audit.ambiguous_macro_flags:
        inspection_errors.append(f"ambiguous macro flag in Android build command: {audit.ambiguous_macro_flags}")
    # Stage-appropriate sysroot checking:
    # - On compile-only commands, ONLY compiler-applicable `audit.sysroots` satisfy `require_sysroot`;
    #   linker-only `-Wl,--sysroot` is unused/invalid on compile-only commands (inspection error)!
    # - On link commands, driver sysroots AND any explicit linker sysroots are checked separately.
    if is_compile_stage:
        if audit.linker_sysroots:
            inspection_errors.append(
                f"linker-only -Wl,--sysroot on compile-only command: {audit.linker_sysroots}"
            )
        if require_sysroot and not audit.sysroots:
            inspection_errors.append("missing explicit compiler --sysroot/-isysroot on Android compile command")
        for sr in audit.sysroots:
            sr_ok = is_canonical_ndk_sysroot(sr, base_dir=cwd)
            if sr_ok is False:
                mismatch_reasons.append(f"non-canonical NDK compiler sysroot: {sr}")
    else:
        if require_sysroot and not audit.sysroots:
            inspection_errors.append("missing explicit driver --sysroot/-isysroot on Android link command")
        for sr in audit.sysroots:
            sr_ok = is_canonical_ndk_sysroot(sr, base_dir=cwd)
            if sr_ok is False:
                mismatch_reasons.append(f"non-canonical NDK driver sysroot: {sr}")
        for sr in audit.linker_sysroots:
            sr_ok = is_canonical_ndk_sysroot(sr, base_dir=cwd)
            if sr_ok is False:
                mismatch_reasons.append(f"non-canonical NDK linker sysroot: {sr}")
    for sel_kind, sel_val in audit.linker_selectors:
        if sel_kind == "-fuse-ld":
            if sel_val in ("lld", "ld.lld"):
                continue
            if "/" in sel_val:
                if not nca.is_linker_binary_name(sel_val):
                    mismatch_reasons.append(f"non-linker binary in -fuse-ld={sel_val}")
                else:
                    check_executable_identity(
                        sel_val,
                        label=f"-fuse-ld={sel_val}",
                        cwd=cwd,
                        env_path_override=audit.env_path_override,
                        env_path_unset=audit.env_path_unset,
                        use_default_path=audit.use_default_path,
                    )
            else:
                mismatch_reasons.append(f"unapproved linker flavor -fuse-ld={sel_val}")
        elif sel_kind == "--ld-path":
            if not nca.is_linker_binary_name(sel_val):
                mismatch_reasons.append(f"non-linker binary in --ld-path={sel_val}")
            else:
                check_executable_identity(
                    sel_val,
                    label=f"--ld-path={sel_val}",
                    cwd=cwd,
                    env_path_override=audit.env_path_override,
                    env_path_unset=audit.env_path_unset,
                    use_default_path=audit.use_default_path,
                )
        elif sel_kind == "-B":
            resolved = resolve_path_checked(sel_val, base_dir=cwd)
            if resolved is not None and not is_under_expected_ndk(resolved):
                mismatch_reasons.append(f"-B search dir outside expected NDK: {sel_val}")
    for aflag in audit.arch_overrides:
        if not arch_override_compatible(aflag):
            mismatch_reasons.append(f"incompatible arch/ABI override: {aflag}")
    if audit.targets:
        if not target_matches(audit.targets[-1]):
            mismatch_reasons.append(f"target mismatch: {audit.targets[-1]}")
    elif require_target:
        inspection_errors.append("missing target triple on Android compiler/linker command")


# Phase 1: Inspect CMakeCache.txt (accumulate errors/mismatches without early exit)
cache_text = ""
try:
    cache_text = cache_path.read_text(encoding="utf-8", errors="replace")
except OSError as exc:
    inspection_errors.append(f"failed reading CMakeCache.txt: {exc}")

cache: dict[str, str] = {}
if cache_text:
    if not cache_text.endswith("\n\n"):
        inspection_errors.append(f"truncated CMakeCache.txt (missing canonical footer newline) in {build_dir}")
    _CACHE_ENTRY_RE = re.compile(r"^([A-Za-z0-9_./+-]+):([A-Za-z0-9_]+)=(.*)$")
    for lineno, line in enumerate(cache_text.rstrip("\n").split("\n"), 1):
        if not line or line.startswith(("//", "#")):
            continue
        m_entry = _CACHE_ENTRY_RE.match(line)
        if not m_entry:
            inspection_errors.append(f"malformed CMakeCache.txt line {lineno} in {build_dir}")
            continue
        k = m_entry.group(1)
        v = m_entry.group(3).strip()
        if k in cache and cache[k] != v:
            inspection_errors.append(f"conflicting duplicate CMakeCache.txt key {k} in {build_dir}")
            continue
        cache[k] = v
elif not inspection_errors:
    inspection_errors.append(f"empty CMakeCache.txt in {build_dir}")

_REQUIRED_CACHE_KEYS = (
    "CMAKE_TOOLCHAIN_FILE",
    "CMAKE_GENERATOR",
    "CMAKE_CACHEFILE_DIR",
    "CMAKE_NUMBER_OF_MAKEFILES",
    "CMAKE_COMMAND",
    "CMAKE_HOME_DIRECTORY",
    "CMAKE_PROJECT_NAME",
    "ANDROID_ABI",
    "ANDROID_PLATFORM",
    "CMAKE_UNAME",
    "CMAKE_VERBOSE_MAKEFILE-ADVANCED",
    "_CMAKE_LINKER_PUSHPOP_STATE_SUPPORTED",
)
missing_keys = [k for k in _REQUIRED_CACHE_KEYS if not cache.get(k)]
cache_declares_other_ndk = False
if missing_keys:
    inspection_errors.append(
        f"incomplete CMakeCache.txt in {build_dir} (missing {', '.join(missing_keys)})"
    )
else:
    tc_resolved = resolve_path_checked(cache["CMAKE_TOOLCHAIN_FILE"], base_dir=build_dir)
    if tc_resolved is not None and tc_resolved != expected_toolchain:
        mismatch_reasons.append(f"CMAKE_TOOLCHAIN_FILE mismatch: {tc_resolved}")
        cache_declares_other_ndk = True
    if cache.get("ANDROID_NDK"):
        ndk_resolved = resolve_path_checked(cache["ANDROID_NDK"], base_dir=build_dir)
        if ndk_resolved is not None and ndk_resolved != expected_ndk:
            mismatch_reasons.append(f"ANDROID_NDK mismatch: {ndk_resolved}")
            cache_declares_other_ndk = True
    if cache["ANDROID_ABI"] != expected_abi:
        mismatch_reasons.append(f"ANDROID_ABI mismatch: {cache['ANDROID_ABI']}")
    plat = cache["ANDROID_PLATFORM"]
    if plat not in (f"android-{expected_api}", expected_api):
        mismatch_reasons.append(f"ANDROID_PLATFORM mismatch: {plat}")
    for key in (
        "CMAKE_C_COMPILER",
        "CMAKE_CXX_COMPILER",
        "CMAKE_ASM_COMPILER",
        "CMAKE_C_COMPILER_AR",
        "CMAKE_C_COMPILER_RANLIB",
        "CMAKE_AR",
        "CMAKE_RANLIB",
    ):
        val = cache.get(key, "")
        if val:
            check_executable_identity(
                val,
                label=f"CMakeCache:{key}",
                cwd=build_dir,
                allow_missing_foreign=cache_declares_other_ndk,
            )

# Phase 2: Inspect ALL declared Ninja edges AND verify required target closure
graph = None
try:
    graph = nca.parse_ninja_build_dir(build_dir)
except nca.NinjaInspectionError as exc:
    inspection_errors.append(str(exc))
if graph is not None and graph.rspfile_hits:
    inspection_errors.append(f"unsupported Ninja rspfile declaration in {build_dir}: {graph.rspfile_hits}")

_COMPILE_RULE_MARKERS = ("C_COMPILER__", "CXX_COMPILER__", "ASM_COMPILER__")
_ARCHIVE_RULE_MARKERS = ("C_STATIC_LIBRARY_LINKER__", "CXX_STATIC_LIBRARY_LINKER__")
_LINK_RULE_MARKERS = (
    "C_SHARED_LIBRARY_LINKER__",
    "CXX_SHARED_LIBRARY_LINKER__",
    "C_EXECUTABLE_LINKER__",
    "CXX_EXECUTABLE_LINKER__",
)


def classify_edge_role(rule_name: str) -> str | None:
    if any(m in rule_name for m in _COMPILE_RULE_MARKERS):
        return "compile"
    if any(m in rule_name for m in _ARCHIVE_RULE_MARKERS):
        return "archive"
    if any(m in rule_name for m in _LINK_RULE_MARKERS):
        return "link"
    return None


checked_effective_cmds = 0
verified_link_edges = 0
verified_reachable_link_outs: set[str] = set()

if graph is not None:
    # Determine exact requested Ninja roots & exact installed relative library path
    expected_rel_so: str | None = None
    requested_roots: list[str] = []
    if build_dir.name == "jni-build":
        expected_rel_so = "libsakamoto_runtime_control.so"
        requested_roots = nca.get_default_targets(graph)
    elif build_dir.name == "product-plugin-build":
        expected_rel_so = "lib/vpp_plugins/product_core_plugin.so"
        requested_roots = ["product_core_plugin"]
    else:
        requested_roots = nca.get_default_targets(graph)

    reachable_edge_ids: set[int] = set()
    if not requested_roots:
        inspection_errors.append(f"no requested/default Ninja targets found in {build_dir}")
    else:
        try:
            reachable_edges = nca.collect_reachable_edges(
                graph, requested_roots, require_targets_exist=True
            )
            reachable_edge_ids = {id(e) for e in reachable_edges}
        except nca.NinjaInspectionError as exc:
            inspection_errors.append(f"target closure error in {build_dir}: {exc}")

    for edge in graph.edges:
        edge_role = classify_edge_role(edge.rule_name)
        is_reachable = id(edge) in reachable_edge_ids
        if edge_role is None:
            if expected_rel_so and edge.rule_name != "phony":
                for o in edge.explicit_outs:
                    o_norm = norm_rel_path(o, build_dir)
                    if o_norm == expected_rel_so:
                        inspection_errors.append(
                            f"required target {expected_rel_so} produced by non-link rule {edge.rule_name!r} at {edge.source_file}:{edge.lineno}"
                        )
            continue

        ea = nca.audit_native_edge(edge, build_dir)
        for err in ea.inspection_errors:
            inspection_errors.append(f"{edge.source_file}:{edge.lineno}: {err}")

        if edge_role == "compile":
            if ea.archive_ops:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: unexpected archiver op on compile edge"
                )
            if len(ea.compiler_stages) != 1:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: expected exactly 1 reachable compiler stage on compile edge, found {len(ea.compiler_stages)}"
                )
                continue
            audit, cwd, _st_idx = ea.compiler_stages[0]
            if audit.has_dry_run_mode or audit.has_linker_info_mode:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: non-producing compiler mode {audit.dry_run_flags}"
                )
            if not audit.is_compile_only:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: compile edge missing -c"
                )
            # Bind declared source input == effective compiler source
            decl_srcs = [s for s in edge.explicit_ins if not s.endswith((".o", ".a", ".so"))]
            if len(decl_srcs) != 1 or len(audit.source_inputs) != 1:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: compile edge source count mismatch (declared={len(decl_srcs)}, effective={len(audit.source_inputs)})"
                )
            else:
                d_norm = norm_rel_path(decl_srcs[0], build_dir)
                e_norm = norm_rel_path(audit.source_inputs[0], cwd)
                if d_norm is not None and e_norm is not None and d_norm != e_norm:
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: compile source mismatch (declared={d_norm}, effective={e_norm})"
                    )
            # Bind declared object output == effective compiler output (including implicit <stem>.o default)
            if len(edge.explicit_outs) < 1:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: compile edge has no explicit output")
            elif len(audit.output_paths) > 1:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: multiple -o outputs on compile edge")
            else:
                eff_out_raw = (
                    audit.output_paths[0]
                    if audit.output_paths
                    else (Path(audit.source_inputs[0]).stem + ".o" if audit.source_inputs else "")
                )
                if not eff_out_raw:
                    inspection_errors.append(f"{edge.source_file}:{edge.lineno}: cannot determine effective compile output")
                else:
                    do_norm = norm_rel_path(edge.explicit_outs[0], build_dir)
                    eo_norm = norm_rel_path(eff_out_raw, cwd)
                    if do_norm is not None and eo_norm is not None and do_norm != eo_norm:
                        inspection_errors.append(
                            f"{edge.source_file}:{edge.lineno}: compile output mismatch (declared={do_norm}, effective={eo_norm})"
                        )
            # Effective compiler executables MUST exist (never allow_missing_foreign on real command!)
            check_executable_identity(
                audit.executable,
                label=f"compiler:{edge.source_file}:{edge.lineno}",
                cwd=cwd,
                env_path_override=audit.env_path_override,
                env_path_unset=audit.env_path_unset,
                use_default_path=audit.use_default_path,
                allow_missing_foreign=False,
            )
            check_audit_sysroots_and_targets(
                audit, cwd=cwd, require_target=True, require_sysroot=True, is_compile_stage=True
            )
            checked_effective_cmds += 1

        elif edge_role == "link":
            if ea.archive_ops:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: unexpected archiver op on link edge"
                )
            if len(ea.compiler_stages) != 1:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: expected exactly 1 reachable linker stage on link edge, found {len(ea.compiler_stages)}"
                )
                continue
            audit, cwd, _st_idx = ea.compiler_stages[0]
            if audit.has_dry_run_mode or audit.has_linker_info_mode:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: non-producing linker mode {audit.dry_run_flags}"
                )
            if audit.is_compile_only:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: link edge has -c compile-only flag"
                )
            if audit.source_inputs:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: unexpected source file(s) compiled at link stage: {audit.source_inputs}"
                )
            if not edge.explicit_outs:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: link edge has no explicit output")
            else:
                decl_out = edge.explicit_outs[0]
                do_norm = norm_rel_path(decl_out, build_dir)
                if decl_out.endswith(".so") and not audit.is_shared:
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: shared library link edge missing -shared"
                    )
                if len(audit.output_paths) != 1:
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: link edge expected 1 -o output, found {len(audit.output_paths)}"
                    )
                else:
                    eo_norm = norm_rel_path(audit.output_paths[0], cwd)
                    if do_norm is not None and eo_norm is not None and do_norm != eo_norm:
                        inspection_errors.append(
                            f"{edge.source_file}:{edge.lineno}: link output mismatch (declared={do_norm}, effective={eo_norm})"
                        )
                if is_reachable and do_norm is not None:
                    verified_reachable_link_outs.add(do_norm)
                # Bind declared object & archive inputs to effective linker inputs + verified producers!
                decl_objs: list[str] = []
                for dep in edge.explicit_ins:
                    dep_edge = graph.output_to_edge.get(dep)
                    if dep.endswith(".o"):
                        if dep_edge is None or classify_edge_role(dep_edge.rule_name) != "compile":
                            inspection_errors.append(
                                f"{edge.source_file}:{edge.lineno}: link object input {dep} missing real compile producer"
                            )
                        d_norm = norm_rel_path(dep, build_dir)
                        if d_norm is not None:
                            decl_objs.append(d_norm)
                    elif dep.endswith(".a"):
                        if dep_edge is not None and classify_edge_role(dep_edge.rule_name) != "archive":
                            inspection_errors.append(
                                f"{edge.source_file}:{edge.lineno}: link archive input {dep} produced by non-archive rule {dep_edge.rule_name!r}"
                            )
                eff_objs = [norm_rel_path(o, cwd) for o in audit.object_inputs]
                if None not in eff_objs and eff_objs != decl_objs:
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: effective link objects differ from declared inputs (declared={len(decl_objs)}, effective={len(eff_objs)})"
                    )
                decl_arcs = [
                    norm_rel_path(dep, build_dir)
                    for dep in (edge.explicit_ins + edge.implicit_ins)
                    if dep.endswith(".a")
                ]
                for dep in (edge.explicit_ins + edge.implicit_ins):
                    if dep.endswith(".a"):
                        dep_edge = graph.output_to_edge.get(dep)
                        if dep_edge is not None and classify_edge_role(dep_edge.rule_name) != "archive":
                            inspection_errors.append(
                                f"{edge.source_file}:{edge.lineno}: link archive input {dep} produced by non-archive rule {dep_edge.rule_name!r}"
                            )
                eff_arcs = [norm_rel_path(a, cwd) for a in audit.archive_inputs]
                if None not in decl_arcs and None not in eff_arcs:
                    if set(eff_arcs) != set(decl_arcs) or len(eff_arcs) != len(decl_arcs):
                        inspection_errors.append(
                            f"{edge.source_file}:{edge.lineno}: effective link archives differ from declared inputs (declared={len(decl_arcs)}, effective={len(eff_arcs)})"
                        )
                # JNI bridge must link `sakamoto_product_core` (via `-lsakamoto_product_core` or explicit `.so`).
                if build_dir.name == "jni-build" and do_norm == "libsakamoto_runtime_control.so":
                    has_core_lib = (
                        "sakamoto_product_core" in audit.library_selectors
                        or any(Path(s).name == "libsakamoto_product_core.so" for s in audit.shared_lib_inputs)
                    )
                    if not has_core_lib:
                        inspection_errors.append(
                            f"{edge.source_file}:{edge.lineno}: JNI link edge missing required sakamoto_product_core library"
                        )
            check_executable_identity(
                audit.executable,
                label=f"linker:{edge.source_file}:{edge.lineno}",
                cwd=cwd,
                env_path_override=audit.env_path_override,
                env_path_unset=audit.env_path_unset,
                use_default_path=audit.use_default_path,
                allow_missing_foreign=False,
            )
            check_audit_sysroots_and_targets(
                audit, cwd=cwd, require_target=True, require_sysroot=True, is_compile_stage=False
            )
            checked_effective_cmds += 1
            verified_link_edges += 1

        elif edge_role == "archive":
            if ea.compiler_stages:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: unexpected compiler stage on archive edge"
                )
            if not edge.explicit_outs:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: archive edge has no explicit output")
                continue
            target_arc = norm_rel_path(edge.explicit_outs[0], build_dir)
            if target_arc is None:
                continue
            op_pairs = [(op, cwd) for op, cwd, _idx in ea.archive_ops]
            final_entries, sim_errs = nca.simulate_archive_ops(
                op_pairs,
                target_arc,
                lambda raw, base: norm_rel_path(raw, base) or raw,
                require_reset=True,
            )
            for se in sim_errs:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: archive error: {se}")
            # Require exact ordered archive membership == declared `.o` inputs!
            decl_arc_objs: list[tuple[str, str]] = []
            for dep in edge.explicit_ins:
                if not dep.endswith(".o"):
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: unexpected non-object explicit archive input {dep}"
                    )
                    continue
                dep_edge = graph.output_to_edge.get(dep)
                if dep_edge is None or classify_edge_role(dep_edge.rule_name) != "compile":
                    inspection_errors.append(
                        f"{edge.source_file}:{edge.lineno}: archive object input {dep} missing real compile producer"
                    )
                d_norm = norm_rel_path(dep, build_dir)
                if d_norm is not None:
                    decl_arc_objs.append(("obj", d_norm))
            if not final_entries:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: archive edge produced empty archive {target_arc}")
            elif decl_arc_objs and final_entries != decl_arc_objs:
                inspection_errors.append(
                    f"{edge.source_file}:{edge.lineno}: effective archive membership mismatch for {target_arc} (declared={len(decl_arc_objs)}, effective={len(final_entries)})"
                )
            saw_producing_ar = False
            for op, cwd, _idx in ea.archive_ops:
                if op.kind == "remove_file":
                    continue
                if op.kind in ("replace", "append"):
                    saw_producing_ar = True
                if op.executable:
                    check_executable_identity(
                        op.executable,
                        label=f"archiver:{edge.source_file}:{edge.lineno}",
                        cwd=cwd,
                        env_path_override=op.env_path_override,
                        env_path_unset=op.env_path_unset,
                        use_default_path=op.use_default_path,
                        allow_missing_foreign=False,
                    )
                    checked_effective_cmds += 1
            if not saw_producing_ar:
                inspection_errors.append(f"{edge.source_file}:{edge.lineno}: missing producing ar stage on archive edge")

    if expected_rel_so and expected_rel_so not in verified_reachable_link_outs:
        inspection_errors.append(
            f"requested target closure does not produce verified link output {expected_rel_so} in {build_dir}"
        )
    elif verified_link_edges == 0:
        inspection_errors.append(f"missing non-phony link edge in {build_dir}")

if checked_effective_cmds == 0:
    inspection_errors.append(f"no native compiler/tool commands found in {build_dir}")

# Strict precedence: inspection errors ALWAYS dominate mismatch (never authorize cache deletion!).
if inspection_errors:
    for msg in inspection_errors[:10]:
        sys.stderr.write(f"android-toolchain-inspect-error: {msg}\n")
    raise SystemExit(INSPECT_ERR_RC)
if mismatch_reasons:
    raise SystemExit(MISMATCH_RC)
raise SystemExit(0)
PY
}

reconcile_cmake_android_toolchain() {
  local cmake_build_dir="$1"
  if [[ ! -d "$cmake_build_dir" ]]; then
    return 0
  fi
  if [[ ! -f "$cmake_build_dir/CMakeCache.txt" && ! -f "$cmake_build_dir/build.ninja" &&
        ! -f "$cmake_build_dir/CMakeFiles/rules.ninja" ]]; then
    return 0
  fi
  local match_rc=0
  if cmake_android_toolchain_matches "$cmake_build_dir" "$ndk_root" "$toolchain_file" "arm64-v8a" "$android_api"; then
    return 0
  else
    match_rc=$?
  fi
  if [[ "$match_rc" -ne 10 ]]; then
    die "failed to inspect CMake effective toolchain in $cmake_build_dir (rc=$match_rc); refusing to reset cache"
  fi
  local resolved_root resolved_dir
  resolved_root="$(realpath -m -- "$build_root")"
  resolved_dir="$(realpath -m -- "$cmake_build_dir")"
  case "$resolved_dir" in
    "$resolved_root"/*) ;;
    *) die "refusing to reset CMake build directory outside cache slot: $cmake_build_dir" ;;
  esac
  echo "buildConfigure=reset-toolchain-mismatch:${cmake_build_dir##*/}"
  rm -rf -- "$cmake_build_dir"
}

verify_cmake_android_toolchain() {
  local cmake_build_dir="$1"
  local match_rc=0
  if cmake_android_toolchain_matches "$cmake_build_dir" "$ndk_root" "$toolchain_file" "arm64-v8a" "$android_api"; then
    return 0
  else
    match_rc=$?
  fi
  if [[ "$match_rc" -eq 10 ]]; then
    die "CMake effective toolchain in $cmake_build_dir does not match requested NDK $ndk_root"
  fi
  die "failed to verify CMake effective toolchain in $cmake_build_dir (rc=$match_rc)"
}

build_vpp_plugin() {
  local plugin_install svi_ffi_lib setting expected
  local -a cmake_args
  plugin_build="$build_root/product-plugin-build"
  plugin_install="$build_root/product-plugin-install"

  if [[ -n "$python_path" ]]; then
    export PYTHONPATH="$python_path${PYTHONPATH:+:$PYTHONPATH}"
  fi
  export CC_aarch64_linux_android="$android_clang"
  export AR_aarch64_linux_android="$llvm_ar"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$android_clang"
  svi_ffi_lib="$(bash "$repo_root/tools/product/build-svi-ffi.sh" \
    --target "$android_target" \
    --out-dir "$build_root/svi-ffi" \
    --ar "$llvm_ar" \
    --cargo-target-dir "$cargo_target_dir")"
  cmake_args=(
    -S "$repo_root/src/product/vpp"
    -B "$plugin_build"
    -G Ninja
    "-DPython3_EXECUTABLE=$python_bin"
    "-DSAKAMOTO_SVI_FFI_LIB=$svi_ffi_lib"
    -DCMAKE_BUILD_TYPE=Release
    "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=$test_fault_hooks"
    "-DCMAKE_TOOLCHAIN_FILE=$toolchain_file"
    "-DANDROID_STL=c++_static"
    -DANDROID_ABI=arm64-v8a
    "-DANDROID_PLATFORM=android-$android_api"
    -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON
    "-DVPP_SOURCE_DIR=$vpp_source_dir"
    "-DVPP_INCLUDE_DIR=$stage_include_dir"
    "-DVPP_APIGEN=$vpp_apigen"
    "-DVPP_VAPI_C_GEN=$vapi_c_gen"
    "-DVPP_VAPI_CPP_GEN=$vapi_cpp_gen"
    "-DVPP_LIBRARY_DIR=$stage_dir/lib"
    "-DSAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=$root_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=$vpn_udp_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT=$vpn_tcp_batch_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT=$vpn_tcp_progress_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_WINDOW_BYTES=$vpn_tcp_window_bytes"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_COMMIT_MSS=$vpn_tcp_commit_mss"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_CREDIT_PACING=$vpn_tcp_credit_pacing"
    "-DSAKAMOTO_PRODUCT_VPN_REACTOR_CADENCE=$vpn_reactor_cadence"
    "-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_SIZE=$vpn_udp_batch_size"
    "-DSAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT=$vpn_tcp_buffer_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT=$vpn_large_segment_experiment"
    "-DSAKAMOTO_PRODUCT_VPN_TUN_MTU=$vpn_tun_mtu"
    "-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=$root_verdict_batch_experiment"
    "-DSAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE=$root_verdict_batch_mode"
    "-DSAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS=$policy_qualification_counters"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_MODE=$android_pgo_mode"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_DIR=$android_pgo_dir"
    "-DSAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA=$android_pgo_profdata"
    -DCMAKE_INSTALL_LIBDIR=lib
    "-DCMAKE_INSTALL_PREFIX=$plugin_install"
  )
  reconcile_cmake_android_toolchain "$plugin_build"
  product_configure_cached "$plugin_build" "${cmake_args[@]}"
  verify_cmake_android_toolchain "$plugin_build"
  # VPP_LIBRARY_DIR is the exact runtime library input directory, not the
  # temporary CMake install destination. Build the plugin in place so the
  # clean input stage is never mutated by an install rule.
  cmake --build "$plugin_build" --target product_core_plugin \
    --parallel "${SAKAMOTO_ANDROID_BUILD_JOBS:-2}"
  # Check the effective HEV and PGO options after Ninja's possible auto-reconfigure.
  for setting in "UDP_BATCH=$vpn_udp_batch_experiment" "TCP_BATCH=$vpn_tcp_batch_experiment" \
                 "TCP_PROGRESS=$vpn_tcp_progress_experiment" "TCP_BUFFER=$vpn_tcp_buffer_experiment"; do
    expected="SAKAMOTO_PRODUCT_VPN_${setting%=*}_EXPERIMENT:BOOL=${setting#*=}"
    if ! grep -Fxq "$expected" "$plugin_build/CMakeCache.txt"; then
      echo "HEV cache does not match requested $expected" >&2
      return 2
    fi
  done
  for setting in "TCP_WINDOW_BYTES=$vpn_tcp_window_bytes" \
                 "TCP_COMMIT_MSS=$vpn_tcp_commit_mss" \
                 "TCP_CREDIT_PACING=$vpn_tcp_credit_pacing" \
                 "REACTOR_CADENCE=$vpn_reactor_cadence" \
                 "UDP_BATCH_SIZE=$vpn_udp_batch_size"; do
    expected="SAKAMOTO_PRODUCT_VPN_${setting%=*}:STRING=${setting#*=}"
    if ! grep -Fxq "$expected" "$plugin_build/CMakeCache.txt"; then
      echo "HEV cache does not match requested $expected" >&2
      return 2
    fi
  done
  if ! grep -Fxq "SAKAMOTO_PRODUCT_ANDROID_PGO_MODE:STRING=$android_pgo_mode" "$plugin_build/CMakeCache.txt"; then
    echo "Android PGO cache does not match requested SAKAMOTO_PRODUCT_ANDROID_PGO_MODE=$android_pgo_mode" >&2
    return 2
  fi
  if [[ "$android_pgo_mode" == USE ]]; then
    if ! grep -Fxq "SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA:FILEPATH=$android_pgo_profdata" "$plugin_build/CMakeCache.txt"; then
      echo "Android PGO cache does not match requested SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA=$android_pgo_profdata" >&2
      return 2
    fi
  fi
  plugin_source="$plugin_build/lib/vpp_plugins/$plugin_build_name"
  [[ -f "$plugin_source" ]] || \
    die "production VPP plugin was not built: $plugin_source"
  generated_vapi_header="$plugin_build/CMakeFiles/vpp-api/vapi/product_core.api.vapi.h"
  [[ -f "$generated_vapi_header" ]] || \
    die "production generated VAPI header was not produced"
}

stage_vpp_runtime() {
  local runtime_library
  local runtime_artifact
  local runtime_name
  local -a runtime_matches
  install -m 0755 "$vpp_binary" "$native_dir/libvpp_runtime.so"
  for runtime_library in "${vpp_runtime_libraries[@]}"; do
    runtime_matches=("$stage_dir/lib/${runtime_library}"*)
    [[ -e "${runtime_matches[0]}" || -L "${runtime_matches[0]}" ]] || \
      die "VPP stage runtime library family is missing: $runtime_library"
    for runtime_artifact in "${runtime_matches[@]}"; do
      [[ -e "$runtime_artifact" || -L "$runtime_artifact" ]] || continue
      runtime_name="$(basename -- "$runtime_artifact")"
      if [[ -L "$runtime_artifact" ]]; then
        # Keep the SONAME symlink and its versioned target together. Android's
        # dynamic linker resolves the NEEDED name recorded by the VPP objects.
        cp -a -- "$runtime_artifact" "$native_dir/$runtime_name"
      else
        install -m 0755 "$runtime_artifact" "$native_dir/$runtime_name"
      fi
    done
    [[ -e "$native_dir/$runtime_library" || -L "$native_dir/$runtime_library" ]] || \
      die "product stage omitted VPP runtime library: $runtime_library"
  done
}

verify_vpp_runtime_closure() {
  local product_vpp_runtime_closure_sha256 runtime_artifact
  product_vpp_runtime_closure_sha256="$(
    for runtime_artifact in libvpp_runtime.so "${vpp_runtime_libraries[@]}"; do
      printf '%s\n' "${native_digests[$runtime_artifact]}"
    done | sha256sum | awk '{ print $1 }'
  )"
  [[ "$product_vpp_runtime_closure_sha256" == "$vpp_runtime_closure_sha256" ]] || \
    die "product stage VPP runtime closure differs from its clean input stage"
}
