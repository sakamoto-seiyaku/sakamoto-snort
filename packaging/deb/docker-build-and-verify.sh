#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -euo pipefail

# Host orchestrator: builds sakamoto-ui-linux natively inside Debian 13 (trixie)
# and Ubuntu 26.04 LTS (resolute) amd64 Docker containers, packs .deb artifacts,
# and executes full clean-container installation/runtime/upgrade/purge acceptance.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DISTRO_TARGET="all"
HOST_ARTIFACT=""
OUTPUT_DIR=""
CARGO_CACHE_ROOT="${SAKAMOTO_DEB_CARGO_CACHE_DIR:-}"
# shellcheck source=../../tools/product/toolchain-env.sh
source "${REPO_ROOT}/tools/product/toolchain-env.sh"
# shellcheck source=../../tools/product/build-cache.sh
source "${REPO_ROOT}/tools/product/build-cache.sh"
VERSION="0.1.0~preview"
CARGO_HOME_SRC="${CARGO_HOME:-$HOME/.cargo}"
RUST_TOOLCHAIN_DIR="${SAKAMOTO_RUST_TOOLCHAIN_DIR:-}"
SKIP_VERIFY=0
PARALLEL_MODE=1
RUN_ID="sakamoto-deb-$$"
PARENT_RUN_ID="${SAKAMOTO_DEB_PARENT_RUN_ID:-$RUN_ID}"
IS_PARALLEL_CHILD="${SAKAMOTO_DEB_PARALLEL_CHILD:-0}"
DEB_BG_PIDS=()

cleanup_deb_containers() {
  local label_filter="$1"
  local -a cids=()
  mapfile -t cids < <(docker ps -q --filter "label=${label_filter}" 2>/dev/null || true)
  if (( ${#cids[@]} > 0 )); then
    docker rm -f "${cids[@]}" >/dev/null 2>&1 || true
  fi
}

cleanup_deb_run() {
  local pid=""
  if (( ${#DEB_BG_PIDS[@]} > 0 )); then
    for pid in "${DEB_BG_PIDS[@]}"; do
      kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "$pid" 2>/dev/null || true
    done
    cleanup_deb_containers "sakamoto.deb.parent=${PARENT_RUN_ID}"
    local deadline=$((SECONDS + 2))
    while (( SECONDS < deadline )); do
      local alive=0
      for pid in "${DEB_BG_PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
          alive=1
          break
        fi
      done
      (( alive == 0 )) && break
      sleep 0.1
    done
    for pid in "${DEB_BG_PIDS[@]}"; do
      kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    done
    DEB_BG_PIDS=()
  elif [[ "$IS_PARALLEL_CHILD" == "1" ]]; then
    cleanup_deb_containers "sakamoto.deb.run=${RUN_ID}"
  else
    cleanup_deb_containers "sakamoto.deb.parent=${PARENT_RUN_ID}"
  fi
}

on_deb_signal() {
  local sig="$1"
  trap - INT TERM EXIT
  cleanup_deb_run
  if [[ "$sig" == "INT" ]]; then
    exit 130
  fi
  exit 143
}

trap 'on_deb_signal INT' INT
trap 'on_deb_signal TERM' TERM
trap 'cleanup_deb_run' EXIT

if [[ -z "$RUST_TOOLCHAIN_DIR" ]]; then
  if [[ -d "${HOME}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu" ]]; then
    RUST_TOOLCHAIN_DIR="${HOME}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"
  fi
fi

usage() {
  cat >&2 <<EOF
Usage: $0 --host-artifact <dir> --output-dir <dir> [--distro debian13|ubuntu2604|all] [--version <ver>] [--skip-verify] [--parallel|--serial]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --distro) DISTRO_TARGET="$2"; shift 2 ;;
    --host-artifact) HOST_ARTIFACT="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --skip-verify) SKIP_VERIFY=1; shift ;;
    --parallel) PARALLEL_MODE=1; shift ;;
    --serial) PARALLEL_MODE=0; shift ;;
    *) usage ;;
  esac
done

[[ -n "$HOST_ARTIFACT" && -n "$OUTPUT_DIR" ]] || usage
HOST_ARTIFACT="$(readlink -f "$HOST_ARTIFACT")"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(readlink -f "$OUTPUT_DIR")"

base_image_for() {
  case "$1" in
    debian13) echo "debian:trixie" ;;
    ubuntu2604) echo "ubuntu:26.04" ;;
    *) echo "unsupported distro: $1" >&2; exit 2 ;;
  esac
}

ensure_builder_image() {
  local distro="$1"
  local base_image
  base_image="$(base_image_for "$distro")"
  local tag="sakamoto-s334-builder:${distro}"

  if docker image inspect "$tag" >/dev/null 2>&1; then
    echo "[INFO] reusing cached builder image ${tag}"
    return 0
  fi

  echo "[INFO] building ${tag} from ${base_image}..."
  docker build -t "$tag" - <<EOF
FROM ${base_image}
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    build-essential \
    ca-certificates \
    dpkg-dev \
    libgtk-4-dev \
    pkg-config \
    python3 \
    xz-utils \
    && rm -rf /var/lib/apt/lists/*
EOF
}

is_static_elf() {
  local bin="$1"
  [[ -x "$bin" && ! -d "$bin" ]] || return 1
  if command -v readelf >/dev/null 2>&1; then
    readelf -h "$bin" >/dev/null 2>&1 || return 1
    if readelf -l "$bin" 2>/dev/null | grep -q 'INTERP'; then
      return 1
    fi
    return 0
  fi
  local ldd_out=""
  ldd_out="$(ldd "$bin" 2>&1 || true)"
  grep -Eq 'statically linked|not a dynamic executable' <<<"$ldd_out"
}

build_and_verify_one() {
  local distro="$1"
  local base_image
  base_image="$(base_image_for "$distro")"
  local builder_tag="sakamoto-s334-builder:${distro}"
  local target_cache=""
  if [[ -n "$CARGO_CACHE_ROOT" ]]; then
    target_cache="${CARGO_CACHE_ROOT}/${distro}"
  else
    # Build Cache v2 named Cargo slots: .cache-v2/cargo/deb-debian13 / .cache-v2/cargo/deb-ubuntu2604
    product_open_build_cache "$REPO_ROOT" "cargo/deb-${distro}" "$OUTPUT_DIR" \
      "distro=${distro}" \
      "base_image=${base_image}"
    target_cache="$PRODUCT_BUILD_CACHE_DIR"
    trap 'product_close_build_cache; trap - RETURN' RETURN
  fi
  local log_dir="${OUTPUT_DIR}/logs"
  mkdir -p "$target_cache" "$log_dir"

  if [[ -z "$RUST_TOOLCHAIN_DIR" || ! -x "${RUST_TOOLCHAIN_DIR}/bin/cargo" ]]; then
    echo "FAIL: missing host Rust toolchain directory (set SAKAMOTO_RUST_TOOLCHAIN_DIR)" >&2
    exit 1
  fi

  sakamoto_configure_sccache
  local -a sccache_docker_args=()
  if [[ -n "${SAKAMOTO_SCCACHE_WRAPPER:-}" && -n "${SCCACHE_DIR:-}" && -d "${SCCACHE_DIR}" ]]; then
    if is_static_elf "$SAKAMOTO_SCCACHE_WRAPPER"; then
      sccache_docker_args=(
        -v "${SAKAMOTO_SCCACHE_WRAPPER}:/opt/sccache/sccache:ro"
        -v "${SCCACHE_DIR}:/sccache-dir"
        -e "SCCACHE_DIR=/sccache-dir"
        -e "SCCACHE_CACHE_SIZE=${SCCACHE_CACHE_SIZE:-8G}"
        -e "RUSTC_WRAPPER=/opt/sccache/sccache"
        -e "CARGO_INCREMENTAL=0"
      )
    else
      echo "[${distro}] host sccache (${SAKAMOTO_SCCACHE_WRAPPER}) is dynamically linked; building without container sccache"
    fi
  fi

  ensure_builder_image "$distro"

  echo "=== [${distro}] Building sakamoto-ui-linux and .deb (uid=$(id -u):$(id -g)) ==="
  docker run --rm \
    --label "sakamoto.deb.run=${RUN_ID}" \
    --label "sakamoto.deb.parent=${PARENT_RUN_ID}" \
    -u "$(id -u):$(id -g)" \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${HOST_ARTIFACT}:/host-artifact:ro" \
    -v "${CARGO_HOME_SRC}:/host-cargo:ro" \
    -v "${RUST_TOOLCHAIN_DIR}:/opt/rust:ro" \
    -v "${target_cache}:/cargo-target" \
    -v "${OUTPUT_DIR}:/out" \
    "${sccache_docker_args[@]}" \
    -e "HOME=/tmp" \
    -e "TMPDIR=/tmp" \
    -e "DISTRO=${distro}" \
    -e "VERSION=${VERSION}" \
    -e "CARGO_TARGET_DIR=/cargo-target" \
    -e "CARGO_HOME=/tmp/cargo-home" \
    -e "RUSTUP_TOOLCHAIN=stable" \
    "$builder_tag" \
    bash -euo pipefail -c '
      export PATH="/opt/rust/bin:${PATH}"
      export LD_LIBRARY_PATH="/opt/rust/lib${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}"
      mkdir -p /tmp/cargo-home
      # Zero-copy read-only bind mounts via symlinks into writable /tmp/cargo-home
      # so cargo writes lockfiles locally while reading registry/git 100% offline.
      if [[ -d /host-cargo/registry ]]; then
        ln -s /host-cargo/registry /tmp/cargo-home/registry
      fi
      if [[ -d /host-cargo/git ]]; then
        ln -s /host-cargo/git /tmp/cargo-home/git
      fi

      if [[ -n "${RUSTC_WRAPPER:-}" ]]; then
        if ! "${RUSTC_WRAPPER}" --version >/dev/null 2>&1; then
          echo "[WARN] mounted sccache is not executable inside container; continuing without sccache" >&2
          unset RUSTC_WRAPPER
        fi
      fi

      cd /src
      rustc --version
      cargo build --release --locked --offline -p sakamoto-ui-linux --features desktop-gtk
      if [[ -n "${RUSTC_WRAPPER:-}" ]]; then
        "${RUSTC_WRAPPER}" --show-stats || true
        "${RUSTC_WRAPPER}" --stop-server >/dev/null 2>&1 || true
      fi
      /src/packaging/deb/build-deb.sh \
        --distro "${DISTRO}" \
        --version "${VERSION}" \
        --host-artifact /host-artifact \
        --ui-binary /cargo-target/release/sakamoto-ui-linux \
        --output-dir /out
    ' 2>&1 | tee "${log_dir}/build-${distro}.log"

  local deb_version="${VERSION#v}"
  if [[ "$deb_version" == *-* ]]; then
    deb_version="${deb_version/-/\~}"
  fi
  local deb_file="${OUTPUT_DIR}/sakamoto-firewall_${deb_version}+${distro}_amd64.deb"
  [[ -f "$deb_file" ]] || { echo "FAIL: expected DEB not found: $deb_file" >&2; exit 1; }

  if [[ "$SKIP_VERIFY" == "0" ]]; then
    echo "=== [${distro}] Running clean-container acceptance ==="
    docker run --rm \
      --label "sakamoto.deb.run=${RUN_ID}" \
      --label "sakamoto.deb.parent=${PARENT_RUN_ID}" \
      --cap-add=NET_ADMIN \
      --cap-add=NET_RAW \
      -v "${REPO_ROOT}:/src:ro" \
      -v "${OUTPUT_DIR}:/out:ro" \
      "$base_image" \
      bash /src/packaging/deb/verify-deb-in-container.sh "/out/$(basename "$deb_file")" \
      2>&1 | tee "${log_dir}/verify-${distro}.log"
  fi
}

run_all_distros() {
  if [[ "$PARALLEL_MODE" == "0" ]]; then
    build_and_verify_one debian13
    build_and_verify_one ubuntu2604
    return 0
  fi

  local pid_deb="" pid_ubu="" rc_deb=0 rc_ubu=0
  local -a extra_args=()
  if [[ "$SKIP_VERIFY" == "1" ]]; then
    extra_args+=(--skip-verify)
  fi
  echo "[INFO] running debian13 and ubuntu2604 in parallel (--serial to disable)"
  if command -v setsid >/dev/null 2>&1; then
    SAKAMOTO_DEB_PARENT_RUN_ID="$PARENT_RUN_ID" SAKAMOTO_DEB_PARALLEL_CHILD=1 \
      setsid bash "${BASH_SOURCE[0]}" \
        --distro debian13 \
        --host-artifact "$HOST_ARTIFACT" \
        --output-dir "$OUTPUT_DIR" \
        --version "$VERSION" \
        --serial \
        "${extra_args[@]}" &
    pid_deb=$!
    SAKAMOTO_DEB_PARENT_RUN_ID="$PARENT_RUN_ID" SAKAMOTO_DEB_PARALLEL_CHILD=1 \
      setsid bash "${BASH_SOURCE[0]}" \
        --distro ubuntu2604 \
        --host-artifact "$HOST_ARTIFACT" \
        --output-dir "$OUTPUT_DIR" \
        --version "$VERSION" \
        --serial \
        "${extra_args[@]}" &
    pid_ubu=$!
  else
    ( build_and_verify_one debian13 ) &
    pid_deb=$!
    ( build_and_verify_one ubuntu2604 ) &
    pid_ubu=$!
  fi
  DEB_BG_PIDS=("$pid_deb" "$pid_ubu")

  wait "$pid_deb" || rc_deb=$?
  DEB_BG_PIDS=("$pid_ubu")
  wait "$pid_ubu" || rc_ubu=$?
  DEB_BG_PIDS=()

  if (( rc_deb != 0 || rc_ubu != 0 )); then
    echo "FAIL: parallel build failed (debian13 rc=${rc_deb}, ubuntu2604 rc=${rc_ubu}); inspect ${OUTPUT_DIR}/logs/" >&2
    return 1
  fi
}

case "$DISTRO_TARGET" in
  debian13) build_and_verify_one debian13 ;;
  ubuntu2604) build_and_verify_one ubuntu2604 ;;
  all) run_all_distros ;;
  *) usage ;;
esac
