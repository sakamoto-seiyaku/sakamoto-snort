#!/usr/bin/env bash
set -euo pipefail

# Host orchestrator: builds sakamoto-ui-linux natively inside Debian 13 (trixie)
# and Ubuntu 26.04 LTS (resolute) amd64 Docker containers, packs .deb artifacts,
# and executes full clean-container installation/runtime/upgrade/purge acceptance.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DISTRO_TARGET="all"
HOST_ARTIFACT=""
OUTPUT_DIR=""
CARGO_CACHE_ROOT="${SAKAMOTO_DEB_CARGO_CACHE_DIR:-}"
# shellcheck source=../../tools/product/build-cache.sh
source "${REPO_ROOT}/tools/product/build-cache.sh"
VERSION="0.1.0~preview"
CARGO_HOME_SRC="${CARGO_HOME:-$HOME/.cargo}"
RUST_TOOLCHAIN_DIR="${SAKAMOTO_RUST_TOOLCHAIN_DIR:-}"
SKIP_VERIFY=0

if [[ -z "$RUST_TOOLCHAIN_DIR" ]]; then
  if [[ -d "${HOME}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu" ]]; then
    RUST_TOOLCHAIN_DIR="${HOME}/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"
  fi
fi

usage() {
  cat >&2 <<EOF
Usage: $0 --host-artifact <dir> --output-dir <dir> [--distro debian13|ubuntu2604|all] [--version <ver>] [--skip-verify]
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
    trap 'product_close_build_cache' RETURN
  fi
  local log_dir="${OUTPUT_DIR}/logs"
  mkdir -p "$target_cache" "$log_dir"

  if [[ -z "$RUST_TOOLCHAIN_DIR" || ! -x "${RUST_TOOLCHAIN_DIR}/bin/cargo" ]]; then
    echo "FAIL: missing host Rust toolchain directory (set SAKAMOTO_RUST_TOOLCHAIN_DIR)" >&2
    exit 1
  fi

  ensure_builder_image "$distro"

  echo "=== Building sakamoto-ui-linux and .deb for ${distro} ==="
  docker run --rm \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${HOST_ARTIFACT}:/host-artifact:ro" \
    -v "${CARGO_HOME_SRC}:/host-cargo:ro" \
    -v "${RUST_TOOLCHAIN_DIR}:/opt/rust:ro" \
    -v "${target_cache}:/cargo-target" \
    -v "${OUTPUT_DIR}:/out" \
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
      # Copy read-only host cargo registry/git cache into writable /tmp so cargo
      # can take lockfiles while compiling 100% offline.
      cp -a /host-cargo/registry /tmp/cargo-home/registry 2>/dev/null || true
      cp -a /host-cargo/git /tmp/cargo-home/git 2>/dev/null || true

      cd /src
      rustc --version
      cargo build --release --locked --offline --manifest-path crates/sakamoto-ui-linux/Cargo.toml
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
    echo "=== Running clean-container acceptance for ${distro} ==="
    docker run --rm \
      --cap-add=NET_ADMIN \
      --cap-add=NET_RAW \
      -v "${REPO_ROOT}:/src:ro" \
      -v "${OUTPUT_DIR}:/out:ro" \
      "$base_image" \
      bash /src/packaging/deb/verify-deb-in-container.sh "/out/$(basename "$deb_file")" \
      2>&1 | tee "${log_dir}/verify-${distro}.log"
  fi
}

case "$DISTRO_TARGET" in
  debian13) build_and_verify_one debian13 ;;
  ubuntu2604) build_and_verify_one ubuntu2604 ;;
  all)
    build_and_verify_one debian13
    build_and_verify_one ubuntu2604
    ;;
  *) usage ;;
esac
