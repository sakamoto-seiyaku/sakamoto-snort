#!/usr/bin/env bash
set -euo pipefail

# Reproducible Debian/Ubuntu amd64 .deb packager for Sakamoto Firewall.
# Produces sakamoto-firewall_<version>+<distro>_amd64.deb without requiring root.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEB_SRC_DIR="${REPO_ROOT}/packaging/deb"
LINUX_SRC_DIR="${REPO_ROOT}/packaging/linux"
SYSTEMD_SRC_DIR="${REPO_ROOT}/packaging/systemd"

DISTRO=""
BASE_VERSION="0.1.0~preview"
HOST_ARTIFACT=""
UI_BINARY=""
OUTPUT_DIR=""

usage() {
  cat >&2 <<EOF
Usage: $0 --distro <debian13|ubuntu2604> --host-artifact <dir> --ui-binary <path> --output-dir <dir> [--version <ver>]
EOF
  exit 2
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --distro) DISTRO="$2"; shift 2 ;;
    --version) BASE_VERSION="$2"; shift 2 ;;
    --host-artifact) HOST_ARTIFACT="$2"; shift 2 ;;
    --ui-binary) UI_BINARY="$2"; shift 2 ;;
    --output-dir) OUTPUT_DIR="$2"; shift 2 ;;
    *) usage ;;
  esac
done

[[ -n "$DISTRO" && -n "$HOST_ARTIFACT" && -n "$UI_BINARY" && -n "$OUTPUT_DIR" ]] || usage

normalize_and_validate_version() {
  local raw="$1"
  local ver="${raw#v}"
  local core=""
  local pre=""

  if [[ "$ver" =~ ^([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
    core="${BASH_REMATCH[1]}"
  elif [[ "$ver" =~ ^([0-9]+\.[0-9]+\.[0-9]+)[-~]([0-9A-Za-z]+([-~.][0-9A-Za-z]+)*)$ ]]; then
    core="${BASH_REMATCH[1]}"
    pre="${BASH_REMATCH[2]//-/.}"
  else
    echo "build-deb.sh: invalid --version=$raw (expected SemVer or Debian native tilde version, e.g. 0.1.0, v0.1.0-preview.1, 0.1.0~preview.1)" >&2
    exit 2
  fi

  if [[ -n "$pre" ]]; then
    BASE_VERSION="${core}~${pre}"
  else
    BASE_VERSION="${core}"
  fi
}

normalize_and_validate_version "$BASE_VERSION"

COMMON_DEPENDS="libgcc-s1, libunwind8, liblzma5, libgtk-4-1 (>= 4.14), libglib2.0-0t64 | libglib2.0-0, libpango-1.0-0, libcairo2, libgdk-pixbuf-2.0-0, nftables | iptables, bash, coreutils"

case "$DISTRO" in
  debian13)
    PKG_VERSION="${BASE_VERSION}+debian13"
    LIBC_MIN_FLOOR="2.39"
    ;;
  ubuntu2604)
    PKG_VERSION="${BASE_VERSION}+ubuntu2604"
    LIBC_MIN_FLOOR="2.43"
    ;;
  *)
    echo "build-deb.sh: unsupported --distro=$DISTRO (expected debian13|ubuntu2604)" >&2
    exit 2
    ;;
esac

if command -v dpkg >/dev/null 2>&1; then
  if ! dpkg --validate-version "$PKG_VERSION" >/dev/null 2>&1; then
    echo "build-deb.sh: invalid Debian package version: $PKG_VERSION" >&2
    exit 2
  fi
fi

HOST_ARTIFACT="$(readlink -f "$HOST_ARTIFACT")"
UI_BINARY="$(readlink -f "$UI_BINARY")"
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(readlink -f "$OUTPUT_DIR")"

for required in \
  "${HOST_ARTIFACT}/.sakamoto-product-artifact" \
  "${HOST_ARTIFACT}/product-vpp-artifact.properties" \
  "${HOST_ARTIFACT}/vpp-libraries.sha256" \
  "${HOST_ARTIFACT}/bin/sakamoto-product-core-host" \
  "${HOST_ARTIFACT}/bin/vpp" \
  "${HOST_ARTIFACT}/lib/vpp_plugins/product_core_plugin.so" \
  "${HOST_ARTIFACT}/share/vpp/api/plugins/product_core.api.json" \
  "${UI_BINARY}"; do
  if [[ ! -e "$required" ]]; then
    echo "build-deb.sh: missing required input: $required" >&2
    exit 1
  fi
done

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sakamoto-deb-stage-${DISTRO}-XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

PKG_ROOT="${STAGE_DIR}/pkg"
install -d -m 0755 \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/libexec/sakamoto" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/bin" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib/vpp_plugins" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/share/vpp/api/plugins" \
  "${PKG_ROOT}/usr/lib/systemd/system" \
  "${PKG_ROOT}/etc/default" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/doc/sakamoto-firewall"

# 1. Host control daemon & native GTK4 desktop UI binaries.
install -m 0755 "${HOST_ARTIFACT}/bin/sakamoto-product-core-host" \
  "${PKG_ROOT}/usr/bin/sakamoto-product-core-host"
install -m 0755 "${UI_BINARY}" \
  "${PKG_ROOT}/usr/bin/sakamoto-ui-linux"

# 2. Verified VPP runtime, shared libraries, allowlisted plugin, and manifests.
install -m 0755 "${HOST_ARTIFACT}/bin/vpp" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/bin/vpp"

# Copy VPP shared libraries preserving soname symlinks (skip subdirectories),
# and normalize regular shared library files to 0644 (Debian Policy §10.9).
find "${HOST_ARTIFACT}/lib" -maxdepth 1 -mindepth 1 \( -type f -o -type l \) -exec cp -a {} "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib/" \;
find "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib" -maxdepth 1 -type f -exec chmod 0644 {} +

install -m 0644 "${HOST_ARTIFACT}/lib/vpp_plugins/product_core_plugin.so" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib/vpp_plugins/product_core_plugin.so"
install -m 0644 "${HOST_ARTIFACT}/share/vpp/api/plugins/product_core.api.json" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/share/vpp/api/plugins/product_core.api.json"
install -m 0644 "${HOST_ARTIFACT}/product-vpp-artifact.properties" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/product-vpp-artifact.properties"
install -m 0644 "${HOST_ARTIFACT}/vpp-libraries.sha256" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/vpp-libraries.sha256"
install -m 0644 "${HOST_ARTIFACT}/.sakamoto-product-artifact" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/.sakamoto-product-artifact"

# Verify packaged VPP library hashes match vpp-libraries.sha256 before building .deb.
(cd "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib" && sha256sum -c --quiet "${PKG_ROOT}/usr/lib/sakamoto/vpp/vpp-libraries.sha256")

# 3. Linux systemd unit, runtime helpers, default config, and desktop entry.
install -m 0755 "${LINUX_SRC_DIR}/sakamoto-control-launch" \
  "${PKG_ROOT}/usr/libexec/sakamoto/sakamoto-control-launch"
install -m 0755 "${LINUX_SRC_DIR}/sakamoto-vpp-start" \
  "${PKG_ROOT}/usr/libexec/sakamoto/sakamoto-vpp-start"
install -m 0755 "${LINUX_SRC_DIR}/sakamoto-vpp-stop" \
  "${PKG_ROOT}/usr/libexec/sakamoto/sakamoto-vpp-stop"
install -m 0755 "${LINUX_SRC_DIR}/sakamoto-nfqueue-hooks" \
  "${PKG_ROOT}/usr/libexec/sakamoto/sakamoto-nfqueue-hooks"

install -m 0644 "${SYSTEMD_SRC_DIR}/sakamoto-control.service" \
  "${PKG_ROOT}/usr/lib/systemd/system/sakamoto-control.service"
install -m 0644 "${LINUX_SRC_DIR}/sakamoto.default" \
  "${PKG_ROOT}/etc/default/sakamoto"
install -m 0644 "${DEB_SRC_DIR}/io.sakamoto.firewall.desktop" \
  "${PKG_ROOT}/usr/share/applications/io.sakamoto.firewall.desktop"
install -m 0644 "${REPO_ROOT}/docs/interfaces/CONTROL_IPC_CONTRACT.md" \
  "${PKG_ROOT}/usr/share/doc/sakamoto-firewall/CONTROL_IPC_CONTRACT.md"
install -m 0644 "${REPO_ROOT}/LICENSE" \
  "${PKG_ROOT}/usr/share/doc/sakamoto-firewall/LICENSE"
install -m 0644 "${DEB_SRC_DIR}/copyright" \
  "${PKG_ROOT}/usr/share/doc/sakamoto-firewall/copyright"
install -m 0644 "${DEB_SRC_DIR}/THIRD_PARTY_NOTICES" \
  "${PKG_ROOT}/usr/share/doc/sakamoto-firewall/THIRD_PARTY_NOTICES"

# Reject any packaged ELF carrying a direct C++ runtime DT_NEEDED entry
# (libstdc++/libc++/libc++_shared/libc++abi/libsupc++, ADR-0001 / ADR-0009).
LC_ALL=C PYTHONDONTWRITEBYTECODE=1 python3 -B - "${PKG_ROOT}" <<'PY'
import os, pathlib, re, subprocess, sys

pkg_root = pathlib.Path(sys.argv[1])
needed_re = re.compile(r"\(NEEDED\)[^\[\n]*\[([^\]]+)\]")
env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
offenders = []
for path in sorted(pkg_root.rglob("*")):
    if path.is_symlink() or not path.is_file():
        continue
    with path.open("rb") as fh:
        if fh.read(4) != b"\x7fELF":
            continue
    try:
        out = subprocess.check_output(
            ["readelf", "-Wd", "--", str(path)], env=env, text=True
        )
    except subprocess.CalledProcessError as exc:
        sys.exit(
            f"build-deb.sh: failed to inspect ELF dynamic section of "
            f"{path.relative_to(pkg_root)} (exit {exc.returncode})"
        )
    for match in needed_re.finditer(out):
        lib = match.group(1)
        if lib.startswith(("libstdc++.so", "libc++.so", "libc++_shared.so", "libc++abi.so", "libsupc++.so")):
            offenders.append(f"{path.relative_to(pkg_root)}: NEEDED [{lib}]")
if offenders:
    sys.exit("build-deb.sh: forbidden C++ runtime dependency detected:\n" + "\n".join(offenders))

host_bin = pkg_root / "usr/bin/sakamoto-product-core-host"
host_dyn = subprocess.check_output(["readelf", "-Wd", "--", str(host_bin)], env=env, text=True)
if not re.search(r"\(RUNPATH\)[^\[\n]*\[[^\]]*/usr/lib/sakamoto/vpp/lib[^\]]*\]", host_dyn):
    sys.exit(
        "build-deb.sh: /usr/bin/sakamoto-product-core-host missing private DT_RUNPATH "
        "containing /usr/lib/sakamoto/vpp/lib (C-P1-09)"
    )
PY

# Compute exact minimum libc6 version from all packaged ELFs (never below LIBC_MIN_FLOOR).
LIBC_MIN="$(LC_ALL=C PYTHONDONTWRITEBYTECODE=1 python3 -B - "${LIBC_MIN_FLOOR}" \
  "${PKG_ROOT}/usr/bin/sakamoto-product-core-host" \
  "${PKG_ROOT}/usr/bin/sakamoto-ui-linux" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/bin/vpp" \
  "${PKG_ROOT}/usr/lib/sakamoto/vpp/lib/vpp_plugins/product_core_plugin.so" <<'PY'
import re, subprocess, sys

def parse_ver(v: str) -> tuple[int, ...]:
    return tuple(int(part) for part in v.split("."))

best = parse_ver(sys.argv[1])
best_str = sys.argv[1]
pat = re.compile(r"GLIBC_(\d+(?:\.\d+)+)")
for elf in sys.argv[2:]:
    out = subprocess.check_output(["readelf", "--version-info", elf], text=True, stderr=subprocess.DEVNULL)
    for m in pat.finditer(out):
        ver_str = m.group(1)
        ver = parse_ver(ver_str)
        if ver > best:
            best = ver
            best_str = ver_str
print(best_str)
PY
)"
DEPENDS="libc6 (>= ${LIBC_MIN}), ${COMMON_DEPENDS}"

# 4. DEBIAN control metadata & maintainer scripts.
INSTALLED_SIZE="$(du -sk "${PKG_ROOT}" | awk '{print $1}')"
PYTHONDONTWRITEBYTECODE=1 python3 -B - "${DEB_SRC_DIR}/control.in" "${PKG_ROOT}/DEBIAN/control" "${PKG_VERSION}" "${DEPENDS}" "${INSTALLED_SIZE}" <<'PY'
import pathlib, sys
src, dst, version, depends, installed_size = sys.argv[1:6]
text = pathlib.Path(src).read_text(encoding="utf-8")
text = (
    text.replace("@VERSION@", version)
        .replace("@DEPENDS@", depends)
        .replace("@INSTALLED_SIZE@", installed_size)
)
pathlib.Path(dst).write_text(text, encoding="utf-8")
PY
chmod 0644 "${PKG_ROOT}/DEBIAN/control"

install -m 0644 "${DEB_SRC_DIR}/conffiles" "${PKG_ROOT}/DEBIAN/conffiles"
install -m 0755 "${DEB_SRC_DIR}/preinst" "${PKG_ROOT}/DEBIAN/preinst"
install -m 0755 "${DEB_SRC_DIR}/postinst" "${PKG_ROOT}/DEBIAN/postinst"
install -m 0755 "${DEB_SRC_DIR}/prerm" "${PKG_ROOT}/DEBIAN/prerm"
install -m 0755 "${DEB_SRC_DIR}/postrm" "${PKG_ROOT}/DEBIAN/postrm"

DEB_NAME="sakamoto-firewall_${PKG_VERSION}_amd64.deb"
DEB_PATH="${OUTPUT_DIR}/${DEB_NAME}"
rm -f "$DEB_PATH" "${DEB_PATH}.sha256"

dpkg-deb --root-owner-group --build -Zxz "${PKG_ROOT}" "${DEB_PATH}"
(cd "${OUTPUT_DIR}" && sha256sum "${DEB_NAME}" > "${DEB_NAME}.sha256")

echo "BUILT_DEB=${DEB_PATH}"
cat "${DEB_PATH}.sha256"
