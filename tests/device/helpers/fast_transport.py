# SPDX-License-Identifier: AGPL-3.0-only
"""Shared fast Android device transport, uiautomator2 wrapper, and arm64 probe builder.

Provides:
1. Portable `uiautomator2` discovery (current Python environment, explicit
   `SAKAMOTO_U2_SITE_PACKAGES`, or uv `android-mcp` site-packages) with automatic
   graceful fallback to `adb shell uiautomator dump` + `adb shell input`.
2. On-device u2 selectors (0 XML over USB for clicks & waits), `ACTION_SET_TEXT`
   input bypassing Gboard IME, fast screenshots, and batched `files_sha256_batch`.
3. Cached arm64 compilation of `tests/device/helpers/device_probe.c` under
   `build-output/.cache-v2/device-tools/sakamoto-device-probe-arm64`, rebuilt
   only when the C source or compiler identity changes.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET


SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PROBE_SOURCE_REL = Path("tests/device/helpers/device_probe.c")
PROBE_CACHE_REL = Path("build-output/.cache-v2/device-tools/sakamoto-device-probe-arm64")

_U2_MODULE = None
_U2_IMPORT_TRIED = False


def _version_sort_key(path: Path) -> tuple[int, ...]:
    nums = [int(part) for part in re.findall(r"\d+", path.name)]
    return tuple(nums) if nums else (0,)


def _discover_u2_site_packages() -> list[Path]:
    candidates: list[Path] = []
    explicit = os.environ.get("SAKAMOTO_U2_SITE_PACKAGES", "").strip()
    if explicit:
        for entry in explicit.split(os.pathsep):
            entry = entry.strip()
            if entry:
                candidates.append(Path(entry))

    home = Path.home()
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local/share"))
    search_roots = [xdg_data, home / ".local/share"]
    py_tag = f"python{sys.version_info.major}.{sys.version_info.minor}"

    seen_roots: set[Path] = set()
    for root in search_roots:
        if root in seen_roots:
            continue
        seen_roots.add(root)
        lib_dir = root / "uv/tools/android-mcp/lib"
        if not lib_dir.is_dir():
            continue
        exact = lib_dir / py_tag / "site-packages"
        if exact.is_dir():
            candidates.append(exact)
        others = sorted(
            (p / "site-packages" for p in lib_dir.glob("python*") if p.name != py_tag),
            key=lambda p: _version_sort_key(p.parent),
            reverse=True,
        )
        candidates.extend(p for p in others if p.is_dir())

    deduped: list[Path] = []
    seen: set[Path] = set()
    for path in candidates:
        if path in seen or not path.is_dir():
            continue
        seen.add(path)
        if (path / "uiautomator2").is_dir():
            deduped.append(path)
    return deduped


def try_import_u2():
    """Return the `uiautomator2` module if available, or None on graceful fallback."""
    global _U2_MODULE, _U2_IMPORT_TRIED
    if _U2_IMPORT_TRIED:
        return _U2_MODULE
    _U2_IMPORT_TRIED = True

    if os.environ.get("SAKAMOTO_DISABLE_U2") == "1":
        return None
    # When tests inject a mock SAKAMOTO_ADB stub, never bypass it with host u2/adbutils
    # unless explicitly forced.
    if os.environ.get("SAKAMOTO_ADB") and os.environ.get("SAKAMOTO_FORCE_U2") != "1":
        return None

    try:
        import uiautomator2 as u2  # type: ignore[import-not-found]
        _U2_MODULE = u2
        return _U2_MODULE
    except Exception:
        pass

    for site_dir in _discover_u2_site_packages():
        site_str = str(site_dir)
        inserted = False
        if site_str not in sys.path:
            sys.path.append(site_str)
            inserted = True
        try:
            import uiautomator2 as u2  # type: ignore[import-not-found]
            _U2_MODULE = u2
            return _U2_MODULE
        except Exception:
            if inserted:
                try:
                    sys.path.remove(site_str)
                except ValueError:
                    pass
    return None


def _pick_highest_version_dir(parent: Path, required_rel: str = "") -> Path | None:
    if not parent.is_dir():
        return None
    matches = []
    for child in parent.iterdir():
        if not child.is_dir():
            continue
        if required_rel and not (child / required_rel).exists():
            continue
        matches.append(child)
    if not matches:
        return None
    matches.sort(key=_version_sort_key)
    return matches[-1]


def resolve_ndk_arm64_clang(repo_root: Path | None = None, *, cc: str | None = None) -> Path:
    """Portably locate NDK aarch64-linux-android*-clang without hardcoding user paths."""
    explicit_cc = cc or os.environ.get("SAKAMOTO_DEVICE_PROBE_CC", "").strip()
    if explicit_cc:
        p = Path(explicit_cc)
        if p.is_file() and os.access(p, os.X_OK):
            return p
        raise RuntimeError(f"configured device probe compiler is not executable: {explicit_cc}")

    ndk_root: Path | None = None
    for env_key in ("ANDROID_NDK_ROOT", "ANDROID_NDK_HOME", "ANDROID_NDK", "SAKAMOTO_S172_NDK"):
        val = os.environ.get(env_key, "").strip()
        if val:
            cand = Path(val)
            if (cand / "build/cmake/android.toolchain.cmake").is_file():
                ndk_root = cand
                break

    if ndk_root is None:
        home = Path.home()
        xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local/share"))
        sdk_candidates: list[Path] = []
        for env_key in ("ANDROID_SDK_ROOT", "ANDROID_HOME", "SNORT_DEFAULT_ANDROID_SDK_ROOT"):
            val = os.environ.get(env_key, "").strip()
            if val:
                sdk_candidates.append(Path(val))
        sdk_candidates.extend(
            [
                xdg_data / "android-sdk",
                home / ".local/share/android-sdk",
                home / "Android/Sdk",
                Path("/opt/android-sdk"),
                Path("/usr/lib/android-sdk"),
            ]
        )
        for sdk in sdk_candidates:
            if not sdk.is_dir():
                continue
            found = _pick_highest_version_dir(sdk / "ndk", "build/cmake/android.toolchain.cmake")
            if found is not None:
                ndk_root = found
                break
            bundle = sdk / "ndk-bundle"
            if (bundle / "build/cmake/android.toolchain.cmake").is_file():
                ndk_root = bundle
                break

    if ndk_root is None:
        ndk_root = _pick_highest_version_dir(Path("/opt"), "build/cmake/android.toolchain.cmake")

    if ndk_root is None and repo_root is not None:
        toolchain_sh = repo_root / "tools/product/toolchain-env.sh"
        if toolchain_sh.is_file():
            proc = subprocess.run(
                [
                    "bash",
                    "-c",
                    f"source {shlex.quote(str(toolchain_sh))} && sakamoto_resolve_ndk_llvm_bin",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                llvm_bin = Path(proc.stdout.strip().splitlines()[-1])
                return _select_arm64_clang_in_dir(llvm_bin)

    if ndk_root is None:
        raise RuntimeError(
            "Android NDK clang not found for device_probe.c; set ANDROID_NDK_ROOT, ANDROID_SDK_ROOT, "
            "or SAKAMOTO_DEVICE_PROBE_CC."
        )

    llvm_bin = ndk_root / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    if not llvm_bin.is_dir():
        prebuilt = _pick_highest_version_dir(ndk_root / "toolchains/llvm/prebuilt", "bin")
        if prebuilt is None:
            raise RuntimeError(f"NDK LLVM prebuilt bin directory missing under {ndk_root}")
        llvm_bin = prebuilt / "bin"
    return _select_arm64_clang_in_dir(llvm_bin)


def _select_arm64_clang_in_dir(llvm_bin: Path) -> Path:
    if not llvm_bin.is_dir():
        raise RuntimeError(f"NDK LLVM bin directory does not exist: {llvm_bin}")
    # Prefer API 31..35 for broad Android 12-16 arm64 compatibility (Pixel 6a runs Android 15/16).
    for api in (35, 34, 33, 31, 30, 29, 28):
        cand = llvm_bin / f"aarch64-linux-android{api}-clang"
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    matches = sorted(
        (p for p in llvm_bin.glob("aarch64-linux-android*-clang") if p.is_file() and os.access(p, os.X_OK)),
        key=_version_sort_key,
    )
    if matches:
        return matches[-1]
    raise RuntimeError(f"no aarch64-linux-android*-clang found under {llvm_bin}")


def _reject_symlink(path: Path, label: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"refusing symlink for {label}: {path}")


def _ensure_safe_cache_dir(repo_root: Path, out_dir: Path) -> None:
    rel = out_dir.relative_to(repo_root)
    cur = repo_root
    for part in rel.parts:
        cur = cur / part
        _reject_symlink(cur, f"probe cache directory {cur}")
        if cur.exists() and not cur.is_dir():
            raise RuntimeError(f"probe cache path is not a directory: {cur}")
        cur.mkdir(exist_ok=True)
    _reject_symlink(out_dir, "probe cache directory")


def _read_regular_bytes_nofollow(path: Path, label: str) -> bytes | None:
    _reject_symlink(path, label)
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError(f"refusing unsafe {label}: {path} ({exc})") from exc
    try:
        st = os.fstat(fd)
        if (st.st_mode & 0o170000) != 0o100000:
            raise RuntimeError(f"refusing non-regular file for {label}: {path}")
        with os.fdopen(fd, "rb") as fp:
            fd = -1
            return fp.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _cached_probe_matches(
    out_path: Path,
    meta_path: Path,
    src_sha: str,
    expected_compiler: str | None,
) -> bool:
    _reject_symlink(out_path, "cached probe binary")
    _reject_symlink(meta_path, "cached probe metadata")
    if not (out_path.is_file() and os.access(out_path, os.X_OK) and meta_path.is_file()):
        return False
    raw_meta = _read_regular_bytes_nofollow(meta_path, "cached probe metadata")
    if raw_meta is None:
        return False
    try:
        meta = json.loads(raw_meta.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    if not isinstance(meta, dict):
        return False
    compiler_val = meta.get("compiler")
    if not isinstance(compiler_val, str) or not compiler_val.strip():
        return False
    if expected_compiler is not None and compiler_val != expected_compiler:
        return False
    if meta.get("source_sha256") != src_sha:
        return False
    expected_bin_sha = meta.get("binary_sha256")
    if not isinstance(expected_bin_sha, str) or len(expected_bin_sha) != 64:
        return False
    raw_bin = _read_regular_bytes_nofollow(out_path, "cached probe binary")
    if raw_bin is None:
        return False
    return hashlib.sha256(raw_bin).hexdigest() == expected_bin_sha


def ensure_device_probe_binary(repo_root: Path, *, cc: str | None = None) -> Path:
    """Compile device_probe.c into build-output/.cache-v2/device-tools/ if stale or missing."""
    src = repo_root / PROBE_SOURCE_REL
    if not src.is_file():
        raise FileNotFoundError(f"device_probe source missing: {src}")
    out_path = repo_root / PROBE_CACHE_REL
    meta_path = out_path.with_suffix(".meta.json")
    out_dir = out_path.parent
    _ensure_safe_cache_dir(repo_root, out_dir)

    src_sha = hashlib.sha256(src.read_bytes()).hexdigest()
    lock_path = out_dir / ".sakamoto-device-probe.lock"
    _reject_symlink(lock_path, "probe build lock")
    lock_fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(lock_fd, "a+") as lock_fp:
        fcntl.flock(lock_fp.fileno(), fcntl.LOCK_EX)
        try:
            env_cc = os.environ.get("SAKAMOTO_DEVICE_PROBE_CC", "").strip()
            effective_cc = str(Path(cc)) if cc else (str(Path(env_cc)) if env_cc else None)
            if _cached_probe_matches(out_path, meta_path, src_sha, effective_cc):
                return out_path

            clang = resolve_ndk_arm64_clang(repo_root, cc=cc)
            if _cached_probe_matches(out_path, meta_path, src_sha, str(clang)):
                return out_path

            fd, tmp_name = tempfile.mkstemp(prefix=".sakamoto-device-probe-", dir=str(out_dir))
            os.close(fd)
            tmp_path = Path(tmp_name)
            try:
                _reject_symlink(tmp_path, "probe build staging binary")
                subprocess.run(
                    [
                        str(clang),
                        "-std=c11",
                        "-O2",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        str(src),
                        "-o",
                        str(tmp_path),
                    ],
                    check=True,
                )
                tmp_bytes = _read_regular_bytes_nofollow(tmp_path, "probe build staging binary")
                if tmp_bytes is None:
                    raise RuntimeError(f"compiled probe binary vanished: {tmp_path}")
                bin_sha = hashlib.sha256(tmp_bytes).hexdigest()
                tmp_path.chmod(0o755)
                _reject_symlink(out_path, "cached probe binary")
                os.replace(tmp_path, out_path)
            except BaseException:
                tmp_path.unlink(missing_ok=True)
                raise

            meta_fd, meta_tmp_name = tempfile.mkstemp(
                prefix=f".{meta_path.name}.", suffix=".tmp", dir=str(out_dir)
            )
            meta_tmp = Path(meta_tmp_name)
            try:
                meta_payload = {
                    "source": str(PROBE_SOURCE_REL),
                    "source_sha256": src_sha,
                    "binary_sha256": bin_sha,
                    "compiler": str(clang),
                    "built_at": int(time.time()),
                }
                with os.fdopen(meta_fd, "w", encoding="utf-8") as meta_fp:
                    meta_fd = -1
                    meta_fp.write(json.dumps(meta_payload, indent=2, sort_keys=True) + "\n")
                _reject_symlink(meta_path, "cached probe metadata")
                os.replace(meta_tmp, meta_path)
            except BaseException:
                if meta_fd >= 0:
                    os.close(meta_fd)
                meta_tmp.unlink(missing_ok=True)
                raise
            return out_path
        finally:
            fcntl.flock(lock_fp.fileno(), fcntl.LOCK_UN)


class FastDeviceTransport:
    """Reusable uiautomator2 + batched-shell transport with automatic adb fallback."""

    def __init__(
        self,
        serial: str,
        *,
        adb_fn,
        su_fn,
        remote_ui_xml: str = "/sdcard/s59-ui.xml",
        enable_u2: bool = True,
    ):
        self.serial = serial
        self._adb = adb_fn
        self._su = su_fn
        self.remote_ui_xml = remote_ui_xml
        self._enable_u2 = enable_u2
        self._u2 = None
        self._u2_failed = False
        self.ui_dump_owned = False
        self.dump_count = 0
        self.dump_total_s = 0.0
        self.rpc_clicks = 0
        self.u2_connect_s = 0.0

    @property
    def u2dev(self):
        if not self._enable_u2 or self._u2_failed:
            return None
        if self._u2 is not None:
            return self._u2
        u2_mod = try_import_u2()
        if u2_mod is None:
            self._u2_failed = True
            return None
        t0 = time.monotonic()
        try:
            self._u2 = u2_mod.connect(self.serial)
            self.u2_connect_s = time.monotonic() - t0
            return self._u2
        except Exception:
            self._u2_failed = True
            return None

    @property
    def using_u2(self) -> bool:
        return self.u2dev is not None

    def dump_ui(self, save_path: Path | None = None) -> tuple[str, ET.Element]:
        t0 = time.monotonic()
        dev = self.u2dev
        xml_text: str | None = None
        if dev is not None:
            try:
                xml_text = dev.dump_hierarchy()
            except Exception:
                xml_text = None
        if not xml_text or "<?xml" not in xml_text:
            self.ui_dump_owned = True
            raw = self._adb(
                "shell",
                f"uiautomator dump {self.remote_ui_xml} >/dev/null 2>&1 && cat {self.remote_ui_xml}",
            )
            xml_start = raw.find("<?xml")
            if xml_start < 0:
                raise RuntimeError(f"uiautomator dump produced no XML: {raw[:200]!r}")
            xml_text = raw[xml_start:]
        self.dump_count += 1
        self.dump_total_s += time.monotonic() - t0
        if save_path is not None:
            save_path.write_text(xml_text, encoding="utf-8")
        return xml_text, ET.fromstring(xml_text)

    def screenshot(self, dest_path: Path) -> None:
        dev = self.u2dev
        if dev is not None:
            try:
                img = dev.screenshot()
                img.save(str(dest_path))
                return
            except Exception:
                pass
        png = self._adb("exec-out", "screencap", "-p", binary=True)
        dest_path.write_bytes(png)

    def click(self, x: int, y: int) -> None:
        dev = self.u2dev
        if dev is not None:
            try:
                dev.click(int(x), int(y))
                return
            except Exception:
                pass
        self._adb("shell", "input", "tap", int(x), int(y))

    def swipe(self, x1: int, y1: int, x2: int, y2: int, *, duration_s: float = 0.22) -> None:
        dev = self.u2dev
        if dev is not None:
            try:
                # Cap u2 swipe steps so fast scrolls do not stall QueryController or trigger long overscroll animations.
                steps = max(6, min(16, int(round(duration_s * 50))))
                dev.swipe(int(x1), int(y1), int(x2), int(y2), steps=steps)
                return
            except Exception:
                pass
        duration_ms = max(50, int(round(duration_s * 1000)))
        self._adb("shell", "input", "swipe", int(x1), int(y1), int(x2), int(y2), duration_ms)

    def press_back(self) -> None:
        dev = self.u2dev
        if dev is not None:
            try:
                dev.press("back")
                return
            except Exception:
                pass
        self._adb("shell", "input", "keyevent", "KEYCODE_BACK")

    def click_text_on_device(
        self,
        label: str,
        *,
        min_y: int = 335,
        max_y: int = 2165,
    ) -> bool:
        """Click via on-device u2 selector (ZERO XML transfer over USB)."""
        dev = self.u2dev
        if dev is None:
            return False
        try:
            el = dev(text=label, enabled=True)
            if not el.exists:
                return False
            info = el.info
            bounds = info.get("bounds") or {}
            y1, y2 = int(bounds.get("top", 0)), int(bounds.get("bottom", 0))
            x1, x2 = int(bounds.get("left", 0)), int(bounds.get("right", 0))
            cx = (x1 + x2) // 2
            cy = (y1 + y2) // 2
            if x2 > x1 and y2 > y1 and min_y <= cy <= max_y:
                dev.click(cx, cy)
                self.rpc_clicks += 1
                return True
        except Exception:
            return False
        return False

    def text_exists_on_device(
        self,
        *,
        text: str | None = None,
        text_contains: str | None = None,
    ) -> bool:
        dev = self.u2dev
        if dev is None:
            return False
        try:
            if text is not None:
                return bool(dev(text=text).exists)
            if text_contains is not None:
                return bool(dev(textContains=text_contains).exists)
        except Exception:
            return False
        return False

    def wait_text_on_device(
        self,
        *,
        text: str | None = None,
        text_contains: str | None = None,
        timeout: float = 10.0,
    ) -> bool:
        """Wait via on-device u2 selector when available (0 XML over USB), else poll dump_ui."""
        dev = self.u2dev
        if dev is not None:
            try:
                if text is not None:
                    return bool(dev(text=text).wait(timeout=timeout))
                if text_contains is not None:
                    return bool(dev(textContains=text_contains).wait(timeout=timeout))
            except Exception:
                pass
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            _, root = self.dump_ui()
            texts = [n.get("text", "") for n in root.iter("node") if n.get("text")]
            if text is not None and any(t == text for t in texts):
                return True
            if text_contains is not None and any(text_contains in t for t in texts):
                return True
            time.sleep(0.25)
        return False

    def set_text_by_hint(
        self,
        hint_substr: str,
        value: str,
        *,
        min_y: int = 335,
        max_y: int = 2165,
    ) -> bool:
        """Use u2 ACTION_SET_TEXT on matching EditText to bypass Gboard IME completely."""
        dev = self.u2dev
        if dev is None:
            return False
        try:
            edits = dev(className="android.widget.EditText")
            count = edits.count
            for idx in range(count):
                info = edits[idx].info
                hint = str(info.get("hint") or "")
                txt = str(info.get("text") or "")
                bounds = info.get("bounds") or {}
                cy = (int(bounds.get("top", 0)) + int(bounds.get("bottom", 0))) // 2
                if hint_substr in hint and min_y <= cy <= max_y:
                    if txt == value:
                        return True
                    edits[idx].set_text(value)
                    after_txt = str(edits[idx].info.get("text") or "")
                    if after_txt == value:
                        return True
        except Exception:
            return False
        return False

    def set_text_by_bounds(
        self,
        bounds: tuple[int, int, int, int],
        value: str,
    ) -> bool:
        """Use u2 ACTION_SET_TEXT on the EditText matching exact XML bounds."""
        dev = self.u2dev
        if dev is None:
            return False
        try:
            edits = dev(className="android.widget.EditText")
            for idx in range(edits.count):
                b = edits[idx].info.get("bounds") or {}
                cur_bounds = (
                    int(b.get("left", 0)),
                    int(b.get("top", 0)),
                    int(b.get("right", 0)),
                    int(b.get("bottom", 0)),
                )
                if cur_bounds == bounds:
                    edits[idx].set_text(value)
                    after_txt = str(edits[idx].info.get("text") or "")
                    return after_txt == value
        except Exception:
            return False
        return False

    def ensure_switch_by_desc(
        self,
        content_desc: str,
        *,
        checked: bool = True,
    ) -> bool:
        """Ensure a switch matching contentDescription is in the desired checked state."""
        dev = self.u2dev
        if dev is None:
            return False
        try:
            sw = dev(description=content_desc)
            if not sw.exists:
                return False
            cur = bool(sw.info.get("checked", False))
            if cur != checked:
                sw.click()
                self.rpc_clicks += 1
                time.sleep(0.12)
            return True
        except Exception:
            return False

    def confirm_system_dialog_button1(self, own_pkg: str) -> bool:
        """Click android:id/button1 on an OS system dialog (e.g. VPN consent) via u2."""
        dev = self.u2dev
        if dev is None:
            return False
        try:
            btn = dev(resourceId="android:id/button1")
            if btn.exists and btn.info.get("packageName") != own_pkg:
                btn.click()
                self.rpc_clicks += 1
                time.sleep(0.25)
                return True
        except Exception:
            return False
        return False

    def files_sha256_batch(self, paths: list[str]) -> dict[str, str | None]:
        """Compute SHA-256 (or None if missing) for multiple device paths in one su call."""
        if not paths:
            return {}
        parts = []
        for idx, path in enumerate(paths):
            qp = shlex.quote(path)
            parts.append(
                f"if [ -f {qp} ]; then "
                f"d=$(sha256sum {qp}); set -- $d; printf '%s %s\\n' {idx} \"$1\"; "
                f"else printf '%s MISSING\\n' {idx}; fi"
            )
        out = self._su("set -eu; " + "; ".join(parts), stdout_only=True)
        result: dict[str, str | None] = {}
        for line in out.splitlines():
            toks = line.strip().split()
            if len(toks) == 2 and toks[0].isdigit():
                i = int(toks[0])
                if 0 <= i < len(paths):
                    if toks[1] == "MISSING":
                        result[paths[i]] = None
                    elif SHA256_HEX_RE.fullmatch(toks[1]):
                        result[paths[i]] = toks[1].lower()
                    else:
                        raise RuntimeError(f"invalid sha256sum output for {paths[i]}: {line!r}")
        if len(result) != len(paths):
            raise RuntimeError(
                f"batched sha256 returned {len(result)}/{len(paths)} entries: {out!r}"
            )
        return result

    def stats(self) -> dict[str, object]:
        return {
            "using_u2": self._u2 is not None and not self._u2_failed,
            "u2_connect_s": round(self.u2_connect_s, 3),
            "dump_count": self.dump_count,
            "dump_total_s": round(self.dump_total_s, 3),
            "rpc_clicks": self.rpc_clicks,
        }
