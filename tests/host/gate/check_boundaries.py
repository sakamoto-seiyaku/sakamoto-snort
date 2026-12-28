#!/usr/bin/env python3
"""Frozen architecture gates. Strict B01–B10, without migration exemptions."""
import argparse
from collections import Counter
import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET

from check_runtime_compilation import TOOL_PATTERN
from check_inventory import CACHE_TEST, DELEGATED, VAPI, ROOT, TREES, cmake_calls, cmake_files, errors, inventory
from shell_lexer import extract_cmd_substitutions, iter_shell_logical_commands_with_heredocs_meta

sys.path.insert(0, str(ROOT/"tools/product"))
from host_artifact_identity import parse_properties
import ninja_cmd_audit as nca

PRODUCT = ROOT / "src/product"
VPP = PRODUCT / "vpp"
ANDROID = ROOT / "app/android-runtime"
_DEFAULT_CACHE = ROOT / "build-output/.cache-v2"


def _resolve_cache_root(root=ROOT):
    """Resolve effective Build Cache v2 root honoring SAKAMOTO_PRODUCT_BUILD_CACHE_DIR (no whitespace stripping)."""
    override = os.environ.get("SAKAMOTO_PRODUCT_BUILD_CACHE_DIR")
    if not override:
        return root / "build-output/.cache-v2"
    p = Path(override)
    return p if p.is_absolute() else (root / p)


def _resolve_validated_cache_root(root=ROOT):
    """Resolve and validate Build Cache v2 root in strict read-only mode matching build-cache.py."""
    raw_override = os.environ.get("SAKAMOTO_PRODUCT_BUILD_CACHE_DIR")
    raw_target = raw_override if raw_override else str(root / "build-output/.cache-v2")
    try:
        return nca.validate_cache_root_readonly(root, raw_target), None
    except ValueError as exc:
        return None, str(exc)


def _active_cache_root(rule_prefix="B07"):
    """Return `(cache_root, error_msg)` using the single validated Build Cache v2 root across all gates."""
    if CACHE != _DEFAULT_CACHE:
        return CACHE, None
    cache_root, cache_err = _resolve_validated_cache_root(ROOT)
    if cache_err is not None:
        return None, f"{rule_prefix} invalid build cache root: {cache_err}"
    return cache_root, None


CACHE = _DEFAULT_CACHE
PROD_HOST_DIR = ROOT / "build-output/product-vpp-host"
PIN = "4acb320269bc4f3533e35c80afedac38853b2f60"
PATCH = "c4194c20a165d927cca63cca27a39c478f10ec244bb8c606c8f80586ca837468"
EDGES = {
    "control-ipc": set(),
    "product-observation": set(),
    "product-store": {"product-observation", "control-ipc"},
    "product-native-sys": {"product-observation"},
    "product-core": {"control-ipc", "product-observation", "product-store", "product-native-sys", "skimg"},
    "product-runtime-ffi": {"product-core"},
    "product-host": {"product-core", "control-ipc"},
    "product-e2e": {"ui", "product-core", "product-store", "control-ipc"},
    "ui": {"control-ipc"},
    "ui-linux": {"ui", "control-ipc"},
    "ui-android": {"ui", "control-ipc"},
    "svi-core": set(),
    "svi-ffi": {"svi-core"},
    "skimg": set(),
}
_V3_ENGINE_CRATES = frozenset({"svi-core", "svi-ffi", "skimg"})


def cargo_rules(packages):
    names = {p["name"].removeprefix("sakamoto-") for p in packages}
    if len(packages) != len(names):
        yield "B01 duplicate member"
    for missing in EDGES.keys() - names:
        yield "B01 missing " + missing
    for p in packages:
        name = p["name"].removeprefix("sakamoto-")
        if name not in EDGES or (name not in _V3_ENGINE_CRATES and not p["name"].startswith("sakamoto-")):
            yield "B01 unknown " + p["name"]
        expected_editions = {"2021", "2024"} if name in _V3_ENGINE_CRATES else {"2024"}
        if p["edition"] not in expected_editions:
            yield f"B01 {name} edition {p['edition']}"
        for dep in p["dependencies"]:
            target = dep["name"].removeprefix("sakamoto-")
            if dep.get("path") or dep["name"].startswith("sakamoto-"):
                if target not in EDGES.get(name, set()):
                    yield f"B02 {name} -> {target} ({dep['kind']})"
            if name == "product-observation" and re.search(r"sqlite|jni", target):
                yield f"B02 {name} -> {target} ({dep['kind']})"
            if name == "ui" and re.search(
                    r"product-|sqlite|jni|socket|^libc$|^nix$|^(?:gtk|gdk|gio|glib|webkit|libadwaita)", target):
                yield f"B03 ui -> {target} ({dep['kind']})"
            if "test-fault-hooks" in dep.get("features", []) and dep["kind"] != "dev":
                yield f"B08 {name} enables hooks on {target}"
        features = p.get("features", {})
        pending = ["default"]
        seen = set()
        while pending:
            feature = pending.pop()
            if feature not in seen:
                pending.extend(features.get(feature, []))
                seen.add(feature)
        if any(f.endswith("test-fault-hooks") for f in seen):
            yield f"B08 {name} default fault hooks"


def cargo():
    command = ["cargo", "metadata", "--locked", "--offline", "--format-version=1", "--no-deps"]
    meta = json.loads(subprocess.check_output(command, cwd=ROOT, timeout=30))
    packages = meta["packages"]
    yield from cargo_rules(packages)
    registered = {Path(p["manifest_path"]) for p in packages}
    for path in (ROOT / "crates").rglob("Cargo.toml"):
        if path not in registered:
            yield f"B01 unregistered {path.relative_to(ROOT)}"
    if not (ROOT / "Cargo.lock").is_file():
        yield "B01 missing Cargo.lock"
    for base in ("crates", "app", "src", "tools"):
        for path in (ROOT / base).rglob("Cargo.lock"):
            yield f"B01 extra {path.relative_to(ROOT)}"
    for path in (ROOT / "crates").iterdir():
        if path.is_dir() and not (path / "Cargo.toml").is_file():
            yield f"B01 shell {path.name}"


UI = (r"\b(?:PlatformMode::(?:Linux|Android)|is_android|current_config|CONFIG|"
      r"resolve_linux_socket_path|geteuid|sakamoto_product_\w+|rusqlite|sqlite\w*|jni\w*|JNI\w*|"
      r"UnixStream|UnixListener|UnixDatagram|std::(?:os|env)|env::consts::OS|"
      r"TcpStream|TcpListener|UdpSocket|"
      r"SocketAddr|SocketAddrV4|SocketAddrV6|target_os|socket2|libc)\b"
      r"|\bcfg!\s*\([^)]*\b(?:unix|windows|target_os|target_family)\b"
      r"|\buse\s+std::\{[^}]*\b(?:os|env)\b")
OS = (r"\b(?:std::os|libc|UnixStream|UnixListener|UnixDatagram|RawFd|OwnedFd|"
      r"BorrowedFd|AsRawFd|SocketAddr|SocketAddrV4|SocketAddrV6|TcpStream|TcpListener|UdpSocket|sockaddr\w*|PathBuf|Path)\b")
PLATFORM = (r'#\s*include\s*[<"](?:[^">]*/)?(?:unistd|pthread|sys/[^">]+|jni|dlfcn|poll|'
            r'netdb|fcntl|dirent|arpa/[^">]+|netinet/[^">]+|linux/[^">]+|android/[^">]+|'
            r'vlib/[^">]+|vnet/[^">]+|vppinfra/[^">]+)\.h|'
            r'\b(?:__linux__|__linux|__gnu_linux__|__ANDROID__|__ANDROID_API__|'
            r'__ANDROID_MIN_SDK_VERSION__|__ANDROID_API_FUTURE__|ANDROID|__BIONIC__|__OHOS__|'
            r'__unix__|__unix|__APPLE__|__MACH__|TARGET_OS_\w+|'
            r'__FreeBSD__|__OpenBSD__|__NetBSD__|__DragonFly__|_WIN32|_WIN64|'
            r'__CYGWIN__|__MINGW32__|__MINGW64__|__sun|_POSIX\w*|vlib_\w+|vnet_\w+|'
            r'pthread_\w+|JNIEnv)\b|'
            r'(?<!\.)(?<!->)\b(?:socket|connect|open|read|write|close|mmap|ioctl|syscall|'
            r'clock_gettime|getenv|setenv|fork|execve|poll|select|send|recv)\s*\(')
# Unified command-boundary matcher shared by ordinary scripts and CTest commands.
# Rejects direct/path/quoted/versioned/env-prefixed/wrapper/chained/conditional
# invocations (including standalone `cargo`/`cmake`), while not matching bare
# Python variable assignment `cmake = ...`.
TOOL_BOUNDARY = r"""(?:^|[\s/'"=;|&(\[,])(""" + TOOL_PATTERN + r""")(?=$|[\s'",;|&)\]<>])"""
_SHELL_PREFIX = (
    r"""(?:^\s*|[;|&(\[]\s*|!\s+|\b(?:if|then|elif|else|do)\s+)"""
    r"""(?:(?:[A-Za-z_]\w*=\S+|env|exec|command|sudo|time|nohup|timeout\s+\S+|nice(?:\s+-n\s+\S+)?)\s+)*"""
)
COMPILER = (r"""(?:['"/=\s;|&(\[,]|^)(?!(?:cmake|cargo)\b)""" + TOOL_PATTERN
            + r"""(?=['"\s,;)<>&|\]]|$)|\$\{?(?:CC|CXX|AR|RANLIB)\b"""
            + r"""|""" + _SHELL_PREFIX + r"""['"]?(?:cargo|cmake)(?:-[0-9]+(?:\.[0-9]+)*)?['"]?(?=$|\s+(?!\s*=)|[<>);|&\]])"""
            + r"""|(?:/|[\[(=]\s*['"])(?:cargo|cmake)(?:-[0-9]+(?:\.[0-9]+)*)?(?=['"\s<>);|&\]]|$)"""
            + r"""|\b(?:cargo|cmake)['" ,]+(?:build|--build)\b""")
SKIP = r"\b(?:skipTest|SkipTest|SKIP|DISABLED|SKIP_RETURN_CODE)\b|(?:exit|return)\s+77\b"
OLD = r"""target[/\\]debug|['"]target['"]\s*/\s*['"]debug|build-output/product-build-cache(?:/|['"])"""


def matches(rule, path, source, pattern, flags=0):
    for line in source.splitlines():
        # C comments are already removed; "# include" and "* read(...)" are code.
        if rule not in {"B05", "B06"} and line.strip().startswith(("//", "/*", "* ", "# ")):
            continue
        if re.search(pattern, line, flags):
            yield f"{rule} {path}: {line.strip()}"


def _ui_feature_names():
    features_dir = ROOT / "crates/sakamoto-ui/src/features"
    names = {"activity", "rules", "settings", "status"}
    if features_dir.is_dir():
        names.update(p.name for p in features_dir.iterdir() if p.is_dir())
    return sorted(names)


def _strip_rust_comments_and_strings(source):
    """Strip Rust `//` and nested `/* ... */` comments plus char/byte/normal/raw literals while preserving lines and lifetimes."""
    out = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        # Raw string / raw byte string / raw C string literals (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`).
        raw_prefix = 0
        if ch == "r" and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            raw_prefix = 1
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r" and (
            i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")
        ):
            raw_prefix = 2
        if raw_prefix:
            j = i + raw_prefix
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = "#" * (j - (i + raw_prefix))
                close = '"' + hashes
                end = source.find(close, j + 1)
                if end >= 0:
                    out.append('""' + "\n" * source[i : end + len(close)].count("\n"))
                    i = end + len(close)
                    continue
        # Byte/char literals: `'a'`, `'"'`, `'\''`, `'\\'`, `'\u{1234}'`, `b'"'`, without eating lifetimes `'a` / `'static`.
        if ch == "'" or (
            ch == "b" and i + 1 < n and source[i + 1] == "'"
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            q = i + 1 if ch == "b" else i
            if q + 1 < n and source[q + 1] == "\\":
                j = q + 2
                if j < n:
                    j += 1
                while j < n and source[j] not in ("'", "\n"):
                    j += 1
                if j < n and source[j] == "'":
                    out.append("' '")
                    i = j + 1
                    continue
            elif q + 2 < n and source[q + 1] not in ("'", "\n") and source[q + 2] == "'":
                out.append("' '")
                i = q + 3
                continue
        if ch == '"':
            j = i + 1
            newlines = 0
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    if source[j + 1] == "\n":
                        newlines += 1
                    j += 2
                elif source[j] == '"':
                    j += 1
                    break
                else:
                    if source[j] == "\n":
                        newlines += 1
                    j += 1
            out.append('""' + "\n" * newlines)
            i = j
            continue
        out.append(ch)
        i += 1
    # Normalize Rust raw identifiers (`r#ident` -> `ident`) now that all raw strings/comments are stripped.
    return re.sub(r"\br#([A-Za-z_][A-Za-z0-9_]*)\b", r"\1", "".join(out))


def _split_top_level_commas(text):
    parts = []
    buf = []
    depth = 0
    for ch in text:
        if ch == "{":
            depth += 1
            buf.append(ch)
        elif ch == "}":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _expand_rust_use_entries(tree_str, prefix=""):
    """Recursively expand an arbitrarily nested Rust `use` tree into `(canonical_path, local_alias)` tuples."""
    norm = re.sub(r"\s*::\s*", "::", tree_str.strip())
    if not norm:
        return []
    brace = norm.find("{")
    if brace >= 0:
        end_brace = norm.rfind("}")
        if end_brace > brace:
            head = norm[:brace].strip().rstrip(":")
            inner = norm[brace + 1 : end_brace]
            next_prefix = f"{prefix}::{head}" if (prefix and head) else (head or prefix)
            out = []
            for item in _split_top_level_commas(inner):
                out.extend(_expand_rust_use_entries(item, next_prefix))
            return out
    parts = re.split(r"\bas\b", norm, maxsplit=1)
    leaf = parts[0].strip()
    explicit_alias = parts[1].strip() if len(parts) == 2 else None
    if not leaf:
        return []
    if leaf == "self":
        if not prefix:
            return []
        full = re.sub(r"\s+", "", prefix)
    else:
        full = re.sub(r"\s+", "", f"{prefix}::{leaf}" if prefix else leaf)
    segs = [s for s in full.lstrip(":").split("::") if s]
    default_alias = segs[-1] if segs else None
    alias = explicit_alias if explicit_alias and explicit_alias != "_" else default_alias
    return [(full, alias)]


def _expand_rust_use_tree(tree_str, prefix=""):
    """Recursively expand an arbitrarily nested Rust `use` tree into normalized `::`-joined paths."""
    return [full for full, _alias in _expand_rust_use_entries(tree_str, prefix)]


def _tokenize_rust_minimal(clean_rs):
    """Tokenize comment/string-stripped Rust source into `(kind, text)` tokens independent of whitespace."""
    tokens = []
    i = 0
    n = len(clean_rs)
    while i < n:
        ch = clean_rs[i]
        if ch.isspace():
            i += 1
            continue
        if ch == ":" and i + 1 < n and clean_rs[i + 1] == ":":
            tokens.append(("COLON2", "::"))
            i += 2
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (clean_rs[j].isalnum() or clean_rs[j] == "_"):
                j += 1
            tokens.append(("IDENT", clean_rs[i:j]))
            i = j
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens


def _iter_rust_cfg_expressions(clean_rs):
    """Yield complete `#[cfg(...)]`, `#![cfg(...)]`, `#[cfg_attr(...)]`, and `cfg!(...)` bodies via tokens."""
    toks = _tokenize_rust_minimal(clean_rs)
    n = len(toks)
    i = 0
    while i < n:
        kind, text = toks[i]
        # Attribute form: `#` [`!`] `[` (`cfg` | `cfg_attr`) `(` ... `)`
        if kind == "PUNCT" and text == "#":
            j = i + 1
            if j < n and toks[j] == ("PUNCT", "!"):
                j += 1
            if (
                j + 2 < n
                and toks[j] == ("PUNCT", "[")
                and toks[j + 1][0] == "IDENT"
                and toks[j + 1][1] in ("cfg", "cfg_attr")
                and toks[j + 2] == ("PUNCT", "(")
            ):
                k = j + 3
                depth = 1
                body = []
                while k < n and depth > 0:
                    tk, tt = toks[k]
                    if tk == "PUNCT" and tt == "(":
                        depth += 1
                    elif tk == "PUNCT" and tt == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    body.append(tt)
                    k += 1
                if depth == 0:
                    yield f"#[{toks[j + 1][1]}({' '.join(body)})]"
                    i = k + 1
                    continue
        # Macro form: `cfg` `!` (`(` | `[` | `{`) ...
        if (
            kind == "IDENT"
            and text == "cfg"
            and i + 2 < n
            and toks[i + 1] == ("PUNCT", "!")
            and toks[i + 2][0] == "PUNCT"
            and toks[i + 2][1] in ("(", "[", "{")
        ):
            open_d = toks[i + 2][1]
            close_d = {")": ")", "(": ")", "[": "]", "{": "}"}[open_d]
            k = i + 3
            depth = 1
            body = []
            while k < n and depth > 0:
                tk, tt = toks[k]
                if tk == "PUNCT" and tt == open_d:
                    depth += 1
                elif tk == "PUNCT" and tt == close_d:
                    depth -= 1
                    if depth == 0:
                        break
                body.append(tt)
                k += 1
            if depth == 0:
                yield f"cfg!({' '.join(body)})"
                i = k + 1
                continue
        i += 1


def _iter_rust_use_trees(clean_rs):
    """Yield raw `use` tree strings from token stream (handles `use::std::{...};`, `use{...};`, etc.)."""
    toks = _tokenize_rust_minimal(clean_rs)
    n = len(toks)
    i = 0
    while i < n:
        if toks[i] == ("IDENT", "use"):
            prev_is_path = i > 0 and toks[i - 1][0] in ("COLON2",)
            if not prev_is_path:
                j = i + 1
                parts = []
                while j < n and toks[j] != ("PUNCT", ";"):
                    parts.append(toks[j][1])
                    j += 1
                if j < n and toks[j] == ("PUNCT", ";") and parts:
                    yield " ".join(parts)
                    i = j + 1
                    continue
        i += 1


def _collect_rust_extern_aliases(clean_rs):
    """Return `(crate_name, alias)` pairs from `extern crate <crate> as <alias>;`."""
    toks = _tokenize_rust_minimal(clean_rs)
    n = len(toks)
    out = []
    i = 0
    while i + 4 < n:
        if (
            toks[i] == ("IDENT", "extern")
            and toks[i + 1] == ("IDENT", "crate")
            and toks[i + 2][0] == "IDENT"
            and toks[i + 3] == ("IDENT", "as")
            and toks[i + 4][0] == "IDENT"
        ):
            out.append((toks[i + 2][1], toks[i + 4][1]))
            i += 5
            continue
        i += 1
    return out


def _collect_rust_use_and_aliases(clean_rs):
    """Order-independent, scope-preserving collection of Rust `use` entries and multi-target namespace aliases.

    Stores ALL candidate target segment paths for each alias across lexical scopes (so an inner
    `mod other { use core as s; }` never overwrites an outer `use std as s;`).
    """
    raw_uses = list(_iter_rust_use_trees(clean_rs))
    parsed_uses = [(raw, _expand_rust_use_entries(raw)) for raw in raw_uses]
    ns_aliases = {}  # alias -> list[tuple[str, ...]]

    def _add_alias(alias, segs):
        if not alias or not segs or alias == segs[0]:
            return
        t = tuple(segs)
        lst = ns_aliases.setdefault(alias, [])
        if t not in lst:
            lst.append(t)

    for crate_name, alias in _collect_rust_extern_aliases(clean_rs):
        _add_alias(alias, [crate_name])
    for _raw, entries in parsed_uses:
        for ep, alias in entries:
            segs = [s for s in ep.lstrip(":").split("::") if s]
            _add_alias(alias, segs)
    # Transitive closure across all candidate alias targets (bounded, cycle-safe).
    for _ in range(max(1, len(ns_aliases) + 2)):
        changed = False
        for alias, targets in list(ns_aliases.items()):
            for segs in list(targets):
                if segs and segs[0] in ns_aliases and segs[0] != alias:
                    for repl in ns_aliases[segs[0]]:
                        expanded = repl + segs[1:]
                        if len(expanded) <= 32 and expanded not in targets:
                            targets.append(expanded)
                            changed = True
        if not changed:
            break
    return parsed_uses, ns_aliases


def _expand_all_alias_paths(segs, ns_aliases):
    """Return all possible resolved segment paths for `segs` across every alias binding in scope."""
    results = []
    seen = set()
    queue = [tuple(segs)]
    while queue and len(results) < 32:
        cur = queue.pop(0)
        if cur in seen:
            continue
        seen.add(cur)
        results.append(list(cur))
        if cur and cur[0] in ns_aliases:
            for repl in ns_aliases[cur[0]]:
                nxt = repl + cur[1:]
                if len(nxt) <= 32 and nxt not in seen:
                    queue.append(nxt)
    return results


def rust_rules(path, source):
    if path.startswith("crates/sakamoto-ui/"):
        clean_rs = _strip_rust_comments_and_strings(source)
        norm_rs = re.sub(r"\s*::\s*", "::", clean_rs)
        yield from matches("B03", path, norm_rs, UI)
        # Complete multi-line #[cfg(...)] / cfg!(...) platform predicate check via token stream.
        platform_cfg_re = re.compile(
            r"\b(?:unix|linux|android|windows|macos|ios|target_os|target_family|target_env|target_vendor)\b"
        )
        for cfg_expr in _iter_rust_cfg_expressions(clean_rs):
            if platform_cfg_re.search(cfg_expr):
                compact = " ".join(cfg_expr.split())
                yield f"B03 {path}: forbidden platform cfg {compact}"
        # Scope-preserving, order-independent `use` + `extern crate` + glob alias checks.
        feature = re.search(r"/features?/([^/]+)/", path)
        other_feat_set = {f for f in _ui_feature_names() if not feature or f != feature[1]}
        parsed_uses, ns_aliases = _collect_rust_use_and_aliases(clean_rs)

        def _is_forbidden_ui_segs(segs):
            for rsegs in _expand_all_alias_paths(segs, ns_aliases):
                if len(rsegs) >= 2 and rsegs[0] == "std" and rsegs[1] in {"os", "env", "*"}:
                    return True
                if feature and other_feat_set:
                    if len(rsegs) >= 2 and rsegs[0] == "super" and rsegs[1] in other_feat_set:
                        return True
                    if len(rsegs) >= 3 and rsegs[0] == "crate" and rsegs[1] == "features" and (
                        rsegs[2] in other_feat_set or rsegs[2] == "*"
                    ):
                        return True
            return False

        for raw_use, entries in parsed_uses:
            flagged_use = False
            for ep, _alias in entries:
                segs = [s for s in ep.lstrip(":").split("::") if s]
                if _is_forbidden_ui_segs(segs):
                    flagged_use = True
            if flagged_use:
                yield f"B03 {path}: use {raw_use};"
        if ns_aliases:
            for m_qp in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\b", norm_rs):
                qsegs = [s for s in m_qp.group(1).split("::") if s]
                if qsegs and qsegs[0] in ns_aliases and _is_forbidden_ui_segs(qsegs):
                    yield f"B03 {path}: aliased forbidden path {m_qp.group(1)}"
        if feature:
            domain = feature[1].lower().replace("_", "")
            other_feats = "|".join(re.escape(f) for f in sorted(other_feat_set))
            for line in norm_rs.splitlines():
                for store in re.findall(r"\b([A-Z]\w*)Store\b", line):
                    if store.lower() != domain:
                        yield f"B03 {path}: {line.strip()}"
                if re.search(r"\b(?:features?|stores?)::(?!"+re.escape(feature[1])+r"::)\w+::.*[Ss]tore", line):
                    yield f"B03 {path}: {line.strip()}"
                if other_feats:
                    if re.search(r"\b(?:super|crate::features)::(?:"+other_feats+r")\b", line):
                        yield f"B03 {path}: {line.strip()}"
    if path.startswith("crates/control-ipc/src/") and "/transport/unix/" not in path:
        clean_rs = _strip_rust_comments_and_strings(source)
        norm_rs = re.sub(r"\s*::\s*", "::", clean_rs)
        yield from matches("B04", path, norm_rs, OS)
        parsed_uses, ns_aliases = _collect_rust_use_and_aliases(clean_rs)

        def _is_forbidden_ipc_segs(segs):
            for rsegs in _expand_all_alias_paths(segs, ns_aliases):
                if len(rsegs) >= 2 and rsegs[0] == "std" and rsegs[1] in {"os", "*"}:
                    return True
            return False

        for raw_use, entries in parsed_uses:
            for ep, _alias in entries:
                if _is_forbidden_ipc_segs([s for s in ep.lstrip(":").split("::") if s]):
                    yield f"B04 {path}: forbidden OS import use {raw_use};"
                    break
        if ns_aliases:
            for m_qp in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+)\b", norm_rs):
                qsegs = [s for s in m_qp.group(1).split("::") if s]
                if qsegs and qsegs[0] in ns_aliases and _is_forbidden_ipc_segs(qsegs):
                    yield f"B04 {path}: aliased forbidden OS path {m_qp.group(1)}"
    if path.startswith("crates/product-core/src/"):
        backend = r"\b(?:Linux|Android|Unix|Host|Platform)\w*Backend\b|::platform::"
        if "dispatch" in path.lower():
            yield from matches("B04", path, source, OS + "|" + backend)
        else:
            for body in re.findall(r"\b(?:fn dispatch\w*|impl [^\n]*Dispatcher).*?^}", source, re.M | re.S):
                yield from matches("B04", path, body, backend)


def c_code(source):
    # Keep quoted include paths, but never interpret comments or literal data as calls.
    source = source.replace("\\\n", "")
    tokens = r"""(#\s*include\s*"[^"\n]*")|//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"""
    source = re.sub(tokens, lambda m: m[1] or " ", source, flags=re.S)
    source = re.sub(r"(\.|->)\s+", r"\1", source)
    return re.sub(r"(?<=\w)\s*\n\s*(?=\()", " ", source)


PRIVATE_LAYERS = {"native", "runtime", "adapters", "bridge", "vpp"}
PRIVATE_HEADERS = {p.name for layer in PRIVATE_LAYERS for p in (PRODUCT/layer).rglob("*.h")}
PRIVATE_HEADERS.update({"product_packet_kernel.h", "product_lpi.h"})
RUNTIME_FORBIDDEN_LAYERS = {"adapters", "vpp", "bridge", "adapter"}
_RUNTIME_ALLOWED_HEADER_NAMES = {
    p.name for layer in ("include", "core", "runtime") for p in (PRODUCT / layer).rglob("*.h")
}
RUNTIME_FORBIDDEN_HEADERS = {
    p.name for layer in ("adapters", "vpp", "bridge") for p in (PRODUCT / layer).rglob("*.h")
} - _RUNTIME_ALLOWED_HEADER_NAMES
# Strict ISO C11 standard library header allowlist (no POSIX <sched.h>, <unistd.h>, <pthread.h>, <sys/*>).
_ISO_C11_STD_HEADERS = frozenset({
    "assert.h", "complex.h", "ctype.h", "errno.h", "fenv.h", "float.h",
    "inttypes.h", "iso646.h", "limits.h", "locale.h", "math.h", "setjmp.h",
    "signal.h", "stdalign.h", "stdarg.h", "stdatomic.h", "stdbool.h",
    "stddef.h", "stdint.h", "stdio.h", "stdlib.h", "stdnoreturn.h",
    "string.h", "tgmath.h", "threads.h", "time.h", "uchar.h", "wchar.h", "wctype.h",
})


def _is_core_project_header(path, hdr):
    """Return True iff quoted header `hdr` resolves to an allowed project header (core/ or include/)."""
    candidates = [PRODUCT / hdr, PRODUCT / "include" / hdr, PRODUCT / "core" / hdr]
    src_p = (ROOT / path) if str(path).startswith("src/product/") else (PRODUCT / path)
    if src_p.parent != PRODUCT:
        candidates.insert(0, src_p.parent / hdr)
    return any(c.is_file() for c in candidates)


def _check_iso_c11_system_includes(rule, path, clean_source):
    for hdr in re.findall(r"#\s*include\s*<([^>]+)>", clean_source):
        h = hdr.strip()
        if h not in _ISO_C11_STD_HEADERS:
            yield f"{rule} {path}: non-ISO-C11 system include <{h}>"
    if rule == "B05":
        for hdr in re.findall(r'#\s*include\s*"([^"]+)"', clean_source):
            h = hdr.strip()
            if h not in _ISO_C11_STD_HEADERS and not _is_core_project_header(path, h):
                yield f'{rule} {path}: non-ISO-C11 quoted system include "{h}"'


def _check_core_c_trace(rel, path, extra_includes=()):
    """Run strict ISO C11 `-H` header-resolution trace for a `core/` translation unit."""
    cmd = [
        "cc", "-std=c11", "-pedantic-errors", "-fsyntax-only", "-H",
        "-I", str(PRODUCT), "-I", str(PRODUCT / "include"), "-I", str(PRODUCT / "core"),
        *[str(inc) for inc in extra_includes],
        str(path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if proc.returncode:
        yield f"B05 {rel} C11: {proc.stderr[-500:]}"
    for dots, header in re.findall(r"^(\.+) (.+)$", proc.stderr, re.M):
        h = Path(header).resolve()
        if h.is_relative_to(ROOT):
            if h.is_relative_to(PRODUCT) and h.relative_to(PRODUCT).parts[0] in PRIVATE_LAYERS:
                yield f"B05 {rel} -> {header}"
            clean_h = c_code(h.read_text())
            yield from _check_iso_c11_system_includes("B05", str(h.relative_to(ROOT)), clean_h)
            if not h.is_relative_to(PRODUCT / "core"):
                yield from matches("B05", str(h.relative_to(ROOT)), clean_h, PLATFORM)
        else:
            # Any direct (depth-1) system header must be in the ISO C11 allowlist regardless of `<...>` vs `"..."`!
            if len(dots) == 1 and h.name not in _ISO_C11_STD_HEADERS:
                yield f"B05 {rel} -> direct non-ISO-C11 system header {header}"
            elif (
                "/sys/" in header and not header.endswith("/sys/cdefs.h")
                or re.search(r"/(?:unistd|pthread|sched|strings|linux/.*|jni|netinet/.*)\.h$", header)
            ):
                yield f"B05 {rel} -> {header}"


def _check_runtime_c_trace(rel, path, extra_includes=()):
    """Run `-H` resolved-header trace for a `runtime/` translation unit (catches `#include MACRO` adapter/vpp leaks)."""
    cmd = [
        "cc", "-std=c11", "-fsyntax-only", "-H",
        "-I", str(PRODUCT), "-I", str(PRODUCT / "include"),
        "-I", str(PRODUCT / "core"), "-I", str(PRODUCT / "runtime"),
        *[str(inc) for inc in extra_includes],
        str(path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if proc.returncode:
        yield f"B06 {rel} C11 trace: {proc.stderr[-500:]}"
    for _dots, header in re.findall(r"^(\.+) (.+)$", proc.stderr, re.M):
        h = Path(header).resolve()
        if h.is_relative_to(PRODUCT):
            top = h.relative_to(PRODUCT).parts[0]
            if top in {"adapters", "vpp", "bridge"}:
                yield f"B06 {rel} -> private {top} header {header}"


def _expand_c_include_macros(clean_source):
    """Extract all `#include` header operands including object/function-like macro-expanded `#include HDR`."""
    obj_macros = {}
    fn_macros = {}
    resolved = []
    logical_lines = re.sub(r"\\\r?\n", "", clean_source).splitlines()

    def _expand_expr(expr, depth=0):
        cur = expr.strip()
        if depth > 8:
            return cur
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", cur) and cur in obj_macros:
            return _expand_expr(obj_macros[cur], depth + 1)
        m_fn = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*\((.*)\)", cur)
        if m_fn and m_fn.group(1) in fn_macros:
            params, body = fn_macros[m_fn.group(1)]
            raw_args = [a.strip() for a in m_fn.group(2).split(",")] if m_fn.group(2).strip() else []
            if len(raw_args) == len(params):
                out = body
                for p, a in zip(params, raw_args):
                    out = re.sub(rf"\b{re.escape(p)}\b", a, out)
                return _expand_expr(out, depth + 1)
        return cur

    for line in logical_lines:
        s = line.strip()
        if not s.startswith("#"):
            continue
        m_undef = re.match(r"^#\s*undef\s+([A-Za-z_][A-Za-z0-9_]*)\b", s)
        if m_undef:
            obj_macros.pop(m_undef.group(1), None)
            fn_macros.pop(m_undef.group(1), None)
            continue
        m_fn_def = re.match(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\(([^)]*)\)\s*(.*)$", s)
        if m_fn_def:
            params = [p.strip() for p in m_fn_def.group(2).split(",") if p.strip()]
            fn_macros[m_fn_def.group(1)] = (params, m_fn_def.group(3).strip())
            continue
        m_obj_def = re.match(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$", s)
        if m_obj_def:
            obj_macros[m_obj_def.group(1)] = m_obj_def.group(2).strip()
            continue
        m_inc = re.match(r"^#\s*include\s+(.+)$", s)
        if m_inc:
            exp = _expand_expr(m_inc.group(1))
            m_hdr = re.match(r'^["<]([^">]+)[">]$', exp)
            if m_hdr:
                resolved.append((exp[0], m_hdr.group(1).strip()))
    return resolved


def c_rules(path, source):
    raw_no_comments = re.sub(r"//[^\n]*|/\*.*?\*/", " ", source, flags=re.S)
    macro_includes = _expand_c_include_macros(raw_no_comments)
    source = c_code(source)
    if path.startswith("core/"):
        yield from matches("B05", path, source, PLATFORM)
        yield from _check_iso_c11_system_includes("B05", path, source)
        for kind, hdr in macro_includes:
            if kind == "<" and hdr not in _ISO_C11_STD_HEADERS:
                yield f"B05 {path}: macro-expanded non-ISO-C11 include <{hdr}>"
            elif kind == '"' and hdr not in _ISO_C11_STD_HEADERS and not _is_core_project_header(path, hdr):
                yield f'B05 {path}: macro-expanded non-ISO-C11 quoted include "{hdr}"'
            target = Path(hdr)
            if set(target.parts[:-1]) & (PRIVATE_LAYERS | {"adapter"}) or target.name in PRIVATE_HEADERS:
                yield f"B05 {path}: private include {hdr}"
    if path.startswith("runtime/"):
        yield from matches("B06", path, source, PLATFORM + r'|#\s*include\s*["<].*(?:vpp|adapter|private)')
        for _kind, header in macro_includes:
            target = Path(header)
            if set(target.parts[:-1]) & RUNTIME_FORBIDDEN_LAYERS or target.name in RUNTIME_FORBIDDEN_HEADERS:
                yield f"B06 {path}: private adapter/vpp/bridge include {header}"
    if "/vpn/" in path or "/product_vpn_" in path:
        yield from matches("B06", path, source, r'product_root_|#\s*include.*[/"]root[/_.]')
    if path.startswith("bridge/"):
        yield from matches("B06", path, source, PLATFORM + r"|\b(?:malloc|calloc|realloc|free|fopen|fclose|static\s+(?!const|inline)\w+\s+\w+\s*[;=])")
        bridge_own = {p.name for p in (PRODUCT / "bridge").rglob("*.h")}
        bridge_forbidden_layers = {"native", "runtime", "adapters", "vpp", "adapter"}
        for _kind, header in macro_includes:
            target = Path(header)
            if set(target.parts[:-1]) & bridge_forbidden_layers or (target.name in PRIVATE_HEADERS and target.name not in bridge_own):
                yield f"B06 {path}: private include {header}"


def sources():
    for crate in ("sakamoto-ui", "control-ipc", "product-core"):
        for path in (ROOT / "crates" / crate / "src").rglob("*.rs"):
            yield from rust_rules(str(path.relative_to(ROOT)), path.read_text())
    for rule, layer in (("B05", "core"), ("B06", "runtime"), ("B06", "adapters"), ("B06", "bridge")):
        if not any((PRODUCT/layer).rglob("*.c")):
            yield f"{rule} no translation units: {layer}"
    for path in PRODUCT.rglob("*"):
        if path.suffix not in {".c", ".h", ".inc"}:
            continue
        rel = str(path.relative_to(PRODUCT))
        yield from c_rules(rel, path.read_text())
        if rel.startswith("core/") and path.suffix == ".c":
            yield from _check_core_c_trace(rel, path)
        elif rel.startswith("runtime/") and path.suffix == ".c":
            yield from _check_runtime_c_trace(rel, path)


FAULT = {"product_" + name + ".c" for name in """
packet_graph graph_lifecycle flow_evaluate flow_scope dns_datapath graph_status
flow_end flow_expiry flow_fast_aging_hook blocked_observation
root_nfqueue_adapter vpn_tun_mode vpn_tun_adapter vpn_flow_stack vpn_socket_broker""".split()}


def ownership(units, actual):
    counts = Counter(units)
    for path in counts.keys() | actual:
        if counts[path] != 1 or path not in actual:
            yield f"B07 {path}: owners={counts[path]} production={path in actual}"


def graph():
    manifest = PRODUCT / "cmake/ProductSources.cmake"
    actual = {str(p.relative_to(PRODUCT)) for p in PRODUCT.rglob("*.c")}
    if not manifest.exists():
        yield "B07 missing ProductSources.cmake"
    else:
        text = manifest.read_text()
        if re.search(r"file\s*\(\s*GLOB", text, re.I):
            yield "B07 glob"
        variables = {"PRODUCT_ROOT": str(PRODUCT)}
        units = []
        for key, value in re.findall(r"\bset\((PRODUCT_\w+)\s+([^)]*)\)", text, re.I):
            expanded = re.sub(r"\$\{(\w+)\}", lambda m: variables.get(m[1], m[0]), value)
            items = shlex.split(expanded.replace(";", " "), comments=True)
            variables[key] = " ".join(items)
            if key == "PRODUCT_FAULT_CONTROLLED_SOURCES":
                if {Path(x).name for x in items} != FAULT:
                    yield "B07 fault overlay"
            elif key.endswith("_SOURCES"):
                units.extend(x.removeprefix(str(PRODUCT)+"/") for x in items if x)
        if "PRODUCT_FAULT_CONTROLLED_SOURCES" not in variables:
            yield "B07 missing fault overlay"
        yield from ownership(units, actual)
    for cmake in (ROOT/"CMakeLists.txt", ROOT/"third_party/hev/CMakeLists.txt", VPP/"CMakeLists.txt"):
        if "ProductSources.cmake" not in cmake.read_text():
            yield f"B07 disconnected {cmake.relative_to(ROOT)}"
    _root_str = str(ROOT)
    _root_prefix = _root_str if _root_str.endswith("/") else _root_str + "/"
    _prod_str = str(PRODUCT)
    _prod_prefix = _prod_str if _prod_str.endswith("/") else _prod_str + "/"
    _resolve_cache = {}

    def _is_under_prod(p):
        ps = str(p)
        return ps == _prod_str or ps.startswith(_prod_prefix)

    def _rel(path):
        ps = str(path)
        if ps.startswith(_root_prefix):
            return ps[len(_root_prefix):]
        return path.relative_to(ROOT) if path.is_relative_to(ROOT) else path

    def _fast_shlex_split(text):
        if "'" not in text and '"' not in text and "\\" not in text:
            return text.split()
        return shlex.split(text)

    def _norm_obj_path(raw_obj, base_dir, tree_base):
        raw_s = raw_obj if isinstance(raw_obj, str) else str(raw_obj)
        joined = raw_s if raw_s.startswith("/") else f"{base_dir}/{raw_s}"
        norm = os.path.normpath(joined)
        tb = str(tree_base)
        if norm == tb:
            return "."
        prefix = tb if tb.endswith("/") else tb + "/"
        return norm[len(prefix):] if norm.startswith(prefix) else norm

    def _norm_src_path(raw_src, base_dir):
        raw_s = raw_src if isinstance(raw_src, str) else str(raw_src)
        joined = raw_s if raw_s.startswith("/") else f"{base_dir}/{raw_s}"
        return Path(os.path.normpath(joined))

    def _extract_audit_obj_and_src(audit, dir_base, tree_base, *, require_c_compiler=False):
        """Fail-closed compiler/output/language/source extraction from an already-normalized `DriverAudit`."""
        if not audit.executable:
            return "", None, "empty compiler command"
        if require_c_compiler:
            if not audit.is_effective_c_frontend():
                active_lang = None
                for lang in audit.lang_overrides:
                    active_lang = None if lang == "none" else lang
                if active_lang is not None and active_lang != "c":
                    return "", None, f"non-C language override -x {active_lang!r}"
                return "", None, (
                    f"non-C compiler command {audit.executable!r} "
                    f"(driver_modes={audit.driver_modes}, lang={audit.lang_overrides})"
                )
        else:
            if not nca.is_compiler_binary(audit.executable):
                return "", None, f"non-compiler command {audit.executable!r}"
        if audit.has_dry_run_mode:
            flag_desc = audit.dry_run_flags[0] if audit.dry_run_flags else audit.executable
            return "", None, f"non-object compilation mode {flag_desc}"
        if not audit.is_compile_only:
            return "", None, "missing -c compile flag"
        all_pos = (
            audit.source_inputs
            + audit.other_positional_inputs
            + audit.object_inputs
            + audit.archive_inputs
            + audit.shared_lib_inputs
        )
        if not all_pos:
            return "", None, "missing -c compile source operand"
        if len(all_pos) > 1:
            return "", None, f"multiple compile source operands: {all_pos}"
        src_path = _norm_src_path(all_pos[0].strip(), dir_base)
        norm_objs = []
        for raw_o in audit.output_paths:
            if not raw_o.strip():
                return "", None, "empty -o argument"
            norm_objs.append(_norm_obj_path(raw_o.strip(), dir_base, tree_base))
        uniq_objs = sorted(set(norm_objs))
        if len(uniq_objs) > 1:
            return "", None, f"conflicting -o arguments: {uniq_objs}"
        return (uniq_objs[0] if uniq_objs else ""), src_path, None

    def _extract_tokens_obj_and_src(tokens, dir_base, tree_base, *, require_c_compiler=False):
        """Fail-closed compiler/output/language/source extraction backed by shared `ninja_cmd_audit.normalize_driver_args`."""
        return _extract_audit_obj_and_src(
            nca.normalize_driver_args(tokens), dir_base, tree_base, require_c_compiler=require_c_compiler
        )

    def _validate_compile_entry(entry, dir_base, tree_base, norm_file, *, require_c_compiler=False):
        """Fail-closed validation of `command`, `arguments`, `output`, `-o`, compiler, and `-c` source."""
        norm_out = ""
        if "output" in entry:
            raw_out = entry.get("output")
            if not isinstance(raw_out, str) or not raw_out.strip():
                return "", "invalid output field"
            norm_out = _norm_obj_path(raw_out.strip(), dir_base, tree_base)

        has_args_key = "arguments" in entry
        has_cmd_key = "command" in entry
        if not has_args_key and not has_cmd_key:
            return "", "missing command/arguments"

        args_tokens = None
        cmd_tokens = None
        if has_args_key:
            raw_args = entry.get("arguments")
            if not isinstance(raw_args, list) or not raw_args or not all(isinstance(a, str) for a in raw_args):
                return "", "invalid arguments list"
            if not raw_args[0].strip():
                return "", "empty arguments[0]"
            args_tokens = raw_args
        if has_cmd_key:
            raw_cmd = entry.get("command")
            if not isinstance(raw_cmd, str) or not raw_cmd.strip():
                return "", "invalid command string"
            try:
                cmd_tokens = _fast_shlex_split(raw_cmd)
            except ValueError as exc:
                return "", f"unparseable command: {exc}"
            if not cmd_tokens:
                return "", "empty command"

        if args_tokens is not None and cmd_tokens is not None and args_tokens != cmd_tokens:
            return "", "arguments conflicts with command token list"

        active_tokens = args_tokens if args_tokens is not None else cmd_tokens
        label = "arguments" if args_tokens is not None else "command"
        audit = nca.normalize_driver_args(active_tokens)
        if audit.wrapper_errors:
            return "", f"{label} wrapper error {audit.wrapper_errors}"
        w_errs = nca.verify_wrapper_steps(audit.wrapper_steps, dir_base, _resolve_cache=_resolve_cache)
        if w_errs:
            return "", f"{label} {w_errs[0]}"
        if audit.response_files:
            return "", f"{label} unsupported response file {audit.response_files}"
        if audit.opaque_forwarded:
            return "", f"{label} unsupported forwarded option {audit.opaque_forwarded}"
        if audit.unknown_flags:
            return "", f"{label} unrecognized compiler flag {audit.unknown_flags}"
        if audit.ambiguous_macro_flags:
            return "", f"{label} ambiguous macro option {audit.ambiguous_macro_flags}"
        cmd_obj, cmd_src, err = _extract_audit_obj_and_src(
            audit, dir_base, tree_base, require_c_compiler=require_c_compiler
        )
        if err is not None:
            return "", f"{label} {err}"
        if cmd_src != norm_file:
            return "", f"command -c={cmd_src} conflicts with file={norm_file}"
        if cmd_obj:
            if norm_out and norm_out != cmd_obj:
                return "", f"output={norm_out} conflicts with command -o={cmd_obj}"
            return cmd_obj, None
        # No explicit `-o`: compiler writes `<stem>.o` in `directory`. Never let `output` metadata forge a different path.
        default_obj = _norm_obj_path(cmd_src.stem + ".o", dir_base, tree_base)
        if norm_out and norm_out != default_obj:
            return "", f"missing -o flag; output={norm_out} does not match compiler default {default_obj}"
        return default_obj, None

    def _loads_no_duplicate_keys(raw_text):
        def _hook(pairs):
            obj = {}
            for k, v in pairs:
                if k in obj:
                    raise ValueError(f"duplicate JSON key {k!r}")
                obj[k] = v
            return obj
        return json.loads(raw_text, object_pairs_hook=_hook)

    _parse_failed = object()
    for tree in TREES.values():
        cc_json = tree/"compile_commands.json"
        ninja = tree/"build.ninja"
        cache_txt = tree/"CMakeCache.txt"
        generator = ""
        if cache_txt.is_file():
            m_gen = re.search(r"^CMAKE_GENERATOR:INTERNAL=(.+)$", cache_txt.read_text(), re.M)
            if m_gen:
                generator = m_gen.group(1).strip()
        if generator == "Ninja" and not ninja.is_file():
            yield f"B07 missing graph {_rel(ninja)} for Ninja generator"
        elif generator and generator != "Ninja" and not cc_json.is_file():
            yield f"B07 missing graph {_rel(cc_json)} for {generator} generator"
        if not cc_json.is_file() and not ninja.is_file():
            yield f"B07 missing graph {_rel(tree)} (need compile_commands.json or build.ninja)"
            continue
        tree_base = tree.resolve() if tree.exists() else tree
        cc_ok = False
        cc_product_edges = Counter()
        cc_all_objs = Counter()
        if cc_json.is_file():
            try:
                entries = json.loads(cc_json.read_text())
            except (OSError, ValueError) as exc:
                yield f"B07 invalid compile_commands {_rel(cc_json)}: {exc}"
                entries = _parse_failed
            if entries is not _parse_failed:
                if not isinstance(entries, list):
                    yield f"B07 invalid compile_commands {_rel(cc_json)}: expected JSON array"
                elif not entries:
                    yield f"B07 empty compile_commands {_rel(cc_json)}"
                else:
                    valid_entries = 0
                    had_entry_err = False
                    for entry in entries:
                        if not isinstance(entry, dict):
                            yield f"B07 invalid compile_commands entry in {_rel(cc_json)}"
                            had_entry_err = True
                            continue
                        raw_file = entry.get("file")
                        raw_dir = entry.get("directory")
                        if not isinstance(raw_file, str) or not raw_file.strip():
                            yield f"B07 invalid compile_commands entry in {_rel(cc_json)}"
                            had_entry_err = True
                            continue
                        if not isinstance(raw_dir, str) or not raw_dir.strip():
                            yield f"B07 invalid compile_commands directory in {_rel(cc_json)}"
                            had_entry_err = True
                            continue
                        dir_base = Path(raw_dir)
                        if not dir_base.is_absolute():
                            dir_base = tree_base / dir_base
                        if dir_base.exists():
                            dir_base = dir_base.resolve()
                        src = _norm_src_path(raw_file, dir_base)
                        is_prod_c = src.suffix == ".c" and _is_under_prod(src)
                        norm_obj, entry_err = _validate_compile_entry(
                            entry, dir_base, tree_base, src, require_c_compiler=is_prod_c
                        )
                        if entry_err is not None:
                            yield f"B07 compile_commands entry mismatch in {_rel(cc_json)}: {entry_err}"
                            had_entry_err = True
                            continue
                        valid_entries += 1
                        if norm_obj:
                            cc_all_objs[norm_obj] += 1
                        if is_prod_c:
                            rel_prod = str(src.relative_to(PRODUCT))
                            if not norm_obj:
                                yield f"B07 missing compile_commands object target in {_rel(cc_json)}: {rel_prod}"
                                had_entry_err = True
                            else:
                                cc_product_edges[(rel_prod, norm_obj)] += 1
                            if rel_prod not in actual:
                                yield f"B07 stale object {src}"
                    if valid_entries == 0 and not had_entry_err:
                        yield f"B07 empty compile_commands {_rel(cc_json)}"
                    elif not cc_product_edges and not had_entry_err:
                        yield f"B07 missing product C compile edges in {_rel(cc_json)}"
                    else:
                        for obj, count in sorted(cc_all_objs.items()):
                            if count > 1:
                                yield f"B07 duplicate object target in {_rel(cc_json)}: {obj} (x{count})"
                        if not had_entry_err:
                            cc_ok = True
        ninja_ok = False
        ninja_product_edges = Counter()
        if ninja.is_file():
            # Unified complete Ninja graph evaluator (shared with plugin & Android validators).
            tree_graph = None
            try:
                tree_graph = nca.parse_ninja_build_dir(tree_base)
            except nca.NinjaInspectionError as exc:
                yield f"B07 invalid build graph {_rel(ninja)}: {exc}"
            if tree_graph is not None:
                had_ninja_err = False
                for hit in tree_graph.rspfile_hits:
                    yield f"B07 unsupported Ninja rspfile declaration in {_rel(ninja)}: {hit}"
                    had_ninja_err = True
                ninja_all_objs = Counter()
                c_compile_count = 0
                for ed in tree_graph.edges:
                    for out_p in ed.explicit_outs + ed.implicit_outs:
                        if out_p.endswith(".o"):
                            ninja_all_objs[_norm_obj_path(out_p, tree_base, tree_base)] += 1
                    if not ed.rule_name.startswith("C_COMPILER") or not ed.explicit_outs or not ed.explicit_ins:
                        continue
                    c_compile_count += 1
                    decl_obj = _norm_obj_path(ed.explicit_outs[0], tree_base, tree_base)
                    decl_src = _norm_src_path(ed.explicit_ins[0], tree_base)
                    is_prod_c = _is_under_prod(decl_src)
                    if is_prod_c:
                        ea = nca.audit_native_edge(ed, tree_base, _resolve_cache=_resolve_cache)
                        for err_msg in ea.inspection_errors:
                            yield f"B07 invalid effective Product C compile command for {decl_obj} in {_rel(ninja)}: {err_msg}"
                            had_ninja_err = True
                        if ea.archive_ops:
                            yield f"B07 unexpected archiver op on compile edge for {decl_obj} in {_rel(ninja)}"
                            had_ninja_err = True
                        saw_prod_cc = False
                        for au, stage_cwd, _st_idx in ea.compiler_stages:
                            if au.wrapper_errors:
                                yield f"B07 unsupported wrapper in {decl_obj} in {_rel(ninja)}: {au.wrapper_errors}"
                                had_ninja_err = True
                                continue
                            if au.response_files or au.opaque_forwarded or au.unknown_flags or au.ambiguous_macro_flags:
                                yield (
                                    f"B07 unsupported compiler flag in {decl_obj} in {_rel(ninja)}: "
                                    f"rsp={au.response_files} fwd={au.opaque_forwarded} unk={au.unknown_flags}"
                                )
                                had_ninja_err = True
                                continue
                            e_obj, e_src, e_err = _extract_audit_obj_and_src(
                                au, stage_cwd, tree_base, require_c_compiler=True
                            )
                            if e_err is not None:
                                yield f"B07 invalid effective Product C compile command for {decl_obj} in {_rel(ninja)}: {e_err}"
                                had_ninja_err = True
                                continue
                            actual_e_obj = e_obj or _norm_obj_path(e_src.stem + ".o", stage_cwd, tree_base)
                            if actual_e_obj != decl_obj or e_src != decl_src:
                                yield (
                                    f"B07 effective host compile mismatch in {_rel(ninja)}: "
                                    f"effective=({e_src}, {actual_e_obj}) declared=({decl_src}, {decl_obj})"
                                )
                                had_ninja_err = True
                                continue
                            saw_prod_cc = True
                        if not saw_prod_cc:
                            yield f"B07 missing effective Product C compiler stage for {decl_obj} in {_rel(ninja)}"
                            had_ninja_err = True
                            continue
                        rel_prod = str(decl_src.relative_to(PRODUCT))
                        ninja_product_edges[(rel_prod, decl_obj)] += 1
                        if rel_prod not in actual:
                            yield f"B07 stale object {decl_src}"
                if c_compile_count == 0:
                    yield f"B07 empty build graph {_rel(ninja)}"
                elif not ninja_product_edges and not had_ninja_err:
                    yield f"B07 missing product C compile edges in {_rel(ninja)}"
                else:
                    for obj, count in sorted(ninja_all_objs.items()):
                        if count > 1:
                            yield f"B07 duplicate object target in {_rel(ninja)}: {obj} (x{count})"
                            had_ninja_err = True
                    if not had_ninja_err:
                        ninja_ok = True
        if cc_ok and ninja_ok:
            if cc_product_edges != ninja_product_edges:
                only_cc = sorted((cc_product_edges - ninja_product_edges).elements())
                only_ninja = sorted((ninja_product_edges - cc_product_edges).elements())
                yield (
                    f"B07 dual-graph mismatch in {_rel(tree)}: "
                    f"only_compile_commands={only_cc[:3]} only_ninja={only_ninja[:3]}"
                )
    plugin = False
    plugin_slots = []
    cache_root, cache_err = _active_cache_root("B07")
    if cache_err is not None:
        yield cache_err
    _KNOWN_PLUGIN_SLOTS = (
        ("host", "vpp-native"),
        ("android", "arm64-production"),
        ("android", "arm64-debug-fault-hooks"),
    )
    _NON_PLUGIN_CACHE_SLOTS = frozenset({
        ("android", "vpp-stage"),
        ("apk", "bytecode"),
    })
    if cache_root is not None and cache_root.is_dir():
        seen_slots = set()
        # Authoritative named-slot discovery (matches tools/product/build-cache.py):
        # if a known plugin-owning slot directory exists, audit it fail-closed even if its
        # `product-plugin-build/` and `flavor-manifest.json` are both missing.
        # Non-plugin slots (`android/vpp-stage`, `apk/bytecode`, `cargo/*`) are never treated as plugin slots.
        for plat, slot_name in _KNOWN_PLUGIN_SLOTS:
            cand = cache_root / plat / slot_name
            if cand.is_dir():
                plugin_slots.append(cand)
                seen_slots.add(cand)
        for slot_dir in sorted(cache_root.glob("*/*")):
            if not slot_dir.is_dir() or slot_dir in seen_slots:
                continue
            slot_key = (slot_dir.parent.name, slot_dir.name)
            if slot_key in _NON_PLUGIN_CACHE_SLOTS or slot_dir.parent.name == "cargo":
                continue
            pb = slot_dir / "product-plugin-build"
            if pb.is_dir():
                plugin_slots.append(slot_dir)
                seen_slots.add(slot_dir)
    for slot_dir in plugin_slots:
        expected_slot_id = f"{slot_dir.parent.name}/{slot_dir.name}"
        file = slot_dir / "product-plugin-build/build.ninja"
        # Authoritative platform identity derived strictly from slot directory (never overridden by cache contents).
        is_android_plugin = slot_dir.parent.name == "android"
        if not file.is_file():
            yield f"B07 missing graph {_rel(file)}"
            if not (slot_dir / "flavor-manifest.json").is_file():
                kind = "android" if is_android_plugin else "host"
                yield f"B08 missing {kind} flavor-manifest.json: {_rel(slot_dir / 'flavor-manifest.json')}"
            continue
        plugin = True
        plugin_base = file.parent.resolve() if file.parent.exists() else file.parent
        plugin_text = file.read_text()
        plugin_cache = file.parent / "CMakeCache.txt"
        cache_fault_val = None
        vpp_lib_dir = None
        trusted_ndk_toolchain_prefix = None
        if not plugin_cache.is_file():
            yield f"B08 missing plugin CMakeCache.txt: {_rel(plugin_cache)}"
        else:
            cache_text = plugin_cache.read_text()
            m_vlib = re.search(r"^VPP_LIBRARY_DIR:\w+=(.+)$", cache_text, re.M)
            if m_vlib:
                raw_vlib = m_vlib.group(1).strip()
                if raw_vlib:
                    vp = Path(raw_vlib)
                    if vp.is_absolute():
                        vpp_lib_dir = Path(os.path.normpath(str(vp)))
            if is_android_plugin:
                ndk_root_cand = None
                m_ndk = re.search(r"^ANDROID_NDK:\w+=(.+)$", cache_text, re.M)
                if m_ndk and m_ndk.group(1).strip():
                    ndk_root_cand = Path(m_ndk.group(1).strip())
                else:
                    m_tc = re.search(r"^CMAKE_TOOLCHAIN_FILE:\w+=(.+)$", cache_text, re.M)
                    if m_tc and m_tc.group(1).strip().endswith("/build/cmake/android.toolchain.cmake"):
                        ndk_root_cand = Path(m_tc.group(1).strip()).parents[2]
                if ndk_root_cand is not None:
                    resolved_ndk = ndk_root_cand.resolve() if ndk_root_cand.exists() else Path(os.path.normpath(str(ndk_root_cand)))
                    trusted_ndk_toolchain_prefix = str(resolved_ndk / "toolchains/llvm/prebuilt") + "/"
            has_android_marker = bool(re.search(
                r"^(?:ANDROID:\w+=ON|ANDROID_ABI:\w+=\S+|ANDROID_PLATFORM:\w+=\S+|CMAKE_SYSTEM_NAME:\w+=Android)$",
                cache_text,
                re.M,
            ))
            if not is_android_plugin and has_android_marker:
                yield f"B07 contradictory Android platform metadata in host plugin CMakeCache.txt: {_rel(plugin_cache)}"
            elif is_android_plugin and not has_android_marker:
                yield f"B07 missing Android platform metadata in android plugin CMakeCache.txt: {_rel(plugin_cache)}"
            cache_matches = re.findall(r"^SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS(?::([^=\n]*))?=(.*)$", cache_text, re.M)
            if len(cache_matches) == 0:
                yield f"B08 missing SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS in {_rel(plugin_cache)}"
            elif len(cache_matches) > 1:
                yield f"B08 duplicate SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS in {_rel(plugin_cache)}: {cache_matches!r}"
            else:
                raw_type, raw_cv = cache_matches[0]
                if raw_type != "BOOL":
                    yield f"B08 invalid SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS type in {_rel(plugin_cache)}: {raw_type!r}"
                elif raw_cv not in {"ON", "OFF"}:
                    yield f"B08 invalid SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS in {_rel(plugin_cache)}: {raw_cv!r}"
                else:
                    cache_fault_val = raw_cv

        flavor_manifest = slot_dir / "flavor-manifest.json"
        flavor_fault_val = None
        if not flavor_manifest.is_file():
            kind = "android" if is_android_plugin else "host"
            yield f"B08 missing {kind} flavor-manifest.json: {_rel(flavor_manifest)}"
        else:
            try:
                fm_data = _loads_no_duplicate_keys(flavor_manifest.read_text())
                if not isinstance(fm_data, dict):
                    raise ValueError("top-level JSON is not an object")
                fm_schema = fm_data.get("schema")
                if fm_schema != "sakamoto-product-build-cache/v2":
                    raise ValueError(f"invalid schema={fm_schema!r}")
                fm_slot = fm_data.get("slot")
                if fm_slot != expected_slot_id:
                    raise ValueError(f"slot mismatch: manifest={fm_slot!r}, expected={expected_slot_id!r}")
                fm_inputs = fm_data.get("inputs")
                if not isinstance(fm_inputs, dict):
                    raise ValueError("inputs is not an object")
                raw_fm = fm_inputs.get("test_fault_hooks")
                if not isinstance(raw_fm, str) or raw_fm not in {"ON", "OFF"}:
                    raise ValueError(f"invalid non-canonical test_fault_hooks={raw_fm!r}")
                flavor_fault_val = raw_fm
            except (OSError, ValueError) as exc:
                yield f"B08 invalid flavor-manifest.json {_rel(flavor_manifest)}: {exc}"
        if flavor_fault_val in {"ON", "OFF"} and cache_fault_val in {"ON", "OFF"} and flavor_fault_val != cache_fault_val:
            yield (
                f"B08 plugin flavor/cache fault mismatch in {_rel(plugin_cache)}: "
                f"flavor={flavor_fault_val}, cache={cache_fault_val}"
            )

        # Authoritative slot role derived exclusively from exact slot identifier (never checkout path substring).
        is_debug_fault_slot = expected_slot_id == "android/arm64-debug-fault-hooks"
        if is_android_plugin:
            expected_cache = "ON" if is_debug_fault_slot else "OFF"
            expected_fault_macro = "1" if is_debug_fault_slot else "0"
            if cache_fault_val in {"ON", "OFF"} and cache_fault_val != expected_cache:
                yield f"B08 plugin fault config mismatch in {_rel(plugin_cache)}: expected {expected_cache}, got {cache_fault_val}"
            if flavor_fault_val in {"ON", "OFF"} and flavor_fault_val != expected_cache:
                yield f"B08 android flavor fault config mismatch in {_rel(flavor_manifest)}: expected {expected_cache}, got {flavor_fault_val}"
        else:
            # Shared Host slot (`host/vpp-native`) requires all 3 sources (flavor, CMakeCache, Ninja units) to agree.
            expected_fault_macro = "1" if cache_fault_val == "ON" else "0"

        rules_ninja = file.parent / "CMakeFiles/rules.ninja"
        if not rules_ninja.is_file():
            yield f"B08 missing plugin rules.ninja: {_rel(rules_ninja)}"

        plugin_graph = None
        try:
            plugin_graph = nca.parse_ninja_build_dir(plugin_base)
        except nca.NinjaInspectionError as exc:
            yield f"B07 failed parsing Ninja graph in {_rel(file)}: {exc}"

        if plugin_graph is not None:
            for hit in plugin_graph.rspfile_hits:
                yield f"B07 unsupported Ninja rspfile declaration in {_rel(file)}: {hit}"

        controlled = set()
        plugin_product_units = Counter()
        plugin_product_objs = {}
        effective_producers = {}
        effective_archives = {}
        declared_archive_objs = {}
        prod_prefix = str(PRODUCT) + "/"
        tp_prefix = str(ROOT / "third_party") + "/"
        cares_prefix = str(ROOT / "third_party/cares") + "/"
        cares_ns_header = str((ROOT / "third_party/cares/namespace.h").resolve())
        pbase_prefix = str(plugin_base) + "/"
        trusted_ext_prefixes = tuple(
            str(r.resolve() if r.exists() else r) + "/"
            for r in (ROOT / "third_party", Path("/usr/lib"), Path("/lib"))
        )
        trusted_shlib_dirs = []
        if vpp_lib_dir is not None:
            vlib_s = str(vpp_lib_dir)
            if (
                vpp_lib_dir.is_relative_to(ROOT / "build-output")
                and "fixture" not in vlib_s
                and "/tests/" not in vlib_s
                and "/host-tests/" not in vlib_s
            ):
                trusted_shlib_dirs.append(vpp_lib_dir)
                if vpp_lib_dir.exists():
                    trusted_shlib_dirs.append(vpp_lib_dir.resolve())
        _ALLOWED_VPP_SHARED_LIBS = frozenset({
            "libvlibapi.so",
            "libvlibmemory.so",
            "libvlibmemoryclient.so",
            "libvnet.so",
            "libvlib.so",
            "libvppinfra.so",
            "libsvm.so",
            "libvapiclient.so",
            "libvpp_runtime.so",
        })
        _ALLOWED_SYSTEM_LIBS = frozenset({"m", "atomic", "c", "dl", "pthread", "log", "rt"})
        declared_graph_archives = {
            _norm_obj_path(out_p, plugin_base, plugin_base)
            for out_p in (plugin_graph.output_to_edge.keys() if plugin_graph is not None else ())
            if out_p.endswith(".a")
        }

        link_edges = []
        if plugin_graph is not None:
            for edge in plugin_graph.edges:
                if edge.rule_name == "phony":
                    continue
                for out_p in edge.explicit_outs + edge.implicit_outs:
                    if out_p == "product_core_plugin.so" or out_p.endswith("/product_core_plugin.so"):
                        link_edges.append((out_p, edge))
                        break

        if plugin_graph is None:
            pass
        elif len(link_edges) == 0:
            yield f"B07 missing plugin link edge for product_core_plugin.so in {_rel(file)}"
        elif len(link_edges) > 1:
            yield f"B07 duplicate plugin link edges for product_core_plugin.so in {_rel(file)} (x{len(link_edges)})"
        else:
            plugin_target, plugin_link_edge = link_edges[0]
            plugin_target_norm = _norm_obj_path(plugin_target, plugin_base, plugin_base)
            # Traverse from the ACTUAL requested target alias `product_core_plugin` (what CMake/Ninja builds)
            # and verify `plugin_link_edge` is genuinely reachable from it!
            try:
                if "product_core_plugin" in plugin_graph.known_nodes:
                    reachable_edges = nca.collect_reachable_edges(plugin_graph, ["product_core_plugin"])
                    if not any(id(ed) == id(plugin_link_edge) for ed in reachable_edges):
                        yield (
                            f"B07 requested target 'product_core_plugin' does not reach plugin link edge "
                            f"{plugin_target} in {_rel(file)}"
                        )
                        reachable_edges = None
                else:
                    yield f"B07 missing requested plugin target alias 'product_core_plugin' in {_rel(file)}"
                    reachable_edges = None
            except nca.NinjaInspectionError as exc:
                yield f"B07 ninja command expansion failed for {_rel(file)}: {exc}"
                reachable_edges = None

            if reachable_edges is not None:
                link_stages = []
                archive_ops_by_target = {}
                for ed in reachable_edges:
                    if ed.rule_name == "phony":
                        continue
                    is_link_edge = id(ed) == id(plugin_link_edge)
                    arc_outs = [
                        _norm_obj_path(o, plugin_base, plugin_base)
                        for o in ed.explicit_outs
                        if o.endswith(".a")
                    ]
                    obj_outs = [
                        _norm_obj_path(o, plugin_base, plugin_base)
                        for o in ed.explicit_outs
                        if o.endswith(".o")
                    ]
                    for ao in arc_outs:
                        declared_archive_objs[ao] = [
                            _norm_obj_path(inp, plugin_base, plugin_base)
                            for inp in ed.explicit_ins
                            if inp.endswith(".o")
                        ]
                    if not (is_link_edge or arc_outs or obj_outs):
                        continue
                    ea = nca.audit_native_edge(ed, plugin_base, _resolve_cache=_resolve_cache)
                    for err_msg in ea.inspection_errors:
                        yield f"B07 invalid reachable plugin edge in {_rel(file)}: {err_msg}"
                    edge_produced_compile = False
                    edge_produced_archive = False
                    for arc_op, op_cwd, _st_idx in ea.archive_ops:
                        if arc_op.kind == "unsupported":
                            yield f"B07 unsupported archive command in {_rel(file)}: {arc_op.detail}"
                            continue
                        if arc_op.kind == "remove_file":
                            for ap in arc_op.archive_paths:
                                anorm = _norm_obj_path(ap, op_cwd, plugin_base)
                                archive_ops_by_target.setdefault(anorm, []).append((arc_op, op_cwd))
                            continue
                        if arc_op.kind == "index":
                            for ap in arc_op.archive_paths:
                                anorm = _norm_obj_path(ap, op_cwd, plugin_base)
                                archive_ops_by_target.setdefault(anorm, []).append((arc_op, op_cwd))
                            continue
                        anorm = _norm_obj_path(arc_op.archive_paths[0], op_cwd, plugin_base)
                        archive_ops_by_target.setdefault(anorm, []).append((arc_op, op_cwd))
                        edge_produced_archive = True
                    for audit, op_cwd, _st_idx in ea.compiler_stages:
                        if audit.wrapper_errors:
                            yield f"B07 unsupported command wrapper in {_rel(file)}: {audit.wrapper_errors}"
                            continue
                        is_plugin_link = is_link_edge or any(
                            o.endswith("product_core_plugin.so") for o in audit.output_paths
                        ) or (audit.is_shared and not audit.is_compile_only)
                        if is_plugin_link:
                            link_stages.append((audit, op_cwd))
                            continue
                        if audit.response_files:
                            yield f"B07 unsupported response file in compile command in {_rel(file)}: {audit.response_files}"
                            continue
                        if audit.opaque_forwarded:
                            yield f"B08 unsupported forwarded/driver option in compile command in {_rel(file)}: {audit.opaque_forwarded}"
                            continue
                        if audit.unknown_flags:
                            yield f"B07 unrecognized compiler flag in compile command in {_rel(file)}: {audit.unknown_flags}"
                            continue
                        if audit.ambiguous_macro_flags:
                            yield f"B08 ambiguous driver option before macro in {_rel(file)}: {audit.ambiguous_macro_flags}"
                            continue
                        eff_obj, eff_src, eff_err = _extract_audit_obj_and_src(
                            audit, op_cwd, plugin_base, require_c_compiler=False
                        )
                        if eff_err is not None:
                            yield f"B07 invalid plugin transitive compile command in {_rel(file)}: {eff_err}"
                            continue
                        actual_eff_obj = eff_obj or _norm_obj_path(eff_src.stem + ".o", op_cwd, plugin_base)
                        decl_objs = [_norm_obj_path(o, plugin_base, plugin_base) for o in ed.explicit_outs if o.endswith(".o")]
                        decl_srcs = [_norm_src_path(s, plugin_base) for s in ed.explicit_ins]
                        if decl_objs and actual_eff_obj not in decl_objs:
                            yield (
                                f"B07 plugin compile output mismatch in {_rel(file)}: "
                                f"effective={actual_eff_obj} declared={decl_objs}"
                            )
                        if len(decl_srcs) != 1 or eff_src != decl_srcs[0]:
                            yield (
                                f"B07 plugin compile source mismatch in {_rel(file)}: "
                                f"effective={eff_src} declared={[str(s) for s in decl_srcs]}"
                            )
                        eff_src_str = str(eff_src)
                        if "fixture" in eff_src_str or "/tests/" in eff_src_str or "/host-tests/" in eff_src_str:
                            yield f"B07 fixture compiled for plugin in {_rel(file)}: {actual_eff_obj} -> {eff_src}"
                            continue
                        if not (
                            eff_src_str.startswith(prod_prefix)
                            or eff_src_str.startswith(tp_prefix)
                            or eff_src_str.startswith(pbase_prefix)
                        ):
                            yield f"B07 untrusted effective source compiled for plugin in {_rel(file)}: {actual_eff_obj} -> {eff_src}"
                            continue
                        if audit.forced_includes:
                            disallowed_inc = []
                            for fi in audit.forced_includes:
                                inc_parts = fi.split(None, 1)
                                inc_flag = inc_parts[0]
                                inc_raw = inc_parts[1] if len(inc_parts) == 2 else ""
                                if (
                                    eff_src_str.startswith(cares_prefix)
                                    and inc_flag == "-include"
                                    and inc_raw
                                    and str(_norm_src_path(inc_raw, op_cwd).resolve()) == cares_ns_header
                                ):
                                    continue
                                disallowed_inc.append(fi)
                            if disallowed_inc:
                                yield (
                                    f"B08 unsupported hidden preprocessor include option for "
                                    f"{eff_src.name} in {_rel(file)}: {disallowed_inc}"
                                )
                                continue
                        if actual_eff_obj in effective_producers:
                            yield f"B07 duplicate effective compile producer in {_rel(file)}: {actual_eff_obj}"
                        effective_producers[actual_eff_obj] = (eff_src, audit)
                        edge_produced_compile = True

                        is_product_unit = _is_under_prod(eff_src) or "product_core_plugin.dir/" in actual_eff_obj
                        if is_product_unit:
                            _, _, prod_c_err = _extract_audit_obj_and_src(
                                audit, op_cwd, plugin_base, require_c_compiler=True
                            )
                            if prod_c_err is not None:
                                yield f"B07 invalid plugin Product C compile command in {_rel(file)}: {prod_c_err}"
                                continue
                            if not _is_under_prod(eff_src):
                                yield f"B07 non-product source in plugin target in {_rel(file)}: {eff_src}"
                                continue
                            rel_prod = str(eff_src.relative_to(PRODUCT))
                            if rel_prod not in actual:
                                yield f"B07 stale object {eff_src}"
                            hits, anomalies = nca.parse_protected_macro_ops(
                                audit.macro_ops, "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS"
                            )
                            if anomalies:
                                yield f"B08 invalid fault macro syntax for {rel_prod} in {_rel(file)}: {anomalies}"
                                continue
                            if hits:
                                controlled.add(eff_src.name)
                                if hits != [("D", expected_fault_macro)]:
                                    yield f"B08 plugin fault hooks {eff_src} (expected [('D', {expected_fault_macro!r})], got {hits})"
                            plugin_product_units[rel_prod] += 1
                            plugin_product_objs[rel_prod] = actual_eff_obj
                    if obj_outs and not edge_produced_compile:
                        yield f"B07 reachable object edge missing effective compiler stage in {_rel(file)}: {obj_outs}"
                    if arc_outs and not edge_produced_archive:
                        yield f"B07 reachable archive edge missing effective archiver stage in {_rel(file)}: {arc_outs}"

                for anorm, ops_list in archive_ops_by_target.items():
                    sim_entries, sim_errs = nca.simulate_archive_ops(
                        ops_list,
                        anorm,
                        lambda raw, base_cwd: _norm_obj_path(raw, base_cwd, plugin_base),
                    )
                    for se in sim_errs:
                        yield f"B07 archive simulation error for {anorm} in {_rel(file)}: {se}"
                    effective_archives[anorm] = sim_entries

                # Cross-check declared C_COMPILER plugin edges against effective producers so any dropped
                # compile edge or missing `-o` is diagnosed.
                for ed in plugin_graph.edges:
                    if not ed.rule_name.startswith("C_COMPILER") or not ed.explicit_outs or not ed.explicit_ins:
                        continue
                    raw_obj = ed.explicit_outs[0]
                    if "product_core_plugin.dir/" not in raw_obj:
                        continue
                    decl_obj = _norm_obj_path(raw_obj, plugin_base, plugin_base)
                    decl_src = _norm_src_path(ed.explicit_ins[0], plugin_base)
                    if decl_obj not in effective_producers:
                        yield f"B07 plugin compile output mismatch for {decl_src.name} in {_rel(file)}: declared={decl_obj} missing from effective producers"
                    else:
                        prod_src, _ = effective_producers[decl_obj]
                        if prod_src != decl_src:
                            yield f"B07 plugin compile source mismatch in {_rel(file)}: effective={prod_src} declared={decl_src}"

                for rel_prod, count in sorted(plugin_product_units.items()):
                    if count > 1:
                        yield f"B07 duplicate plugin unit in {_rel(file)}: {rel_prod} (x{count})"
                expected_plugin_units = set(actual) - {"native/sakamoto_product_vapi.c"}
                if is_android_plugin:
                    expected_plugin_units.discard("adapters/linux/product_linux_network.c")
                missing_units = sorted(expected_plugin_units - set(plugin_product_units))
                extra_units = sorted(set(plugin_product_units) - expected_plugin_units)
                if missing_units:
                    yield f"B07 missing plugin product C units in {_rel(file)}: {missing_units[:5]}"
                if extra_units:
                    yield f"B07 unexpected plugin product C units in {_rel(file)}: {extra_units[:5]}"

                if len(link_stages) != 1:
                    yield f"B07 unexpected effective plugin link command count in {_rel(file)}: {len(link_stages)}"
                else:
                    link_audit, link_cwd = link_stages[0]
                    if link_audit.has_dry_run_mode or link_audit.has_linker_info_mode or link_audit.is_compile_only:
                        yield f"B07 invalid plugin link mode (dry-run, info, or -c) in {_rel(file)}"
                    if not link_audit.is_shared:
                        yield f"B07 plugin link command missing -shared in {_rel(file)}"
                    if not link_audit.output_paths:
                        yield f"B07 plugin link command missing -o output in {_rel(file)}"
                    else:
                        eff_link_out = _norm_obj_path(link_audit.output_paths[-1], link_cwd, plugin_base)
                        if eff_link_out != plugin_target_norm:
                            yield (
                                f"B07 plugin link output mismatch in {_rel(file)}: "
                                f"effective={eff_link_out} declared={plugin_target_norm}"
                            )
                    if link_audit.response_files:
                        yield f"B07 unsupported response file in plugin link command in {_rel(file)}: {link_audit.response_files}"
                    if link_audit.opaque_forwarded:
                        yield f"B07 unsupported opaque driver option in plugin link command in {_rel(file)}: {link_audit.opaque_forwarded}"
                    if link_audit.unknown_flags:
                        yield f"B07 unrecognized linker/driver flag in plugin link command in {_rel(file)}: {link_audit.unknown_flags}"
                    if link_audit.unresolved_shell_tokens:
                        yield f"B07 unresolved shell expansion in plugin link command in {_rel(file)}: {link_audit.unresolved_shell_tokens}"
                    if link_audit.source_inputs or link_audit.other_positional_inputs:
                        bad_inputs = link_audit.source_inputs + link_audit.other_positional_inputs
                        yield f"B07 unexpected source/positional input on plugin link command in {_rel(file)}: {bad_inputs[:5]}"
                    if link_audit.linker_input_flags:
                        yield f"B07 unsupported linker input/script option on plugin link command in {_rel(file)}: {link_audit.linker_input_flags[:5]}"

                    def _is_trusted_ndk_path(path_str):
                        return bool(
                            is_android_plugin
                            and trusted_ndk_toolchain_prefix
                            and path_str.startswith(trusted_ndk_toolchain_prefix)
                        )

                    for ldir in link_audit.library_search_dirs:
                        ldir_p = _norm_src_path(ldir, link_cwd)
                        ldir_s = str(ldir_p)
                        ldir_res = str(ldir_p.resolve()) if ldir_p.exists() else ldir_s
                        ldir_trusted = (
                            ldir_s.startswith(pbase_prefix)
                            or any(ldir_s.startswith(pfx) or ldir_res.startswith(pfx) for pfx in trusted_ext_prefixes)
                            or _is_trusted_ndk_path(ldir_s)
                            or _is_trusted_ndk_path(ldir_res)
                            or any(ldir_p == td or td in ldir_p.parents for td in trusted_shlib_dirs)
                        )
                        if (
                            "fixture" in ldir_s
                            or "/tests/" in ldir_s
                            or "/host-tests/" in ldir_s
                            or not ldir_trusted
                        ):
                            yield f"B07 untrusted library search dir on plugin link command in {_rel(file)}: -L{ldir}"
                    for lsel in link_audit.library_selectors:
                        if lsel.startswith(":") or lsel not in _ALLOWED_SYSTEM_LIBS:
                            yield f"B07 disallowed library selector on plugin link command in {_rel(file)}: -l{lsel}"
                    for shlib in link_audit.shared_lib_inputs:
                        shlib_p = _norm_src_path(shlib, link_cwd)
                        shlib_s = str(shlib_p)
                        shlib_base = Path(shlib).name
                        shlib_resolved = shlib_p.resolve() if shlib_p.exists() else shlib_p
                        shlib_res_s = str(shlib_resolved)
                        shlib_dir_trusted = (
                            any(shlib_res_s.startswith(pfx) for pfx in trusted_ext_prefixes)
                            or _is_trusted_ndk_path(shlib_res_s)
                            or any(shlib_p.parent == td or shlib_resolved.parent == td for td in trusted_shlib_dirs)
                        )
                        if (
                            "fixture" in shlib_s
                            or "/tests/" in shlib_s
                            or "/host-tests/" in shlib_s
                            or shlib_base not in _ALLOWED_VPP_SHARED_LIBS
                            or not shlib_dir_trusted
                        ):
                            yield f"B07 disallowed shared library linked into plugin in {_rel(file)}: {shlib}"

                    linked_objs_list = [
                        _norm_obj_path(tok, link_cwd, plugin_base) for tok in link_audit.object_inputs
                    ]
                    linked_archives = list(link_audit.archive_inputs)

                    audited_archives = set()

                    def _audit_archive(raw_arc, cur_cwd=link_cwd):
                        arc_norm = _norm_obj_path(raw_arc, cur_cwd, plugin_base)
                        if arc_norm in audited_archives:
                            return
                        audited_archives.add(arc_norm)
                        arc_p = _norm_src_path(raw_arc, cur_cwd)
                        arc_str = str(arc_p)
                        arc_res = str(arc_p.resolve()) if arc_p.exists() else arc_str
                        if "fixture" in arc_str or "/tests/" in arc_str or "/host-tests/" in arc_str:
                            yield f"B07 test archive linked into plugin in {_rel(file)}: {raw_arc}"
                            return
                        if arc_norm not in effective_archives:
                            if arc_norm in declared_graph_archives:
                                yield (
                                    f"B07 declared in-graph archive missing effective producer in "
                                    f"{_rel(file)}: {raw_arc}"
                                )
                                return
                            is_trusted_ext = (
                                any(arc_res.startswith(pfx) for pfx in trusted_ext_prefixes)
                                or _is_trusted_ndk_path(arc_res)
                                or (
                                    Path(arc_res).name == "libsvi_ffi.a"
                                    and Path(arc_res).is_relative_to(ROOT / "build-output")
                                )
                            )
                            if not is_trusted_ext:
                                yield f"B07 untrusted external archive linked into plugin in {_rel(file)}: {raw_arc}"
                            return
                        sim_entries = effective_archives[arc_norm]
                        if not sim_entries:
                            yield f"B07 empty archive linked into plugin in {_rel(file)}: {raw_arc}"
                            return
                        member_objs = [p for k, p in sim_entries if k == "obj"]
                        nested_arcs = [p for k, p in sim_entries if k == "arc"]
                        expected_arc_objs = declared_archive_objs.get(arc_norm)
                        if expected_arc_objs is not None:
                            expected_ordered = [("obj", o) for o in expected_arc_objs]
                            if sim_entries != expected_ordered:
                                eff_counts = Counter(sim_entries)
                                decl_counts = Counter(expected_ordered)
                                yield (
                                    f"B07 archive member closure/order mismatch in {raw_arc} in {_rel(file)}: "
                                    f"missing={list((decl_counts - eff_counts).elements())[:3]} "
                                    f"extra={list((eff_counts - decl_counts).elements())[:3]}"
                                )
                        for member_obj in sorted(set(member_objs)):
                            if member_obj not in effective_producers:
                                if "fixture" in member_obj or "/tests/" in member_obj or "host-tests" in member_obj:
                                    yield f"B07 fixture object in archive {raw_arc} linked into plugin in {_rel(file)}: {member_obj}"
                                else:
                                    yield f"B07 unmapped archive member in {raw_arc} linked into plugin in {_rel(file)}: {member_obj}"
                        for sub_arc in nested_arcs:
                            yield from _audit_archive(sub_arc, plugin_base)

                    for arc in linked_archives:
                        yield from _audit_archive(arc)

                    linked_counts = Counter(linked_objs_list)
                    for dup_obj, cnt in sorted(linked_counts.items()):
                        if cnt > 1:
                            yield f"B07 duplicate plugin link object in {_rel(file)}: {dup_obj} (x{cnt})"
                    linked_set = set(linked_counts)
                    expected_objs_set = set(plugin_product_objs.values())
                    missing_link = sorted(
                        rel_prod for rel_prod, obj in plugin_product_objs.items() if obj not in linked_set
                    )
                    if missing_link:
                        yield f"B07 missing plugin link object in {_rel(file)}: {missing_link[:5]}"
                    # Reverse-provenance audit: EVERY `.o` directly linked into `product_core_plugin.so` MUST come from expected Product C units.
                    for extra_obj in sorted(linked_set - expected_objs_set):
                        prod_entry = effective_producers.get(extra_obj)
                        if prod_entry is None:
                            if "fixture" in extra_obj or "/tests/" in extra_obj or "host-tests" in extra_obj:
                                yield f"B07 fixture linked into plugin in {_rel(file)}: {extra_obj}"
                            else:
                                yield f"B07 unmapped plugin link object in {_rel(file)}: {extra_obj}"
                        else:
                            src = prod_entry[0]
                            if "fixture" in str(src) or "/tests/" in str(src):
                                yield f"B07 fixture linked into plugin in {_rel(file)}: {extra_obj} -> {src}"
                            else:
                                yield f"B07 unexpected plugin link object in {_rel(file)}: {extra_obj} -> {src}"
        api = file.parent/"product_core.api.json"
        if not api.is_file() or json.loads(api.read_text()).get("vl_api_version") != "0xfd95414b":
            yield f"B08 generated API identity: {api}"
        for name in FAULT ^ controlled:
            yield f"B07 {_rel(file)} macro mismatch {name}"
    prod_host_dir = PROD_HOST_DIR
    if prod_host_dir.is_dir():
        prod_host_props = prod_host_dir / "product-vpp-artifact.properties"
        if not prod_host_props.is_file():
            yield f"B08 missing production Host properties: {_rel(prod_host_props)}"
        else:
            try:
                props = parse_properties(prod_host_props)
                hook_val = props.get("product.test.fault.hooks", "")
                if hook_val != "OFF":
                    yield f"B08 production Host artifact must have exact product.test.fault.hooks=OFF: {_rel(prod_host_props)} (got {hook_val!r})"
            except (OSError, ValueError) as exc:
                yield f"B08 invalid production Host properties {_rel(prod_host_props)}: {exc}"
    plugin_cmake = (VPP/"CMakeLists.txt").read_text()
    if not re.search(r"set_property\(SOURCE[^)]*COMPILE_DEFINITIONS\s+SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=", plugin_cmake, re.S):
        yield "B07 source fault definitions"
    if not plugin:
        yield "B07 missing plugin Ninja graph"

EXPORTS = {"sakamoto_product_core_" + n for n in """
observation_start observation_start_at observation_start_at_boot observation_query
observation_saved_query observation_page_query policy_startup_state
publish_network stop_root connect query query_diagnostics disconnect destroy sni_query""".split()}
EXPORTS.update("sakamoto_product_control_" + n for n in
               "start server_prepare_session server_attach_session server_detach_session server_invalidate_app_catalog server_set_ct_fastpath policy_boot_paths shutdown status".split())
JNI = {"RuntimeControlNative": """Connect ObservationStart Query PolicyStartupState StopRoot
PublishNetwork Disconnect Destroy ControlStart ControlPrepareSession ControlAttachSession ControlDetachSession
ControlInvalidateAppCatalog ControlSetCtFastpath ControlPolicyBootPaths ControlShutdown ControlStatus""".split(), "MainActivity": ["Configure", "ClearHostBridge"]}
PACKAGE = "com.sakamoto.snort.androidruntime"


def symbols(label, names):
    for name in EXPORTS ^ set(names):
        yield f"B08 {label} export mismatch {name}"


def release_freshness(so, source):
    depfile = so.with_suffix(".d")
    if so.stat().st_mtime_ns < source.stat().st_mtime_ns:
        yield f"B08 stale {so}: older than {source}"
    if not depfile.is_file():
        yield f"B08 missing {depfile}"
        return
    dependencies = set()
    for line in depfile.read_text().replace("\\\n", " ").splitlines():
        if line.strip() and not line.startswith("#"):
            dependencies.update(shlex.split(line.partition(":")[2]))
    if not dependencies:
        yield f"B08 empty dependencies: {depfile}"
    try:
        dynamic = subprocess.check_output(["readelf", "-d", so], text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        yield f"B08 cannot inspect {so}: {exc}"
        return
    if re.search(r"NEEDED.*\[libvlibmemoryclient\b", dynamic):
        paths = "\n".join(dependencies)
        if (any(marker in paths for marker in ("sakamoto_product_host_fixture_abi.c",
                                             "tests/host/fixtures/product_wire.h"))
                or not all(crate in paths for crate in ("crates/product-native-sys/",
                                                        "crates/product-runtime-ffi/"))):
            yield f"B08 mode mismatch: production VAPI {so} paired with fixture or incomplete {depfile}"
    for path in sorted(dependencies):
        if not (ROOT/path).exists():
            yield f"B08 {depfile.name}: missing dependency {path}"


def abi():
    fixed = {"vpp.revision": PIN, "product.abi.version": "8", "product.api.version": "1",
             "product.api.crc": "fd95414b", "product.api.identity": "product_core.api/1.0.0@fd95414b",
             "product.plugin": "product_core_plugin.so", "vpp.core.patch.count": "6",
             "vpp.core.patch.sha256": PATCH}
    manifest = parse_properties(VPP/"product-vpp-artifact.properties")
    for key, value in fixed.items():
        if manifest.get(key) != value:
            yield f"B08 {key}"
    if (VPP/"pinned-vpp-revision.txt").read_text().strip() != PIN:
        yield "B08 pin"
    if 'option version = "1.0.0";' not in (VPP/"product_core.api").read_text():
        yield "B08 API version"
    series = VPP/"patches/core/series"
    patches = series.read_text().splitlines()
    data = "".join(f"{n} {hashlib.sha256((series.parent/n).read_bytes()).hexdigest()}\n"
                   for n in ["series", *patches])
    if len(patches) != 6 or hashlib.sha256(data.encode()).hexdigest() != PATCH:
        yield "B08 patch series"
    for name in "sakamoto_product_vapi.c product_observation_transport.c product_client_heap.h".split():
        if not (PRODUCT/"native"/name).is_file():
            yield f"B08 native/{name}"
    for public in (PRODUCT/"include").rglob("*.h"):
        yield from matches("B08", public.name, public.read_text(), r'#\s*include.*(?:vpp/|vlib/|packet_graph)')
    for name in "abi core_ffi dns_config dns_config_copy flow_query limits network observation sni target".split():
        if not (PRODUCT/"include"/f"sakamoto_product_{name}.h").is_file():
            yield f"B08 public include {name}"
    header = (PRODUCT/"include/sakamoto_product_abi.h").read_text()
    for name, value in [("ABI", 8), ("API", 1)]:
        if f"#define SAKAMOTO_PRODUCT_{name}_VERSION UINT32_C({value})" not in header:
            yield f"B08 {name}"
    ffi = (PRODUCT/"include/sakamoto_product_core_ffi.h").read_text()
    yield from symbols("header", re.findall(r"\b(sakamoto_product_(?:core|control)_\w+)\s*\(", ffi))
    crate = ROOT/"crates/product-runtime-ffi"
    if not crate.exists():
        crate = ROOT/"crates/product-core"
    code = "\n".join(p.read_text() for p in (crate/"src").rglob("*.rs"))
    yield from symbols("Rust", re.findall(
        r'#\[(?:unsafe\()?no_mangle\)?\]\s*pub\s+(?:unsafe\s+)?extern "C" fn (sakamoto_product_\w+)', code))
    for base, name in [(crate, "sakamoto_product_core"), (ROOT/"crates/sakamoto-ui-android", "nsh")]:
        lib = tomllib.loads((base/"Cargo.toml").read_text()).get("lib", {})
        if lib.get("name") != name or "cdylib" not in lib.get("crate-type", []):
            yield f"B08 lib{name}.so"
    abi_cache_root, abi_cache_err = _active_cache_root("B08")
    if abi_cache_err is not None:
        yield abi_cache_err
    elif abi_cache_root is not None:
        for profile in ("debug", "release"):
            so = abi_cache_root/"cargo/host"/profile/"libsakamoto_product_core.so"
            if so.exists():
                if profile == "release":
                    yield from release_freshness(so, ROOT/"crates/product-runtime-ffi/src/lib.rs")
                nm = subprocess.check_output(["nm", "-D", "--defined-only", so], text=True, timeout=15)
                yield from symbols(profile, re.findall(r"\b(sakamoto_product_(?:core|control)_\w+)$", nm, re.M))
                if re.search(r"\b\w*fault_hook\w*", nm):
                    yield f"B08 {profile} fault hook export"
    native = ANDROID/"src/main/native"
    cmake = (native/"CMakeLists.txt").read_text()
    if "add_library(sakamoto_runtime_control SHARED" not in cmake or "sakamoto_product_core" not in cmake:
        yield "B08 JNI library"
    jni = (native/"sakamoto_product_core_jni.c").read_text()
    jni += "".join(p.read_text() for p in (ROOT/"crates/sakamoto-ui-android/src").rglob("*.rs"))
    for cls, methods in JNI.items():
        expected = {"native"+n for n in methods}
        java = ANDROID/"src/main/java"/PACKAGE.replace(".", "/")/(cls+".java")
        for diff in (expected ^ set(re.findall(r"\bnative\s+\S+\s+(native\w+)\(", java.read_text())),
                     expected ^ set(re.findall("Java_"+PACKAGE.replace(".", "_")+"_"+cls+r"_(native\w+)", jni))):
            for name in diff:
                yield f"B08 JNI {cls}.{name}"
    host = (ROOT/"tools/product/build-host-artifact.sh").read_text()
    if "SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS:-OFF" not in host or re.search(r"cargo build[^\n]*test-fault-hooks", host):
        yield "B08 Host default hooks"
    scripts = ANDROID/"scripts"
    apk = "\n".join(p.read_text() for p in [scripts/"build-debug-apk.sh", *(scripts/"lib").rglob("*.sh")])
    for variant in ("release-candidate", "final-release"):
        if not re.search(variant+r"\)[^\n]*test_fault_hooks=OFF", apk):
            yield f"B08 {variant} hooks"
    if not re.search(r'option\(SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS\s+"[^"]+"\s+OFF\)', (VPP/"CMakeLists.txt").read_text()):
        yield "B08 plugin default"


def _strip_java_comments_and_strings(source):
    """Strip Java line/block comments and string/char/text-block literals."""
    pat = r'//[^\n]*|/\*.*?\*/|""".*?"""|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\''
    return re.sub(pat, " ", source, flags=re.S)


def _java_class_runtimeservice_refs(class_path):
    """Pure-Python JVM `.class` constant-pool audit returning any `RuntimeService.<method>` Methodrefs.

    Catches expression-qualified static calls (`service.messageOf(e)` compiled to
    `invokestatic RuntimeService.messageOf`) without spawning `javap` under B10 `LD_PRELOAD`.
    """
    data = Path(class_path).read_bytes()
    if len(data) < 10 or data[:4] != b"\xca\xfe\xba\xbe":
        return []
    pos = 8
    cp_count = struct.unpack_from(">H", data, pos)[0]
    pos += 2
    cp = [None] * cp_count
    i = 1
    while i < cp_count and pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 1:  # CONSTANT_Utf8
            ln = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            cp[i] = ("Utf8", data[pos : pos + ln].decode("utf-8", errors="replace"))
            pos += ln
        elif tag in (3, 4):
            pos += 4
        elif tag in (5, 6):
            pos += 8
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            idx = struct.unpack_from(">H", data, pos)[0]
            pos += 2
            cp[i] = (tag, idx)
        elif tag in (9, 10, 11, 12, 17, 18):
            a, b = struct.unpack_from(">HH", data, pos)
            pos += 4
            cp[i] = (tag, a, b)
        elif tag == 15:
            pos += 3
        else:
            break
        i += 1

    def _utf8(idx):
        e = cp[idx] if 0 < idx < cp_count else None
        return e[1] if e and e[0] == "Utf8" else ""

    def _cls(idx):
        e = cp[idx] if 0 < idx < cp_count else None
        return _utf8(e[1]) if e and e[0] == 7 else ""

    hits = []
    for e in cp:
        if e and e[0] in (10, 11):  # Methodref / InterfaceMethodref
            cn = _cls(e[1])
            nt = cp[e[2]] if 0 < e[2] < cp_count else None
            if nt and nt[0] == 12:
                mn, desc = _utf8(nt[1]), _utf8(nt[2])
                if cn.endswith("/RuntimeService") or cn == "RuntimeService":
                    hits.append(f"{cn}.{mn}:{desc}")
    return hits


def reverse(path, source):
    clean = _strip_java_comments_and_strings(source)
    if re.search(r"\bimport\s+static\s+[^;]*\bRuntimeService\s*\.", clean, re.S):
        yield f"B09 {path}: static RuntimeService import"
    for m in re.finditer(r"\bRuntimeService\s*(?:\.\s*\w+\s*\(|::\s*\w+)", clean, re.S):
        snippet = " ".join(m.group(0).split())
        yield f"B09 {path}: {snippet}"


def android():
    debug = set()
    for variant, classes in {"debug": ["DebugControlActivity", "RuntimeDebugFaultHooks"],
                             "release": ["RuntimeDebugFaultHooks"],
                             "main": ["MainActivity", "RuntimeService", "RuntimeControlNative"]}.items():
        base = ANDROID/"src"/variant
        for cls in classes:
            file = base/"java"/PACKAGE.replace(".", "/")/(cls+".java")
            if not file.exists() or f"package {PACKAGE};" not in file.read_text() or not re.search(
                    r"\bclass\s+"+cls+r"\b", file.read_text()):
                yield f"B09 {variant} {cls}"
        for path in (base/"java").rglob("*.java"):
            if path.name != "RuntimeService.java":
                yield from reverse(str(path.relative_to(ANDROID)), path.read_text())
            if variant == "debug" and path.stem != "RuntimeDebugFaultHooks":
                debug.add(path.stem)
            elif variant != "debug" and path.stem in debug:
                yield f"B09 {variant} debug class {path.stem}"
        if variant != "release":
            xml = ET.parse(base/"AndroidManifest.xml").getroot()
            names = {node.get("{http://schemas.android.com/apk/res/android}name") for node in xml.iter()}
            if xml.get("package") != PACKAGE or not {"."+n for n in classes if n.endswith(("Activity", "Service"))} <= names:
                yield f"B09 {variant} manifest"
    and_cache_root, and_cache_err = _active_cache_root("B09")
    if and_cache_err is not None:
        yield and_cache_err
    elif and_cache_root is not None:
        for path in (and_cache_root/"apk/bytecode/bytecode/release").rglob("*.class"):
            top_cls = path.stem.split("$")[0]
            if top_cls in debug:
                yield f"B09 release bytecode {path.name}"
            if top_cls != "RuntimeService":
                for ref in _java_class_runtimeservice_refs(path):
                    yield f"B09 bytecode reverse ref {path.name}: {ref}"
    directory = ANDROID/"scripts"
    entry = directory/"build-debug-apk.sh"
    scripts = [entry, *(directory/"lib").rglob("*.sh")]
    body = "\n".join(p.read_text() for p in scripts)
    if not re.search(r'--pipeline\s+["\S]*build-debug-apk\.sh', body):
        yield "B09 pipeline entry"
    inputs = re.findall(r"--file-hash\s+([^\s]+)", body)
    closure = {p.name for p in scripts[1:]}
    closure.update(re.findall(r"(?:scripts|tools/product)/([\w.-]+\.(?:py|sh))", body))
    # Also discover Python modules imported from `tools/product` via `sys.path` (`import ninja_cmd_audit`).
    for mod in re.findall(r"\bimport\s+([A-Za-z_][A-Za-z0-9_]*)\b", body):
        if (ROOT / "tools/product" / f"{mod}.py").is_file():
            closure.add(f"{mod}.py")
    for name in closure - {entry.name}:
        if not any(name in arg for arg in inputs):
            yield "B09 uncached " + name
    inputs_sh = directory / "lib/inputs.sh"
    if inputs_sh.is_file():
        m_nat = re.search(r"native_pipeline_digest\s*\(\)\s*\{(.*?)\n\}", inputs_sh.read_text(), re.S)
        if not m_nat or "ninja_cmd_audit.py" not in m_nat.group(1):
            yield "B09 native_pipeline_digest missing ninja_cmd_audit.py"


_REDIR_PREFIX_RE = re.compile(r"^(?:&>>|&>|(?:\d+)?(?:>>|<<|<>|>&|<&|>|<))")
_REDIR_OP_ONLY_RE = re.compile(r"^(?:&>>|&>|(?:\d+)?(?:>>|<<|<>|>&|<&|>|<))$")
_REDIR_ATTACHED_RE = re.compile(r"(?:&>>|&>|>>|<<|<>|>&|<&|>|<).*$")
_ENV_TOOL_VAR_RE = re.compile(
    r"\$\{?(?:CC|CXX|AR|RANLIB|CMAKE_(?:C_COMPILER|CXX_COMPILER|AR|RANLIB|COMMAND))\b"
)


def _strip_attached_redir(tok):
    return _REDIR_ATTACHED_RE.sub("", tok)


_TOOL_BOUNDARY_RE = re.compile(TOOL_BOUNDARY)
_SHELL_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=")


def _argv_has_forbidden_tool(tokens, depth=0, start=0):
    """Unwrap env/timeout/wrapper/shell/python-c prefixes and check command-position build tools."""
    if depth > 12:
        return None
    tool = _TOOL_BOUNDARY_RE
    assign_re = _SHELL_ASSIGN_RE
    i = start
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        if _REDIR_PREFIX_RE.match(tok):
            # Standalone redirection operator (e.g. `> out`, `&> /dev/null`, or `2>&1`)
            if _REDIR_OP_ONLY_RE.fullmatch(tok):
                i += 2
            else:
                i += 1
            continue
        if assign_re.match(tok):
            i += 1
            continue
        cmd_tok = _strip_attached_redir(tok)
        if not cmd_tok:
            i += 1
            continue
        base = cmd_tok.rstrip("/").rsplit("/", 1)[-1]
        if base in {"exec", "command", "nohup"}:
            i += 1
            while i < n and tokens[i].startswith("-") and tokens[i] != "--":
                i += 1
            if i < n and tokens[i] == "--":
                i += 1
            continue
        if base == "time":
            i += 1
            while i < n and tokens[i].startswith("-"):
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if t in {"-o", "-f", "--output", "--format"}:
                    i += 2
                    continue
                i += 1
            continue
        if base == "sudo":
            i += 1
            while i < n and tokens[i].startswith("-"):
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if t in {
                    "-u", "-g", "-C", "-h", "-p", "-r", "-t", "-D", "-R", "-T", "-U",
                    "--user", "--group", "--close-from", "--host", "--prompt",
                    "--role", "--type", "--chdir", "--chroot", "--command-timeout",
                    "--other-user",
                }:
                    i += 2
                    continue
                i += 1
            continue
        if base == "env":
            i += 1
            while i < n:
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if t in {"-S", "--split-string"} and i + 1 < n:
                    try:
                        sub = shlex.split(tokens[i + 1])
                    except ValueError:
                        sub = tokens[i + 1].split()
                    return _argv_has_forbidden_tool(["env"] + sub + list(tokens[i + 2:]), depth + 1)
                if t.startswith("-S") and len(t) > 2:
                    val = t[2:]
                    try:
                        sub = shlex.split(val)
                    except ValueError:
                        sub = val.split()
                    return _argv_has_forbidden_tool(["env"] + sub + list(tokens[i + 1:]), depth + 1)
                if t.startswith("--split-string="):
                    val = t.partition("=")[2]
                    try:
                        sub = shlex.split(val)
                    except ValueError:
                        sub = val.split()
                    return _argv_has_forbidden_tool(["env"] + sub + list(tokens[i + 1:]), depth + 1)
                if t in {"-u", "-C", "--unset", "--chdir"}:
                    i += 2
                    continue
                if t.startswith("-") or assign_re.match(t):
                    i += 1
                    continue
                break
            continue
        if base == "timeout":
            i += 1
            while i < n and tokens[i].startswith("-"):
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if t in {"-k", "-s", "--kill-after", "--signal"}:
                    i += 2
                    continue
                i += 1
            if i < n:
                i += 1  # duration argument
            continue
        if base in {"nice", "stdbuf"}:
            i += 1
            while i < n and tokens[i].startswith("-"):
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if t in {"-n", "-i", "-o", "-e", "--adjustment", "--input", "--output", "--error"}:
                    i += 2
                    continue
                i += 1
            continue
        if base in {"sh", "bash", "dash", "zsh"}:
            j = i + 1
            while j < n and tokens[j].startswith("-") and tokens[j] != "--":
                flag = tokens[j]
                if flag == "-c" or (len(flag) > 2 and flag.startswith("-") and not flag.startswith("--") and "c" in flag[1:]):
                    if j + 1 < n:
                        return _shell_line_forbidden_tool(tokens[j + 1], depth + 1)
                    return None
                if flag in {"-o", "+o"}:
                    j += 2
                    continue
                j += 1
            return None
        if base in {"python", "python3"} or re.fullmatch(r"python3\.\d+", base):
            j = i + 1
            while j < n and tokens[j].startswith("-") and tokens[j] != "--":
                if tokens[j] == "-c" and j + 1 < n:
                    hits = list(python_command_lists("<inline>", tokens[j + 1]))
                    return hits[0] if hits else None
                if tokens[j] in {"-m", "-W", "-X"}:
                    j += 2
                    continue
                j += 1
            return None
        if _ENV_TOOL_VAR_RE.search(cmd_tok):
            return cmd_tok
        return cmd_tok if re.fullmatch(TOOL_PATTERN, base) else None
    return None


def _stdin_interpreter_kind(seg):
    """Return 'python', 'shell', or None if a shell command reads code from stdin/heredoc."""
    assign_re = re.compile(r"^[A-Za-z_]\w*=")
    i = 0
    n = len(seg)
    while i < n:
        tok = seg[i]
        if not tok:
            i += 1
            continue
        if _REDIR_PREFIX_RE.match(tok):
            i += 2 if _REDIR_OP_ONLY_RE.fullmatch(tok) else 1
            continue
        if assign_re.match(tok):
            i += 1
            continue
        base = Path(_strip_attached_redir(tok)).name
        if base == "env":
            i += 1
            while i < n:
                t = seg[i]
                if t == "--":
                    i += 1
                    break
                if t in {"-u", "-C", "--unset", "--chdir"}:
                    i += 2
                    continue
                if t in {"-S", "--split-string"} and i + 1 < n:
                    try:
                        sub = shlex.split(seg[i + 1])
                    except ValueError:
                        sub = seg[i + 1].split()
                    return _stdin_interpreter_kind(sub + list(seg[i + 2 :]))
                if t.startswith("-S") and len(t) > 2:
                    val = t[2:]
                    try:
                        sub = shlex.split(val)
                    except ValueError:
                        sub = val.split()
                    return _stdin_interpreter_kind(sub + list(seg[i + 1 :]))
                if t.startswith("--split-string="):
                    val = t.partition("=")[2]
                    try:
                        sub = shlex.split(val)
                    except ValueError:
                        sub = val.split()
                    return _stdin_interpreter_kind(sub + list(seg[i + 1 :]))
                if t.startswith("-") or assign_re.match(t):
                    i += 1
                    continue
                break
            continue
        if base in {"exec", "command", "nohup"}:
            i += 1
            while i < n and (seg[i].startswith("-") or assign_re.match(seg[i])):
                i += 1
            continue
        if base in {"python", "python3"} or re.fullmatch(r"python3\.\d+", base):
            j = i + 1
            while j < n:
                t = seg[j]
                if _REDIR_PREFIX_RE.match(t):
                    j += 2 if _REDIR_OP_ONLY_RE.fullmatch(t) else 1
                    continue
                if t == "-":
                    return "python"
                if t in {"-c", "-m"}:
                    return None
                if t in {"-W", "-X"}:
                    j += 2
                    continue
                if t.startswith("-"):
                    j += 1
                    continue
                return None
            return "python"
        if base in {"sh", "bash", "dash", "ash", "zsh", "ksh"}:
            j = i + 1
            while j < n:
                t = seg[j]
                if _REDIR_PREFIX_RE.match(t):
                    j += 2 if _REDIR_OP_ONLY_RE.fullmatch(t) else 1
                    continue
                if t in {"-", "-s"}:
                    return "shell"
                if t == "-c" or (len(t) > 2 and t.startswith("-") and not t.startswith("--") and "c" in t[1:]):
                    return None
                if t in {"-o", "+o"}:
                    j += 2
                    continue
                if t.startswith(("-", "+")):
                    j += 1
                    continue
                # Positional script file => not reading shell commands from stdin.
                return None
            return "shell"
        return None
    return None


def _shell_line_forbidden_tool(text, depth=0):
    """Lex shell logical commands + heredocs via shared shell_lexer, inspect substitutions and command positions."""
    if depth > 12:
        return None
    keywords = {"!", "if", "then", "elif", "else", "do", "while", "until", "{", "}"}
    for _op, chunk, heredocs in iter_shell_logical_commands_with_heredocs_meta(text):
        if not chunk:
            continue
        for sub in extract_cmd_substitutions(chunk):
            hit = _shell_line_forbidden_tool(sub, depth + 1)
            if hit is not None:
                return hit
        try:
            seg = shlex.split(chunk, comments=False)
        except ValueError:
            seg = [t.strip("'\"") for t in chunk.split() if t.strip("'\"")]
        while seg and seg[0] in keywords:
            seg = seg[1:]
        if not seg:
            continue
        stdin_kind = _stdin_interpreter_kind(seg) if heredocs else None
        for _delim, is_quoted, body, is_eff_stdin in heredocs:
            if not is_quoted:
                for sub in extract_cmd_substitutions(body, in_heredoc=True):
                    hit = _shell_line_forbidden_tool(sub, depth + 1)
                    if hit is not None:
                        return hit
            if is_eff_stdin and stdin_kind == "python":
                hits = list(python_command_lists("<heredoc>", body))
                if hits:
                    return hits[0]
            elif is_eff_stdin and stdin_kind == "shell":
                hit = _shell_line_forbidden_tool(body, depth + 1)
                if hit is not None:
                    return hit
        # Bash `[[ ... ]]` conditional tests do not execute operands as commands (only `$(...)` above).
        if seg[0] == "[[":
            continue
        hit = _argv_has_forbidden_tool(seg, depth + 1)
        if hit is not None:
            return hit
    return None


class _CmdSeq:
    """Shared mutable command-sequence binding preserving Python list aliasing across mutations."""
    __slots__ = ("toks", "nid", "overflow_hit")

    def __init__(self, toks, nid=None, overflow_hit=None):
        self.toks = list(toks)
        self.nid = nid
        self.overflow_hit = overflow_hit


_META_EXITED = "__exited__"
_META_MAYBE_ALIASES = "__maybe_aliases__"


def _clone_cmd_world(world):
    """Deep-copy one abstract execution world while strictly preserving intra-world `_CmdSeq` aliasing."""
    memo = {}

    def _clone_val(val):
        if val is None:
            return None
        if val[0] == "seq":
            old_seq = val[1]
            new_seq = memo.get(id(old_seq))
            if new_seq is None:
                new_seq = _CmdSeq(old_seq.toks, old_seq.nid, old_seq.overflow_hit)
                memo[id(old_seq)] = new_seq
            return ("seq", new_seq)
        if val[0] == "tuple":
            return ("tuple", tuple(_clone_val(e) for e in val[1]))
        return val

    out = {}
    for k, val in world.items():
        if k == _META_MAYBE_ALIASES:
            out[k] = set(val)
        elif k == _META_EXITED:
            out[k] = val
        else:
            out[k] = _clone_val(val)
    return out


def _world_sig(world):
    """Canonical structural signature preserving values, exact alias classes, exit flag, and overflow aliases."""
    seq_ids = {}

    def _val_sig(val):
        if val is None:
            return None
        if val[0] == "seq":
            seq = val[1]
            gid = seq_ids.get(id(seq))
            if gid is None:
                gid = len(seq_ids)
                seq_ids[id(seq)] = gid
            return ("seq", gid, tuple(seq.toks), seq.overflow_hit)
        if val[0] == "tuple":
            return ("tuple", tuple(_val_sig(e) for e in val[1]))
        return (val[0], type(val[1]).__name__, val[1])

    items = []
    for k in sorted(world.keys()):
        val = world[k]
        if k == _META_MAYBE_ALIASES:
            items.append((k, tuple(sorted(val))))
        elif k == _META_EXITED:
            items.append((k, val))
        else:
            items.append((k, _val_sig(val)))
    return tuple(items)


def _propagate_maybe_alias_hit(world, var_name, hit):
    """If `var_name` had a discarded alias pair in an overflowed world, taint any partner with `hit`."""
    if hit is None:
        return
    pairs = world.get(_META_MAYBE_ALIASES)
    if not pairs:
        return
    # BFS over transitive maybe-alias pairs so chains `a <-> b <-> c` propagate conservatively.
    visited = {var_name}
    queue = [var_name]
    while queue:
        cur_name = queue.pop()
        for a, b in pairs:
            partner = b if a == cur_name else (a if b == cur_name else None)
            if partner is None or partner in visited:
                continue
            visited.add(partner)
            queue.append(partner)
            pv = world.get(partner)
            if isinstance(pv, tuple) and pv[0] == "seq":
                pv[1].overflow_hit = pv[1].overflow_hit or hit
            elif pv is not None:
                world[partner] = ("taint", hit)


@lru_cache(maxsize=4096)
def _str_forbidden_hit(s):
    return _argv_has_forbidden_tool([s]) or _shell_line_forbidden_tool(s)


@lru_cache(maxsize=4096)
def _seq_hidden_tool_hit_cached(toks):
    for idx in range(len(toks)):
        hit = _argv_has_forbidden_tool(toks, 0, idx)
        if hit is not None:
            return hit
    return None


def _seq_hidden_tool_hit(toks):
    """Check if any element inside a mutated sequence can expose a forbidden tool upon reordering/pop."""
    return _seq_hidden_tool_hit_cached(tuple(toks))


def _dedup_worlds(worlds, *, max_worlds=32):
    """Deduplicate worlds by canonical alias-preserving signature.

    If distinct worlds exceed `max_worlds`, preserve BOTH conservative overflow taint for
    already-visible forbidden tools AND discarded mutable alias pairs (`__maybe_aliases__`)
    so future mutations through a discarded alias still taint its partner.
    """
    if len(worlds) <= 1:
        return list(worlds)
    seen = set()
    uniq = []
    for w in worlds:
        sig = _world_sig(w)
        if sig not in seen:
            seen.add(sig)
            uniq.append(w)
    if len(uniq) <= max_worlds:
        return uniq
    kept = uniq[:max_worlds]
    dropped = uniq[max_worlds:]
    tainted_vars = {}
    dropped_aliases = set()
    for dw in dropped:
        by_seq_id = {}
        for k, val in dw.items():
            if k == _META_MAYBE_ALIASES:
                dropped_aliases.update(val)
                continue
            if k == _META_EXITED:
                continue
            if val[0] == "seq":
                by_seq_id.setdefault(id(val[1]), []).append(k)
            if k in tainted_vars:
                continue
            if val[0] == "str":
                hit = _str_forbidden_hit(val[1])
                if hit is not None:
                    tainted_vars[k] = hit
            elif val[0] == "seq":
                hit = val[1].overflow_hit or _seq_hidden_tool_hit(val[1].toks)
                if hit is not None:
                    tainted_vars[k] = hit
        for names in by_seq_id.values():
            if len(names) >= 2:
                snames = sorted(names)
                for ii in range(len(snames)):
                    for jj in range(ii + 1, len(snames)):
                        dropped_aliases.add((snames[ii], snames[jj]))
    if tainted_vars or dropped_aliases:
        summary_world = _clone_cmd_world(kept[-1])
        for k, hit in tainted_vars.items():
            summary_world[k] = ("taint", hit)
        if dropped_aliases:
            existing = summary_world.get(_META_MAYBE_ALIASES, set())
            existing.update(dropped_aliases)
            summary_world[_META_MAYBE_ALIASES] = existing
        kept[-1] = summary_world
    return kept


@lru_cache(maxsize=512)
def _python_command_lists_cached(path, text):
    return tuple(_python_command_lists_impl(path, text))


def python_command_lists(path, text):
    """Unified AST command-position check with alias-preserving multi-world abstract interpretation."""
    yield from _python_command_lists_cached(path, text)


def _python_command_lists_impl(path, text):
    import ast
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    checked_list_ids = set()
    exec_subproc = {
        "subprocess.run", "subprocess.Popen", "subprocess.call",
        "subprocess.check_call", "subprocess.check_output",
    }
    shell_str_calls = {"os.system", "os.popen"}
    compiler_env_vars = {"CC", "CXX", "AR", "RANLIB"}

    def _const_int_node(node):
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return node.value
        if (isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd))
                and isinstance(node.operand, ast.Constant)
                and isinstance(node.operand.value, int) and not isinstance(node.operand.value, bool)):
            return -node.operand.value if isinstance(node.op, ast.USub) else node.operand.value
        return None

    def _resolve_static_iter_summary(iter_node):
        """Return `(exact_elts_or_None, total_len, first_elt, unique_elts, last_elt)` for static list/tuple/*/+ literals.

        Never drops elements above the 1024 exact-expansion cap: large expressions like
        `["echo"] * 1024 + ["cc"]` preserve exact `first_elt`, `last_elt`, and all unique element nodes!
        """
        def _elt_key(n):
            if isinstance(n, ast.Constant):
                return ("C", type(n.value), n.value)
            if isinstance(n, (ast.List, ast.Tuple)):
                return ("S", tuple(_elt_key(c) for c in n.elts))
            if isinstance(n, ast.Name):
                return ("N", n.id)
            return ("A", id(n))

        def _dedup_nodes(nodes):
            seen = set()
            out = []
            for n in nodes:
                k = _elt_key(n)
                if k not in seen:
                    seen.add(k)
                    out.append(n)
            return out

        if isinstance(iter_node, (ast.List, ast.Tuple)):
            if any(isinstance(e, ast.Starred) for e in iter_node.elts):
                return None
            elts = list(iter_node.elts)
            if not elts:
                return ([], 0, None, [], None)
            exact = elts if len(elts) <= 1024 else None
            return (exact, len(elts), elts[0], _dedup_nodes(elts), elts[-1])
        if isinstance(iter_node, ast.BinOp):
            if isinstance(iter_node.op, ast.Add):
                ls = _resolve_static_iter_summary(iter_node.left)
                rs = _resolve_static_iter_summary(iter_node.right)
                if ls is not None and rs is not None:
                    l_ex, l_len, l_first, l_uniq, l_last = ls
                    r_ex, r_len, r_first, r_uniq, r_last = rs
                    tot = l_len + r_len
                    if tot == 0:
                        return ([], 0, None, [], None)
                    exact = (l_ex + r_ex) if (l_ex is not None and r_ex is not None and tot <= 1024) else None
                    first_e = l_first if l_len > 0 else r_first
                    last_e = r_last if r_len > 0 else l_last
                    return (exact, tot, first_e, _dedup_nodes(l_uniq + r_uniq), last_e)
            elif isinstance(iter_node.op, ast.Mult):
                ls = _resolve_static_iter_summary(iter_node.left)
                rn = _const_int_node(iter_node.right)
                if ls is not None and rn is not None:
                    if rn <= 0 or ls[1] == 0:
                        return ([], 0, None, [], None)
                    tot = ls[1] * rn
                    exact = (ls[0] * rn) if (ls[0] is not None and tot <= 1024) else None
                    return (exact, tot, ls[2], ls[3], ls[4])
                rs = _resolve_static_iter_summary(iter_node.right)
                ln = _const_int_node(iter_node.left)
                if rs is not None and ln is not None:
                    if ln <= 0 or rs[1] == 0:
                        return ([], 0, None, [], None)
                    tot = rs[1] * ln
                    exact = (rs[0] * ln) if (rs[0] is not None and tot <= 1024) else None
                    return (exact, tot, rs[2], rs[3], rs[4])
        return None

    def _resolve_static_iter_elts(iter_node):
        summary = _resolve_static_iter_summary(iter_node)
        if summary is None:
            return None
        return summary[0]

    def _static_loop_count(iter_node):
        summary = _resolve_static_iter_summary(iter_node)
        if summary is not None:
            return summary[1]
        if isinstance(iter_node, ast.Call) and isinstance(iter_node.func, ast.Name) and iter_node.func.id == "range":
            args = [_const_int_node(a) for a in iter_node.args]
            if not args or any(a is None for a in args):
                return None
            if len(args) == 1:
                return max(0, args[0])
            if len(args) == 2:
                return max(0, args[1] - args[0])
            if len(args) == 3 and args[2] != 0:
                return len(range(args[0], args[1], args[2]))
        return None

    def _body_is_straight_line_unconditional(stmts):
        """Return True iff loop body has no branching/early-exit control flow (so final iteration deterministically runs)."""
        for s in stmts:
            for sub in ast.walk(s):
                if isinstance(sub, (ast.Break, ast.Continue, ast.Return, ast.Raise, ast.If, ast.Try, ast.For, ast.AsyncFor, ast.While)):
                    return False
        return True

    def _body_has_break(stmts):
        for s in stmts:
            for sub in ast.walk(s):
                if isinstance(sub, ast.Break):
                    return True
        return False

    def _str_prefix(seq_node):
        out = []
        for e in seq_node.elts:
            if isinstance(e, ast.Constant) and isinstance(e.value, str):
                out.append(e.value)
            else:
                break
        return out

    reachable_seq_nodes = []

    def _const_truth_world(node, world):
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if isinstance(node, ast.Name) and node.id in world:
            kind, val = world[node.id]
            if kind in ("const", "str"):
                return bool(val)
            if kind == "seq":
                return bool(val.toks)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            sub = _const_truth_world(node.operand, world)
            return None if sub is None else (not sub)
        return None

    def _eval_py_slice(slice_node):
        lower = _const_int_node(slice_node.lower) if slice_node.lower is not None else None
        upper = _const_int_node(slice_node.upper) if slice_node.upper is not None else None
        step = _const_int_node(slice_node.step) if slice_node.step is not None else None
        if slice_node.lower is not None and lower is None:
            return None
        if slice_node.upper is not None and upper is None:
            return None
        if slice_node.step is not None and (step is None or step == 0):
            return None
        return slice(lower, upper, step)

    def _resolve_val(node, world):
        """Resolve an expression in a single alias-preserving world."""
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str):
                return ("str", node.value)
            if isinstance(node.value, (bool, int)) or node.value is None:
                return ("const", node.value)
        if isinstance(node, (ast.List, ast.Tuple)):
            if not node.elts:
                return ("seq", _CmdSeq([], id(node)))
            toks = []
            all_str = True
            elem_vals = []
            for e in node.elts:
                ev = _resolve_val(e, world)
                elem_vals.append(ev)
                if ev is not None and ev[0] == "str" and all_str:
                    toks.append(ev[1])
                elif ev is not None and ev[0] == "taint":
                    return ("taint", ev[1])
                else:
                    all_str = False
            if all_str and toks:
                return ("seq", _CmdSeq(toks, id(node)))
            if isinstance(node, ast.Tuple) or any(ev is not None for ev in elem_vals):
                if toks:
                    return ("seq", _CmdSeq(toks, id(node)))
                return ("tuple", tuple(elem_vals))
        if isinstance(node, ast.Name) and node.id in world:
            return world[node.id]
        return None

    def _build_effective_argv(exe_str, argv_val, shell_flag):
        """Construct POSIX effective argv matching CPython `subprocess.Popen._execute_child` / `os.exec*`."""
        if shell_flag:
            unix_shell = exe_str if exe_str is not None else "/bin/sh"
            if argv_val is not None and argv_val[0] == "str":
                return [unix_shell, "-c", argv_val[1]]
            if argv_val is not None and argv_val[0] == "seq":
                return [unix_shell, "-c", *argv_val[1].toks]
            return [unix_shell]
        if exe_str is not None:
            if argv_val is not None and argv_val[0] == "seq":
                return [exe_str, *argv_val[1].toks[1:]]
            return [exe_str]
        if argv_val is not None and argv_val[0] == "seq":
            return list(argv_val[1].toks)
        if argv_val is not None and argv_val[0] == "str":
            return [argv_val[1]]
        return []

    def _check_effective_exec(exe_str, argv_val, shell_flag, label):
        if argv_val is not None:
            if argv_val[0] == "taint":
                yield f"B10 {path}: forbidden runtime tool in {label} (conservative overflow): {argv_val[1]}"
                return
            if argv_val[0] == "seq" and argv_val[1].overflow_hit is not None:
                yield f"B10 {path}: forbidden runtime tool in {label} (unbounded loop): {argv_val[1].overflow_hit}"
                return
        effective = _build_effective_argv(exe_str, argv_val, shell_flag)
        if not effective:
            return
        hit = _argv_has_forbidden_tool(effective)
        if hit is not None:
            yield f"B10 {path}: forbidden runtime tool in {label}: {hit}"

    def _mark_consumed(node, val):
        if isinstance(node, (ast.List, ast.Tuple)):
            checked_list_ids.add(id(node))
        if val is not None and val[0] == "seq" and val[1].nid is not None:
            checked_list_ids.add(val[1].nid)

    emitted_msgs = set()

    def _emit(msg):
        if msg not in emitted_msgs:
            emitted_msgs.add(msg)
            yield msg

    def _check_call(node, world):
        dotted = ast.unparse(node.func)
        if dotted in exec_subproc:
            arg0 = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)
            exec_node = next((kw.value for kw in node.keywords if kw.arg == "executable"), None)
            if exec_node is None and dotted == "subprocess.Popen" and len(node.args) >= 3:
                exec_node = node.args[2]
            shell_kw = next((kw.value for kw in node.keywords if kw.arg == "shell"), None)
            if shell_kw is None and dotted == "subprocess.Popen" and len(node.args) >= 9:
                shell_kw = node.args[8]
            if shell_kw is None:
                shell_flag = False
            else:
                tr = _const_truth_world(shell_kw, world)
                shell_flag = True if tr is None else tr
            has_explicit_exec = exec_node is not None and not (
                isinstance(exec_node, ast.Constant) and exec_node.value is None
            )
            arg0_val = _resolve_val(arg0, world) if arg0 is not None else None
            _mark_consumed(arg0, arg0_val)
            exe_val = _resolve_val(exec_node, world) if has_explicit_exec else None
            if exe_val is not None and exe_val[0] == "taint":
                yield from _emit(f"B10 {path}: forbidden runtime tool in executable= (conservative overflow): {exe_val[1]}")
                return
            exe_str = exe_val[1] if (exe_val is not None and exe_val[0] == "str") else None
            if exe_str is None and not shell_flag and arg0_val is None:
                return
            label = "executable=" if exe_str is not None else "Python subprocess"
            for msg in _check_effective_exec(exe_str, arg0_val, shell_flag, label):
                yield from _emit(msg)
        elif dotted in shell_str_calls and node.args:
            a0 = _resolve_val(node.args[0], world)
            if a0 is not None and a0[0] == "taint":
                yield from _emit(f"B10 {path}: forbidden runtime tool in {dotted} (conservative overflow): {a0[1]}")
            elif a0 is not None and a0[0] == "str":
                hit = _shell_line_forbidden_tool(a0[1])
                if hit is not None:
                    yield from _emit(f"B10 {path}: forbidden runtime tool in {dotted}: {hit}")
        elif dotted == "shutil.which" and node.args:
            a0 = _resolve_val(node.args[0], world)
            if a0 is not None and a0[0] == "taint":
                yield from _emit(f"B10 {path}: forbidden runtime tool lookup in shutil.which (conservative overflow): {a0[1]}")
            elif a0 is not None and a0[0] == "str":
                hit = _argv_has_forbidden_tool([a0[1]])
                if hit is not None:
                    yield from _emit(f"B10 {path}: forbidden runtime tool lookup in shutil.which: {hit}")
        elif dotted.startswith("os.exec") and node.args:
            a0 = _resolve_val(node.args[0], world)
            if a0 is not None and a0[0] == "taint":
                yield from _emit(f"B10 {path}: forbidden runtime tool in {dotted} (conservative overflow): {a0[1]}")
                return
            exe_s = a0[1] if (a0 is not None and a0[0] == "str") else None
            argv_val = None
            if len(node.args) >= 2 and dotted in {"os.execv", "os.execve", "os.execvp", "os.execvpe"}:
                argv_val = _resolve_val(node.args[1], world)
                _mark_consumed(node.args[1], argv_val)
            elif len(node.args) >= 2:
                rest = []
                for a in node.args[1:]:
                    av = _resolve_val(a, world)
                    if av is not None and av[0] == "str":
                        rest.append(av[1])
                    else:
                        break
                if rest:
                    argv_val = ("seq", _CmdSeq(rest))
            if exe_s is not None:
                for msg in _check_effective_exec(exe_s, argv_val, False, dotted):
                    yield from _emit(msg)
        elif dotted.startswith("os.spawn") and len(node.args) >= 2:
            a1 = _resolve_val(node.args[1], world)
            if a1 is not None and a1[0] == "taint":
                yield from _emit(f"B10 {path}: forbidden runtime tool in {dotted} (conservative overflow): {a1[1]}")
                return
            exe_s = a1[1] if (a1 is not None and a1[0] == "str") else None
            argv_val = None
            if len(node.args) >= 3 and dotted in {"os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"}:
                argv_val = _resolve_val(node.args[2], world)
                _mark_consumed(node.args[2], argv_val)
            elif len(node.args) >= 3:
                rest = []
                for a in node.args[2:]:
                    av = _resolve_val(a, world)
                    if av is not None and av[0] == "str":
                        rest.append(av[1])
                    else:
                        break
                if rest:
                    argv_val = ("seq", _CmdSeq(rest))
            if exe_s is not None:
                for msg in _check_effective_exec(exe_s, argv_val, False, dotted):
                    yield from _emit(msg)
        elif dotted in {"os.getenv", "os.environ.get"} and node.args:
            if isinstance(node.args[0], ast.Constant) and node.args[0].value in compiler_env_vars:
                yield from _emit(f"B10 {path}: forbidden compiler env lookup: {node.args[0].value}")

    def _apply_list_mutation(recv_name, attr, mut_args, world):
        v = world.get(recv_name)
        if not v or v[0] != "seq":
            return
        seq_obj = v[1]
        if attr == "clear":
            seq_obj.toks.clear()
        elif attr == "append" and mut_args:
            av = _resolve_val(mut_args[0], world)
            if av is not None and av[0] == "str":
                seq_obj.toks.append(av[1])
                _propagate_maybe_alias_hit(world, recv_name, _str_forbidden_hit(av[1]))
            elif av is not None and av[0] == "taint":
                seq_obj.overflow_hit = seq_obj.overflow_hit or av[1]
                _propagate_maybe_alias_hit(world, recv_name, av[1])
        elif attr == "extend" and mut_args:
            av = _resolve_val(mut_args[0], world)
            if av is not None and av[0] == "seq":
                seq_obj.toks.extend(av[1].toks)
                hit = av[1].overflow_hit or _seq_hidden_tool_hit(av[1].toks)
                if av[1].overflow_hit:
                    seq_obj.overflow_hit = seq_obj.overflow_hit or av[1].overflow_hit
                _propagate_maybe_alias_hit(world, recv_name, hit)
            elif av is not None and av[0] == "taint":
                seq_obj.overflow_hit = seq_obj.overflow_hit or av[1]
                _propagate_maybe_alias_hit(world, recv_name, av[1])
        elif attr == "insert" and len(mut_args) >= 2:
            idx = _const_int_node(mut_args[0])
            av = _resolve_val(mut_args[1], world)
            if idx is not None and av is not None and av[0] == "str":
                seq_obj.toks.insert(idx, av[1])
                _propagate_maybe_alias_hit(world, recv_name, _str_forbidden_hit(av[1]))
            elif av is not None and av[0] == "taint":
                seq_obj.overflow_hit = seq_obj.overflow_hit or av[1]
                _propagate_maybe_alias_hit(world, recv_name, av[1])
        elif attr == "pop":
            idx = _const_int_node(mut_args[0]) if mut_args else -1
            if idx is not None and -len(seq_obj.toks) <= idx < len(seq_obj.toks):
                seq_obj.toks.pop(idx)
                _propagate_maybe_alias_hit(world, recv_name, _seq_hidden_tool_hit(seq_obj.toks))
        elif attr == "remove" and mut_args:
            av = _resolve_val(mut_args[0], world)
            if av is not None and av[0] == "str" and av[1] in seq_obj.toks:
                seq_obj.toks.remove(av[1])
                _propagate_maybe_alias_hit(world, recv_name, _seq_hidden_tool_hit(seq_obj.toks))
        elif attr == "reverse":
            seq_obj.toks.reverse()
            _propagate_maybe_alias_hit(world, recv_name, _seq_hidden_tool_hit(seq_obj.toks))

    def _assign_target_world(tgt, val, w):
        if isinstance(tgt, (ast.Tuple, ast.List)):
            # Recursive destructuring assignment (`for label, cmd[0] in [("tag", "cc")]:`, `a, b = ...`)
            if val is not None and val[0] == "seq":
                sub_vals = [("str", s) for s in val[1].toks]
            elif val is not None and val[0] == "tuple":
                sub_vals = list(val[1])
            else:
                sub_vals = None
            has_starred = any(isinstance(e, ast.Starred) for e in tgt.elts)
            if sub_vals is not None and not has_starred and len(sub_vals) == len(tgt.elts):
                for sub_t, sub_v in zip(tgt.elts, sub_vals):
                    _assign_target_world(sub_t, sub_v, w)
            else:
                for sub_t in tgt.elts:
                    if isinstance(sub_t, ast.Starred):
                        _assign_target_world(sub_t.value, None, w)
                    else:
                        _assign_target_world(sub_t, None, w)
            return
        if isinstance(tgt, ast.Name):
            if val is not None:
                w[tgt.id] = val
            else:
                w.pop(tgt.id, None)
        elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id in w:
            tv = w[tgt.value.id]
            if tv[0] != "seq":
                return
            seq_obj = tv[1]
            if isinstance(tgt.slice, ast.Slice):
                sl = _eval_py_slice(tgt.slice)
                if sl is not None and val is not None and val[0] == "seq":
                    try:
                        seq_obj.toks[sl] = list(val[1].toks)
                    except ValueError:
                        seq_obj.toks.clear()
                    hit = val[1].overflow_hit or _seq_hidden_tool_hit(val[1].toks)
                    _propagate_maybe_alias_hit(w, tgt.value.id, hit)
                elif val is not None and val[0] == "taint":
                    seq_obj.overflow_hit = seq_obj.overflow_hit or val[1]
                    _propagate_maybe_alias_hit(w, tgt.value.id, val[1])
                else:
                    seq_obj.toks.clear()
            else:
                idx = _const_int_node(tgt.slice)
                if idx is not None and val is not None and val[0] == "str":
                    if -len(seq_obj.toks) <= idx < len(seq_obj.toks):
                        seq_obj.toks[idx] = val[1]
                    _propagate_maybe_alias_hit(w, tgt.value.id, _str_forbidden_hit(val[1]))
                elif val is not None and val[0] == "taint":
                    seq_obj.overflow_hit = seq_obj.overflow_hit or val[1]
                    _propagate_maybe_alias_hit(w, tgt.value.id, val[1])
                else:
                    seq_obj.toks.clear()

    def _walk_expr(expr, world):
        if expr is None:
            return
        if isinstance(expr, ast.Call):
            yield from _check_call(expr, world)
            if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Name):
                attr = expr.func.attr
                if expr.func.value.id in world:
                    _apply_list_mutation(expr.func.value.id, attr, expr.args, world)
                elif expr.func.value.id == "list" and expr.args and isinstance(expr.args[0], ast.Name) and expr.args[0].id in world:
                    _apply_list_mutation(expr.args[0].id, attr, expr.args[1:], world)
        elif isinstance(expr, (ast.List, ast.Tuple)) and expr.elts:
            reachable_seq_nodes.append(expr)
        elif isinstance(expr, ast.Subscript):
            if (isinstance(expr.value, ast.Attribute) and ast.unparse(expr.value) == "os.environ"
                    and isinstance(expr.slice, ast.Constant) and expr.slice.value in compiler_env_vars):
                yield from _emit(f"B10 {path}: forbidden compiler env subscript: {expr.slice.value}")
        for child in ast.iter_child_nodes(expr):
            yield from _walk_expr(child, world)

    def _exec_stmts_worlds(stmts, worlds, *, exc_sink=None):
        cur = [w for w in worlds if not w.get(_META_EXITED)]
        exited = [w for w in worlds if w.get(_META_EXITED)]
        for stmt in stmts:
            if not cur:
                break
            if exc_sink is not None:
                exc_sink.extend(_clone_cmd_world(w) for w in cur)
            if isinstance(stmt, (ast.Break, ast.Continue, ast.Return, ast.Raise)):
                exit_tag = (
                    "break" if isinstance(stmt, ast.Break)
                    else "continue" if isinstance(stmt, ast.Continue)
                    else "return" if isinstance(stmt, ast.Return)
                    else "raise"
                )
                for w in cur:
                    for child in ast.iter_child_nodes(stmt):
                        yield from _walk_expr(child, w)
                    w[_META_EXITED] = exit_tag
                if exit_tag == "raise" and exc_sink is not None:
                    for w in cur:
                        rw = _clone_cmd_world(w)
                        rw.pop(_META_EXITED, None)
                        exc_sink.append(rw)
                exited.extend(cur)
                cur = []
                continue
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for w in cur:
                    for dec in stmt.decorator_list:
                        yield from _walk_expr(dec, w)
                    for default in stmt.args.defaults:
                        yield from _walk_expr(default, w)
                    for kw_default in stmt.args.kw_defaults:
                        if kw_default is not None:
                            yield from _walk_expr(kw_default, w)
                sub_worlds = []
                for w in cur:
                    sw = _clone_cmd_world(w)
                    sw.pop(_META_EXITED, None)
                    for a in stmt.args.posonlyargs + stmt.args.args + stmt.args.kwonlyargs:
                        sw.pop(a.arg, None)
                    sub_worlds.append(sw)
                yield from _exec_stmts_worlds(stmt.body, _dedup_worlds(sub_worlds))
            elif isinstance(stmt, ast.ClassDef):
                for w in cur:
                    for dec in stmt.decorator_list:
                        yield from _walk_expr(dec, w)
                yield from _exec_stmts_worlds(stmt.body, _dedup_worlds([_clone_cmd_world(w) for w in cur]))
            elif isinstance(stmt, ast.Assign):
                for w in cur:
                    yield from _walk_expr(stmt.value, w)
                    val = _resolve_val(stmt.value, w)
                    for tgt in stmt.targets:
                        _assign_target_world(tgt, val, w)
            elif isinstance(stmt, ast.AugAssign):
                for w in cur:
                    yield from _walk_expr(stmt.value, w)
                    if isinstance(stmt.target, ast.Name) and stmt.target.id in w:
                        tv = w[stmt.target.id]
                        if tv[0] == "seq":
                            rv = _resolve_val(stmt.value, w)
                            if isinstance(stmt.op, ast.Add) and rv is not None and rv[0] == "seq":
                                tv[1].toks.extend(rv[1].toks)
                                hit = rv[1].overflow_hit or _seq_hidden_tool_hit(rv[1].toks)
                                _propagate_maybe_alias_hit(w, stmt.target.id, hit)
                            elif rv is not None and rv[0] == "taint":
                                tv[1].overflow_hit = tv[1].overflow_hit or rv[1]
                                _propagate_maybe_alias_hit(w, stmt.target.id, rv[1])
                            else:
                                tv[1].toks.clear()
            elif isinstance(stmt, ast.Delete):
                for w in cur:
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            w.pop(tgt.id, None)
                        elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name) and tgt.value.id in w:
                            tv = w[tgt.value.id]
                            if tv[0] != "seq":
                                continue
                            seq_obj = tv[1]
                            if isinstance(tgt.slice, ast.Slice):
                                sl = _eval_py_slice(tgt.slice)
                                if sl is not None:
                                    del seq_obj.toks[sl]
                                    _propagate_maybe_alias_hit(w, tgt.value.id, _seq_hidden_tool_hit(seq_obj.toks))
                                else:
                                    seq_obj.toks.clear()
                            else:
                                idx = _const_int_node(tgt.slice)
                                if idx is not None and -len(seq_obj.toks) <= idx < len(seq_obj.toks):
                                    del seq_obj.toks[idx]
                                    _propagate_maybe_alias_hit(w, tgt.value.id, _seq_hidden_tool_hit(seq_obj.toks))
                                else:
                                    seq_obj.toks.clear()
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    for w in cur:
                        yield from _walk_expr(stmt.value, w)
                        val = _resolve_val(stmt.value, w)
                        if isinstance(stmt.target, ast.Name):
                            if val is not None:
                                w[stmt.target.id] = val
                            else:
                                w.pop(stmt.target.id, None)
            elif isinstance(stmt, ast.If):
                t_worlds = []
                f_worlds = []
                for w in cur:
                    yield from _walk_expr(stmt.test, w)
                    truth = _const_truth_world(stmt.test, w)
                    if truth is True:
                        t_worlds.append(w)
                    elif truth is False:
                        f_worlds.append(w)
                    else:
                        t_worlds.append(_clone_cmd_world(w))
                        f_worlds.append(_clone_cmd_world(w))
                next_worlds = []
                if t_worlds:
                    out_t = yield from _exec_stmts_worlds(stmt.body, _dedup_worlds(t_worlds), exc_sink=exc_sink)
                    next_worlds.extend(out_t)
                if f_worlds:
                    out_f = yield from _exec_stmts_worlds(stmt.orelse, _dedup_worlds(f_worlds), exc_sink=exc_sink)
                    next_worlds.extend(out_f)
                cur = [w for w in _dedup_worlds(next_worlds) if not w.get(_META_EXITED)]
                exited.extend(w for w in _dedup_worlds(next_worlds) if w.get(_META_EXITED))
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                for w in cur:
                    yield from _walk_expr(stmt.iter if isinstance(stmt, (ast.For, ast.AsyncFor)) else stmt.test, w)
                is_for = isinstance(stmt, (ast.For, ast.AsyncFor))
                iter_summary = _resolve_static_iter_summary(stmt.iter) if is_for else None
                static_elts = iter_summary[0] if iter_summary is not None else None
                static_n = (iter_summary[1] if iter_summary is not None else _static_loop_count(stmt.iter)) if is_for else None
                max_unroll = 256
                if static_n is not None and static_n <= max_unroll and (iter_summary is None or static_elts is not None):
                    step_worlds = [_clone_cmd_world(w) for w in cur]
                    broken_worlds = []
                    outer_exited = []
                    for it_idx in range(static_n):
                        if not step_worlds:
                            break
                        if static_elts is not None:
                            elt_node = static_elts[it_idx]
                            for sw in step_worlds:
                                ev = _resolve_val(elt_node, sw)
                                _assign_target_world(stmt.target, ev, sw)
                        after_iter = yield from _exec_stmts_worlds(stmt.body, step_worlds, exc_sink=exc_sink)
                        next_step = []
                        for aw in after_iter:
                            etag = aw.get(_META_EXITED)
                            if etag == "break":
                                aw.pop(_META_EXITED, None)
                                broken_worlds.append(aw)
                            elif etag == "continue":
                                aw.pop(_META_EXITED, None)
                                next_step.append(aw)
                            elif etag:
                                outer_exited.append(aw)
                            else:
                                next_step.append(aw)
                        step_worlds = _dedup_worlds(next_step)
                    out_else = yield from _exec_stmts_worlds(
                        stmt.orelse, [_clone_cmd_world(w) for w in step_worlds], exc_sink=exc_sink
                    )
                    combined = _dedup_worlds(broken_worlds + out_else)
                    cur = [w for w in combined if not w.get(_META_EXITED)]
                    exited.extend(outer_exited)
                    exited.extend(w for w in combined if w.get(_META_EXITED))
                else:
                    # Unknown or >256-iteration loop (including >1024-element static expressions like
                    # `["echo"] * 1024 + ["cc"]`): step first element first (so immediate `break` stops
                    # cleanly), widen across all unique elements, and for straight-line unconditional
                    # bodies over known non-empty sequences apply the deterministic final element!
                    step_cur = [_clone_cmd_world(w) for w in cur]
                    broken_first = []
                    outer_exited = []
                    has_known_nonempty = iter_summary is not None and iter_summary[1] > 0
                    first_elt = iter_summary[2] if has_known_nonempty else None
                    last_elt = iter_summary[4] if has_known_nonempty else None
                    rem_elts = (
                        (static_elts[1:] if static_elts is not None else iter_summary[3])
                        if has_known_nonempty
                        else None
                    )
                    if has_known_nonempty:
                        for sw in step_cur:
                            ev0 = _resolve_val(first_elt, sw)
                            _assign_target_world(stmt.target, ev0, sw)
                        after_first = yield from _exec_stmts_worlds(stmt.body, step_cur, exc_sink=exc_sink)
                        next_after = []
                        for aw in after_first:
                            etag = aw.get(_META_EXITED)
                            if etag == "break":
                                aw.pop(_META_EXITED, None)
                                broken_first.append(aw)
                            elif etag == "continue":
                                aw.pop(_META_EXITED, None)
                                next_after.append(aw)
                            elif etag:
                                outer_exited.append(aw)
                            else:
                                next_after.append(aw)
                        step_cur = _dedup_worlds(next_after)
                    if has_known_nonempty and not step_cur:
                        combined = _dedup_worlds(broken_first)
                        cur = [w for w in combined if not w.get(_META_EXITED)]
                        exited.extend(outer_exited)
                        exited.extend(w for w in combined if w.get(_META_EXITED))
                        continue
                    init_frontier = []
                    if rem_elts is not None:
                        for w in step_cur:
                            seen_ev = set()
                            for elt_node in rem_elts:
                                cw = _clone_cmd_world(w)
                                ev = _resolve_val(elt_node, cw)
                                ev_key = (
                                    (ev[0], id(ev[1]) if isinstance(elt_node, ast.Name) else tuple(ev[1].toks))
                                    if (ev is not None and ev[0] == "seq")
                                    else (ev[0], repr(ev[1])) if ev is not None else None
                                )
                                if ev_key in seen_ev:
                                    continue
                                seen_ev.add(ev_key)
                                _assign_target_world(stmt.target, ev, cw)
                                init_frontier.append(cw)
                    if not init_frontier:
                        init_frontier = [_clone_cmd_world(w) for w in step_cur]
                    acc = [_clone_cmd_world(w) for w in step_cur]
                    seen_sigs = {_world_sig(w) for w in acc}
                    frontier = _dedup_worlds(init_frontier)
                    converged = False
                    for _ in range(64):
                        nxt = yield from _exec_stmts_worlds(stmt.body, frontier, exc_sink=exc_sink)
                        new_frontier = []
                        for w in nxt:
                            etag = w.get(_META_EXITED)
                            if etag == "break":
                                w.pop(_META_EXITED, None)
                                broken_first.append(w)
                                continue
                            if etag == "continue":
                                w.pop(_META_EXITED, None)
                            elif etag:
                                outer_exited.append(w)
                                continue
                            sig = _world_sig(w)
                            if sig not in seen_sigs:
                                seen_sigs.add(sig)
                                acc.append(_clone_cmd_world(w))
                                new_frontier.append(w)
                        if not new_frontier:
                            converged = True
                            break
                        frontier = _dedup_worlds(new_frontier)
                    if not converged:
                        for w in acc:
                            for k, v in w.items():
                                if k in (_META_EXITED, _META_MAYBE_ALIASES):
                                    continue
                                if v[0] == "seq" and v[1].overflow_hit is None:
                                    hit = _seq_hidden_tool_hit(v[1].toks)
                                    if hit is not None:
                                        v[1].overflow_hit = hit
                    # For a known non-empty static sequence with a straight-line unconditional body,
                    # the final element (`last_elt`) deterministically executes last before leaving the loop!
                    post_loop_worlds = acc
                    if has_known_nonempty and last_elt is not None and _body_is_straight_line_unconditional(stmt.body):
                        final_in = []
                        for w in acc:
                            fw = _clone_cmd_world(w)
                            ev_last = _resolve_val(last_elt, fw)
                            _assign_target_world(stmt.target, ev_last, fw)
                            final_in.append(fw)
                        post_loop_worlds = yield from _exec_stmts_worlds(
                            stmt.body, _dedup_worlds(final_in), exc_sink=exc_sink
                        )
                    out_else = yield from _exec_stmts_worlds(
                        stmt.orelse, [_clone_cmd_world(w) for w in post_loop_worlds], exc_sink=exc_sink
                    )
                    combined = _dedup_worlds(broken_first + out_else) if has_known_nonempty else _dedup_worlds(broken_first + post_loop_worlds + out_else)
                    cur = [w for w in combined if not w.get(_META_EXITED)]
                    exited.extend(outer_exited)
                    exited.extend(w for w in combined if w.get(_META_EXITED))
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for w in cur:
                    for item in stmt.items:
                        yield from _walk_expr(item.context_expr, w)
                out_w = yield from _exec_stmts_worlds(stmt.body, cur, exc_sink=exc_sink)
                cur = [w for w in out_w if not w.get(_META_EXITED)]
                exited.extend(w for w in out_w if w.get(_META_EXITED))
            elif isinstance(stmt, ast.Try):
                # Recursively collect EVERY pre-statement and nested exception state from `stmt.body`.
                local_exc_states = [_clone_cmd_world(w) for w in cur]
                body_out = yield from _exec_stmts_worlds(
                    stmt.body, [_clone_cmd_world(w) for w in cur], exc_sink=local_exc_states
                )
                step_cur = []
                body_exited = []
                for sw in body_out:
                    etag = sw.get(_META_EXITED)
                    if etag == "raise":
                        rw = _clone_cmd_world(sw)
                        rw.pop(_META_EXITED, None)
                        local_exc_states.append(rw)
                    elif etag:
                        body_exited.append(sw)
                    else:
                        step_cur.append(sw)
                local_exc_states.extend(_clone_cmd_world(w) for w in step_cur)
                exc_in = _dedup_worlds(local_exc_states)
                handler_worlds = []
                for h in stmt.handlers:
                    hw = yield from _exec_stmts_worlds(
                        h.body, [_clone_cmd_world(w) for w in exc_in], exc_sink=exc_sink
                    )
                    handler_worlds.extend(hw)
                else_worlds = yield from _exec_stmts_worlds(
                    stmt.orelse, [_clone_cmd_world(w) for w in step_cur], exc_sink=exc_sink
                )
                if stmt.finalbody:
                    # `finally` runs for ALL completion kinds: normal, unhandled exc, AND pending exits
                    # (`break`/`continue`/`return`/`raise`), applying `finalbody` mutations while preserving
                    # each pending exit tag unless `finalbody` itself exits.
                    fin_norm = _dedup_worlds(
                        [w for w in (handler_worlds + else_worlds) if not w.get(_META_EXITED)]
                    )
                    fin_exc = _dedup_worlds([_clone_cmd_world(w) for w in exc_in])
                    out_fin_norm = yield from _exec_stmts_worlds(stmt.finalbody, fin_norm, exc_sink=exc_sink)
                    out_fin_exc = yield from _exec_stmts_worlds(stmt.finalbody, fin_exc, exc_sink=exc_sink)
                    cur = [w for w in out_fin_norm if not w.get(_META_EXITED)]
                    exited.extend(w for w in out_fin_norm if w.get(_META_EXITED))
                    # In Python, `break`/`continue`/`return` inside `finally` suppresses a pending exception!
                    for fw in out_fin_exc:
                        ftag = fw.get(_META_EXITED)
                        if ftag in ("break", "continue", "return"):
                            exited.append(fw)
                        elif exc_sink is not None:
                            rw = _clone_cmd_world(fw)
                            rw.pop(_META_EXITED, None)
                            exc_sink.append(rw)
                    pending_exits = [
                        w for w in (body_exited + handler_worlds + else_worlds) if w.get(_META_EXITED)
                    ]
                    # Group pending exits by exit tag so `finalbody` runs once per distinct tag set.
                    by_tag = {}
                    for pw in pending_exits:
                        tag = pw[_META_EXITED]
                        cw = _clone_cmd_world(pw)
                        cw.pop(_META_EXITED, None)
                        by_tag.setdefault(tag, []).append(cw)
                    for tag, tag_worlds in by_tag.items():
                        out_tag = yield from _exec_stmts_worlds(
                            stmt.finalbody, _dedup_worlds(tag_worlds), exc_sink=exc_sink
                        )
                        for tw in out_tag:
                            if not tw.get(_META_EXITED):
                                tw[_META_EXITED] = tag
                            exited.append(tw)
                else:
                    combined = _dedup_worlds(handler_worlds + else_worlds)
                    cur = [w for w in combined if not w.get(_META_EXITED)]
                    exited.extend(body_exited)
                    exited.extend(w for w in combined if w.get(_META_EXITED))
            else:
                for w in cur:
                    for child in ast.iter_child_nodes(stmt):
                        yield from _walk_expr(child, w)
            cur = _dedup_worlds(cur)
        return _dedup_worlds(cur + exited)

    gen = _exec_stmts_worlds(tree.body, [{}])
    try:
        while True:
            yield next(gen)
    except StopIteration:
        pass

    seen_fallback_ids = set()
    for node in reachable_seq_nodes:
        if id(node) in checked_list_ids or id(node) in seen_fallback_ids:
            continue
        seen_fallback_ids.add(id(node))
        str_tokens = _str_prefix(node)
        if not str_tokens:
            continue
        hit = _argv_has_forbidden_tool(str_tokens)
        if hit is not None:
            if len(node.elts) > 1 or "/" in hit or hit in {"cargo", "cmake"} or "-" in hit:
                yield from _emit(f"B10 {path}: forbidden runtime tool in Python sequence: {hit}")


def hygiene(path, text, ordinary=True):
    old_paths = text
    if path == "tests/host/s359_build_cache_v2_test.py":
        # Only the single rejected v1 overlap fixture, not other cache references.
        old_paths = re.sub(
            r'legacy_overlap = self\._prepare\(\s*"host/vpp-native",\s*\{"mode": "test"\},\s*'
            r'cache_root=self\.repo / "build-output/product-build-cache",\s*\)\s*'
            r'self\.assertNotEqual\(legacy_overlap\.returncode, 0\)', "", text, count=1)
    yield from matches("B10", path, old_paths, OLD)
    yield from matches("B10", path, text, SKIP)
    if ordinary:
        if path == "tests/host/product_device_cleanup_lifecycle_test.py":
            text = text.replace("device.args=types.SimpleNamespace(cc='cc',", "device.args=types.SimpleNamespace(")
        if path.endswith(".sh"):
            hit = _shell_line_forbidden_tool(text)
            if hit is not None:
                yield f"B10 {path}: forbidden runtime tool in shell command ({hit})"
        elif path.endswith(".py"):
            yield from python_command_lists(path, text)
        else:
            yield from matches("B10", path, text, COMPILER)


def ctest_commands(path, text):
    for op, args in cmake_calls(text):
        if op != "add_test" or not args:
            continue
        if args[0] == "NAME" and "COMMAND" in args:
            name, command = args[1], args[args.index("COMMAND")+1:]
        else:
            name, command = args[0], args[1:]
        if name in {CACHE_TEST, VAPI, *DELEGATED}:
            continue
        # The planner unwraps this environment carrier before runtime.
        if len(command) >= 3 and command[0] in {"${CMAKE_COMMAND}", "cmake"} and command[1:3] == ["-E", "env"]:
            command = command[3:]
        hit = _argv_has_forbidden_tool(command)
        if hit is not None:
            yield f"B10 {path}: forbidden runtime tool in CTest {name} ({hit}): {' '.join(command)}"


def bytecode():
    for tree in ("tests", "tools", "app", "crates", "src", "dev", "packaging"):
        for path in (ROOT/tree).rglob("*"):
            if path.name == "__pycache__" or path.suffix == ".pyc":
                yield str(path.relative_to(ROOT))


def tests():
    data = inventory()
    for problem in errors(data):
        yield "B10 " + problem
    for path in bytecode():
        yield "B10 bytecode " + path
    for row in data["files"]:
        path = ROOT/row["path"]
        if path.suffix in {".sh", ".py"} and row["gate"] != "qualification":
            ordinary = row["gate"] not in {"build-contract", "cargo-exclusive", "rust-delegated"}
            yield from hygiene(row["path"], path.read_text(), ordinary)
    for path in (ROOT/"tests/evidence").rglob("*.py"):
        yield from matches("B10", str(path.relative_to(ROOT)), path.read_text(), OLD)
    for path in [*cmake_files(), ROOT/"third_party/hev/CMakeLists.txt"]:
        yield from ctest_commands(str(path.relative_to(ROOT)), path.read_text())
        yield from matches("B10", str(path.relative_to(ROOT)), path.read_text(), SKIP)


def self_test():
    for path in ("core/x.c", "runtime/x.c", "bridge/x.c"):
        safe = 'a.connect(); b-> send(); f("close", "read("); my_write(); /* poll() */'
        if list(c_rules(path, safe)):
            raise SystemExit(f"FAIL member or literal flagged in {path}")
        for source in ('# include "sys/socket.h"', 'read /* fd */\n(fd, buf, n);', 'close(fd);'):
            if not list(c_rules(path, source)):
                raise SystemExit(f"FAIL {path} accepted {source}")
    mock = "device.args=types.SimpleNamespace(cc='cc',endpoint4='localhost')"
    device = "tests/host/product_device_cleanup_lifecycle_test.py"
    if list(hygiene(device, mock)) or not list(hygiene(device, mock+"; subprocess.run(['cc', 'fixture.c'])")):
        raise SystemExit("FAIL B10 mock and compiler distinction")
    if not list(hygiene("other.py", 'cache_root=self.repo / "build-output/product-build-cache",')):
        raise SystemExit("FAIL B10 legacy cache path")
    sample = [{"name": "sakamoto-product-store", "edition": "2018",
               "dependencies": [{"name": "sakamoto-product-core", "kind": None}]}]
    bad = [(x for x in cargo_rules(sample) if "edition 2018" in x), cargo_rules(sample),
           rust_rules("crates/sakamoto-ui/src/lib.rs", "use rusqlite::Connection;"),
           rust_rules("crates/control-ipc/src/client.rs", "fn read(s: UnixStream) {}"),
           c_rules("core/x.c", "#include <unistd.h>"),
           c_rules("adapters/vpn/x.c", "product_root_dns();"),
           ownership(["a.c", "a.c"], {"a.c"}), symbols("broken", EXPORTS-{"sakamoto_product_core_query"}),
           reverse("model/Foo.java", "RuntimeService.messageOf(ex);"),
           hygiene("new.py", "subprocess.run(['cc', 'fixture.c'])")]
    if len(bad) != 10:
        raise SystemExit("missing negative control")
    for index, result in enumerate(bad, 1):
        rule = f"B{index:02}"
        if not any(item.startswith(rule+" ") for item in result):
            raise SystemExit(f"FAIL {rule} accepted negative control")
        print(f"PASS {rule} negative control")

    for dep in ("gtk4", "gtk", "gdk", "gio", "webkit2gtk"):
        package = {"name": "sakamoto-ui", "edition": "2024",
                   "dependencies": [{"name": dep, "kind": None}]}
        if not any(issue.startswith("B03 ") for issue in cargo_rules([package])):
            raise SystemExit(f"FAIL B03 accepted {dep}")
    for path in ("core/x.c", "core/x.h"):
        for header in ("product_packet_kernel.h", "product_lpi.h", *(f"../{d}/x.h" for d in PRIVATE_LAYERS)):
            if not list(c_rules(path, f'#include "{header}"')):
                raise SystemExit(f"FAIL B05 accepted {header} in {path}")
    if not list(reverse("Helper.java", "import static app.RuntimeService.messageOf;")):
        raise SystemExit("FAIL B09 accepted static import")
    for source in ('subprocess.run(["/usr/bin/g++-12", "fixture.cc"])',
                   'subprocess.run(["ar", "rcs", "libx.a", "x.o"])'):
        if not list(hygiene("other.py", source)):
            raise SystemExit(f"FAIL B10 accepted {source}")
    for tool in ("c++", "g++", "clang++", "clang++-18", "gcc-ar", "llvm-ar", "ranlib"):
        if not list(hygiene("other.py", f'subprocess.run(["{tool}", "fixture.cc"])')):
            raise SystemExit(f"FAIL B10 accepted {tool}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["strict"], default="strict")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    problems = Counter(issue for check in (cargo, sources, graph, abi, android, tests) for issue in check())
    for issue, count in sorted(problems.items()):
        print(f"FAIL {issue} (x{count})", file=sys.stderr)
    print(f"{'FAIL' if problems else 'PASS'} {args.mode}: B01-B10, "
          f"{problems.total()} rejected, 0 baseline")
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
