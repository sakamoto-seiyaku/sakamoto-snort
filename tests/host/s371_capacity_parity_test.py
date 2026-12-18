#!/usr/bin/env python3
"""SAKAMOTO-371 cross-language capacity & protocol parity guard.

Verifies fail-closed parity between VPP C header macros
(`src/product/include/sakamoto/product/sakamoto_product_rule_config.h`,
`src/product/include/sakamoto/product/sakamoto_product_domains.h`) and the unified Rust constants
in `crates/control-ipc/src/rule_model.rs` and `crates/product-native-sys/src/rules.rs`, and guards
all workspace production Rust crates against duplicate, shadowed, cfg-split, nested, or
mis-aliased capacity definitions.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
C_RULE_CONFIG_HEADER = ROOT / "src/product/include/sakamoto/product/sakamoto_product_rule_config.h"
C_DOMAINS_HEADER = ROOT / "src/product/include/sakamoto/product/sakamoto_product_domains.h"
RUST_RULE_MODEL = ROOT / "crates/control-ipc/src/rule_model.rs"
CRATES_DIR = ROOT / "crates"
IPC_SRC_DIR = ROOT / "crates/control-ipc/src"
NATIVE_SYS_SRC_DIR = ROOT / "crates/product-native-sys/src"
NATIVE_SYS_RULES_RS = ROOT / "crates/product-native-sys/src/rules.rs"
UI_SRC_DIR = ROOT / "crates/sakamoto-ui/src"
CORE_SRC_DIR = ROOT / "crates/product-core/src"
FFI_SRC_DIR = ROOT / "crates/product-runtime-ffi/src"
HOST_SRC_DIR = ROOT / "crates/product-host/src"
UI_RULES_RS = ROOT / "crates/sakamoto-ui/src/rules.rs"
UI_IPC_RS = ROOT / "crates/sakamoto-ui/src/ipc.rs"
CORE_RULE_CONFIG_RS = ROOT / "crates/product-core/src/rule_config.rs"
CORE_RULE_IMPORT_RS = ROOT / "crates/product-core/src/rule_import.rs"

_RUST_INT_SUFFIX = r"(?:_?(?:usize|u8|u16|u32|u64|u128|isize|i8|i16|i32|i64|i128))?"
_RUST_INT_LITERAL = rf"(?:0[xX][0-9a-fA-F_]+|0[bB][01_]+|0[oO][0-7_]+|[0-9][0-9_]*){_RUST_INT_SUFFIX}"

_CAPACITY_CONST_NAMES_RE = re.compile(
    r"^(?:RULE_CONFIG_SCHEMA"
    r"|RULE_CONFIG_MAX_(?:RULES|IDENTITIES|GROUPS|EDGES|BINDINGS|DEPTH|EXPANSION)"
    r"|MAX_(?:RULES|GROUPS|EDGES|BINDINGS|CONFIG_RULES|LISTS|DOMAIN_ENTRIES|IDENTITIES|DEPTH|EXPANSION"
    r"|RULE_IMPORT_BYTES|RULE_IMPORT_REPLY_BYTES)"
    r"|DOMAIN_MAX_(?:LISTS|ENTRIES)|DOMAIN_NAME_BYTES|DOMAIN_NAME_MAX_LEN"
    r"|DNS_MAX_(?:ENDPOINTS|ROUTES|EXCEPTIONS)"
    r"|RULE_EXPRESSION_MAX_BYTES|RULE_METADATA_NAME_BYTES|RULE_METADATA_SOURCE_BYTES)$"
)

ALLOWED_CAPACITY_USE_ALIASES: dict[str, str] = {
    "MAX_RULES": "RULE_CONFIG_MAX_RULES",
    "MAX_GROUPS": "RULE_CONFIG_MAX_GROUPS",
    "MAX_EDGES": "RULE_CONFIG_MAX_EDGES",
    "MAX_BINDINGS": "RULE_CONFIG_MAX_BINDINGS",
    "MAX_LISTS": "DOMAIN_MAX_LISTS",
    "MAX_DOMAIN_ENTRIES": "DOMAIN_MAX_ENTRIES",
}

CANONICAL_IPC_EXTRA_CAPACITIES: dict[str, int] = {
    "DOMAIN_NAME_MAX_LEN": 253,
    "RULE_EXPRESSION_MAX_BYTES": 64,
    "RULE_METADATA_NAME_BYTES": 64,
    "RULE_METADATA_SOURCE_BYTES": 128,
    "MAX_RULE_IMPORT_BYTES": 1024 * 1024,
    "MAX_RULE_IMPORT_REPLY_BYTES": 1024 * 1024,
}

ALLOWED_IPC_OWNER_CAPACITIES: frozenset[str] = frozenset({
    "RULE_CONFIG_SCHEMA",
    "RULE_CONFIG_MAX_RULES",
    "RULE_CONFIG_MAX_IDENTITIES",
    "RULE_CONFIG_MAX_GROUPS",
    "RULE_CONFIG_MAX_EDGES",
    "RULE_CONFIG_MAX_BINDINGS",
    "RULE_CONFIG_MAX_DEPTH",
    "RULE_CONFIG_MAX_EXPANSION",
    "DOMAIN_MAX_LISTS",
    "DOMAIN_MAX_ENTRIES",
    "DOMAIN_NAME_BYTES",
    "DOMAIN_NAME_MAX_LEN",
    "DNS_MAX_ENDPOINTS",
    "DNS_MAX_ROUTES",
    "DNS_MAX_EXCEPTIONS",
    "RULE_EXPRESSION_MAX_BYTES",
    "RULE_METADATA_NAME_BYTES",
    "RULE_METADATA_SOURCE_BYTES",
    "MAX_RULE_IMPORT_BYTES",
    "MAX_RULE_IMPORT_REPLY_BYTES",
})

ALLOWED_NATIVE_OWNER_CAPACITIES: frozenset[str] = frozenset({
    "RULE_CONFIG_SCHEMA",
    "RULE_CONFIG_MAX_RULES",
    "RULE_CONFIG_MAX_GROUPS",
    "RULE_CONFIG_MAX_EDGES",
    "RULE_CONFIG_MAX_BINDINGS",
    "DNS_MAX_ENDPOINTS",
    "DNS_MAX_ROUTES",
    "DNS_MAX_EXCEPTIONS",
    "DOMAIN_MAX_LISTS",
    "DOMAIN_MAX_ENTRIES",
    "DOMAIN_NAME_BYTES",
    "RULE_EXPRESSION_MAX_BYTES",
    "RULE_METADATA_NAME_BYTES",
    "RULE_METADATA_SOURCE_BYTES",
    "MAX_CONFIG_RULES",
})

_RUST_INT_LIT_FULL_RE = re.compile(rf"^{_RUST_INT_LITERAL}$")
_RUST_MUL_LIT_FULL_RE = re.compile(rf"^({_RUST_INT_LITERAL})\s*\*\s*({_RUST_INT_LITERAL})$")
_RAW_IDENT_RE = re.compile(r"\br#(?=[A-Za-z_])")
_TOKEN_RE = re.compile(
    r"r#[A-Za-z_][A-Za-z0-9_]*"
    r"|[A-Za-z_][A-Za-z0-9_]*"
    r"|[0-9][0-9A-Za-z_]*"
    r"|::|->|=>"
    r"|[^\s]"
)


def is_protected_capacity_name(name: str) -> bool:
    return bool(_CAPACITY_CONST_NAMES_RE.fullmatch(name))


def strip_rust_comments_and_strings(text: str) -> str:
    """Replace Rust comments (// and nested /* ... */) and string literals with spaces, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if (ch == "r" or (ch == "b" and nxt == "r")) and i + 1 < n:
            j = i + (2 if ch == "b" else 1)
            hashes = 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                out.append(" " * (j - i + 1))
                i = j + 1
                closing = '"' + "#" * hashes
                while i < n:
                    if text.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        if ch == '"' or (ch == "b" and nxt == '"'):
            start = i + (2 if ch == "b" else 1)
            out.append(" " * (start - i))
            i = start
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    out.append(" " + ("\n" if text[i + 1] == "\n" else " "))
                    i += 2
                elif text[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                else:
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
            continue
        if ch == "'" and i + 2 < n:
            if text[i + 1] == "\\" and i + 3 < n:
                end = text.find("'", i + 2)
                if end != -1 and end - i <= 8 and "\n" not in text[i:end]:
                    out.append(" " * (end - i + 1))
                    i = end + 1
                    continue
            elif text[i + 2] == "'" and text[i + 1] != "\n":
                out.append("   ")
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def normalize_rust_source(text: str) -> str:
    """Strip comments/strings and normalize Rust raw identifiers (`r#IDENT` -> `IDENT`)."""
    return _RAW_IDENT_RE.sub("", strip_rust_comments_and_strings(text))


@dataclass(frozen=True)
class _RustToken:
    kind: str  # "IDENT", "NUM", "PUNCT"
    val: str
    depth: int
    lineno: int


@dataclass(frozen=True)
class _ConstDecl:
    vis: str
    name: str
    ty: str
    rhs: str
    depth: int
    lineno: int
    has_cfg: bool
    kind: str = "const"
    parse_error: str = ""


@dataclass(frozen=True)
class _UseAlias:
    src: str
    dst: str
    lineno: int
    depth: int
    vis: str
    has_cfg: bool
    src_path: str = ""


@lru_cache(maxsize=256)
def _tokenize_rust(text: str) -> tuple[_RustToken, ...]:
    """Lex comment/string-stripped Rust into normalized tokens with exact brace depth and line numbers."""
    clean = strip_rust_comments_and_strings(text)
    tokens: list[_RustToken] = []
    depth = 0
    lineno = 1
    pos = 0
    for m in _TOKEN_RE.finditer(clean):
        lineno += clean.count("\n", pos, m.start())
        pos = m.start()
        raw = m.group(0)
        if raw.startswith("r#"):
            tokens.append(_RustToken("IDENT", raw[2:], depth, lineno))
        elif raw[0].isalpha() or raw[0] == "_":
            tokens.append(_RustToken("IDENT", raw, depth, lineno))
        elif raw[0].isdigit():
            tokens.append(_RustToken("NUM", raw, depth, lineno))
        elif raw == "{":
            tokens.append(_RustToken("PUNCT", "{", depth, lineno))
            depth += 1
        elif raw == "}":
            depth = max(0, depth - 1)
            tokens.append(_RustToken("PUNCT", "}", depth, lineno))
        else:
            tokens.append(_RustToken("PUNCT", raw, depth, lineno))
    return tuple(tokens)


def _join_tokens(tokens: list[_RustToken]) -> str:
    parts: list[str] = []
    for tok in tokens:
        if parts and tok.val not in {"::", ",", ";", ")", "]", ":"} and parts[-1] not in {"::", "(", "["}:
            parts.append(" ")
        parts.append(tok.val)
    return "".join(parts).strip()


def _leading_vis_and_cfg(tokens: list[_RustToken], kw_idx: int) -> tuple[str, bool]:
    """Scan backward from a `const`/`static` keyword for visibility and any `#[cfg...]` item attributes."""
    vis = ""
    has_cfg = False
    j = kw_idx - 1
    # Check optional `pub` or `pub(...)` immediately preceding `const` (or `unsafe`/`mut` for static).
    if j >= 0 and tokens[j].kind == "IDENT" and tokens[j].val == "mut":
        j -= 1
    if j >= 0 and tokens[j].kind == "PUNCT" and tokens[j].val == ")":
        paren = 1
        k = j - 1
        while k >= 0 and paren > 0:
            if tokens[k].val == ")":
                paren += 1
            elif tokens[k].val == "(":
                paren -= 1
            k -= 1
        if k >= 0 and tokens[k].kind == "IDENT" and tokens[k].val == "pub":
            vis = _join_tokens(tokens[k : j + 1])
            j = k - 1
    elif j >= 0 and tokens[j].kind == "IDENT" and tokens[j].val == "pub":
        vis = "pub"
        j -= 1
    # Scan any consecutive outer attributes `#[...]` immediately preceding this item.
    while j >= 0 and tokens[j].kind == "PUNCT" and tokens[j].val == "]":
        bracket = 1
        k = j - 1
        while k >= 0 and bracket > 0:
            if tokens[k].val == "]":
                bracket += 1
            elif tokens[k].val == "[":
                bracket -= 1
            k -= 1
        if k >= 0 and tokens[k].kind == "PUNCT" and tokens[k].val == "#":
            # Check attribute head inside `#[...]`
            if k + 2 < j and tokens[k + 2].kind == "IDENT" and tokens[k + 2].val in {"cfg", "cfg_attr"}:
                has_cfg = True
            j = k - 1
        else:
            break
    return vis, has_cfg


def _scan_until_delim(
    tokens: tuple[_RustToken, ...] | list[_RustToken],
    start: int,
    stop_values: frozenset[str],
    *,
    track_angles: bool = False,
) -> int:
    """Scan forward from `start` until a top-level token in `stop_values`, tracking brackets (and optionally `<...>`)."""
    b_depth = p_depth = s_depth = a_depth = 0
    n = len(tokens)
    j = start
    while j < n:
        v = tokens[j].val
        if v == "{":
            b_depth += 1
        elif v == "}":
            if b_depth == 0:
                return -1
            b_depth -= 1
        elif v == "(":
            p_depth += 1
        elif v == ")":
            if p_depth == 0:
                return -1
            p_depth -= 1
        elif v == "[":
            s_depth += 1
        elif v == "]":
            if s_depth == 0:
                return -1
            s_depth -= 1
        elif track_angles and b_depth == 0 and p_depth == 0 and s_depth == 0 and v == "<":
            a_depth += 1
        elif track_angles and b_depth == 0 and p_depth == 0 and s_depth == 0 and v == ">":
            if a_depth > 0:
                a_depth -= 1
        elif b_depth == 0 and p_depth == 0 and s_depth == 0 and (not track_angles or a_depth == 0):
            if v in stop_values:
                return j
        j += 1
    return -1


def _iter_const_decls_from_tokens(tokens: tuple[_RustToken, ...] | list[_RustToken]) -> list[_ConstDecl]:
    """Extract every `const` and `static` value declaration at every nesting depth, failing closed on protected candidates."""
    decls: list[_ConstDecl] = []
    n = len(tokens)
    for i, tok in enumerate(tokens):
        if tok.kind != "IDENT" or tok.val not in {"const", "static"}:
            continue
        name_idx = i + 1
        if name_idx >= n:
            continue
        if tok.val == "static" and tokens[name_idx].kind == "IDENT" and tokens[name_idx].val == "mut":
            name_idx += 1
        if name_idx >= n or tokens[name_idx].kind != "IDENT":
            continue
        name = tokens[name_idx].val
        if name in {"fn", "unsafe", "extern", "async", "impl", "trait"}:
            continue
        vis, has_cfg = _leading_vis_and_cfg(tokens, i)
        if name_idx + 1 >= n:
            if is_protected_capacity_name(name):
                decls.append(
                    _ConstDecl(
                        vis, name, "", "", tok.depth, tok.lineno, has_cfg, kind=tok.val,
                        parse_error="incomplete protected declaration at EOF",
                    )
                )
            continue
        if tokens[name_idx + 1].val != ":":
            continue
        if name_idx + 2 >= n:
            if is_protected_capacity_name(name):
                decls.append(
                    _ConstDecl(
                        vis, name, "", "", tok.depth, tok.lineno, has_cfg, kind=tok.val,
                        parse_error="incomplete protected declaration missing type/value",
                    )
                )
            continue
        eq_idx = _scan_until_delim(tokens, name_idx + 2, frozenset({"=", ";", ","}), track_angles=True)
        if eq_idx < 0 or tokens[eq_idx].val != "=":
            if is_protected_capacity_name(name):
                end_snip = eq_idx if eq_idx >= 0 else min(n, name_idx + 10)
                decls.append(
                    _ConstDecl(
                        vis, name, _join_tokens(list(tokens[name_idx + 2 : end_snip])), "",
                        tok.depth, tok.lineno, has_cfg, kind=tok.val,
                        parse_error="unparseable protected declaration type",
                    )
                )
            continue
        semi_idx = _scan_until_delim(tokens, eq_idx + 1, frozenset({";"}), track_angles=False)
        if semi_idx < 0:
            if is_protected_capacity_name(name):
                decls.append(
                    _ConstDecl(
                        vis, name, _join_tokens(list(tokens[name_idx + 2 : eq_idx])), "",
                        tok.depth, tok.lineno, has_cfg, kind=tok.val,
                        parse_error="unterminated protected declaration value",
                    )
                )
            continue
        ty = _join_tokens(list(tokens[name_idx + 2 : eq_idx]))
        rhs = _join_tokens(list(tokens[eq_idx + 1 : semi_idx]))
        decls.append(_ConstDecl(vis, name, ty, rhs, tok.depth, tok.lineno, has_cfg, kind=tok.val))
    return decls


def _iter_const_decls(text: str):
    """Compatibility generator yielding (vis, name, ty, rhs, brace_depth, lineno) for every const decl."""
    for d in _iter_const_decls_from_tokens(_tokenize_rust(text)):
        yield (d.vis, d.name, d.ty, d.rhs, d.depth, d.lineno)


def _split_top_level_commas(tokens: list[_RustToken]) -> list[list[_RustToken]]:
    """Split a token slice on top-level commas (outside `{}`/`()`/`[]`)."""
    groups: list[list[_RustToken]] = []
    cur: list[_RustToken] = []
    b = p = s = 0
    for tok in tokens:
        if tok.val == "{":
            b += 1
        elif tok.val == "}":
            b = max(0, b - 1)
        elif tok.val == "(":
            p += 1
        elif tok.val == ")":
            p = max(0, p - 1)
        elif tok.val == "[":
            s += 1
        elif tok.val == "]":
            s = max(0, s - 1)
        elif tok.val == "," and b == 0 and p == 0 and s == 0:
            if cur:
                groups.append(cur)
                cur = []
            continue
        cur.append(tok)
    if cur:
        groups.append(cur)
    return groups


def _collect_use_tree_aliases(
    stmt: list[_RustToken],
    prefix: tuple[str, ...],
    use_depth: int,
    vis: str,
    has_cfg: bool,
    out: list[_UseAlias],
) -> None:
    """Recursively expand Rust `use` trees (including grouped `{...}`) preserving full source path."""
    for item in _split_top_level_commas(stmt):
        if not item:
            continue
        brace_idx = next((idx for idx, t in enumerate(item) if t.val == "{"), -1)
        if brace_idx >= 0:
            # Find matching closing brace for item[brace_idx].
            b_depth = 1
            k = brace_idx + 1
            while k < len(item) and b_depth > 0:
                if item[k].val == "{":
                    b_depth += 1
                elif item[k].val == "}":
                    b_depth -= 1
                k += 1
            if b_depth == 0:
                sub_prefix = prefix + tuple(t.val for t in item[:brace_idx] if t.kind == "IDENT")
                _collect_use_tree_aliases(item[brace_idx + 1 : k - 1], sub_prefix, use_depth, vis, has_cfg, out)
            continue
        as_idx = next((idx for idx, t in enumerate(item) if t.kind == "IDENT" and t.val == "as"), -1)
        if as_idx >= 1 and as_idx + 1 < len(item):
            lhs = item[:as_idx]
            dst = item[as_idx + 1]
            src_tok = lhs[-1]
            if src_tok.kind == "IDENT" and dst.kind == "IDENT":
                full_parts = list(prefix) + [t.val for t in lhs if t.kind == "IDENT"]
                src_path = "::".join(full_parts)
                out.append(_UseAlias(src_tok.val, dst.val, item[as_idx].lineno, use_depth, vis, has_cfg, src_path=src_path))


def _iter_use_aliases_from_tokens(tokens: tuple[_RustToken, ...] | list[_RustToken]) -> list[_UseAlias]:
    """Extract every `use ... as ...;` alias with brace depth, visibility, cfg-attribute, and full source path."""
    aliases: list[_UseAlias] = []
    n = len(tokens)
    i = 0
    while i < n:
        if tokens[i].kind != "IDENT" or tokens[i].val != "use":
            i += 1
            continue
        vis, has_cfg = _leading_vis_and_cfg(tokens, i)
        use_depth = tokens[i].depth
        semi = _scan_until_delim(tokens, i + 1, frozenset({";"}), track_angles=False)
        if semi < 0:
            i += 1
            continue
        _collect_use_tree_aliases(list(tokens[i + 1 : semi]), (), use_depth, vis, has_cfg, aliases)
        i = semi + 1
    return aliases


def _parse_rust_int_token(token: str) -> int:
    cleaned = re.sub(rf"{_RUST_INT_SUFFIX}$", "", token.strip()).replace("_", "")
    return int(cleaned, 0)


def _parse_rust_int_expr(rhs: str, *, allow_mul: bool = False) -> int | None:
    expr = rhs.strip()
    if _RUST_INT_LIT_FULL_RE.fullmatch(expr):
        return _parse_rust_int_token(expr)
    if allow_mul:
        m = _RUST_MUL_LIT_FULL_RE.fullmatch(expr)
        if m:
            return _parse_rust_int_token(m.group(1)) * _parse_rust_int_token(m.group(2))
    return None


FORBIDDEN_UI_RULES_PATTERNS = (
    "pub struct RuleDocument",
    "pub struct RuleEntry",
    "pub struct DomainList",
    "pub struct DirectRuleFields",
    "pub fn describe_vpp_result(",
    "fn validate_cidr_token(",
)
FORBIDDEN_UI_IPC_PATTERNS = (
    "pub struct DnsUpstreamState",
    "fn check_vpp_reply_status(",
    "fn parse_dns_state(",
    "if result == 2",
)
FORBIDDEN_CORE_PATTERNS = (
    "struct Document",
    "struct Rule {",
    "enum ListSyntax",
)


def iter_rust_sources(directory: Path) -> list[Path]:
    if directory.is_symlink() or not directory.is_dir():
        raise ValueError(f"missing or invalid Rust source directory: {directory}")
    files = sorted(directory.rglob("*.rs"))
    if not files:
        raise ValueError(f"no Rust source files found under: {directory}")
    return files


def check_owner_no_nested_or_shadowed_capacities(
    path: Path,
    text: str,
    *,
    allowed_names: frozenset[str] | None = None,
) -> list[str]:
    """Fail-closed owner check: every protected capacity decl must be top-level, pub, un-cfged, unique, and allowed."""
    if allowed_names is None:
        if path.name == "rules.rs":
            allowed_names = ALLOWED_NATIVE_OWNER_CAPACITIES
        else:
            allowed_names = ALLOWED_IPC_OWNER_CAPACITIES
    tokens = _tokenize_rust(text)
    decls = _iter_const_decls_from_tokens(tokens)
    violations: list[str] = []
    seen_top: dict[str, int] = {}
    for d in decls:
        if not is_protected_capacity_name(d.name):
            continue
        if d.parse_error:
            violations.append(
                f"unparseable capacity decl {d.name} ({d.parse_error}) at line {d.lineno} in {path}"
            )
            continue
        if d.kind != "const":
            violations.append(
                f"non-const {d.kind} capacity decl {d.name} at line {d.lineno} in {path}"
            )
        if d.depth != 0:
            violations.append(
                f"nested capacity const {d.name} at line {d.lineno} (brace_depth={d.depth}) in {path}"
            )
            continue
        if d.name not in allowed_names:
            violations.append(
                f"disallowed owner capacity const {d.name} at line {d.lineno} in {path}"
            )
            continue
        if d.has_cfg:
            violations.append(
                f"cfg-gated capacity const {d.name} at line {d.lineno} in {path}"
            )
        if d.vis != "pub":
            violations.append(
                f"non-public capacity const {d.name} at line {d.lineno} in {path}"
            )
        if d.name in seen_top:
            violations.append(
                f"duplicate capacity const {d.name} at line {d.lineno} (prev line {seen_top[d.name]}) in {path}"
            )
        else:
            seen_top[d.name] = d.lineno
    return violations


def _leading_struct_attrs(
    tokens: tuple[_RustToken, ...] | list[_RustToken],
    struct_idx: int,
) -> tuple[bool, bool, list[str]]:
    """Return `(has_exact_repr_c, has_cfg, extra_repr_attrs)` from outer attributes on a top-level `struct` item."""
    j = struct_idx - 1
    if j >= 0 and tokens[j].val == ")":
        paren = 1
        k = j - 1
        while k >= 0 and paren > 0:
            if tokens[k].val == ")":
                paren += 1
            elif tokens[k].val == "(":
                paren -= 1
            k -= 1
        if k >= 0 and tokens[k].kind == "IDENT" and tokens[k].val == "pub":
            j = k - 1
    elif j >= 0 and tokens[j].kind == "IDENT" and tokens[j].val == "pub":
        j -= 1
    repr_attrs: list[str] = []
    has_cfg = False
    while j >= 0 and tokens[j].val == "]":
        bracket = 1
        k = j - 1
        while k >= 0 and bracket > 0:
            if tokens[k].val == "]":
                bracket += 1
            elif tokens[k].val == "[":
                bracket -= 1
            k -= 1
        if k >= 0 and tokens[k].val == "#":
            attr_toks = list(tokens[k + 2 : j])
            attr_str = _join_tokens(attr_toks).replace(" ", "")
            if attr_toks and attr_toks[0].kind == "IDENT":
                if attr_toks[0].val == "repr":
                    repr_attrs.append(attr_str)
                elif attr_toks[0].val in {"cfg", "cfg_attr"}:
                    has_cfg = True
            j = k - 1
        else:
            break
    repr_attrs.reverse()
    has_exact_repr_c = repr_attrs == ["repr(C)"]
    extra_repr = [a for a in repr_attrs if a != "repr(C)"]
    if repr_attrs.count("repr(C)") > 1:
        extra_repr.append("duplicate repr(C)")
    return has_exact_repr_c, has_cfg, extra_repr


def _peel_rust_array_type(type_tokens: list[_RustToken]) -> tuple[str, tuple[str, ...]] | None:
    """Parse Rust fixed-size array type `[T; N]` (including nested `[[T; M]; N]`) into `(elem_ty, dims)`."""
    if not type_tokens or type_tokens[0].val != "[" or type_tokens[-1].val != "]":
        return None
    inner = type_tokens[1:-1]
    semi_idx = _scan_until_delim(inner, 0, frozenset({";"}), track_angles=True)
    if semi_idx <= 0 or semi_idx + 1 >= len(inner):
        raise ValueError(f"malformed Rust array type: {_join_tokens(type_tokens)!r}")
    elem_toks = inner[:semi_idx]
    dim_toks = inner[semi_idx + 1 :]
    dim_str = _join_tokens(dim_toks)
    nested = _peel_rust_array_type(elem_toks)
    if nested is not None:
        inner_elem, inner_dims = nested
        return inner_elem, (dim_str, *inner_dims)
    return _join_tokens(elem_toks), (dim_str,)


def parse_rust_repr_c_struct_layouts(
    text: str,
) -> dict[str, list[tuple[str, str, tuple[str, ...]]]]:
    """Parse ALL fields (scalars and arrays) in exact declaration order for top-level `#[repr(C)]` structs.

    Fails closed on any `#[cfg]` / `#[cfg_attr]` on a protected struct or field, duplicate structs/fields,
    or malformed field declarations.
    """
    tokens = _tokenize_rust(text)
    layouts: dict[str, list[tuple[str, str, tuple[str, ...]]]] = {}
    protected_rust_structs = {r_st for _c_st, r_st in ABI_STRUCT_PAIRS}
    n = len(tokens)
    i = 0
    while i < n:
        tok = tokens[i]
        if tok.depth == 0 and tok.kind == "IDENT" and tok.val == "struct":
            if i + 2 < n and tokens[i + 1].kind == "IDENT":
                struct_name = tokens[i + 1].val
                has_repr_c, struct_has_cfg, extra_repr = _leading_struct_attrs(tokens, i)
                j = i + 2
                while j < n and tokens[j].val not in {"{", ";"}:
                    j += 1
                if j < n and tokens[j].val == "{":
                    b_depth = 1
                    k = j + 1
                    while k < n and b_depth > 0:
                        if tokens[k].val == "{":
                            b_depth += 1
                        elif tokens[k].val == "}":
                            b_depth -= 1
                        k += 1
                    if b_depth != 0:
                        raise ValueError(f"unterminated Rust struct {struct_name}")
                    if has_repr_c or extra_repr or struct_name in protected_rust_structs:
                        if extra_repr:
                            raise ValueError(
                                f"unsupported ABI layout modifier on Rust struct {struct_name}: {extra_repr}"
                            )
                        if not has_repr_c:
                            raise ValueError(f"protected ABI Rust struct {struct_name} missing #[repr(C)]")
                        if struct_has_cfg:
                            raise ValueError(f"cfg-gated ABI Rust struct {struct_name} is forbidden")
                        if struct_name in layouts:
                            raise ValueError(f"duplicate Rust repr(C) struct {struct_name}")
                        body_tokens = list(tokens[j + 1 : k - 1])
                        fields: list[tuple[str, str, tuple[str, ...]]] = []
                        seen_fields: set[str] = set()
                        for field_toks in _split_top_level_commas(body_tokens):
                            if not field_toks:
                                continue
                            f_idx = 0
                            while f_idx < len(field_toks) and field_toks[f_idx].val == "#":
                                if f_idx + 1 < len(field_toks) and field_toks[f_idx + 1].val == "[":
                                    attr_start = f_idx + 2
                                    br = 1
                                    f_idx += 2
                                    while f_idx < len(field_toks) and br > 0:
                                        if field_toks[f_idx].val == "[":
                                            br += 1
                                        elif field_toks[f_idx].val == "]":
                                            br -= 1
                                        f_idx += 1
                                    attr_inner = field_toks[attr_start : f_idx - 1]
                                    if attr_inner and attr_inner[0].kind == "IDENT":
                                        if attr_inner[0].val in {"cfg", "cfg_attr"}:
                                            raise ValueError(
                                                f"cfg-gated ABI field in Rust struct {struct_name}: #[{_join_tokens(attr_inner)}]"
                                            )
                                        if attr_inner[0].val == "repr":
                                            raise ValueError(
                                                f"unsupported ABI layout modifier on field in Rust struct {struct_name}: #[{_join_tokens(attr_inner)}]"
                                            )
                                else:
                                    break
                            if f_idx < len(field_toks) and field_toks[f_idx].val == "pub":
                                f_idx += 1
                                if f_idx < len(field_toks) and field_toks[f_idx].val == "(":
                                    pr = 1
                                    f_idx += 1
                                    while f_idx < len(field_toks) and pr > 0:
                                        if field_toks[f_idx].val == "(":
                                            pr += 1
                                        elif field_toks[f_idx].val == ")":
                                            pr -= 1
                                        f_idx += 1
                            if f_idx + 2 >= len(field_toks) or field_toks[f_idx].kind != "IDENT" or field_toks[f_idx + 1].val != ":":
                                raise ValueError(
                                    f"unparseable field declaration in Rust repr(C) struct {struct_name}: {_join_tokens(field_toks)!r}"
                                )
                            field_name = field_toks[f_idx].val
                            if field_name in seen_fields:
                                raise ValueError(f"duplicate Rust struct field {struct_name}.{field_name}")
                            seen_fields.add(field_name)
                            ty_toks = field_toks[f_idx + 2 :]
                            parsed_arr = _peel_rust_array_type(ty_toks)
                            if parsed_arr is not None:
                                fields.append((field_name, parsed_arr[0], parsed_arr[1]))
                            else:
                                fields.append((field_name, _join_tokens(ty_toks), ()))
                        layouts[struct_name] = fields
                    i = k
                    continue
        i += 1
    return layouts


def parse_rust_repr_c_struct_arrays(
    text: str,
) -> dict[tuple[str, str], tuple[str, tuple[str, ...]]]:
    """Parse all array fields of top-level `#[repr(C)]` structs into `(struct, field) -> (elem_ty, dims)`."""
    layouts = parse_rust_repr_c_struct_layouts(text)
    arrays: dict[tuple[str, str], tuple[str, tuple[str, ...]]] = {}
    for struct_name, fields in layouts.items():
        for field_name, elem_ty, dims in fields:
            if dims:
                arrays[(struct_name, field_name)] = (elem_ty, dims)
    return arrays


def _compute_repr_c_layout(
    struct_defs: dict[str, list[tuple[str, str, tuple[int, ...]]]],
    type_sizes: dict[str, tuple[int, int]],
    struct_order: list[str],
) -> dict[str, tuple[int, int, list[tuple[str, str, tuple[int, ...], int]]]]:
    """Compute exact C / Rust `#[repr(C)]` `(size, align, [(field, canon_ty, dims, offset)])`."""
    sizes = dict(type_sizes)
    results: dict[str, tuple[int, int, list[tuple[str, str, tuple[int, ...], int]]]] = {}
    for s_name in struct_order:
        if s_name not in struct_defs:
            continue
        offset = 0
        max_align = 1
        placed: list[tuple[str, str, tuple[int, ...], int]] = []
        for f_name, f_ty, dims in struct_defs[s_name]:
            if f_ty not in sizes:
                raise ValueError(f"unknown ABI field type {f_ty!r} on {s_name}.{f_name}")
            elem_size, elem_align = sizes[f_ty]
            if elem_align > max_align:
                max_align = elem_align
            rem = offset % elem_align
            if rem:
                offset += elem_align - rem
            placed.append((f_name, f_ty, dims, offset))
            count = 1
            for d in dims:
                count *= d
            offset += elem_size * count
        rem = offset % max_align
        total_size = offset + (max_align - rem if rem else 0)
        sizes[s_name] = (total_size, max_align)
        results[s_name] = (total_size, max_align, placed)
    return results


def check_abi_struct_layouts(
    c_layouts: dict[str, list[tuple[str, str, tuple[int, ...]]]],
    rust_layouts: dict[str, list[tuple[str, str, tuple[str, ...]]]],
    native_lookup: dict[str, int],
) -> list[str]:
    """Reconcile ordered fields, canonical types, byte offsets, alignment, and total size across all 15 C<->Rust ABI structs."""
    violations: list[str] = []
    c_to_canon = {
        "uint8_t": "u8", "uint16_t": "u16", "uint32_t": "u32", "uint64_t": "u64",
        "int32_t": "i32", "int64_t": "i64", "size_t": "usize", "bool": "bool",
        **{c_st: r_st for c_st, r_st in ABI_STRUCT_PAIRS},
    }
    r_to_canon = {
        "u8": "u8", "u16": "u16", "u32": "u32", "u64": "u64",
        "i32": "i32", "i64": "i64", "usize": "usize", "bool": "bool",
        **{r_st: r_st for _c_st, r_st in ABI_STRUCT_PAIRS},
    }
    prim_sizes = {
        "u8": (1, 1), "u16": (2, 2), "u32": (4, 4), "u64": (8, 8),
        "i32": (4, 4), "i64": (8, 8), "usize": (8, 8), "bool": (1, 1),
    }
    c_norm_defs: dict[str, list[tuple[str, str, tuple[int, ...]]]] = {}
    r_norm_defs: dict[str, list[tuple[str, str, tuple[int, ...]]]] = {}
    struct_order = [r_st for _c_st, r_st in ABI_STRUCT_PAIRS]

    for c_st, r_st in ABI_STRUCT_PAIRS:
        if c_st not in c_layouts:
            violations.append(f"missing C ABI struct {c_st}")
            continue
        if r_st not in rust_layouts:
            violations.append(f"missing Rust repr(C) ABI struct {r_st}")
            continue
        c_fields_norm: list[tuple[str, str, tuple[int, ...]]] = []
        for f_name, f_ty, dims in c_layouts[c_st]:
            canon_ty = c_to_canon.get(f_ty)
            if canon_ty is None:
                violations.append(f"unsupported C ABI type {f_ty!r} in {c_st}.{f_name}")
                break
            canon_name = _ABI_C_FIELD_ALIASES.get((c_st, f_name), f_name)
            c_fields_norm.append((canon_name, canon_ty, dims))
        else:
            c_norm_defs[r_st] = c_fields_norm

        r_fields_norm: list[tuple[str, str, tuple[int, ...]]] = []
        for f_name, f_ty, raw_dims in rust_layouts[r_st]:
            canon_ty = r_to_canon.get(f_ty)
            if canon_ty is None:
                violations.append(f"unsupported or alias Rust ABI type {f_ty!r} in {r_st}.{f_name}")
                break
            resolved_dims: list[int] = []
            dim_bad = False
            for dim_expr in raw_dims:
                val = native_lookup.get(dim_expr)
                if val is None:
                    val = _parse_rust_int_expr(dim_expr)
                if val is None:
                    violations.append(f"unresolvable Rust ABI array dim {dim_expr!r} in {r_st}.{f_name}")
                    dim_bad = True
                    break
                resolved_dims.append(val)
            if dim_bad:
                break
            r_fields_norm.append((f_name, canon_ty, tuple(resolved_dims)))
        else:
            r_norm_defs[r_st] = r_fields_norm

    if violations:
        return violations

    try:
        c_computed = _compute_repr_c_layout(c_norm_defs, prim_sizes, struct_order)
        r_computed = _compute_repr_c_layout(r_norm_defs, prim_sizes, struct_order)
    except ValueError as exc:
        violations.append(f"ABI layout calculation failed: {exc}")
        return violations

    for c_st, r_st in ABI_STRUCT_PAIRS:
        if r_st not in c_computed or r_st not in r_computed:
            continue
        c_size, c_align, c_placed = c_computed[r_st]
        r_size, r_align, r_placed = r_computed[r_st]
        if (c_size, c_align) != (r_size, r_align):
            violations.append(
                f"ABI size/align mismatch for {c_st} vs {r_st}: C=({c_size}, align={c_align}) vs Rust=({r_size}, align={r_align})"
            )
        if len(c_placed) != len(r_placed):
            violations.append(
                f"ABI field count mismatch for {c_st} vs {r_st}: C={len(c_placed)} vs Rust={len(r_placed)}"
            )
            continue
        for idx, (cf, rf) in enumerate(zip(c_placed, r_placed)):
            if cf != rf:
                violations.append(
                    f"ABI layout mismatch at field #{idx} of {c_st} vs {r_st}: "
                    f"C=(name={cf[0]}, ty={cf[1]}, dims={cf[2]}, offset={cf[3]}) vs "
                    f"Rust=(name={rf[0]}, ty={rf[1]}, dims={rf[2]}, offset={rf[3]})"
                )
    return violations


def check_native_sys_rules_parity(
    native_rules_text: str,
    c_rule_macros: dict[str, int],
    c_domain_macros: dict[str, int],
    ipc_consts: dict[str, int],
    c_array_widths: dict[tuple[str, str], int] | dict[tuple[str, str], tuple[str, tuple[int, ...]]] | None = None,
    c_struct_layouts: dict[str, list[tuple[str, str, tuple[int, ...]]]] | None = None,
) -> list[str]:
    """Verify product-native-sys/src/rules.rs layout constants, C & Rust struct array fields, and MAX_CONFIG_RULES alias."""
    violations: list[str] = []
    c_expected = {
        "RULE_CONFIG_SCHEMA": c_rule_macros["SAKAMOTO_RULE_CONFIG_SCHEMA"],
        "RULE_CONFIG_MAX_RULES": c_rule_macros["SAKAMOTO_RULE_CONFIG_MAX_RULES"],
        "RULE_CONFIG_MAX_GROUPS": c_rule_macros["SAKAMOTO_RULE_CONFIG_MAX_GROUPS"],
        "RULE_CONFIG_MAX_EDGES": c_rule_macros["SAKAMOTO_RULE_CONFIG_MAX_EDGES"],
        "RULE_CONFIG_MAX_BINDINGS": c_rule_macros["SAKAMOTO_RULE_CONFIG_MAX_BINDINGS"],
        "DNS_MAX_ENDPOINTS": c_rule_macros["SAKAMOTO_DNS_MAX_ENDPOINTS"],
        "DNS_MAX_ROUTES": c_rule_macros["SAKAMOTO_DNS_MAX_ROUTES"],
        "DNS_MAX_EXCEPTIONS": c_rule_macros["SAKAMOTO_DNS_MAX_EXCEPTIONS"],
        "DOMAIN_MAX_LISTS": c_domain_macros["SAKAMOTO_DOMAIN_MAX_LISTS"],
        "DOMAIN_MAX_ENTRIES": c_domain_macros["SAKAMOTO_DOMAIN_MAX_ENTRIES"],
        "DOMAIN_NAME_BYTES": c_domain_macros["SAKAMOTO_DOMAIN_NAME_BYTES"],
    }
    ipc_expected = {
        "RULE_EXPRESSION_MAX_BYTES": ipc_consts["RULE_EXPRESSION_MAX_BYTES"],
        "RULE_METADATA_NAME_BYTES": ipc_consts["RULE_METADATA_NAME_BYTES"],
        "RULE_METADATA_SOURCE_BYTES": ipc_consts["RULE_METADATA_SOURCE_BYTES"],
    }
    expected_all = {**c_expected, **ipc_expected}
    if c_array_widths is not None:
        is_rich = any(isinstance(v, tuple) for v in c_array_widths.values())
        expected_c_keys = {(c_st, fld) for (c_st, _r_st, fld) in ABI_STRUCT_ARRAY_FIELDS}
        for (c_st, _r_st, fld), (c_ty, _r_ty, _r_dim, width_spec) in ABI_STRUCT_ARRAY_FIELDS.items():
            key = (c_st, fld)
            if not is_rich and key not in C_RULE_CONFIG_ALL_ARRAY_FIELDS:
                continue
            exp_width = width_spec if isinstance(width_spec, int) else expected_all[width_spec]
            if key not in c_array_widths:
                violations.append(f"missing C struct array field {c_st}.{fld} (expected width {exp_width})")
                continue
            raw_val = c_array_widths[key]
            if isinstance(raw_val, tuple):
                actual_c_ty, actual_dims = raw_val
                if actual_c_ty != c_ty:
                    violations.append(
                        f"C struct field {c_st}.{fld} element type {actual_c_ty!r} != expected {c_ty!r}"
                    )
                if actual_dims != (exp_width,):
                    violations.append(
                        f"C struct field {c_st}.{fld} dims {actual_dims} != expected {(exp_width,)}"
                    )
            else:
                if raw_val != exp_width:
                    violations.append(
                        f"C struct field {c_st}.{fld}[{raw_val}] does not match expected {exp_width}"
                    )
        if is_rich:
            for extra_key in sorted(set(c_array_widths) - expected_c_keys):
                violations.append(f"unmapped C struct array field {extra_key[0]}.{extra_key[1]}")
    violations.extend(
        check_owner_no_nested_or_shadowed_capacities(
            NATIVE_SYS_RULES_RS,
            native_rules_text,
            allowed_names=ALLOWED_NATIVE_OWNER_CAPACITIES,
        )
    )
    try:
        native_consts = parse_rust_consts(
            native_rules_text,
            required_names=set(expected_all),
        )
    except ValueError as exc:
        violations.append(f"invalid native-sys rules constants: {exc}")
        return violations
    for name, expected in expected_all.items():
        if native_consts[name] != expected:
            violations.append(
                f"native-sys {name}={native_consts[name]} does not match expected {expected}"
            )
    alias_decls = [
        d for d in _iter_const_decls_from_tokens(_tokenize_rust(native_rules_text))
        if d.depth == 0 and d.name == "MAX_CONFIG_RULES"
    ]
    if len(alias_decls) != 1:
        violations.append(
            f"expected exactly one top-level MAX_CONFIG_RULES definition in native-sys rules.rs, found {len(alias_decls)}"
        )
    else:
        d = alias_decls[0]
        if d.kind != "const" or d.parse_error or d.vis != "pub" or d.ty != "usize" or d.rhs != "RULE_CONFIG_MAX_RULES" or d.has_cfg:
            violations.append(
                f"MAX_CONFIG_RULES in native-sys rules.rs must be `pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES;`, "
                f"got kind={d.kind!r} vis={d.vis!r} ty={d.ty!r} rhs={d.rhs!r} has_cfg={d.has_cfg}"
            )
    # Reconcile every actual Rust `#[repr(C)]` struct layout (ordered fields, types, offsets, alignment, size)
    # and all 25 ABI struct array fields (element type, dimensionality, canonical bound constant & value).
    try:
        rust_layouts = parse_rust_repr_c_struct_layouts(native_rules_text)
        rust_arrays = {
            (st, fld): (ty, dims)
            for st, fields in rust_layouts.items()
            for fld, ty, dims in fields
            if dims
        }
    except ValueError as exc:
        violations.append(f"invalid Rust repr(C) struct layout declaration in native-sys rules.rs: {exc}")
        return violations
    expected_rust_keys = {(r_st, fld) for (_c_st, r_st, fld) in ABI_STRUCT_ARRAY_FIELDS}
    native_lookup = {**native_consts, "MAX_CONFIG_RULES": native_consts["RULE_CONFIG_MAX_RULES"]}
    effective_c_layouts = c_struct_layouts
    if effective_c_layouts is None and C_DOMAINS_HEADER.is_file() and C_RULE_CONFIG_HEADER.is_file():
        all_c_macros = {**c_domain_macros, **c_rule_macros}
        try:
            effective_c_layouts = {
                **parse_c_struct_layouts(read_regular_text(C_DOMAINS_HEADER), all_c_macros),
                **parse_c_struct_layouts(read_regular_text(C_RULE_CONFIG_HEADER), all_c_macros),
            }
        except ValueError as exc:
            violations.append(f"invalid C ABI struct layout: {exc}")
            effective_c_layouts = None
    if effective_c_layouts is not None:
        violations.extend(check_abi_struct_layouts(effective_c_layouts, rust_layouts, native_lookup))
    for (c_st, r_st, fld), (_c_ty, r_ty, exp_r_dim, width_spec) in ABI_STRUCT_ARRAY_FIELDS.items():
        r_key = (r_st, fld)
        exp_width = width_spec if isinstance(width_spec, int) else expected_all[width_spec]
        if r_key not in rust_arrays:
            violations.append(f"missing Rust repr(C) struct array field {r_st}.{fld} (mirror of {c_st}.{fld})")
            continue
        actual_r_ty, actual_r_dims = rust_arrays[r_key]
        if actual_r_ty != r_ty:
            violations.append(
                f"Rust repr(C) field {r_st}.{fld} element type {actual_r_ty!r} != expected {r_ty!r}"
            )
        if len(actual_r_dims) != 1:
            violations.append(
                f"Rust repr(C) field {r_st}.{fld} has unexpected array dimensionality {actual_r_dims}"
            )
            continue
        dim_expr = actual_r_dims[0]
        if dim_expr != exp_r_dim:
            violations.append(
                f"Rust repr(C) field {r_st}.{fld} dimension [{actual_r_ty}; {dim_expr}] "
                f"must use canonical bound {exp_r_dim!r} (mirror of {c_st}.{fld}[{exp_width}])"
            )
            continue
        resolved = native_lookup.get(dim_expr)
        if resolved is None:
            resolved = _parse_rust_int_expr(dim_expr)
        if resolved != exp_width:
            violations.append(
                f"Rust repr(C) field {r_st}.{fld} resolved width {resolved} != expected {exp_width}"
            )
    for extra_r_key in sorted(set(rust_arrays) - expected_rust_keys):
        violations.append(f"unmapped Rust repr(C) struct array field {extra_r_key[0]}.{extra_r_key[1]}")
    return violations


def iter_all_workspace_crate_src_dirs(crates_dir: Path = CRATES_DIR) -> list[Path]:
    if crates_dir.is_symlink() or not crates_dir.is_dir():
        raise ValueError(f"missing or invalid crates directory: {crates_dir}")
    dirs = sorted(
        p / "src"
        for p in crates_dir.iterdir()
        if not p.is_symlink() and p.is_dir() and (p / "src").is_dir() and not (p / "src").is_symlink()
    )
    if not dirs:
        raise ValueError(f"no crate src directories found under: {crates_dir}")
    return dirs


def _check_file_use_aliases(path: Path, tokens: tuple[_RustToken, ...] | list[_RustToken]) -> list[str]:
    """Validate direct and indirect `use ... as <CAPACITY>` aliases across any identifier casing."""
    violations: list[str] = []
    aliases = _iter_use_aliases_from_tokens(tokens)
    alias_map: dict[str, set[str]] = {}
    for a in aliases:
        alias_map.setdefault(a.dst, set()).add(a.src)
    for a in aliases:
        if not is_protected_capacity_name(a.dst):
            continue
        expected_src = ALLOWED_CAPACITY_USE_ALIASES.get(a.dst, a.dst)
        if a.src in alias_map:
            visited: set[str] = set()
            frontier = [a.src]
            roots: set[str] = set()
            while frontier:
                cur = frontier.pop()
                if cur in visited:
                    continue
                visited.add(cur)
                if cur in alias_map:
                    frontier.extend(alias_map[cur])
                else:
                    roots.add(cur)
            violations.append(
                f"indirect capacity import alias `{a.src} as {a.dst}` (resolved={sorted(roots)}, "
                f"expected direct `{expected_src} as {a.dst}`) at line {a.lineno} in {path}"
            )
        elif a.src != expected_src:
            violations.append(
                f"wrong capacity import alias `{a.src} as {a.dst}` (expected `{expected_src} as {a.dst}`) at line {a.lineno} in {path}"
            )
    return violations


def check_ui_and_core_submodules(
    *,
    ui_dir: Path = UI_SRC_DIR,
    core_dir: Path = CORE_SRC_DIR,
    ffi_dir: Path = FFI_SRC_DIR,
    host_dir: Path = HOST_SRC_DIR,
    ipc_dir: Path = IPC_SRC_DIR,
    native_sys_dir: Path = NATIVE_SYS_SRC_DIR,
    crates_dir: Path | None = None,
) -> list[str]:
    """Scan all workspace crate trees for forbidden capacity constants, wrong import aliases, and UI/Core duplication."""
    violations: list[str] = []
    scan_dirs: dict[str, Path] = {}
    base_crates = CRATES_DIR if crates_dir is None else crates_dir
    for src_dir in iter_all_workspace_crate_src_dirs(base_crates):
        scan_dirs[src_dir.parent.name] = src_dir
    scan_dirs["sakamoto-ui"] = ui_dir
    scan_dirs["product-core"] = core_dir
    scan_dirs["product-runtime-ffi"] = ffi_dir
    scan_dirs["product-host"] = host_dir
    scan_dirs["control-ipc"] = ipc_dir
    scan_dirs["product-native-sys"] = native_sys_dir

    for crate_name, directory in sorted(scan_dirs.items()):
        for path in iter_rust_sources(directory):
            rel = path.relative_to(directory).as_posix()
            text = read_regular_text(path)
            tokens = _tokenize_rust(text)
            clean = normalize_rust_source(text)
            is_ipc_owner = crate_name == "control-ipc" and rel == "rule_model.rs"
            is_native_owner = crate_name == "product-native-sys" and rel == "rules.rs"
            if is_ipc_owner:
                violations.extend(
                    check_owner_no_nested_or_shadowed_capacities(
                        path, text, allowed_names=ALLOWED_IPC_OWNER_CAPACITIES
                    )
                )
            elif is_native_owner:
                violations.extend(
                    check_owner_no_nested_or_shadowed_capacities(
                        path, text, allowed_names=ALLOWED_NATIVE_OWNER_CAPACITIES
                    )
                )
            else:
                for d in _iter_const_decls_from_tokens(tokens):
                    if is_protected_capacity_name(d.name):
                        violations.append(
                            f"forbidden capacity const {d.name} (ty={d.ty!r}, rhs={d.rhs!r}) at line {d.lineno} in {path}"
                        )
            violations.extend(_check_file_use_aliases(path, tokens))
            if crate_name == "sakamoto-ui":
                for pattern in FORBIDDEN_UI_RULES_PATTERNS:
                    if pattern in clean:
                        violations.append(f"duplicate rule definition {pattern!r} in {path}")
                for pattern in FORBIDDEN_UI_IPC_PATTERNS:
                    if pattern in clean:
                        violations.append(f"duplicate untyped IPC parser {pattern!r} in {path}")
            if crate_name == "product-core" and (path.name in {"rule_import.rs", "rule_config.rs"} or "rules" in path.parts):
                for pattern in FORBIDDEN_CORE_PATTERNS:
                    if pattern in clean:
                        violations.append(f"duplicate private rule model {pattern!r} in {path}")
    # Verify canonical top-level public, un-cfg'd UI rules re-export aliases come directly from sakamoto_control_ipc.
    ui_rules_mod = ui_dir / "features/rules/mod.rs"
    if ui_rules_mod.is_file() and not ui_rules_mod.is_symlink():
        ui_tokens = _tokenize_rust(read_regular_text(ui_rules_mod))
        found_aliases = {
            a.dst: (a.src, a.src_path)
            for a in _iter_use_aliases_from_tokens(ui_tokens)
            if a.depth == 0 and a.vis == "pub" and not a.has_cfg
        }
        for dst_name, expected_src in ALLOWED_CAPACITY_USE_ALIASES.items():
            expected_path = f"sakamoto_control_ipc::{expected_src}"
            got = found_aliases.get(dst_name)
            if got != (expected_src, expected_path):
                violations.append(
                    f"missing or mismatched top-level pub UI alias `{expected_path} as {dst_name}` "
                    f"(got {got!r}) in {ui_rules_mod}"
                )
    return violations


_C_DEFINE_RE = re.compile(r"^[ \t\f\v]*#[ \t\f\v]*define[ \t\f\v]+(SAKAMOTO_[A-Z0-9_]+)[ \t\f\v]+(.+)$")
_C_INT_LITERAL_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:[uU]?[lL]{0,2}|[lL]{0,2}[uU]?)$"
)
_C_STDINT_MACRO_RE = re.compile(
    r"^UINT(?:8|16|32|64)_C\(\s*([^()\s]+)\s*\)$"
)
_C_TYPEDEF_STRUCT_RE = re.compile(r"typedef\s+struct(?:\s+[A-Za-z_][A-Za-z0-9_]*)?\s*\{([^{}]*)\}\s*([A-Za-z_][A-Za-z0-9_]*)\s*;")
_C_ARRAY_DECL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\[\s*([^\[\]]+?)\s*\]")

# Authoritative 15-struct dependency-ordered C <-> Rust `#[repr(C)]` ABI pairs.
ABI_STRUCT_PAIRS: tuple[tuple[str, str], ...] = (
    ("sakamoto_product_domain_entry_t", "DomainEntry"),
    ("sakamoto_product_domains_t", "Domains"),
    ("sakamoto_product_config_rule_t", "ConfigRule"),
    ("sakamoto_product_direct_rule_t", "DirectRule"),
    ("sakamoto_product_group_edge_t", "GroupEdge"),
    ("sakamoto_product_rule_binding_t", "RuleBinding"),
    ("sakamoto_product_rule_graph_t", "RuleGraph"),
    ("sakamoto_product_source_metadata_t", "SourceMetadata"),
    ("sakamoto_product_config_metadata_t", "ConfigMetadata"),
    ("sakamoto_product_dns_endpoint_t", "DnsEndpoint"),
    ("sakamoto_product_dns_route_t", "DnsRoute"),
    ("sakamoto_product_dns_exception_t", "DnsException"),
    ("sakamoto_product_dns_config_t", "DnsConfig"),
    ("sakamoto_product_rule_config_request_t", "RuleConfigRequest"),
    ("sakamoto_product_rule_config_status_t", "RuleConfigStatus"),
)
_ABI_C_FIELD_ALIASES: dict[tuple[str, str], str] = {
    ("sakamoto_product_dns_exception_t", "match"): "match_kind",
    ("sakamoto_product_rule_config_request_t", "reserved"): "reserved_full",
}

C_RULE_CONFIG_LITERAL_ARRAY_FIELDS: dict[tuple[str, str], str] = {
    ("sakamoto_product_direct_rule_t", "expression"): "RULE_EXPRESSION_MAX_BYTES",
    ("sakamoto_product_source_metadata_t", "name"): "RULE_METADATA_NAME_BYTES",
    ("sakamoto_product_source_metadata_t", "source"): "RULE_METADATA_SOURCE_BYTES",
    ("sakamoto_product_dns_endpoint_t", "identity"): "DOMAIN_NAME_BYTES",
    ("sakamoto_product_dns_exception_t", "name"): "DOMAIN_NAME_BYTES",
}

C_RULE_CONFIG_ALL_ARRAY_FIELDS: dict[tuple[str, str], str] = {
    **C_RULE_CONFIG_LITERAL_ARRAY_FIELDS,
    ("sakamoto_product_domain_entry_t", "name"): "DOMAIN_NAME_BYTES",
    ("sakamoto_product_domains_t", "entries"): "DOMAIN_MAX_ENTRIES",
    ("sakamoto_product_rule_graph_t", "groups"): "RULE_CONFIG_MAX_GROUPS",
    ("sakamoto_product_rule_graph_t", "edges"): "RULE_CONFIG_MAX_EDGES",
    ("sakamoto_product_rule_graph_t", "bindings"): "RULE_CONFIG_MAX_BINDINGS",
    ("sakamoto_product_config_metadata_t", "rules"): "RULE_CONFIG_MAX_RULES",
    ("sakamoto_product_config_metadata_t", "lists"): "DOMAIN_MAX_LISTS",
    ("sakamoto_product_dns_route_t", "candidates"): "DNS_MAX_ENDPOINTS",
    ("sakamoto_product_dns_config_t", "endpoints"): "DNS_MAX_ENDPOINTS",
    ("sakamoto_product_dns_config_t", "routes"): "DNS_MAX_ROUTES",
    ("sakamoto_product_dns_config_t", "exceptions"): "DNS_MAX_EXCEPTIONS",
    ("sakamoto_product_rule_config_request_t", "rules"): "RULE_CONFIG_MAX_RULES",
    ("sakamoto_product_rule_config_status_t", "rules"): "RULE_CONFIG_MAX_RULES",
    ("sakamoto_product_rule_config_status_t", "active_versions"): "RULE_CONFIG_MAX_RULES",
}

# Authoritative 25-field cross-language ABI struct array reconciliation table:
# (c_struct, rust_struct, field_name) -> (c_elem_type, rust_elem_type, expected_rust_dim_expr, width_const_or_int)
ABI_STRUCT_ARRAY_FIELDS: dict[tuple[str, str, str], tuple[str, str, str, str | int]] = {
    ("sakamoto_product_config_rule_t", "ConfigRule", "source_address"): ("uint8_t", "u8", "4", 4),
    ("sakamoto_product_config_rule_t", "ConfigRule", "destination_address"): ("uint8_t", "u8", "4", 4),
    ("sakamoto_product_direct_rule_t", "DirectRule", "source_address"): ("uint8_t", "u8", "16", 16),
    ("sakamoto_product_direct_rule_t", "DirectRule", "destination_address"): ("uint8_t", "u8", "16", 16),
    ("sakamoto_product_direct_rule_t", "DirectRule", "expression"): (
        "uint8_t", "u8", "RULE_EXPRESSION_MAX_BYTES", "RULE_EXPRESSION_MAX_BYTES"
    ),
    ("sakamoto_product_rule_graph_t", "RuleGraph", "groups"): (
        "uint32_t", "u32", "RULE_CONFIG_MAX_GROUPS", "RULE_CONFIG_MAX_GROUPS"
    ),
    ("sakamoto_product_rule_graph_t", "RuleGraph", "edges"): (
        "sakamoto_product_group_edge_t", "GroupEdge", "RULE_CONFIG_MAX_EDGES", "RULE_CONFIG_MAX_EDGES"
    ),
    ("sakamoto_product_rule_graph_t", "RuleGraph", "bindings"): (
        "sakamoto_product_rule_binding_t", "RuleBinding", "RULE_CONFIG_MAX_BINDINGS", "RULE_CONFIG_MAX_BINDINGS"
    ),
    ("sakamoto_product_domain_entry_t", "DomainEntry", "name"): (
        "uint8_t", "u8", "DOMAIN_NAME_BYTES", "DOMAIN_NAME_BYTES"
    ),
    ("sakamoto_product_domains_t", "Domains", "entries"): (
        "sakamoto_product_domain_entry_t", "DomainEntry", "DOMAIN_MAX_ENTRIES", "DOMAIN_MAX_ENTRIES"
    ),
    ("sakamoto_product_source_metadata_t", "SourceMetadata", "name"): (
        "uint8_t", "u8", "RULE_METADATA_NAME_BYTES", "RULE_METADATA_NAME_BYTES"
    ),
    ("sakamoto_product_source_metadata_t", "SourceMetadata", "source"): (
        "uint8_t", "u8", "RULE_METADATA_SOURCE_BYTES", "RULE_METADATA_SOURCE_BYTES"
    ),
    ("sakamoto_product_config_metadata_t", "ConfigMetadata", "rules"): (
        "sakamoto_product_source_metadata_t", "SourceMetadata", "RULE_CONFIG_MAX_RULES", "RULE_CONFIG_MAX_RULES"
    ),
    ("sakamoto_product_config_metadata_t", "ConfigMetadata", "lists"): (
        "sakamoto_product_source_metadata_t", "SourceMetadata", "DOMAIN_MAX_LISTS", "DOMAIN_MAX_LISTS"
    ),
    ("sakamoto_product_dns_endpoint_t", "DnsEndpoint", "address"): ("uint8_t", "u8", "16", 16),
    ("sakamoto_product_dns_endpoint_t", "DnsEndpoint", "identity"): (
        "uint8_t", "u8", "DOMAIN_NAME_BYTES", "DOMAIN_NAME_BYTES"
    ),
    ("sakamoto_product_dns_route_t", "DnsRoute", "candidates"): (
        "uint32_t", "u32", "DNS_MAX_ENDPOINTS", "DNS_MAX_ENDPOINTS"
    ),
    ("sakamoto_product_dns_exception_t", "DnsException", "name"): (
        "uint8_t", "u8", "DOMAIN_NAME_BYTES", "DOMAIN_NAME_BYTES"
    ),
    ("sakamoto_product_dns_config_t", "DnsConfig", "address"): ("uint8_t", "u8", "16", 16),
    ("sakamoto_product_dns_config_t", "DnsConfig", "endpoints"): (
        "sakamoto_product_dns_endpoint_t", "DnsEndpoint", "DNS_MAX_ENDPOINTS", "DNS_MAX_ENDPOINTS"
    ),
    ("sakamoto_product_dns_config_t", "DnsConfig", "routes"): (
        "sakamoto_product_dns_route_t", "DnsRoute", "DNS_MAX_ROUTES", "DNS_MAX_ROUTES"
    ),
    ("sakamoto_product_dns_config_t", "DnsConfig", "exceptions"): (
        "sakamoto_product_dns_exception_t", "DnsException", "DNS_MAX_EXCEPTIONS", "DNS_MAX_EXCEPTIONS"
    ),
    ("sakamoto_product_rule_config_request_t", "RuleConfigRequest", "rules"): (
        "sakamoto_product_direct_rule_t", "DirectRule", "MAX_CONFIG_RULES", "RULE_CONFIG_MAX_RULES"
    ),
    ("sakamoto_product_rule_config_status_t", "RuleConfigStatus", "rules"): (
        "sakamoto_product_direct_rule_t", "DirectRule", "MAX_CONFIG_RULES", "RULE_CONFIG_MAX_RULES"
    ),
    ("sakamoto_product_rule_config_status_t", "RuleConfigStatus", "active_versions"): (
        "uint64_t", "u64", "MAX_CONFIG_RULES", "RULE_CONFIG_MAX_RULES"
    ),
}


def strip_c_comments(text: str) -> str:
    """ISO C translation phases 2-3: normalize CRLF, splice `\\\\\\n`, and replace comments with a single space."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    spliced = re.sub(r"\\\n", "", normalized)
    out: list[str] = []
    i = 0
    n = len(spliced)
    while i < n:
        ch = spliced[i]
        nxt = spliced[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append(" ")
            while i < n and spliced[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            # ISO C phase 3: every block comment (including multi-line) becomes a single space on the same logical line.
            out.append(" ")
            i += 2
            closed = False
            while i < n:
                if spliced[i] == "*" and i + 1 < n and spliced[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                i += 1
            if not closed:
                raise ValueError("unterminated C block comment")
            continue
        if ch in {'"', "'"}:
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = spliced[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(spliced[i])
                    i += 1
                elif c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_C_LAYOUT_MODIFIER_RE = re.compile(
    r"(?:^[ \t\f\v]*#[ \t\f\v]*pragma\b"
    r"|\b_Pragma\b"
    r"|\b__pragma\b"
    r"|\b_Alignas\b"
    r"|\balignas\b"
    r"|\b__attribute__\b"
    r"|\b__declspec\b)",
    re.M,
)

C_HOST_FIXTURE_ABI_TEST = ROOT / "tests/host/product_host_fixture_abi_test.c"

_C_STATIC_SIZEOF_RE = re.compile(r"_Static_assert\s*\(\s*sizeof\s*\(\s*([A-Za-z_]\w*)\s*\)\s*==\s*(\d+)U?\s*,")
_C_STATIC_ALIGNOF_RE = re.compile(r"_Static_assert\s*\(\s*_Alignof\s*\(\s*([A-Za-z_]\w*)\s*\)\s*==\s*(\d+)U?\s*,")
_C_STATIC_OFFSETOF_RE = re.compile(
    r"_Static_assert\s*\(\s*offsetof\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\)\s*==\s*(\d+)U?\s*,"
)


def verify_compile_time_c_abi_assertions(
    c_layouts: dict[str, list[tuple[str, str, tuple[int, ...]]]],
    abi_test_text: str,
) -> list[str]:
    """Verify product_host_fixture_abi_test.c enforces compiler-checked sizeof/_Alignof/offsetof for all 15 ABI structs."""
    clean = strip_c_comments(abi_test_text)
    sizeof_map = {m.group(1): int(m.group(2)) for m in _C_STATIC_SIZEOF_RE.finditer(clean)}
    alignof_map = {m.group(1): int(m.group(2)) for m in _C_STATIC_ALIGNOF_RE.finditer(clean)}
    offsetof_map = {(m.group(1), m.group(2)): int(m.group(3)) for m in _C_STATIC_OFFSETOF_RE.finditer(clean)}
    c_to_canon = {
        "uint8_t": "u8", "uint16_t": "u16", "uint32_t": "u32", "uint64_t": "u64",
        "int32_t": "i32", "int64_t": "i64", "size_t": "usize", "bool": "bool",
        **{c_st: r_st for c_st, r_st in ABI_STRUCT_PAIRS},
    }
    prim_sizes = {
        "u8": (1, 1), "u16": (2, 2), "u32": (4, 4), "u64": (8, 8),
        "i32": (4, 4), "i64": (8, 8), "usize": (8, 8), "bool": (1, 1),
    }
    norm_defs: dict[str, list[tuple[str, str, tuple[int, ...]]]] = {}
    orig_field_names: dict[str, list[str]] = {}
    for c_st, r_st in ABI_STRUCT_PAIRS:
        if c_st not in c_layouts:
            return [f"missing C ABI struct {c_st} for compile-time assertion check"]
        norm_defs[r_st] = [(f, c_to_canon[t], d) for f, t, d in c_layouts[c_st]]
        orig_field_names[r_st] = [f for f, _, _ in c_layouts[c_st]]
    computed = _compute_repr_c_layout(norm_defs, prim_sizes, [r for _, r in ABI_STRUCT_PAIRS])
    violations: list[str] = []
    for c_st, r_st in ABI_STRUCT_PAIRS:
        sz, al, placed = computed[r_st]
        if sizeof_map.get(c_st) != sz:
            violations.append(
                f"compile-time C _Static_assert sizeof({c_st}) mismatch: test={sizeof_map.get(c_st)} expected={sz}"
            )
        if alignof_map.get(c_st) != al:
            violations.append(
                f"compile-time C _Static_assert _Alignof({c_st}) mismatch: test={alignof_map.get(c_st)} expected={al}"
            )
        for (_, _, _, foff), orig in zip(placed, orig_field_names[r_st]):
            if offsetof_map.get((c_st, orig)) != foff:
                violations.append(
                    f"compile-time C _Static_assert offsetof({c_st}, {orig}) mismatch: "
                    f"test={offsetof_map.get((c_st, orig))} expected={foff}"
                )
    return violations


def parse_c_struct_layouts(
    text: str,
    c_macros: dict[str, int],
) -> dict[str, list[tuple[str, str, tuple[int, ...]]]]:
    """Parse ALL fields (scalars and arrays, including multi-line declarations) in declaration order for C typedef structs."""
    clean = strip_c_comments(text)
    mod_m = _C_LAYOUT_MODIFIER_RE.search(clean)
    if mod_m:
        raise ValueError(f"unsupported C ABI layout modifier in header: {mod_m.group(0).strip()!r}")
    layouts: dict[str, list[tuple[str, str, tuple[int, ...]]]] = {}
    for m in _C_TYPEDEF_STRUCT_RE.finditer(clean):
        body, struct_name = m.group(1), m.group(2)
        if re.search(r"^[ \t\f\v]*#", body, re.M):
            raise ValueError(f"conditional preprocessor directive inside C ABI struct {struct_name}")
        if struct_name in layouts:
            raise ValueError(f"duplicate C typedef struct {struct_name}")
        fields: list[tuple[str, str, tuple[int, ...]]] = []
        seen_fields: set[str] = set()
        for decl in body.split(";"):
            stmt = decl.strip()
            if not stmt:
                continue
            # Split comma-separated declarators while preserving bracket expressions.
            parts: list[str] = []
            buf: list[str] = []
            sq = 0
            for ch in stmt:
                if ch == "[":
                    sq += 1
                elif ch == "]":
                    sq = max(0, sq - 1)
                elif ch == "," and sq == 0:
                    parts.append("".join(buf).strip())
                    buf = []
                    continue
                buf.append(ch)
            if buf:
                parts.append("".join(buf).strip())
            if not parts:
                continue
            # First declarator carries `<elem_type> <name>[...]` (DOTALL allows valid multiline array decls).
            first = parts[0]
            first_m = re.match(r"^([A-Za-z_][A-Za-z0-9_\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)(\s*\[.*)?$", first, re.S)
            if not first_m:
                raise ValueError(f"unparseable C struct field declaration in {struct_name}: {stmt!r}")
            elem_ty = " ".join(first_m.group(1).split())
            declarators = [(first_m.group(2), (first_m.group(3) or "").strip())]
            for rest in parts[1:]:
                rest_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(\s*\[.*)?$", rest, re.S)
                if not rest_m:
                    raise ValueError(f"unparseable C struct declarator in {struct_name}: {rest!r}")
                declarators.append((rest_m.group(1), (rest_m.group(2) or "").strip()))
            for field_name, suffix in declarators:
                if field_name in seen_fields:
                    raise ValueError(f"duplicate C struct field {struct_name}.{field_name}")
                seen_fields.add(field_name)
                if not suffix:
                    fields.append((field_name, elem_ty, ()))
                    continue
                dims: list[int] = []
                pos = 0
                while pos < len(suffix):
                    while pos < len(suffix) and suffix[pos].isspace():
                        pos += 1
                    if pos >= len(suffix):
                        break
                    if suffix[pos] != "[":
                        raise ValueError(f"unexpected trailing tokens on C array {struct_name}.{field_name}: {suffix!r}")
                    end = suffix.find("]", pos + 1)
                    if end < 0:
                        raise ValueError(f"unterminated C array dimension on {struct_name}.{field_name}: {suffix!r}")
                    raw_dim = suffix[pos + 1 : end].strip()
                    if raw_dim in c_macros:
                        val = c_macros[raw_dim]
                    else:
                        val = parse_strict_c_int(raw_dim)
                    dims.append(val)
                    pos = end + 1
                if not dims:
                    raise ValueError(f"empty C array dimensions on {struct_name}.{field_name}")
                fields.append((field_name, elem_ty, tuple(dims)))
        layouts[struct_name] = fields
    return layouts


def parse_c_struct_arrays(
    text: str,
    c_macros: dict[str, int],
    *,
    required_fields: set[tuple[str, str]] | None = None,
) -> dict[tuple[str, str], tuple[str, tuple[int, ...]]]:
    """Parse every array field of C `typedef struct { ... } name_t;` into `(struct, field) -> (elem_ty, dims)`."""
    layouts = parse_c_struct_layouts(text, c_macros)
    arrays: dict[tuple[str, str], tuple[str, tuple[int, ...]]] = {}
    for struct_name, fields in layouts.items():
        for field_name, elem_ty, dims in fields:
            if dims:
                arrays[(struct_name, field_name)] = (elem_ty, dims)
    if required_fields is not None:
        missing = sorted(required_fields - set(arrays))
        if missing:
            desc = ", ".join(f"{s}.{f}" for s, f in missing)
            raise ValueError(f"missing required C struct array fields: {desc}")
    return arrays


def parse_c_struct_array_widths(
    text: str,
    c_macros: dict[str, int],
    *,
    required_fields: set[tuple[str, str]] | None = None,
) -> dict[tuple[str, str], int]:
    """Compatibility wrapper returning 1D C array widths and failing closed on multi-dimensional arrays."""
    rich = parse_c_struct_arrays(text, c_macros, required_fields=required_fields)
    widths: dict[tuple[str, str], int] = {}
    for key, (_ty, dims) in rich.items():
        if len(dims) != 1:
            raise ValueError(f"multi-dimensional C struct array field {key[0]}.{key[1]}: dims={dims}")
        widths[key] = dims[0]
    return widths

# Authoritative mapping: (C macro name, Rust constant name in crates/control-ipc/src/rule_model.rs)
RULE_CONFIG_MACRO_MAP: tuple[tuple[str, str], ...] = (
    ("SAKAMOTO_RULE_CONFIG_SCHEMA", "RULE_CONFIG_SCHEMA"),
    ("SAKAMOTO_RULE_CONFIG_MAX_RULES", "RULE_CONFIG_MAX_RULES"),
    ("SAKAMOTO_RULE_CONFIG_MAX_IDENTITIES", "RULE_CONFIG_MAX_IDENTITIES"),
    ("SAKAMOTO_RULE_CONFIG_MAX_GROUPS", "RULE_CONFIG_MAX_GROUPS"),
    ("SAKAMOTO_RULE_CONFIG_MAX_EDGES", "RULE_CONFIG_MAX_EDGES"),
    ("SAKAMOTO_RULE_CONFIG_MAX_BINDINGS", "RULE_CONFIG_MAX_BINDINGS"),
    ("SAKAMOTO_RULE_CONFIG_MAX_DEPTH", "RULE_CONFIG_MAX_DEPTH"),
    ("SAKAMOTO_RULE_CONFIG_MAX_EXPANSION", "RULE_CONFIG_MAX_EXPANSION"),
    ("SAKAMOTO_DNS_MAX_ENDPOINTS", "DNS_MAX_ENDPOINTS"),
    ("SAKAMOTO_DNS_MAX_ROUTES", "DNS_MAX_ROUTES"),
    ("SAKAMOTO_DNS_MAX_EXCEPTIONS", "DNS_MAX_EXCEPTIONS"),
    ("SAKAMOTO_RULE_CONFIG_QUERY", "RULE_CONFIG_OP_QUERY"),
    ("SAKAMOTO_RULE_CONFIG_REPLACE", "RULE_CONFIG_OP_REPLACE"),
    ("SAKAMOTO_RULE_CONFIG_REPLACE_ALL", "RULE_CONFIG_OP_REPLACE_ALL"),
    ("SAKAMOTO_RULE_CONFIG_NETWORK_DISABLE", "RULE_CONFIG_OP_NETWORK_DISABLE"),
    ("SAKAMOTO_RULE_CONFIG_DNS_UPSTREAM", "RULE_CONFIG_OP_DNS_UPSTREAM"),
    ("SAKAMOTO_RULE_CONFIG_RULE", "RULE_CONFIG_KIND_RULE"),
    ("SAKAMOTO_RULE_CONFIG_GROUP", "RULE_CONFIG_KIND_GROUP"),
    ("SAKAMOTO_RULE_CONFIG_ENFORCE", "RULE_CONFIG_MODE_ENFORCE"),
    ("SAKAMOTO_RULE_CONFIG_OBSERVE", "RULE_CONFIG_MODE_OBSERVE"),
    ("SAKAMOTO_RULE_CONFIG_OK", "RULE_CONFIG_OK"),
    ("SAKAMOTO_RULE_CONFIG_INVALID", "RULE_CONFIG_INVALID"),
    ("SAKAMOTO_RULE_CONFIG_CONFLICT", "RULE_CONFIG_CONFLICT"),
    ("SAKAMOTO_RULE_CONFIG_IO", "RULE_CONFIG_IO"),
    ("SAKAMOTO_RULE_CONFIG_UNSUPPORTED", "RULE_CONFIG_UNSUPPORTED"),
    ("SAKAMOTO_RULE_CONFIG_COMPILE", "RULE_CONFIG_COMPILE"),
    ("SAKAMOTO_RULE_CONFIG_PUBLISH", "RULE_CONFIG_PUBLISH"),
    ("SAKAMOTO_RULE_CONFIG_EXHAUSTED", "RULE_CONFIG_EXHAUSTED"),
    ("SAKAMOTO_RULE_CONFIG_NOT_READY", "RULE_CONFIG_NOT_READY"),
    ("SAKAMOTO_RULE_CONFIG_DURABILITY_UNCERTAIN", "RULE_CONFIG_DURABILITY_UNCERTAIN"),
    ("SAKAMOTO_RULE_CONFIG_REFERENCE", "RULE_CONFIG_REFERENCE"),
    ("SAKAMOTO_RULE_CONFIG_CYCLE", "RULE_CONFIG_CYCLE"),
    ("SAKAMOTO_RULE_CONFIG_LIMIT", "RULE_CONFIG_LIMIT"),
    ("SAKAMOTO_RULE_CONFIG_MODE_CONFLICT", "RULE_CONFIG_MODE_CONFLICT"),
)

DOMAIN_MACRO_MAP: tuple[tuple[str, str], ...] = (
    ("SAKAMOTO_DOMAIN_MAX_LISTS", "DOMAIN_MAX_LISTS"),
    ("SAKAMOTO_DOMAIN_MAX_ENTRIES", "DOMAIN_MAX_ENTRIES"),
    ("SAKAMOTO_DOMAIN_NAME_BYTES", "DOMAIN_NAME_BYTES"),
    ("SAKAMOTO_DOMAIN_EXACT", "DOMAIN_MATCH_EXACT"),
    ("SAKAMOTO_DOMAIN_DESCENDANTS", "DOMAIN_MATCH_DESCENDANTS"),
)


def read_regular_text(path: Path) -> str:
    """Fail-closed regular file reader: rejects missing files and symlinks."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink source file: {path}")
    if not path.is_file():
        raise ValueError(f"missing source file: {path}")
    return path.read_text(encoding="utf-8")


def parse_strict_c_int(token: str) -> int:
    """Parse a strict integer macro literal (decimal, hex, U/L suffix, or UINT*_C(lit))."""
    cleaned = token.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    stdint_match = _C_STDINT_MACRO_RE.fullmatch(cleaned)
    if stdint_match:
        cleaned = stdint_match.group(1)
    if not _C_INT_LITERAL_RE.fullmatch(cleaned):
        raise ValueError(f"non-integer C macro value: {token!r}")
    numeric = cleaned.rstrip("uUlL")
    return int(numeric, 0)


def parse_c_macros(text: str, required_names: set[str] | None = None) -> dict[str, int]:
    """Fail-closed parser for C `#define SAKAMOTO_* <int>` object-like macros using ISO C logical lines (`\\n` only)."""
    clean = strip_c_comments(text)
    macros: dict[str, int] = {}
    for lineno, line in enumerate(clean.split("\n"), start=1):
        match = _C_DEFINE_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        raw_value = match.group(2).strip(" \t\f\v")
        if name.endswith("_H"):
            continue
        value = parse_strict_c_int(raw_value)
        if name in macros:
            raise ValueError(
                f"duplicate C macro {name} at line {lineno} (prev={macros[name]}, new={value})"
            )
        macros[name] = value
    if required_names is not None:
        missing = sorted(required_names - set(macros))
        if missing:
            raise ValueError(f"missing required C macros: {', '.join(missing)}")
    return macros


def parse_rust_consts(text: str, required_names: set[str] | None = None) -> dict[str, int]:
    """Fail-closed parser for top-level Rust `pub const NAME: <int_ty> = <int>;` definitions.

    Collects ALL declarations of required/protected names before any type or cfg filtering so
    `#[cfg(test)]`/`core::primitive::usize` overrides, generic types, `static` replacements,
    nested shadows, or non-literal expressions fail closed instead of being silently skipped.
    """
    int_types = {"usize", "u8", "u16", "u32", "u64"}
    tokens = _tokenize_rust(text)
    decls = _iter_const_decls_from_tokens(tokens)
    consts: dict[str, int] = {}
    for d in decls:
        is_tracked = (required_names is not None and d.name in required_names) or is_protected_capacity_name(d.name)
        if d.name == "MAX_CONFIG_RULES":
            continue
        if is_tracked and d.parse_error:
            raise ValueError(f"unparseable Rust decl {d.name} at line {d.lineno}: {d.parse_error}")
        if is_tracked and d.kind != "const":
            raise ValueError(f"non-const {d.kind} declaration for {d.name} at line {d.lineno}")
        if d.depth != 0:
            if is_tracked:
                raise ValueError(
                    f"nested Rust const {d.name} at line {d.lineno} (brace_depth={d.depth})"
                )
            continue
        if is_tracked:
            if d.has_cfg:
                raise ValueError(f"cfg-gated Rust const {d.name} at line {d.lineno}")
            if d.vis != "pub":
                raise ValueError(f"non-public Rust const {d.name} at line {d.lineno}")
            if d.ty not in int_types:
                raise ValueError(
                    f"unsupported Rust const type for {d.name} at line {d.lineno}: {d.ty!r}"
                )
        elif d.kind != "const" or d.vis != "pub" or d.ty not in int_types:
            continue
        allow_mul = d.name in {"MAX_RULE_IMPORT_BYTES", "MAX_RULE_IMPORT_REPLY_BYTES"}
        value = _parse_rust_int_expr(d.rhs, allow_mul=allow_mul)
        if value is None:
            if is_tracked:
                raise ValueError(
                    f"unsupported non-literal Rust const expression for {d.name} at line {d.lineno}: {d.rhs!r}"
                )
            continue
        if d.name in consts:
            raise ValueError(
                f"duplicate Rust const {d.name} at line {d.lineno} (prev={consts[d.name]}, new={value})"
            )
        consts[d.name] = value
    if required_names is not None:
        missing = sorted(required_names - set(consts))
        if missing:
            raise ValueError(f"missing required Rust constants: {', '.join(missing)}")
    return consts


class CapacityParityGuardTest(unittest.TestCase):
    def test_every_c_rule_config_max_macro_is_mirrored_in_control_ipc(self) -> None:
        c_rule_text = read_regular_text(C_RULE_CONFIG_HEADER)
        c_domain_text = read_regular_text(C_DOMAINS_HEADER)
        rust_text = read_regular_text(RUST_RULE_MODEL)

        c_rule_macros = parse_c_macros(
            c_rule_text, required_names={c_name for c_name, _ in RULE_CONFIG_MACRO_MAP}
        )
        c_domain_macros = parse_c_macros(
            c_domain_text, required_names={c_name for c_name, _ in DOMAIN_MACRO_MAP}
        )
        rust_consts = parse_rust_consts(
            rust_text,
            required_names=(
                {r_name for _, r_name in RULE_CONFIG_MACRO_MAP + DOMAIN_MACRO_MAP}
                | set(CANONICAL_IPC_EXTRA_CAPACITIES)
            ),
        )
        for name, expected in CANONICAL_IPC_EXTRA_CAPACITIES.items():
            self.assertEqual(
                rust_consts[name],
                expected,
                f"mismatch for canonical IPC capacity {name} ({rust_consts[name]} != {expected})",
            )

        discovered_max_macros = sorted(
            name for name in c_rule_macros if name.startswith("SAKAMOTO_RULE_CONFIG_MAX_")
        )
        self.assertTrue(discovered_max_macros, "expected SAKAMOTO_RULE_CONFIG_MAX_* macros in C header")
        for c_name in discovered_max_macros:
            rust_name = c_name.removeprefix("SAKAMOTO_")
            self.assertIn(
                rust_name,
                rust_consts,
                f"C macro {c_name} has no matching Rust const {rust_name} in {RUST_RULE_MODEL}",
            )
            self.assertEqual(
                rust_consts[rust_name],
                c_rule_macros[c_name],
                f"mismatch for {c_name} ({c_rule_macros[c_name]}) vs {rust_name} ({rust_consts[rust_name]})",
            )

        for c_name, rust_name in RULE_CONFIG_MACRO_MAP:
            self.assertEqual(
                rust_consts[rust_name],
                c_rule_macros[c_name],
                f"mismatch for {c_name} ({c_rule_macros[c_name]}) vs {rust_name} ({rust_consts[rust_name]})",
            )

        for c_name, rust_name in DOMAIN_MACRO_MAP:
            self.assertEqual(
                rust_consts[rust_name],
                c_domain_macros[c_name],
                f"mismatch for {c_name} ({c_domain_macros[c_name]}) vs {rust_name} ({rust_consts[rust_name]})",
            )

        c_all_macros = {**c_rule_macros, **c_domain_macros}
        c_combined_text = c_domain_text + "\n" + c_rule_text
        expected_c_fields = {(c_st, fld) for (c_st, _r_st, fld) in ABI_STRUCT_ARRAY_FIELDS}
        c_arrays = parse_c_struct_arrays(
            c_combined_text,
            c_all_macros,
            required_fields=expected_c_fields,
        )
        self.assertEqual(set(c_arrays), expected_c_fields)
        for (c_st, _r_st, fld), (c_ty, _r_ty, _r_dim, width_spec) in ABI_STRUCT_ARRAY_FIELDS.items():
            actual_ty, actual_dims = c_arrays[(c_st, fld)]
            exp_width = width_spec if isinstance(width_spec, int) else rust_consts[width_spec]
            self.assertEqual(actual_ty, c_ty, f"C struct array {c_st}.{fld} type {actual_ty!r} != {c_ty!r}")
            self.assertEqual(
                actual_dims,
                (exp_width,),
                f"C struct array {c_st}.{fld} dims {actual_dims} != expected {(exp_width,)}",
            )

        self.assertEqual(rust_consts["RULE_CONFIG_MAX_RULES"], 256)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_GROUPS"], 64)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_EDGES"], 512)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_BINDINGS"], 128)
        self.assertEqual(rust_consts["DOMAIN_MAX_LISTS"], 64)
        self.assertEqual(rust_consts["DOMAIN_MAX_ENTRIES"], 256)

    def test_no_duplicate_rule_models_or_capacity_literals_in_ui_and_core(self) -> None:
        # 1) Verify product-native-sys FFI layout constants, ALL C+Rust struct array fields, and MAX_CONFIG_RULES alias stay in parity.
        c_rule_text = read_regular_text(C_RULE_CONFIG_HEADER)
        c_domain_text = read_regular_text(C_DOMAINS_HEADER)
        c_rule_macros = parse_c_macros(c_rule_text)
        c_domain_macros = parse_c_macros(c_domain_text)
        c_combined_text = c_domain_text + "\n" + c_rule_text
        expected_c_fields = {(c_st, fld) for (c_st, _r_st, fld) in ABI_STRUCT_ARRAY_FIELDS}
        c_all_macros = {**c_rule_macros, **c_domain_macros}
        c_layouts = parse_c_struct_layouts(c_combined_text, c_all_macros)
        c_arrays = parse_c_struct_arrays(
            c_combined_text,
            c_all_macros,
            required_fields=expected_c_fields,
        )
        ipc_text = read_regular_text(RUST_RULE_MODEL)
        ipc_consts = parse_rust_consts(
            ipc_text,
            required_names={
                "RULE_EXPRESSION_MAX_BYTES",
                "RULE_METADATA_NAME_BYTES",
                "RULE_METADATA_SOURCE_BYTES",
            },
        )
        native_rules_text = read_regular_text(NATIVE_SYS_RULES_RS)
        native_violations = check_native_sys_rules_parity(
            native_rules_text, c_rule_macros, c_domain_macros, ipc_consts, c_arrays, c_struct_layouts=c_layouts
        )
        self.assertEqual(native_violations, [], "\n".join(native_violations))
        abi_test_text = read_regular_text(C_HOST_FIXTURE_ABI_TEST)
        ct_abi_violations = verify_compile_time_c_abi_assertions(c_layouts, abi_test_text)
        self.assertEqual(ct_abi_violations, [], "\n".join(ct_abi_violations))

        # 2) Verify ALL workspace crate source trees are scanned cleanly.
        workspace_crates = {d.parent.name for d in iter_all_workspace_crate_src_dirs()}
        for expected_crate in (
            "control-ipc", "product-core", "product-host", "product-native-sys",
            "product-observation", "product-runtime-ffi", "product-store",
            "sakamoto-ui", "sakamoto-ui-android", "sakamoto-ui-linux",
        ):
            self.assertIn(expected_crate, workspace_crates)
        self.assertIn(UI_SRC_DIR / "features/rules/mod.rs", iter_rust_sources(UI_SRC_DIR))
        self.assertIn(UI_SRC_DIR / "client/mod.rs", iter_rust_sources(UI_SRC_DIR))
        self.assertIn(CORE_SRC_DIR / "rules/mod.rs", iter_rust_sources(CORE_SRC_DIR))
        self.assertIn(IPC_SRC_DIR / "rule_model/document.rs", iter_rust_sources(IPC_SRC_DIR))
        violations = check_ui_and_core_submodules()
        self.assertEqual(violations, [], "\n".join(violations))

        # 3) Negative controls (preserving real UI module imports so unrelated missing-alias errors never mask results):
        ui_mod_orig = read_regular_text(UI_SRC_DIR / "features/rules/mod.rs")
        with tempfile.TemporaryDirectory() as tmp:
            fake_ui = Path(tmp) / "ui"
            (fake_ui / "features/rules").mkdir(parents=True, exist_ok=True)
            # Positive contrast: unrelated const appended to intact UI module must produce ZERO violations.
            (fake_ui / "features/rules/mod.rs").write_text(
                ui_mod_orig + "\nconst NOT_A_CAPACITY: usize = 9;\n", encoding="utf-8"
            )
            self.assertEqual(check_ui_and_core_submodules(ui_dir=fake_ui), [])

            for appended, expected_tag, expected_name in (
                ("pub const MAX_RULES: usize = 256;\n", "forbidden capacity const", "MAX_RULES"),
                ("pub const MAX_RULES: usize = 256usize;\n", "forbidden capacity const", "MAX_RULES"),
                ("pub const MAX_RULES: usize = 0x100_usize;\n", "forbidden capacity const", "MAX_RULES"),
                ("pub const r#MAX_RULES: usize = 256;\n", "forbidden capacity const", "MAX_RULES"),
                ("#[allow(dead_code)] pub const MAX_RULES: usize = 256;\n", "forbidden capacity const", "MAX_RULES"),
                ("mod x { pub const MAX_RULES: usize = 256usize; }\n", "forbidden capacity const", "MAX_RULES"),
                ("const OTHER: usize = { const MAX_RULES: usize = 7; MAX_RULES };\n", "forbidden capacity const", "MAX_RULES"),
                ("const RULE_METADATA_SOURCE_BYTES: usize = 128;\n", "forbidden capacity const", "RULE_METADATA_SOURCE_BYTES"),
            ):
                (fake_ui / "features/rules/mod.rs").write_text(ui_mod_orig + "\n" + appended, encoding="utf-8")
                neg = check_ui_and_core_submodules(ui_dir=fake_ui)
                self.assertTrue(
                    any(expected_tag in item and expected_name in item and "features/rules/mod.rs" in item for item in neg),
                    f"expected ({expected_tag}, {expected_name}) for {appended!r}, got: {neg}",
                )
            # Wrong UI alias rename must specifically report `wrong capacity import alias`.
            (fake_ui / "features/rules/mod.rs").write_text(
                ui_mod_orig.replace("RULE_CONFIG_MAX_RULES as MAX_RULES", "RULE_CONFIG_MAX_GROUPS as MAX_RULES", 1),
                encoding="utf-8",
            )
            neg_alias = check_ui_and_core_submodules(ui_dir=fake_ui)
            self.assertTrue(
                any("wrong capacity import alias" in item and "MAX_RULES" in item for item in neg_alias),
                f"expected wrong capacity import alias for MAX_RULES, got: {neg_alias}",
            )
            # Test-only nested UI alias or wrong-module UI re-export must NEVER satisfy top-level sakamoto_control_ipc pub use.
            ui_test_only_alias = ui_mod_orig.replace(
                "RULE_CONFIG_MAX_RULES as MAX_RULES,", "", 1
            ) + "\n#[cfg(test)]\nmod example {\n    use sakamoto_control_ipc::{RULE_CONFIG_MAX_RULES as MAX_RULES};\n}\n"
            (fake_ui / "features/rules/mod.rs").write_text(ui_test_only_alias, encoding="utf-8")
            neg_ui_scope = check_ui_and_core_submodules(ui_dir=fake_ui)
            self.assertTrue(
                any("missing or mismatched top-level pub UI alias" in item and "MAX_RULES" in item for item in neg_ui_scope),
                f"expected missing top-level pub UI alias for test-only re-export, got: {neg_ui_scope}",
            )
            ui_wrong_mod_alias = ui_mod_orig.replace(
                "RULE_CONFIG_MAX_RULES as MAX_RULES,", "", 1
            ) + "\npub use different::RULE_CONFIG_MAX_RULES as MAX_RULES;\n"
            (fake_ui / "features/rules/mod.rs").write_text(ui_wrong_mod_alias, encoding="utf-8")
            neg_ui_mod = check_ui_and_core_submodules(ui_dir=fake_ui)
            self.assertTrue(
                any("missing or mismatched top-level pub UI alias" in item and "MAX_RULES" in item for item in neg_ui_mod),
                f"expected wrong-module pub UI alias to be rejected, got: {neg_ui_mod}",
            )

            # b) Native-sys MAX_CONFIG_RULES, owner allowlist, nested const-block, and cfg/type-path mutations.
            for bad_alias in (
                "pub const MAX_CONFIG_RULES: usize = 256;",
                "pub const MAX_CONFIG_RULES: usize = 257;",
                "pub const MAX_CONFIG_RULES: usize = 256usize;",
                "const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES;",
                "/* pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES; */\n#[allow(dead_code)] pub const MAX_CONFIG_RULES: usize = 257;",
                "pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES;\nmod x { pub const MAX_CONFIG_RULES: usize = 257; }",
                "mod x { pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES; }",
                "// removed",
            ):
                mutated = native_rules_text.replace(
                    "pub const MAX_CONFIG_RULES: usize = RULE_CONFIG_MAX_RULES;", bad_alias, 1
                )
                self.assertNotEqual(mutated, native_rules_text)
                neg_native = check_native_sys_rules_parity(
                    mutated, c_rule_macros, c_domain_macros, ipc_consts
                )
                self.assertTrue(
                    any("MAX_CONFIG_RULES" in item for item in neg_native),
                    f"expected native-sys alias mutation {bad_alias!r} to be rejected, got: {neg_native}",
                )
            for owner_mutation, expected_token in (
                (
                    native_rules_text.replace(
                        "pub const RULE_CONFIG_MAX_RULES: usize = 256;",
                        "mod old { pub const RULE_CONFIG_MAX_RULES: usize = 256; }\npub const RULE_CONFIG_MAX_RULES: usize = 256 + 1;",
                        1,
                    ),
                    "RULE_CONFIG_MAX_RULES",
                ),
                (
                    native_rules_text + "\nmod x { const RULE_CONFIG_MAX_RULES: usize = 128; }\n",
                    "nested capacity const RULE_CONFIG_MAX_RULES",
                ),
                (
                    native_rules_text + "\npub const MAX_RULES: usize = 128;\n",
                    "disallowed owner capacity const MAX_RULES",
                ),
                (
                    native_rules_text + "\nconst SIZE: usize = { const MAX_RULES: usize = 7; MAX_RULES };\n",
                    "nested capacity const MAX_RULES",
                ),
                (
                    native_rules_text + "\npub const MAX_RULES: Result<usize, ()> = Ok(7);\n",
                    "disallowed owner capacity const MAX_RULES",
                ),
                (
                    native_rules_text.replace(
                        "pub const RULE_CONFIG_MAX_RULES: usize = 256;",
                        "pub static RULE_CONFIG_MAX_RULES: usize = 256;",
                        1,
                    ),
                    "non-const static",
                ),
                (
                    native_rules_text + "\npub const MAX_RULES:",
                    "unparseable capacity decl MAX_RULES",
                ),
                (
                    native_rules_text.replace(
                        "pub expression: [u8; RULE_EXPRESSION_MAX_BYTES],",
                        "pub expression: [u8; 32],",
                        1,
                    ),
                    "DirectRule.expression",
                ),
                (
                    native_rules_text.replace(
                        "pub name: [u8; RULE_METADATA_NAME_BYTES],\n    pub source: [u8; RULE_METADATA_SOURCE_BYTES],",
                        "pub name: [u8; RULE_METADATA_SOURCE_BYTES],\n    pub source: [u8; RULE_METADATA_NAME_BYTES],",
                        1,
                    ),
                    "SourceMetadata.name",
                ),
                # Swapped Rust field order with identical total size (R18-M01 Counterexample A).
                (
                    native_rules_text.replace(
                        "pub rules: [SourceMetadata; RULE_CONFIG_MAX_RULES],\n    pub lists: [SourceMetadata; DOMAIN_MAX_LISTS],",
                        "pub lists: [SourceMetadata; DOMAIN_MAX_LISTS],\n    pub rules: [SourceMetadata; RULE_CONFIG_MAX_RULES],",
                        1,
                    ),
                    "ABI layout mismatch",
                ),
                # Conditional #[cfg(test)] ABI field (R18-M01 Counterexample C).
                (
                    native_rules_text.replace(
                        "pub active_versions: [u64; MAX_CONFIG_RULES],",
                        "#[cfg(test)]\n    pub active_versions: [u64; MAX_CONFIG_RULES],",
                        1,
                    ),
                    "cfg-gated ABI field",
                ),
                # Unproved Rust type alias on ABI field (Standards Minor 2).
                (
                    "pub type ProdExpression = [u8; 32];\n" + native_rules_text.replace(
                        "pub expression: [u8; RULE_EXPRESSION_MAX_BYTES],",
                        "pub expression: ProdExpression,",
                        1,
                    ),
                    "unsupported or alias Rust ABI type 'ProdExpression'",
                ),
            ):
                neg_owner = check_native_sys_rules_parity(
                    owner_mutation, c_rule_macros, c_domain_macros, ipc_consts, c_arrays, c_struct_layouts=c_layouts
                )
                self.assertTrue(
                    any(expected_token in item for item in neg_owner),
                    f"expected {expected_token!r} in native-sys violations, got: {neg_owner}",
                )
            # C struct array field width, swapped field order, and multi-dimensional mutations across BOTH headers.
            for c_mut, expected_field in (
                (c_combined_text.replace("uint8_t name[64];", "uint8_t name[128];", 1), "sakamoto_product_source_metadata_t.name"),
                (c_combined_text.replace("uint8_t expression[64];", "uint8_t expression[32];", 1), "sakamoto_product_direct_rule_t.expression"),
                (c_combined_text.replace("uint8_t expression[64];", "uint8_t expression[64][2];", 1), "sakamoto_product_direct_rule_t.expression"),
                (c_combined_text.replace("uint8_t address[16], identity[256];", "uint8_t address[8], identity[256];", 1), "sakamoto_product_dns_endpoint_t.address"),
                (c_combined_text.replace("uint8_t name[SAKAMOTO_DOMAIN_NAME_BYTES];", "uint8_t name[128];", 1), "sakamoto_product_domain_entry_t.name"),
                (c_combined_text.replace("sakamoto_product_domain_entry_t entries[SAKAMOTO_DOMAIN_MAX_ENTRIES];", "sakamoto_product_domain_entry_t entries[64];", 1), "sakamoto_product_domains_t.entries"),
                (
                    c_combined_text.replace("uint8_t name[64];\n    uint8_t source[128];", "uint8_t name[128];\n    uint8_t source[64];", 1),
                    "sakamoto_product_source_metadata_t.name",
                ),
                # Swapped C address fields with identical total size (R18-M01 Counterexample B).
                (
                    c_combined_text.replace(
                        "uint8_t source_address[16], destination_address[16];",
                        "uint8_t destination_address[16], source_address[16];",
                        1,
                    ),
                    "ABI layout mismatch",
                ),
            ):
                mut_layouts = parse_c_struct_layouts(c_mut, c_all_macros)
                mut_arrays = parse_c_struct_arrays(
                    c_mut, c_all_macros, required_fields=expected_c_fields
                )
                neg_c_arr = check_native_sys_rules_parity(
                    native_rules_text, c_rule_macros, c_domain_macros, ipc_consts, mut_arrays, c_struct_layouts=mut_layouts
                )
                self.assertTrue(
                    any(expected_field in item for item in neg_c_arr),
                    f"expected C ABI mismatch containing {expected_field!r}, got: {neg_c_arr}",
                )
            # Positive control: valid multiline C array declaration must be accepted cleanly.
            c_multiline = c_combined_text.replace("uint8_t expression[64];", "uint8_t expression[\n    64\n];", 1)
            self.assertEqual(
                check_native_sys_rules_parity(
                    native_rules_text,
                    c_rule_macros,
                    c_domain_macros,
                    ipc_consts,
                    parse_c_struct_arrays(c_multiline, c_all_macros, required_fields=expected_c_fields),
                    c_struct_layouts=parse_c_struct_layouts(c_multiline, c_all_macros),
                ),
                [],
            )

            # c) IPC submodules: shadowed consts, `r#`, direct/indirect/lowercase `use ... as`, and owner escapes.
            for sub_name, decl, expected_tag in (
                ("document.rs", "const RULE_CONFIG_MAX_RULES: usize = 128;\n", "forbidden capacity const"),
                ("document.rs", "const MAX_RULE_IMPORT_BYTES: usize = 1024;\n", "forbidden capacity const"),
                ("direct.rs", "const RULE_EXPRESSION_MAX_BYTES: usize = 32;\n", "forbidden capacity const"),
                ("validation.rs", "const RULE_METADATA_NAME_BYTES: usize = 257usize;\n", "forbidden capacity const"),
                ("validation.rs", "const RULE_METADATA_NAME_BYTES: <Result<usize, ()> as IntoIterator>::Item = 128;\n", "forbidden capacity const"),
                ("validation.rs", "const r#RULE_METADATA_NAME_BYTES: usize = 257usize;\n", "forbidden capacity const"),
                ("validation.rs", "const DOMAIN_NAME_MAX_LEN: usize = 128;\n", "forbidden capacity const"),
                ("validation.rs", "use super::RULE_METADATA_SOURCE_BYTES as RULE_METADATA_NAME_BYTES;\n", "wrong capacity import alias"),
                ("validation.rs", "use super::foo_cap as RULE_METADATA_NAME_BYTES;\n", "wrong capacity import alias"),
                (
                    "validation.rs",
                    "use super::RULE_METADATA_SOURCE_BYTES as _SOURCE;\nuse self::_SOURCE as RULE_METADATA_NAME_BYTES;\n",
                    "indirect capacity import alias",
                ),
            ):
                fake_ipc = Path(tmp) / "ipc"
                (fake_ipc / "rule_model").mkdir(parents=True, exist_ok=True)
                for old in (fake_ipc / "rule_model").glob("*.rs"):
                    old.unlink()
                (fake_ipc / "rule_model.rs").write_text("pub const RULE_CONFIG_MAX_RULES: usize = 256;\n", encoding="utf-8")
                (fake_ipc / "rule_model" / sub_name).write_text(decl, encoding="utf-8")
                neg_ipc = check_ui_and_core_submodules(ipc_dir=fake_ipc)
                self.assertTrue(
                    any(expected_tag in item and sub_name in item for item in neg_ipc),
                    f"expected {expected_tag!r} in {sub_name} for {decl!r}, got: {neg_ipc}",
                )

            # IPC owner checks: disallowed top-level MAX_RULES, generic types, static replacement, nested const block, cfg + core::primitive::usize.
            for owner_bad, expected_token in (
                (ipc_text + "\nmod x { const RULE_CONFIG_MAX_RULES: usize = 128; }\n", "nested capacity const"),
                (ipc_text + "\npub const MAX_RULES: usize = 128;\n", "disallowed owner capacity const MAX_RULES"),
                (ipc_text + "\npub const MAX_RULES: Result<usize, ()> = Ok(7);\n", "disallowed owner capacity const MAX_RULES"),
                (ipc_text + "\nconst OTHER: usize = { const RULE_CONFIG_MAX_RULES: usize = 128; RULE_CONFIG_MAX_RULES };\n", "nested capacity const RULE_CONFIG_MAX_RULES"),
                (
                    ipc_text.replace(
                        "pub const RULE_CONFIG_MAX_RULES: usize = 256;",
                        "pub static RULE_CONFIG_MAX_RULES: usize = 256;",
                        1,
                    ),
                    "non-const static",
                ),
            ):
                neg_owner = check_owner_no_nested_or_shadowed_capacities(
                    RUST_RULE_MODEL, owner_bad, allowed_names=ALLOWED_IPC_OWNER_CAPACITIES
                )
                self.assertTrue(
                    any(expected_token in item for item in neg_owner),
                    f"expected {expected_token!r} in IPC owner violations, got: {neg_owner}",
                )
            with self.assertRaises(ValueError):
                parse_rust_consts(
                    ipc_text.replace(
                        "pub const RULE_CONFIG_MAX_RULES: usize = 256;",
                        "pub static RULE_CONFIG_MAX_RULES: usize = 256;",
                        1,
                    ),
                    required_names={"RULE_CONFIG_MAX_RULES"},
                )
            cfg_masked_ipc = ipc_text.replace(
                "pub const RULE_METADATA_NAME_BYTES: usize = 64;",
                "#[cfg(test)]\npub const RULE_METADATA_NAME_BYTES: usize = 64;\n"
                "#[cfg(not(test))]\npub const RULE_METADATA_NAME_BYTES: core::primitive::usize = 128;",
                1,
            )
            with self.assertRaises(ValueError):
                parse_rust_consts(cfg_masked_ipc, required_names={"RULE_METADATA_NAME_BYTES"})
            self.assertTrue(
                any("cfg-gated capacity const RULE_METADATA_NAME_BYTES" in item
                    for item in check_owner_no_nested_or_shadowed_capacities(RUST_RULE_MODEL, cfg_masked_ipc))
            )
            ipc_owner_masked = ipc_text.replace(
                "pub const RULE_CONFIG_MAX_RULES: usize = 256;",
                "mod old { pub const RULE_CONFIG_MAX_RULES: usize = 256; }\npub const RULE_CONFIG_MAX_RULES: usize = 256 + 1;",
                1,
            )
            with self.assertRaises(ValueError):
                parse_rust_consts(ipc_owner_masked, required_names={"RULE_CONFIG_MAX_RULES"})

            # d) Additional workspace crates (e.g. product-store) including `r#` raw identifiers.
            for decl in ("pub const MAX_RULES: usize = 256usize;\n", "const r#RULE_CONFIG_MAX_RULES: usize = 128;\n"):
                fake_crates = Path(tmp) / "crates"
                (fake_crates / "product-store/src").mkdir(parents=True, exist_ok=True)
                (fake_crates / "product-store/src/lib.rs").write_text(decl, encoding="utf-8")
                neg_ws = check_ui_and_core_submodules(crates_dir=fake_crates)
                self.assertTrue(
                    any("forbidden capacity const" in item and "product-store/src/lib.rs" in item for item in neg_ws),
                    f"expected workspace crate product-store violation {decl!r} to be rejected, got: {neg_ws}",
                )

    def test_fail_closed_parsers_reject_invalid_inputs_and_symlinks(self) -> None:
        self.assertEqual(
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 /* comment */\n"),
            {"SAKAMOTO_RULE_CONFIG_MAX_RULES": 256},
        )
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 /* base */ + 1 /* extra */\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 /* base\n */ + 1 /* extra */\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 \\\n + 1\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\f + 1\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\v + 1\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 /* unterminated\n")
        with self.assertRaises(ValueError):
            parse_c_struct_array_widths(
                "typedef struct { uint8_t expression[64][2]; } sakamoto_product_direct_rule_t;\n", {}
            )
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES (128 + 128)\n")
        with self.assertRaises(ValueError):
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_NEW (512 / 2)\n")
        with self.assertRaises(ValueError):
            parse_c_macros(
                "#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\n"
                "#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\n"
            )
        with self.assertRaises(ValueError):
            parse_c_macros(
                "#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\n",
                required_names={"SAKAMOTO_RULE_CONFIG_MAX_RULES", "SAKAMOTO_RULE_CONFIG_MAX_GROUPS"},
            )
        with self.assertRaises(ValueError):
            parse_rust_consts(
                "pub const RULE_CONFIG_MAX_RULES: usize = 256;\n"
                "pub const RULE_CONFIG_MAX_RULES: usize = 256;\n"
            )
        with self.assertRaises(ValueError):
            parse_rust_consts(
                "pub const RULE_CONFIG_MAX_RULES: usize = 256;\n",
                required_names={"RULE_CONFIG_MAX_RULES", "RULE_CONFIG_MAX_GROUPS"},
            )
        with self.assertRaises(ValueError):
            parse_rust_consts(
                "pub const RULE_METADATA_NAME_BYTES: core::primitive::usize = 128;\n",
                required_names={"RULE_METADATA_NAME_BYTES"},
            )
        # R20-M01 / Standards Minor 2 & Minor 3: combine domain+rule macros, establish clean positive baseline,
        # and assert every C packing/alignment modifier spelling fails specifically with unsupported modifier error.
        c_domain_text = read_regular_text(C_DOMAINS_HEADER)
        c_rule_text = read_regular_text(C_RULE_CONFIG_HEADER)
        c_combined_text = c_domain_text + "\n" + c_rule_text
        c_all_macros = {**parse_c_macros(c_domain_text), **parse_c_macros(c_rule_text)}
        baseline_layouts = parse_c_struct_layouts(c_combined_text, c_all_macros)
        self.assertEqual(len(baseline_layouts), len(ABI_STRUCT_PAIRS))
        for bad_c in (
            "#pragma pack(push, 1)\n" + c_combined_text + "\n#pragma pack(pop)\n",
            '_Pragma("pack(push,1)")\n' + c_combined_text + '\n_Pragma("pack(pop)")\n',
            c_combined_text.replace("typedef struct {", "typedef struct __attribute__((packed)) {", 1),
            c_combined_text.replace("uint8_t expression[", "_Alignas(64) uint8_t expression[", 1),
        ):
            with self.assertRaisesRegex(ValueError, "unsupported C ABI layout modifier"):
                parse_c_struct_layouts(bad_c, c_all_macros)
        # Negative control on compile-time C11 _Static_assert parity: mutating an offset must fail.
        abi_test_orig = read_regular_text(C_HOST_FIXTURE_ABI_TEST)
        self.assertEqual(verify_compile_time_c_abi_assertions(baseline_layouts, abi_test_orig), [])
        tampered_abi = abi_test_orig.replace(
            "sizeof (sakamoto_product_direct_rule_t) == 184U",
            "sizeof (sakamoto_product_direct_rule_t) == 180U",
            1,
        )
        self.assertNotEqual(tampered_abi, abi_test_orig)
        self.assertTrue(
            any("sizeof(sakamoto_product_direct_rule_t)" in v for v in verify_compile_time_c_abi_assertions(baseline_layouts, tampered_abi))
        )
        rust_native_text = read_regular_text(NATIVE_SYS_RULES_RS)
        for bad_rust in (
            rust_native_text.replace(
                "#[repr(C)]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct SourceMetadata {",
                "#[repr(C)]\n#[repr(align(128))]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct SourceMetadata {",
                1,
            ),
            rust_native_text.replace(
                "#[repr(C)]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct SourceMetadata {",
                "#[repr(C, packed)]\n#[derive(Clone, Copy, Debug, PartialEq, Eq)]\npub struct SourceMetadata {",
                1,
            ),
        ):
            self.assertNotEqual(bad_rust, rust_native_text)
            with self.assertRaises(ValueError):
                parse_rust_repr_c_struct_layouts(bad_rust)

        with tempfile.TemporaryDirectory(prefix="s371-parity-symlink-") as tmp:
            target = Path(tmp) / "real.h"
            target.write_text("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\n", encoding="utf-8")
            link = Path(tmp) / "link.h"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                read_regular_text(link)


if __name__ == "__main__":
    unittest.main()
