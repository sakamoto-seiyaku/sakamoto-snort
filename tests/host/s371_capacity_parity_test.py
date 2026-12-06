#!/usr/bin/env python3
"""SAKAMOTO-371 cross-language capacity & protocol parity guard.

Verifies fail-closed parity between VPP C header macros
(`src/product/include/sakamoto_product_rule_config.h`,
`src/product/include/sakamoto_product_domains.h`) and the unified Rust constants
in `crates/control-ipc/src/rule_model.rs`, and guards against duplicate rule
model structs or capacity literals reappearing in `crates/sakamoto-ui` or
`crates/product-core`.
"""
from __future__ import annotations

from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
C_RULE_CONFIG_HEADER = ROOT / "src/product/include/sakamoto_product_rule_config.h"
C_DOMAINS_HEADER = ROOT / "src/product/include/sakamoto_product_domains.h"
RUST_RULE_MODEL = ROOT / "crates/control-ipc/src/rule_model.rs"
UI_RULES_RS = ROOT / "crates/sakamoto-ui/src/rules.rs"
UI_IPC_RS = ROOT / "crates/sakamoto-ui/src/ipc.rs"
CORE_RULE_CONFIG_RS = ROOT / "crates/product-core/src/rule_config.rs"
CORE_RULE_IMPORT_RS = ROOT / "crates/product-core/src/rule_import.rs"

_C_DEFINE_RE = re.compile(r"^\s*#\s*define\s+(SAKAMOTO_[A-Z0-9_]+)\s+(.+)$")
_C_TRAILING_COMMENT_RE = re.compile(r"(?:\s*(?://[^\r\n]*|/\*.*?\*/))+\s*$")
_C_INT_LITERAL_RE = re.compile(
    r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:[uU]?[lL]{0,2}|[lL]{0,2}[uU]?)$"
)
_C_STDINT_MACRO_RE = re.compile(
    r"^UINT(?:8|16|32|64)_C\(\s*([^()\s]+)\s*\)$"
)
_RUST_CONST_RE = re.compile(
    r"^\s*pub\s+const\s+([A-Z0-9_]+)\s*:\s*(?:usize|u8|u16|u32|u64)\s*=\s*([0-9_xXa-fA-F]+)\s*;\s*(?://.*)?$"
)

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
    """Fail-closed parser for C `#define SAKAMOTO_* <int>` object-like macros."""
    macros: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _C_DEFINE_RE.match(line)
        if not match:
            continue
        name = match.group(1)
        raw_value = _C_TRAILING_COMMENT_RE.sub("", match.group(2)).strip()
        # Ignore header include guards (e.g. `#define SAKAMOTO_PRODUCT_*_H`)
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
    """Fail-closed parser for Rust `pub const NAME: <int_ty> = <int>;` definitions."""
    consts: dict[str, int] = {}
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _RUST_CONST_RE.match(line)
        if not match:
            continue
        name, raw_value = match.group(1), match.group(2)
        value = int(raw_value.replace("_", ""), 0)
        if name in consts:
            raise ValueError(
                f"duplicate Rust const {name} at line {lineno} (prev={consts[name]}, new={value})"
            )
        consts[name] = value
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
            required_names={r_name for _, r_name in RULE_CONFIG_MACRO_MAP + DOMAIN_MACRO_MAP},
        )

        # Ensure NO new SAKAMOTO_RULE_CONFIG_MAX_* macro in C can slip past without a Rust constant.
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

        # Check all mapped rule_config and DNS macros.
        for c_name, rust_name in RULE_CONFIG_MACRO_MAP:
            self.assertEqual(
                rust_consts[rust_name],
                c_rule_macros[c_name],
                f"mismatch for {c_name} ({c_rule_macros[c_name]}) vs {rust_name} ({rust_consts[rust_name]})",
            )

        # Check all mapped domain macros.
        for c_name, rust_name in DOMAIN_MACRO_MAP:
            self.assertEqual(
                rust_consts[rust_name],
                c_domain_macros[c_name],
                f"mismatch for {c_name} ({c_domain_macros[c_name]}) vs {rust_name} ({rust_consts[rust_name]})",
            )

        # Explicit sanity anchor for core 256 / 64 / 512 / 128 capacities.
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_RULES"], 256)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_GROUPS"], 64)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_EDGES"], 512)
        self.assertEqual(rust_consts["RULE_CONFIG_MAX_BINDINGS"], 128)
        self.assertEqual(rust_consts["DOMAIN_MAX_LISTS"], 64)
        self.assertEqual(rust_consts["DOMAIN_MAX_ENTRIES"], 256)

    def test_no_duplicate_rule_models_or_capacity_literals_in_ui_and_core(self) -> None:
        ui_rules = read_regular_text(UI_RULES_RS)
        ui_ipc = read_regular_text(UI_IPC_RS)
        core_cfg = read_regular_text(CORE_RULE_CONFIG_RS)
        core_import = read_regular_text(CORE_RULE_IMPORT_RS)

        forbidden_ui_rules = (
            "pub struct RuleDocument",
            "pub struct RuleEntry",
            "pub struct DomainList",
            "pub struct DirectRuleFields",
            "pub fn describe_vpp_result(",
            "fn validate_cidr_token(",
            "pub const MAX_RULES: usize = 256;",
            "pub const MAX_GROUPS: usize = 64;",
            "pub const MAX_EDGES: usize = 512;",
            "pub const MAX_BINDINGS: usize = 128;",
        )
        for pattern in forbidden_ui_rules:
            self.assertNotIn(
                pattern,
                ui_rules,
                f"duplicate rule definition {pattern!r} reappeared in {UI_RULES_RS}",
            )

        forbidden_ui_ipc = (
            "pub struct DnsUpstreamState",
            "fn check_vpp_reply_status(",
            "fn parse_dns_state(",
            "if result == 2",
        )
        for pattern in forbidden_ui_ipc:
            self.assertNotIn(
                pattern,
                ui_ipc,
                f"duplicate untyped IPC parser {pattern!r} reappeared in {UI_IPC_RS}",
            )

        self.assertNotIn(
            "pub const MAX_CONFIG_RULES: usize = 256;",
            core_cfg,
            f"hardcoded MAX_CONFIG_RULES literal reappeared in {CORE_RULE_CONFIG_RS}",
        )
        for pattern in ("struct Document", "struct Rule {", "enum ListSyntax"):
            self.assertNotIn(
                pattern,
                core_import,
                f"duplicate private rule model {pattern!r} reappeared in {CORE_RULE_IMPORT_RS}",
            )

    def test_fail_closed_parsers_reject_invalid_inputs_and_symlinks(self) -> None:
        self.assertEqual(
            parse_c_macros("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256 /* comment */\n"),
            {"SAKAMOTO_RULE_CONFIG_MAX_RULES": 256},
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

        with tempfile.TemporaryDirectory(prefix="s371-parity-symlink-") as tmp:
            target = Path(tmp) / "real.h"
            target.write_text("#define SAKAMOTO_RULE_CONFIG_MAX_RULES 256\n", encoding="utf-8")
            link = Path(tmp) / "link.h"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                read_regular_text(link)


if __name__ == "__main__":
    unittest.main()
