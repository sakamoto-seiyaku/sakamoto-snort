#!/usr/bin/env python3
"""Generate SAKAMOTO Application Protocol Catalog constants from the TSV source."""

from __future__ import annotations

import argparse
import json
import re
from dataclasses import dataclass
from pathlib import Path


SOURCE = Path("resources/application-protocol-catalog/catalog.tsv")


@dataclass(frozen=True)
class Entry:
    id: int
    key: str
    status: str
    category: str
    migration_aliases: tuple[str, ...]
    provider_aliases: tuple[str, ...]
    display_name: str

    @property
    def const_name(self) -> str:
        return re.sub(r"[^A-Za-z0-9]+", "_", self.key).upper()


def split_list(value: str) -> tuple[str, ...]:
    if value == "-":
        return ()
    return tuple(part.strip() for part in value.split(",") if part.strip())


def parse_catalog(path: Path) -> list[Entry]:
    entries: list[Entry] = []
    ids: set[int] = set()
    keys: set[str] = set()
    aliases: set[str] = set()
    provider_aliases: set[str] = set()
    key_re = re.compile(r"^[a-z0-9][a-z0-9-]*$")
    provider_re = re.compile(r"^[a-z0-9][a-z0-9-]*:[a-z0-9][a-z0-9-]*$")
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 7:
                raise ValueError(f"{path}:{line_no}: expected 7 tab-separated columns")
            entry = Entry(
                id=int(parts[0]),
                key=parts[1],
                status=parts[2],
                category=parts[3],
                migration_aliases=split_list(parts[4]),
                provider_aliases=split_list(parts[5]),
                display_name=parts[6],
            )
            if entry.id in ids:
                raise ValueError(f"{path}:{line_no}: duplicate protocol id {entry.id}")
            ids.add(entry.id)
            if not key_re.match(entry.key):
                raise ValueError(f"{path}:{line_no}: key must be lowercase symbolic")
            if entry.key in keys:
                raise ValueError(f"{path}:{line_no}: duplicate protocol key {entry.key}")
            keys.add(entry.key)
            if entry.status not in ("active", "reserved"):
                raise ValueError(f"{path}:{line_no}: unsupported status {entry.status}")
            if entry.status == "active" and entry.category == "-":
                raise ValueError(f"{path}:{line_no}: active entry must have a category")
            if entry.status == "reserved":
                if entry.category != "-" or entry.migration_aliases or entry.provider_aliases:
                    raise ValueError(f"{path}:{line_no}: reserved entries carry no metadata")
            for alias in entry.migration_aliases:
                if not key_re.match(alias):
                    raise ValueError(f"{path}:{line_no}: migration alias must be lowercase")
                if alias in keys or alias in aliases:
                    raise ValueError(f"{path}:{line_no}: duplicate migration alias {alias}")
                aliases.add(alias)
            for alias in entry.provider_aliases:
                if not provider_re.match(alias):
                    raise ValueError(f"{path}:{line_no}: provider alias must be provider:key")
                if alias in provider_aliases:
                    raise ValueError(f"{path}:{line_no}: duplicate provider alias {alias}")
                provider_aliases.add(alias)
            entries.append(entry)
    return sorted(entries, key=lambda entry: entry.id)


def active(entries: list[Entry]) -> list[Entry]:
    return [entry for entry in entries if entry.status == "active"]


def categories(entries: list[Entry]) -> dict[str, list[Entry]]:
    grouped: dict[str, list[Entry]] = {}
    for entry in active(entries):
        grouped.setdefault(entry.category, []).append(entry)
    return {name: sorted(values, key=lambda entry: entry.id) for name, values in sorted(grouped.items())}


def write_java(entries: list[Entry], out_root: Path) -> None:
    path = out_root / "app/android-runtime/src/main/java/com/sakamoto/snort/androidruntime/ApplicationProtocolCatalog.java"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: list[str] = [
        "package com.sakamoto.snort.androidruntime;",
        "",
        "import java.util.ArrayList;",
        "import java.util.Collections;",
        "import java.util.LinkedHashMap;",
        "import java.util.List;",
        "import java.util.Map;",
        "",
        "/** Generated from resources/application-protocol-catalog/catalog.tsv. */",
        "public final class ApplicationProtocolCatalog {",
        "    public static final int CATALOG_VERSION = 1;",
        "    private ApplicationProtocolCatalog() {}",
        "",
        "    public static final class Entry {",
        "        public final int id;",
        "        public final String key;",
        "        public final String status;",
        "        public final String category;",
        "        public final String displayName;",
        "",
        "        private Entry(int id, String key, String status, String category, String displayName) {",
        "            this.id = id;",
        "            this.key = key;",
        "            this.status = status;",
        "            this.category = category;",
        "            this.displayName = displayName;",
        "        }",
        "",
        "        public boolean active() {",
        "            return \"active\".equals(status);",
        "        }",
        "    }",
        "",
    ]
    for entry in entries:
        lines.append(f"    public static final int ID_{entry.const_name} = {entry.id};")
    lines.extend([
        "    public static final int ID_ECH_SEEN = 3001;",
        "    public static final int ID_QUIC_V2_SEEN = 3002;",
        "    public static final int ID_GRPC_SEEN = 3003;",
        "    public static final int BIT_ECH_SEEN = 43;",
        "    public static final int BIT_QUIC_V2_SEEN = 44;",
        "    public static final int BIT_GRPC_SEEN = 45;",
        "    public static final int PROTOCOL_BITMAP_BITS = 46;",
        "",
        "    private static final Entry[] ENTRIES = new Entry[] {",
    ])
    for entry in entries:
        category = "" if entry.category == "-" else entry.category
        lines.append(
            f"        new Entry({entry.id}, \"{entry.key}\", \"{entry.status}\", "
            f"\"{category}\", \"{entry.display_name}\"),"
        )
    lines.extend([
        "    };",
        "",
        "    private static final Map<String, Entry> BY_KEY = buildByKey();",
        "    private static final Map<String, Entry> BY_MIGRATION_ALIAS = buildMigrationAliases();",
        "    // Legacy provider alias lookup retained strictly for migration normalization;",
        "    // never expose raw provider aliases (e.g. lpi:*) in catalog listings or UI.",
        "    private static final Map<String, Entry> BY_PROVIDER_ALIAS = buildProviderAliases();",
        "    private static final Map<String, List<Integer>> CATEGORY_EXPANSIONS = buildCategories();",
        "",
        "    public static Entry byKey(String key) {",
        "        return BY_KEY.get(key);",
        "    }",
        "",
        "    public static Entry byMigrationAlias(String alias) {",
        "        return BY_MIGRATION_ALIAS.get(alias);",
        "    }",
        "",
        "    /** Migration-only normalizer for legacy provider aliases (e.g. {@code lpi:*}). */",
        "    public static Entry byProviderAlias(String alias) {",
        "        return BY_PROVIDER_ALIAS.get(alias);",
        "    }",
        "",
        "    public static List<Integer> expandCategory(String category) {",
        "        List<Integer> ids = CATEGORY_EXPANSIONS.get(category);",
        "        return ids == null ? Collections.emptyList() : ids;",
        "    }",
        "",
        "    public static List<Entry> entries() {",
        "        List<Entry> copy = new ArrayList<Entry>();",
        "        Collections.addAll(copy, ENTRIES);",
        "        return Collections.unmodifiableList(copy);",
        "    }",
        "",
        "    /** Active SVI L7 catalog entries (43 protocols) suitable for UI/API catalog display. */",
        "    public static List<Entry> activeEntries() {",
        "        List<Entry> active = new ArrayList<Entry>();",
        "        for (Entry entry : ENTRIES) {",
        "            if (entry.active()) {",
        "                active.add(entry);",
        "            }",
        "        }",
        "        return Collections.unmodifiableList(active);",
        "    }",
        "",
        "    private static Map<String, Entry> buildByKey() {",
        "        Map<String, Entry> byKey = new LinkedHashMap<String, Entry>();",
        "        for (Entry entry : ENTRIES) {",
        "            byKey.put(entry.key, entry);",
        "        }",
        "        return Collections.unmodifiableMap(byKey);",
        "    }",
        "",
        "    private static Map<String, Entry> buildMigrationAliases() {",
        "        Map<String, Entry> aliases = new LinkedHashMap<String, Entry>();",
    ])
    for entry in entries:
        for alias in entry.migration_aliases:
            lines.append(f"        aliases.put(\"{alias}\", BY_KEY.get(\"{entry.key}\"));")
    lines.extend([
        "        return Collections.unmodifiableMap(aliases);",
        "    }",
        "",
        "    private static Map<String, Entry> buildProviderAliases() {",
        "        Map<String, Entry> aliases = new LinkedHashMap<String, Entry>();",
    ])
    for entry in entries:
        for alias in entry.provider_aliases:
            lines.append(f"        aliases.put(\"{alias}\", BY_KEY.get(\"{entry.key}\"));")
    lines.extend([
        "        return Collections.unmodifiableMap(aliases);",
        "    }",
        "",
        "    private static Map<String, List<Integer>> buildCategories() {",
        "        Map<String, List<Integer>> categories = new LinkedHashMap<String, List<Integer>>();",
    ])
    for category, values in categories(entries).items():
        ids = ", ".join(str(entry.id) for entry in values)
        lines.append(f"        categories.put(\"{category}\", immutableIds(new int[] {{{ids}}}));")
    lines.extend([
        "        return Collections.unmodifiableMap(categories);",
        "    }",
        "",
        "    private static List<Integer> immutableIds(int[] values) {",
        "        List<Integer> ids = new ArrayList<Integer>();",
        "        for (int value : values) {",
        "            ids.add(Integer.valueOf(value));",
        "        }",
        "        return Collections.unmodifiableList(ids);",
        "    }",
        "}",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def write_c(entries: list[Entry], out_root: Path) -> None:
    # The product packet domain is C. Bit positions are a build-local projection;
    # only stable catalog IDs cross management/storage boundaries.
    values = list(active(entries))
    if len(values) > 64:
        raise ValueError("protocol fact bitset requires an explicit capacity revision")
    path = out_root / "src/product/core/recognition/product_protocol_catalog.h"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["/* Generated from resources/application-protocol-catalog/catalog.tsv. */",
             "#ifndef PRODUCT_PROTOCOL_CATALOG_H", "#define PRODUCT_PROTOCOL_CATALOG_H",
             "#include <stdint.h>", "#include <string.h>",
             f"#define PRODUCT_PROTOCOL_CATALOG_COUNT {len(values)}U",
             "#define PRODUCT_PROTOCOL_BIT_ECH_SEEN 43U",
             "#define PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN 44U",
             "#define PRODUCT_PROTOCOL_BIT_GRPC_SEEN 45U",
             "#define PRODUCT_PROTOCOL_ID_ECH_SEEN 3001U",
             "#define PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN 3002U",
             "#define PRODUCT_PROTOCOL_ID_GRPC_SEEN 3003U",
             "#define PRODUCT_PROTOCOL_FLAG_ECH_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_ECH_SEEN)",
             "#define PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN)",
             "#define PRODUCT_PROTOCOL_FLAG_GRPC_SEEN (UINT64_C (1) << PRODUCT_PROTOCOL_BIT_GRPC_SEEN)",
             "#define PRODUCT_PROTOCOL_BITMAP_BITS 46U",
             "#define PRODUCT_PROTOCOL_BITMAP_MASK ((UINT64_C (1) << PRODUCT_PROTOCOL_BITMAP_BITS) - 1U)",
             "static inline uint64_t product_protocol_bit (uint32_t id)", "{", "  switch (id) {"]
    for bit, entry in enumerate(values):
        lines.append(f"    case {entry.id}: return UINT64_C (1) << {bit};")
    lines += [
        "    case PRODUCT_PROTOCOL_ID_ECH_SEEN: return PRODUCT_PROTOCOL_FLAG_ECH_SEEN;",
        "    case PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN: return PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN;",
        "    case PRODUCT_PROTOCOL_ID_GRPC_SEEN: return PRODUCT_PROTOCOL_FLAG_GRPC_SEEN;",
        "    default: return 0;", "  }", "}",
        "static inline const char *product_protocol_key (uint32_t id)", "{", "  switch (id) {",
    ]
    for entry in values:
        lines.append(f'    case {entry.id}: return "{entry.key}";')
    lines += [
        '    case PRODUCT_PROTOCOL_ID_ECH_SEEN: return "ech-seen";',
        '    case PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN: return "quic-v2-seen";',
        '    case PRODUCT_PROTOCOL_ID_GRPC_SEEN: return "grpc-seen";',
        '    default: return "";', "  }", "}",
        "static inline uint32_t product_protocol_id_at (unsigned bit)", "{",
        "  static const uint32_t ids[] = { " + ", ".join(str(e.id) for e in values) + " };",
        "  if (bit < PRODUCT_PROTOCOL_CATALOG_COUNT) return ids[bit];",
        "  if (bit == PRODUCT_PROTOCOL_BIT_ECH_SEEN) return PRODUCT_PROTOCOL_ID_ECH_SEEN;",
        "  if (bit == PRODUCT_PROTOCOL_BIT_QUIC_V2_SEEN) return PRODUCT_PROTOCOL_ID_QUIC_V2_SEEN;",
        "  if (bit == PRODUCT_PROTOCOL_BIT_GRPC_SEEN) return PRODUCT_PROTOCOL_ID_GRPC_SEEN;",
        "  return 0;", "}",
        "static inline uint32_t product_protocol_provider_id (const char *alias)", "{",
        "  if (!alias) return 0;",
    ]
    for entry in values:
        for alias in entry.provider_aliases:
            lines.append(f'  if (!strcmp (alias, "{alias}")) return {entry.id};')
    lines += ["  return 0;", "}", "#endif", ""]
    path.write_text("\n".join(lines), encoding="utf-8")


def write_rust(entries: list[Entry], out_root: Path) -> None:
    path = out_root / "generated/rust/application_protocol_catalog.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "// Generated from resources/application-protocol-catalog/catalog.tsv.",
        "",
        "pub const APPLICATION_PROTOCOL_CATALOG_VERSION: u32 = 1;",
        "pub const APPLICATION_PROTOCOL_BIT_ECH_SEEN: u32 = 43;",
        "pub const APPLICATION_PROTOCOL_BIT_QUIC_V2_SEEN: u32 = 44;",
        "pub const APPLICATION_PROTOCOL_BIT_GRPC_SEEN: u32 = 45;",
        "pub const APPLICATION_PROTOCOL_ID_ECH_SEEN: u32 = 3001;",
        "pub const APPLICATION_PROTOCOL_ID_QUIC_V2_SEEN: u32 = 3002;",
        "pub const APPLICATION_PROTOCOL_ID_GRPC_SEEN: u32 = 3003;",
        "pub const APPLICATION_PROTOCOL_BITMAP_BITS: u32 = 46;",
        "",
    ]
    for entry in entries:
        lines.append(f"pub const APPLICATION_PROTOCOL_ID_{entry.const_name}: u32 = {entry.id};")
    lines.extend([
        "",
        "#[derive(Clone, Copy, Debug, Eq, PartialEq)]",
        "pub struct ApplicationProtocolEntry {",
        "    pub id: u32,",
        "    pub key: &'static str,",
        "    pub status: &'static str,",
        "    pub category: &'static str,",
        "    pub migration_aliases: &'static [&'static str],",
        "}",
        "",
        "pub const APPLICATION_PROTOCOL_CATALOG: &[ApplicationProtocolEntry] = &[",
    ])
    for entry in entries:
        category = "" if entry.category == "-" else entry.category
        aliases = ", ".join(f'"{alias}"' for alias in entry.migration_aliases)
        lines.append(
            f"    ApplicationProtocolEntry {{ id: {entry.id}, key: \"{entry.key}\", "
            f"status: \"{entry.status}\", category: \"{category}\", "
            f"migration_aliases: &[{aliases}] }},"
        )
    lines.extend([
        "];",
        "",
    ])
    path.write_text("\n".join(lines), encoding="utf-8")


def write_schema(entries: list[Entry], out_root: Path) -> None:
    path = out_root / "docs/api/application-protocol-catalog.schema.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    keys = [entry.key for entry in active(entries)]
    cats = list(categories(entries).keys())
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sakamoto.local/schema/application-protocol-catalog.v1.json",
        "title": "Sakamoto Application Protocol Catalog v1",
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "protocolKey": {
                "type": "string",
                "enum": keys,
                "description": "Stable ApplicationProtocolKey used by authoring/import/export/API.",
            },
            "category": {
                "type": "string",
                "enum": cats,
                "description": "Authoring/presentation selector expanded to exact protocol IDs at Apply.",
            },
        },
        "oneOf": [{"required": ["protocolKey"]}, {"required": ["category"]}],
    }
    path.write_text(json.dumps(schema, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_all(entries: list[Entry], out_root: Path) -> None:
    write_java(entries, out_root)
    write_c(entries, out_root)
    write_rust(entries, out_root)
    write_schema(entries, out_root)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", default=str(SOURCE))
    parser.add_argument("--out-root", default=".")
    args = parser.parse_args()
    write_all(parse_catalog(Path(args.source)), Path(args.out_root))


if __name__ == "__main__":
    main()
