#!/usr/bin/env python3
"""Shared lifecycle and strict output parsing helpers for live VPP host tests."""
import re
import subprocess

_WATCHED_FIELD_RE = re.compile(r"^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$")


def require(condition: bool, message: str = "") -> None:
    if not condition:
        raise AssertionError(message or "requirement failed")


def parse_unique_kv_tokens(tokens: list[str], raw_line: str, *, forbid_topology_tags: bool = False) -> dict[str, str]:
    fields: dict[str, str] = {}
    for index, token in enumerate(tokens):
        require("=" in token, f"expected key=value token {token!r} in line: {raw_line}")
        key, value = token.split("=", 1)
        require(bool(key), f"empty key in token {token!r} in line: {raw_line}")
        if forbid_topology_tags and index > 0:
            require(
                not key.startswith("topology."),
                f"unexpected embedded topology tag {key!r} in line: {raw_line}",
            )
        require(key not in fields, f"duplicate key {key!r} in line: {raw_line}")
        fields[key] = value
    return fields


def parse_unique_kv_lines(text: str, *, watched_prefixes: tuple[str, ...] = ("query.",)) -> dict[str, str]:
    """Parse single-field `key=value` lines and reject duplicates or malformed watched records."""
    fields: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        tokens = line.split()
        for token in tokens[1:]:
            lhs = token.split("=", 1)[0]
            require(
                not any(lhs.startswith(prefix) for prefix in watched_prefixes),
                f"unexpected non-leading watched token {token!r} in line: {raw}",
            )
        matched_prefix = next((p for p in watched_prefixes if line.startswith(p)), None)
        if matched_prefix is None and "=" in line:
            lhs = line.split("=", 1)[0].strip()
            matched_prefix = next((p for p in watched_prefixes if lhs.startswith(p)), None)
        if matched_prefix is not None:
            require("=" in line, f"malformed watched line without '=': {raw}")
            require(not any(ch.isspace() for ch in line), f"malformed watched line with whitespace: {raw}")
            key, value = line.split("=", 1)
            suffix = key[len(matched_prefix):]
            require(
                bool(_WATCHED_FIELD_RE.fullmatch(suffix)),
                f"malformed watched field name {key!r} in line: {raw}",
            )
            require(key not in fields, f"duplicate key {key!r} in output:\n{text}")
            fields[key] = value
            continue
        if "=" in line and not any(ch.isspace() for ch in line):
            key, value = line.split("=", 1)
            require(bool(key), f"empty key in line: {raw}")
            require(key not in fields, f"duplicate key {key!r} in output:\n{text}")
            fields[key] = value
    return fields


def parse_labeled_topology(text: str):
    """Strictly parse `show product topology` records by exact leading record tag.

    Rejects duplicate record tags, duplicate keys within a record, unexpected
    `topology.*` tags, malformed tag tokens (e.g. `topology.main=unexpected`),
    embedded `topology.*` tags inside any record, and non-topology prefixes
    before `topology.*` fields.
    """
    summary = None
    main_rec = None
    tun_io = None
    owners: dict[int, dict[str, str]] = {}
    for raw in text.splitlines():
        tokens = raw.split()
        if not tokens:
            continue
        head = tokens[0]
        if not head.startswith("topology."):
            for token in tokens[1:]:
                key = token.split("=", 1)[0]
                require(not key.startswith("topology."),
                        f"non-topology prefix before {key!r} in line: {raw}")
            continue
        if head.startswith("topology.profile="):
            require(summary is None, f"duplicate topology.profile record:\n{text}")
            summary = parse_unique_kv_tokens(tokens, raw, forbid_topology_tags=True)
        elif head == "topology.main":
            require(main_rec is None, f"duplicate topology.main record:\n{text}")
            for token in tokens[1:]:
                key = token.split("=", 1)[0]
                require(not key.startswith("topology."),
                        f"unexpected embedded topology tag {key!r} in line: {raw}")
            main_rec = parse_unique_kv_tokens(tokens[1:], raw)
        elif head.startswith("topology.tun_io_lane="):
            require(tun_io is None, f"duplicate topology.tun_io_lane record:\n{text}")
            tun_io = parse_unique_kv_tokens(tokens, raw, forbid_topology_tags=True)
        elif head.startswith("topology.owner="):
            rec = parse_unique_kv_tokens(tokens, raw, forbid_topology_tags=True)
            owner_id = int(rec["topology.owner"])
            require(owner_id not in owners, f"duplicate topology.owner={owner_id}:\n{text}")
            owners[owner_id] = rec
        else:
            raise AssertionError(f"unexpected topology record tag {head!r} in line: {raw}")
    return summary, main_rec, tun_io, owners


def stop_process(process, *, timeout: float = 5, allowed_returncodes=(0,)) -> int:
    """Terminate a child with bounded SIGKILL fallback and enforce clean exit status."""
    process.terminate()
    try:
        rc = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=timeout)
        raise
    if rc is None:
        rc = process.returncode
    require(
        rc in allowed_returncodes,
        f"unexpected VPP exit code {rc!r} (allowed: {allowed_returncodes!r})",
    )
    return rc
