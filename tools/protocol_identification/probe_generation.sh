#!/usr/bin/env bash

# Read-only source-tree hashing and file-counting helpers shared by active S61
# protocol-identification inventory scripts (see tools/protocol_identification/README.md).

protocol_identification_probe_source_tree_sha256() {
    local search_root="$1"
    (
        cd -- "$search_root" || exit 1
        find . -type f -print0 | sort -z | xargs -0 -r sha256sum
    ) | sha256sum | awk '{print $1}'
}

protocol_identification_probe_count_matching_sources() {
    local search_root="$1"
    local pattern="$2"
    find "$search_root" -type f -path "$pattern" | wc -l | tr -d ' '
}
