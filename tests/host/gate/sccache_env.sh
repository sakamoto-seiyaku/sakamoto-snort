#!/usr/bin/env bash
# Shared sccache configuration and persistent-TMPDIR daemon startup for host test entrypoints.

sakamoto_start_configured_sccache() {
    local repo_root="$1"
    # shellcheck source=tools/product/toolchain-env.sh
    source "$repo_root/tools/product/toolchain-env.sh"
    sakamoto_configure_sccache
    if [[ -n "${SAKAMOTO_SCCACHE_WRAPPER:-}" ]]; then
        local start_out=""
        if ! start_out="$(env TMPDIR="${SAKAMOTO_SCCACHE_TMPDIR:-/tmp}" \
            "$SAKAMOTO_SCCACHE_WRAPPER" --start-server 2>&1)"; then
            case "$start_out" in
                *"already running"*|*"Address in use"*) ;;
                *)
                    echo "sakamoto: sccache --start-server failed: $start_out" >&2
                    return 1
                    ;;
            esac
        fi
    fi
}
