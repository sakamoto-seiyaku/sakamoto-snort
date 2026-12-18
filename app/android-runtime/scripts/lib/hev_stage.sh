#!/usr/bin/env bash
# Sourced by build-debug-apk.sh; the caller owns stage locks and cleanup.

# HEV is statically linked by the VPP plugin target. Never stage a separate
# HEV build tree or DSO; only its notices accompany the plugin in the APK.
validate_plugin_distribution() {
  local product_stage_candidate="$1"
  local forbidden_stage_path stage_path
  # Audit the distribution closure, not temporary compiler inputs. The pinned
  # owner-inline HEV fork is linked into the allowlisted Product plugin; its
  # source/archive build tree is not an APK payload or an external HEV DSO.
  # The persistent compilation cache is outside the candidate distribution.
  # Never delete it during stage publication or a failed build's cleanup.
  forbidden_stage_path=""
  while IFS= read -r -d '' stage_path; do
    case "${stage_path,,}" in
      *poc*|*experiment*|*fixture*|*hev*|*sucre*)
        forbidden_stage_path="$stage_path"
        die "retired or POC artifact entered product stage: $forbidden_stage_path"
        ;;
    esac
  done < <(cd "$product_stage_candidate" && find . -mindepth 1 -print0)
}

stage_hev_notices() {
  local repo_root="$1" payload_assets="$2"
  PYTHONDONTWRITEBYTECODE=1 python3 -B "$repo_root/tools/product/hev-notices.py" --output "$payload_assets/hev-notices.txt"
}
