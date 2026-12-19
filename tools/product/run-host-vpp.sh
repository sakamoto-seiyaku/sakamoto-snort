#!/usr/bin/env bash
set -euo pipefail

# Launch only the real pinned VPP binary and the single product plugin. The
# caller supplies the already verified artifact produced by
# build-host-artifact.sh; this script never substitutes a fixture runtime.

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$repo_root/tools/product/path-helpers.sh"
product_prepare_build_output || exit 2
artifact_root="$(product_validate_artifact_root \
  "${PRODUCT_ARTIFACT_DIR:-$repo_root/build-output/product-vpp-host}")" || exit 2
runtime_dir="$(product_validate_runtime_root \
  "${PRODUCT_RUNTIME_DIR:-$repo_root/build-output/product-vpp-runtime}")" || exit 2
vpp_bin="$artifact_root/bin/vpp"
plugin_dir="$artifact_root/lib/vpp_plugins"
core_bin="$artifact_root/bin/sakamoto-product-core-host"
generation="${PRODUCT_GENERATION:-1}"
worker_count="${PRODUCT_WORKER_COUNT:-}"
worker_cpus="${PRODUCT_WORKER_CPUS:-}"
main_cpu="${PRODUCT_MAIN_CPU:-}"
manifest="$artifact_root/product-vpp-artifact.properties"
artifact_marker="$artifact_root/.sakamoto-product-artifact"
source_manifest="$repo_root/src/product/vpp/product-vpp-artifact.properties"
pin_file="$repo_root/src/product/vpp/pinned-vpp-revision.txt"

if [[ -n "${VPP_BIN:-}" &&
      "$(product_canonical_for_write "$VPP_BIN")" != "$vpp_bin" ]]; then
  echo "VPP_BIN must resolve to the executable inside the verified artifact" >&2
  exit 2
fi
if [[ -n "${PRODUCT_PLUGIN_DIR:-}" &&
      "$(product_canonical_for_write "$PRODUCT_PLUGIN_DIR")" != "$plugin_dir" ]]; then
  echo "PRODUCT_PLUGIN_DIR must resolve to the verified artifact plugin directory" >&2
  exit 2
fi

manifest_value() {
  local manifest_file="$1"
  local key="$2"
  awk -F= -v key="$key" '$1 == key { print substr($0, index($0, "=") + 1); exit }' \
    "$manifest_file"
}

if [[ ! -f "$manifest" || -L "$manifest" || ! -f "$source_manifest" ||
      ! -f "$pin_file" ]]; then
  echo "verified Product VPP artifact manifest is missing" >&2
  exit 2
fi
if [[ ! -f "$artifact_marker" || -L "$artifact_marker" ||
      "$(tr -d '\r\n' < "$artifact_marker")" != \
        "sakamoto-product-artifact-root-v1" ]]; then
  echo "artifact root is not marked as a validated product build" >&2
  exit 2
fi
expected_revision="$(tr -d '[:space:]' < "$pin_file")"
for key in \
  artifact.id vpp.source.url vpp.revision product.abi.version \
  product.api.version product.api.crc product.api.identity product.plugin \
  product.plugin.allowlist product.adapter.available product.protection.running \
  control.transport control.sessions.per.generation control.buffers; do
  expected_value="$(manifest_value "$source_manifest" "$key")"
  actual_value="$(manifest_value "$manifest" "$key")"
  if [[ -z "$expected_value" || "$actual_value" != "$expected_value" ]]; then
    echo "artifact manifest identity mismatch for $key" >&2
    exit 2
  fi
done
if [[ "$(manifest_value "$manifest" vpp.revision)" != "$expected_revision" ]]; then
  echo "artifact VPP revision does not match the pinned revision" >&2
  exit 2
fi
if [[ "$(manifest_value "$manifest" source.revision)" != "$expected_revision" ]]; then
  echo "artifact source revision provenance is missing or mismatched" >&2
  exit 2
fi
if [[ "$(manifest_value "$manifest" product.plugin)" != product_core_plugin.so ||
      "$(manifest_value "$manifest" product.plugin.allowlist)" != product_core_plugin.so ]]; then
  echo "artifact plugin identity is not the product_core_plugin allowlist" >&2
  exit 2
fi

if [[ -z "$vpp_bin" || -L "$vpp_bin" || ! -x "$vpp_bin" ]]; then
  echo "VPP_BIN must name the verified pinned official VPP executable" >&2
  exit 2
fi
if [[ -L "$core_bin" || ! -x "$core_bin" ]]; then
  echo "artifact is missing the Rust Product Core Host binary" >&2
  exit 2
fi
if [[ -L "$plugin_dir" || ! -d "$plugin_dir" ||
      -L "$plugin_dir/product_core_plugin.so" ||
      ! -f "$plugin_dir/product_core_plugin.so" ]]; then
  echo "product plugin directory is missing product_core_plugin.so" >&2
  exit 2
fi
mapfile -t plugin_entries < <(find "$plugin_dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
if [[ "${#plugin_entries[@]}" -ne 1 ||
      "${plugin_entries[0]:-}" != product_core_plugin.so ||
      ! -f "$plugin_dir/product_core_plugin.so" ]]; then
  echo "plugin allowlist violation; expected exactly product_core_plugin.so" >&2
  exit 2
fi
vpp_hash="$(manifest_value "$manifest" vpp.binary.sha256)"
plugin_hash="$(manifest_value "$manifest" product.plugin.sha256)"
if [[ ! "$vpp_hash" =~ ^[[:xdigit:]]{64}$ ||
      "$(sha256sum "$vpp_bin" | awk '{print $1}')" != "$vpp_hash" ]]; then
  echo "VPP executable hash does not match the artifact manifest" >&2
  exit 2
fi
if [[ ! "$plugin_hash" =~ ^[[:xdigit:]]{64}$ ||
      "$(sha256sum "$plugin_dir/product_core_plugin.so" | awk '{print $1}')" != "$plugin_hash" ]]; then
  echo "product plugin hash does not match the artifact manifest" >&2
  exit 2
fi
rust_hash="$(manifest_value "$manifest" rust.core.sha256)"
if [[ ! "$rust_hash" =~ ^[[:xdigit:]]{64}$ ||
      "$(sha256sum "$core_bin" | awk '{print $1}')" != "$rust_hash" ]]; then
  echo "Rust Product Core hash does not match the artifact manifest" >&2
  exit 2
fi
generated_api="$artifact_root/share/vpp/api/plugins/product_core.api.json"
generated_api_hash="$(manifest_value "$manifest" generated.api.sha256)"
if [[ ! -f "$generated_api" || -L "$generated_api" ||
      ! "$generated_api_hash" =~ ^[[:xdigit:]]{64}$ ||
      "$(sha256sum "$generated_api" | awk '{print $1}')" != "$generated_api_hash" ]]; then
  echo "generated product API hash does not match the artifact manifest" >&2
  exit 2
fi
libraries_manifest_name="$(manifest_value "$manifest" vpp.libraries.sha256)"
if [[ "$libraries_manifest_name" != vpp-libraries.sha256 ]]; then
  echo "artifact VPP library provenance manifest is missing" >&2
  exit 2
fi
libraries_manifest="$artifact_root/$libraries_manifest_name"
if [[ ! -f "$libraries_manifest" ]]; then
  echo "artifact VPP library provenance file is missing" >&2
  exit 2
fi
expected_library_names=()
while IFS= read -r library_line; do
  if [[ ! "$library_line" =~ ^([[:xdigit:]]{64})[[:space:]][[:space:]](lib[A-Za-z0-9._+-]+)$ ]]; then
    echo "artifact VPP library provenance has an unsafe entry" >&2
    exit 2
  fi
  expected_library_names+=("${BASH_REMATCH[2]}")
  resolved_library="$(realpath -e -- "$artifact_root/lib/${BASH_REMATCH[2]}")" || exit 2
  product_require_within "$artifact_root" "$resolved_library" || exit 2
done < "$libraries_manifest"
mapfile -t actual_library_names < <(
  find "$artifact_root/lib" -mindepth 1 -maxdepth 1 \
    \( -type f -o -type l \) -name 'lib*.so*' -printf '%f\n' | LC_ALL=C sort)
if [[ "${expected_library_names[*]:-}" != "${actual_library_names[*]:-}" ||
      "${#expected_library_names[@]}" -eq 0 ]]; then
  echo "artifact VPP library set differs from its provenance manifest" >&2
  exit 2
fi
if ! (cd "$artifact_root/lib" && sha256sum -c "$libraries_manifest" >/dev/null); then
  echo "artifact VPP library hash verification failed" >&2
  exit 2
fi
if [[ ! "$generation" =~ ^[1-9][0-9]*$ ]]; then
  echo "PRODUCT_GENERATION must be a positive decimal integer" >&2
  exit 2
fi
if [[ -n "$worker_count" && ! "$worker_count" =~ ^[1-9][0-9]*$ ]]; then
  echo "PRODUCT_WORKER_COUNT must be a positive decimal integer" >&2
  exit 2
fi
if [[ -n "$worker_cpus" ]]; then
  if [[ -z "$worker_count" || ! "$worker_cpus" =~ ^[0-9]+(,[0-9]+)*$ ||
        ! "$main_cpu" =~ ^[0-9]+$ ]]; then
    echo "PRODUCT_WORKER_CPUS requires PRODUCT_WORKER_COUNT and decimal PRODUCT_MAIN_CPU" >&2
    exit 2
  fi
  IFS=, read -r -a selected_worker_cpus <<< "$worker_cpus"
  if [[ "${#selected_worker_cpus[@]}" -ne "$worker_count" ]]; then
    echo "PRODUCT_WORKER_CPUS count must equal PRODUCT_WORKER_COUNT" >&2
    exit 2
  fi
fi

mkdir -p "$runtime_dir"
if find "$runtime_dir" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
  echo "runtime directory is not empty; clean residue before starting a new generation" >&2
  exit 2
fi
config="$(product_validate_owned_child "$runtime_dir" startup.conf)" || exit 2
api_socket="$(product_validate_owned_child "$runtime_dir" api.sock)" || exit 2
cli_socket="$(product_validate_owned_child "$runtime_dir" cli.sock)" || exit 2
owner_pid="$(product_validate_owned_child "$runtime_dir" owner.pid)" || exit 2
generation_marker="$(product_validate_owned_child "$runtime_dir" generation)" || exit 2
printf '%s\n' "$$" > "$owner_pid"
printf '%s\n' "$generation" > "$generation_marker"
cpu_config=""
if [[ -n "$worker_count" ]]; then
  if [[ -n "$worker_cpus" ]]; then
    cpu_config="cpu { main-core $main_cpu workers $worker_count ordered-workers $worker_cpus }"
  else
    cpu_config="cpu { workers $worker_count }"
  fi
fi
cat > "$config" <<EOF
$cpu_config
unix {
  nodaemon
  cli-no-pager
  poll-sleep-usec 0
  runtime-dir $runtime_dir
  cli-listen $cli_socket
}
socksvr {
  socket-name $api_socket
}
plugins {
  path $plugin_dir
  plugin default { disable }
  plugin product_core_plugin.so { enable }
}
EOF

export SAKAMOTO_PRODUCT_GENERATION="$generation"
if [[ -n "$worker_count" && -z "${SAKAMOTO_PRODUCT_OWNER_COUNT:-}" ]]; then
  export SAKAMOTO_PRODUCT_OWNER_COUNT="$worker_count"
fi
# Policy images survive runtime-directory cleanup and profile generations.
# Callers may select another explicit persistent directory for isolated acceptance.
rule_config_dir="${PRODUCT_RULE_CONFIG_DIR:-$repo_root/build-output/product-rule-config}"
mkdir -p "$rule_config_dir/skimg2"
chmod 750 "$rule_config_dir/skimg2"
SAKAMOTO_PRODUCT_SKIMG2_DIR="${SAKAMOTO_PRODUCT_SKIMG2_DIR:-$(realpath -e -- "$rule_config_dir/skimg2")}"
export SAKAMOTO_PRODUCT_SKIMG2_DIR
if [[ -n "${SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH:-}" ]]; then
  export SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH
fi
export LD_LIBRARY_PATH="$artifact_root/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
exec "$vpp_bin" -c "$config"
