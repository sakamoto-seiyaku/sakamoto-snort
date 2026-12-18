"""Equivalence checks for Host CTest cases delegated to Cargo."""
from pathlib import Path
import re
import shlex
import tomllib

from check_inventory import ROOT
from planner import Job, RUST, fixture_env


def validate_delegation(case):
    name = case["name"]
    args = case.get("command", [])
    props = {p["name"]: p["value"] for p in case["properties"]}
    allowed = {"PYTHONDONTWRITEBYTECODE=1", *(f"{k}={v}" for k, v in fixture_env().items())}
    if (props.get("DISABLED") or set(props.get("ENVIRONMENT", [])) - allowed
            or not args or Path(args[0]).name != "bash"):
        raise ValueError(f"disabled or unsupported Rust delegation: {name}")
    if name == "sakamoto-product-core-profile-contract":
        if args[1:] != [str(ROOT/"tests/host/product_core_profile_contract.sh")]:
            raise ValueError(f"wrong release profile contract: {name}")
        return
    targets = {
        "sakamoto-control-ipc-protocol": ["-p", "sakamoto-control-ipc", "--test", "protocol"],
        "sakamoto-product-control-socket": ["-p", "sakamoto-product-host", "--features",
                                            "test-fault-hooks", "--test", "control_socket"],
    }
    # Match the generated bash -c wrapper too: $2 must be this workspace's
    # manifest, and extra filters/profile switches would change the contract.
    expected = ["exec", "env", "CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$1}", "cargo", "test",
                "--locked", "--offline", "--manifest-path", "$2", *targets[name]]
    if (len(args) != 6 or args[1] != "-c" or args[5] != str(ROOT/"Cargo.toml")
            or shlex.split(args[2]) != expected):
        raise ValueError(f"CTest delegation mismatch for {name}: expected {targets[name]}, got {args}")


def fault_tests():
    for path in (ROOT/"crates").glob("*/tests/**/*.rs"):
        text = path.read_text()
        for attrs, name in re.findall(
                r"((?:#\[[^\n]*\]\s*(?://[^\n]*\n\s*)*)+)(?:pub\s+)?(?:async\s+)?fn\s+(\w+)\(", text):
            if ('#[cfg(feature = "test-fault-hooks")]' in attrs and "#[test]" in attrs
                    and "#[ignore" not in attrs):
                yield path.stem, name


def passed_tests(output):
    seen = set()
    target = ""
    for line in output.splitlines():
        if line.lstrip().startswith("Running "):
            match = re.search(r"Running (?:.*?/)?tests/([\w-]+)\.rs ", line)
            target = match[1] if match else ""
        elif match := re.fullmatch(r"test (?:\w+::)*(\w+) \.\.\. ok", line):
            seen.add((target, match[1]))
    return seen


def verify_hooks(output):
    expected = set(fault_tests())
    if len(expected) < 5:
        return "fault hook coverage below frozen floor"
    seen = passed_tests(output)
    if not any(target == "control_socket" for target, _ in seen):
        return "missing control_socket feature run"
    missing = expected-seen
    return f"hooks not executed: {sorted(missing)}" if missing else ""


# Only this short-lived child owns its selected slot. The scheduler and its siblings
# never inherit its lock, and #125 and s359 start after its exit.
CARGO_SLOT = r"""
set -euo pipefail
source tools/product/build-cache.sh
slot=cargo/host
profile=host-regression
if [[ "$0" == release-cfg ]]; then
    slot=cargo/host-release-cfg
    profile=host-release-cfg
fi
product_open_build_cache "$PWD" "$slot" "" "profile=$profile" \
    "cargo=$(cargo --version)" "rustc=$(rustc --version)"
sakamoto_configure_rust_build_env host
trap product_close_build_cache EXIT
export CARGO_TARGET_DIR="$PRODUCT_BUILD_CACHE_DIR"
"$@"
"""


RELEASE_PACKAGES = ("sakamoto-product-core", "sakamoto-product-runtime-ffi")
RELEASE_CHECK = r"""
set -euo pipefail
for package in "$@"; do
    for edges in normal,build,dev normal,build; do
        graph=$(cargo tree --offline --locked -p "$package" --edges "$edges" --format '{p} {f}')
        if [[ -z "$graph" || "$graph" == *test-fault-hooks* ]]; then
            echo "invalid feature graph for $package ($edges): $graph" >&2
            exit 1
        fi
    done
    cfg=$(cargo rustc --offline --locked --release -p "$package" --lib -- --print cfg)
    if ! grep -Fxq 'panic="abort"' <<<"$cfg"; then
        echo "release $package must compile with panic=abort" >&2
        exit 1
    fi
    echo "$package: panic=abort, no test-fault-hooks"
done
"""


def verify_release(log):
    for package in RELEASE_PACKAGES:
        if f"{package}: panic=abort, no test-fault-hooks" not in log.splitlines():
            return f"missing release verification for {package}"
    return ""


def rust_jobs():
    profiles = tomllib.loads((ROOT/"Cargo.toml").read_text())["profile"]
    profile = ["--profile", "host-hooks"] if "host-hooks" in profiles else []
    test = ["cargo", "test", "--offline", "--locked", "--color", "never"]
    packages = []
    for path in sorted((ROOT/"crates").glob("*/Cargo.toml")):
        manifest = tomllib.loads(path.read_text())
        if "test-fault-hooks" in manifest.get("features", {}):
            packages.extend(["-p", manifest["package"]["name"]])
    commands = {
        "workspace": [*test, "--workspace", "--all-targets"],
        "doc": [*test, "--workspace", "--doc"],
        "hooks": [*test, *packages, *profile, "--features", "test-fault-hooks", "--all-targets",
                  "--", "--format", "pretty"],
        "release-cfg": ["bash", "-c", RELEASE_CHECK, "release-cfg", *RELEASE_PACKAGES],
    }
    if "sakamoto-product-host" not in packages:
        raise ValueError("control_socket package missing test-fault-hooks")
    for name in RUST:
        verify = None
        if name == "workspace":
            verify = lambda log: "" if any(t == "protocol" for t, _ in passed_tests(log)) else "missing protocol run"
        elif name == "hooks":
            verify = verify_hooks
        elif name == "release-cfg":
            verify = verify_release
        yield Job(name, ["bash", "-c", CARGO_SLOT, name, *commands[name]],
                  600, 5, 40, after=() if name == "workspace" else ("workspace",),
                  group="cargo", verify=verify)
