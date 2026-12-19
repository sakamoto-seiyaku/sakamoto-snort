"""Map effective CTest and supplemental entries to one Host resource pool."""
from collections.abc import Callable
from dataclasses import dataclass, field
import os
from pathlib import Path
import shutil
import sys

from artifact import STAGE
from check_inventory import ANDROID_SUITE, android_delegates
from check_inventory import CACHE_TEST, HEAP, OPTIONAL_ROOT, DELEGATED, GATE, JAVA_CASES, ROOT, S359, S360, TREES, VAPI

CMAKE_ENV = ("cmake", "-E", "env")
STATIC = "sakamoto-product-static-reference-test"
LIVE = {"sakamoto-product-control-live", "sakamoto-product-unified-rule-runtime-contract"}
PYTHON = [sys.executable, "-B"]
RUST = ("workspace", "doc", "hooks", "release-cfg")


def fixture_env():
    return {"SAKAMOTO_HOST_FIXTURES_DIR": str(TREES["root"]/"fixtures")}


@dataclass
class Job:
    name: str
    command: list
    timeout: float
    tokens: int = 1
    cost: float = 1
    cwd: Path = ROOT
    env: dict = field(default_factory=fixture_env)
    after: tuple = ()
    group: str = ""
    blocked: str = ""
    verify: Callable[[str], str] | None = None


def cache_jobs():
    # Only the header-touch test needs the real cargo/host slot and idle C builds.
    yield Job(S359+":parallel", [*PYTHON, S359, "--group", "parallel"],
              300, cost=55, after=("build:root",), group="python")
    yield Job(S359, [*PYTHON, S359, "--group", "exclusive"], 300, 5, 50,
              after=(*RUST, *("build:"+tree for tree in TREES)), group="cargo")


def audited(job):
    options = ["--allow-javac"] if job.name == "root:sakamoto-android-runtime-teardown-contract" else []
    job.command = [*PYTHON, GATE/"check_runtime_compilation.py", *options, "--", *job.command]
    return job


def effective_command(args, env):
    # CMake's -E env wrapper is not a test. Apply its assignments directly so
    # even control-live never executes a build tool in the runtime phase.
    if (Path(args[0]).name, *args[1:3]) == CMAKE_ENV:
        args = args[3:]
        while args and "=" in args[0]:
            key, value = args[0].split("=", 1)
            env[key] = value
            args = args[1:]
        if not args:
            raise ValueError("empty CMake environment command")
    return args


def ctest_jobs(tree, registered, artifact, live_reason, namespace, tmp):
    # Run effective commands with the generated environment, cwd, preconditions
    # and deadlines. Concurrent CTest writers would share Testing/Temporary.
    for case in registered:
        name = case["name"]
        props = {p["name"]: p["value"] for p in case["properties"]}
        if tree == "root" and (name in DELEGATED or name in OPTIONAL_ROOT):
            continue
        unknown = props.keys() - {"WORKING_DIRECTORY", "ENVIRONMENT", "COST", "PROCESSORS", "LABELS",
                                  "TIMEOUT", "RESOURCE_LOCK", "REQUIRED_FILES", "SKIP_RETURN_CODE", "DISABLED"}
        if unknown or props.get("DISABLED") or not case.get("command"):
            yield Job(f"{tree}:{name}", [], 1, blocked=f"unsupported/disabled CTest {unknown}")
            continue
        env = dict(item.split("=", 1) for item in props.get("ENVIRONMENT", []))
        env.update(fixture_env(), TMPDIR=str(tmp))
        command = effective_command(case["command"], env)
        job = Job(f"{tree}:{name}", command, props.get("TIMEOUT", 120), int(props.get("PROCESSORS", 1)),
                  float(props.get("COST", 1)), Path(props.get("WORKING_DIRECTORY", TREES[tree])), env)
        if any(arg.endswith(".py") for arg in command):
            job.group = "python"
        if name == STATIC:
            job.cost, job.tokens, job.group = 100, 6, "reference"
            env["SAKAMOTO_STATIC_REF_WORKERS"] = "6"
            for variant in ("base", "prepared"):
                key = f"SAKAMOTO_POLICY_REF_{variant.upper()}_SO"
                env.setdefault(key, str(TREES["root"]/f"fixtures/libpolicy_reference_{variant}.so"))
        elif name == VAPI:
            job.tokens, job.group, job.after = 5, "cargo", RUST
        elif name == CACHE_TEST:
            job.tokens, job.group = 5, "ninja"
        elif name in JAVA_CASES or name == "sakamoto-android-runtime-teardown-contract":
            job.tokens, job.group = 2, "java"
        elif name in LIVE:
            job.tokens, job.group, job.blocked = 3, "live", live_reason
            if not job.blocked and len(os.sched_getaffinity(0)) < 3:
                job.blocked = "requires 3 Host CPUs"
            env.update(PRODUCT_ARTIFACT_DIR=str(artifact), SAKAMOTO_CORE_HOST_ARTIFACT=str(artifact),
                       SAKAMOTO_RULE_RUNTIME_EVIDENCE_DIR=str(tmp/"rule"),
                       SAKAMOTO_CONTROL_LIVE_OUTPUT=str(tmp/"ipc"))
        elif name == "sakamoto-product-vapi-callback-contract":
            env["SAKAMOTO_VAPI_TEST_SANITIZE"] = "all"
        elif name == "sakamoto-product-external-batch-test":
            source = STAGE/"source/src/vlib/buffer_funcs.c"
            if not source.is_file():
                job.blocked = f"missing {source}"
            env["SAKAMOTO_TEST_VPP_BUFFER_FUNCS"] = str(source)
            env["SAKAMOTO_REQUIRE_PINNED_VPP_ENQUEUE"] = "1"
        elif name in {"sakamoto-product-dns-coalescing-io-test", "sakamoto-product-root-dns-io-test",
                      "sakamoto-product-dns-authorization-test", "sakamoto-product-dns-idle-authorization-test",
                      "sakamoto-product-dns-doh-io-test", "sakamoto-product-dns-dot-io-test"}:
            if not namespace and shutil.which("ip"):
                job.command = [
                    "unshare", "-rn", "sh", "-c",
                    'ip link set lo up && exec "$@"',
                    "_", *command,
                ]
        elif name.startswith("sakamoto-product-root-dns-tcp-"):
            job.group = "dns-tcp"
        elif tree == "hev":
            if "progress" in name:
                job.cost = 45
            if "mdns" in name:
                job.group = "mdns"
                if not namespace and shutil.which("ip"):
                    job.command = [
                        "unshare", "-rn", "sh", "-c",
                        'ip link set lo up && ip route add 224.0.0.0/4 dev lo 2>/dev/null || true; exec "$@"',
                        "_", *command,
                    ]
            if any(arg.endswith("/run-hev-tcp-test.sh") for arg in command):
                job.blocked = namespace
        for path in props.get("REQUIRED_FILES", []):
            if not (job.cwd/path).is_file():
                job.blocked = "missing fixture "+path
        # S196 also invokes javac, but remains subject to native/Rust tool auditing.
        yield job if tree == "root" and name in {CACHE_TEST, VAPI, *JAVA_CASES} else audited(job)


def delegation_result(data, executed, results):
    try:
        jobs = android_delegates(data)
    except (ValueError, OSError) as exc:
        return ANDROID_SUITE, "FAIL", "delegated: "+str(exc)
    passed = all(job in executed and results.get(job) == "PASS" for job in jobs)
    return ANDROID_SUITE, "PASS" if passed else "FAIL", "delegated: "+", ".join(jobs)


def supplements(data, cases, artifact, live_reason, tmp):
    for row in data["files"]:
        if row["gate"] not in {"supplement", "host-live"} and row["path"] != S360:
            continue
        path = row["path"]
        python = path.endswith(".py")
        cmd = [*(PYTHON if python else ["bash"]), path]
        job = Job(path, cmd, 90, cost=30 if "s360_" in path else 4, group="python" if python else "")
        if "root-dns-libraries" in row["required_inputs"]:
            adapter = next((c for c in cases if c["name"] == "sakamoto-product-root-dns-adapter-test"), {})
            libs = [arg for arg in adapter.get("command", []) if arg.endswith(".a")]
            if len(libs) != 2:
                job.blocked = "root DNS adapter libraries unavailable"
            cmd.extend(libs)
        if row["gate"] == "host-live":
            cpus = 4 if "dedicated_io" in path else 2
            job.tokens, job.group, job.blocked = cpus, "live", live_reason
            if not job.blocked and len(os.sched_getaffinity(0)) < cpus:
                job.blocked = f"requires {cpus} Host CPUs"
            if not job.blocked and not (STAGE/"source/build-root/install-vpp-native/vpp/bin/vppctl").is_file():
                job.blocked = "missing staged vppctl"
            job.env.update(PRODUCT_ARTIFACT_DIR=str(artifact), SAKAMOTO_CORE_HOST_ARTIFACT=str(artifact))
            cmd.extend(["--artifact", str(artifact)])
            if path == HEAP:
                cmd.extend(["--vpp-prefix", STAGE/"source/build-root/install-vpp-native/vpp",
                            "--output", tmp/"client-heap"])
                job.timeout = 270
                # The positive lifecycle is separate from the six default probes.
                yield audited(Job(path+":positive", [*cmd[:-1], tmp/"client-heap-positive", "--positive-only"],
                                  120, cpus, group="live", env=job.env.copy(), blocked=job.blocked))
            else:
                cmd.extend(["--stage", STAGE, "--output", tmp/("vpn" if "dedicated_io" in path else "owner")])
        yield job if path == S360 else audited(job)
    for path, role in data["android"].items():
        if role == "java":
            yield Job(path, ["bash", path], 120, 2, group="java")
        elif role == "supplement":
            yield audited(Job(path, ["bash", path], 60))
    yield audited(Job("inventory", [*PYTHON, GATE/"check_inventory.py"], 30, group="python"))
    # B01 invokes metadata and B05 invokes the C11 compiler: explicit build checks.
    yield Job("boundaries", [*PYTHON, GATE/"check_boundaries.py", "--mode=strict", "--self-test"],
              120, group="cargo", after=(*RUST, S359))
