#!/usr/bin/env python3
"""Single Host resource pool. Execute CTest's effective commands, not competing -j pools."""
from collections import Counter
import ctypes
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import time

from artifact import artifact_lock_path, verified_artifact
from check_inventory import (
    ANDROID_SUITE, DELEGATED, TREES, ROOT, compare, inventory,
    load_fixture_manifest, required_results,
)
from check_boundaries import bytecode
from check_runtime_compilation import discover_path_tools
from planner import Job, RUST, cache_jobs, ctest_jobs, delegation_result, supplements
from rust_gate import rust_jobs, validate_delegation

BUDGET = 12


def signal_group(process, sig):
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        pass


def supervise_live(command):
    # A private Linux subreaper owns even double-forked/setsid descendants.
    # The inherited publication lock stays here, never in the test itself.
    pr_set_child_subreaper = 36
    if ctypes.CDLL(None, use_errno=True).prctl(pr_set_child_subreaper, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "cannot supervise live descendants")
    interrupted = 0

    def stop(signum, frame):
        nonlocal interrupted
        interrupted = signum

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, stop)
    pid = os.getpid()
    children = Path(f"/proc/{pid}/task/{pid}/children")
    children.read_text()  # Fail before launch if child enumeration is unavailable.
    proc = subprocess.Popen(command, close_fds=True)
    try:
        while not interrupted:
            try:
                return proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
        return 128 + interrupted
    finally:
        # Only signal unreaped direct children: their PIDs cannot be reused.
        # Killing each generation reparents its children to this supervisor.
        while True:
            try:
                if os.waitpid(-1, os.WNOHANG)[0]:
                    continue
            except ChildProcessError:
                break
            for child in children.read_text().split():
                os.kill(int(child), signal.SIGKILL)
            time.sleep(0.01)


def lock_artifact(path):
    lock = artifact_lock_path(path)
    fd = os.open(lock, os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
            raise ValueError(f"unsafe artifact lock: {lock}")
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if not os.path.samestat(info, lock.lstat()):
            raise ValueError(f"replaced artifact lock: {lock}")
        verified_artifact(path)
        return fd
    except BaseException:
        os.close(fd)
        raise


def reap(processes):
    # Leaders can exit while descendants ignore TERM. Kill the group even then.
    for proc in processes:
        signal_group(proc, signal.SIGTERM)
    if processes:
        time.sleep(0.25)
    for proc in processes:
        if not getattr(proc, "live_supervisor", False):
            signal_group(proc, signal.SIGKILL)
        proc.wait()


S363_JOB = "tests/host/s363_host_gate_and_hygiene_test.py"


def gate_notes(output):
    notes = []
    for line in output.splitlines():
        if line.startswith("GATE_NOTE:"):
            note = line.partition(":")[2].strip()
            if note and note not in notes:
                notes.append(note)
    return "; ".join(notes)


def inject_fixtures_out(command, fixtures_file):
    if "--" not in command:
        return command
    if not any(str(arg).endswith("check_runtime_compilation.py") for arg in command):
        return command
    idx = command.index("--")
    return [*command[:idx], "--fixtures-out", str(fixtures_file), *command[idx:]]


class Pool:
    def __init__(self, directory):
        self.directory = directory
        self.results = {}
        self.executed = set()
        self.observed_fixtures = set()
        self.audited_pass_jobs = 0
        self.interrupted = 0

    def stop(self, signum, frame):
        self.interrupted = signum

    def report(self, name, status, reason="", elapsed=0):
        self.results[name] = status
        print(json.dumps(dict(test=name, status=status, seconds=round(elapsed, 3), detail=reason)),
              flush=True)

    def report_android_suite(self, data):
        name, status, detail = delegation_result(data, self.executed, self.results)
        self.report(name, status, detail)
        if status == "PASS":
            self.executed.add(name)

    def check_coverage(self, data, manifest_path=None):
        missing = required_results(data).union(RUST) - (self.executed & self.results.keys())
        problems = []
        if missing:
            problems.append("not executed: " + ", ".join(sorted(missing)))
        audit_name, expected_gate, _ = load_fixture_manifest(manifest_path)
        if not audit_name or not expected_gate:
            problems.append("missing generator-agnostic fixtures/manifest.json")
        elif self.audited_pass_jobs == 0:
            problems.append("no audited runtime jobs completed")
        else:
            missing_fixtures = []
            for name, kind in sorted(expected_gate.items()):
                required_event = ("dlopen" if kind == "shared" else "exec", name)
                if required_event not in self.observed_fixtures:
                    missing_fixtures.append(f"{name}({required_event[0]})")
            if missing_fixtures:
                problems.append("missing executed fixtures: " + ", ".join(missing_fixtures))
        detail = "; ".join(problems) if problems else f"fixtures_executed={len(expected_gate)}/{len(expected_gate)}"
        self.report("coverage", "FAIL" if problems else "PASS", detail)

    def run(self, jobs, expand=None):
        pending, running = [], {}
        names = set(self.results)

        def enqueue(batch):
            for job in batch:
                if job.name in names or not 1 <= job.tokens <= BUDGET or job.timeout <= 0:
                    raise ValueError(f"duplicate job or invalid resource request: {job.name}")
                names.add(job.name)
                pending.append(job)
            pending.sort(key=lambda job: -job.cost)

        enqueue(jobs)
        try:
            while pending or running:
                if self.interrupted:
                    raise SystemExit(128+self.interrupted)
                for proc, (job, start, log) in list(running.items()):
                    elapsed = time.monotonic()-start
                    # Keep the zombie leader as our PGID reservation until
                    # every group signal is sent, including on normal exit.
                    exited = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                    if exited is None and elapsed < job.timeout:
                        continue
                    if exited is None:
                        reap([proc])
                        status, reason = "TIMEOUT", f"{job.timeout}s"
                    else:
                        signal_group(proc, signal.SIGKILL)
                        code = proc.wait()
                        status = "PASS" if code == 0 else "BLOCKED" if code == 77 else "FAIL"
                        reason = "" if code == 0 else f"exit {code}"
                    del running[proc]
                    if status != "BLOCKED":
                        self.executed.add(job.name)
                    output = log.read_text(errors="replace")
                    if status == "PASS":
                        if re.search(r"(?m)^(?:.*: )?SKIP\b|^OK \(skipped=", output):
                            status, reason = "FAIL", "undeclared skip"
                        elif job.verify:
                            reason = job.verify(output)
                            if reason:
                                status = "FAIL"
                    if status == "PASS":
                        fixtures_file = Path(str(log) + ".fixtures")
                        if any(str(arg).endswith("check_runtime_compilation.py") for arg in job.command) and job.name != S363_JOB:
                            self.audited_pass_jobs += 1
                            if fixtures_file.is_file():
                                for line in fixtures_file.read_text(errors="replace").splitlines():
                                    if "\t" in line:
                                        kind, name = line.split("\t", 1)
                                        if kind in {"exec", "dlopen"} and name.strip():
                                            self.observed_fixtures.add((kind, name.strip()))
                        note = gate_notes(output)
                        if note:
                            reason = f"{reason}; {note}" if reason else note
                    if status != "PASS" and output:
                        print(output[-4000:], file=sys.stderr)
                    self.report(job.name, status, reason, elapsed)
                    if expand and status == "PASS":
                        enqueue(expand(job.name))
                free = BUDGET - sum(job.tokens for job, _, _ in running.values())
                groups = Counter(job.group for job, _, _ in running.values())
                for job in pending.copy():
                    if self.interrupted:
                        break
                    if job.tokens > free or not all(n in self.results for n in job.after):
                        continue
                    if job.group and groups[job.group] >= {"python": 4, "java": 2}.get(job.group, 1):
                        continue
                    pending.remove(job)
                    if job.blocked:
                        self.report(job.name, "BLOCKED", job.blocked)
                        continue
                    log = self.directory / f"{len(self.results)+len(running)}.log"
                    command = job.command
                    if job.name != S363_JOB:
                        command = inject_fixtures_out(command, Path(str(log) + ".fixtures"))
                    lock_fd = None
                    if job.group == "live":
                        try:
                            lock_fd = lock_artifact(job.env["SAKAMOTO_CORE_HOST_ARTIFACT"])
                        except (ValueError, KeyError, OSError) as exc:
                            self.report(job.name, "BLOCKED", str(exc))
                            continue
                        command = [sys.executable, "-B", Path(__file__).resolve(), "--live", *command]
                    try:
                        with log.open("wb") as stream:
                            proc = subprocess.Popen(command, cwd=job.cwd, start_new_session=True,
                                                    env={**os.environ, **job.env}, stdout=stream,
                                                    pass_fds=() if lock_fd is None else (lock_fd,),
                                                    stderr=subprocess.STDOUT)
                            proc.live_supervisor = lock_fd is not None
                    except OSError as exc:
                        self.report(job.name, "FAIL", str(exc))
                        continue
                    finally:
                        if lock_fd is not None:
                            os.close(lock_fd)
                    running[proc] = (job, time.monotonic(), log)
                    free -= job.tokens
                    groups[job.group] += 1
                if running:
                    time.sleep(0.02)
                elif pending and not self.interrupted and not any(
                        all(n in self.results for n in j.after) for j in pending):
                    raise ValueError("unresolved job dependency")
        finally:
            reap(running)


def unshare_reason():
    if not shutil.which("unshare") or not shutil.which("ip"):
        return "unshare -rn requires unshare and ip"
    try:
        result = subprocess.run(["unshare", "-rn", "true"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return str(exc)
    return "" if not result.returncode else "unshare -rn: "+result.stderr.strip()


def main():
    directory = Path(sys.argv[1])
    tmp = Path(os.environ["TMPDIR"])
    pool = Pool(directory)
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, pool.stop)
    os.environ.update(SAKAMOTO_REQUIRE_EXEC_AUDIT="1", PYTHONDONTWRITEBYTECODE="1", PYTHONOPTIMIZE="0", CARGO_BUILD_JOBS="5",
                      RUST_TEST_THREADS="5", CMAKE_BUILD_PARALLEL_LEVEL="5")
    discovered_tools, cacheable_tools = discover_path_tools()
    if cacheable_tools:
        os.environ["SAKAMOTO_AUDIT_PATH_KEY"] = os.environ.get("PATH", "")
        os.environ["SAKAMOTO_AUDIT_PATH_TOOLS"] = os.pathsep.join(sorted(discovered_tools))
    else:
        os.environ.pop("SAKAMOTO_AUDIT_PATH_KEY", None)
        os.environ.pop("SAKAMOTO_AUDIT_PATH_TOOLS", None)
    data = inventory()
    existing = set(bytecode())
    jobs = [*rust_jobs(), *cache_jobs()]
    for tree, build in TREES.items():
        cmd = ["cmake", "--build", build, "--parallel", "5"]
        if tree == "root" and "add_custom_target(sakamoto-host-gate)" in (ROOT/"CMakeLists.txt").read_text():
            cmd.extend(["--target", "sakamoto-host-gate"])
        # HEV runtime tests also require the root tree's prebuilt exec auditor.
        jobs.append(Job("build:"+tree, cmd, 600, 5, 95, group="ninja",
                        after=("build:root",) if tree == "hev" else ()))
    for variant in ("debug", "release-candidate"):
        jobs.append(Job("java:"+variant, ["bash", "app/android-runtime/scripts/build-debug-apk.sh",
                                         "--check-java"], 120, 2, 60, group="java",
                        env={"ANDROID_RUNTIME_BUILD_VARIANT": variant,
                             "JAVA_TOOL_OPTIONS": os.getenv("JAVA_TOOL_OPTIONS", "")+" -XX:ActiveProcessorCount=2"}))
    registered = {}

    def parse(tree, output):
        try:
            cases = json.loads(output)["tests"]
            issues = list(compare(tree, [c["name"] for c in cases], data[tree].keys()))
            if issues:
                return "; ".join(issues)
            if tree == "root":
                delegated = data.get("android_delegation", {}).get(ANDROID_SUITE, [])
                for case in cases:
                    if "root:"+case["name"] in delegated:
                        args = case.get("command", [])
                        if (len(args) != 2 or Path(args[0]).name != "bash"
                                or args[1] != str(ROOT/data["root"][case["name"]])):
                            return "Android delegation mismatch: "+case["name"]
                    if case["name"] in DELEGATED:
                        validate_delegation(case)
            registered[tree] = cases
            return ""
        except (ValueError, KeyError, TypeError) as exc:
            return str(exc)

    try:
        artifact = verified_artifact()
        live_reason = ""
        print(f"Host artifact: {artifact}", flush=True)
    except (ValueError, KeyError, OSError) as exc:
        artifact, live_reason = None, str(exc)
    namespace = unshare_reason()

    # Release each tree's effective cases as soon as its build finishes.
    def expand(name):
        phase, _, tree = name.partition(":")
        if phase == "build":
            yield Job("discover:"+tree, ["ctest", "--test-dir", TREES[tree], "--show-only=json-v1"],
                      30, cost=105, verify=lambda log: parse(tree, log))
        elif phase == "discover":
            yield from ctest_jobs(tree, registered[tree], artifact, live_reason, namespace, tmp)
            if tree == "root":
                yield from supplements(data, registered[tree], artifact, live_reason, tmp)

    pool.run(jobs, expand)
    for tree in TREES:
        if tree not in registered:
            for name in data[tree]:
                if tree != "root" or name not in DELEGATED:
                    pool.report(f"{tree}:{name}", "BLOCKED", "build/discovery failed")
    if "root" not in registered:
        pool.run(supplements(data, [], None, "build/discovery failed", tmp))
    for name, responsibilities in DELEGATED.items():
        if "root" not in registered or not set(responsibilities) <= pool.executed:
            pool.report("root:"+name, "BLOCKED", "delegation not verified")
            continue
        status = next((pool.results[r] for r in responsibilities if pool.results[r] != "PASS"), "PASS")
        pool.report("root:"+name, status, "rust-delegated: "+", ".join(responsibilities))
        pool.executed.add("root:"+name)
    pool.report_android_suite(data)
    pool.check_coverage(data)
    artifacts = set(bytecode())
    pool.report("zero-bytecode", "FAIL" if artifacts else "PASS",
                "; ".join([f"new: {p}" for p in sorted(artifacts-existing)] +
                          [f"pre-existing: {p}" for p in sorted(artifacts & existing)]))
    if pool.interrupted:
        return 128 + pool.interrupted
    counts = Counter(pool.results.values())
    print(json.dumps({"summary": {k: counts[k] for k in ("PASS", "FAIL", "BLOCKED", "TIMEOUT")}}))
    if counts["PASS"] != len(pool.results):
        return 1
    print("Core regression (--host): PASS")
    return 0


if __name__ == "__main__":
    sys.exit(supervise_live(sys.argv[2:]) if sys.argv[1:2] == ["--live"] else main())
