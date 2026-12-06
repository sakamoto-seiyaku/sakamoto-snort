#!/usr/bin/env python3
"""Host-side tests for SAKAMOTO-360 cross-worktree device lease locks and s59 backup guardrails."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[2]
LOCK_HELPER_PATH = ROOT / "tests/device/helpers/device_lock.py"
S59_SCRIPT = ROOT / "tests/device/s59-v1-release-acceptance.py"
S332_SCRIPT = ROOT / "tests/device/s332-debug-query.py"
S344_SCRIPT = ROOT / "tests/device/s344-control-ipc.py"
CORE_REGRESSION_SCRIPT = ROOT / "tests/run-core-regression.sh"


def load_lock_helper():
    if not LOCK_HELPER_PATH.is_file():
        raise FileNotFoundError(f"missing device lock helper: {LOCK_HELPER_PATH}")
    spec = importlib.util.spec_from_file_location("sakamoto_device_lock", LOCK_HELPER_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


class DeviceLockResolutionAndConcurrencyTests(unittest.TestCase):
    def test_lock_dir_resolution_precedence(self):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            explicit_dir = tmp_path / "explicit-locks"
            xdg_runtime = tmp_path / "xdg-runtime"
            xdg_runtime.mkdir(mode=0o700)
            xdg_cache = tmp_path / "xdg-cache"
            fake_home = tmp_path / "home"
            fake_home.mkdir(mode=0o700)

            # 1. SAKAMOTO_DEVICE_LOCK_DIR takes highest priority.
            resolved = mod.resolve_lock_dir(
                {
                    "SAKAMOTO_DEVICE_LOCK_DIR": str(explicit_dir),
                    "XDG_RUNTIME_DIR": str(xdg_runtime),
                    "XDG_CACHE_HOME": str(xdg_cache),
                    "HOME": str(fake_home),
                }
            )
            self.assertEqual(resolved, explicit_dir)

            # 2. XDG_RUNTIME_DIR/sakamoto-device-locks when writable.
            resolved = mod.resolve_lock_dir(
                {
                    "XDG_RUNTIME_DIR": str(xdg_runtime),
                    "XDG_CACHE_HOME": str(xdg_cache),
                    "HOME": str(fake_home),
                }
            )
            self.assertEqual(resolved, xdg_runtime / "sakamoto-device-locks")

            # 3. XDG_CACHE_HOME/sakamoto/device-locks fallback when XDG_RUNTIME_DIR is absent/unwritable.
            resolved = mod.resolve_lock_dir(
                {
                    "XDG_RUNTIME_DIR": str(tmp_path / "nonexistent-runtime"),
                    "XDG_CACHE_HOME": str(xdg_cache),
                    "HOME": str(fake_home),
                }
            )
            self.assertEqual(resolved, xdg_cache / "sakamoto" / "device-locks")

            # 4. $HOME/.cache/sakamoto/device-locks fallback when XDG_CACHE_HOME is unset.
            resolved = mod.resolve_lock_dir({"HOME": str(fake_home)})
            self.assertEqual(resolved, fake_home / ".cache" / "sakamoto" / "device-locks")

    def test_lock_dir_permissions_and_symlink_rejection(self):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lock_dir = tmp_path / "locks"
            env = {"SAKAMOTO_DEVICE_LOCK_DIR": str(lock_dir)}
            with mod.device_lock("28201JEGR0XPAJ", env=env, owner="unit-test") as lease:
                st = os.lstat(lock_dir)
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
                self.assertEqual(lease.path, lock_dir / "device-28201JEGR0XPAJ.lock")
                meta = json.loads(lease.path.read_text())
                self.assertEqual(meta["pid"], os.getpid())
                self.assertEqual(meta["serial"], "28201JEGR0XPAJ")
                self.assertEqual(meta["owner"], "unit-test")
                self.assertTrue(meta["checkout"])
                self.assertTrue(meta["timestamp"])

            # Symlinked lock directory must be refused fail-closed.
            real_target = tmp_path / "real-target"
            real_target.mkdir(mode=0o700)
            symlink_dir = tmp_path / "symlink-locks"
            symlink_dir.symlink_to(real_target)
            with self.assertRaises(mod.DeviceLockError):
                with mod.device_lock("28201JEGR0XPAJ", env={"SAKAMOTO_DEVICE_LOCK_DIR": str(symlink_dir)}):
                    pass

            # Symlinked lock file must be refused fail-closed.
            target_file = tmp_path / "victim.txt"
            target_file.write_text("untouched")
            sym_lock = lock_dir / "device-SYMLINKTEST.lock"
            sym_lock.symlink_to(target_file)
            with self.assertRaises(mod.DeviceLockError):
                with mod.device_lock("SYMLINKTEST", env=env):
                    pass
            self.assertEqual(target_file.read_text(), "untouched")

    def test_serial_sanitization_and_rejection(self):
        mod = load_lock_helper()
        self.assertEqual(mod.sanitize_serial("28201JEGR0XPAJ"), "28201JEGR0XPAJ")
        self.assertEqual(mod.sanitize_serial("192.168.4.12:5555"), "192.168.4.12_5555")
        for bad in ("", "   ", "../escape", "foo/bar", "foo\\bar", ".", "..", ".hidden"):
            with self.assertRaises(mod.DeviceLockError, msg=f"expected rejection for {bad!r}"):
                mod.sanitize_serial(bad)

    def test_cross_directory_multiprocess_exclusion_and_release(self):
        load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lock_dir = tmp_path / "shared-locks"
            worktree_a = tmp_path / "worktree-a"
            worktree_b = tmp_path / "worktree-b"
            worktree_a.mkdir()
            worktree_b.mkdir()
            ready_file = tmp_path / "holder-ready"
            release_file = tmp_path / "holder-release"

            holder_code = "\n".join(
                [
                    "import importlib.util, os, pathlib, time",
                    f"spec = importlib.util.spec_from_file_location('dl', {str(LOCK_HELPER_PATH)!r})",
                    "mod = importlib.util.module_from_spec(spec)",
                    "spec.loader.exec_module(mod)",
                    "with mod.device_lock('PIX6A-CONC', owner='holder-a', checkout=os.getcwd()):",
                    f"    pathlib.Path({str(ready_file)!r}).write_text(str(os.getpid()))",
                    "    deadline = time.monotonic() + 15",
                    f"    while not pathlib.Path({str(release_file)!r}).exists() and time.monotonic() < deadline:",
                    "        time.sleep(0.05)",
                ]
            )
            contender_code = "\n".join(
                [
                    "import importlib.util, os, sys",
                    f"spec = importlib.util.spec_from_file_location('dl', {str(LOCK_HELPER_PATH)!r})",
                    "mod = importlib.util.module_from_spec(spec)",
                    "spec.loader.exec_module(mod)",
                    "try:",
                    "    with mod.device_lock('PIX6A-CONC', owner='contender-b', checkout=os.getcwd()):",
                    "        print('ACQUIRED')",
                    "except mod.DeviceLockError as exc:",
                    "    print(str(exc), file=sys.stderr)",
                    "    sys.exit(42)",
                ]
            )

            env = dict(os.environ, SAKAMOTO_DEVICE_LOCK_DIR=str(lock_dir), PYTHONDONTWRITEBYTECODE="1")
            with subprocess.Popen(
                [sys.executable, "-B", "-c", holder_code],
                cwd=str(worktree_a),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as holder:
                try:
                    deadline = time.monotonic() + 10.0
                    while not ready_file.exists() and time.monotonic() < deadline:
                        if holder.poll() is not None:
                            self.fail(f"holder exited early ({holder.returncode}): {holder.stderr.read()}")
                        time.sleep(0.05)
                    self.assertTrue(ready_file.exists(), "holder did not signal ready")
                    holder_pid = ready_file.read_text().strip()

                    # Contender from DIFFERENT working directory must fail closed immediately with owner diagnostics.
                    started = time.monotonic()
                    contender = subprocess.run(
                        [sys.executable, "-B", "-c", contender_code],
                        cwd=str(worktree_b),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    elapsed = time.monotonic() - started
                    self.assertEqual(contender.returncode, 42, contender.stdout + contender.stderr)
                    self.assertLess(elapsed, 2.0, "contender blocked instead of failing fast")
                    self.assertIn(holder_pid, contender.stderr)
                    self.assertIn(str(worktree_a), contender.stderr)
                    self.assertIn("holder-a", contender.stderr)

                    # Release holder and confirm contender succeeds immediately afterward.
                    release_file.write_text("go")
                    out, err = holder.communicate(timeout=10)
                    self.assertEqual(holder.returncode, 0, out + err)

                    after_release = subprocess.run(
                        [sys.executable, "-B", "-c", contender_code],
                        cwd=str(worktree_b),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=5,
                    )
                    self.assertEqual(after_release.returncode, 0, after_release.stdout + after_release.stderr)
                    self.assertIn("ACQUIRED", after_release.stdout)
                finally:
                    release_file.write_text("cleanup")
                    if holder.poll() is None:
                        holder.kill()
                        holder.wait(timeout=5)

    def test_all_device_orchestrators_contend_on_host_shared_lock(self):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lock_dir = tmp_path / "host-shared-locks"
            other_cwd = tmp_path / "other-worktree"
            other_cwd.mkdir()
            out_dir = tmp_path / "out"
            out_dir.mkdir()
            fake_apk = tmp_path / "dummy.apk"
            fake_apk.write_bytes(b"fake-apk")
            fake_client = tmp_path / "dummy-client"
            fake_client.write_bytes(b"fake-client")
            adb_called_marker = tmp_path / "adb-was-called"
            stub_adb = tmp_path / "stub-adb.sh"
            stub_adb.write_text(
                f"#!/usr/bin/env bash\necho called > {str(adb_called_marker)!r}\nexit 99\n"
            )
            stub_adb.chmod(0o755)

            serial = "PIX6A-SHARED-LOCK"
            env = dict(
                os.environ,
                SAKAMOTO_DEVICE_LOCK_DIR=str(lock_dir),
                SAKAMOTO_ADB=str(stub_adb),
                PYTHONDONTWRITEBYTECODE="1",
            )

            # Hold the host-shared lock in the current process (representing Worktree A).
            with mod.device_lock(serial, owner="worktree-a-holder", checkout=other_cwd, env=env):
                cases = [
                    (
                        "s59",
                        [
                            sys.executable,
                            "-B",
                            str(S59_SCRIPT),
                            "--serial",
                            serial,
                            "--apk",
                            str(fake_apk),
                            "--endpoint",
                            "127.0.0.1",
                            "--output",
                            str(out_dir / "s59"),
                        ],
                    ),
                    (
                        "s332",
                        [
                            sys.executable,
                            "-B",
                            str(S332_SCRIPT),
                            "--serial",
                            serial,
                            "--output",
                            str(out_dir / "s332"),
                            "--ui-only",
                        ],
                    ),
                    (
                        "s344",
                        [
                            sys.executable,
                            "-B",
                            str(S344_SCRIPT),
                            "--serial",
                            serial,
                            "--client",
                            str(fake_client),
                            "--output",
                            str(out_dir / "s344"),
                        ],
                    ),
                    (
                        "run-core-regression",
                        ["bash", str(CORE_REGRESSION_SCRIPT), "--device", serial],
                    ),
                ]

                for name, cmd in cases:
                    with self.subTest(orchestrator=name):
                        started = time.monotonic()
                        proc = subprocess.run(
                            cmd,
                            cwd=str(other_cwd),
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        elapsed = time.monotonic() - started
                        self.assertNotEqual(proc.returncode, 0, f"{name} unexpectedly succeeded")
                        self.assertLess(elapsed, 3.0, f"{name} blocked instead of failing fast")
                        combined = proc.stdout + proc.stderr
                        self.assertIn("worktree-a-holder", combined, f"{name} missing owner diagnostics: {combined!r}")
                        self.assertIn(str(os.getpid()), combined, f"{name} missing holder PID: {combined!r}")
                        self.assertFalse(
                            adb_called_marker.exists(),
                            f"{name} invoked adb despite contended device lock",
                        )

    def test_run_core_regression_writes_shared_lock_and_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            lock_dir = tmp_path / "host-shared-locks"
            observed_lock_meta = tmp_path / "observed-meta.json"
            observed_contend_rc = tmp_path / "contend-rc.txt"
            serial = "PIX6A-BASH-HANDOFF"
            lock_file = lock_dir / f"device-{serial}.lock"

            # Stub ADB runs while run-core-regression.sh holds the lock; verify lock is held and metadata is written.
            stub_adb = tmp_path / "stub-adb.py"
            stub_adb.write_text(
                "\n".join(
                    [
                        f"#!{sys.executable}",
                        "import fcntl, os, pathlib, sys",
                        f"lock_path = pathlib.Path({str(lock_file)!r})",
                        f"pathlib.Path({str(observed_lock_meta)!r}).write_text(lock_path.read_text())",
                        "fd = os.open(lock_path, os.O_RDWR)",
                        "try:",
                        "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)",
                        "    rc = 'UNLOCKED'",
                        "except BlockingIOError:",
                        "    rc = 'LOCKED'",
                        "finally:",
                        "    os.close(fd)",
                        f"pathlib.Path({str(observed_contend_rc)!r}).write_text(rc)",
                        "print('offline')",
                        "sys.exit(1)",
                    ]
                )
                + "\n"
            )
            stub_adb.chmod(0o755)

            env = dict(
                os.environ,
                SAKAMOTO_DEVICE_LOCK_DIR=str(lock_dir),
                SAKAMOTO_ADB=str(stub_adb),
                SAKAMOTO_CORE_DEVICE_OUTPUT_ROOT=str(tmp_path / "core-out"),
                PYTHONDONTWRITEBYTECODE="1",
            )
            proc = subprocess.run(
                ["bash", str(CORE_REGRESSION_SCRIPT), "--device", serial],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertTrue(observed_contend_rc.exists(), proc.stdout + proc.stderr)
            self.assertEqual(observed_contend_rc.read_text().strip(), "LOCKED")
            meta = json.loads(observed_lock_meta.read_text())
            self.assertEqual(meta["serial"], serial)
            self.assertEqual(meta["owner"], "run-core-regression.sh")
            self.assertEqual(meta["checkout"], str(ROOT.resolve()))


def _pid_is_live(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        try:
            raw = stat_path.read_text()
            after_comm = raw.rsplit(")", 1)[1].strip()
            state = after_comm.split()[0]
            if state in ("Z", "X"):
                return False
        except (OSError, IndexError):
            return False
    return True


def _alloc_free_port(sock_type: int) -> int:
    with socket.socket(socket.AF_INET, sock_type) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


FAKE_DEVICE_ADB_SCRIPT = """#!{python}
import hashlib
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys

PKG = "com.sakamoto.snort.androidruntime"
REMOTE_FILES = f"/data/data/{{PKG}}/files"
LOCAL_FILES = Path(os.environ["FAKE_DEVICE_FILES_ROOT"])
STATE_DIR = Path(os.environ["FAKE_STATE_DIR"])
SCENARIO = os.environ.get("FAKE_SCENARIO", "normal")

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "-s":
    args = args[2:]

if not args:
    sys.exit(1)

if args[0] == "install":
    apk = Path(args[-1])
    shutil.copyfile(apk, STATE_DIR / "installed.apk")
    print("Success")
    sys.exit(0)

if args[0] != "shell":
    sys.exit(0)

shell_args = args[1:]
if shell_args == ["pm", "path", PKG]:
    print("package:/fake/base.apk")
    sys.exit(0)

if len(shell_args) == 2 and shell_args[0] == "sha256sum" and shell_args[1] == "/fake/base.apk":
    digest = hashlib.sha256((STATE_DIR / "installed.apk").read_bytes()).hexdigest()
    print(f"{{digest}}  /fake/base.apk")
    sys.exit(0)

if shell_args[:2] == ["am", "start"] and f"{{PKG}}/.DebugControlActivity" in shell_args:
    print("Error: Activity class {{com.sakamoto.snort.androidruntime/.DebugControlActivity}} does not exist.")
    sys.exit(0)

if shell_args[:3] == ["run-as", PKG, "id"]:
    print(f"run-as: package not debuggable: {{PKG}}", file=sys.stderr)
    sys.exit(1)

if shell_args[:3] == ["am", "force-stop", PKG]:
    with (STATE_DIR / "force-stops.log").open("a") as fp:
        fp.write("force-stop\\n")
    sys.exit(0)

if shell_args[:2] == ["am", "start"] and f"{{PKG}}/.MainActivity" in shell_args:
    # Simulate mid-run mutation of live user data after Step 4 backup has been created.
    (LOCAL_FILES / "rule-configuration" / "rules.conf").write_bytes(b"MUTATED-DURING-TEST\\n")
    (LOCAL_FILES / "observation" / "overall.sqlite3").write_bytes(b"MUTATED-SQLITE-DURING-TEST\\n")
    if SCENARIO == "corrupt_on_restore":
        (STATE_DIR / "entered-main-activity").write_text("yes")
        print("simulated failure after backup", file=sys.stderr)
        sys.exit(1)
    if SCENARIO == "block_for_sigterm":
        sleeper = subprocess.Popen(["sleep", "30"])
        (STATE_DIR / "grandchild.pid").write_text(str(sleeper.pid))
        (STATE_DIR / "ready-for-sigterm").write_text(str(os.getpid()))
        sleeper.wait()
        sys.exit(0)
    sys.exit(0)

if shell_args and shell_args[0] in ("input", "wm", "rm"):
    sys.exit(0)

if len(shell_args) >= 3 and shell_args[0] == "su" and shell_args[1] == "-c":
    raw_cmd = shell_args[2]
    parts = shlex.split(raw_cmd)
    script = parts[0] if len(parts) == 1 else raw_cmd
    if script.strip() == "id":
        print("uid=0(root) gid=0(root)")
        sys.exit(0)
    if "iptables-save" in script:
        print("0")
        sys.exit(0)
    if "ip -o link show" in script:
        sys.exit(0)
    if script.strip().startswith("ss -K"):
        sys.exit(0)
    translated = script.replace(REMOTE_FILES, str(LOCAL_FILES))
    proc = subprocess.run(["bash", "-c", translated], capture_output=True)
    if SCENARIO == "corrupt_on_restore" and ".s59restore" in script and proc.returncode == 0:
        (LOCAL_FILES / "rule-configuration" / "rules.conf").write_bytes(b"CORRUPTED-AFTER-RESTORE\\n")
    sys.stdout.buffer.write(proc.stdout)
    sys.stderr.buffer.write(proc.stderr)
    sys.exit(proc.returncode)

sys.exit(0)
"""


class S59BackupSafetyTests(unittest.TestCase):
    def _create_fake_device(self, tmp_path: Path, *, scenario: str = "normal"):
        files_root = tmp_path / "fake-device" / "files"
        state_dir = tmp_path / "fake-state"
        lock_dir = tmp_path / "locks"
        out_dir = tmp_path / "out"
        for sub in ("observation", "rule-configuration", "runtime-state"):
            (files_root / sub).mkdir(parents=True, exist_ok=True)
        state_dir.mkdir(parents=True, exist_ok=True)
        out_dir.mkdir(parents=True, exist_ok=True)

        originals = {
            "observation/overall.sqlite3": b"ORIGINAL-SQLITE-BYTES-v1\n",
            "observation/overall.json": b'{"version":1,"original":true}\n',
            "rule-configuration/rules.conf": b"rule original-allow 1\n",
        }
        for rel, content in originals.items():
            (files_root / rel).write_bytes(content)
        (files_root / "runtime-state" / "snapshot.properties").write_text(
            "state=stopped\nmayBeActive=false\nprotectionRunning=false\ngeneration=7\n"
        )

        apk_path = tmp_path / "rc.apk"
        apk_path.write_bytes(b"FAKE-RELEASE-CANDIDATE-APK")

        stub_adb = tmp_path / "fake-adb.py"
        stub_adb.write_text(FAKE_DEVICE_ADB_SCRIPT.format(python=sys.executable))
        stub_adb.chmod(0o755)

        env = dict(
            os.environ,
            SAKAMOTO_ADB=str(stub_adb),
            SAKAMOTO_DEVICE_LOCK_DIR=str(lock_dir),
            FAKE_DEVICE_FILES_ROOT=str(files_root),
            FAKE_STATE_DIR=str(state_dir),
            FAKE_SCENARIO=scenario,
            PYTHONDONTWRITEBYTECODE="1",
        )
        return files_root, state_dir, lock_dir, out_dir, apk_path, env, originals

    def test_s59_refuses_preexisting_residual_backup_and_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            files_root, state_dir, _lock_dir, out_dir, apk_path, env, originals = self._create_fake_device(tmp_path)

            backup_dir = files_root / ".s59-backup"
            (backup_dir / "rule-configuration").mkdir(parents=True)
            sentinel = b"PRECIOUS-PREEXISTING-USER-BACKUP-DO-NOT-OVERWRITE\n"
            (backup_dir / "rule-configuration" / "rules.conf").write_bytes(sentinel)

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--serial",
                    "PIX6A-RESIDUAL",
                    "--apk",
                    str(apk_path),
                    "--endpoint",
                    "127.0.0.1",
                    "--output",
                    str(out_dir),
                    "--allow-port",
                    str(_alloc_free_port(socket.SOCK_STREAM)),
                    "--block-port",
                    str(_alloc_free_port(socket.SOCK_STREAM)),
                    "--dns-port",
                    str(_alloc_free_port(socket.SOCK_DGRAM)),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, "s59 must fail closed when residual BACKUP_DIR exists")
            combined = proc.stdout + proc.stderr
            self.assertIn("--restore-only", combined, f"missing --restore-only guidance: {combined!r}")
            self.assertEqual(
                (backup_dir / "rule-configuration" / "rules.conf").read_bytes(),
                sentinel,
                "pre-existing backup bytes were overwritten or deleted",
            )
            for rel, expected in originals.items():
                self.assertEqual((files_root / rel).read_bytes(), expected, f"live file mutated: {rel}")
            self.assertFalse(
                (state_dir / "force-stops.log").exists(),
                "Step 0 residual backup refusal should not touch device state or call force-stop",
            )

    def test_s59_hash_mismatch_preserves_backup_dir_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            files_root, state_dir, _lock_dir, out_dir, apk_path, env, originals = self._create_fake_device(
                tmp_path, scenario="corrupt_on_restore"
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--serial",
                    "PIX6A-HASH-MISMATCH",
                    "--apk",
                    str(apk_path),
                    "--endpoint",
                    "127.0.0.1",
                    "--output",
                    str(out_dir),
                    "--allow-port",
                    str(_alloc_free_port(socket.SOCK_STREAM)),
                    "--block-port",
                    str(_alloc_free_port(socket.SOCK_STREAM)),
                    "--dns-port",
                    str(_alloc_free_port(socket.SOCK_DGRAM)),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, "s59 must fail on restore hash mismatch")
            self.assertTrue((state_dir / "entered-main-activity").exists(), proc.stdout + proc.stderr)

            backup_dir = files_root / ".s59-backup"
            self.assertTrue(backup_dir.is_dir(), "BACKUP_DIR was deleted despite restore hash mismatch")
            manifest_path = backup_dir / "manifest.json"
            self.assertTrue(manifest_path.is_file(), "manifest.json missing from preserved BACKUP_DIR")
            manifest = json.loads(manifest_path.read_text())
            self.assertTrue(manifest["tracked_files"])
            for rel, expected in originals.items():
                self.assertEqual(
                    (backup_dir / rel).read_bytes(),
                    expected,
                    f"preserved backup file corrupted: {rel}",
                )
            result = json.loads((out_dir / "acceptance-result.json").read_text())
            self.assertEqual(result["status"], "HOLD")
            self.assertTrue(
                any("mismatch" in err.lower() for err in result.get("cleanup_errors", [])),
                result,
            )

    def test_s59_restore_only_recovers_interrupted_backup_and_cleans_after_hash_match(self):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            files_root, _state_dir, lock_dir, out_dir, _apk_path, env, originals = self._create_fake_device(tmp_path)

            # Simulate an interrupted s59 run: BACKUP_DIR holds original bytes + manifest.json,
            # while live directories hold mutated test data.
            backup_dir = files_root / ".s59-backup"
            tracked_hashes = {}
            for rel, content in originals.items():
                bak_file = backup_dir / rel
                bak_file.parent.mkdir(parents=True, exist_ok=True)
                bak_file.write_bytes(content)
                tracked_hashes[f"/data/data/com.sakamoto.snort.androidruntime/files/{rel}"] = hashlib.sha256(
                    content
                ).hexdigest()
                (files_root / rel).write_bytes(b"DIRTY-INTERRUPTED-TEST-STATE\n")

            manifest = {
                "version": 1,
                "package": "com.sakamoto.snort.androidruntime",
                "files_root": "/data/data/com.sakamoto.snort.androidruntime/files",
                "created_at": "2026-12-06T00:00:00Z",
                "directories": ["observation", "rule-configuration"],
                "tracked_files": tracked_hashes,
            }
            (backup_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

            serial = "PIX6A-RESTORE-ONLY"

            # 1. --restore-only must respect the host-shared device lock.
            with mod.device_lock(serial, owner="concurrent-holder", env=env):
                contended = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        str(S59_SCRIPT),
                        "--restore-only",
                        "--serial",
                        serial,
                        "--output",
                        str(out_dir / "contended"),
                    ],
                    cwd=str(ROOT),
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(contended.returncode, 0)
                self.assertIn("concurrent-holder", contended.stdout + contended.stderr)
                self.assertTrue(backup_dir.is_dir())

            # 2. --restore-only with corrupt-on-restore fails closed and preserves BACKUP_DIR.
            bad_env = dict(env, FAKE_SCENARIO="corrupt_on_restore")
            failed_restore = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--restore-only",
                    "--serial",
                    serial,
                    "--output",
                    str(out_dir / "mismatch"),
                ],
                cwd=str(ROOT),
                env=bad_env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(failed_restore.returncode, 0)
            self.assertTrue(backup_dir.is_dir(), "BACKUP_DIR deleted on --restore-only hash mismatch")

            # 3. Clean --restore-only recovers live files byte-for-byte, verifies hashes, and removes BACKUP_DIR.
            recover = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--restore-only",
                    "--serial",
                    serial,
                    "--output",
                    str(out_dir / "recover"),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(recover.returncode, 0, recover.stdout + recover.stderr)
            self.assertFalse(backup_dir.exists(), "BACKUP_DIR should be removed after verified restore")
            for rel, expected in originals.items():
                self.assertEqual((files_root / rel).read_bytes(), expected, f"file not restored: {rel}")
            result = json.loads((out_dir / "recover" / "acceptance-result.json").read_text())
            self.assertEqual(result["status"], "PASS")
            self.assertTrue(result["checks"]["restoration"]["files_restored_byte_for_byte"])

            # 4. Running --restore-only when no BACKUP_DIR exists succeeds cleanly as a no-op.
            noop = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--restore-only",
                    "--serial",
                    serial,
                    "--output",
                    str(out_dir / "noop"),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(noop.returncode, 0, noop.stdout + noop.stderr)
            noop_result = json.loads((out_dir / "noop" / "acceptance-result.json").read_text())
            self.assertEqual(noop_result["status"], "PASS")
            self.assertFalse(noop_result["checks"]["restoration"]["backup_present"])

            # 4b. --restore-only WITHOUT --output (exact operator command printed on Step 0 refusal) succeeds cleanly.
            noop_no_out = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--restore-only",
                    "--serial",
                    serial,
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(noop_no_out.returncode, 0, noop_no_out.stdout + noop_no_out.stderr)
            summary_no_out = json.loads(noop_no_out.stdout.strip().splitlines()[-1])
            self.assertEqual(summary_no_out["status"], "PASS")
            self.assertIsNone(summary_no_out["output"])

            # 5. --restore-only refuses to delete a BACKUP_DIR that lacks manifest.json.
            (backup_dir / "rule-configuration").mkdir(parents=True)
            (backup_dir / "rule-configuration" / "rules.conf").write_bytes(b"ORPHAN-BACKUP-WITHOUT-MANIFEST\n")
            missing_manifest = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--restore-only",
                    "--serial",
                    serial,
                    "--output",
                    str(out_dir / "no-manifest"),
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(missing_manifest.returncode, 0)
            self.assertTrue(backup_dir.is_dir(), "BACKUP_DIR deleted despite missing manifest")

    def _assert_signal_triggers_orderly_teardown(self, sig: signal.Signals, *, send_twice: bool = False):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            files_root, state_dir, _lock_dir, out_dir, apk_path, env, originals = self._create_fake_device(
                tmp_path, scenario="block_for_sigterm"
            )
            serial = f"PIX6A-{sig.name}"
            allow_port = _alloc_free_port(socket.SOCK_STREAM)
            block_port = _alloc_free_port(socket.SOCK_STREAM)
            dns_port = _alloc_free_port(socket.SOCK_DGRAM)

            proc = subprocess.Popen(
                [
                    sys.executable,
                    "-B",
                    str(S59_SCRIPT),
                    "--serial",
                    serial,
                    "--apk",
                    str(apk_path),
                    "--endpoint",
                    "127.0.0.1",
                    "--output",
                    str(out_dir),
                    "--allow-port",
                    str(allow_port),
                    "--block-port",
                    str(block_port),
                    "--dns-port",
                    str(dns_port),
                ],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            grandchild_pid = None
            try:
                ready_marker = state_dir / "ready-for-sigterm"
                deadline = time.monotonic() + 15.0
                while not ready_marker.exists():
                    if proc.poll() is not None:
                        stdout, stderr = proc.communicate(timeout=5)
                        self.fail(f"s59 exited before ready-for-sigterm ({proc.returncode}): {stdout}{stderr}")
                    if time.monotonic() > deadline:
                        proc.kill()
                        self.fail("timed out waiting for s59 to reach block_for_sigterm")
                    time.sleep(0.05)

                grandchild_pid = int((state_dir / "grandchild.pid").read_text().strip())

                # Confirm device lock is held before sending signal.
                with self.assertRaises(mod.DeviceLockError):
                    with mod.device_lock(serial, owner="probe-during-run", env=env):
                        pass

                proc.send_signal(sig)
                if send_twice:
                    time.sleep(0.05)
                    if proc.poll() is None:
                        proc.send_signal(sig)
                stdout, stderr = proc.communicate(timeout=15)

                self.assertEqual(
                    proc.returncode,
                    128 + int(sig),
                    f"expected exit {128 + int(sig)} on {sig.name}, got {proc.returncode}: {stdout}{stderr}",
                )

                # 1. Grandchild spawned by in-flight adb must NOT survive as a live orphan.
                # Check BEFORE test finally-block cleanup!
                orphan_alive = True
                orphan_deadline = time.monotonic() + 2.0
                while time.monotonic() < orphan_deadline:
                    if not _pid_is_live(grandchild_pid):
                        orphan_alive = False
                        break
                    time.sleep(0.05)
                self.assertFalse(orphan_alive, f"grandchild pid {grandchild_pid} survived as orphan after {sig.name}")

                # 2. Backup was restored byte-for-byte and cleaned up after hash verification.
                self.assertFalse(
                    (files_root / ".s59-backup").exists(),
                    f"BACKUP_DIR left behind after {sig.name} teardown",
                )
                for rel, expected in originals.items():
                    self.assertEqual(
                        (files_root / rel).read_bytes(),
                        expected,
                        f"live file not restored after {sig.name}: {rel}",
                    )

                # 3. Device lock is released.
                with mod.device_lock(serial, owner="probe-after-signal", env=env):
                    pass

                # 4. Peer server ports are released (can immediately re-bind).
                for port, sock_type in (
                    (allow_port, socket.SOCK_STREAM),
                    (block_port, socket.SOCK_STREAM),
                    (dns_port, socket.SOCK_DGRAM),
                ):
                    with socket.socket(socket.AF_INET, sock_type) as s:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        s.bind(("127.0.0.1", port))

                # 5. Result artifact records HOLD, signal name, and verified restoration.
                result = json.loads((out_dir / "acceptance-result.json").read_text())
                self.assertEqual(result["status"], "HOLD")
                self.assertEqual(result.get("terminated_by_signal"), sig.name)
                self.assertTrue(result["checks"]["restoration"]["files_restored_byte_for_byte"])
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)
                if grandchild_pid is not None:
                    try:
                        os.kill(grandchild_pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    def test_s59_sigterm_triggers_orderly_teardown_and_leaves_no_orphans(self):
        self._assert_signal_triggers_orderly_teardown(signal.SIGTERM)

    def test_s59_double_sigterm_completes_teardown_without_orphans(self):
        self._assert_signal_triggers_orderly_teardown(signal.SIGTERM, send_twice=True)

    def test_s59_sigint_triggers_orderly_teardown_and_leaves_no_orphans(self):
        self._assert_signal_triggers_orderly_teardown(signal.SIGINT)

    def test_write_metadata_rejects_unheld_contended_lock(self):
        mod = load_lock_helper()
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(os.environ)
            env["SAKAMOTO_DEVICE_LOCK_DIR"] = str(Path(tmp) / "locks")
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            serial = "PIX6A-META-GUARD"
            with mod.device_lock(serial, owner="real-holder", env=env) as lease:
                original_bytes = lease.path.read_bytes()
                contender_fd = os.open(lease.path, os.O_RDWR)
                try:
                    proc = subprocess.run(
                        [
                            sys.executable,
                            "-B",
                            str(LOCK_HELPER_PATH),
                            "write-metadata",
                            "--fd",
                            str(contender_fd),
                            "--serial",
                            serial,
                            "--owner",
                            "rogue-writer",
                        ],
                        cwd=str(ROOT),
                        env=env,
                        pass_fds=(contender_fd,),
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                finally:
                    os.close(contender_fd)
                self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                self.assertIn("real-holder", proc.stderr)
                self.assertEqual(lease.path.read_bytes(), original_bytes)


if __name__ == "__main__":
    unittest.main()
