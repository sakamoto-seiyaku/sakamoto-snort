#!/usr/bin/env python3
"""Exercise the production Unix socket on a stopped, debug-installed Android device."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("core_regression", HERE / "s332-debug-query.py")
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)

PKG = core.PKG
SOCKET = "files/product-control/control.sock"
RULES = "files/rule-configuration"
STORE = "files/observation"
RULE_NAME = "S344 independent Unix socket verification"
RULE = {"name": RULE_NAME, "source": "s344",
        "definition": "0 0 19999 1 4294967295 20 20 17 3 1 192.0.2.1/32 192.0.2.2/32 55233 55233 55234 55234"}


class ControlAcceptance(core.Acceptance):
    def __init__(self, args, signal_guard=None):
        super().__init__(args, signal_guard=signal_guard)
        tag = f"s344-{time.monotonic_ns()}"
        self.client_upload = f"/data/local/tmp/{tag}"
        self.client = f"./files/{tag}"
        self.input = f"files/{tag}.json"
        self.started_listener = False
        self.listener_identity = None
        self.listener_pid = None
        self.client_pushed = False
        self.input_created = False
        self.client_copied = False
        self.result = {"status": "HOLD", "checks": {}}

    def command(self, *args, data=None, expected=0, label=None):
        command = [str(core.ROOT / "dev/adb"), "-s", self.args.serial, *map(str, args)]
        result = subprocess.run(command, input=data, capture_output=True, timeout=60)
        with (self.out / "device-operations.jsonl").open("a") as log:
            log.write(json.dumps({"command": shlex.join(command), "exit": result.returncode,
                                  "stderr": result.stderr.decode(errors="replace")}) + "\n")
        if label:
            self.save(label, result.stdout)
        if expected is not None and result.returncode != expected:
            raise RuntimeError(f"{command}: expected exit {expected}, got {result.returncode}: "
                               f"{result.stdout[-3000:]!r} {result.stderr[-3000:]!r}")
        return result

    def rpc(self, label, *args, expected=0):
        op = [self.client, "--socket", SOCKET, "--timeout-ms", "35000", *map(str, args)]
        result = self.command("shell", "run-as", PKG, *op, expected=expected, label=label + ".json")
        return json.loads(result.stdout)

    def app_script(self, script, **kwargs):
        return self.command("shell", "-T", "run-as", PKG, "sh", "-c", shlex.quote(script), **kwargs)

    def import_config(self, label, revision, document, expected=0):
        self.input_created = True
        self.app_script(f"umask 077; cat > {shlex.quote(self.input)}",
                        data=json.dumps(document).encode())
        return self.rpc(label, "rules-import", revision, self.input, expected=expected)

    def chains(self, label):
        script = "iptables -w -t mangle -S && iptables -w -t nat -S && ip6tables -w -t mangle -S"
        result = self.command("shell", "su", "-c", shlex.quote(script))
        product = [line for line in result.stdout.decode().splitlines() if "SAKAMOTO_PRODUCT" in line]
        self.save(label, product)
        return product

    def ready(self):
        def probe():
            return self.app_script(f"test -S {SOCKET}", expected=None).returncode == 0
        self.wait(probe, bool, 10, interval=0.08)

    def identity(self, path):
        return self.app_script(f"stat -c '%d:%i' {shlex.quote(path)}").stdout.decode().strip()

    def save_directory(self, path):
        backup = path + "." + Path(self.client).name
        qpath, qbackup = map(shlex.quote, (path, backup))
        original = self.app_script(
            f"test ! -e {qbackup} && test ! -L {qbackup} && "
            f"test ! -L {qpath} && test -d {qpath} && "
            f"orig=$(stat -c '%d:%i' {qpath}) && mv {qpath} {qbackup} && printf '%s\\n' \"$orig\""
        ).stdout.decode().strip()
        record = {"path": path, "backup": backup, "original": original, "replacement": None}
        self.moved.append(record)
        # Claim the replacement before copying data, including if cp fails partway.
        replacement = self.app_script(
            f"umask 077 && mkdir {qpath} && stat -c '%d:%i' {qpath}"
        ).stdout.decode().strip()
        record["replacement"] = replacement
        self.app_script(f"cp -a {qbackup}/. {qpath}/")

    def run(self):
        started_at = time.monotonic()
        try:
            assert self.state("stopped")["mayBeActive"] == "false"
            assert not self.chains("chains-before.json")
            self.app_script(f"test ! -e {SOCKET} && test ! -L {SOCKET}")
            if self.args.apk:
                apk_info = self.ensure_apk_installed(
                    self.args.apk, force=getattr(self.args, "force_install", False)
                )
                self.result["checks"]["apk_sha256"] = apk_info["device_sha256"]
                self.result["checks"]["apk_reused"] = apk_info["reused"]
            for path in (RULES, STORE):
                self.save_directory(path)
            # Mark temporary device artifacts owned before writing so partial
            # writes on failure are still cleaned up.
            self.client_pushed = True
            self.command("push", self.args.client, self.client_upload)
            self.command("shell", "chmod", "755", self.client_upload)
            # runas_app may read shell_data_file, but SELinux permits execution
            # from the debuggable package's own directory instead.
            self.client_copied = True
            device_digest = self.app_script(
                f"cp {self.client_upload} {self.client} && chmod 700 {self.client} && sha256sum {self.client}"
            ).stdout.split()[0].decode()
            with self.args.client.open("rb") as artifact:
                client_digest = hashlib.file_digest(artifact, "sha256").hexdigest()
            assert device_digest == client_digest, "copied ARM64 client differs"
            self.result["checks"]["client_sha256"] = client_digest
            # Present the package UI so Android permits a foreground transition;
            # it does not start capture or take part in the RPCs.
            self.action(fresh=True)
            listen = ["am", "startservice", "--user", "0", "-n", f"{PKG}/.RuntimeService",
                      "-a", "control_listen", "--ei", "runtimeControlProtocolVersion", "1"]
            self.started_listener = True
            self.command("shell", "su", "-c", shlex.quote(shlex.join(listen)), label="listener-start.txt")
            self.ready()
            sock_meta = self.app_script(
                f"stat -c '%d:%i %a %u' {SOCKET} && id -u", label="socket-mode.txt"
            ).stdout.decode().splitlines()
            assert len(sock_meta) == 2, sock_meta
            sock_parts = sock_meta[0].split()
            assert len(sock_parts) == 3, sock_parts
            self.listener_identity = sock_parts[0]
            mode = [sock_parts[1].encode(), sock_parts[2].encode()]
            uid = sock_meta[1].strip().encode()
            assert mode == [b"600", uid], mode

            ping = self.rpc("ping", "ping")
            self.listener_pid = ping["server_pid"]
            stopped = self.rpc("initial-status", "status")
            assert ping["protocol_version"] == 1 and ping["backend"] == "android" and ping["server_pid"] > 0
            assert stopped["state"] == "stopped" and stopped["platform"] == "android"
            outsider = self.command("shell", self.client_upload, "--socket",
                                    f"/data/user/0/{PKG}/{SOCKET}", "ping", expected=1,
                                    label="other-uid-denied.json")
            denial = json.loads(outsider.stdout)["error"]
            assert denial["kind"] == "transport" and "Permission denied" in denial["message"], denial
            offline = self.rpc("offline-observations", "observations")
            saved = offline["consumer"]["persistent"]
            assert offline["capture_state"] == "stopped" and offline["consumer"]["query_fresh"]
            assert saved["recent"] or saved["dns"]["recent"] or any(saved["packets"]), saved
            self.result["checks"]["idle"] = {"socket_mode": "0600", "client_uid": int(uid),
                                              "server_pid": ping["server_pid"], "history_present": True}

            root = self.rpc("root-start", "start", "root")
            report = self.rpc("root-status", "status")
            assert root["state"] == report["state"] == "running" and report["profile"] == "root"
            assert report["core_ready"] and report["protection_running"] and report["adapter_available"]
            assert report["generation"] > stopped["generation"]
            assert self.chains("chains-root.json")
            original = self.rpc("rules-before", "rules-export")
            updated = copy.deepcopy(original["configuration"])
            assert all(rule["name"] != RULE_NAME for rule in updated["rules"])
            updated["rules"].append(RULE)
            changed = self.import_config("rules-import", original["saved_revision"], updated)
            assert changed["result"] == 0 and changed["active_revision"] == changed["saved_revision"]
            assert changed["saved_revision"] > original["saved_revision"]
            conflict = self.import_config("rules-conflict", original["saved_revision"],
                                          original["configuration"], expected=1)
            assert conflict["result"] == 2 and conflict["saved_revision"] == changed["saved_revision"]
            independent = self.rpc("rules-independent-read", "rules-export")
            assert independent["saved_revision"] == changed["saved_revision"]
            assert [r["name"] for r in independent["configuration"]["rules"]].count(RULE_NAME) == 1
            restored = self.import_config("rules-restore", independent["saved_revision"], original["configuration"])
            assert restored["result"] == 0
            restored_read = self.rpc("rules-restored-read", "rules-export")
            assert restored_read["configuration"] == original["configuration"]
            self.result["checks"]["rules"] = {"before": original["saved_revision"],
                                              "changed": changed["saved_revision"], "conflict": 2,
                                              "restored": restored_read["saved_revision"]}

            first = self.rpc("online-page-0", "observations", 0)
            assert first["capture_state"] == "running" and first["consumer"]["live"]
            flows = first["current_flows"]
            assert isinstance(flows["entries"], list) and isinstance(flows["next_cursor"], int)
            cursor = flows["next_cursor"]
            assert flows["done"] is False and cursor > 0, flows
            second = self.rpc("online-next-page", "observations", cursor)
            assert second["current_flows"]["cursor"] == cursor
            assert isinstance(second["current_flows"]["entries"], list)
            assert "consumer" not in second and "persistent_history" not in second
            self.result["checks"]["pagination"] = {"next_cursor": cursor}

            vpn = self.rpc("vpn-switch", "start", "vpn")
            assert vpn["state"] == "running" and vpn["profile"] == "vpn" and vpn["protection_running"]
            assert vpn["generation"] > root["generation"]
            assert not self.chains("chains-after-switch.json")
            paused = self.rpc("vpn-pause", "pause")
            assert paused["state"] == "stopped" and paused["health"] == "paused"
            resumed = self.rpc("vpn-resume", "resume")
            assert resumed["state"] == "running" and resumed["profile"] == "vpn"
            assert resumed["generation"] > vpn["generation"]
            self.result["checks"]["lifecycle"] = {"root": root["generation"], "vpn": vpn["generation"],
                                                 "vpn_resumed": resumed["generation"]}
            final = self.rpc("stop", "stop")
            assert final["state"] == "stopped" and not final["protection_running"]
            final = self.rpc("final-status", "status")
            assert final["state"] == "stopped" and not final["protection_running"]
            assert not self.chains("chains-after-stop.json")
            self.result["checks"]["stop"] = {"state": "stopped", "residual_product_chains": 0}
            self.result["status"] = "PASS"
        except BaseException:
            self.result["status"] = "HOLD"
            raise
        finally:
            if self.signal_guard is not None:
                self.signal_guard.enter_teardown()
            try:
                self.restore()
            except BaseException:
                self.result["status"] = "HOLD"
                raise
            finally:
                self.result["elapsed_s"] = round(time.monotonic() - started_at, 3)
                self.save("device-result.json", self.result)

    def restore(self):
        results, errors = {}, []

        def attempt(label, step):
            try:
                details = step()
                results[label] = {"ok": True, "detail": details}
            except Exception as error:
                results[label] = {"ok": False, "error": str(error)}
                errors.append(error)

        def stop_listener():
            if not self.started_listener:
                return "not started"
            if self.listener_identity is not None:
                assert self.identity(SOCKET) == self.listener_identity, "control socket was replaced"
                if self.listener_pid is not None:
                    assert self.rpc("cleanup-ping", "ping")["server_pid"] == self.listener_pid
                state = self.state_after_work()
                if state.get("mayBeActive") != "false":
                    self.rpc("cleanup-stop", "stop")
                assert self.state("stopped")["mayBeActive"] == "false"
                assert self.identity(SOCKET) == self.listener_identity, "control socket was replaced while stopping"
            else:
                # Failed before socket identity/PID could be observed; stop the
                # service we launched only if capture is not active, or via STOP.
                state = self.state_after_work()
                assert state.get("mayBeActive") == "false", (
                    "control listener failed before ownership was established while runtime may be active"
                )
            result = self.command("shell", "su", "-c", shlex.quote(shlex.join(
                ["am", "stopservice", "--user", "0", "-n", f"{PKG}/.RuntimeService"])),
                label="listener-stop.txt", expected=None)
            # ActivityManagerShellCommand returns -1 on a successful stop
            # (observed by adb as 255); independently confirm socket teardown.
            if self.listener_identity is not None:
                assert (result.returncode in (0, 255)
                        and b"Service stopped" in (result.stdout + result.stderr).splitlines()), result
            self.wait(lambda: self.app_script(
                f"test ! -e {SOCKET} && test ! -L {SOCKET}", expected=None).returncode == 0,
                      bool, 8)
            return "owned endpoint removed"

        def check_quiescence():
            assert self.state("stopped")["mayBeActive"] == "false"
            self.app_script(f"test ! -e {SOCKET} && test ! -L {SOCKET}")
            assert not self.chains("chains-after-restore.json")
            return "stopped, no endpoint or product chains"

        def restore_directory(record):
            if not results["quiescence"]["ok"]:
                raise RuntimeError(f"left original in {record['backup']}: capture not verified stopped")
            path, backup = map(shlex.quote, (record["path"], record["backup"]))
            original = shlex.quote(record["original"])
            replacement = record["replacement"]
            guard = (f'test ! -L {backup} && test -d {backup} && '
                     f'test "$(stat -c %d:%i {backup})" = {original}')
            if replacement is None:
                guard += f" && test ! -e {path} && test ! -L {path}"
            else:
                guard += (f' && test ! -L {path} && test -d {path} && '
                          f'test "$(stat -c %d:%i {path})" = {shlex.quote(replacement)} && rm -rf {path}')
            self.app_script(f'{guard} && mv {backup} {path} && '
                            f'test "$(stat -c %d:%i {path})" = {original} && test ! -e {backup}')
            return "original inode restored"

        attempt("listener", stop_listener)
        attempt("quiescence", check_quiescence)
        for record in reversed(self.moved):
            attempt(record["path"], lambda: restore_directory(record))
        if self.input_created:
            attempt("import_input", lambda: self.app_script(f"rm -f {self.input}").returncode)
        if self.client_copied:
            attempt("package_client", lambda: self.app_script(f"rm -f {self.client}").returncode)
        if self.client_pushed:
            attempt("uploaded_client", lambda: self.command(
                "shell", "rm", "-f", self.client_upload).returncode)
        self.result["checks"]["restoration"] = results
        if errors:
            raise ExceptionGroup("Android cleanup", errors)

    def state_after_work(self):
        return self.properties(self.app("files/runtime-state/snapshot.properties"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--client", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--apk", type=Path, help="update the stopped device with this Debug APK")
    parser.add_argument("--force-install", action="store_true",
                        help="reinstall --apk even when installed base.apk SHA-256 already matches")
    args = parser.parse_args()
    with core.signal_cleanup_guard() as guard, core.device_lock(args.serial, owner="s344-control-ipc"):
        acceptance = ControlAcceptance(args, signal_guard=guard)
        acceptance.run()
        print(json.dumps(acceptance.result, ensure_ascii=False))


if __name__ == "__main__":
    main()
