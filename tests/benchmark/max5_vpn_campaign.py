#!/usr/bin/env python3
"""Run one installed MAX5 arm on a stopped Pixel, using pixel_quick prepare inputs."""
import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import re
import shlex
import signal
import subprocess
import time
import tempfile
import zipfile

import pixel_quick as quick
import root_batch
import max5_vpn_report as report
from max5_vpn_report import HOST, PORT, UID, require
from root_batch import save

COMMANDS = ("show threads", "show product topology", "show product primary", "show product tun",
            "show product flow-stack", "show product batch", "show product dns",
            "show buffers", "show runtime", "show product flows")
RULE = "pref 14000 to 10.251.99.2/32 lookup main"
TRANSIENT = re.compile(r"broken pipe|pipe closed|device offline|connection reset|"
                       r"transport error|UtilAcceptVsock|no devices/emulators|device .* not found|incomplete native CLI",
                       re.I)


def retry_read(operation, seconds=30):
    """Retry reads, never replay an ambiguous start, client, peer reset or stop."""
    end = time.monotonic() + seconds
    while True:
        try:
            return operation()
        except RuntimeError as error:
            if str(error).strip() and not TRANSIENT.search(str(error)):
                raise
            if time.monotonic() >= end:
                raise
        except (subprocess.TimeoutExpired, BrokenPipeError):
            if time.monotonic() >= end:
                raise
        time.sleep(.3)


class Device(quick.Device):
    def state(self, **kwargs):
        def snapshot():
            value = super(Device, self).state(**kwargs)
            if not value.get("state"):
                raise RuntimeError("pipe closed during state read")
            return value
        return retry_read(snapshot)

    def inspect(self, command, **kwargs):
        return retry_read(lambda: self.root(command, **kwargs))

    def read_file(self, path, timeout=15):
        marker = "MAX5_FILE_END"
        def read():
            text = self.root("cat " + shlex.quote(path) + " && echo " + marker, timeout=timeout)
            if not text.endswith(marker + "\n"):
                raise RuntimeError("pipe closed during file read")
            return text[:-len(marker) - 1]
        return retry_read(read)

    def read_stop_log(self, path):
        # Trigger at most once. If the transport dies after the FIFO write,
        # fetch the completed file instead of writing the gate a second time.
        try:
            return self.read_retained_vpn_log(path, cleanup=True)
        except (subprocess.TimeoutExpired, BrokenPipeError):
            pass
        except RuntimeError as error:
            if not TRANSIENT.search(str(error)):
                raise
        self.inspect(f'n=0; until [ -f {path}.done ]; do n=$((n+1)); test "$n" -lt 100 || exit 1; sleep .1; done',
                     timeout=20)
        return self.read_file(path, timeout=30)

    def wait_process_gone(self, name, timeout=10, cleanup=False):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            out = retry_read(lambda: self.command("shell", "pidof", name,
                                                  check=False, cleanup=cleanup, timeout=5),
                             seconds=15)
            if not out.strip():
                return
            time.sleep(.05)
        raise TimeoutError("process did not exit: " + name)

    def force_stop(self):
        retry_read(lambda: self.command("shell", "am", "force-stop",
                                        quick.PACKAGE, cleanup=True, timeout=8),
                   seconds=20)

    def transition(self, target, *args):
        # With WSL interop the pipe can go away after AM has accepted the intent.
        try:
            self.action(*args, timeout=20)
        except RuntimeError as error:
            if not TRANSIENT.search(str(error)):
                raise
        except (subprocess.TimeoutExpired, BrokenPipeError):
            pass
        return self.wait_state(target, "vpn" if target == "running" else None,
                               cleanup=target == "stopped")


@contextmanager
def isolated_peer(device, remote):
    """One device-side supervisor owns the namespace, PID, link and rule even on EOF."""
    command = shlex.join(["taskset", "80", device.helper, "server", HOST, str(PORT)])
    child = """set -e
        n=0
        until ip link show mx4peer >/dev/null 2>&1; do
            n=$((n+1)); test "$n" -lt 200; sleep .05
        done
        ip link set lo up
        ip addr add 10.251.99.2/30 dev mx4peer
        ip link set mx4peer up
        exec """ + command
    script = """set -e
        cd """ + shlex.quote(remote) + """
        ip -4 rule show > rules.original
        ip -4 route show table main > routes.original
        ! grep -q 'to 10\\.251\\.99\\.2\\b' rules.original || exit 1
        ! grep -q '10\\.251\\.99\\.0/30' routes.original || exit 1
        ! ip link show mx4host >/dev/null 2>&1 || exit 1
        ! ip link show mx4peer >/dev/null 2>&1 || exit 1
        link=no; rule=no; pid=
        cleanup() {
            set +e
            trap '' HUP INT TERM
            if [ "$rule" = yes ]; then ip rule del """ + RULE + """; fi
            if [ "$link" = yes ]; then ip link del mx4host; fi
            if [ -n "$pid" ]; then
                if grep -q "^PPid:[[:space:]]*$$"'$' "/proc/$pid/status"; then
                    kill -TERM "$pid"
                fi
                wait "$pid"
            fi
            echo done > cleaned
        }
        trap cleanup EXIT
        trap 'exit 1' HUP INT TERM
        unshare -n sh -c """ + shlex.quote(child) + """ </dev/null > peer.json &
        pid=$!
        current=$(readlink /proc/self/ns/net)
        n=0
        while [ "$(readlink /proc/$pid/ns/net)" = "$current" ]; do
            n=$((n+1)); test "$n" -lt 200; sleep .02
        done
        private=$(readlink /proc/$pid/ns/net)
        test -n "$private" && test "$private" != "$current" || exit 1
        # A signal between successful creation and the ownership flag must
        # not orphan either resource. EOF still triggers teardown below.
        trap '' HUP INT TERM
        ip link add mx4host type veth peer name mx4peer
        link=yes
        ip link set mx4peer netns "$pid"
        ip addr add 10.251.99.1/30 dev mx4host
        ip link set mx4host up
        ip rule add """ + RULE + """
        rule=yes
        trap 'exit 1' HUP INT TERM
        echo "$pid" > peer.pid
        read -r done || :
    """
    # Don't wait for a Python selector event on an adb.exe pipe. The helper
    # flushes one ready line on-device; poll both files with a bounded shell.
    argv = device.prefix + ["shell", "-T", "su", "-c", shlex.quote(script)]
    with (device.output / "peer-supervisor.log").open("wb") as log, subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT) as proc:
        try:
            ready = device.inspect(f"""cd {remote} || exit 1
                n=0
                until [ -s peer.pid ] && grep -q '"ready":true' peer.json 2>/dev/null; do
                    [ ! -e cleaned ] || exit 1
                    n=$((n+1)); [ "$n" -lt 150 ] || exit 1; sleep .1
                done
                cat peer.pid peer.json""", timeout=25)
            pid, raw = ready.strip().splitlines()
            info = json.loads(raw)
            require(re.fullmatch("[1-9][0-9]*", pid) and info.get("ready") is True
                    and info["bind"] == HOST and info["port"] == PORT, "isolated peer not ready")
            save(device.output, "peer.json", dict(info, pid=int(pid)))

            def query(name, case_id, op):
                require(proc.poll() is None, "peer supervisor exited")
                cmd = shlex.join(["nsenter", "-t", pid, "-n", "--", device.helper,
                                  "query", HOST, str(PORT), str(case_id), op])
                path = f"{remote}/{name}-{op}.json"
                return execute_once(device, cmd, path, 3, privileged=True)
            yield query
        finally:
            try:
                proc.communicate(input=b"done\n", timeout=20)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(timeout=10)
                raise
            finally:
                audit = device.inspect(f"""cd {remote} || exit 1
                    ip -4 rule show && ip link show && cat cleaned
                    if [ -s peer.pid ]; then
                        pid=$(cat peer.pid)
                        [ ! -e "/proc/$pid" ] || exit 1
                    fi""", cleanup=True)
                save(device.output, "peer-cleanup.txt", audit)
                require("done" in audit.splitlines() and not re.search(
                    r"mx4host|mx4peer|to 10\.251\.99\.2\b", audit), "peer cleanup failed")
            require(proc.returncode == 0, "peer supervisor failed")


def restore(device, original, placement):
    device.wait_state("stopped", cleanup=True)
    device.wait_process_gone("libvpp_runtime.so", timeout=10, cleanup=True)
    if retry_read(lambda: root_batch.saved_placement(device)) == original:
        return
    current = retry_read(lambda: root_batch.saved_placement(device))
    owner, io = placement.split(",")
    require(current["values"] == {**original["values"], "workerCpuIds": owner, "tunIoCpuId": io},
            "unrelated placement change; see placement-before.json")
    path = root_batch.PLACEMENT
    if original["xml_base64"] is None:
        script = f"rm {path}"
    else:
        script = f"""tmp=$(mktemp {path}.XXXXXX) || exit 1
            trap 'rm -f "$tmp"' EXIT
            echo {shlex.quote(original['xml_base64'])} | base64 -d > "$tmp" && mv "$tmp" {path}"""
    root_batch.placement_command(device, script)
    require(retry_read(lambda: root_batch.saved_placement(device)) == original,
            "worker-placement.xml readback failed")


@contextmanager
def lifetime(device, placement, folder, remote):
    owner, io = placement.split(",")
    retained = None
    try:
        state = device.transition("running", "--ez", "runtimeStart", "true", "--es",
                                  "runtimeProfile", "vpn", "--es", "runtimeWorkerCpuIds", owner,
                                  "--es", "runtimeTunIoCpuId", io)
        save(folder, "runtime.json", state)
        pid = int(device.inspect("pidof libvpp_runtime.so").strip())
        service = int(device.inspect("pidof " + quick.PACKAGE + ":runtime").strip())
        require(pid > 0 and service > 0, "ambiguous runtime identity")
        log = remote + "/" + folder.name + ".log"
        device.retain_vpn_log(log)
        retained = log
        save(folder, "startup.conf", device.inspect(
            f"cat /data/data/{quick.PACKAGE}/files/profiles/vpn/vpp/startup.conf"))
        yield int(state["generation"]), pid, service
    finally:
        stopped = device.transition("stopped", "--ez", "runtimeStop", "true")
        save(folder, "stopped.json", stopped)
        device.wait_process_gone("libvpp_runtime.so", timeout=10, cleanup=True)
        # As in pixel_quick, wait for native exit before evicting the stopped
        # app's SharedPreferences cache and pending onDestroy callbacks.
        device.force_stop()
        device.wait_process_gone(quick.PACKAGE + ":runtime", timeout=10, cleanup=True)
        if retained:
            raw = save(folder, "native-stop.txt", device.read_stop_log(retained))
            quick.validate_vpn_stop(raw, state["generation"], 1)


def snapshot(device, folder, side, pid, service):
    # Read CPU closest to the client; keep CLI barriers outside the tick interval.
    def diagnostics():
        rules = save(folder, side + "-rules.txt", device.inspect("ip -4 rule show"))
        report.verify_rules(rules)
        raw = retry_read(lambda: device.cli("vpn", COMMANDS))
        save(folder, side + "-cli.txt", raw)
        save(folder, side + "-smaps_rollup.txt", device.inspect(f"cat /proc/{pid}/smaps_rollup"))
        save(folder, side + "-environment.txt", device.inspect(
            f"cat /proc/{pid}/task/*/status | grep -E '^(Name:|Cpus_allowed_list:)' ; "
            "cat /sys/devices/system/cpu/online /sys/devices/system/cpu/cpufreq/policy*/scaling_cur_freq; "
            "dumpsys battery | grep temperature"))
    if side == "before":
        diagnostics()
    text = device.inspect(f"cat /proc/uptime /proc/{service}/stat /proc/{pid}/task/*/stat")
    uptime, runtime, tasks = text.split("\n", 2)
    save(folder, side + "-stat.txt", tasks)
    save(folder, side + "-runtime-stat.txt", runtime)
    save(folder, side + "-uptime.txt", uptime)
    if side == "after":
        diagnostics()


def run_client(device, path, spec, case_id):
    argv = ["taskset", "40", device.helper, "client", HOST, PORT, case_id, spec["case"],
            spec["requested_ms"], spec["threads"], spec["flows_per_thread"]]
    if spec["case"] == "udp-burst":
        argv += [spec["fixed_source_port_base"], spec["silence_ms"]]
    elif spec["case"] in ("udp-fixed", "tcp-new"):
        argv += [spec["fixed_source_port_base"], 1, spec["offered_rate"], 1]
    # No su here. A complete remote result survives a lost ADB reply. Never run
    # the same load twice against a partially consumed generation.
    cmd = f'test "$(id -u)" = {UID} && ' + shlex.join(list(map(str, argv)))
    return execute_once(device, cmd, path, spec["requested_ms"] / 1000)


def execute_once(device, cmd, path, duration, privileged=False):
    script = f'{cmd} > {path}.tmp && mv {path}.tmp {path} && cat {path}'
    try:
        raw = (device.root(script, timeout=duration + 25) if privileged else
               device.command("shell", script, timeout=duration + 25))
        return json.loads(raw)
    except (subprocess.TimeoutExpired, BrokenPipeError, json.JSONDecodeError):
        pass
    except RuntimeError as error:
        if not TRANSIENT.search(str(error)):
            raise
    wait = int(duration * 10) + 100
    device.inspect(f'n=0; until [ -s {path} ]; do n=$((n+1)); test "$n" -lt {wait} || exit 1; sleep .1; done',
                   timeout=wait / 10 + 10)
    return json.loads(device.read_file(path))


def capture(device, query, remote, folder, mode, case_id, runtime):
    generation, pid, service = runtime
    spec = report.workload(folder.name, mode)
    idle = spec["case"] == "idle"
    save(folder, "window.json", dict(generation=generation, case_id=case_id, spec=spec))
    if idle:
        device.command("shell", "input", "keyevent", "KEYCODE_HOME")
        time.sleep(3)
    else:
        peer = save(folder, "reset.json", query(folder.name, case_id, "R"))
        require(peer["case_id"] == case_id and peer["tcp_control_requests"] == 1
                and not (peer["udp_received_packets"] or peer["tcp_requests"]
                         or peer["tcp_offered_bytes"]), "peer reset failed")
    peak = folder.name == "tcp64"
    monitor = remote + "/rss.jsonl"
    snapshot(device, folder, "before", pid, service)
    if peak:
        # The helper exits on its own fixed deadline; select only samples inside client time.
        duration = spec["requested_ms"] + 1500
        device.root(f"{device.helper} monitor {pid} {duration} > {monitor} 2>/dev/null </dev/null &")
    if idle:
        time.sleep(spec["requested_ms"] / 1000)
    else:
        client = run_client(device, remote + "/" + folder.name + ".json", spec, case_id)
        save(folder, "client.json", client)
    snapshot(device, folder, "after", pid, service)
    if not idle:
        save(folder, "peer.json", query(folder.name, case_id, "Q"))
    if peak:
        save(folder, "rss.jsonl", device.read_file(monitor))


def identity(device, manifest):
    root_batch.manifest_check(manifest, strict=False)
    require(manifest["serial"] == quick.SERIAL and manifest["model"] == "Pixel 6a"
            and manifest["peer_host"] == HOST and manifest["peer_port"] == PORT
            and manifest["uid"] != UID and manifest["profiling"] is False
            and manifest["suite"] in quick.VPN_SUITES, "expected frozen Pixel VPN manifest")
    require(re.fullmatch(r"/data/local/tmp/sakamoto-benchmark-[0-9a-f]{12}", manifest["remote"]),
            "unexpected helper location")
    device.helper = manifest["remote"] + "/socket-load"
    apk = device.inspect("pm path " + quick.PACKAGE).strip().removeprefix("package:")
    require(apk == manifest["apk"] and apk.startswith("/data/app/") and apk.endswith("/base.apk"),
            "installed package changed")
    # Same immutable helper, rules and installed-APK contract as pixel_quick.
    actual = device.inspect("sha256sum " + shlex.join([apk, manifest["rules_path"], device.helper]))
    require([line.split()[0] for line in actual.splitlines()] ==
            [manifest[k] for k in ("apk_sha256", "rules_sha256", "android_sha256")]
            and quick.digest(quick.SOURCE) == manifest["source_sha256"], "stale prepared inputs")
    # A stock Pixel need not provide unzip. Pull into an existing directory
    # so dev/adb also translates the WSL path for Windows transports.
    with tempfile.TemporaryDirectory(dir=device.output) as temp:
        retry_read(lambda: device.command("pull", apk, temp, timeout=90))
        with zipfile.ZipFile(Path(temp) / "base.apk") as archive:
            stage = archive.read("assets/product-stage.properties").decode("utf-8")
    save(device.output, "product-stage.properties", stage)
    props = quick.properties(stage)
    for key, value in {"vpnTunMtu": "10000", "vpnTcpMss": "9940", "vpnBufferDataBytes": "10240",
                       "vpnTcpBufferBytes": "65528", "vpnBufferVirtualOnly": "ON"}.items():
        require(props.get(key) == value, "wrong packet profile: " + key)
    switches = {k: props[k] for k in ("vpnUdpBatchExperiment", "vpnTcpProgressExperiment",
                                     "vpnTcpBatchExperiment")}
    require(all(v in ("ON", "OFF") for v in switches.values()), "invalid HEV flags")
    return switches


def run(args):
    manifest = report.read(args.manifest)
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    require(manifest.get("serial") == quick.SERIAL, "wrong Pixel serial")
    device = Device(manifest["serial"], output)
    require(device.command("shell", "id", "-u").strip() == str(UID), "non-shell adb client")
    initial = device.state()
    require(initial.get("state") == "stopped" and initial.get("mayBeActive") == "false",
            "start from an ordinary stopped runtime")
    device.wait_process_gone("libvpp_runtime.so")
    switches = identity(device, manifest)
    original = save(output, "placement-before.json", retry_read(lambda: root_batch.saved_placement(device)))
    index = dict(schema="max5-vpn-v1", label=args.label, mode=args.mode, switches=switches,
                 placement=args.cpu_placement, started_ns=time.time_ns(), status="INCOMPLETE",
                 clock_ticks=int(device.inspect("getconf CLK_TCK").strip()),
                 windows=[], errors={}, cleanup=False,
                 **{k: manifest[k] for k in ("serial", "apk_sha256", "rules_sha256", "android_sha256")})
    save(output, "campaign.json", index)
    remote = device.command("shell", "mktemp", "-d", "/data/local/tmp/max5.XXXXXXXX").strip()
    require(re.fullmatch(r"/data/local/tmp/max5\.[A-Za-z0-9]{8}", remote), "unsafe device directory")
    print("Device evidence:", remote, flush=True)
    index["remote"] = remote
    generations = set()
    try:
        try:
            with isolated_peer(device, remote) as query:
                for group in report.groups(args.mode):
                    first = output / group[0]
                    first.mkdir()
                    with lifetime(device, args.cpu_placement, first, remote) as runtime:
                        require(runtime[0] not in generations, "cold start reused a generation")
                        generations.add(runtime[0])
                        for case_id, name in enumerate(group, start=1):
                            print(args.label, name, "generation", runtime[0], flush=True)
                            folder = output / name
                            if folder != first:
                                folder.mkdir()
                            capture(device, query, remote, folder, args.mode, case_id, runtime)
                            index["windows"].append(name)
                            save(output, "campaign.json", index)
                    # Don't insert host-side report computation between sequence phases.
                    for name in group:
                        try:
                            save(output / name, "metrics.json", report.measure(output / name, index))
                        except (ValueError, KeyError, RuntimeError, TypeError, ArithmeticError) as error:
                            index["errors"][name] = str(error)
                            print(name, "invalid:", error, flush=True)
        finally:
            restore(device, original, args.cpu_placement)
        rules = device.inspect("sha256sum " + shlex.quote(manifest["rules_path"]))
        require(rules.split()[0] == index["rules_sha256"], "rules changed")
        # Only the private mktemp directory created above, after native stop,
        # reader completion and link/process audit. Preserve it on cleanup failure.
        device.root(f"cd {remote} && rm -f ./*.log ./*.log.ready ./*.log.done ./*.json ./*.jsonl "
                    f"./peer.pid ./cleaned ./rules.original ./routes.original && rmdir {remote}")
        index["cleanup"] = True
        index["status"] = "INVALID" if index["errors"] else "COMPLETE"
    finally:
        index["finished_ns"] = time.time_ns()
        save(output, "campaign.json", index)
    return int(index["status"] != "COMPLETE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--label", required=True)
    parser.add_argument("--mode", choices=("quick", "full"), default="quick")
    parser.add_argument("--cpu-placement", choices=report.PLACEMENTS, default="1,2")
    args = parser.parse_args()

    def stop(signum, frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
