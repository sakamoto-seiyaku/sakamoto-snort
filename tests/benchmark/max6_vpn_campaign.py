#!/usr/bin/env python3
"""Run one installed MAX6 arm on a stopped Pixel, using pixel_quick prepare inputs."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
import json
from pathlib import Path
import re
import secrets
import shlex
import signal
import subprocess
import time
import tempfile
import zipfile

import pixel_quick as quick
import root_batch
import max6_vpn_report as report
from max5_vpn_campaign import Device as BaseDevice, execute_once, retry_read
from max5_vpn_report import HOST, PORT, UID, require
from root_batch import save

COMMANDS = ("show threads", "show product topology", "show product primary", "show product tun",
            "show product flow-stack", "show product batch", "show product dns",
            "show buffers", "show runtime", "show product flows")
RULE = "pref 14000 to 10.251.99.2/32 lookup main"


class Device(BaseDevice):
    def inspect(self, command, **kwargs):
        # WSL adb.exe may return success with an empty/truncated stdout pipe.
        # An empty property or log is legitimate only with the trailing marker.
        marker = "MAX6_READ_END"
        script = f"(\n{command}\n)\nrc=$?\n[ \"$rc\" = 0 ] || exit \"$rc\"\necho {marker}"
        kwargs.setdefault("timeout", 5)

        def once():
            value = self.root(script, **kwargs)
            if not value.endswith(marker + "\n"):
                raise RuntimeError("pipe closed during diagnostic read")
            return value[:-len(marker)-1]

        return retry_read(once)


@contextmanager
def isolated_peer(device, remote, base, listeners, udp_ports=64):
    """One device-side supervisor owns the namespace, PID, link and rule even on EOF."""
    command = shlex.join(["taskset", "80", device.helper, "server", HOST, str(base),
                          str(listeners), str(udp_ports)])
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
                    and info["bind"] == HOST and info["port"] == base and info["udp_ports"] == udp_ports
                    and info["tcp_ports"] == listeners, "isolated peer not ready")
            save(device.output, "peer.json", dict(info, pid=int(pid)))

            def query(name, case_id, op):
                require(proc.poll() is None, "peer supervisor exited")
                cmd = shlex.join(["nsenter", "-t", pid, "-n", "--", device.helper,
                                  "query", HOST, str(base), str(case_id), op])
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
    owner, io = placement.split(":")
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
    owner, io = placement.split(":")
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
        try:
            if retained and getattr(device, "scaling", False):
                save(folder, "broker-stop.txt", broker_log(device, service))
        finally:
            device.force_stop()
        device.wait_process_gone(quick.PACKAGE + ":runtime", timeout=10, cleanup=True)
        if retained:
            raw = save(folder, "native-stop.txt", device.read_stop_log(retained))
            quick.validate_vpn_stop(raw, state["generation"], len(owner.split(",")))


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
                       "vpnBufferVirtualOnly": "ON"}.items():
        require(props.get(key) == value, "wrong packet profile: " + key)
    switches = {k: props[k] for k in ("vpnUdpBatchExperiment", "vpnTcpProgressExperiment",
                                     "vpnTcpBatchExperiment")}
    require(all(v in ("ON", "OFF") for v in switches.values()), "invalid HEV flags")
    require(props.get("vpnTcpBufferBytes") in ("65528", "131072", "262144"),
            "unexpected sender size")
    return dict(switches, vpnTcpBufferBytes=props["vpnTcpBufferBytes"])


def run_client(device, path, spec, case_id, port):
    argv = ["taskset", "40", device.helper, "client", HOST, port, case_id,
            "tcp-new-eof" if spec.get("tcp_wait_eof") else spec["case"],
            spec["requested_ms"], spec["threads"], spec["flows_per_thread"]]
    if spec["case"] == "udp-burst":
        argv += [spec["fixed_source_port_base"], spec["silence_ms"]]
    elif spec["case"] in ("udp-fixed", "tcp-new"):
        argv += [spec["fixed_source_port_base"], 1, spec["offered_rate"], 1]
        if "dst_port_span" in spec:
            argv += ["--dst-port-span", spec["dst_port_span"]]
    elif spec["fixed_source_port_base"]:
        argv += ["--client-port", spec["fixed_source_port_base"]]
    # No su here. A complete remote result survives a lost ADB reply. Never run
    # the same load twice against a partially consumed generation.
    cmd = f'test "$(id -u)" = {UID} && ' + shlex.join(list(map(str, argv)))
    return execute_once(device, cmd, path, spec["requested_ms"] / 1000)


def port_state(device, port, span=1):
    # /proc uses little-endian IPv4 words. Include mapped IPv4 TCP6 entries;
    # distinguish the veth underlay source from the inner tunnel address.
    suffixes = {f"0263FB0A:{p:04X}" for p in range(port, port + span)}
    pattern = "|".join(sorted(suffixes))
    raw = device.inspect(f"""set -e
        cat /proc/sys/net/ipv4/ip_local_port_range
        grep -h -E '{pattern}' /proc/net/tcp /proc/net/tcp6 || test "$?" -eq 1
        echo PORT_END""", timeout=30)
    lines = raw.splitlines()
    require(len(lines) >= 2 and lines[-1] == "PORT_END", "missing TCP tuple ledger")
    lo, hi = map(int, lines[0].split())
    active = tw = outer = 0
    for line in lines[1:-1]:
        local, peer, state = line.split()[1:4]
        if peer.removeprefix("0000000000000000FFFF0000") not in suffixes:
            continue
        active += 1
        if state == "06":
            tw += 1
            if local.split(":")[0].endswith("0163FB0A"):
                outer += 1
    return dict(port=port, span=span, ephemeral_range=[lo, hi], sockets=active,
                time_wait=tw, underlay_time_wait=outer)


def broker_log(device, service):
    return device.inspect(f"logcat -d -v raw --pid={service} -s SakamotoSocketBroker:I", timeout=5)


@contextmanager
def broker_timing(device, enable, index):
    key = "log.tag.SakamotoBrokerTiming"
    def readback():
        return device.inspect("getprop " + key, timeout=5).strip()
    previous = readback()
    index["broker_timing_property"] = "D" if enable else previous
    index["broker_parallel_property"] = device.inspect(
        "getprop log.tag.SakamotoBrokerParallel", timeout=5).strip()
    if not enable or previous == "D":
        yield
        return
    try:
        device.root("setprop " + key + " D")
        require(readback() == "D", "broker timing not enabled")
        yield
    finally:
        current = readback()
        if current != previous:
            require(current == "D", "broker setting changed externally")
            device.root(shlex.join(["setprop", key, previous]), cleanup=True)
            require(readback() == previous, "broker timing restore failed")


def snapshot(device, folder, side, pid, service):
    def diagnostics():
        rules = save(folder, side + "-rules.txt", device.inspect("ip -4 rule show"))
        if pid:
            report.verify_rules(rules)
            raw = retry_read(lambda: device.cli("vpn", COMMANDS))
            save(folder, side + "-cli.txt", raw)
            save(folder, side + "-smaps_rollup.txt", device.inspect(f"cat /proc/{pid}/smaps_rollup"))
            if getattr(device, "scaling", False):
                save(folder, side + "-broker.txt", broker_log(device, service))
                save(folder, side + "-runtime-smaps.txt",
                     device.inspect(f"cat /proc/{service}/smaps_rollup", timeout=5))
        else:
            report.verify_direct(rules)
            require(device.state()["state"] == "stopped", "direct control no longer stopped")
        affinity = (f"cat /proc/{pid}/task/*/status | grep -E '^(Name:|Cpus_allowed_list:)' ; "
                    if pid else "")
        save(folder, side + "-environment.txt", device.inspect(
            affinity + "cat /sys/devices/system/cpu/online; dumpsys battery | grep temperature; "
            "dumpsys thermalservice | grep 'Thermal Status:'; "
            "echo energy_uptime=$(cut -d' ' -f1 /proc/uptime); "
            "for f in charge_counter current_now voltage_now energy_now status; do "
            'p=/sys/class/power_supply/battery/$f; if [ -r "$p" ]; then echo "$f=$(cat "$p")"; fi; done'))
    if side == "before":
        diagnostics()
    if getattr(device, "scaling", False):
        target = pid or report.read(device.output / "peer.json")["pid"]
        save(folder, side + "-scheduler.txt", device.inspect(f"""set -e
            for task in /proc/{target}/task/*; do
                echo "tid=$(basename "$task")"
                cat "$task/schedstat"
                grep -E '^(Cpus_allowed_list:|voluntary_ctxt_switches:|nonvoluntary_ctxt_switches:)' "$task/status"
                grep -E 'nr_wakeups[[:space:]]*:' "$task/sched" || :
                grep -E '^sysc[wr]:' "$task/io"
            done
            for path in /sys/devices/system/cpu/cpufreq/policy*/stats/time_in_state; do
                if [ -r "$path" ]; then echo "freq=$path"; cat "$path"; fi
            done
            echo END""", timeout=5))
        if not pid:
            save(folder, side + "-stat.txt", device.inspect(f"cat /proc/{target}/stat", timeout=5))
            save(folder, side + "-smaps_rollup.txt",
                 device.inspect(f"cat /proc/{target}/smaps_rollup", timeout=5))
    if pid:
        text = device.inspect(f"cat /proc/uptime /proc/{service}/stat /proc/{pid}/task/*/stat")
        uptime, runtime, tasks = text.split("\n", 2)
        save(folder, side + "-stat.txt", tasks)
        save(folder, side + "-runtime-stat.txt", runtime)
        save(folder, side + "-uptime.txt", uptime)
    if side == "after":
        diagnostics()


def capture(device, query, remote, folder, index, case_id, runtime, profiler=None):
    name = folder.name
    generation, pid, service = runtime
    spec = report.window_spec(index, name)
    idle = spec["case"] == "idle"
    port = index["ports"][name]
    span = spec.get("dst_port_span", 1)
    save(folder, "window.json", dict(generation=generation, pid=pid, service=service,
                                     case_id=case_id, spec=spec, port=port))
    if spec["case"].startswith("udp-"):
        report.check_listener(report.read(device.output / "peer.json"), port)
    if idle:
        device.command("shell", "input", "keyevent", "KEYCODE_HOME")
        time.sleep(3)
    else:
        peer = save(folder, "reset.json", query(name, case_id, "R"))
        require(peer["case_id"] == case_id and peer["tcp_control_requests"] == 1
                and not (peer["udp_received_packets"] or peer["tcp_requests"]
                         or peer["tcp_offered_bytes"]), "peer reset failed")
    if spec["case"].startswith("tcp"):
        old = save(folder, "before-port.json", port_state(device, port, span))
        require(old["sockets"] == 0, "destination is not cold; choose another --port-base")
    snapshot(device, folder, "before", pid, service)
    duration = spec["requested_ms"]
    profile = (profiler(device, remote, folder, index, runtime)
               if profiler and not idle else nullcontext())
    with profile:
        load(device, remote, folder, pid, spec, case_id, port, duration)
        snapshot(device, folder, "after", pid, service)
    if not idle:
        save(folder, "peer.json", query(name, case_id, "Q"))
    if spec["case"].startswith("tcp"):
        save(folder, "after-port.json", port_state(device, port, span))
    save(folder, "monitor.jsonl", device.read_file(f"{remote}/{name}.jsonl"))
    if pid and spec["case"] == "tcp-new" and ("plan" in index or not name.startswith("seq-")):
        time.sleep(1)
        save(folder, "drain.txt", retry_read(lambda: device.cli("vpn", ("show product flow-stack",))))


def load(device, remote, folder, pid, spec, case_id, port, duration):
    name = folder.name
    # One bounded monitor per window, not per thread. Keep it alive only for
    # the client interval. The peer is the physical control's reference PID.
    target = pid or report.read(device.output / "peer.json")["pid"]
    monitor = f"{remote}/{name}.jsonl"
    device.root(f"{device.helper} monitor {target} {duration + 600} 200000 8 "
                f"> {monitor} 2>/dev/null </dev/null &")
    if spec["case"] == "idle":
        time.sleep(duration / 1000)
    else:
        args = (device, remote + "/" + name + ".json", spec, case_id, port)
        if pid and name.startswith("churn-"):
            with ThreadPoolExecutor(max_workers=1) as pool:
                start = time.monotonic()
                result = pool.submit(run_client, *args)
                # Separate endurance cells: sparse CLI barriers are deliberately
                # excluded from quick and nominal rate windows.
                for seconds in range(15, duration // 1000, 15):
                    try:
                        result.result(timeout=max(0, start + seconds - time.monotonic()))
                        break
                    except TimeoutError:
                        save(folder, f"closing-{seconds}.txt", retry_read(
                            lambda: device.cli("vpn", ("show product flow-stack",))))
                save(folder, "client.json", result.result())
        else:
            save(folder, "client.json", run_client(*args))


def run(args, plan=None, before_window=None, profiler=None):
    report.placement(args.cpu_placement)
    schedule = plan["groups"] if plan else report.groups(args.mode, args.physical)
    base = args.port_base
    if base is None:
        base = (12000 if args.physical else 26000) + 64 * secrets.randbelow(120)
    ports = plan["ports"] if plan else report.port_plan(schedule, base)
    manifest = report.read(args.manifest)
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=False)
    require(manifest.get("serial") == quick.SERIAL, "wrong Pixel serial")
    device = Device(manifest["serial"], output)
    device.scaling = plan is not None
    require(device.command("shell", "id", "-u").strip() == str(UID), "non-shell adb client")
    initial = device.state()
    require(initial.get("state") == "stopped" and initial.get("mayBeActive") == "false",
            "start from an ordinary stopped runtime")
    device.wait_process_gone("libvpp_runtime.so")
    switches = identity(device, manifest)
    original = save(output, "placement-before.json", retry_read(lambda: root_batch.saved_placement(device)))
    index = dict(schema="max6-vpn-v1", physical=args.physical, ports=ports, base=base, label=args.label, mode=args.mode, switches=switches,
                 placement=args.cpu_placement, started_ns=time.time_ns(), status="INCOMPLETE",
                 clock_ticks=int(device.inspect("getconf CLK_TCK").strip()),
                 windows=[], errors={}, cleanup=False,
                 **{k: manifest[k] for k in ("serial", "apk_sha256", "rules_sha256", "android_sha256")})
    if plan:
        index.update(schema="max7-vpn-v1", plan=plan, profiled=profiler is not None,
                     build=device.inspect("getprop ro.build.fingerprint", timeout=5).strip(),
                     boot_id=device.inspect("cat /proc/sys/kernel/random/boot_id", timeout=5).strip(),
                     mtu=10000, fixture="su netns/veth", product="ordinary VpnService")
    device.inspect("""set -e
        ! ip link show mx4host >/dev/null 2>&1 || exit 1
        ! ip link show mx4peer >/dev/null 2>&1 || exit 1
        if ip -4 rule show | grep -q 'to 10\\.251\\.99\\.2\\b'; then exit 1; fi
        if ip -4 route show table main | grep -q '10\\.251\\.99\\.0/30'; then exit 1; fi""")
    save(output, "campaign.json", index)
    remote = device.command("shell", "mktemp", "-d", "/data/local/tmp/max6.XXXXXXXX").strip()
    require(re.fullmatch(r"/data/local/tmp/max6\.[A-Za-z0-9]{8}", remote), "unsafe device directory")
    print("Device evidence:", remote, flush=True)
    index["remote"] = remote
    generations = set()
    try:
        try:
            tcp = plan["tcp_ports"] if plan else max(ports.values()) - base + 1
            udp = plan["udp_ports"] if plan else 64
            timing = broker_timing(device, args.broker_timing, index) if plan and not args.physical else nullcontext()
            with isolated_peer(device, remote, base, tcp, udp) as query, timing:
                for group in schedule:
                    first = output / group[0]
                    first.mkdir()
                    context = (nullcontext((0, None, None)) if args.physical else
                               lifetime(device, args.cpu_placement, first, remote))
                    with context as runtime:
                        require(args.physical or runtime[0] not in generations, "cold start reused a generation")
                        generations.add(runtime[0])
                        for case_id, name in enumerate(group, start=1):
                            print(args.label, name, "generation", runtime[0], flush=True)
                            folder = output / name
                            if folder != first:
                                folder.mkdir()
                            if not before_window or before_window(device, folder, index, runtime) is not False:
                                capture(device, query, remote, folder, index, case_id, runtime, profiler)
                            index["windows"].append(name)
                            save(output, "campaign.json", index)
                    # Don't insert host-side report computation between sequence phases.
                    for name in group:
                        if name in index["errors"]:
                            continue
                        try:
                            save(output / name, "metrics.json", report.measure(output / name, index))
                        except (ValueError, KeyError, RuntimeError, TypeError, ArithmeticError, OSError, IndexError) as error:
                            index["errors"][name] = str(error)
                            print(name, "invalid:", error, flush=True)
        finally:
            if not args.physical:
                restore(device, original, args.cpu_placement)
        rules = device.inspect("sha256sum " + shlex.quote(manifest["rules_path"]))
        require(rules.split()[0] == index["rules_sha256"], "rules changed")
        index["status"] = "INVALID" if index["errors"] else "COMPLETE"
    finally:
        try:
            # Only the private directory, after the peer/process/link audit.
            if (output / "peer-cleanup.txt").exists():
                audit = (output / "peer-cleanup.txt").read_text()
                require("done" in audit.splitlines() and not re.search(
                    r"mx4host|mx4peer|to 10\.251\.99\.2\b", audit), "unsafe peer teardown")
                device.root(f"cd {remote} && rm -f ./*.log ./*.log.ready ./*.log.done ./*.json ./*.jsonl "
                            f"./*.json.tmp ./peer.pid ./cleaned ./rules.original ./routes.original && rmdir {remote}",
                            cleanup=True)
                index["cleanup"] = True
        finally:
            index["finished_ns"] = time.time_ns()
            save(output, "campaign.json", index)
    return int(index["status"] != "COMPLETE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--label", required=True)
    parser.add_argument("--mode", choices=("quick", "full", "close"), default="quick")
    parser.add_argument("--cpu-placement", default="1:2", help="ordered owners:TUN I/O, e.g. 1,2,4:3")
    parser.add_argument("--physical", action="store_true", help="direct, stopped-VPN controls only")
    parser.add_argument("--port-base", type=int, help="reserve distinct 64-port blocks per arm; "
                        "e.g. direct 12000, A 26000, B 26100")
    args = parser.parse_args()

    def stop(signum, frame):
        raise SystemExit(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, stop)
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
