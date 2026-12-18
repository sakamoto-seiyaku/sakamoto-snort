#!/usr/bin/env python3
"""Compare two already-running Pixel 6a Root profiles at the same idle point.

Start Debug Root with --ei debugNativeBuffers 8192, then capture the control:
  python3 tests/device/verify-max4-root-buffers.py --serial SERIAL > ordinary.json
Restart Root externally without that extra, keeping the worker CPUs unchanged:
  python3 tests/device/verify-max4-root-buffers.py --serial SERIAL --baseline ordinary.json

Only the second command gates the saving. Both use ./dev/adb and read-only
diagnostics. VPP Total counts actual pool slots, including active receive loans;
Avail + Cached describes the currently free subset, not installed capacity.
"""
import argparse
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import subprocess
import sys
import time


ADB = Path(__file__).resolve().parents[2] / "dev/adb"
PROFILE = "/data/data/com.sakamoto.snort.androidruntime/files/profiles/root/vpp"
POOL = "/memfd:buffers-numa-0"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_cli(adb):
    # VPP may discard input during Telnet negotiation. Wait for the prompt,
    # then require the echoed result (not just the command line) before quit.
    command = "exec toybox nc -U -w 8 " + PROFILE + "/runtime/cli.sock"
    with subprocess.Popen(adb + [shlex.quote(command)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc, selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 10
        data = bytearray()
        try:
            for marker, request in (
                (b"vpp# ", b"\nshow buffers\nshow memory\necho MAX4_DONE\n"),
                (b"\nMAX4_DONE\n", b"quit\n"),
            ):
                while marker not in data:
                    if not selector.select(max(0, deadline - time.monotonic())):
                        raise TimeoutError("Root VPP CLI timed out")
                    chunk = os.read(proc.stdout.fileno(), 65536)
                    require(chunk, "incomplete Root VPP CLI response")
                    data.extend(chunk.replace(b"\r", b""))
                proc.stdin.write(request)
                proc.stdin.flush()
            proc.communicate(timeout=3)
            require(proc.returncode == 0, "CLI transport failed")
        finally:
            if proc.poll() is None:
                proc.kill()
        return data.decode(errors="replace")


def buffer_mapping(smaps):
    # Patch 0007 keeps the same shared arena name for both layouts. Count
    # exact VMAs only, even when the kernel splits one memfd into several.
    size = rss = 0
    for region in re.split(r"(?m)^(?=[0-9a-f]+-[0-9a-f]+ )", smaps):
        header, _, fields = region.partition("\n")
        if not header.removesuffix(" (deleted)").endswith(" " + POOL):
            continue
        values = {}
        for key in ("Size", "Rss", "KernelPageSize"):
            matches = re.findall(rf"^{key}:\s+(\d+) kB\s*$", fields, re.M)
            require(len(matches) == 1, f"missing or ambiguous {key} for {POOL}")
            values[key] = int(matches[0])
        require(values["KernelPageSize"] == 4, "expected ordinary 4 KiB pages")
        require(values["Rss"] <= values["Size"], "invalid buffer mapping RSS")
        size += values["Size"]
        rss += values["Rss"]
    require(rss > 0, f"missing or nonresident {POOL}")
    return size, rss


def sample(startup, cli, smaps):
    blocks = re.findall(r"^buffers\s*\{([^{}]*)\}", startup, re.M)
    require(len(blocks) == 1, "expected one explicit Root buffers block")
    geometry = " ".join(blocks[0].split())
    layout = geometry.split(" buffers-per-numa ")[0]
    require(layout in ("virtual-only", "page-size default") and
            geometry == layout + " buffers-per-numa 8192 default data-size 2048",
            f"unexpected Root buffer configuration: {geometry}")
    cpus = re.findall(r"^\s*ordered-workers\s+([\d,]+)\s*$", startup, re.M)
    require(len(cpus) == 1, "missing or ambiguous Root CPU placement")

    rows = re.findall(r"^default-numa-\d+\s+(.+)$", cli, re.M)
    require(len(rows) == 1, "expected one show buffers NUMA pool")
    index, numa, size, data, total, avail, cached, used = map(int, rows[0].split())
    require(index == numa == 0 and size >= data == 2048, "unexpected Root pool or data size")
    require(min(avail, cached, used) >= 0 and avail + cached + used == total,
            "inconsistent show buffers accounting")
    # Packed ordinary pages can lose index zero; virtual-only must not.
    require(total >= (8192 if layout == "virtual-only" else 8191),
            f"insufficient actual pool capacity: {total}")
    heaps = re.findall(r"^\s*total: .+, used: .+, free: .+$", cli, re.M)
    require(heaps, "missing show memory heap accounting")
    mapped, rss = buffer_mapping(smaps)
    require(mapped * 1024 >= total * size, "incomplete buffer mapping")
    return dict(layout=layout, workers=cpus[0], buffer_bytes=size, data_bytes=data,
                total=total, available=avail, cached=cached, used=used,
                free=avail + cached, mapped_kib=mapped, rss_kib=rss,
                heaps=[line.strip() for line in heaps])


def capture(serial):
    adb = [str(ADB), "-s", serial, "shell", "-T", "su", "-c"]

    def read(command):
        return subprocess.check_output(adb + [shlex.quote(command)], timeout=15,
                                       text=True, errors="replace").strip()

    pid = read("pidof libvpp_runtime.so")
    require(re.fullmatch(r"[1-9][0-9]*", pid), "expected a single VPP process")
    cmdline = read(f"cat /proc/{pid}/cmdline").split("\0")
    startup_path = PROFILE + "/startup.conf"
    require(len(cmdline) >= 3 and cmdline[1] == "-c" and
            cmdline[2] in (startup_path, startup_path.replace("/data/data/", "/data/user/0/")),
            "VPP process is not running the Root profile")
    startup = read("cat " + startup_path)
    cli = read_cli(adb)
    smaps = read(f"cat /proc/{pid}/smaps")
    require(read("pidof libvpp_runtime.so") == pid, "VPP restarted during capture")
    return dict(serial=serial, pid=int(pid), **sample(startup, cli, smaps))


def compare(baseline, candidate):
    require(baseline["status"] == "BASELINE" and baseline["layout"] == "page-size default"
            and candidate["layout"] == "virtual-only",
            "expected ordinary-page control and virtual-only candidate")
    require(0 < baseline["rss_kib"] <= baseline["mapped_kib"] and
            baseline["total"] == baseline["free"] + baseline["used"] >= 8191,
            "inconsistent baseline accounting")
    for key in ("serial", "workers", "buffer_bytes", "data_bytes"):
        require(candidate[key] == baseline[key], f"unmatched {key}")
    require(candidate["total"] >= max(8192, baseline["total"]), "pool capacity decreased")
    require(candidate["free"] >= baseline["free"], "fewer free buffers; compare matched idle runs")
    saved = baseline["rss_kib"] - candidate["rss_kib"]
    require(saved >= 10 * 1024, f"buffer RSS saving {saved / 1024:.3f} MiB < 10 MiB")
    return saved / 1024


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--baseline", type=Path, help="ordinary-page JSON from the first run")
    args = parser.parse_args()
    baseline = json.loads(args.baseline.read_text()) if args.baseline else None
    result = capture(args.serial)
    if args.baseline:
        result["saved_mib"] = compare(baseline, result)
        result["status"] = "PASS"
    else:
        require(result["layout"] == "page-size default", "capture the ordinary-page baseline first")
        result["status"] = "BASELINE"
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f"Root buffer verification failed: {error}")
