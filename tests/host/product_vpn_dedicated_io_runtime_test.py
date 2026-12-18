#!/usr/bin/env python3
"""Product VPP startup verifies explicit VPN TUN CPU and distinct worker role."""
import argparse
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]/'tools/product'))
from host_artifact_identity import MANIFEST, parse_properties
from vpp_runtime_test_lib import parse_labeled_topology, require, stop_process

def parse_topology(text: str):
    """Parse `show product topology` output strictly by leading record tag."""
    return parse_labeled_topology(text)


def verify_topology(text: str, owner_count: int, configured: bool, main_cpu: int,
                    owners_cpus: list[int], io_cpu: int) -> None:
    summary, main_rec, tun_io, owners = parse_topology(text)
    require(summary is not None, f'missing topology.profile=vpn summary:\n{text}')
    require(summary.get('topology.profile') == 'vpn', text)
    if configured:
        require(summary.get('owner_count') == str(owner_count), text)
        require(summary.get('vpp_worker_count') == str(owner_count + 1), text)
        require(summary.get('actual_vpp_workers') == str(owner_count + 1), text)
        require(summary.get('worker_init_ready') == str(owner_count + 1), text)
        require(summary.get('vpn_mode_enabled') == '1', text)
        require(summary.get('ready') == '1', text)
        require(tun_io is not None, f'missing topology.tun_io_lane record:\n{text}')
        require(tun_io.get('topology.tun_io_lane') == '0', text)
        require(tun_io.get('worker') == str(owner_count), text)
        require(tun_io.get('thread_index') == str(owner_count + 1), text)
        require(tun_io.get('actual_core') == str(io_cpu), text)
        require(tun_io.get('is_flow_owner') == '0', text)
        require(main_rec is not None, f'missing topology.main record:\n{text}')
        require(main_rec.get('thread_index') == '0', text)
        require(main_rec.get('actual_core') == str(main_cpu), text)
        require(set(owners.keys()) == set(range(owner_count)), text)
        for owner, cpu in enumerate(owners_cpus):
            rec = owners[owner]
            require(rec.get('thread_index') == str(owner + 1), text)
            require(rec.get('actual_core') == str(cpu), text)
    else:
        require(summary.get('owner_count') == '0', text)
        require(summary.get('vpp_worker_count') == '0', text)
        require(summary.get('actual_vpp_workers') == '3', text)
        require(summary.get('worker_init_ready') == '0', text)
        require(summary.get('vpn_mode_enabled') == '1', text)
        require(summary.get('ready') == '0', text)
        require(main_rec is not None, f'missing topology.main record:\n{text}')
        require(main_rec.get('thread_index') == '0', text)
        require(main_rec.get('actual_core') == str(main_cpu), text)
        require(not owners, f'unexpected topology.owner records when unconfigured:\n{text}')
        require(tun_io is not None, f'missing topology.tun_io_lane record:\n{text}')
        require(tun_io.get('topology.tun_io_lane') == '0', text)
        require(tun_io.get('worker') == '4294967295', text)
        require(tun_io.get('thread_index') == '4294967295', text)
        require(tun_io.get('actual_core') == '4294967295', text)
        require(tun_io.get('is_flow_owner') == '0', text)


def check_stop(mode, vppctl, case, runtime, env, configured):
    cli = [str(vppctl), '-s', str(runtime/'cli.sock')]
    if mode == 'product':
        health = subprocess.run([*cli, 'show version'], env=env, text=True,
                                capture_output=True, timeout=5)
        (case/'cli-version.txt').write_text(health.stdout + health.stderr)
        require(health.returncode == 0 and 'vpp v' in health.stdout, str(health))
    stop = subprocess.run([*cli, 'product tun stop'],
                          env=env, text=True, capture_output=True, timeout=5)
    response = stop.stdout + stop.stderr
    (case/'tun-stop-cli.txt').write_text(response)
    if mode == 'validation-cli':
        if configured:
            (case/'tun-stop.txt').write_text(response)
            require(stop.returncode == 0 and 'tun.stop result=0' in stop.stdout, str(stop))
        else:
            require('TUN validation is inactive' in response, str(stop))
        return

    # A registered but mode-guarded fault command is a leak, too.
    reply_text = response.lower()
    require('unknown input' in reply_text, str(stop))
    require('tun.stop result=' not in reply_text and 'stopped' not in reply_text, str(stop))
    require('unavailable in product vpn mode' not in reply_text, str(stop))
    if not configured:
        return
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as ctrl:
        ctrl.settimeout(5.0)
        ctrl.connect(str(runtime/'tun-control.sock'))
        ctrl.sendall(struct.pack('!IIQI', 0x53323133, 2, 29701, 0))
        reply = ctrl.recv(4)
    require(len(reply) == 4, str((reply, (case/'vpp.log').read_text())))
    (result,) = struct.unpack('!I', reply)
    (case/'tun-stop.txt').write_text(f'tun.stop result={result}\n')
    require(result == 0, str((result, (case/'vpp.log').read_text())))


def run_case(mode, artifact, vppctl, cpus, case, owner_indices, io_index, configured):
    case.mkdir()
    runtime = case/'runtime'
    runtime.mkdir()
    require(len(os.fsencode(runtime/'tun-control.sock')) < 108,
            'output path is too long for the Product TUN Unix socket')
    config = case/'startup.conf'
    owners = [cpus[index] for index in owner_indices]
    owner_count = len(owners)
    io_cpu = cpus[io_index]
    config.write_text(f'''cpu {{ main-core {cpus[0]} workers {owner_count+1} ordered-workers {','.join(map(str, owners))},{io_cpu} }}
unix {{ nodaemon cli-no-pager runtime-dir {runtime} cli-listen {runtime}/cli.sock }}
socksvr {{ socket-name {runtime}/api.sock }}
plugins {{ path {artifact}/lib/vpp_plugins plugin default {{ disable }} plugin product_core_plugin.so {{ enable }} }}
''')
    env = dict(os.environ, LD_LIBRARY_PATH=str(artifact/'lib'),
               SAKAMOTO_PRODUCT_GENERATION='29701', SAKAMOTO_RUNTIME_PROFILE='vpn',
               SAKAMOTO_PRODUCT_OWNER_COUNT=str(owner_count),
               SAKAMOTO_VPP_RUNTIME_DIR=str(runtime),
               SAKAMOTO_RULE_CONFIG_PATH=str(case/'rules.conf'))
    env.pop('SAKAMOTO_PRODUCT_VPN_PRODUCT', None)
    env.pop('SAKAMOTO_PRODUCT_VPN_GRAPH_VALIDATION', None)
    if mode == 'product':
        env['SAKAMOTO_PRODUCT_VPN_PRODUCT'] = '1'
    else:
        env['SAKAMOTO_PRODUCT_VPN_GRAPH_VALIDATION'] = '1'
    env.pop('SAKAMOTO_PRODUCT_TUN_IO_CPU_ID', None)
    if configured:
        env['SAKAMOTO_PRODUCT_TUN_IO_CPU_ID'] = str(io_cpu)
    with (case/'vpp.log').open('w') as log:
        process = subprocess.Popen([str(artifact/'bin/vpp'), '-c', str(config)],
                                   env=env, stdout=log, stderr=subprocess.STDOUT)
        body_exc = None
        try:
            deadline = time.monotonic()+15
            while not (runtime/'cli.sock').exists():
                require(process.poll() is None, (case/'vpp.log').read_text())
                require(time.monotonic() < deadline, (case/'vpp.log').read_text())
                time.sleep(.05)
            while True:
                require(process.poll() is None, (case/'vpp.log').read_text())
                remaining = deadline - time.monotonic()
                require(remaining > 0, (case/'vpp.log').read_text())
                try:
                    query = subprocess.run([str(vppctl), '-s', str(runtime/'cli.sock'),
                                            'show product topology'], env=env,
                                           text=True, capture_output=True,
                                           timeout=remaining)
                except subprocess.TimeoutExpired as exc:
                    raise AssertionError(
                        f'show product topology timed out: {exc}\n{(case/"vpp.log").read_text()}'
                    ) from exc
                if query.returncode == 0 and parse_topology(query.stdout)[0] is not None:
                    break
                require(time.monotonic() < deadline, query.stderr)
                time.sleep(.05)
            (case/'topology.txt').write_text(query.stdout)
            verify_topology(query.stdout, owner_count, configured, cpus[0], owners, io_cpu)
            if configured:
                while not (runtime/'tun-control.sock').exists():
                    require(process.poll() is None, (case/'vpp.log').read_text())
                    require(time.monotonic() < deadline, (case/'vpp.log').read_text())
                    time.sleep(.05)
            else:
                require(not (runtime/'tun-control.sock').exists(),
                        'unexpected tun-control.sock without TUN I/O CPU')
            check_stop(mode, vppctl, case, runtime, env, configured)
        except BaseException as exc:
            body_exc = exc
            raise
        finally:
            try:
                stop_process(process, timeout=5)
            except (subprocess.TimeoutExpired, AssertionError):
                if body_exc is None:
                    raise
    (case/'exit.txt').write_text(f'pid={process.pid} exit={process.returncode}\n')
    require(not Path(f'/proc/{process.pid}').exists(), f'VPP process {process.pid} still exists')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--stage', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--mode', choices=('auto', 'product', 'validation-cli'), default='auto')
    args = parser.parse_args()
    artifact, stage, output = (p.resolve() for p in
                               (args.artifact, args.stage, args.output))
    mode = args.mode
    if mode == 'auto':
        hooks = parse_properties(artifact/MANIFEST).get('product.test.fault.hooks')
        if hooks not in ('ON', 'OFF'):
            parser.error('expected product.test.fault.hooks=ON or OFF; otherwise specify --mode')
        mode = 'validation-cli' if hooks == 'ON' else 'product'
    output.mkdir(parents=True, exist_ok=False)
    cpus = sorted(os.sched_getaffinity(0))
    require(len(cpus) >= 4, 'need distinct main, two owners, and TUN I/O CPUs')
    vppctl = stage/'source/build-root/install-vpp-native/vpp/bin/vppctl'
    (output/'plugin.sha256').write_text(hashlib.sha256(
        (artifact/'lib/vpp_plugins/product_core_plugin.so').read_bytes()).hexdigest()+'\n')

    # A missing CPU prevents TUN startup altogether. Prove rejection first, then
    # restart with the setting restored to exercise STOP on the recovered instance.
    run_case(mode, artifact, vppctl, cpus, output/'missing', [1, 2], 3, False)
    run_case(mode, artifact, vppctl, cpus, output/'missing'/'retry', [1, 2], 3, True)
    cases = [('dedicated', [1, 2], 3),
             ('single-owner', [1], 2),
             ('shared-three', [1, 2, 1], 3),
             ('shared-four', [1, 2, 1, 2], 3)]
    # Indices into this process's allowed CPU set, not device-specific CPU IDs.
    if len(cpus) >= 5:
        cases.append(('three-io4', [1, 2, 3], 4))
    if len(cpus) >= 6:
        cases.extend([('three-io5', [1, 2, 3], 5),
                      ('four-io5', [1, 2, 3, 4], 5)])
    for label, owner_indices, io_index in cases:
        run_case(mode, artifact, vppctl, cpus, output/label, owner_indices, io_index, True)
    print(f'Product VPN {mode} N=1/2/3/4 dedicated I/O, shared CPU, missing-setting rejection and STOP: PASS')


if __name__ == '__main__':
    main()
