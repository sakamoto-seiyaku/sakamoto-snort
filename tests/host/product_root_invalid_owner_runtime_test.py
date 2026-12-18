#!/usr/bin/env python3
"""Real Product startup rejects malformed Root owner selection before NFQUEUE capture."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from vpp_runtime_test_lib import (
    parse_labeled_topology,
    parse_unique_kv_lines,
    require,
    stop_process,
)


def parse_root_topology(text):
    return parse_labeled_topology(text)


def verify_root_topology(text, expected_owners, expected_vpp_workers, actual_vpp_workers,
                         expected_worker_init_ready, main_cpu=None):
    summary, main_rec, tun_io, owners = parse_root_topology(text)
    require(summary is not None, f'missing topology.profile record:\n{text}')
    require(summary.get('topology.profile') == 'root', text)
    require(summary.get('owner_count') == str(expected_owners), text)
    require(summary.get('vpp_worker_count') == str(expected_vpp_workers), text)
    require(summary.get('actual_vpp_workers') == str(actual_vpp_workers), text)
    require(summary.get('worker_init_ready') == str(expected_worker_init_ready), text)
    require(summary.get('vpn_mode_enabled') == '0', text)
    require(summary.get('ready') == '0', text)
    require(tun_io is not None and tun_io.get('topology.tun_io_lane') == 'none', text)
    require(set(owners.keys()) == set(range(expected_owners)), text)
    if main_cpu is not None:
        require(main_rec is not None, f'missing topology.main record:\n{text}')
        require(main_rec.get('thread_index') == '0', text)
        require(main_rec.get('actual_core') == str(main_cpu), text)


def verify_rule_status(text):
    fields = parse_unique_kv_lines(text)
    require(fields.get('query.adapter_available') == 'false', text)
    require(fields.get('query.protection_running') == 'false', text)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--stage', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    artifact, stage, output = (path.resolve() for path in
                               (args.artifact, args.stage, args.output))
    output.mkdir(parents=True, exist_ok=False)
    allowed = sorted(os.sched_getaffinity(0))
    require(len(allowed) >= 2, f'need at least 2 CPUs, got {allowed}')
    vppctl = stage/'source/build-root/install-vpp-native/vpp/bin/vppctl'
    require(vppctl.is_file() and (artifact/'bin/vpp').is_file(), 'missing vppctl or vpp binary')
    (output/'artifact.sha256').write_text(hashlib.sha256(
        (artifact/'lib/vpp_plugins/product_core_plugin.so').read_bytes()).hexdigest()+'\n')

    # Three owners are valid; the single configured worker cannot serve three.
    for selected, label, expected_owners, expected_vpp_workers, expected_worker_init_ready in (
            ('01', 'leading-zero', 0, 0, 0),
            ('3', 'three-owners-one-worker-mismatch', 3, 3, 1)):
        case = output/label
        case.mkdir()
        runtime = case/'runtime'
        runtime.mkdir()
        config = case/'startup.conf'
        config.write_text(f'''cpu {{ main-core {allowed[0]} workers 1 ordered-workers {allowed[1]} }}
unix {{ nodaemon cli-no-pager runtime-dir {runtime} cli-listen {runtime}/cli.sock }}
socksvr {{ socket-name {runtime}/api.sock }}
plugins {{ path {artifact}/lib/vpp_plugins plugin default {{ disable }} plugin product_core_plugin.so {{ enable }} }}
''')
        env = dict(os.environ, LD_LIBRARY_PATH=str(artifact/'lib'),
                   SAKAMOTO_PRODUCT_GENERATION='29501', SAKAMOTO_RUNTIME_PROFILE='root',
                   SAKAMOTO_PRODUCT_OWNER_COUNT=selected,
                   SAKAMOTO_PRODUCT_ROOT_NFQUEUE_UID='0',
                   SAKAMOTO_RULE_CONFIG_PATH=str(case/'rules.conf'))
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
                    queried = subprocess.run([str(vppctl), '-s', str(runtime/'cli.sock'),
                                              'show product topology'], env=env,
                                             text=True, capture_output=True,
                                             timeout=remaining)
                    if queried.returncode == 0 and parse_root_topology(queried.stdout)[0] is not None:
                        break
                    require(time.monotonic() < deadline, queried.stderr)
                    time.sleep(.05)
                (case/'topology.txt').write_text(queried.stdout)
                verify_root_topology(queried.stdout, expected_owners, expected_vpp_workers, 1,
                                     expected_worker_init_ready, allowed[0])
                status = subprocess.run([str(artifact/'bin/sakamoto-product-core-host'),
                                         'rule-query', str(runtime/'api.sock'), '29501'],
                                        env=env, text=True, capture_output=True, check=True,
                                        timeout=15)
                (case/'status.txt').write_text(status.stdout)
                verify_rule_status(status.stdout)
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
        require(not Path(f'/proc/{process.pid}').exists(), f'process {process.pid} still alive')

    print('Product Root invalid owner selection rejected before capture')


if __name__ == '__main__':
    main()
