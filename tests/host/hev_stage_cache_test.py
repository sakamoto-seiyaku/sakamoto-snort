#!/usr/bin/env python3
"""Stable HEV compiler inputs retain unchanged files and reject unowned edits."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import subprocess
import os
import re

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('stage_hev', ROOT/'tools/product/stage-hev.py')
stage = importlib.util.module_from_spec(spec); spec.loader.exec_module(stage)


def check_experiments():
    cmake = (ROOT / 'third_party/hev/CMakeLists.txt').read_text()
    android_dir = ROOT / 'app/android-runtime/scripts'
    android_main = (android_dir / 'build-debug-apk.sh').read_text()
    android_env = (android_dir / 'lib/env.sh').read_text()
    android_inputs = (android_dir / 'lib/inputs.sh').read_text()
    android_vpp = (android_dir / 'lib/vpp_stage.sh').read_text()
    android = '\n'.join((android_main, android_env, android_inputs, android_vpp))
    host = (ROOT / 'tools/product/build-host-artifact.sh').read_text()
    assert 'vpnTcpBufferBytes=$vpn_tcp_buffer_bytes' in android
    assert (
        'require_unique_product_manifest_value vpnTcpBufferBytes "$vpn_tcp_buffer_bytes"'
        in android_inputs
    )
    assert 'experiment.vpn.tcp.buffer.bytes=$vpn_tcp_buffer_bytes' in host
    arms = ('UDP_BATCH', 'TCP_PROGRESS', 'TCP_BATCH')
    defaults = {'UDP_BATCH': 'ON', 'TCP_PROGRESS': 'OFF', 'TCP_BATCH': 'OFF'}
    keys = ['SAKAMOTO_PRODUCT_VPN_' + arm + '_EXPERIMENT' for arm in arms]
    for arm, key in zip(arms, keys):
        name = 'vpn_' + arm.lower()
        var = '$' + name + '_experiment'
        prop = 'vpn' + arm.title().replace('_', '') + 'Experiment'
        assert re.search(r'option\(' + key + r'\s+"[^"]+" ' + defaults[arm] + r'\)', cmake)
        assert key + '=1' in cmake
        for builder in (android, host):
            assert f'"{name}={var}"' in builder
            assert f'-D{key}={var}' in builder.replace('"', '')
            assert f'"{arm}={var}"' in builder and 'CMakeCache.txt' in builder
        assert f'{prop}={var}' in android
        assert f'require_unique_product_manifest_value {prop} "{var}"' in android_inputs
        assert 'experiment.' + name.replace('_', '.') + '=' + var in host
    # Exercise the APK reader with real properties, including ambiguous stages.
    start = android_main.index('die() {')
    functions = android_main[start:android_main.index('write_product_manifest() {', start)]
    command = ['bash', '-ec', functions + 'strict_manifest_value /dev/stdin "$1"', 'manifest']
    for key in ('vpnUdpBatchExperiment', 'vpnTcpProgressExperiment', 'vpnTcpBatchExperiment'):
        for value in ('OFF', 'ON'):
            line = f'{key}={value}\n'
            assert subprocess.check_output([*command, key], input=line, text=True).strip() == value
            for bad in ('', line + line):
                assert subprocess.run([*command, key], input=bad, text=True, capture_output=True).returncode == 2
    # Run the actual input parsers only, without a toolchain or a cache write.
    default_values = [defaults[arm] for arm in arms]
    android_cli = android_main[
        android_main.index('# Accept the same explicit'):android_main.index('set -- "${build_args[@]}"') + len('set -- "${build_args[@]}"')
    ]
    android_parser = (
        android_cli + '\n'
        + android_env[android_env.index('configure_android_build() {'):android_env.index('if [[ "$root_batch_experiment" != ON')]
        + '\n}\nconfigure_android_build "' + str(ROOT) + '"\n'
    )
    host_parser = host[host.index('# Accept the same explicit'):host.index('if [[ "$root_batch_experiment" != ON')]
    for builder, parser, is_host in ((android, android_parser, False), (host, host_parser, True)):
        key = 'SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT'
        assert f'-D{key}=$vpn_tcp_buffer_experiment' in builder.replace('"', '')
        for selected, size in ((None, '262144'), ('ON', '262144'), ('OFF', '32768')):
            environment = {'PATH': os.environ['PATH']}
            if selected:
                environment[key] = selected
            command = ['bash', '-ec', parser + 'echo "$vpn_tcp_buffer_experiment $vpn_tcp_buffer_bytes"', 'flags']
            assert subprocess.check_output(command, env=environment, text=True).split() == [selected or 'ON', size]
        tuning = {
            'TCP_WINDOW_BYTES': ('262144', '131072'),
            'TCP_COMMIT_MSS': ('4', '1', '2', '8'),
            'TCP_CREDIT_PACING': ('1', '0'),
            'REACTOR_CADENCE': ('0', '1', '4'),
            'UDP_BATCH_SIZE': ('16', '32'),
        }
        if is_host:
            tuning['TCP_COMMIT_MSS'] = ('6', '1', '2', '4', '8')
            tuning['TCP_RCV_WND_BYTES'] = ('59640', '32768', '61440')
            for mtu, large in (('1500', 'OFF'), ('3000', 'ON')):
                env = {'PATH': os.environ['PATH'], 'SAKAMOTO_PRODUCT_VPN_TUN_MTU': mtu,
                       'SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT': large}
                command = ['bash', '-ec', parser + 'echo "$vpn_tcp_rcv_wnd_bytes $vpn_tcp_commit_mss"', 'flags']
                assert subprocess.check_output(command, env=env, text=True).split() == ['32768', '4']
        for arm, choices in tuning.items():
            key = 'SAKAMOTO_PRODUCT_VPN_' + arm
            name = 'vpn_' + arm.lower()
            if arm in ('TCP_COMMIT_MSS', 'TCP_RCV_WND_BYTES', 'TCP_WINDOW_BYTES'):
                default = ('commit_mss_default' if arm == 'TCP_COMMIT_MSS'
                           else 'rcv_wnd_default' if arm == 'TCP_RCV_WND_BYTES'
                           else 'tcp_window_default')
                assert f'set({default} {choices[0]})' in cmake and f' {arm} ${{{default}}} "' in cmake
            else:
                assert f' {arm} {choices[0]} "' in cmake
            assert f'"{name}=${name}"' in builder
            assert f'-D{key}=${name}' in builder.replace('"', '')
            assert f'"{arm}=${name}"' in builder and ':STRING=' in builder
            if arm == 'TCP_RCV_WND_BYTES':
                assert 'experiment.vpn.tcp.rcv.wnd.bytes=$vpn_tcp_rcv_wnd_bytes' in host
            elif arm != 'TCP_WINDOW_BYTES':
                prop = 'vpn' + arm.title().replace('_', '')
                assert f'{prop}=${name}' in android
                assert f'require_unique_product_manifest_value {prop} "${name}"' in android_inputs
                assert 'experiment.' + name.replace('_', '.') + '=$' + name in host
            observed = 'vpn_tcp_buffer_bytes' if arm == 'TCP_WINDOW_BYTES' else name
            command = ['bash', '-ec', parser + 'echo "$' + observed + '"', 'flags']
            clean = {'PATH': os.environ['PATH']}
            assert subprocess.check_output(command, env=clean, text=True).strip() == choices[0]
            for value in choices:
                env = {**clean, key: value}
                assert subprocess.check_output(command, env=env, text=True).strip() == value
                override = [*command, f'-D{key}={value}']
                assert subprocess.check_output(override, env=clean, text=True).strip() == value
            for bad in ('', '3', 'invalid'):
                assert subprocess.run([*command, f'-D{key}={bad}'], env=clean, capture_output=True).returncode == 2
        parser_arms = parser + 'echo "$vpn_udp_batch_experiment $vpn_tcp_progress_experiment $vpn_tcp_batch_experiment"'
        for selected in (None, *keys):
            environment = {'PATH': os.environ['PATH']}
            if selected:
                environment[selected] = 'ON'
            command = ['bash', '-ec', parser_arms, 'flags']
            expected = ['ON' if k == selected else d for k, d in zip(keys, default_values)]
            assert subprocess.check_output(command, env=environment, text=True).split() == expected
            if selected:
                command.append(f'-D{selected}=ON')
                clean = {'PATH': os.environ['PATH']}
                assert subprocess.check_output(command, env=clean, text=True).split() == expected
                command[-1] = f'-D{selected}=OFF'
                expected_off = ['OFF' if k == selected else d for k, d in zip(keys, default_values)]
                assert subprocess.check_output(command, env=environment, text=True).split() == expected_off
                command[-1] = f'-D{selected}=invalid'
                assert subprocess.run(command, env=environment, capture_output=True).returncode == 2


check_experiments()

patches = ROOT / 'third_party/hev/patches'
series = json.loads((patches / 'series.json').read_text())
start = next(i for i, entry in enumerate(series) if entry['file'] == '0020-bounded-fin-retry.patch')
for number in range(21, 36):
    entry = series[start + number - 20]
    assert entry['file'].startswith(f'{number:04d}-')
    assert hashlib.sha256((patches / entry['file']).read_bytes()).hexdigest() == entry['sha256']


assert [entry['file'] for entry in series[start + 5:start + 7]] == [
    '0025-credit-aware-tcp-progress.patch', '0026-sparse-reactor-cadence.patch']


def snapshot(root, version, glue):
    source = root/'staged'/version/'source'
    source.mkdir(parents=True)
    (source/'glue.c').write_text(glue)
    (source/'upstream.c').write_text('unchanged dependency\n')
    (source/'include.h').symlink_to('upstream.c')
    (source.parent/'stage.json').write_text(json.dumps({'files': stage.vendor.inventory(source)}))
    return source


def fingerprints(root):
    return {str(p.relative_to(root)): (p.lstat().st_ino, p.lstat().st_mtime_ns)
            for p in root.iterdir()}


with tempfile.TemporaryDirectory(prefix='hev-stage-cache-', dir=ROOT/'build-output/host-tests') as directory:
    root = Path(directory)
    first = snapshot(root, 'first', 'first glue\n')
    destination = root/'compile-inputs'
    compiler = stage.compile_source(first, destination)
    before = fingerprints(compiler)
    second = snapshot(root, 'second', 'changed glue\n')
    assert stage.compile_source(second, destination) == compiler
    after = fingerprints(compiler)
    assert before['upstream.c'] == after['upstream.c']
    assert before['include.h'] == after['include.h']
    assert before['glue.c'] != after['glue.c']
    assert (compiler/'glue.c').read_text() == 'changed glue\n'
    third = snapshot(root, 'third', 'changed glue\n')
    stage.compile_source(third, destination)
    assert fingerprints(compiler) == after
    assert (first/'glue.c').read_text() == 'first glue\n'  # Frozen publication was preserved.
    (compiler/'glue.c').write_text('unowned change\n')
    try:
        stage.compile_source(third, destination)
    except RuntimeError as error:
        assert 'changed outside staging' in str(error)
    else:
        raise AssertionError('modified compiler inputs were silently trusted')
    unsafe = root/'unowned'; unsafe.mkdir(); (unsafe/'keep').write_text('preserve\n')
    try:
        stage.compile_source(third, unsafe)
    except RuntimeError as error:
        assert 'unowned' in str(error)
    else:
        raise AssertionError('unowned nonempty directory was overwritten')
    assert (unsafe/'keep').read_text() == 'preserve\n'
    linked = root/'linked'; linked.symlink_to(unsafe, target_is_directory=True)
    try:
        stage.compile_source(third, linked)
    except RuntimeError as error:
        assert 'symlink' in str(error)
    else:
        raise AssertionError('symlink compiler root was accepted')
print('HEV stable source paths: glue-only update, zero unchanged-file replacement, immutable snapshots and ownership guards PASS')
