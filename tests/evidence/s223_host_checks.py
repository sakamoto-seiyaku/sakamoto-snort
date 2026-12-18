#!/usr/bin/env python3
"""Record bounded standalone UDP/FlowRuntime regressions and sanitizer output."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[2]
p = argparse.ArgumentParser(); p.add_argument('--output', type=Path, required=True)
p.add_argument('--host-tests', type=Path, default=ROOT / 'build-output/host-tests')
a = p.parse_args(); a.output = a.output.resolve(); a.output.mkdir(parents=True, exist_ok=False)
host = a.host_tests.resolve()
units = [
    'tests/host/product_flow_udp_test.c',
    'src/product/core/packet/product_packet.c',
    'src/product/core/ct/product_flow_udp.c',
    'src/product/core/ct/product_flow_tcp.c',
    'src/product/core/ct/product_flow_icmp.c',
    'src/product/runtime/flow/product_flow_entry.c',
    'src/product/runtime/flow/product_flow_sni.c',
    'src/product/runtime/flow/product_flow_dtls.c',
    'src/product/core/recognition/product_quic_assembly.c',
    'src/product/adapters/crypto/product_flow_quic.c',
]
report = dict(status='HOLD', checks=[])
def run(name, command):
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=60)
    (a.output/(name+'.log')).write_text(result.stdout)
    report['checks'].append(dict(name=name, command=command, returncode=result.returncode))
    assert result.returncode == 0, (name, result.stdout[-2000:])
try:
    if not (host / 'CMakeCache.txt').is_file():
        run('configure', ['cmake', '-S', str(ROOT), '-B', str(host), '-G', 'Ninja'])
    run('build', ['cmake', '--build', str(host), '--target', 'sakamoto-host-gate', '-j', '4'])
    run('ctest', ['ctest', '--test-dir', str(host), '-R',
        's174|s175-product-packet|flow-|s209|s210', '--output-on-failure', '--no-tests=error'])
    binary = str(a.output / 'udp-sanitized')
    run('sanitizer-build', ['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-pedantic',
        '-fsanitize=address,undefined', '-fno-omit-frame-pointer', '-g',
        '-Isrc/product/core/ct', '-Isrc/product/runtime/flow', '-Isrc/product/core/recognition',
        '-Isrc/product/include', '-Ithird_party/mbedtls/include', '-Ithird_party/mbedtls',
        '-DMBEDTLS_CONFIG_FILE="product_config.h"', *units,
        str(host / 'third_party/mbedtls/libsakamoto_quic_crypto.a'), '-o', binary])
    run('sanitizer', ['timeout', '15s', 'env', 'ASAN_OPTIONS=detect_leaks=0', binary])
    report['leak_sanitizer'] = 'disabled; not claimed'
    report['status'] = 'PASS'
finally:
    sources = units + ['src/product/core/ct/product_flow_tracker.h',
               'src/product/runtime/flow/product_flow_entry.h',
               'tests/host/product_flow_entry_test.c', 'tests/evidence/s223_host_checks.py']
    report['sources'] = {name:hashlib.sha256((ROOT/name).read_bytes()).hexdigest() for name in sources}
    (a.output/'verification.json').write_text(json.dumps(report, indent=2)+'\n')
    print(json.dumps(report, indent=2))
