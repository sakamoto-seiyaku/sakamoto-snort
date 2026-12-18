"""Host Cargo slot and source provenance shared by the evidence builders."""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
HOST_SLOT = 'cargo/host'
SPEC = importlib.util.spec_from_file_location('build_cache', ROOT / 'tools/product/build-cache.py')
cache = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cache)


def add_target_argument(parser):
    parser.add_argument('--target-dir', '--cargo-target-dir', type=Path,
                        help='Must match the configured Build Cache v2 cargo/host slot')


def host_target(explicit):
    root = os.environ.get('SAKAMOTO_PRODUCT_BUILD_CACHE_DIR') or 'build-output/.cache-v2'
    root = cache.resolve_non_symlink_path(root, 'cache root', ROOT)
    if ROOT / 'build-output' not in root.parents:
        raise ValueError(f'Host cache root must be under {ROOT / "build-output"}: {root}')
    slot = root / HOST_SLOT
    configured = explicit or os.environ.get('CARGO_TARGET_DIR')
    target = cache.resolve_non_symlink_path(str(configured or slot), 'Cargo target')
    if target != slot:
        raise ValueError(f'Expected Build Cache v2 Host slot {slot}, got {target}')
    return target


@contextmanager
def locked_cargo(target, output, env):
    """Keep the slot locked until rustc has finished reading Cargo's artifacts."""
    target = host_target(target)
    root = target.parent.parent
    output = output.resolve()
    cache.ensure_cache_root(ROOT, root, output)
    lock = cache.lock_file_for_slot(root, HOST_SLOT)
    with cache.hold_secure_flock(lock, 'Cargo evidence slot'):
        inputs = {
            'rustc': subprocess.check_output(['rustc', '-vV'], cwd=ROOT, text=True).splitlines()[0],
            'cargo': subprocess.check_output(['cargo', '--version'], cwd=ROOT, text=True).strip(),
        }
        prepared = cache.prepare_slot(ROOT, root, HOST_SLOT, output, inputs,
                                      lock_held=True, init_lock_only=False)
        settings = subprocess.check_output(
            ['bash', 'tools/product/toolchain-env.sh', '--print-rust-env', 'host'],
            cwd=ROOT, text=True, env=env)
        for line in settings.splitlines():
            key, value = line.split('=', 1)
            if value:
                env[key] = value
            else:
                env.pop(key, None)
        env['CARGO_TARGET_DIR'] = prepared['build_dir']
        yield


def rust_sources():
    names = ['Cargo.toml', 'Cargo.lock', 'generated/rust/application_protocol_catalog.rs',
             'tests/evidence/host_cargo.py']
    for crate in ('control-ipc', 'product-native-sys', 'product-observation',
                  'product-store', 'product-core'):
        base = ROOT / 'crates' / crate
        names.append(f'crates/{crate}/Cargo.toml')
        for folder in ('src', 'tests', 'build_support'):
            names.extend(str(p.relative_to(ROOT)) for p in sorted((base / folder).rglob('*.rs')))
        if (base / 'build.rs').is_file():
            names.append(f'crates/{crate}/build.rs')
    return names


def store_probe_sources():
    names = rust_sources() + ['tests/host/fixtures/sakamoto_product_host_fixture_abi.c',
                              'tests/host/fixtures/product_wire.h']
    for folder in ('src/product/include', 'src/product/native'):
        names.extend(str(p.relative_to(ROOT)) for p in sorted((ROOT / folder).rglob('*.h')))
    return names


def require_rust_tests(log):
    if not re.search(r'^test result: ok\. [1-9]\d* passed;', log.read_text(), re.MULTILINE):
        raise RuntimeError(f'No passing Rust tests in {log}')


def build_store_probe(run, probe, out, *, dependencies=()):
    # The external probes import Core's public observation and observation_store
    # re-exports. The similarly named runtime-ffi library is not the Rust API.
    run('cargo', ['cargo', 'build', '--offline', '--locked', '--lib',
                  '-p', 'sakamoto-product-core', '--message-format=json'])
    libraries = {'sakamoto_product_core_lib': 'sakamoto_product_core',
                 **{name: name for name in dependencies}}
    artifacts = {}
    directories = set()
    with (out / 'cargo.log').open() as log:
        for line in log:
            if not line.startswith('{'):
                continue
            item = json.loads(line)
            if item.get('reason') != 'compiler-artifact':
                continue
            name = item['target']['name']
            for path in map(Path, item['filenames']):
                if path.suffix == '.rlib':
                    directories.add(path.parent)
                    if name in libraries:
                        artifacts.setdefault(name, set()).add(path)
    command = ['rustc', '--edition=2024', probe, '-o', out / 'probe']
    for name, alias in libraries.items():
        paths = artifacts.get(name, set())
        if len(paths) != 1:
            raise RuntimeError(f'Expected one Cargo rlib for {name}, got {paths}')
        path = paths.pop()
        command.extend(['--extern', f'{alias}={path}'])
    for directory in sorted(directories):
        command.extend(['-L', f'dependency={directory}'])
    run('build', command)
