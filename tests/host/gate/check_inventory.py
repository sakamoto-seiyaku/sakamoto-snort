#!/usr/bin/env python3
"""Check both sides of the Host file and generated CTest inventories, read-only."""
import ast
import shlex
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
import json
from pathlib import Path
import re
import sys
import tomllib

GATE = Path(__file__).resolve().parent
HOST = GATE.parent
ROOT = HOST.parents[1]
if str(GATE) not in sys.path:
    sys.path.insert(0, str(GATE))
from shell_lexer import iter_shell_logical_commands  # noqa: E402
TREES = {"root": ROOT / "build-output/host-tests", "hev": ROOT / "build-output/host-hev-tests"}
KINDS = {"executable", "fixture", "imported-helper", "differential", "live", "evidence", "benchmark"}
GATES = {*TREES, "ctest", "build-contract", "cargo-exclusive", "rust-delegated", "supplement", "host-live",
         "qualification", "indirect"}
HEAP = "tests/host/product_client_heap_test.py"
S359 = "tests/host/s359_build_cache_v2_test.py"
S360 = "tests/host/s360_android_build_contract_test.py"
CACHE_TEST = "sakamoto-product-build-cache-test"
VAPI = "sakamoto-product-host-vapi-build-contract"
JAVA_CASES = {"sakamoto-android-runtime-contract", "sakamoto-vpn-packet-profile-test"}
S172 = "tests/android/s172-android-process-api-contract-test.sh"
S332 = "tests/android/s332_runner_ownership_test.py"
DELEGATED = {
    "sakamoto-product-core-profile-contract": ("workspace", "release-cfg"),
    "sakamoto-control-ipc-protocol": ("workspace",),
    "sakamoto-product-control-socket": ("hooks",),
}


def inventory():
    return tomllib.loads((GATE / "inventory.toml").read_text())


OPTIONAL_ROOT = frozenset(inventory()["optional_root"])

def files():
    for path in HOST.iterdir():
        if path.is_file() and path.name != "README.md":
            yield path
    for directory in ("fixtures", "fixture-build"):
        for path in (HOST / directory).rglob("*"):
            if path.is_file() and path.suffix in {".py", ".sh", ".rs", ".c", ".h", ".inc", ".cmake", ".hex", ".json"}:
                yield path


def registrations(tree):
    # ctest --show-only can touch Testing/Temporary. Read the generated registrations
    # here, then cross-check with CTest's effective JSON after building in the runner.
    for line in (tree / "CTestTestfile.cmake").read_text().splitlines():
        if match := re.match(r'\s*subdirs\("([^"]+)"\)', line):
            child = tree / match[1]
            if (child / "CTestTestfile.cmake").exists():
                yield from registrations(child)
        elif re.match(r"\s*add_test\s*\(", line):
            name = re.split(r"[\s)]", line.split("(", 1)[1].strip())[0]
            yield name.removeprefix("[=[").removesuffix("]=]").strip('"')


def compare(label, actual, declared):
    counts = Counter(actual)
    optional = OPTIONAL_ROOT if label == "root" else set()
    for name in sorted(counts.keys() - declared - optional):
        yield f"{label}: unowned {name}"
    for name in sorted(declared - counts.keys()):
        yield f"{label}: missing {name}"
    for name, count in counts.items():
        if count > 1:
            yield f"{label}: duplicate {name}"


ANDROID_SUITE = "tests/android/runtime-contract-test.sh"
AUDITOR = "tests/host/gate/check_runtime_compilation.py"


def android_delegates(data, source=None):
    """Recognize only the compatibility runner's array + single execution loop."""
    if source is None:
        source = (ROOT/ANDROID_SUITE).read_text()
    lines = [line.strip() for line in source.splitlines()
             if line.strip() and not line.lstrip().startswith("#")]
    prefix = ["set -euo pipefail", 'repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"',
              "contracts=("]
    suffix = [")", 'for contract in "${contracts[@]}"; do',
              'bash "$repo_root/tests/android/$contract"', "done",
              'echo "current Android runtime contract suite: PASS"']
    if lines[:3] != prefix or lines[-5:] != suffix:
        raise ValueError(f"{ANDROID_SUITE}: undelegated command or changed loop")
    jobs = []
    for script in lines[3:-5]:
        path = "tests/android/"+script
        matches = ["root:"+case for case, owner in data["root"].items()
                   if owner == path and case not in OPTIONAL_ROOT]
        if data["android"].get(path) == "supplement":
            matches.append(path)
        if len(matches) != 1 or not re.fullmatch(r"[\w-]+\.sh", script):
            raise ValueError(f"{ANDROID_SUITE}: undelegated script {script}")
        jobs.extend(matches)
    if (len(set(jobs)) != 4 or data.get("android_delegation") != {ANDROID_SUITE: jobs}
            or not set(jobs) <= required_results(data)):
        raise ValueError(f"{ANDROID_SUITE}: inconsistent delegation {jobs}")
    return jobs


def required_results(data):
    """Derive obligations from inventory, independently of job generation."""
    required = {f"{tree}:{name}" for tree in TREES for name in data[tree]
                if tree != "root" or name not in OPTIONAL_ROOT}
    for row in data["files"]:
        gate, entry = row["gate"], row["entrypoint"]
        if gate in {"qualification", "indirect"}:
            continue
        if gate in {"supplement", "host-live"} or entry == row["path"]:
            required.add(row["path"])
        else:
            required.add(("hev:" if gate == "hev" else "root:") + entry)
    for path, role in data["android"].items():
        required.add("root:"+role if role in data["root"] else path)
    required.add(ANDROID_SUITE)
    required.add(HEAP+":positive")
    required.update({S359+":parallel", "inventory", "boundaries", "java:debug", "java:release-candidate"})
    return required


def vector_errors():
    directory = HOST/"fixtures"
    for path in directory.glob("dtls*.json"):
        packets = json.loads(path.read_text())["datagrams"]
        if not packets or packets != path.with_suffix(".hex").read_text().splitlines():
            yield f"{path.name}: captured DTLS datagrams differ from fixture"
    for path in directory.glob("tls*.hex"):
        record = bytes.fromhex(path.read_text())
        if record[:1] != b"\x16" or len(record) != 5 + int.from_bytes(record[3:5], "big"):
            yield f"{path.name}: invalid TLS record"
    initial = (directory/"quic_rfc9001_initial.hex").read_text().strip()
    header = (directory/"quic-v1-rfc9001.h").read_text()
    if not initial or initial != "".join(re.findall(r"0x([0-9a-f]{2})", header)):
        yield "QUIC Initial fixture differs from the native test vector"


def cmake_files():
    return [ROOT/"CMakeLists.txt", *sorted((ROOT/"cmake").glob("*.cmake")),
            *sorted((HOST/"fixture-build").glob("*/registry.cmake"))]


def cmake_tokens(text):
    """Emit delimiters separately so literal parentheses never affect nesting."""
    i = 0
    while i < len(text):
        c = text[i]
        if c.isspace():
            i += 1
            continue
        comment = c == "#"
        if comment:
            i += 1
        if text.startswith("[", i):
            start = i + 1
            while start < len(text) and text[start] == "=":
                start += 1
            if text.startswith("[", start):
                closing = "]" + text[i+1:start] + "]"
                end = text.index(closing, start + 1)
                if not comment:
                    yield "arg", text[start+1:end].removeprefix("\n")
                i = end + len(closing)
                continue
        if comment:
            i = text.find("\n", i)
            if i < 0:
                return
            continue
        if c in "()":
            yield c, c
            i += 1
            continue
        quoted = c == '"'
        if quoted:
            i += 1
        word = []
        while i < len(text):
            c = text[i]
            if quoted and c == '"':
                i += 1
                break
            if not quoted and (c.isspace() or c in '()#"'):
                break
            if c == "\\" and i + 1 < len(text):
                i += 1
                c = text[i]
                if c == "\n":
                    i += 1
                    continue
                c = {"n": "\n", "r": "\r", "t": "\t"}.get(c, c)
            word.append(c)
            i += 1
        else:
            if quoted:
                raise ValueError("unterminated quoted CMake argument")
        yield "arg" if quoted else "word", "".join(word)


def cmake_calls(text):
    tokens = iter(cmake_tokens(text))
    for kind, name in tokens:
        if kind != "word" or next(tokens, None) != ("(", "("):
            raise ValueError(f"expected CMake command: {name}")
        depth = 1
        args = []
        for kind, value in tokens:
            depth += (kind == "(") - (kind == ")")
            if not depth:
                yield name.lower(), args
                break
            args.append(value)
        else:
            raise ValueError(f"unterminated CMake command: {name}")


def expanded_calls(file):
    """Expand the registries' foreach(IN ITEMS) and path/list variables."""
    env = dict(CMAKE_SOURCE_DIR=str(ROOT), CMAKE_CURRENT_SOURCE_DIR=str(ROOT),
               CMAKE_CURRENT_FUNCTION_LIST_DIR=str(file.parent), host=str(HOST),
               CMAKE_CURRENT_BINARY_DIR=str(TREES["root"]), PRODUCT_VPP_DIR=str(ROOT/"src/product/vpp"),
               PRODUCT_ROOT=str(ROOT/"src/product"), platform_bridge=str(ROOT/"src/product/native/sakamoto_product_vapi.c"))
    calls = list(cmake_calls(file.read_text()))

    def walk(start, end):
        while start < end:
            op, args = calls[start]
            start += 1
            values = []
            for item in args:
                value = re.sub(r"\$\{(\w+)\}", lambda m: env.get(m[1], m[0]), item)
                values.extend(value.split(";"))
            if op == "foreach":
                depth = 1
                stop = start
                while depth and stop < end:
                    depth += (calls[stop][0] == "foreach") - (calls[stop][0] == "endforeach")
                    stop += 1
                if values[1:3] == ["IN", "ITEMS"]:
                    for item in values[3:]:
                        env[values[0]] = item
                        yield from walk(start, stop-1)
                start = stop
            elif op == "set" and values and values[0] != "platform_bridge":
                env[values[0]] = ";".join(values[1:])
            elif op == "string" and values[:3] == ["REPLACE", "-", "_"]:
                env[values[3]] = values[4].replace("-", "_")
            else:
                yield op, values
    yield from walk(0, len(calls))


def imports(script):
    for node in ast.walk(ast.parse(script.read_text())):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            yield node.module
            yield from (node.module+"."+alias.name for alias in node.names)


def included(unit, dirs, seen):
    if unit in seen or not unit.is_file():
        return
    seen.add(unit)
    text = re.sub(r"/\*.*?\*/|//[^\n]*", "", unit.read_text(), flags=re.S)
    for quote, name in re.findall(r'(?m)^\s*#\s*include\s*(["<])([^">]+)[">]', text):
        for base in ([unit.parent] if quote == '"' else []) + dirs:
            child = base/name
            if child.is_file():
                yield child
                yield from included(child, dirs, seen)
                break


def _fixture_graph():
    """Trace target inputs through generated units, local includes and links."""
    sources, dirs, links, generated, object_links = (defaultdict(set) for _ in range(5))
    outputs, artifacts, tests, built_fixtures, optional_targets = {}, {}, [], set(), set()
    files = cmake_files()
    included_files = {ROOT/args[0] for file in files for op, args in cmake_calls(file.read_text())
                      if op == "include" and args}
    for file in files:
        registry = file.name == "registry.cmake"
        if registry and file not in included_files:
            continue
        vapi_sources, vapi_dirs = [], []
        if file.parent.name == "platform":
            calls = iter(cmake_calls(file.read_text()))
            macro = []
            for op, args in calls:
                if op == "macro" and args[:1] == ["platform_vapi"]:
                    for command, words in calls:
                        if command == "endmacro":
                            break
                        macro.append((command, words))
                    break
            launcher = any(op == "set" and args[:3] == ["platform_launcher", "python3", "-B"]
                           and args[3:4] == ["${platform_scripts}/vapi_driver.py"]
                           for op, args in cmake_calls(file.read_text()))
            launcher = launcher and any(op == "set_target_properties" and "C_COMPILER_LAUNCHER" in args
                                        and "${platform_launcher}" in args for op, args in macro)
            for command, words in macro:
                for word in words:
                    if word.startswith("${platform_static}"):
                        resolved = word.replace("${platform_static}", str(HOST/"fixtures/platform"))
                        if command == "platform_fixture":
                            vapi_sources.append(resolved)
                        elif command == "target_include_directories":
                            vapi_dirs.append(Path(resolved))
                    elif word.startswith("$<TARGET_OBJECTS:") and word.endswith(">") and command == "platform_fixture":
                        vapi_sources.append(word)

        def generator(output, script):
            queue = [script]
            seen_py = set()
            while queue:
                cur = queue.pop()
                if cur in seen_py or not cur.is_file():
                    continue
                seen_py.add(cur)
                generated[output].add(cur)
                for module in imports(cur):
                    rel_mod = module.replace(".", "/") + ".py"
                    for directory in (cur.parent, HOST / "fixture-build", HOST):
                        helper = directory / rel_mod
                        if helper.is_file() and helper not in seen_py:
                            queue.append(helper)

        for op, args in expanded_calls(file):
            if not args:
                continue
            name = args[0]
            if op == "add_custom_command" and name == "OUTPUT" and "COMMAND" in args:
                command = args.index("COMMAND")
                if args[command+1:command+3] == ["python3", "-B"]:
                    for out in args[1:command]:
                        generator(out, Path(args[command+3]))
                        generated[out].update(Path(x) for x in args if x.endswith((".inc", ".c")) and x.startswith(str(HOST)))
            elif op in {"platform_generate", "product_batch_generate"}:
                module = args[1] if op == "platform_generate" else name
                generator(name, file.parent/(module+".py"))
                generated[name].update(Path(x) for x in args if x.endswith((".inc", ".c")) and x.startswith(str(HOST)))
            elif op in {"add_executable", "add_library", "product_graph_fixture", "product_batch_fixture",
                        "platform_fixture", "platform_vapi", "product_add_host_fixture", "target_sources"}:
                if op == "product_add_host_fixture":
                    name = args[args.index("NAME")+1]
                elif op == "product_batch_fixture":
                    sources["sakamoto-fixture-"+name].update(generated[args[2]])
                    name = "sakamoto-fixture-"+name
                elif op in {"platform_fixture", "platform_vapi"}:
                    if op == "platform_vapi":
                        name = "vapi-"+name
                        args = list(args) + vapi_sources
                    sources["sakamoto-fixture-"+name].update(generated[name])
                    name = "sakamoto-fixture-"+name
                if "${" in name:
                    continue
                if registry:
                    sources[name].add(file)
                if op != "target_sources":
                    if "OBJECT" in args:
                        artifacts[name] = "object"
                    elif "SHARED" in args:
                        artifacts[name] = "shared"
                    elif "STATIC" in args:
                        artifacts[name] = "static"
                    else:
                        artifacts[name] = "exe"
                    if (registry or op == "product_add_host_fixture") and artifacts[name] in {"exe", "shared"}:
                        built_fixtures.add(name)
                for arg in args[1:]:
                    if arg.startswith("$<TARGET_OBJECTS:") and arg.endswith(">"):
                        object_links[name].add(arg[17:-1])
                    elif arg.endswith((".c", ".inc", ".h")):
                        sources[name].add(ROOT/arg)
                        sources[name].update(generated[arg])
                if op == "platform_vapi":
                    dirs[name].update(vapi_dirs)
                    if launcher:
                        sources[name].add(file.parent/"vapi_driver.py")
                if "LIBRARIES" in args:
                    links[name].update(args[args.index("LIBRARIES")+1:])
            elif op == "target_include_directories":
                dirs[name].update(ROOT/x for x in args[1:] if x not in {"PRIVATE", "PUBLIC", "BEFORE", "SYSTEM", "INTERFACE"})
            elif op == "target_link_libraries":
                links[name].update(args[1:])
            elif op == "set_target_properties" and "OUTPUT_NAME" in args:
                outputs[name] = args[args.index("OUTPUT_NAME")+1]
            elif op == "add_test" and "COMMAND" in args:
                tests.append(args[args.index("COMMAND")+1:])
            elif op == "add_dependencies" and len(args) >= 2 and args[0] == "sakamoto-legacy-qualification":
                optional_targets.update(args[1:])
    for name, objs in object_links.items():
        for obj in objs:
            sources[name].update(sources[obj])
            dirs[name].update(dirs[obj])
    targets, consumers = defaultdict(set), defaultdict(set)
    for name, kind in artifacts.items():
        if kind == "object":
            continue
        binary = outputs.get(name, name)
        if kind != "exe":
            binary = "lib"+binary+(".so" if kind == "shared" else ".a")
        units = sources[name]
        seen = set()
        for unit in list(units):
            if unit.suffix == ".c" and unit.is_relative_to(ROOT) and not unit.is_relative_to(ROOT/"build-output"):
                units.update(included(unit, [*dirs[name], ROOT/"src/product/vpp"], seen))
        for unit in units:
            # Stub headers need both a real include edge and the target's include root.
            if unit.suffix == ".h" and unit.is_relative_to(HOST/"fixtures") and len(unit.relative_to(HOST/"fixtures").parts) > 1:
                if not any(unit.is_relative_to(directory) for directory in dirs[name]):
                    continue
            targets[unit].update((name, binary))
            if unit.suffix == ".c":
                consumers[unit].update(links[name] | {name})
    for args in tests:
        for script in args:
            if script.endswith((".py", ".sh")):
                consumers[ROOT/script].update(x[14:-1] for x in args if x.startswith("$<TARGET_FILE:"))
    direct_ctest_targets = {
        x[14:-1] for args in tests for x in args if x.startswith("$<TARGET_FILE:")
    }
    return targets, consumers, built_fixtures, outputs, direct_ctest_targets, optional_targets


def fixture_targets():
    targets, consumers, _, _, _, _ = _fixture_graph()
    return targets, consumers


FIXTURE_CALLS = frozenset({
    "fixture", "run", "variants", "executable", "linked_fixture", "prebuilt_fixture",
    "fixture_path", "find_fixture", "run_fixture",
})
EXEC_FIXTURE_CALLS = frozenset({"run", "run_fixture", "run_adapter_case"})
TERMINATORS = (ast.Return, ast.Raise, ast.Break, ast.Continue)
EXIT_CALLS = frozenset({"sys.exit", "os._exit", "exit", "quit"})
SUBPROCESS_CALLS = frozenset({
    "subprocess.run", "subprocess.Popen", "subprocess.check_call",
    "subprocess.check_output", "ctypes.CDLL", "C.CDLL",
})


def is_main_guard(node):
    return (isinstance(node, ast.Compare)
            and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq)
            and len(node.comparators) == 1
            and isinstance(node.left, ast.Name) and node.left.id == "__name__"
            and isinstance(node.comparators[0], ast.Constant)
            and node.comparators[0].value == "__main__")


def is_exit_stmt(stmt):
    if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)):
        return False
    return ast.unparse(stmt.value.func) in EXIT_CALLS


def is_generator_fn(fn):
    for child in ast.walk(fn):
        if isinstance(child, (ast.Yield, ast.YieldFrom)):
            return True
    return False


def _const_int(node):
    """Evaluate exact integer literal AST nodes, including unary +/- (e.g. `-2`)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    if (isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd))
            and isinstance(node.operand, ast.Constant)
            and isinstance(node.operand.value, int) and not isinstance(node.operand.value, bool)):
        return -node.operand.value if isinstance(node.op, ast.USub) else node.operand.value
    return None


_UNSET = object()


class _ScalarVal:
    """Immutable scalar abstract value (fixture binary/script, shared lib, or constant string literal)."""
    __slots__ = ("fixtures", "lib", "literal")

    def __init__(self, fixtures=(), lib="", literal=None):
        self.fixtures = frozenset(fixtures)
        self.lib = lib
        self.literal = literal

    def all_fixtures(self):
        out = set(self.fixtures)
        if self.lib.endswith(".so"):
            out.add(self.lib)
        return out

    def argv0_fixtures(self):
        return self.all_fixtures()

    def index_value(self, _idx):
        return _EMPTY_VAL

    def known_length(self):
        return None

    def is_nonempty(self):
        return False


_MAX_LOOP_STEPS = 256
_MAX_SEQ_SLOTS = 512
_MAX_TOTAL_STEPS = 4096
_MAX_TRACKED_OBJS = 512


class _SeqVal:
    """Mutable shared sequence/collection with cohesive mutation, length, and order semantics.

    Preserves shared object identity across aliases, nested containers, function calls,
    and returns — both when element order is statically known (`ordered=True`) and when
    order is unknown (`ordered=False`, e.g. `sorted(...)`, `set`).
    `exact_len=None` explicitly represents unknown length (never coerced to `len(slots)`).
    """
    __slots__ = ("slots", "ordered", "exact_len", "overflowed")

    def __init__(self, slots, *, ordered=True, exact_len=_UNSET):
        self.slots = list(slots)
        self.ordered = ordered
        self.exact_len = len(self.slots) if exact_len is _UNSET else exact_len
        self.overflowed = False

    def all_fixtures(self):
        return {x for slot in self.slots for x in slot.all_fixtures()}

    def argv0_fixtures(self):
        if not self.ordered or self.exact_len is None or self.exact_len <= 0 or not self.slots:
            return set()
        first = self.slots[0]
        return first.argv0_fixtures() if isinstance(first, _ScalarVal) else set()

    def index_value(self, idx):
        if (
            self.ordered
            and idx is not None
            and self.exact_len == len(self.slots)
            and -len(self.slots) <= idx < len(self.slots)
        ):
            return self.slots[idx]
        return _EMPTY_VAL

    def known_length(self):
        return self.exact_len

    def is_nonempty(self):
        return self.exact_len is not None and self.exact_len > 0

    def _eval_slice(self, node):
        def _bound(expr):
            if expr is None:
                return True, None
            val = _const_int(expr)
            return (val is not None), val

        ok_l, lower = _bound(node.lower)
        ok_u, upper = _bound(node.upper)
        ok_s, step = _bound(node.step)
        if not (ok_l and ok_u and ok_s) or step == 0:
            return None
        return slice(lower, upper, step)

    def invalidate_unknown(self):
        self.slots.clear()
        self.exact_len = None
        self.ordered = False

    def _exceeds_cap(self, length):
        if length > _MAX_SEQ_SLOTS:
            self.overflowed = True
            return True
        return False

    def set_item(self, slice_node, rhs):
        if isinstance(slice_node, ast.Slice):
            py_slice = self._eval_slice(slice_node)
            if (
                py_slice is not None
                and py_slice.step in (None, 1)
                and self.ordered
                and self.exact_len == len(self.slots)
                and isinstance(rhs, _SeqVal)
                and rhs.ordered
                and rhs.exact_len == len(rhs.slots)
            ):
                start, stop, _ = py_slice.indices(len(self.slots))
                new_len = len(self.slots) - max(0, stop - start) + len(rhs.slots)
                if self._exceeds_cap(new_len):
                    self.invalidate_unknown()
                    return
                self.slots[py_slice] = list(rhs.slots)
                self.exact_len = len(self.slots)
            else:
                self.invalidate_unknown()
            return
        idx = _const_int(slice_node)
        if (
            self.ordered
            and idx is not None
            and self.exact_len == len(self.slots)
            and -len(self.slots) <= idx < len(self.slots)
        ):
            self.slots[idx] = rhs
        else:
            if self.exact_len is not None and not self._exceeds_cap(self.exact_len):
                self.slots[:] = [_EMPTY_VAL] * self.exact_len
            else:
                self.slots.clear()
                self.exact_len = None
            self.ordered = False

    def del_item(self, slice_node):
        if isinstance(slice_node, ast.Slice):
            py_slice = self._eval_slice(slice_node)
            if py_slice is not None and self.exact_len == len(self.slots):
                if self.ordered:
                    del self.slots[py_slice]
                    self.exact_len = len(self.slots)
                else:
                    # Slice delete on an unordered collection: if all items removed -> empty;
                    # otherwise surviving subset identity is unknown (fail closed).
                    probe = list(range(len(self.slots)))
                    del probe[py_slice]
                    if not probe:
                        self.slots.clear()
                        self.exact_len = 0
                    else:
                        self.slots[:] = [_EMPTY_VAL] * len(probe)
                        self.exact_len = len(probe)
            else:
                self.invalidate_unknown()
            return
        idx = _const_int(slice_node)
        if (
            self.ordered
            and idx is not None
            and self.exact_len == len(self.slots)
            and -len(self.slots) <= idx < len(self.slots)
        ):
            del self.slots[idx]
            self.exact_len = len(self.slots)
        else:
            if self.exact_len is not None:
                self.exact_len = max(0, self.exact_len - 1)
                self.slots[:] = [_EMPTY_VAL] * self.exact_len
            else:
                self.slots.clear()
            self.ordered = False

    def mutate_method(self, attr, arg_vals, raw_args):
        if attr == "clear":
            self.slots.clear()
            self.exact_len = 0
        elif attr == "append" and arg_vals:
            if self._exceeds_cap(len(self.slots) + 1):
                self.invalidate_unknown()
                return
            self.slots.append(arg_vals[0])
            if self.exact_len is not None:
                self.exact_len += 1
        elif attr == "extend" and arg_vals:
            self.aug_add(arg_vals[0])
        elif attr == "insert" and len(raw_args) >= 2:
            if self._exceeds_cap(len(self.slots) + 1):
                self.invalidate_unknown()
                return
            idx = _const_int(raw_args[0])
            if self.ordered and idx is not None and self.exact_len == len(self.slots):
                self.slots.insert(idx, arg_vals[1])
                self.exact_len = len(self.slots)
            else:
                if self.exact_len is not None and not self._exceeds_cap(self.exact_len + 1):
                    self.exact_len += 1
                    self.slots[:] = [_EMPTY_VAL] * self.exact_len
                else:
                    self.slots.clear()
                    self.exact_len = None
                self.ordered = False
        elif attr == "pop":
            if not raw_args:
                if self.ordered and self.exact_len == len(self.slots) and self.slots:
                    self.slots.pop()
                    self.exact_len = len(self.slots)
                elif self.exact_len is not None and self.exact_len > 0:
                    self.exact_len -= 1
                    self.slots[:] = [_EMPTY_VAL] * self.exact_len
                else:
                    self.invalidate_unknown()
            else:
                idx = _const_int(raw_args[0])
                if (
                    self.ordered
                    and idx is not None
                    and self.exact_len == len(self.slots)
                    and -len(self.slots) <= idx < len(self.slots)
                ):
                    self.slots.pop(idx)
                    self.exact_len = len(self.slots)
                else:
                    self.invalidate_unknown()
        elif attr == "reverse":
            if self.ordered and self.exact_len == len(self.slots):
                self.slots.reverse()
        elif attr == "sort":
            self.ordered = False
        elif attr == "remove":
            # Exact literal removal for provably non-fixture constants (e.g. `cmd = [binary, "x"]; cmd.remove("x")`).
            removed_exact = False
            if (
                self.ordered
                and self.exact_len == len(self.slots)
                and arg_vals
                and isinstance(arg_vals[0], _ScalarVal)
                and arg_vals[0].literal is not None
                and not arg_vals[0].fixtures
            ):
                target_lit = arg_vals[0].literal
                for k, slot in enumerate(self.slots):
                    if isinstance(slot, _ScalarVal) and not slot.fixtures and slot.literal == target_lit:
                        del self.slots[k]
                        self.exact_len = len(self.slots)
                        removed_exact = True
                        break
                    # Stop if an earlier opaque non-fixture slot could have matched `target_lit`.
                    if isinstance(slot, _ScalarVal) and not slot.fixtures and slot.literal is None:
                        break
            if not removed_exact:
                if self.exact_len is not None:
                    self.exact_len = max(0, self.exact_len - 1)
                    self.slots[:] = [_EMPTY_VAL] * self.exact_len
                else:
                    self.slots.clear()
                self.ordered = False

    def aug_mul(self, factor):
        if factor is not None and factor <= 0:
            self.slots.clear()
            self.exact_len = 0
        elif factor == 1:
            return
        elif factor is not None and factor > 1 and self.exact_len == len(self.slots):
            if self._exceeds_cap(len(self.slots) * factor):
                self.invalidate_unknown()
                return
            self.slots[:] = self.slots * factor
            self.exact_len = len(self.slots)
        else:
            self.invalidate_unknown()

    def aug_add(self, other):
        if isinstance(other, _SeqVal) and other.exact_len is not None and other.exact_len == len(other.slots):
            if self.exact_len is not None and self._exceeds_cap(self.exact_len + other.exact_len):
                self.invalidate_unknown()
                return
            if self.ordered and other.ordered and self.exact_len == len(self.slots):
                add_slots = list(other.slots)
                if self._exceeds_cap(len(self.slots) + len(add_slots)):
                    self.invalidate_unknown()
                    return
                self.slots.extend(add_slots)
                self.exact_len = len(self.slots)
            elif self.exact_len is not None:
                self.exact_len += other.exact_len
                self.slots[:] = [_EMPTY_VAL] * self.exact_len
                self.ordered = False
            else:
                self.invalidate_unknown()
        else:
            self.invalidate_unknown()


def _peek_iterable_slots(val, *, owner=None, max_items=_MAX_LOOP_STEPS, _depth=0):
    """Recursively peek visible elements through sequences, `_IterVal`, and `_GenVal` wrappers.

    Returns `(elems, complete)` where `complete=False` signals truncation, overflow, unknown source,
    or shared step-budget exhaustion so callers fail closed rather than retaining stale fixture credit.
    """
    if _depth > 8:
        if owner is not None:
            owner._mark_budget_exhausted()
        return [], False
    if owner is not None and owner._budget_exhausted_box[0]:
        return [], False

    def _charge(count=1):
        if owner is None:
            return True
        for _ in range(count):
            if not owner._consume_step_budget():
                owner._mark_budget_exhausted()
                return False
        return True

    if isinstance(val, _SeqVal):
        if val.overflowed or val.exact_len is None or val.exact_len != len(val.slots):
            return list(val.slots[:max_items]), False
        complete = len(val.slots) <= max_items
        out = []
        for elem in val.slots[:max_items]:
            if not _charge():
                return out, False
            out.append(elem)
        return out, complete

    if isinstance(val, _IterVal):
        if val.is_unknown_position():
            return [], False
        if val.kind == "iter" and len(val.sources) == 1:
            inner = val.sources[0]
            if isinstance(inner, _SeqVal):
                if inner.overflowed or inner.exact_len is None or inner.exact_len != len(inner.slots):
                    return [], False
                rem = inner.slots[val.cursor :]
                complete = len(rem) <= max_items
                out = []
                for elem in rem[:max_items]:
                    if not _charge():
                        return out, False
                    out.append(elem)
                return out, complete
            return _peek_iterable_slots(inner, owner=owner, max_items=max_items, _depth=_depth + 1)
        if val.kind == "enumerate" and len(val.sources) == 1:
            inner = val.sources[0]
            if isinstance(inner, _SeqVal):
                if inner.overflowed or inner.exact_len is None or inner.exact_len != len(inner.slots):
                    return [], False
                rem = inner.slots[val.cursor :]
                complete = len(rem) <= max_items
                elems = []
                for elem in rem[:max_items]:
                    if not _charge():
                        return [_SeqVal([_EMPTY_VAL, e], ordered=True, exact_len=2) for e in elems], False
                    elems.append(elem)
            else:
                elems, complete = _peek_iterable_slots(inner, owner=owner, max_items=max_items, _depth=_depth + 1)
            return [_SeqVal([_EMPTY_VAL, e], ordered=True, exact_len=2) for e in elems], complete
        if val.kind == "zip" and val.sources:
            cols = []
            all_complete = True
            for src in val.sources:
                if isinstance(src, _SeqVal):
                    if src.overflowed or src.exact_len is None or src.exact_len != len(src.slots):
                        all_complete = False
                        col = []
                    else:
                        rem = src.slots[val.cursor :]
                        if len(rem) > max_items:
                            all_complete = False
                        col = []
                        for elem in rem[:max_items]:
                            if not _charge():
                                return [], False
                            col.append(elem)
                else:
                    col, c_ok = _peek_iterable_slots(src, owner=owner, max_items=max_items, _depth=_depth + 1)
                    all_complete = all_complete and c_ok
                if not col:
                    return [], all_complete
                cols.append(col)
            min_len = min(len(c) for c in cols)
            rows = []
            for i in range(min(min_len, max_items)):
                if not _charge():
                    return rows, False
                rows.append(_SeqVal([c[i] for c in cols], ordered=True, exact_len=len(cols)))
            return rows, all_complete and (min_len <= max_items)

    if isinstance(val, _GenVal):
        if val.is_unknown_position():
            return [], False
        if val.exhausted:
            return [], True
        # Peek generator-produced aliases (e.g. `(y for y in [cmd])`) without side-effect credit.
        g_owner = val.owner
        if not val.node.generators:
            return [], True
        snap = g_owner._snapshot_credits()
        pushed_cap = [sc for sc in val.captured_scopes if not any(sc is cur for cur in g_owner._scopes)]
        if pushed_cap:
            g_owner._scopes.extend(pushed_cap)
        yielded = []
        complete = True

        def _peek_gen_clause(cidx):
            nonlocal complete
            if not _charge():
                complete = False
                return
            if cidx >= len(val.node.generators):
                if len(yielded) >= max_items:
                    complete = False
                    return
                yielded.append(g_owner._eval_value(val.node.elt))
                return
            comp = val.node.generators[cidx]
            src_v = val.bound_outer_iter if cidx == 0 else g_owner._eval_value(comp.iter)
            sub_elems, sub_ok = _peek_iterable_slots(src_v, owner=g_owner, max_items=max_items, _depth=_depth + 1)
            if not sub_ok:
                complete = False
            for el in sub_elems:
                if not _charge():
                    complete = False
                    return
                g_owner._scopes.append({})
                try:
                    g_owner._assign_target(comp.target, el)
                    _peek_gen_clause(cidx + 1)
                finally:
                    g_owner._scopes.pop()
                if len(yielded) >= max_items and not complete:
                    return

        try:
            _peek_gen_clause(0)
        finally:
            if pushed_cap:
                del g_owner._scopes[-len(pushed_cap):]
            g_owner._restore_credits(snap)
        return yielded, complete

    return [], False


def _consume_iterator_bounded(it, *, step_budget_cb=None, on_exhaust=None):
    """Single shared bounded materialization transition for BOTH `_GenVal` and `_IterVal`.

    Guarantees that ANY capacity/step/slot exhaustion invokes `on_exhaust()` (marking the
    owning analyzer fail-closed) and unknown wrappers propagate `invalidate_short_circuit()`.
    """
    if it.is_unknown_position():
        it.invalidate_short_circuit()
        return _SeqVal([], ordered=False, exact_len=None)
    ordered = it.is_ordered()
    was_partial = it.is_partially_consumed()
    req_unordered = None if ordered else it.required_unordered_full_len()
    rows = []
    steps = 0
    while True:
        elem = it.step()
        if elem is None:
            if it.is_unknown_position():
                it.invalidate_short_circuit()
                return _SeqVal([], ordered=False, exact_len=None)
            break
        if steps >= _MAX_LOOP_STEPS or (step_budget_cb is not None and not step_budget_cb()):
            if on_exhaust is not None:
                on_exhaust()
            it.invalidate_short_circuit()
            return _SeqVal([], ordered=False, exact_len=None)
        if len(rows) >= _MAX_SEQ_SLOTS:
            if on_exhaust is not None:
                on_exhaust()
            it.invalidate_short_circuit()
            return _SeqVal([], ordered=False, exact_len=None)
        rows.append(elem)
        steps += 1
    if not ordered and (was_partial or req_unordered is None or len(rows) < req_unordered):
        return _SeqVal([_EMPTY_VAL] * len(rows), ordered=False, exact_len=len(rows))
    return _SeqVal(rows, ordered=ordered, exact_len=len(rows))


_PURE_READONLY_CALLS = frozenset({
    "len", "bool", "int", "str", "float", "bytes", "isinstance", "issubclass", "type",
    "repr", "ord", "chr", "abs", "min", "max", "sum", "sorted", "hash", "id",
})
_PURE_READONLY_METHODS = frozenset({
    "startswith", "endswith", "strip", "lstrip", "rstrip", "lower", "upper",
    "split", "rsplit", "splitlines", "find", "rfind", "index", "count",
    "replace", "join", "encode", "decode", "isdigit", "isalpha", "isalnum",
    "isspace", "islower", "isupper", "get", "keys", "values", "items",
    "exists", "is_file", "is_dir", "is_symlink", "samefile", "stat", "lstat",
    "resolve", "relative_to", "as_posix", "with_name", "with_suffix",
    "read_bytes", "read_text", "sha256", "hexdigest", "digest",
    "match", "search", "fullmatch", "group", "groups",
})


def _ast_may_mutate(ast_nodes):
    """Conservative check: return True if any AST node could mutate a mutable sequence, binding, or iterator."""
    for root in ast_nodes:
        for sub in ast.walk(root):
            if isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.NamedExpr, ast.Delete)):
                return True
            if isinstance(sub, ast.Subscript) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                return True
            if isinstance(sub, ast.Call):
                if isinstance(sub.func, ast.Name) and sub.func.id in _PURE_READONLY_CALLS:
                    continue
                if isinstance(sub.func, ast.Attribute) and sub.func.attr in _PURE_READONLY_METHODS:
                    continue
                # Any other call (`.reverse()`, `.pop()`, `next()`, arbitrary helper `f(x)`, etc.) may mutate!
                return True
    return False


class _FnVal:
    """First-class lexical function value capturing `(fn_node, defaults, closure_scopes)`."""
    __slots__ = ("fn_node", "defaults", "closure")

    def __init__(self, fn_node, defaults, closure):
        self.fn_node = fn_node
        self.defaults = defaults
        self.closure = closure

    def all_fixtures(self):
        return set()

    def argv0_fixtures(self):
        return set()

    def index_value(self, _idx):
        return _EMPTY_VAL

    def known_length(self):
        return None

    def is_nonempty(self):
        return False

    def is_ordered(self):
        return False


def _stmt_body_may_raise(stmts):
    """Return True if statements contain any construct that may raise an exception at runtime."""
    for root in stmts:
        for sub in ast.walk(root):
            if isinstance(sub, (
                ast.Raise, ast.Call, ast.Assert, ast.Subscript, ast.Attribute,
                ast.Import, ast.ImportFrom, ast.Delete, ast.For, ast.With,
                ast.BinOp, ast.AugAssign, ast.UnaryOp, ast.Compare,
                ast.Await, ast.Yield, ast.YieldFrom,
            )):
                return True
            if isinstance(sub, ast.Assign):
                if any(isinstance(t, (ast.Tuple, ast.List, ast.Starred)) for t in sub.targets):
                    return True
    return False


def _expr_definitely_raises(expr):
    """Detect deterministic runtime exceptions on pure constant expressions (`1 < "s"`, `int("x")`, `1/0`)."""
    if isinstance(expr, ast.Compare):
        vals = [expr.left, *expr.comparators]
        for op, lv, rv in zip(expr.ops, vals, vals[1:]):
            if isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)):
                if isinstance(lv, ast.Constant) and isinstance(rv, ast.Constant):
                    if isinstance(lv.value, (int, float)) and isinstance(rv.value, (str, bytes)):
                        return True, "TypeError"
                    if isinstance(lv.value, (str, bytes)) and isinstance(rv.value, (int, float)):
                        return True, "TypeError"
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Div, ast.FloorDiv, ast.Mod)):
        if isinstance(expr.right, ast.Constant) and isinstance(expr.right.value, (int, float)) and expr.right.value == 0:
            return True, "ZeroDivisionError"
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and not expr.keywords:
        if expr.func.id == "int" and len(expr.args) == 1 and isinstance(expr.args[0], ast.Constant):
            try:
                int(expr.args[0].value)
            except ValueError:
                return True, "ValueError"
            except TypeError:
                return True, "TypeError"
        if expr.func.id == "float" and len(expr.args) == 1 and isinstance(expr.args[0], ast.Constant):
            try:
                float(expr.args[0].value)
            except ValueError:
                return True, "ValueError"
            except TypeError:
                return True, "TypeError"
    return False, None


def _stmt_definitely_raises(stmt):
    """Return `(True, exc_name_or_None)` when `stmt` deterministically raises an exception."""
    if isinstance(stmt, ast.Raise):
        exc_name = None
        if isinstance(stmt.exc, ast.Name):
            exc_name = stmt.exc.id
        elif isinstance(stmt.exc, ast.Call) and isinstance(stmt.exc.func, ast.Name):
            exc_name = stmt.exc.func.id
        return True, exc_name
    if isinstance(stmt, ast.Assert):
        if isinstance(stmt.test, ast.Constant) and not stmt.test.value:
            return True, "AssertionError"
    if isinstance(stmt, ast.Expr):
        return _expr_definitely_raises(stmt.value)
    if isinstance(stmt, ast.Assign):
        dr, exc = _expr_definitely_raises(stmt.value)
        if dr:
            return True, exc
        if isinstance(stmt.value, (ast.List, ast.Tuple)) and not any(
            isinstance(e, ast.Starred) for e in stmt.value.elts
        ):
            rhs_len = len(stmt.value.elts)
            for tgt in stmt.targets:
                if isinstance(tgt, (ast.Tuple, ast.List)):
                    starred = [e for e in tgt.elts if isinstance(e, ast.Starred)]
                    if not starred and len(tgt.elts) != rhs_len:
                        return True, "ValueError"
                    if starred and rhs_len < len(tgt.elts) - 1:
                        return True, "ValueError"
    if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
        return _expr_definitely_raises(stmt.value)
    return False, None


def _handler_may_catch(handler, exc_name):
    """Return True iff `handler` can catch builtin exception `exc_name` (fail-open to True on unknown types)."""
    import builtins as _builtins

    if handler.type is None or exc_name is None:
        return True
    exc_cls = getattr(_builtins, exc_name, None)
    if not (isinstance(exc_cls, type) and issubclass(exc_cls, BaseException)):
        return True
    type_nodes = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    for tn in type_nodes:
        if not isinstance(tn, ast.Name):
            return True
        h_cls = getattr(_builtins, tn.id, None)
        if not (isinstance(h_cls, type) and issubclass(h_cls, BaseException)):
            return True
        if issubclass(exc_cls, h_cls):
            return True
    return False


def _collect_function_local_names(fn_def):
    """Collect all Python lexical local variable names in `fn_def` (params + local stores minus global/nonlocal)."""
    local_names = {
        a.arg for a in (fn_def.args.posonlyargs + fn_def.args.args + fn_def.args.kwonlyargs)
    }
    if fn_def.args.vararg:
        local_names.add(fn_def.args.vararg.arg)
    if fn_def.args.kwarg:
        local_names.add(fn_def.args.kwarg.arg)
    declared_nonlocal = set()

    def _walk_target(tgt):
        if isinstance(tgt, ast.Name):
            local_names.add(tgt.id)
        elif isinstance(tgt, (ast.Tuple, ast.List)):
            for e in tgt.elts:
                _walk_target(e)
        elif isinstance(tgt, ast.Starred):
            _walk_target(tgt.value)

    def _walk_body(stmts):
        for s in stmts:
            if isinstance(s, (ast.Global, ast.Nonlocal)):
                declared_nonlocal.update(s.names)
                continue
            if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                local_names.add(s.name)
                continue
            if isinstance(s, ast.Assign):
                for t in s.targets:
                    _walk_target(t)
            elif isinstance(s, ast.AnnAssign):
                _walk_target(s.target)
            elif isinstance(s, ast.AugAssign):
                _walk_target(s.target)
            elif isinstance(s, (ast.For, ast.AsyncFor)):
                _walk_target(s.target)
                _walk_body(s.body)
                _walk_body(s.orelse)
            elif isinstance(s, (ast.With, ast.AsyncWith)):
                for item in s.items:
                    if item.optional_vars is not None:
                        _walk_target(item.optional_vars)
                _walk_body(s.body)
            elif isinstance(s, ast.If):
                _walk_body(s.body)
                _walk_body(s.orelse)
            elif isinstance(s, ast.While):
                _walk_body(s.body)
                _walk_body(s.orelse)
            elif isinstance(s, ast.Try):
                _walk_body(s.body)
                for h in s.handlers:
                    if h.name:
                        local_names.add(h.name)
                    _walk_body(h.body)
                _walk_body(s.orelse)
                _walk_body(s.finalbody)
            elif isinstance(s, ast.Import):
                for alias in s.names:
                    local_names.add(alias.asname or alias.name.split(".", 1)[0])
            elif isinstance(s, ast.ImportFrom):
                for alias in s.names:
                    if alias.name != "*":
                        local_names.add(alias.asname or alias.name)
            elif isinstance(s, ast.Delete):
                for t in s.targets:
                    if isinstance(t, ast.Name):
                        local_names.add(t.id)

    def _walk_named_exprs(node):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, ast.NamedExpr) and isinstance(node.target, ast.Name):
            local_names.add(node.target.id)
        for child in ast.iter_child_nodes(node):
            _walk_named_exprs(child)

    _walk_body(fn_def.body)
    for top_s in fn_def.body:
        _walk_named_exprs(top_s)
    return local_names - declared_nonlocal


def _block_always_terminates(stmts):
    """Return True iff every control path through `stmts` unconditionally exits via raise/return/break/continue/exit."""
    for s in stmts:
        if isinstance(s, (ast.Raise, ast.Return, ast.Break, ast.Continue)):
            return True
        if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
            if isinstance(s.value.func, ast.Attribute) and ast.unparse(s.value.func) in {"sys.exit", "os._exit"}:
                return True
            if isinstance(s.value.func, ast.Name) and s.value.func.id in {"exit", "quit"}:
                return True
        if isinstance(s, ast.If):
            if s.orelse and _block_always_terminates(s.body) and _block_always_terminates(s.orelse):
                return True
        if isinstance(s, ast.Try):
            if _block_always_terminates(s.finalbody):
                return True
            body_t = _block_always_terminates(s.body) or (bool(s.orelse) and _block_always_terminates(s.orelse))
            if body_t and all(_block_always_terminates(h.body) for h in s.handlers):
                return True
    return False


class _GenVal:
    """Truly incremental lazy generator expression (PEP 289 eager outer-iterable binding + live lexical closure capture).

    Implements the exact same iterator protocol as `_IterVal` so `next()`, `enumerate()`,
    `zip()`, `for`, `list()`, `any()`, and `all()` step generators 1 item at a time without
    ever over-materializing downstream items or reusing exhausted objects across loop iterations.
    """
    __slots__ = (
        "node", "owner", "bound_outer_iter", "captured_scopes", "exhausted",
        "partially_consumed", "unknown_pos", "_frames", "_invalidated_unknown",
    )

    def __init__(self, node, owner, bound_outer_iter=None, captured_scopes=None):
        self.node = node
        self.owner = owner
        self.bound_outer_iter = _EMPTY_VAL if bound_outer_iter is None else bound_outer_iter
        # Retain LIVE lexical scope dicts (never shallow-copied) so later rebindings in enclosing
        # functions (e.g. `g = (x.reverse() for ...); x = cmd; return g`) are observed per Python closure semantics.
        self.captured_scopes = list(captured_scopes) if captured_scopes else []
        self.exhausted = False
        self.partially_consumed = False
        self.unknown_pos = False
        self._frames = None
        self._invalidated_unknown = False
        if not isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.unknown_pos = True
        elif self.bound_outer_iter.is_unknown_position():
            self.unknown_pos = True

    def all_fixtures(self):
        return set()

    def argv0_fixtures(self):
        return set()

    def index_value(self, _idx):
        return _EMPTY_VAL

    def known_length(self):
        return None

    def is_nonempty(self):
        return False

    def is_ordered(self):
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            return self.bound_outer_iter.is_ordered()
        return False

    def is_partially_consumed(self):
        if self.partially_consumed or self.unknown_pos:
            return True
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            return self.bound_outer_iter.is_partially_consumed()
        return False

    def is_unknown_position(self):
        if self.unknown_pos:
            return True
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            return self.bound_outer_iter.is_unknown_position()
        return True

    def mark_partially_consumed(self):
        self.partially_consumed = True
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.bound_outer_iter.mark_partially_consumed()

    def mark_unknown_position(self):
        self.unknown_pos = True
        self.exhausted = False
        self.partially_consumed = True
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.bound_outer_iter.mark_unknown_position()

    def collect_seq_sources(self, out=None):
        if out is None:
            out = []
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.bound_outer_iter.collect_seq_sources(out)
        return out

    def collect_iter_sources(self, out=None):
        if out is None:
            out = []
        out.append(self)
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.bound_outer_iter.collect_iter_sources(out)
        return out

    def required_unordered_full_len(self):
        if self.is_unknown_position():
            return None
        if self.exhausted:
            return 0
        if len(self.node.generators) == 1 and not self.node.generators[0].ifs:
            return self.bound_outer_iter.required_unordered_full_len()
        return None

    def expected_full_len(self):
        if self.is_unknown_position():
            return None
        if self.exhausted:
            return 0
        if len(self.node.generators) == 1 and not self.node.generators[0].ifs:
            return self.bound_outer_iter.expected_full_len()
        return None

    def invalidate_short_circuit(self):
        """For `any(gen)`/`all(gen)` or unknown outer iterables: respect lexical shadowing and inspect reachable mutations."""
        if self._invalidated_unknown:
            self.mark_unknown_position()
            if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
                self.bound_outer_iter.invalidate_short_circuit()
            return
        self._invalidated_unknown = True
        ast_nodes = [
            self.node.elt,
            *(g.target for g in self.node.generators),
            *(g.iter for g in self.node.generators[1:]),
            *(c for g in self.node.generators for c in g.ifs),
        ]
        if _ast_may_mutate(ast_nodes):
            owner = self.owner
            snap = owner._snapshot_credits()
            pushed_cap = [sc for sc in self.captured_scopes if not any(sc is cur for cur in owner._scopes)]
            if pushed_cap:
                owner._scopes.extend(pushed_cap)
            try:
                def _bind_clause(idx, shadowed):
                    if owner._budget_exhausted_box[0] or not owner._consume_step_budget():
                        owner._mark_budget_exhausted()
                        return
                    if idx >= len(self.node.generators):
                        owner._invalidate_ast_mutations([self.node.elt], shadowed_names=shadowed)
                        return
                    comp = self.node.generators[idx]
                    if idx > 0 and _ast_may_mutate([comp.iter]):
                        owner._invalidate_ast_mutations([comp.iter], shadowed_names=shadowed)
                    src_val = self.bound_outer_iter if idx == 0 else owner._eval_value(comp.iter)
                    elems, complete = _peek_iterable_slots(src_val, owner=owner, max_items=_MAX_LOOP_STEPS)
                    if not complete:
                        # Truncated, overflowed, or unenumerable alias source: fail closed so stale credit is never retained.
                        owner._mark_budget_exhausted()
                    if not elems:
                        # Complete empty iterable executes zero iterations: inner ifs/elt are unreachable.
                        return
                    target_names = {
                        n.id for n in ast.walk(comp.target)
                        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)
                    }
                    has_sub_target = any(
                        isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del))
                        for n in ast.walk(comp.target)
                    )
                    next_shadowed = shadowed | target_names
                    for elem in elems:
                        if owner._budget_exhausted_box[0] or not owner._consume_step_budget():
                            owner._mark_budget_exhausted()
                            return
                        owner._scopes.append({})
                        try:
                            if has_sub_target:
                                owner._invalidate_ast_mutations([comp.target], shadowed_names=shadowed)
                            owner._assign_target(comp.target, elem)
                            if comp.ifs and _ast_may_mutate(comp.ifs):
                                owner._invalidate_ast_mutations(list(comp.ifs), shadowed_names=next_shadowed)
                            _bind_clause(idx + 1, next_shadowed)
                        finally:
                            owner._scopes.pop()

                if self.node.generators:
                    _bind_clause(0, frozenset())
            finally:
                if pushed_cap:
                    del owner._scopes[-len(pushed_cap):]
                owner._restore_credits(snap)
        self.mark_unknown_position()
        if isinstance(self.bound_outer_iter, (_IterVal, _GenVal)):
            self.bound_outer_iter.invalidate_short_circuit()

    def step(self):
        """Advance generator lazily by ONE yielded item without over-materializing downstream elements."""
        owner = self.owner
        if owner._budget_exhausted_box[0]:
            self.mark_unknown_position()
            return None
        if self.is_unknown_position():
            self.invalidate_short_circuit()
            self.exhausted = False
            return None
        if self.exhausted or not self.node.generators:
            self.exhausted = True
            return None
        if self._frames is None:
            self._frames = [[0, self.bound_outer_iter, {}, False]]
        local_steps = 0
        while self._frames:
            if owner._budget_exhausted_box[0]:
                self.mark_unknown_position()
                return None
            frame = self._frames[-1]
            idx, live_it, scope_dict, f_unk = frame
            elem = live_it.step()
            if elem is None:
                if live_it.is_unknown_position():
                    self.invalidate_short_circuit()
                    return None
                self._frames.pop()
                if not self._frames:
                    self.exhausted = True
                    return None
                continue
            if local_steps >= _MAX_LOOP_STEPS or not owner._consume_step_budget():
                owner._mark_budget_exhausted()
                self.mark_unknown_position()
                return None
            local_steps += 1
            comp = self.node.generators[idx]
            pushed_cap = [sc for sc in self.captured_scopes if not any(sc is cur for cur in owner._scopes)]
            pushed = pushed_cap + [fr[2] for fr in self._frames]
            owner._scopes.extend(pushed)
            try:
                owner._assign_target(comp.target, elem if live_it.is_ordered() else _EMPTY_VAL)
                keep = True
                cond_unk = f_unk
                for cond in comp.ifs:
                    if cond_unk:
                        snap = owner._snapshot_credits()
                        owner._invalidate_ast_mutations([cond])
                        owner._restore_credits(snap)
                    else:
                        owner.visit_expr(cond)
                    ct = owner._static_truth(cond)
                    if ct is False:
                        keep = False
                        break
                    if ct is None:
                        cond_unk = True
                if not keep:
                    continue
                if idx + 1 < len(self.node.generators):
                    next_comp = self.node.generators[idx + 1]
                    if cond_unk:
                        snap = owner._snapshot_credits()
                        owner._invalidate_ast_mutations([next_comp.iter, self.node.elt])
                        owner._restore_credits(snap)
                        self.mark_unknown_position()
                        return None
                    owner.visit_expr(next_comp.iter)
                    nv = owner._eval_value(next_comp.iter)
                    if isinstance(nv, _SeqVal):
                        if nv.overflowed:
                            owner._mark_budget_exhausted()
                            self.mark_unknown_position()
                            return None
                        if nv.exact_len is None or nv.exact_len != len(nv.slots):
                            self.invalidate_short_circuit()
                            return None
                        next_it = _IterVal([nv], kind="iter")
                    elif isinstance(nv, (_IterVal, _GenVal)):
                        next_it = nv
                    else:
                        self.invalidate_short_circuit()
                        return None
                    self._frames.append([idx + 1, next_it, {}, cond_unk])
                    continue
                if cond_unk:
                    snap = owner._snapshot_credits()
                    owner._invalidate_ast_mutations([self.node.elt])
                    owner._restore_credits(snap)
                    self.mark_unknown_position()
                    return None
                owner.visit_expr(self.node.elt)
                yielded = owner._eval_value(self.node.elt)
                self.partially_consumed = True
                return yielded
            finally:
                del owner._scopes[-len(pushed):]
        self.exhausted = True
        return None

    def consume_all(self, *, step_budget_cb=None, on_exhaust=None):
        """Materialize all remaining yielded values through the shared bounded transition."""
        exhaust_cb = on_exhaust if on_exhaust is not None else self.owner._mark_budget_exhausted
        return _consume_iterator_bounded(self, step_budget_cb=step_budget_cb, on_exhaust=exhaust_cb)


class _IterVal:
    """Lazy, single-use stateful iterator (`iter`, `zip`, `enumerate`) backed by live source references.

    Models Python's real iterator lifecycle:
    - Observes in-place mutations (`clear()`, `pop()`, etc.) on underlying `_SeqVal` sources dynamically;
    - Steps `_IterVal` AND `_GenVal` sources strictly lazily, 1 item at a time, left-to-right;
    - Distinguishes unknown cursor/length (`unknown_pos=True, exhausted=False`) from proved exhaustion;
    - Propagates partial-consumption AND unknown-position state recursively across nested iterators;
    - Refuses to credit an unordered source unless every element is provably consumed.
    """
    __slots__ = ("sources", "kind", "cursor", "exhausted", "partially_consumed", "unknown_pos")

    def __init__(self, sources, *, kind="iter"):
        self.sources = list(sources)
        self.kind = kind
        self.cursor = 0
        self.exhausted = False
        self.partially_consumed = False
        self.unknown_pos = False
        for src in self.sources:
            if isinstance(src, _SeqVal) and (src.overflowed or src.exact_len is None or src.exact_len != len(src.slots)):
                self.unknown_pos = True
            elif isinstance(src, (_IterVal, _GenVal)) and src.is_unknown_position():
                self.unknown_pos = True

    def all_fixtures(self):
        return set()

    def argv0_fixtures(self):
        return set()

    def index_value(self, _idx):
        return _EMPTY_VAL

    def known_length(self):
        return None

    def is_nonempty(self):
        return False

    def is_ordered(self):
        for src in self.sources:
            if isinstance(src, _SeqVal) and not src.ordered:
                return False
            if isinstance(src, (_IterVal, _GenVal)) and not src.is_ordered():
                return False
            if not isinstance(src, (_SeqVal, _IterVal, _GenVal)):
                return False
        return bool(self.sources)

    def is_partially_consumed(self):
        if self.partially_consumed or self.unknown_pos:
            return True
        return any(src.is_partially_consumed() for src in self.sources if isinstance(src, (_IterVal, _GenVal)))

    def is_unknown_position(self):
        if self.unknown_pos:
            return True
        for src in self.sources:
            if isinstance(src, (_IterVal, _GenVal)) and src.is_unknown_position():
                return True
            if isinstance(src, _SeqVal) and (src.overflowed or src.exact_len is None or src.exact_len != len(src.slots)):
                return True
        return False

    def mark_partially_consumed(self):
        self.partially_consumed = True
        for src in self.sources:
            if isinstance(src, (_IterVal, _GenVal)):
                src.mark_partially_consumed()

    def mark_unknown_position(self):
        """Mark cursor indeterminate (never provably exhausted) after short-circuit, overflow, or rollback."""
        self.unknown_pos = True
        self.exhausted = False
        self.partially_consumed = True
        for src in self.sources:
            if isinstance(src, (_IterVal, _GenVal)):
                src.mark_unknown_position()

    def invalidate_short_circuit(self):
        self.mark_unknown_position()
        for src in self.sources:
            if isinstance(src, (_IterVal, _GenVal)):
                src.invalidate_short_circuit()

    def collect_seq_sources(self, out=None):
        if out is None:
            out = []
        for src in self.sources:
            if isinstance(src, _SeqVal):
                out.append(src)
            elif isinstance(src, (_IterVal, _GenVal)):
                src.collect_seq_sources(out)
        return out

    def collect_iter_sources(self, out=None):
        if out is None:
            out = []
        out.append(self)
        for src in self.sources:
            if isinstance(src, (_IterVal, _GenVal)):
                src.collect_iter_sources(out)
        return out

    def required_unordered_full_len(self):
        """Return max full length of any unordered source (all elements must be visited), or None if unknown."""
        if self.is_unknown_position():
            return None
        if self.exhausted:
            return 0
        req = 0
        for src in self.sources:
            if isinstance(src, _SeqVal):
                if src.exact_len is None or src.exact_len != len(src.slots):
                    return None
                if not src.ordered:
                    req = max(req, len(src.slots))
            elif isinstance(src, (_IterVal, _GenVal)):
                sub_req = src.required_unordered_full_len()
                if sub_req is None:
                    return None
                req = max(req, sub_req)
            else:
                return None
        return req

    def expected_full_len(self):
        """Return the full iteration count required for complete consumption, or None if indeterminate."""
        if self.is_unknown_position():
            return None
        if self.exhausted:
            return 0
        lens = []
        for src in self.sources:
            if isinstance(src, _SeqVal):
                if src.exact_len is None or src.exact_len != len(src.slots):
                    return None
                lens.append(max(0, len(src.slots) - self.cursor))
            elif isinstance(src, (_IterVal, _GenVal)):
                sub_len = src.expected_full_len()
                if sub_len is None:
                    return None
                lens.append(sub_len)
            else:
                return None
        return min(lens) if lens else 0

    def step(self):
        """Advance the iterator by one item against live sources strictly left-to-right, or return None."""
        if self.is_unknown_position():
            self.exhausted = False
            return None
        if self.exhausted or not self.sources:
            self.exhausted = True
            return None
        if self.kind == "iter":
            src = self.sources[0]
            if not isinstance(src, _SeqVal) or src.overflowed or src.exact_len is None or src.exact_len != len(src.slots):
                self.mark_unknown_position()
                return None
            if self.cursor >= len(src.slots):
                self.exhausted = True
                return None
            val = src.slots[self.cursor]
            self.cursor += 1
            return val
        if self.kind == "enumerate":
            src = self.sources[0]
            if isinstance(src, _SeqVal):
                if src.overflowed or src.exact_len is None or src.exact_len != len(src.slots):
                    self.mark_unknown_position()
                    return None
                if self.cursor >= len(src.slots):
                    self.exhausted = True
                    return None
                elem = src.slots[self.cursor]
                self.cursor += 1
                return _SeqVal([_EMPTY_VAL, elem], ordered=True, exact_len=2)
            if isinstance(src, (_IterVal, _GenVal)):
                elem = src.step()
                if elem is None:
                    if src.is_unknown_position():
                        self.mark_unknown_position()
                    else:
                        self.exhausted = True
                    return None
                self.cursor += 1
                return _SeqVal([_EMPTY_VAL, elem], ordered=True, exact_len=2)
            self.mark_unknown_position()
            return None
        if self.kind == "zip":
            # Match CPython `zip`: pull each column strictly left-to-right so earlier iterators/generators advance even if a later column is empty!
            row = []
            for src in self.sources:
                if isinstance(src, _SeqVal):
                    if src.overflowed or src.exact_len is None or src.exact_len != len(src.slots):
                        self.mark_unknown_position()
                        return None
                    if self.cursor >= len(src.slots):
                        self.exhausted = True
                        return None
                    row.append(src.slots[self.cursor])
                elif isinstance(src, (_IterVal, _GenVal)):
                    elem = src.step()
                    if elem is None:
                        if src.is_unknown_position():
                            self.mark_unknown_position()
                        else:
                            self.exhausted = True
                        return None
                    row.append(elem)
                else:
                    self.mark_unknown_position()
                    return None
            self.cursor += 1
            return _SeqVal(row, ordered=True, exact_len=len(row))
        self.mark_unknown_position()
        return None

    def consume_all(self, *, step_budget_cb=None, on_exhaust=None):
        """Materialize all remaining elements through the shared bounded transition."""
        return _consume_iterator_bounded(self, step_budget_cb=step_budget_cb, on_exhaust=on_exhaust)


_EMPTY_VAL = _ScalarVal()


def _is_loop_var_wrapper(node, var_name):
    """Return True iff `node` is a pure identity/path wrapper around loop variable `var_name`."""
    if isinstance(node, ast.Name):
        return node.id == var_name
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id in {"str", "Path"} and len(node.args) == 1 and not node.keywords:
            return _is_loop_var_wrapper(node.args[0], var_name)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"resolve", "as_posix"} and not node.args and not node.keywords:
            return _is_loop_var_wrapper(node.func.value, var_name)
    return False


class FixtureCalls:
    """Collect only unconditionally reachable direct string-literal fixture usage.

    Uses cohesive abstract values (`_ScalarVal`, `_SeqVal`), lexical closure scope chains,
    persistent imported-module state, per-iteration loop execution with break/return stops,
    definition-time default snapshots, and an active-stack recursion guard.
    """

    def __init__(self, *, allow_main_guard=True, allow_cli_branches=False, source_dir=HOST,
                 _shared_active_calls=None, _shared_depth=None, _shared_steps=None, _shared_budget_exhausted=None):
        self.allow_main_guard = allow_main_guard
        self.allow_cli_branches = allow_cli_branches
        self.source_dir = source_dir
        self.names = set()
        self.resolved_names = set()
        self.read_paths = set()
        self.spawned_scripts = set()
        self.spawned_binaries = set()
        self.preloaded_libraries = set()
        self.dlopen_libraries = set()
        self.executed_calls = 0
        self._globals = {}
        self._scopes = []  # Stack of active local/closure dicts (innermost last)
        self._global_decls_stack = []
        self._nonlocal_decls_stack = []
        self._fn_table = {}  # name -> (ast.FunctionDef, defaults_dict, closure_scopes_tuple)
        self._call_returns = {}
        self._expr_results = {}
        self._current_return_val = None
        self.unconverged_loops = 0
        self._total_steps_box = [0] if _shared_steps is None else _shared_steps
        self._budget_exhausted_box = [False] if _shared_budget_exhausted is None else _shared_budget_exhausted
        self._loop_frames = []  # Stack of bounded rollback frames: {"vars": set, "seqs": dict, "iters": dict, "overflow": bool}
        self.imported_functions = {}
        self._module_analyzers = {}  # mod_path -> persistent FixtureCalls instance
        self._active_calls = set() if _shared_active_calls is None else _shared_active_calls
        self._call_depth_box = [0] if _shared_depth is None else _shared_depth
        self.test_methods = []
        self._call_aborted = False
        self._gen_fn_cache = {}
        self._mut_scan_cache = {}
        self._read_snapshots = None

    def _is_generator_fn(self, fn):
        cached = self._gen_fn_cache.get(fn)
        if cached is None:
            cached = is_generator_fn(fn)
            self._gen_fn_cache[fn] = cached
        return cached

    def _clear_all_credits(self):
        self.names.clear()
        self.dlopen_libraries.clear()
        self.preloaded_libraries.clear()
        self.spawned_binaries.clear()
        self.spawned_scripts.clear()

    def _mark_budget_exhausted(self):
        """Fail closed for this analyzer when step, loop, tracking, or sequence budgets overflow."""
        self._budget_exhausted_box[0] = True
        self.unconverged_loops += 1
        self._clear_all_credits()

    def _consume_step_budget(self):
        """Increment global analysis step counter; fail closed when aggregate budget is exceeded."""
        self._total_steps_box[0] += 1
        if self._total_steps_box[0] > _MAX_TOTAL_STEPS:
            self._mark_budget_exhausted()
            return False
        return True

    def _snapshot_credits(self):
        return (
            set(self.names),
            set(self.dlopen_libraries),
            set(self.preloaded_libraries),
            set(self.spawned_binaries),
            set(self.spawned_scripts),
        )

    def _restore_credits(self, snap):
        self.names, self.dlopen_libraries, self.preloaded_libraries, self.spawned_binaries, self.spawned_scripts = snap

    def _push_rollback_frame(self):
        frame = {
            "credits": self._snapshot_credits(),
            "vars": set(),
            "seqs": {},
            "iters": {},
            "overflow": False,
        }
        self._loop_frames.append(frame)
        return frame

    def _pop_rollback_frame(self, frame, *, rollback=False):
        self._loop_frames.pop()
        if rollback:
            self._restore_credits(frame["credits"])
            for m_seq in frame["seqs"].values():
                m_seq.invalidate_unknown()
            for m_it in frame["iters"].values():
                m_it.mark_unknown_position()
            for vname in frame["vars"]:
                self._set_var(vname, _EMPTY_VAL)
            return
        # Merge bounded mutation records upward into enclosing loop frame (O(1) bounded aggregate state).
        if self._loop_frames:
            parent = self._loop_frames[-1]
            parent["vars"].update(frame["vars"])
            if frame["overflow"] or len(parent["seqs"]) + len(frame["seqs"]) > _MAX_TRACKED_OBJS:
                parent["overflow"] = True
            else:
                parent["seqs"].update(frame["seqs"])
            if frame["overflow"] or len(parent["iters"]) + len(frame["iters"]) > _MAX_TRACKED_OBJS:
                parent["overflow"] = True
            else:
                parent["iters"].update(frame["iters"])

    def _get_var(self, name):
        if self._scopes:
            g_decls = self._global_decls_stack[-1] if self._global_decls_stack else set()
            if name in g_decls:
                return self._globals.get(name)
            nl_decls = self._nonlocal_decls_stack[-1] if self._nonlocal_decls_stack else set()
            if name in nl_decls:
                for scope in reversed(self._scopes[:-1]):
                    if name in scope:
                        return scope[name]
                return None
        for scope in reversed(self._scopes):
            if name in scope:
                return scope[name]
        return self._globals.get(name)

    def _record_loop_var_write(self, name):
        if self._loop_frames:
            self._loop_frames[-1]["vars"].add(name)

    def _record_loop_seq_write(self, seq_obj):
        if isinstance(seq_obj, _SeqVal) and self._loop_frames:
            bucket = self._loop_frames[-1]["seqs"]
            key = id(seq_obj)
            if key not in bucket:
                if len(bucket) >= _MAX_TRACKED_OBJS:
                    self._loop_frames[-1]["overflow"] = True
                else:
                    bucket[key] = seq_obj

    def _record_loop_iter_write(self, iter_obj):
        if isinstance(iter_obj, (_IterVal, _GenVal)) and self._loop_frames:
            bucket = self._loop_frames[-1]["iters"]
            for sub_it in iter_obj.collect_iter_sources():
                key = id(sub_it)
                if key not in bucket:
                    if len(bucket) >= _MAX_TRACKED_OBJS:
                        self._loop_frames[-1]["overflow"] = True
                        break
                    bucket[key] = sub_it

    def _set_var(self, name, val):
        self._record_loop_var_write(name)
        if self._scopes:
            g_decls = self._global_decls_stack[-1] if self._global_decls_stack else set()
            nl_decls = self._nonlocal_decls_stack[-1] if self._nonlocal_decls_stack else set()
            if name in g_decls:
                self._globals[name] = val
                return
            if name in nl_decls:
                for scope in reversed(self._scopes[:-1]):
                    if name in scope:
                        scope[name] = val
                        return
            self._scopes[-1][name] = val
        else:
            self._globals[name] = val

    def _del_var(self, name):
        self._record_loop_var_write(name)
        if self._scopes:
            g_decls = self._global_decls_stack[-1] if self._global_decls_stack else set()
            if name in g_decls:
                self._globals.pop(name, None)
                return
            self._scopes[-1].pop(name, None)
        else:
            self._globals.pop(name, None)

    def _define_function(self, fn_node):
        defaults = self._snapshot_fn_defaults(fn_node)
        closure = tuple(self._scopes)
        self._fn_table[fn_node.name] = (fn_node, defaults, closure)
        self._set_var(fn_node.name, _FnVal(fn_node, defaults, closure))

    def _get_function(self, name):
        # Prefer lexical variable binding (handles nested shadowing & returned closures) before flat `_fn_table`.
        v = self._get_var(name)
        if isinstance(v, _FnVal):
            return (v.fn_node, v.defaults, v.closure)
        return self._fn_table.get(name)

    def analyze(self, tree):
        for stmt in tree.body:
            if isinstance(stmt, ast.FunctionDef):
                self._fn_table[stmt.name] = (stmt, {}, ())
            elif isinstance(stmt, ast.ImportFrom) and stmt.module and stmt.level == 0:
                mod_path = self.source_dir / (stmt.module.replace(".", "/") + ".py")
                if mod_path.is_file():
                    for alias in stmt.names:
                        if alias.name != "*":
                            self.imported_functions[alias.asname or alias.name] = (mod_path, alias.name)
                elif self._read_snapshots is not None:
                    self._read_snapshots.setdefault(mod_path, None)
            elif isinstance(stmt, ast.ClassDef) and any(
                (isinstance(base, ast.Attribute) and base.attr == "TestCase")
                or (isinstance(base, ast.Name) and base.id == "TestCase")
                for base in stmt.bases
            ):
                for item in stmt.body:
                    if isinstance(item, ast.FunctionDef) and item.name.startswith("test_"):
                        self.test_methods.append(item)
        self.visit_block(tree.body)
        if self._budget_exhausted_box[0]:
            self._clear_all_credits()
        return self

    visit = analyze

    def _static_truth(self, node):
        """Return static bool for constant boolean expressions, or None when indeterminate."""
        if isinstance(node, ast.Constant):
            return bool(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            sub = self._static_truth(node.operand)
            return None if sub is None else (not sub)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                all_true = True
                for v in node.values:
                    tv = self._static_truth(v)
                    if tv is False:
                        return False
                    if tv is None:
                        all_true = False
                        break
                return True if all_true else None
            if isinstance(node.op, ast.Or):
                all_false = True
                for v in node.values:
                    tv = self._static_truth(v)
                    if tv is True:
                        return True
                    if tv is None:
                        all_false = False
                        break
                return False if all_false else None
        return None

    def _make_gen(self, node):
        """Construct a FRESH `_GenVal` with EAGER outer-iterable binding (PEP 289) and lexical closure capture."""
        outer_iter = _EMPTY_VAL
        if node.generators:
            outer_expr = node.generators[0].iter
            self.visit_expr(outer_expr)
            ov = self._eval_value(outer_expr)
            if isinstance(ov, (_IterVal, _GenVal)):
                outer_iter = ov
            elif isinstance(ov, _SeqVal):
                if ov.overflowed:
                    self._mark_budget_exhausted()
                else:
                    outer_iter = _IterVal([ov], kind="iter")
        gv = _GenVal(node, self, bound_outer_iter=outer_iter, captured_scopes=self._scopes)
        self._expr_results[id(node)] = gv
        return gv

    def _scan_ast_mutations(self, ast_tuple):
        """Pure cached AST summary of potential mutations, helper calls, and intra-body alias edges for `ast_tuple`."""
        cached = self._mut_scan_cache.get(ast_tuple)
        if cached is not None:
            return cached
        mut_methods = {"insert", "pop", "clear", "reverse", "sort", "remove", "append", "extend"}
        alias_edges = {}
        loaded_names = set()
        mut_call_receivers = []
        impure_calls = []
        next_arg_exprs = []
        named_targets = []
        sub_write_exprs = []
        aug_names = []
        store_names = []
        del_names = []

        def _collect_load_names(expr):
            return {
                n.id for n in ast.walk(expr)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }

        for root in ast_tuple:
            for sub in ast.walk(root):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                    loaded_names.add(sub.id)
                elif isinstance(sub, ast.Subscript) and isinstance(sub.ctx, (ast.Store, ast.Del)):
                    sub_write_exprs.append(sub.value)
                elif isinstance(sub, ast.Call):
                    if isinstance(sub.func, ast.Attribute) and sub.func.attr in mut_methods:
                        if (
                            isinstance(sub.func.value, ast.Name)
                            and sub.func.value.id == "list"
                            and sub.args
                        ):
                            recv_expr = sub.args[0]
                            mut_args = sub.args[1:]
                        else:
                            recv_expr = sub.func.value
                            mut_args = sub.args
                        mut_call_receivers.append(recv_expr)
                        if sub.func.attr in {"append", "extend", "insert"} and mut_args:
                            recv_names = _collect_load_names(recv_expr)
                            arg_names = set()
                            for ma in mut_args:
                                arg_names.update(_collect_load_names(ma))
                            for rn in recv_names:
                                if arg_names:
                                    alias_edges.setdefault(rn, set()).update(arg_names)
                    if isinstance(sub.func, ast.Name) and sub.func.id == "next" and sub.args:
                        next_arg_exprs.append(sub.args[0])
                    is_pure_call = (
                        (isinstance(sub.func, ast.Name) and sub.func.id in _PURE_READONLY_CALLS)
                        or (isinstance(sub.func, ast.Attribute) and sub.func.attr in _PURE_READONLY_METHODS)
                    )
                    if not is_pure_call:
                        impure_calls.append(sub)
                elif isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                    alias_edges.setdefault(sub.target.id, set()).update(_collect_load_names(sub.value))
                    named_targets.append(sub.target.id)
                elif isinstance(sub, (ast.For, ast.AsyncFor)):
                    rhs_names = _collect_load_names(sub.iter)
                    for tnode in ast.walk(sub.target):
                        if isinstance(tnode, ast.Subscript):
                            sub_write_exprs.append(tnode.value)
                            for cn in _collect_load_names(tnode.value):
                                if rhs_names:
                                    alias_edges.setdefault(cn, set()).update(rhs_names)
                        elif isinstance(tnode, ast.Name) and isinstance(tnode.ctx, ast.Store):
                            if rhs_names:
                                alias_edges.setdefault(tnode.id, set()).update(rhs_names)
                            store_names.append(tnode.id)
                elif isinstance(sub, ast.comprehension):
                    rhs_names = _collect_load_names(sub.iter)
                    for tnode in ast.walk(sub.target):
                        if isinstance(tnode, ast.Subscript):
                            sub_write_exprs.append(tnode.value)
                            for cn in _collect_load_names(tnode.value):
                                if rhs_names:
                                    alias_edges.setdefault(cn, set()).update(rhs_names)
                        elif isinstance(tnode, ast.Name) and isinstance(tnode.ctx, ast.Store):
                            if rhs_names:
                                alias_edges.setdefault(tnode.id, set()).update(rhs_names)
                elif isinstance(sub, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    if isinstance(sub, ast.Assign):
                        rhs_names = _collect_load_names(sub.value)
                        targets = sub.targets
                    elif isinstance(sub, ast.AnnAssign):
                        rhs_names = _collect_load_names(sub.value) if sub.value is not None else ()
                        targets = [sub.target]
                    else:
                        rhs_names = _collect_load_names(sub.value)
                        targets = [sub.target]
                    for tgt in targets:
                        for tnode in ast.walk(tgt):
                            if isinstance(tnode, ast.Subscript):
                                sub_write_exprs.append(tnode.value)
                                for cn in _collect_load_names(tnode.value):
                                    if rhs_names:
                                        alias_edges.setdefault(cn, set()).update(rhs_names)
                            elif isinstance(tnode, ast.Name) and isinstance(tnode.ctx, ast.Store):
                                if rhs_names:
                                    alias_edges.setdefault(tnode.id, set()).update(rhs_names)
                                if isinstance(sub, ast.AugAssign):
                                    aug_names.append(tnode.id)
                                else:
                                    store_names.append(tnode.id)
                elif isinstance(sub, ast.Delete):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            del_names.append(tgt.id)
                        elif isinstance(tgt, ast.Subscript):
                            sub_write_exprs.append(tgt.value)

        res = (
            alias_edges,
            loaded_names,
            mut_call_receivers,
            impure_calls,
            next_arg_exprs,
            named_targets,
            sub_write_exprs,
            aug_names,
            store_names,
            del_names,
        )
        self._mut_scan_cache[ast_tuple] = res
        return res

    def _invalidate_ast_mutations(self, ast_nodes, *, shadowed_names=frozenset(), _visited_fns=None):
        """Conservatively invalidate sequences/vars/iterators (including helper calls, nested targets, and aliases)."""
        if _visited_fns is None:
            _visited_fns = set()
        (
            alias_edges,
            loaded_names,
            mut_call_receivers,
            impure_calls,
            next_arg_exprs,
            named_targets,
            sub_write_exprs,
            aug_names,
            store_names,
            del_names,
        ) = self._scan_ast_mutations(tuple(ast_nodes))
        has_any_mutation = False
        unresolved_mutation = False

        def _invalidate_val_deep(val, seen_ids=None):
            if seen_ids is None:
                seen_ids = set()
            if id(val) in seen_ids:
                return
            seen_ids.add(id(val))
            if isinstance(val, _SeqVal):
                self._record_loop_seq_write(val)
                for slot in list(val.slots):
                    _invalidate_val_deep(slot, seen_ids)
                val.invalidate_unknown()
            elif isinstance(val, (_IterVal, _GenVal)):
                self._record_loop_iter_write(val)
                val.invalidate_short_circuit()

        def _invalidate_name_and_aliases(name, *, clear_binding=True):
            seen = set()
            stack = [name]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                cur_val = self._get_var(cur)
                _invalidate_val_deep(cur_val)
                if clear_binding and cur not in shadowed_names:
                    self._set_var(cur, _EMPTY_VAL)
                if cur not in shadowed_names:
                    for src_name in alias_edges.get(cur, ()):
                        if src_name not in seen:
                            stack.append(src_name)

        def _invalidate_expr_and_aliases(expr, *, clear_leaf_name=True):
            nonlocal unresolved_mutation
            val = self._eval_value(expr)
            _invalidate_val_deep(val)
            if isinstance(expr, ast.Name):
                _invalidate_name_and_aliases(expr.id, clear_binding=clear_leaf_name)
                return
            # Expression-based target (e.g. `box[0].reverse()` where `box` was rebound to `[cmd]` inside loop):
            # follow every referenced Load name through `alias_edges` AND invalidate nested mutable slots!
            expr_names = {
                n.id for n in ast.walk(expr)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)
            }
            for en in expr_names:
                _invalidate_name_and_aliases(en, clear_binding=False)
            if not isinstance(val, (_SeqVal, _IterVal, _GenVal)) and not expr_names:
                unresolved_mutation = True

        for recv_expr in mut_call_receivers:
            has_any_mutation = True
            _invalidate_expr_and_aliases(recv_expr, clear_leaf_name=True)

        for call in impure_calls:
            has_any_mutation = True
            for arg in call.args:
                arg_expr = arg.value if isinstance(arg, ast.Starred) else arg
                _invalidate_expr_and_aliases(arg_expr, clear_leaf_name=False)
            for kw in call.keywords:
                _invalidate_expr_and_aliases(kw.value, clear_leaf_name=False)
            # Resolve local, lexical-closure, aliased, returned, or imported helpers and invalidate
            # captured mutable defaults + mutations in the helper's OWN lexical scope (not the caller's shadowed scope).
            fn_entry = None
            target_owner = self
            fn_key = None
            if isinstance(call.func, ast.Name):
                local_ent = self._get_function(call.func.id)
                if local_ent is not None:
                    fn_entry = local_ent
                    fn_key = ("local", id(local_ent[0]), tuple(id(s) for s in local_ent[2]))
                elif call.func.id in self.imported_functions:
                    mod_path, fn_name = self.imported_functions[call.func.id]
                    sub_mod = self._get_imported_module(mod_path)
                    imp_ent = sub_mod._get_function(fn_name)
                    if imp_ent is not None:
                        fn_entry = imp_ent
                        target_owner = sub_mod
                        fn_key = ("import", mod_path, fn_name, tuple(id(s) for s in imp_ent[2]))
            else:
                eval_fn = self._eval_value(call.func)
                if isinstance(eval_fn, _FnVal):
                    fn_entry = (eval_fn.fn_node, eval_fn.defaults, eval_fn.closure)
                    fn_key = ("local", id(eval_fn.fn_node), tuple(id(s) for s in eval_fn.closure))
            if fn_entry is not None and fn_key not in _visited_fns:
                _visited_fns.add(fn_key)
                fn_def, fn_defaults, fn_closure = fn_entry
                for dv in fn_defaults.values():
                    _invalidate_val_deep(dv)
                fn_local_names = _collect_function_local_names(fn_def)
                if fn_def.body and _ast_may_mutate(fn_def.body):
                    saved_scopes = target_owner._scopes
                    local_frame = {p: _EMPTY_VAL for p in fn_local_names}
                    target_owner._scopes = [*fn_closure, local_frame]
                    try:
                        # Push a fresh lexical local frame binding EVERY function-local name (params +
                        # local assignments minus global/nonlocal) to `_EMPTY_VAL` so local bindings
                        # shadow outer/global variables cleanly (e.g. `def helper(): x = []; x.reverse()`
                        # never touches outer `x = cmd`) while free variables resolve through `fn_closure`!
                        target_owner._invalidate_ast_mutations(
                            fn_def.body,
                            shadowed_names=frozenset(fn_local_names),
                            _visited_fns=_visited_fns,
                        )
                    finally:
                        target_owner._scopes = saved_scopes

        for next_expr in next_arg_exprs:
            has_any_mutation = True
            _invalidate_expr_and_aliases(next_expr, clear_leaf_name=True)

        for tname in named_targets:
            if tname not in shadowed_names:
                self._set_var(tname, _EMPTY_VAL)

        for sub_expr in sub_write_exprs:
            has_any_mutation = True
            _invalidate_expr_and_aliases(sub_expr, clear_leaf_name=True)

        for aname in aug_names:
            has_any_mutation = True
            _invalidate_name_and_aliases(aname, clear_binding=True)

        for sname in store_names:
            if sname not in shadowed_names:
                self._set_var(sname, _EMPTY_VAL)

        for dname in del_names:
            if dname not in shadowed_names:
                self._set_var(dname, _EMPTY_VAL)

        if has_any_mutation and unresolved_mutation:
            for lname in loaded_names:
                if lname in shadowed_names:
                    continue
                _invalidate_val_deep(self._get_var(lname))

    def _eval_zip(self, arg_vals):
        """Construct a lazy, single-use `_IterVal` over live sequence/iterator/generator sources."""
        if not arg_vals or any(not isinstance(v, (_SeqVal, _IterVal, _GenVal)) for v in arg_vals):
            return _EMPTY_VAL
        return _IterVal(arg_vals, kind="zip")

    def _eval_comprehension(self, generators, elt_nodes, *, short_circuit=False, collect=False, bound_outer_iter=None):
        """Unified multi-clause comprehension/generator driver with budget rollback and sound filter semantics."""
        out_slots = []
        exact = collect
        steps_used = [0]
        unconverged = [False]
        frame = self._push_rollback_frame()

        def _drive(idx, filter_unknown=False):
            nonlocal exact
            if unconverged[0]:
                return
            if idx >= len(generators):
                if filter_unknown:
                    # Unknown filter truth: never credit fixture execution, but conservatively invalidate any mutations!
                    exact = False
                    snap = self._snapshot_credits()
                    self._invalidate_ast_mutations(elt_nodes)
                    self._restore_credits(snap)
                    return
                for enode in elt_nodes:
                    self.visit_expr(enode)
                if collect and elt_nodes:
                    if len(out_slots) >= _MAX_SEQ_SLOTS:
                        exact = False
                    else:
                        out_slots.append(self._eval_value(elt_nodes[0]))
                return
            comp = generators[idx]
            if idx == 0 and bound_outer_iter is not None:
                iv = bound_outer_iter
            else:
                self.visit_expr(comp.iter)
                iv = self._eval_value(comp.iter)
            if isinstance(iv, (_IterVal, _GenVal)):
                if iv.is_unknown_position():
                    snap = self._snapshot_credits()
                    self._invalidate_ast_mutations(elt_nodes)
                    self._restore_credits(snap)
                    exact = False
                    return
                self._record_loop_iter_write(iv)
                live_it = iv
            elif isinstance(iv, _SeqVal):
                if iv.overflowed:
                    self._mark_budget_exhausted()
                    unconverged[0] = True
                    exact = False
                    return
                if iv.exact_len is None or iv.exact_len != len(iv.slots):
                    snap = self._snapshot_credits()
                    self._invalidate_ast_mutations(elt_nodes)
                    self._restore_credits(snap)
                    exact = False
                    return
                live_it = _IterVal([iv], kind="iter")
            else:
                snap = self._snapshot_credits()
                self._invalidate_ast_mutations(elt_nodes)
                self._restore_credits(snap)
                exact = False
                return
            ordered = live_it.is_ordered()
            was_partial = live_it.is_partially_consumed()
            req_unordered = None if ordered else live_it.required_unordered_full_len()
            local_steps = 0
            while True:
                if frame["overflow"] or self._budget_exhausted_box[0]:
                    unconverged[0] = True
                    exact = False
                    return
                elem = live_it.step()
                if elem is None:
                    if live_it.is_unknown_position():
                        exact = False
                    break
                if steps_used[0] >= _MAX_LOOP_STEPS or not self._consume_step_budget():
                    self._mark_budget_exhausted()
                    live_it.mark_unknown_position()
                    unconverged[0] = True
                    exact = False
                    return
                steps_used[0] += 1
                local_steps += 1
                self._scopes.append({})
                try:
                    self._assign_target(comp.target, elem if ordered else _EMPTY_VAL)
                    keep = True
                    cond_unknown = filter_unknown
                    for cond in comp.ifs:
                        if cond_unknown:
                            self._invalidate_ast_mutations([cond])
                        else:
                            self.visit_expr(cond)
                        ct = self._static_truth(cond)
                        if ct is False:
                            keep = False
                            break
                        if ct is None:
                            cond_unknown = True
                            exact = False
                    if keep:
                        _drive(idx + 1, filter_unknown=cond_unknown)
                finally:
                    self._scopes.pop()
            if not ordered and (was_partial or req_unordered is None or local_steps < req_unordered):
                exact = False

        try:
            if generators:
                _drive(0, filter_unknown=False)
        finally:
            if unconverged[0] or frame["overflow"] or self._budget_exhausted_box[0]:
                self._mark_budget_exhausted()
                self._pop_rollback_frame(frame, rollback=True)
                exact = False
            else:
                self._pop_rollback_frame(frame, rollback=False)
        if not collect:
            return _EMPTY_VAL
        if not exact:
            return _SeqVal([], ordered=False, exact_len=None)
        return _SeqVal(out_slots, ordered=True, exact_len=len(out_slots))

    def _consume_iterable(self, val, *, short_circuit=False):
        """Single unified iterator/generator consumption transition for builtins, unpacking, `+=`, and `extend()`."""
        if isinstance(val, (_IterVal, _GenVal)):
            self._record_loop_iter_write(val)
            if short_circuit:
                val.invalidate_short_circuit()
                return _EMPTY_VAL
            res = val.consume_all(step_budget_cb=self._consume_step_budget, on_exhaust=self._mark_budget_exhausted)
            if self._budget_exhausted_box[0]:
                return _EMPTY_VAL
            return res
        if isinstance(val, _SeqVal):
            if val.overflowed:
                self._mark_budget_exhausted()
                return _EMPTY_VAL
            return _SeqVal(list(val.slots), ordered=val.ordered, exact_len=val.exact_len)
        return _EMPTY_VAL

    def _eval_sequence_literal(self, node, *, visit_children=False):
        """Single unified left-to-right sequence literal evaluator (`list`/`tuple`/`set`, with `*starred`)."""
        slots = []
        exact = True
        overflowed = False
        is_set = isinstance(node, ast.Set)
        for elt in node.elts:
            if isinstance(elt, ast.Starred):
                if visit_children:
                    self.visit_expr(elt.value)
                sub = self._consume_iterable(self._eval_value(elt.value))
                if isinstance(sub, _SeqVal) and sub.overflowed:
                    self._mark_budget_exhausted()
                    overflowed = True
                    exact = False
                    slots.clear()
                    continue
                if isinstance(sub, _SeqVal) and sub.exact_len == 0:
                    continue
                if isinstance(sub, _SeqVal) and (is_set or sub.ordered) and sub.exact_len == len(sub.slots):
                    if len(slots) + len(sub.slots) > _MAX_SEQ_SLOTS:
                        self._mark_budget_exhausted()
                        overflowed = True
                        exact = False
                        slots.clear()
                    else:
                        slots.extend(sub.slots)
                else:
                    exact = False
                    slots.append(_EMPTY_VAL)
            else:
                if visit_children:
                    self.visit_expr(elt)
                if len(slots) < _MAX_SEQ_SLOTS:
                    slots.append(self._eval_value(elt))
                else:
                    self._mark_budget_exhausted()
                    overflowed = True
                    exact = False
        res = _SeqVal(
            slots if exact else [],
            ordered=(False if is_set else exact),
            exact_len=len(slots) if exact else None,
        )
        if overflowed:
            res.overflowed = True
        return res

    def _eval_value(self, node):
        """Evaluate an AST expression into a cohesive abstract value (reusing eager consumption results)."""
        if node is None:
            return _EMPTY_VAL
        if id(node) in self._expr_results:
            return self._expr_results[id(node)]
        if isinstance(node, ast.IfExp):
            truth = self._static_truth(node.test)
            if truth is True:
                return self._eval_value(node.body)
            if truth is False:
                return self._eval_value(node.orelse)
            return _EMPTY_VAL
        if isinstance(node, ast.GeneratorExp):
            return self._make_gen(node)
        if isinstance(node, (ast.ListComp, ast.DictComp, ast.SetComp,
                             ast.BoolOp, ast.Lambda, ast.Await)):
            return _EMPTY_VAL
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return _ScalarVal(literal=node.value)
        if isinstance(node, ast.Name):
            return self._get_var(node.id) or _EMPTY_VAL
        if isinstance(node, ast.Subscript):
            base_val = self._eval_value(node.value)
            if isinstance(node.slice, ast.Slice):
                if isinstance(base_val, _SeqVal) and base_val.ordered and base_val.exact_len == len(base_val.slots):
                    py_slice = base_val._eval_slice(node.slice)
                    if py_slice is not None:
                        return _SeqVal(base_val.slots[py_slice], ordered=True)
                return _EMPTY_VAL
            return base_val.index_value(_const_int(node.slice))
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return self._eval_sequence_literal(node, visit_children=False)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                callee = node.func.id
                if node.args and callee in FIXTURE_CALLS:
                    first = node.args[0]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        if callee == "variants":
                            if (len(node.args) >= 2 and isinstance(node.args[1], (ast.Tuple, ast.List))
                                    and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.args[1].elts)):
                                return _SeqVal([_ScalarVal((f"{first.value}-{e.value}",)) for e in node.args[1].elts])
                            return _EMPTY_VAL
                        return _ScalarVal((first.value,))
                if id(node) in self._call_returns:
                    return self._call_returns[id(node)]
                if callee in {"str", "Path"} and node.args:
                    return self._eval_value(node.args[0])
                if callee == "iter" and len(node.args) == 1:
                    sub = self._eval_value(node.args[0])
                    if isinstance(sub, (_IterVal, _GenVal)):
                        return sub
                    if isinstance(sub, _SeqVal):
                        return _IterVal([sub], kind="iter")
                    return _EMPTY_VAL
                if callee in {"tuple", "list"} and len(node.args) == 1:
                    return self._consume_iterable(self._eval_value(node.args[0]))
                if callee == "sorted" and node.args:
                    mat = self._consume_iterable(self._eval_value(node.args[0]))
                    if isinstance(mat, _SeqVal):
                        return _SeqVal(list(mat.slots), ordered=False, exact_len=mat.exact_len)
                    return _EMPTY_VAL
                if callee == "enumerate" and node.args:
                    sub = self._eval_value(node.args[0])
                    if isinstance(sub, (_SeqVal, _IterVal, _GenVal)):
                        return _IterVal([sub], kind="enumerate")
                    return _EMPTY_VAL
                if callee == "zip" and node.args:
                    return self._eval_zip([self._eval_value(a) for a in node.args])
                return _EMPTY_VAL
            if isinstance(node.func, ast.Attribute):
                if node.func.attr in {"resolve", "as_posix"} and not node.args:
                    return self._eval_value(node.func.value)
                if (node.func.attr == "get" and len(node.args) >= 2
                        and ast.unparse(node.func.value) == "os.environ"):
                    return self._eval_value(node.args[1])
            return _EMPTY_VAL
        if isinstance(node, ast.Attribute):
            return self._eval_value(node.value)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
            left_v = self._eval_value(node.left)
            right_v = self._eval_value(node.right)
            factor = _const_int(node.right) if isinstance(left_v, _SeqVal) else _const_int(node.left)
            seq_v = left_v if isinstance(left_v, _SeqVal) else (right_v if isinstance(right_v, _SeqVal) else None)
            if seq_v is not None and factor is not None:
                if factor <= 0:
                    return _SeqVal([], ordered=seq_v.ordered, exact_len=0)
                if seq_v.exact_len == len(seq_v.slots):
                    if len(seq_v.slots) * factor > _MAX_SEQ_SLOTS:
                        ov = _SeqVal([], ordered=False, exact_len=None)
                        ov.overflowed = True
                        return ov
                    return _SeqVal(seq_v.slots * factor, ordered=seq_v.ordered, exact_len=len(seq_v.slots) * factor)
            return _EMPTY_VAL
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            left_fx = self._eval_value(node.left).all_fixtures()
            lib = ""
            if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
                lib = node.right.value
                if lib.endswith(".so"):
                    left_fx.add(lib)
            return _ScalarVal(left_fx, lib=lib)
        return _EMPTY_VAL

    def _assign_target(self, target, val, raw_rhs=None):
        """Assign `val` to a Name, Subscript (including nested/call-return), or Tuple/List target."""
        if isinstance(target, ast.Name):
            self._set_var(target.id, val)
            return
        if isinstance(target, ast.Subscript):
            if (raw_rhs is not None
                    and isinstance(target.slice, ast.Constant)
                    and target.slice.value == "LD_PRELOAD"):
                for ref in ast.walk(raw_rhs):
                    if isinstance(ref, ast.Name):
                        rv = self._get_var(ref.id)
                        if isinstance(rv, _ScalarVal) and rv.lib:
                            self.preloaded_libraries.add(rv.lib)
                            self.executed_calls += 1
                return
            self.visit_expr(target.value)
            container = self._eval_value(target.value)
            if isinstance(container, _SeqVal):
                self._record_loop_seq_write(container)
                container.set_item(target.slice, val)
            elif isinstance(target.value, ast.Name):
                self._del_var(target.value.id)
            return
        if isinstance(target, (ast.Tuple, ast.List)) and target.elts:
            if isinstance(val, (_IterVal, _GenVal)):
                # Unpacking assignment consumes the iterator/generator (exhausting on starred or stepping exact count).
                val = self._consume_iterable(val)
            star_indices = [i for i, e in enumerate(target.elts) if isinstance(e, ast.Starred)]
            if star_indices:
                star_idx = star_indices[0]
                prefix_elts = target.elts[:star_idx]
                suffix_elts = target.elts[star_idx + 1 :]
                star_tgt = target.elts[star_idx].value
                if isinstance(val, _SeqVal) and val.ordered and val.exact_len == len(val.slots) and len(val.slots) >= len(prefix_elts) + len(suffix_elts):
                    n_suf = len(suffix_elts)
                    mid_end = len(val.slots) - n_suf
                    for elt, slot in zip(prefix_elts, val.slots[: len(prefix_elts)]):
                        self._assign_target(elt, slot)
                    self._assign_target(star_tgt, _SeqVal(val.slots[len(prefix_elts) : mid_end], ordered=True))
                    for elt, slot in zip(suffix_elts, val.slots[mid_end:]):
                        self._assign_target(elt, slot)
                else:
                    for elt in prefix_elts:
                        self._assign_target(elt, _EMPTY_VAL)
                    self._assign_target(star_tgt, _EMPTY_VAL)
                    for elt in suffix_elts:
                        self._assign_target(elt, _EMPTY_VAL)
                return
            if isinstance(val, _SeqVal) and val.ordered and val.exact_len == len(target.elts):
                for elt, slot in zip(target.elts, val.slots):
                    self._assign_target(elt, slot)
            else:
                fx = val.all_fixtures() if isinstance(val, _ScalarVal) else set()
                for idx, elt in enumerate(target.elts):
                    self._assign_target(elt, _ScalarVal(fx) if idx == 0 and fx else _EMPTY_VAL)

    def _snapshot_fn_defaults(self, fn_node):
        pos_params = [a.arg for a in fn_node.args.posonlyargs] + [a.arg for a in fn_node.args.args]
        snaps = {}
        if fn_node.args.defaults:
            offset = len(pos_params) - len(fn_node.args.defaults)
            for param, default_node in zip(pos_params[offset:], fn_node.args.defaults):
                snaps[param] = self._eval_value(default_node)
        for arg_node, default_node in zip(fn_node.args.kwonlyargs, fn_node.args.kw_defaults):
            if default_node is not None:
                snaps[arg_node.arg] = self._eval_value(default_node)
        return snaps

    def _bind_call_params(self, fn_node, call_node=None, extra_args=None, fn_defaults=None):
        posonly = [a.arg for a in fn_node.args.posonlyargs]
        regular = [a.arg for a in fn_node.args.args]
        pos_params = posonly + regular
        kwonly = [a.arg for a in fn_node.args.kwonlyargs]
        all_params = set(pos_params) | set(kwonly)
        if fn_node.args.vararg is not None:
            all_params.add(fn_node.args.vararg.arg)
        if fn_node.args.kwarg is not None:
            all_params.add(fn_node.args.kwarg.arg)

        frame = {p: _EMPTY_VAL for p in all_params}
        explicitly_bound = set()
        args = list(extra_args) if extra_args is not None else (list(call_node.args) if call_node is not None else [])
        starred_at = None
        for idx, arg in enumerate(args):
            if isinstance(arg, ast.Starred):
                starred_at = idx
                break
            if idx < len(pos_params):
                frame[pos_params[idx]] = self._eval_value(arg)
                explicitly_bound.add(pos_params[idx])

        has_kwargs_unpack = False
        if extra_args is None and call_node is not None:
            keyword_targets = set(regular) | set(kwonly)
            for kw in call_node.keywords:
                if kw.arg is None:
                    has_kwargs_unpack = True
                elif kw.arg in keyword_targets:
                    frame[kw.arg] = self._eval_value(kw.value)
                    explicitly_bound.add(kw.arg)

        defaults_map = fn_defaults if fn_defaults is not None else {}
        opaque_pos = set(pos_params[starred_at:]) if starred_at is not None else set()
        opaque_kw = (set(regular) | set(kwonly)) if has_kwargs_unpack else set()
        for param, snap in defaults_map.items():
            if param not in explicitly_bound and param not in opaque_pos and param not in opaque_kw:
                frame[param] = snap
        return frame

    def _body_unconditionally_exits_loop(self, stmts):
        """Return True if a loop body unconditionally breaks, returns, raises, or exits on iteration 0."""
        for stmt in stmts:
            if isinstance(stmt, (ast.Break, ast.Return, ast.Raise)) or is_exit_stmt(stmt):
                return True
            if isinstance(stmt, ast.With):
                if self._body_unconditionally_exits_loop(stmt.body):
                    return True
            elif isinstance(stmt, ast.Try):
                if self._body_unconditionally_exits_loop(stmt.body) or self._body_unconditionally_exits_loop(stmt.finalbody):
                    return True
            elif isinstance(stmt, ast.If) and stmt.body and stmt.orelse:
                if (self._body_unconditionally_exits_loop(stmt.body)
                        and self._body_unconditionally_exits_loop(stmt.orelse)):
                    return True
        return False

    def _analyze_try(self, stmt):
        """Analyze `try / except / else / finally` separating normal completion from exceptional transfer."""
        body_stop, body_abort = None, False
        body_may_raise = False
        explicit_exc = None
        for idx_s, s_item in enumerate(stmt.body):
            if stmt.handlers and body_may_raise:
                snap = self._snapshot_credits()
                self._invalidate_ast_mutations(stmt.body[idx_s:])
                self._restore_credits(snap)
                break
            def_raises, exc_name = _stmt_definitely_raises(s_item)
            s_may_raise = def_raises or _stmt_body_may_raise([s_item])
            s_stop, s_abort = self.visit_stmt(s_item)
            if def_raises:
                body_stop, body_abort = "abort", True
                body_may_raise = True
                explicit_exc = exc_name
                if idx_s + 1 < len(stmt.body):
                    snap = self._snapshot_credits()
                    self._invalidate_ast_mutations(stmt.body[idx_s + 1 :])
                    self._restore_credits(snap)
                break
            if s_stop is not None or s_abort:
                body_stop, body_abort = s_stop, s_abort
                if s_abort:
                    body_may_raise = True
                break
            if s_may_raise:
                body_may_raise = True

        if stmt.handlers:
            snap = self._snapshot_credits()
            for handler in stmt.handlers:
                if handler.name:
                    self._set_var(handler.name, _EMPTY_VAL)
                if handler.body:
                    self._invalidate_ast_mutations(handler.body)
            self._restore_credits(snap)

        else_stop, else_abort = (None, False)
        if body_stop is None and not body_abort and stmt.orelse:
            if body_may_raise:
                snap = self._snapshot_credits()
                self._invalidate_ast_mutations(stmt.orelse)
                self._restore_credits(snap)
            else:
                else_stop, else_abort = self.visit_block(stmt.orelse)

        fin_stop, fin_abort = self.visit_block(stmt.finalbody)
        # Normal continuation after `try` is only possible if:
        # 1. `try` did not deterministically raise (`body_abort == False`), OR
        # 2. At least one handler can catch `explicit_exc` AND does NOT unconditionally terminate!
        matching_handlers = [h for h in stmt.handlers if _handler_may_catch(h, explicit_exc)]
        can_recover = bool(matching_handlers) and any(
            not _block_always_terminates(h.body) for h in matching_handlers
        )
        effective_body_stop = None if (can_recover and body_stop == "abort") else body_stop
        effective_body_abort = False if (can_recover and body_stop == "abort") else body_abort
        stop = fin_stop if fin_stop is not None else (else_stop if else_stop is not None else effective_body_stop)
        aborted = fin_abort or (fin_stop is None and (else_abort or effective_body_abort))
        return stop, aborted

    def visit_block(self, stmts):
        """Return (stop_kind, aborted) where stop_kind is None | 'break' | 'continue' | 'return' | 'abort'."""
        for stmt in stmts:
            if self._budget_exhausted_box[0]:
                self._clear_all_credits()
                return "abort", True
            if isinstance(stmt, ast.FunctionDef):
                self._define_function(stmt)
                continue
            if isinstance(stmt, (ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stop_kind, aborted = self.visit_stmt(stmt)
            if self._budget_exhausted_box[0]:
                self._clear_all_credits()
                return "abort", True
            if stop_kind is not None:
                return stop_kind, aborted
        return None, False

    def visit_stmt(self, stmt):
        if self._budget_exhausted_box[0]:
            self._clear_all_credits()
            return "abort", True
        if isinstance(stmt, ast.Global):
            if self._global_decls_stack:
                self._global_decls_stack[-1].update(stmt.names)
            return None, False
        if isinstance(stmt, ast.Nonlocal):
            if self._nonlocal_decls_stack:
                self._nonlocal_decls_stack[-1].update(stmt.names)
            return None, False
        if isinstance(stmt, ast.Return):
            if stmt.value is not None:
                self._call_aborted = False
                self.visit_expr(stmt.value)
                self._current_return_val = self._eval_value(stmt.value)
                return ("abort" if self._call_aborted else "return"), self._call_aborted
            self._current_return_val = _EMPTY_VAL
            return "return", False
        if isinstance(stmt, ast.Raise):
            if stmt.exc is not None:
                self.visit_expr(stmt.exc)
            return "abort", True
        if isinstance(stmt, ast.Break):
            return "break", False
        if isinstance(stmt, ast.Continue):
            return "continue", False
        if is_exit_stmt(stmt):
            self.visit_expr(stmt.value)
            return "abort", True
        if isinstance(stmt, ast.Delete):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    self._del_var(target.id)
                elif isinstance(target, ast.Subscript):
                    self.visit_expr(target.value)
                    container = self._eval_value(target.value)
                    if isinstance(container, _SeqVal):
                        self._record_loop_seq_write(container)
                        container.del_item(target.slice)
                    elif isinstance(target.value, ast.Name):
                        self._del_var(target.value.id)
            return None, False
        if isinstance(stmt, ast.If):
            if is_main_guard(stmt.test):
                if self.allow_main_guard:
                    return self.visit_block(stmt.body)
                return None, False
            self.visit_expr(stmt.test)
            truth = self._static_truth(stmt.test)
            if truth is True:
                return self.visit_block(stmt.body)
            if truth is False:
                return self.visit_block(stmt.orelse)
            if self.allow_cli_branches:
                b_stop, b_abort = self.visit_block(stmt.body)
                e_stop, e_abort = self.visit_block(stmt.orelse)
                if b_stop is not None and e_stop is not None:
                    return (b_stop if b_stop == e_stop else "abort"), (b_abort and e_abort)
            return None, False
        if isinstance(stmt, ast.For):
            self.visit_expr(stmt.iter)
            iter_nodes = [stmt.iter]
            if isinstance(stmt.iter, ast.IfExp):
                truth = self._static_truth(stmt.iter.test)
                if truth is True:
                    iter_nodes = [stmt.iter.body]
                elif truth is False:
                    iter_nodes = [stmt.iter.orelse]
                elif self.allow_cli_branches:
                    iter_nodes = [stmt.iter.body, stmt.iter.orelse]
            for in_node in iter_nodes:
                if self._budget_exhausted_box[0]:
                    self._clear_all_credits()
                    return "abort", True
                iter_val = self._eval_value(in_node)
                if isinstance(iter_val, _SeqVal):
                    if iter_val.overflowed:
                        self._mark_budget_exhausted()
                        return "abort", True
                    if iter_val.exact_len == 0:
                        if stmt.orelse:
                            else_stop, else_abort = self.visit_block(stmt.orelse)
                            if else_stop is not None or else_abort:
                                return else_stop, else_abort
                        continue
                    if not iter_val.is_nonempty() or iter_val.exact_len != len(iter_val.slots):
                        # Unknown-length sequence: never award loop credit, but conservatively invalidate body + orelse!
                        snap = self._snapshot_credits()
                        self._invalidate_ast_mutations(list(stmt.body) + list(stmt.orelse))
                        self._restore_credits(snap)
                        continue
                    live_it = _IterVal([iter_val], kind="iter")
                elif isinstance(iter_val, (_IterVal, _GenVal)):
                    if iter_val.is_unknown_position():
                        snap = self._snapshot_credits()
                        iter_val.invalidate_short_circuit()
                        self._invalidate_ast_mutations(list(stmt.body) + list(stmt.orelse))
                        self._restore_credits(snap)
                        continue
                    self._record_loop_iter_write(iter_val)
                    live_it = iter_val
                else:
                    # Unmodeled iterable (e.g. `range(1)`): never award loop credit, but conservatively invalidate body + orelse!
                    snap = self._snapshot_credits()
                    self._invalidate_ast_mutations(list(stmt.body) + list(stmt.orelse))
                    self._restore_credits(snap)
                    continue
                is_ordered = live_it.is_ordered()
                was_partial = live_it.is_partially_consumed()
                expected_len = live_it.expected_full_len()
                req_unordered = None if is_ordered else live_it.required_unordered_full_len()
                seq_sources = live_it.collect_seq_sources()
                init_seq_lens = [len(s.slots) for s in seq_sources]
                frame = self._push_rollback_frame()
                completed_iters = 0
                early_exit = False
                unconverged = False
                pending_return = None
                try:
                    while True:
                        if frame["overflow"] or self._budget_exhausted_box[0] or any(s.overflowed for s in seq_sources) or any(s.overflowed for s in frame["seqs"].values()):
                            unconverged = True
                            break
                        elem = live_it.step()
                        if elem is None:
                            if frame["overflow"] or self._budget_exhausted_box[0] or any(s.overflowed for s in seq_sources) or any(s.overflowed for s in frame["seqs"].values()):
                                unconverged = True
                            break
                        if completed_iters >= _MAX_LOOP_STEPS or not self._consume_step_budget():
                            unconverged = True
                            break
                        self._assign_target(stmt.target, elem)
                        stop_kind, aborted = self.visit_block(stmt.body)
                        completed_iters += 1
                        if frame["overflow"] or self._budget_exhausted_box[0] or any(s.overflowed for s in seq_sources) or any(s.overflowed for s in frame["seqs"].values()):
                            unconverged = True
                            break
                        if stop_kind == "break":
                            early_exit = True
                            live_it.mark_partially_consumed()
                            break
                        if stop_kind in {"return", "abort"}:
                            early_exit = True
                            live_it.mark_partially_consumed()
                            pending_return = (stop_kind, aborted)
                            break
                finally:
                    if unconverged:
                        self._mark_budget_exhausted()
                        live_it.mark_unknown_position()
                        for seq_src, init_len in zip(seq_sources, init_seq_lens):
                            if len(seq_src.slots) != init_len:
                                seq_src.invalidate_unknown()
                        self._pop_rollback_frame(frame, rollback=True)
                        self._assign_target(stmt.target, _EMPTY_VAL)
                    else:
                        self._pop_rollback_frame(frame, rollback=False)
                if unconverged:
                    return "abort", True
                if not unconverged and not is_ordered and (
                    early_exit
                    or was_partial
                    or expected_len is None
                    or req_unordered is None
                    or completed_iters < expected_len
                    or completed_iters < req_unordered
                ):
                    # Unordered bag/iterator did not provably visit all elements: retract unproved credits and clear loop target.
                    self._restore_credits(frame["credits"])
                    self._assign_target(stmt.target, _EMPTY_VAL)
                if pending_return is not None:
                    return pending_return
                if not early_exit and stmt.orelse:
                    else_stop, else_abort = self.visit_block(stmt.orelse)
                    if else_stop is not None or else_abort:
                        return else_stop, else_abort
            return None, False
        if isinstance(stmt, ast.With):
            for item in stmt.items:
                self.visit_expr(item.context_expr)
            return self.visit_block(stmt.body)
        if isinstance(stmt, ast.Try):
            return self._analyze_try(stmt)
        if isinstance(stmt, ast.Assign):
            self._call_aborted = False
            self.visit_expr(stmt.value)
            rhs_val = self._eval_value(stmt.value)
            for target in stmt.targets:
                self._assign_target(target, rhs_val, raw_rhs=stmt.value)
            return ("abort" if self._call_aborted else None), self._call_aborted
        if isinstance(stmt, ast.AnnAssign):
            self._call_aborted = False
            if stmt.value is not None:
                self.visit_expr(stmt.value)
                self._assign_target(stmt.target, self._eval_value(stmt.value), raw_rhs=stmt.value)
            return ("abort" if self._call_aborted else None), self._call_aborted
        if isinstance(stmt, ast.AugAssign):
            self._call_aborted = False
            self.visit_expr(stmt.value)
            if isinstance(stmt.target, ast.Subscript):
                self.visit_expr(stmt.target.value)
            cur = self._eval_value(stmt.target)
            if isinstance(cur, _SeqVal):
                self._record_loop_seq_write(cur)
                if isinstance(stmt.op, ast.Mult):
                    cur.aug_mul(_const_int(stmt.value))
                elif isinstance(stmt.op, ast.Add):
                    rhs_v = self._eval_value(stmt.value)
                    if isinstance(rhs_v, (_IterVal, _GenVal)):
                        rhs_v = self._consume_iterable(rhs_v)
                    cur.aug_add(rhs_v)
                else:
                    cur.invalidate_unknown()
            elif isinstance(stmt.target, ast.Name):
                self._del_var(stmt.target.id)
            return ("abort" if self._call_aborted else None), self._call_aborted
        if isinstance(stmt, ast.Expr):
            self._call_aborted = False
            self.visit_expr(stmt.value)
            return ("abort" if self._call_aborted else None), self._call_aborted
        if isinstance(stmt, ast.Assert):
            self._call_aborted = False
            self.visit_expr(stmt.test)
            return ("abort" if self._call_aborted else None), self._call_aborted
        return None, False

    def visit_expr(self, node):
        if node is None or isinstance(node, (ast.Constant, ast.Name, ast.Lambda, ast.Await)):
            return
        if isinstance(node, ast.IfExp):
            self.visit_expr(node.test)
            truth = self._static_truth(node.test)
            if truth is True:
                self.visit_expr(node.body)
            elif truth is False:
                self.visit_expr(node.orelse)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp)):
            elt_nodes = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            self._eval_comprehension(node.generators, elt_nodes, short_circuit=False, collect=False)
            return
        if isinstance(node, ast.GeneratorExp):
            # PEP 289: eagerly bind the outer iterable when the generator object is created!
            self._make_gen(node)
            return
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)) and any(isinstance(e, ast.Starred) for e in node.elts):
            # Strict left-to-right element evaluation via single unified helper.
            self._expr_results[id(node)] = self._eval_sequence_literal(node, visit_children=True)
            return
        if isinstance(node, ast.BoolOp):
            if not node.values:
                return
            self.visit_expr(node.values[0])
            for idx in range(1, len(node.values)):
                prev_truth = self._static_truth(node.values[idx - 1])
                if isinstance(node.op, ast.And) and prev_truth is True:
                    self.visit_expr(node.values[idx])
                elif isinstance(node.op, ast.Or) and prev_truth is False:
                    self.visit_expr(node.values[idx])
                else:
                    break
            return
        if isinstance(node, ast.Call):
            self.visit_call(node)
            return
        for child in ast.iter_child_nodes(node):
            self.visit_expr(child)

    def _exec_bound_function(self, fn, frame, closure_scopes=()):
        saved_scopes = self._scopes
        saved_g_stack = self._global_decls_stack
        saved_nl_stack = self._nonlocal_decls_stack
        saved_fn_table = dict(self._fn_table)
        saved_ret = self._current_return_val
        self._scopes = [*closure_scopes, frame]
        self._global_decls_stack = [*saved_g_stack, set()]
        self._nonlocal_decls_stack = [*saved_nl_stack, set()]
        self._current_return_val = _EMPTY_VAL
        try:
            _, aborted = self.visit_block(fn.body)
            ret_val = self._current_return_val if self._current_return_val is not None else _EMPTY_VAL
        finally:
            self._current_return_val = saved_ret
            self._scopes = saved_scopes
            self._global_decls_stack = saved_g_stack
            self._nonlocal_decls_stack = saved_nl_stack
            self._fn_table = saved_fn_table
        return ret_val, aborted

    def _invoke_guarded(self, active_key, call_node, runner):
        """Guard recursion without skipping observable side effects on repeated calls."""
        if active_key in self._active_calls or self._call_depth_box[0] >= 16:
            return
        self._active_calls.add(active_key)
        self._call_depth_box[0] += 1
        try:
            ret_val, aborted = runner()
        finally:
            self._call_depth_box[0] -= 1
            self._active_calls.discard(active_key)
        if call_node is not None:
            self._call_returns[id(call_node)] = ret_val
        if aborted:
            self._call_aborted = True

    def _get_imported_module(self, mod_path):
        sub = self._module_analyzers.get(mod_path)
        if sub is None:
            mod_text = mod_path.read_text()
            if self._read_snapshots is not None:
                self._read_snapshots[mod_path] = mod_text
            mod_tree = ast.parse(mod_text)
            sub = FixtureCalls(
                allow_main_guard=False,
                allow_cli_branches=self.allow_cli_branches,
                source_dir=mod_path.parent,
                _shared_active_calls=self._active_calls,
                _shared_depth=self._call_depth_box,
                _shared_steps=self._total_steps_box,
                _shared_budget_exhausted=self._budget_exhausted_box,
            )
            sub._read_snapshots = self._read_snapshots
            for stmt in mod_tree.body:
                if isinstance(stmt, ast.FunctionDef):
                    sub._define_function(stmt)
                elif isinstance(stmt, ast.Assign):
                    sub.visit_stmt(stmt)
            self._module_analyzers[mod_path] = sub
        return sub

    def _invoke_function(self, name, call_node=None, extra_args=None):
        local_entry = self._get_function(name)
        if local_entry is not None:
            fn, defaults, closure = local_entry
            if self._is_generator_fn(fn):
                return
            frame = self._bind_call_params(fn, call_node, extra_args, fn_defaults=defaults)
            self._invoke_guarded(
                ("local", id(fn)),
                call_node,
                lambda: self._exec_bound_function(fn, frame, closure),
            )
            return
        if name in self.imported_functions:
            mod_path, fn_name = self.imported_functions[name]
            sub = self._get_imported_module(mod_path)
            target_entry = sub._get_function(fn_name)
            if target_entry is None:
                return
            target_fn, target_defaults, target_closure = target_entry
            if self._is_generator_fn(target_fn):
                return
            frame = self._bind_call_params(target_fn, call_node, extra_args, fn_defaults=target_defaults)

            def _run_imported():
                prev_exec = sub.executed_calls
                ret_val, aborted = sub._exec_bound_function(target_fn, frame, target_closure)
                self.names.update(sub.names)
                self.resolved_names.update(sub.resolved_names)
                self.dlopen_libraries.update(sub.dlopen_libraries)
                self.spawned_binaries.update(sub.spawned_binaries)
                self.executed_calls += max(0, sub.executed_calls - prev_exec)
                return ret_val, (aborted or sub._call_aborted)

            self._invoke_guarded(("import", mod_path, fn_name), call_node, _run_imported)

    def _mutate_list_method(self, node):
        attr = node.func.attr
        if isinstance(node.func.value, ast.Name) and node.func.value.id == "list" and node.args:
            recv_expr = node.args[0]
            raw_args = node.args[1:]
        else:
            recv_expr = node.func.value
            raw_args = node.args
        receiver = self._eval_value(recv_expr)
        arg_vals = [self._eval_value(a) for a in raw_args]
        if attr == "extend" and arg_vals and isinstance(arg_vals[0], (_IterVal, _GenVal)):
            arg_vals[0] = self._consume_iterable(arg_vals[0])
        if isinstance(receiver, _SeqVal):
            self._record_loop_seq_write(receiver)
            receiver.mutate_method(attr, arg_vals, raw_args)
        elif isinstance(recv_expr, ast.Name) and attr in {"insert", "pop", "clear", "reverse", "sort", "remove"}:
            self._del_var(recv_expr.id)

    def visit_call(self, node):
        if self._budget_exhausted_box[0]:
            self._clear_all_credits()
            return
        self.visit_expr(node.func)
        for arg in node.args:
            self.visit_expr(arg)
        init_fn = None
        init_args = None
        for kw in node.keywords:
            self.visit_expr(kw.value)
            if kw.arg == "initializer" and isinstance(kw.value, ast.Name):
                init_fn = kw.value.id
            elif kw.arg == "initargs" and isinstance(kw.value, (ast.Tuple, ast.List)):
                init_args = kw.value.elts
        if init_fn is not None:
            self._invoke_function(init_fn, extra_args=init_args)
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "main" and isinstance(node.func.value, ast.Name) and node.func.value.id == "unittest":
                for method in self.test_methods:
                    if not self._is_generator_fn(method):
                        self._invoke_guarded(("unittest", id(method)), None,
                                             lambda m=method: self._exec_bound_function(m, {}))
                return
            if node.func.attr == "read_text":
                for v in ast.walk(node.func.value):
                    if isinstance(v, ast.Constant) and isinstance(v.value, str):
                        self.read_paths.add(v.value)
            if node.func.attr == "CDLL" and node.args:
                self.executed_calls += 1
                for fx in self._eval_value(node.args[0]).all_fixtures():
                    if fx.endswith(".so"):
                        self.dlopen_libraries.add(fx)
                    else:
                        self.names.add(fx)
                return
            if self.allow_cli_branches and node.func.attr in {"copy2", "copyfile"} and node.args:
                bound = self._eval_value(node.args[0]).all_fixtures()
                if bound:
                    self.names.update(bound)
                return
            if node.func.attr in {"insert", "pop", "clear", "reverse", "sort", "remove", "append", "extend"}:
                self._mutate_list_method(node)
                return
            dotted = ast.unparse(node.func)
            arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "args"), None)
            if dotted in SUBPROCESS_CALLS and arg is not None:
                self.executed_calls += 1
                if any(kw.arg is None for kw in node.keywords):
                    return
                exec_kw = next((kw.value for kw in node.keywords if kw.arg == "executable"), None)
                if exec_kw is None and dotted == "subprocess.Popen" and len(node.args) >= 3:
                    exec_kw = node.args[2]
                has_exec_override = exec_kw is not None and not (isinstance(exec_kw, ast.Constant) and exec_kw.value is None)
                if has_exec_override:
                    ev = self._eval_value(exec_kw)
                    bound = ev.all_fixtures() if isinstance(ev, _ScalarVal) else set()
                    actual_exe = exec_kw
                else:
                    bound = self._eval_value(arg).argv0_fixtures()
                    actual_exe = arg.elts[0] if isinstance(arg, (ast.List, ast.Tuple)) and arg.elts else arg
                if bound:
                    self.names.update(bound)
                args = arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
                if actual_exe is not None:
                    script = actual_exe
                    if (isinstance(actual_exe, ast.Constant) and actual_exe.value in {"python3", "bash", "sh"}
                            or ast.unparse(actual_exe) == "sys.executable"):
                        script = next((a for a in args[1:] if not isinstance(a, ast.Constant)
                                       or not str(a.value).startswith("-")), None)
                    if script is not None:
                        if isinstance(script, ast.Constant) and isinstance(script.value, str):
                            self.spawned_scripts.add(script.value)
                        elif (isinstance(script, ast.BinOp) and isinstance(script.op, ast.Div)
                              and isinstance(script.right, ast.Constant) and isinstance(script.right.value, str)):
                            self.spawned_scripts.add(script.right.value)
                    if isinstance(actual_exe, ast.Constant) and isinstance(actual_exe.value, str):
                        self.spawned_binaries.add(Path(actual_exe.value).name)
            return
        if not isinstance(node.func, ast.Name):
            return
        callee = node.func.id
        # Eagerly apply unified lazy iterator/generator consumption for `next`, short-circuit builtins, and exhausting builtins.
        if callee == "next" and node.args:
            sub = self._eval_value(node.args[0])
            if isinstance(sub, (_IterVal, _GenVal)):
                self._record_loop_iter_write(sub)
                if sub.is_unknown_position():
                    # Cursor position is statically unknown (e.g. after `any`/`all`, overflow, or rollback):
                    # NEVER assume exhausted (must not return default!) and NEVER claim a fixture.
                    self._call_returns[id(node)] = _EMPTY_VAL
                    return
                ordered = sub.is_ordered()
                sub.mark_partially_consumed()
                elem = sub.step()
                if elem is None:
                    if sub.exhausted and not sub.is_unknown_position() and len(node.args) >= 2:
                        elem = self._eval_value(node.args[1])
                    else:
                        elem = _EMPTY_VAL
                elif not ordered:
                    # Order of an unordered collection is statically unknown: never return a specific slot!
                    elem = _EMPTY_VAL
                self._call_returns[id(node)] = elem if elem is not None else _EMPTY_VAL
            return
        if callee in {"any", "all"} and node.args:
            # Short-circuiting consumers may stop before exhausting the iterator: mark cursor unknown (NEVER exhausted!).
            self._consume_iterable(self._eval_value(node.args[0]), short_circuit=True)
            self._call_returns[id(node)] = _EMPTY_VAL
            return
        if callee in {"list", "tuple", "set", "sorted", "sum", "min", "max", "dict"} and node.args:
            arg0 = node.args[0]
            sub = self._eval_value(arg0)
            if isinstance(sub, (_IterVal, _GenVal)):
                mat = self._consume_iterable(sub, short_circuit=False)
                if callee in {"set", "sorted"} and isinstance(mat, _SeqVal):
                    mat = _SeqVal(list(mat.slots), ordered=False, exact_len=mat.exact_len)
                elif callee not in {"list", "tuple"}:
                    mat = _EMPTY_VAL
                self._call_returns[id(node)] = mat
                return
        if callee in EXEC_FIXTURE_CALLS:
            self.executed_calls += 1
        if node.args and callee in FIXTURE_CALLS:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                target_bucket = self.names if callee in EXEC_FIXTURE_CALLS else self.resolved_names
                if callee == "variants":
                    val = self._eval_value(node)
                    if isinstance(val, _SeqVal):
                        target_bucket.update(val.all_fixtures())
                else:
                    target_bucket.add(first.value)
        if self._get_function(callee) is not None or callee in self.imported_functions:
            self._invoke_function(callee, node)


_PY_CALLS_CACHE = {}


def python_calls(consumer, *, allow_main_guard=True, allow_cli_branches=False):
    cache_key = (str(consumer), bool(allow_main_guard), bool(allow_cli_branches))
    cached = _PY_CALLS_CACHE.get(cache_key)
    if cached is not None:
        snapshots, result = cached
        matched = True
        for snap_path, snap_text in snapshots.items():
            try:
                if snap_text is None:
                    if snap_path.is_file():
                        matched = False
                        break
                elif snap_path.read_text() != snap_text:
                    matched = False
                    break
            except OSError:
                matched = False
                break
        if matched:
            return result
    src_text = consumer.read_text()
    snapshots = {consumer: src_text}
    tree = ast.parse(src_text)
    fc = FixtureCalls(allow_main_guard=allow_main_guard,
                      allow_cli_branches=allow_cli_branches,
                      source_dir=consumer.parent)
    fc._read_snapshots = snapshots
    result = fc.analyze(tree)
    if len(_PY_CALLS_CACHE) >= 512:
        _PY_CALLS_CACHE.clear()
    _PY_CALLS_CACHE[cache_key] = (snapshots, result)
    return result


def _eval_shell_cond_truth(cond_text):
    """Evaluate static boolean truth ('true' | 'false' | None) for shell condition expressions.

    Supports `!`, `&&`, `||`, `true`, `false`, `:`, and grouping `(...)` / `{ ...; }`.
    """
    tokens = re.findall(r"&&|\|\||[(){};!]|[^\s&|(){};!]+", cond_text.strip())
    if not tokens:
        return None
    pos = 0
    n = len(tokens)

    def _parse_atom():
        nonlocal pos
        if pos >= n:
            return None
        tok = tokens[pos]
        if tok == "!":
            pos += 1
            sub = _parse_atom()
            if sub == "true":
                return "false"
            if sub == "false":
                return "true"
            return None
        if tok in {"(", "{"}:
            close = ")" if tok == "(" else "}"
            pos += 1
            val = _parse_list(stop={close})
            if pos < n and tokens[pos] == close:
                pos += 1
            return val
        # Consume one simple command up to next operator/delimiter.
        cmd_toks = []
        while pos < n and tokens[pos] not in {"&&", "||", ";", ")", "}"}:
            cmd_toks.append(tokens[pos])
            pos += 1
        if not cmd_toks:
            return None
        if cmd_toks[0] in {"true", ":"}:
            return "true"
        if cmd_toks[0] == "false":
            return "false"
        return None

    def _parse_list(stop=frozenset()):
        nonlocal pos
        cur = _parse_atom()
        while pos < n and tokens[pos] not in stop:
            op = tokens[pos]
            if op == ";":
                pos += 1
                if pos < n and tokens[pos] not in stop:
                    cur = _parse_atom()
                continue
            if op == "&&":
                pos += 1
                rhs = _parse_atom()
                if cur == "false":
                    cur = "false"
                elif cur == "true":
                    cur = rhs
                else:
                    cur = "false" if rhs == "false" else None
                continue
            if op == "||":
                pos += 1
                rhs = _parse_atom()
                if cur == "true":
                    cur = "true"
                elif cur == "false":
                    cur = rhs
                else:
                    cur = "true" if rhs == "true" else None
                continue
            break
        return cur

    return _parse_list()


def _expand_shell_stream(stream):
    """Phase 1: normalize compound keyword prefixes (`then if ...`, `else cmd`, `{ cmd`) into atomic clauses."""
    out = []
    for op_before, raw_chunk in stream:
        op = op_before
        chunk = raw_chunk.strip()
        while chunk:
            m_kw = re.match(r"^(then|else|elif|if|do)\s+(.+)$", chunk, re.S)
            if m_kw:
                kw, rest = m_kw.group(1), m_kw.group(2).strip()
                out.append((op, kw))
                op = ""
                chunk = rest
                continue
            out.append((op, chunk))
            break
    return out


class _ShellResult:
    """Separate shell command exit status (`'true'|'false'|None`) from control transfer (`None|'return'|'exit'|'break'|'continue'`)."""
    __slots__ = ("status", "flow", "flow_levels")

    def __init__(self, status=None, flow=None, flow_levels=1):
        self.status = status
        self.flow = flow
        self.flow_levels = flow_levels


def _parse_shell_exit_code(chunk, keyword):
    """Parse optional numeric status from `return [N]` or `exit [N]` -> `'true'` (0), `'false'` (!=0), or None."""
    rest = chunk[len(keyword):].strip()
    if not rest:
        return None
    tok = rest.split()[0]
    if re.fullmatch(r"[+-]?\d+", tok):
        return "true" if int(tok) == 0 else "false"
    return None


_SHELL_REDIR_ONLY_RE = re.compile(r"^(?:&>>|&>|(?:\d+)?(?:>>|<<|<>|>&|<&|>|<))$")
_SHELL_REDIR_ATTACHED_RE = re.compile(r"^(?:&>>|&>|(?:\d+)?(?:>>|<<|<>|>&|<&|>|<)).+$")
_SHELL_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _tokenize_shell_simple_command(chunk):
    """Split a simple shell command into unquoted redirection operators and unquoted/unparsed words."""
    tokens = []
    buf = []
    quote = None
    i = 0
    n = len(chunk)

    def _flush():
        if buf:
            tokens.append(("".join(buf), True))
            buf.clear()

    while i < n:
        ch = chunk[i]
        if quote is not None:
            if quote == "'" and ch == "'":
                quote = None
            elif quote == '"' and ch == '"':
                quote = None
            elif quote == '"' and ch == "\\" and i + 1 < n and chunk[i + 1] in ('"', "\\", "$", "`", "\n"):
                buf.append(chunk[i + 1])
                i += 2
                continue
            else:
                buf.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(chunk[i + 1])
            i += 2
            continue
        if ch in (" ", "\t", "\n"):
            _flush()
            i += 1
            continue
        # Detect unquoted redirection operator (including optional FD prefix like `2>` or `&>`)
        rem = chunk[i:]
        m_redir = re.match(r"^(?:&>>|&>|(?:\d+)?(?:>>|<<<|<<-|<<|<>|>&|<&|>|<))", rem)
        if m_redir and (not buf or (m_redir.group(0)[0].isdigit() is False)):
            _flush()
            op = m_redir.group(0)
            tokens.append((op, False))
            i += len(op)
            continue
        buf.append(ch)
        i += 1
    _flush()
    return tokens


def _parse_shell_builtin_command(chunk):
    """Return normalized command words after stripping redirections, leading `VAR=val`, and `command`/`builtin`."""
    raw_tokens = _tokenize_shell_simple_command(chunk)
    words = []
    i = 0
    n = len(raw_tokens)
    while i < n:
        tok, is_word = raw_tokens[i]
        if not is_word:
            # Redirection operator: skip operator + its target word (if present)
            i += 2 if (i + 1 < n and raw_tokens[i + 1][1]) else 1
            continue
        if _SHELL_REDIR_ONLY_RE.match(tok):
            i += 2
            continue
        if _SHELL_REDIR_ATTACHED_RE.match(tok):
            i += 1
            continue
        words.append(tok)
        i += 1
    # Strip leading `VAR=val` environment assignments (`a=1 break`, `FOO=bar command break`)
    idx = 0
    while idx < len(words) and _SHELL_ENV_ASSIGN_RE.match(words[idx]):
        idx += 1
    norm_parts = words[idx:]
    while norm_parts and norm_parts[0] in {"command", "builtin"}:
        w0 = norm_parts[0]
        idx_w = 1
        if w0 == "command":
            if idx_w < len(norm_parts) and norm_parts[idx_w] in {"-v", "-V"}:
                break
            while idx_w < len(norm_parts) and norm_parts[idx_w] == "-p":
                idx_w += 1
            if idx_w < len(norm_parts) and norm_parts[idx_w] == "--":
                idx_w += 1
        else:
            if idx_w < len(norm_parts) and norm_parts[idx_w] == "--":
                idx_w += 1
        if idx_w >= len(norm_parts):
            break
        norm_parts = norm_parts[idx_w:]
    return norm_parts


class _ShellRunner:
    """Cohesive phase-2 shell evaluator separating command status, function calls, conditions, and branch merging."""

    def __init__(self):
        self.variables = {"repo_root": str(ROOT)}
        self.commands = set()
        self.wrappers = set()
        self.invoked = set()
        self.func_defs = {}  # func_name -> list[(op_before, chunk)]
        self._active_funcs = set()

    def invoke_func(self, fname):
        if fname not in self.func_defs or fname in self._active_funcs:
            return _ShellResult(status=None, flow=None)
        self._active_funcs.add(fname)
        try:
            res = self.run_stream(self.func_defs[fname], in_func=True)
        finally:
            self._active_funcs.discard(fname)
        if res.flow == "exit":
            return _ShellResult(status=res.status, flow="exit")
        # `return [N]` ends only the function call while preserving its exit status for `if f; then` / `f && ...`!
        return _ShellResult(status=res.status, flow=None)

    def _record_command(self, chunk, unconditional):
        """Apply variable substitution, wrapper extraction, function replay, and fixture command recording."""
        line = re.sub(r"\$(\w+)", lambda m: self.variables.get(m[1], m[0]), chunk)
        if match := re.fullmatch(r'(\w+)="([^"]+)"(?:\s*\\)?', line):
            self.variables[match[1]] = match[2]
            if match[1].endswith("_WRAPPER"):
                self.wrappers.add(match[2])
        for wmatch in re.finditer(r'\b(\w+_WRAPPER)="([^"]+)"', line):
            self.wrappers.add(wmatch[2])
        head_m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s|$)", line)
        if head_m and head_m.group(1) in self.func_defs:
            fn_res = self.invoke_func(head_m.group(1))
            if fn_res.flow == "exit":
                return _ShellResult(status=fn_res.status, flow="exit")
            return _ShellResult(status=fn_res.status, flow=None)
        if unconditional and re.match(r"^(?:python3|bash|source|\.)\s", line):
            try:
                self.invoked.update(shlex.split(line.rstrip("\\")))
            except ValueError:
                pass
        if unconditional:
            command = re.match(r'^(?:\w+=\$\(|exec )?"([^"]+)"', line)
            if command:
                self.commands.add(Path(command[1]).name)
        return _ShellResult(status=None, flow=None)

    def eval_condition(self, cond_entries, *, in_func=False):
        """Evaluate an `if`/`elif` condition clause list with full short-circuit, function-status, and `exit` propagation."""
        if not cond_entries:
            return _ShellResult(status=None, flow=None)
        # First check if any simple command in the condition invokes a defined shell function or contains `exit`/`return`:
        # execute the condition stream directly through `run_stream` so `if f; then`, `if true && f; then`,
        # `if false || f; then`, and `f() { return 1; }` propagate exact status AND control transfer!
        res = self.run_stream(cond_entries, in_func=in_func)
        if res.flow is not None:
            return res
        if res.status in {"true", "false"}:
            return res
        # Fall back to the pure boolean condition expression evaluator (handles `! true`, `( false )`, etc.).
        cond_text = " ".join((f"{op} {c}" if op else c) for op, c in cond_entries).strip()
        return _ShellResult(status=_eval_shell_cond_truth(cond_text), flow=None)

    def run_stream(self, stream, *, in_func=False, enclosing_loop_depth=0):
        """Execute a normalized shell clause stream with typed compound frames, returning `_ShellResult(status, flow)`."""
        @dataclass
        class _FuncDefFrame:
            name: str
            body: list
            brace_depth: int = 1
            active: bool = False
            definite_in_parent: bool = False
            terminated: bool = False
            terminated_kind: object = None

        @dataclass
        class _IfFrame:
            parent_active: bool
            entry_definite: bool
            entry_prev_status: object = None
            skipped: bool = False
            in_cond: bool = True
            cond_entries: list = field(default_factory=list)
            cond: object = None
            active: bool = False
            taken: bool = False
            has_else: bool = False
            branch_was_active: bool = False
            branch_outcomes: list = field(default_factory=list)
            branch_statuses: list = field(default_factory=list)
            definite_in_parent: bool = False
            terminated: bool = False
            terminated_kind: object = None

            def record_branch(self, exit_status):
                if self.branch_was_active:
                    self.branch_outcomes.append(self.terminated_kind)
                    if self.terminated_kind is None:
                        self.branch_statuses.append(exit_status)
                    self.branch_was_active = False

            def resolve_completion(self, exit_status, *, in_func):
                """Compute `_ShellResult(status, flow)` when `fi` closes this `if` compound command."""
                if self.skipped:
                    return _ShellResult(status=self.entry_prev_status, flow=None)
                self.record_branch(exit_status)
                outcomes = self.branch_outcomes
                if (
                    self.parent_active
                    and self.entry_definite
                    and not self.taken
                    and self.has_else
                    and outcomes
                    and all(o is not None for o in outcomes)
                ):
                    if all(o == "exit" for o in outcomes):
                        merged = "exit"
                    elif all(o in {"exit", "return"} for o in outcomes):
                        merged = "return" if in_func else "exit"
                    elif all(o in {"exit", "return", "break"} for o in outcomes):
                        merged = "break"
                    else:
                        merged = "continue"
                    return _ShellResult(status=None, flow=merged)
                if not self.parent_active:
                    return _ShellResult(status=None, flow=None)
                if not self.branch_statuses:
                    # POSIX: `if` with no executed branch (no true condition and no else) completes with status 0.
                    return _ShellResult(status=("true" if not self.taken and not self.has_else else None), flow=None)
                if self.taken or (self.has_else and self.cond == "false"):
                    return _ShellResult(status=self.branch_statuses[-1], flow=None)
                uniq = set(self.branch_statuses)
                if len(uniq) == 1:
                    return _ShellResult(status=next(iter(uniq)), flow=None)
                return _ShellResult(status=None, flow=None)

        @dataclass
        class _LoopFrame:
            active: bool
            loop_kind: str = "for"
            in_cond: bool = False
            cond_entries: list = field(default_factory=list)
            entry_definite: bool = False
            parent_active: bool = True
            entry_prev_status: object = None
            skipped: bool = False
            definite_nonempty: bool = False
            definite_empty: bool = False
            definite_in_parent: bool = False
            broke: bool = False
            continued: bool = False
            jump_status: object = "true"
            terminated: bool = False
            terminated_kind: object = None

            def resolve_completion(self, exit_status, *, in_func):
                if self.skipped:
                    return _ShellResult(status=self.entry_prev_status, flow=None)
                if not self.parent_active:
                    return _ShellResult(status=None, flow=None)
                if self.definite_empty:
                    # POSIX: 0-iteration loop (`for x in;`, `while false;`, `until true;`) completes with status 0.
                    return _ShellResult(status="true", flow=None)
                if self.broke:
                    return _ShellResult(status=self.jump_status, flow=None)
                if self.continued and self.terminated:
                    return _ShellResult(status=self.jump_status, flow=None)
                if self.continued:
                    return _ShellResult(status=None, flow=None)
                if not self.active:
                    return _ShellResult(status=None, flow=None)
                if self.definite_nonempty and not self.terminated:
                    return _ShellResult(status=exit_status, flow=None)
                return _ShellResult(status=None, flow=None)

        @dataclass
        class _GroupFrame:
            active: bool
            definite_in_parent: bool
            entry_prev_status: object = None
            skipped: bool = False
            terminated: bool = False
            terminated_kind: object = None

            def resolve_completion(self, exit_status, *, in_func):
                if self.skipped:
                    return _ShellResult(status=self.entry_prev_status, flow=None)
                if not self.active:
                    return _ShellResult(status=None, flow=None)
                return _ShellResult(status=exit_status, flow=None)

        norm_stream = _expand_shell_stream(stream)
        block_stack = []
        prev_status = None  # "true", "false", or None
        pending_func_name = None

        def _active_func_recorder():
            for frame in reversed(block_stack):
                if isinstance(frame, _FuncDefFrame):
                    return frame
            return None

        def _active_if_cond():
            if block_stack and isinstance(block_stack[-1], _IfFrame) and block_stack[-1].in_cond:
                return block_stack[-1]
            return None

        def _active_loop_cond():
            if block_stack and isinstance(block_stack[-1], _LoopFrame) and block_stack[-1].in_cond:
                return block_stack[-1]
            return None

        def _is_branch_active():
            return all(frame.active and not frame.terminated for frame in block_stack)

        def _terminate_enclosing(flow_kind):
            for idx in range(len(block_stack) - 1, -1, -1):
                frame = block_stack[idx]
                frame.terminated = True
                frame.terminated_kind = flow_kind
                if not frame.definite_in_parent:
                    return False
            return True

        def _current_loop_depth():
            return enclosing_loop_depth + sum(
                1 for f in block_stack if isinstance(f, _LoopFrame) and f.loop_kind in {"for", "while", "until"}
            )

        def _handle_loop_jump(flow_kind, levels=1, jump_status="true"):
            """Apply POSIX `break [n]` / `continue [n]` up to the `levels`-th enclosing loop, returning leftover levels for outer frames."""
            rem = max(1, levels)
            for idx in range(len(block_stack) - 1, -1, -1):
                frame = block_stack[idx]
                frame.terminated = True
                frame.terminated_kind = flow_kind
                if isinstance(frame, _LoopFrame) and frame.loop_kind in {"for", "while", "until"}:
                    if flow_kind == "break":
                        frame.broke = True
                    else:
                        frame.continued = True
                    frame.jump_status = jump_status
                    rem -= 1
                    if rem <= 0:
                        return 0
                if not frame.definite_in_parent:
                    return 0
            return rem if enclosing_loop_depth > 0 else 0

        def _finish_compound(frame_cls):
            """Unified completion transition for every compound frame (`if`, `for`/`while`/`case`, `{ ... }`)."""
            nonlocal prev_status
            popped = None
            for idx in range(len(block_stack) - 1, -1, -1):
                if isinstance(block_stack[idx], frame_cls):
                    popped = block_stack.pop(idx)
                    break
            if popped is None:
                prev_status = None
                return None
            res = popped.resolve_completion(prev_status, in_func=in_func)
            if res.flow in {"break", "continue"}:
                j_st = res.status if res.status in {"true", "false"} else "true"
                rem = _handle_loop_jump(res.flow, res.flow_levels, jump_status=j_st)
                if rem > 0:
                    return _ShellResult(status=j_st, flow=res.flow, flow_levels=rem)
                prev_status = j_st
                return None
            if res.flow is not None:
                if _terminate_enclosing(res.flow):
                    return res
            prev_status = res.status
            return None

        for op_before, chunk in norm_stream:
            rec = _active_func_recorder()
            if rec is not None:
                opens = len(re.findall(r"(?:^|\s)\{(?:\s|$)", chunk))
                closes = len(re.findall(r"(?:^|\s)\}(?:\s|$)", chunk))
                if chunk == "}" and rec.brace_depth == 1:
                    self.func_defs[rec.name] = rec.body
                    block_stack.pop()
                    prev_status = None
                    continue
                rec.brace_depth += opens - closes
                if rec.brace_depth <= 0:
                    trimmed = re.sub(r"\s*\}\s*$", "", chunk).strip()
                    if trimmed:
                        rec.body.append((op_before, trimmed))
                    self.func_defs[rec.name] = rec.body
                    block_stack.pop()
                    prev_status = None
                    continue
                rec.body.append((op_before, chunk))
                continue

            cond_frame = _active_if_cond()
            if cond_frame is not None and chunk != "then":
                cond_op = op_before if cond_frame.cond_entries else ""
                cond_frame.cond_entries.append((cond_op, chunk))
                continue

            loop_cond_frame = _active_loop_cond()
            if loop_cond_frame is not None and chunk != "do":
                cond_op = op_before if loop_cond_frame.cond_entries else ""
                loop_cond_frame.cond_entries.append((cond_op, chunk))
                continue

            if pending_func_name is not None:
                if chunk == "{" or re.match(r"^\{\s+", chunk):
                    fn_name = pending_func_name
                    pending_func_name = None
                    tail = chunk[1:].strip()
                    if tail.endswith("}"):
                        inner = tail[:-1].strip()
                        self.func_defs[fn_name] = [("", inner)] if inner else []
                    else:
                        body_init = [("", tail)] if tail else []
                        block_stack.append(_FuncDefFrame(name=fn_name, body=body_init))
                    prev_status = None
                    continue
                pending_func_name = None

            # POSIX `$?` (`prev_status`) persists across `;`/newline so bare `return` after `false;`
            # or after `if true; then false; fi;` returns the preceding command's exit status.

            fn_m = re.match(r"^(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{(.*)$", chunk) or re.match(
                r"^function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)$", chunk
            )
            if fn_m:
                fn_name = fn_m.group(1)
                tail = fn_m.group(2).strip()
                if tail.endswith("}"):
                    inner = tail[:-1].strip()
                    self.func_defs[fn_name] = [("", inner)] if inner else []
                else:
                    body_init = [("", tail)] if tail else []
                    block_stack.append(_FuncDefFrame(name=fn_name, body=body_init))
                prev_status = None
                continue
            fn_hdr = re.fullmatch(r"(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)", chunk) or re.fullmatch(
                r"function\s+([A-Za-z_][A-Za-z0-9_]*)", chunk
            )
            if fn_hdr:
                pending_func_name = fn_hdr.group(1)
                prev_status = None
                continue

            if re.match(r"^fi(?:\s|$)", chunk):
                fin = _finish_compound(_IfFrame)
                if fin is not None:
                    return fin
                continue
            if re.match(r"^(?:done|esac)(?:\s|$)", chunk):
                fin = _finish_compound(_LoopFrame)
                if fin is not None:
                    return fin
                continue
            if re.match(r"^\}(?:\s|$)", chunk):
                fin = _finish_compound(_GroupFrame)
                if fin is not None:
                    return fin
                continue

            if chunk == "then":
                for frame in reversed(block_stack):
                    if isinstance(frame, _IfFrame):
                        frame.in_cond = False
                        frame.terminated = False
                        frame.terminated_kind = None
                        if frame.parent_active and not frame.taken:
                            cond_res = self.eval_condition(frame.cond_entries, in_func=in_func)
                        else:
                            cond_text = " ".join((f"{op} {c}" if op else c) for op, c in frame.cond_entries).strip()
                            cond_res = _ShellResult(status=_eval_shell_cond_truth(cond_text), flow=None)
                        if cond_res.flow in {"exit", "return"} and frame.parent_active and not frame.taken:
                            frame.active = False
                            frame.taken = True
                            frame.definite_in_parent = frame.entry_definite
                            if frame.entry_definite and _terminate_enclosing(cond_res.flow):
                                return cond_res
                            break
                        frame.cond = cond_res.status
                        if frame.cond == "false":
                            frame.active = False
                            frame.definite_in_parent = False
                            frame.branch_was_active = False
                        elif frame.cond == "true":
                            frame.active = frame.parent_active and not frame.taken
                            frame.definite_in_parent = frame.entry_definite and not frame.taken
                            frame.branch_was_active = frame.active
                            frame.taken = True
                        else:
                            frame.active = frame.parent_active and not frame.taken
                            frame.definite_in_parent = False
                            frame.branch_was_active = frame.active
                        break
                prev_status = None
                continue
            if chunk == "else":
                for frame in reversed(block_stack):
                    if isinstance(frame, _IfFrame):
                        frame.record_branch(prev_status)
                        frame.in_cond = False
                        frame.has_else = True
                        frame.terminated = False
                        frame.terminated_kind = None
                        frame.active = frame.parent_active and not frame.taken
                        frame.definite_in_parent = frame.entry_definite and frame.cond == "false" and not frame.taken
                        frame.branch_was_active = frame.active
                        break
                prev_status = None
                continue
            if chunk == "elif":
                for frame in reversed(block_stack):
                    if isinstance(frame, _IfFrame):
                        frame.record_branch(prev_status)
                        frame.in_cond = True
                        frame.cond_entries = []
                        frame.cond = None
                        frame.active = False
                        frame.definite_in_parent = False
                        frame.terminated = False
                        frame.terminated_kind = None
                        break
                prev_status = None
                continue
            if chunk == "if":
                short_circuited = (op_before == "&&" and prev_status == "false") or (op_before == "||" and prev_status == "true")
                entry_uncond = op_before in {"", ";"} or (op_before == "&&" and prev_status == "true") or (op_before == "||" and prev_status == "false")
                branch_on = _is_branch_active()
                block_stack.append(_IfFrame(
                    parent_active=branch_on and not short_circuited,
                    entry_definite=(not short_circuited) and entry_uncond,
                    entry_prev_status=prev_status,
                    skipped=branch_on and short_circuited,
                ))
                prev_status = None
                continue
            if chunk == "do":
                for frame in reversed(block_stack):
                    if isinstance(frame, _LoopFrame):
                        if frame.in_cond:
                            frame.in_cond = False
                            if frame.parent_active:
                                cond_res = self.eval_condition(frame.cond_entries, in_func=in_func)
                            else:
                                cond_text = " ".join((f"{op} {c}" if op else c) for op, c in frame.cond_entries).strip()
                                cond_res = _ShellResult(status=_eval_shell_cond_truth(cond_text), flow=None)
                            if cond_res.flow in {"exit", "return"} and frame.parent_active:
                                frame.active = False
                                frame.definite_in_parent = frame.entry_definite
                                if frame.entry_definite and _terminate_enclosing(cond_res.flow):
                                    return cond_res
                                break
                            zero_iters = (
                                (frame.loop_kind == "while" and cond_res.status == "false")
                                or (frame.loop_kind == "until" and cond_res.status == "true")
                            )
                            def_enters = (
                                (frame.loop_kind == "while" and cond_res.status == "true")
                                or (frame.loop_kind == "until" and cond_res.status == "false")
                            )
                            if zero_iters:
                                frame.definite_empty = True
                                frame.active = False
                                frame.definite_in_parent = False
                            elif def_enters:
                                frame.definite_nonempty = True
                                frame.active = frame.parent_active
                                frame.definite_in_parent = frame.entry_definite
                            else:
                                frame.active = frame.parent_active
                                frame.definite_in_parent = False
                        break
                prev_status = None
                continue
            m_loop = re.match(r"^(for|while|until|case)\b(.*)$", chunk)
            if m_loop:
                lkind = m_loop.group(1)
                ltail = m_loop.group(2).strip()
                short_circuited = (op_before == "&&" and prev_status == "false") or (op_before == "||" and prev_status == "true")
                branch_on = _is_branch_active()
                entry_uncond = (
                    op_before in {"", ";"}
                    or (op_before == "&&" and prev_status == "true")
                    or (op_before == "||" and prev_status == "false")
                )
                if lkind in {"while", "until"}:
                    cond_init = [("", ltail)] if ltail else []
                    block_stack.append(_LoopFrame(
                        active=False,
                        loop_kind=lkind,
                        in_cond=True,
                        cond_entries=cond_init,
                        entry_definite=(not short_circuited) and entry_uncond,
                        parent_active=branch_on and not short_circuited,
                        entry_prev_status=prev_status,
                        skipped=branch_on and short_circuited,
                    ))
                    prev_status = None
                    continue
                def_nonempty = False
                def_empty = False
                m_for = re.match(r"^for\s+[A-Za-z_][A-Za-z0-9_]*\s+in(.*)$", chunk)
                if m_for:
                    wlist = m_for.group(1).strip()
                    if wlist == "":
                        def_empty = True
                    elif "$" not in wlist and "`" not in wlist and "*" not in wlist and "?" not in wlist:
                        # Static literal wordlist (e.g. `for x in 1; do false; done`): guaranteed >= 1 iteration.
                        def_nonempty = True
                block_stack.append(_LoopFrame(
                    active=branch_on and not short_circuited and not def_empty,
                    loop_kind=lkind,
                    entry_definite=(not short_circuited) and entry_uncond,
                    parent_active=branch_on and not short_circuited,
                    entry_prev_status=prev_status,
                    skipped=branch_on and short_circuited,
                    definite_nonempty=def_nonempty,
                    definite_empty=def_empty,
                    definite_in_parent=(not short_circuited) and entry_uncond and def_nonempty,
                ))
                prev_status = None
                continue

            if chunk == "{" or re.match(r"^\{\s+", chunk):
                short_circuited = (op_before == "&&" and prev_status == "false") or (op_before == "||" and prev_status == "true")
                branch_on = _is_branch_active()
                grp_active = branch_on and not short_circuited
                grp_def = (not short_circuited) and (
                    op_before in {"", ";"} or (op_before == "&&" and prev_status == "true") or (op_before == "||" and prev_status == "false")
                )
                rest = chunk[1:].strip()
                if rest.endswith("}"):
                    rest = rest[:-1].strip()
                    if branch_on and short_circuited:
                        # POSIX: `false && { true; }` preserves `false`'s status (`prev_status`).
                        continue
                    if grp_active and rest:
                        sub_res = self.run_stream(
                            [("", rest)],
                            in_func=in_func,
                            enclosing_loop_depth=_current_loop_depth(),
                        )
                        if sub_res.flow in {"break", "continue"} and grp_def:
                            rem = _handle_loop_jump(sub_res.flow, sub_res.flow_levels)
                            if rem > 0:
                                return _ShellResult(status="true", flow=sub_res.flow, flow_levels=rem)
                            prev_status = "true"
                            continue
                        if sub_res.flow is not None and grp_def:
                            if _terminate_enclosing(sub_res.flow):
                                return sub_res
                        prev_status = sub_res.status
                    else:
                        prev_status = None
                    continue
                block_stack.append(_GroupFrame(
                    active=grp_active,
                    definite_in_parent=grp_def,
                    entry_prev_status=prev_status,
                    skipped=branch_on and short_circuited,
                ))
                prev_status = None
                if not rest:
                    continue
                chunk = rest
                op_before = ""

            if not _is_branch_active():
                prev_status = None
                continue
            if op_before == "&&" and prev_status == "false":
                continue
            if op_before == "||" and prev_status == "true":
                continue

            unconditional = op_before in {"", ";"} or (op_before == "&&" and prev_status == "true") or (op_before == "||" and prev_status == "false")
            if re.match(r"^!\s+(.+)$", chunk):
                inner_res = self.run_stream(
                    [("", chunk[1:].strip())],
                    in_func=in_func,
                    enclosing_loop_depth=_current_loop_depth(),
                )
                neg_status = (
                    "false" if inner_res.status == "true"
                    else ("true" if inner_res.status == "false" else None)
                )
                if inner_res.flow in {"break", "continue"} and unconditional:
                    # Bash/POSIX `! break` / `! continue`: transfers control out of loop with negated status (1).
                    j_st = neg_status if neg_status is not None else "false"
                    rem = _handle_loop_jump(inner_res.flow, inner_res.flow_levels, jump_status=j_st)
                    if rem > 0:
                        return _ShellResult(status=j_st, flow=inner_res.flow, flow_levels=rem)
                    prev_status = j_st
                    continue
                if inner_res.flow is not None and unconditional:
                    if _terminate_enclosing(inner_res.flow):
                        return _ShellResult(status=neg_status, flow=inner_res.flow)
                prev_status = neg_status
                continue

            # Normalize simple command words: strip leading `VAR=val` env assignments, strip shell
            # redirections (`>/dev/null`, `2>&1`, `> out`), unquote (`"break" 1`, `\break`), unwrap
            # `command`/`builtin`, and support `--` option terminator (`break --`, `break -- 1`).
            norm_parts = _parse_shell_builtin_command(chunk)
            head_word = norm_parts[0] if norm_parts else ""
            if head_word in {"break", "continue"}:
                jkind = head_word
                lvl = 1
                args_after = norm_parts[1:]
                if args_after and args_after[0] == "--":
                    args_after = args_after[1:]
                if args_after:
                    if len(args_after) == 1 and args_after[0].isdigit() and int(args_after[0]) >= 1:
                        lvl = int(args_after[0])
                    else:
                        prev_status = None
                        continue
                if unconditional and _current_loop_depth() > 0:
                    rem = _handle_loop_jump(jkind, lvl, jump_status="true")
                    if rem > 0:
                        return _ShellResult(status="true", flow=jkind, flow_levels=rem)
                prev_status = "true"
                continue
            if head_word == "exit":
                args_after = norm_parts[1:]
                if args_after and args_after[0] == "--":
                    args_after = args_after[1:]
                ec = "true" if (args_after and re.fullmatch(r"[+-]?\d+", args_after[0]) and int(args_after[0]) == 0) else (
                    "false" if (args_after and re.fullmatch(r"[+-]?\d+", args_after[0])) else None
                )
                if unconditional and _terminate_enclosing("exit"):
                    return _ShellResult(status=ec, flow="exit")
                prev_status = ec
                continue
            if head_word == "return":
                args_after = norm_parts[1:]
                if args_after and args_after[0] == "--":
                    args_after = args_after[1:]
                rc = "true" if (args_after and re.fullmatch(r"[+-]?\d+", args_after[0]) and int(args_after[0]) == 0) else (
                    "false" if (args_after and re.fullmatch(r"[+-]?\d+", args_after[0])) else None
                )
                ret_status = rc if rc is not None else prev_status
                flow_kind = "return" if in_func else "exit"
                if unconditional and _terminate_enclosing(flow_kind):
                    return _ShellResult(status=ret_status, flow=flow_kind)
                prev_status = ret_status
                continue
            if head_word in {"true", ":"} and len(norm_parts) == 1:
                prev_status = "true"
                continue
            if head_word == "false" and len(norm_parts) == 1:
                prev_status = "false"
                continue
            if re.match(r"^(?:\[\[|\[)\s", chunk):
                prev_status = None
                continue

            cmd_res = self._record_command(chunk, unconditional)
            if cmd_res.flow == "exit" and unconditional:
                if _terminate_enclosing("exit"):
                    return cmd_res
            prev_status = cmd_res.status
        return _ShellResult(status=prev_status, flow=None)


@lru_cache(maxsize=512)
def _shell_script_refs_from_text(text):
    runner = _ShellRunner()
    runner.run_stream(iter_shell_logical_commands(text), in_func=False)
    return frozenset(runner.commands), frozenset(runner.wrappers), frozenset(runner.invoked)


def shell_script_refs(consumer):
    """Parse reachable shell fixture references with 2-phase clause normalization and separate status/control-flow."""
    cmds, wrappers, invoked = _shell_script_refs_from_text(consumer.read_text())
    return set(cmds), set(wrappers), set(invoked)


def consumed_targets_for(consumer, linked, py_cache, *, allow_main_guard=True, allow_cli_branches=False):
    """Return the set of CMake fixture target names/binaries consumed by `consumer`."""
    found = set(linked.get(consumer, ()))
    if consumer.suffix == ".py":
        key = (consumer, allow_main_guard, allow_cli_branches)
        calls = py_cache.get(key)
        if calls is None:
            calls = python_calls(consumer, allow_main_guard=allow_main_guard,
                                 allow_cli_branches=allow_cli_branches)
            py_cache[key] = calls
        for name in calls.names:
            found.add(name)
            found.add("sakamoto-fixture-" + name)
        if calls.executed_calls > 0:
            found.update(calls.dlopen_libraries)
        found.update(calls.spawned_binaries)
        found.update(calls.preloaded_libraries)
        return found
    if consumer.suffix == ".sh":
        commands, _, _ = shell_script_refs(consumer)
        found.update(commands)
    return found


def consumed(source, consumer, targets, linked, py_cache=None, *, allow_main_guard=True, allow_cli_branches=False):
    py_cache = {} if py_cache is None else py_cache
    rel = str(source.relative_to(ROOT))
    names = targets[source]
    if names & linked[consumer]:
        return True
    if consumer.suffix == ".py":
        module = ".".join(source.relative_to(HOST).with_suffix("").parts)
        if source.suffix == ".py" and module in imports(consumer):
            return True
        key = (consumer, allow_main_guard, allow_cli_branches)
        calls = py_cache.get(key)
        if calls is None:
            calls = python_calls(consumer, allow_main_guard=allow_main_guard,
                                 allow_cli_branches=allow_cli_branches)
            py_cache[key] = calls
        if source.suffix == ".json" and rel in calls.read_paths:
            return True
        if source.suffix in {".py", ".sh"} and rel in calls.spawned_scripts:
            return True
        if names & calls.spawned_binaries:
            return True
        if names & calls.preloaded_libraries:
            return True
        if calls.executed_calls > 0 and (names & calls.dlopen_libraries):
            return True
        if any(name.removeprefix("sakamoto-fixture-") in calls.names or name in calls.names
               for name in names):
            return True
        return False
    if consumer.suffix == ".sh":
        commands, wrappers, invoked = shell_script_refs(consumer)
        if str(source) in wrappers or str(source) in invoked or bool(commands & names):
            return True
    if consumer.suffix == ".c" and source.suffix == ".hex":
        return bool(re.search(r'\bload\s*\(\s*"'+re.escape(source.stem)+r'"\s*\)', consumer.read_text()))
    return False


def load_fixture_manifest(manifest_path=None):
    """Load the generator-agnostic CMake fixture manifest (works for Ninja and Makefiles).

    Returns (audit_name, gate_fixtures, qualification_fixtures) where each dict maps
    artifact filename -> 'executable' | 'shared'. Returns (None, {}, {}) if absent.
    """
    path = Path(manifest_path) if manifest_path is not None else (TREES["root"] / "fixtures/manifest.json")
    if not path.is_file():
        return None, {}, {}
    data = json.loads(path.read_text())
    audit_name = data.get("audit")
    gate = {k: v for k, v in data.get("gate", {}).items() if k != audit_name}
    qualification = dict(data.get("qualification", {}))
    return audit_name, gate, qualification


def errors(data):
    yield from vector_errors()
    try:
        android_delegates(data)
    except (ValueError, OSError) as exc:
        yield str(exc)
    rows = data["files"]
    actual = {str(p.relative_to(ROOT)) for p in files()}
    declared = Counter(r["path"] for r in rows)
    yield from compare("files", actual, declared.keys())
    for name, count in declared.items():
        if count > 1:
            yield f"duplicate row: {name}"
    by_path = {row["path"]: row for row in rows}
    targets, linked, built_fixtures, target_outputs, direct_ctest_targets, optional_targets = _fixture_graph()
    py_cache = {}
    all_consumed_targets = set(direct_ctest_targets)
    optional_consumed_targets = set()
    opt_aliases = {
        t: {t, t.removeprefix("sakamoto-fixture-"), target_outputs.get(t, t), f"lib{target_outputs.get(t, t)}.so"}
        for t in optional_targets
    }

    def _optional_remaining():
        return any(not (al & optional_consumed_targets) for al in opt_aliases.values())

    cli_deferred = []
    for path_str in actual:
        row = by_path.get(path_str, {})
        p = ROOT / path_str
        if row.get("kind") == "fixture" or row.get("gate") == "indirect":
            if p.suffix == ".py" and optional_targets:
                cli_deferred.append(p)
            continue
        if p.suffix in {".py", ".sh"}:
            is_entry = row.get("kind") != "imported-helper"
            allow_cli = row.get("gate") in {"qualification", "host-live"}
            consumed_here = consumed_targets_for(
                p, linked, py_cache,
                allow_main_guard=is_entry,
                allow_cli_branches=allow_cli,
            )
            all_consumed_targets.update(consumed_here)
            if is_entry and optional_targets:
                optional_consumed_targets.update(consumed_here)
                if not allow_cli and p.suffix == ".py":
                    cli_deferred.append(p)
    if optional_targets and _optional_remaining():
        for p in cli_deferred:
            if not _optional_remaining():
                break
            optional_consumed_targets.update(consumed_targets_for(
                p, linked, py_cache,
                allow_main_guard=True,
                allow_cli_branches=True,
            ))
    all_consumed_targets.update(consumed_targets_for(ROOT / AUDITOR, linked, py_cache, allow_main_guard=True))
    for row in rows:
        path = row["path"]
        inputs = row.get("required_inputs")
        gate = row.get("gate")
        entry = row.get("entrypoint")
        if (row.get("kind") == "fixture" or gate == "fixture") and entry == path:
            yield f"{path}: self-referencing fixture"
        if (row.get("kind") not in KINDS or row.get("owner") not in list("ABCDEFGH")
                or gate not in GATES or not isinstance(inputs, list)
                or not all(isinstance(s, str) and s.strip() for s in inputs)
                or not entry or (ROOT / path).is_symlink()):
            yield f"invalid inventory row: {path}"
            continue
        tree = gate if gate in TREES else "root"
        if entry not in data[tree] and not (ROOT / entry).is_file():
            yield f"{path}: unknown entrypoint {entry}"
        if gate in {*TREES, "ctest", "rust-delegated"} or gate in {"cargo-exclusive", "build-contract"} and entry != path:
            if entry not in data[tree]:
                yield f"{path}: missing {tree} registration {entry}"
            elif row["kind"] != "imported-helper" and data[tree][entry] != path:
                yield f"{path}: registration owned by another path: {entry}"
        if gate == "cargo-exclusive" and entry not in {VAPI, S359}:
            yield f"{path}: unexpected Cargo contract {entry}"
        if gate == "build-contract" and entry not in {CACHE_TEST, S360}:
            yield f"{path}: unexpected build contract {entry}"
        if gate in {"supplement", "host-live"} and entry != path:
            yield f"{path}: invalid direct entry {entry}"
        if gate == "indirect" and entry == "tests/host/gate/check_inventory.py":
            if not re.fullmatch(r"tests/host/fixtures/(?:dtls[^/]*\.(?:json|hex)|tls[^/]*\.hex|quic_rfc9001_initial\.hex)", path):
                yield f"{path}: not a data vector"
        elif gate == "indirect" and entry != AUDITOR and (entry not in by_path or by_path[entry]["gate"] == "indirect"):
            yield f"{path}: indirect entry must name a managed caller"
        elif gate == "indirect" and path in actual and (entry in actual or entry == AUDITOR):
            entry_row = by_path.get(entry, {})
            if not consumed(
                ROOT/path, ROOT/entry, targets, linked, py_cache,
                allow_main_guard=entry == AUDITOR or entry_row.get("kind") != "imported-helper",
                allow_cli_branches=entry_row.get("gate") in {"qualification", "host-live"},
            ):
                yield f"{path}: not consumed by {entry}"
        if gate == "qualification" and not inputs:
            yield f"{path}: qualification without inputs"
    known_fixture_artifacts = set()
    for target in sorted(built_fixtures):
        out_name = target_outputs.get(target, target)
        aliases = {target, target.removeprefix("sakamoto-fixture-"), out_name, f"lib{out_name}.so"}
        known_fixture_artifacts.update(aliases)
        pool = optional_consumed_targets if target in optional_targets else all_consumed_targets
        if not (aliases & pool):
            yield f"unconsumed fixture target: {target}"
    audit_name, gate_manifest, qual_manifest = load_fixture_manifest()
    for artifact in sorted({*gate_manifest, *qual_manifest, *([audit_name] if audit_name else [])}):
        if artifact not in known_fixture_artifacts:
            yield f"untracked manifest fixture artifact: {artifact}"
    for filename, role in {
        "product_runtime_topology_test.c": "ctest",
        "s207-owner-assignment-contract.sh": "supplement",
        "s231-nfq-observation-contract.py": "supplement",
        "product_client_heap_test.py": "host-live",
        "product_root_invalid_owner_runtime_test.py": "host-live",
        "product_vpn_dedicated_io_runtime_test.py": "host-live",
        "product_build_cache_test.py": "build-contract",
    }.items():
        if by_path.get("tests/host/"+filename, {}).get("gate") != role:
            yield f"{filename}: required {role} coverage"
    android = data["android"]
    if android.get(S172) != "java" or android.get(S332) != "sakamoto-android-runtime-contract":
        yield "missing S172 Java or S332 Android runtime coverage"
    for contract in ("failure", "owner"):
        if android.get(f"tests/android/s173-product-{contract}-contract-test.sh") != "supplement":
            yield f"missing S173 {contract} coverage"
    for path, role in android.items():
        if not (ROOT/path).is_file() or role not in {"supplement", "java", *data["root"]}:
            yield f"invalid Android contract {path}: {role}"
        elif role in data["root"]:
            script = (ROOT/data["root"][role]).read_text()
            if len(re.findall(r'(?m)^\s*python3\s+(?:-B\s+)?"\$repo_root/' + re.escape(path) + '"', script)) != 1:
                yield f"{role} must run {path} exactly once"
    for tree, directory in TREES.items():
        cases = data[tree]
        if len(cases) < {"root": 139, "hev": 68}[tree]:
            yield f"{tree}: incomplete frozen coverage"
        for name, path in cases.items():
            if not (ROOT / path).is_file() or not path.startswith(("tests/", "crates/")):
                yield f"{tree}:{name}: invalid owner {path}"
            if path.startswith("tests/host/") and path not in actual:
                yield f"{tree}:{name}: unmanaged owner {path}"
        if directory.exists():
            if not (directory/"CTestTestfile.cmake").is_file():
                yield f"{tree}: missing generated CTestTestfile.cmake"
            else:
                yield from compare(tree, registrations(directory), cases.keys())
    for name in DELEGATED.keys() - data["root"].keys():
        yield f"missing rust-delegated case: {name}"


def main():
    data = inventory()
    problems = list(errors(data))
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    counts = Counter(p.parent == HOST for p in files())
    print(f"PASS inventory: {counts[True]} top-level + {counts[False]} fixture sources; "
          + ", ".join(f"{key}={len(data[key])}" + ("" if tree.exists() else " (not configured)")
                      for key, tree in TREES.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
