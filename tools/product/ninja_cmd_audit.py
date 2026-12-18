#!/usr/bin/env python3
"""Shared authoritative Ninja specification evaluator and compiler/linker/archiver normalizer.

Used by both:
- tests/host/gate/check_boundaries.py (B07/B08 provenance & fault isolation)
- app/android-runtime/scripts/lib/vpp_stage.sh (Android CMake/Ninja toolchain verification)

All Ninja evaluation runs in pure Python with zero `ninja` subprocess execution so it
remains 100% compliant with B10 runtime tool auditing (`LD_PRELOAD`) inside test runs.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import os
from pathlib import Path
import re
import shlex
import shutil


class CommandParseError(ValueError):
    """Raised when a Ninja command line cannot be safely parsed as shell commands."""


class NinjaInspectionError(RuntimeError):
    """Raised when a Ninja manifest cannot be safely parsed or evaluated."""


_WRAPPER_BINS = frozenset({
    "ccache",
    "sccache",
    "time",
})
# Strict allowlist of compiler/build-safe environment variables permitted in producer stages.
# Any compiler/linker behavior modifier (e.g. CCC_OVERRIDE_OPTIONS, CPATH, C_INCLUDE_PATH,
# LD_PRELOAD, CCACHE_PREFIX, CFLAGS, LDFLAGS) is rejected fail-closed!
_HARMLESS_PRODUCER_ENV_VARS = frozenset({
    "PATH",
    "LC_ALL",
    "LANG",
    "LC_CTYPE",
    "TZ",
    "TERM",
    "TMPDIR",
    "PWD",
    "COLORTERM",
    "CLICOLOR",
    "FORCE_COLOR",
    "NO_COLOR",
    "NINJA_STATUS",
    "SOURCE_DATE_EPOCH",
    "ZERO_AR_DATE",
    "CCACHE_DIR",
    "CCACHE_TEMPDIR",
    "CCACHE_SLOPPINESS",
    "CCACHE_NOHASHDIR",
    "CCACHE_COMPILERCHECK",
    "CCACHE_MAXSIZE",
    "CCACHE_COMPRESS",
    "CCACHE_UMASK",
})
_ENV_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_STREAM_BARRIER = "\x00__DRIVER_BARRIER__\x00"
_SAFE_ASSEMBLER_FLAGS = frozenset({
    "--noexecstack", "-g", "--gdwarf-2", "--gdwarf-3", "--gdwarf-4", "--gdwarf-5",
    "-W", "--no-warn",
})
_ASSEMBLER_INFO_FLAGS = frozenset({
    "--version", "-version", "-v", "-V", "--help", "-help", "-h", "--target-help",
})
_SAFE_AR_KEYLETTERS = frozenset({"q", "r", "c", "s", "S", "u", "v", "D", "U", "L", "o", "l"})
_COMPILER_NAMES = frozenset({
    "cc",
    "c++",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "clang-cl",
    "musl-gcc",
    "musl-clang",
})
_COMPILER_SUFFIX_RE = re.compile(
    r"(?:^|-)(?:gcc|g\+\+|clang|clang\+\+|cc|c\+\+)(?:-[0-9]+(?:\.[0-9]+)*)?$"
)
_ARCHIVER_RE = re.compile(r"(?:^|-)(?:llvm-|gcc-)?ar(?:-[0-9]+)?$")
_RANLIB_RE = re.compile(r"(?:^|-)(?:llvm-|gcc-)?ranlib(?:-[0-9]+)?$")
_MACRO_IDENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)(.*)$")

# Known harmless forwarded preprocessor zero-arg flags and value-taking flags.
# Note: in forwarded `-Wp,`/`-Xpreprocessor`, `-MD` and `-MMD` TAKE A FOLLOWING DEPFILE OPERAND!
_HARMLESS_PREPROC_EXACT = frozenset({"-MP", "-P", "-C", "-CC", "-H", "-dM", "-dD"})
_PREPROC_VALUE_FLAGS = frozenset({"-MD", "-MMD", "-MF", "-MT", "-MQ", "-I", "-isystem", "-iquote", "-idirafter"})
_HARMLESS_PREPROC_JOINED_PREFIXES = ("-I", "-isystem", "-iquote", "-idirafter", "-MF", "-MT", "-MQ")

# Source file suffixes compiled by a C/C++/ASM/ObjC compiler driver.
_SOURCE_SUFFIXES = frozenset({
    ".c", ".i", ".cc", ".cpp", ".cxx", ".c++", ".cp", ".C", ".ii",
    ".s", ".S", ".sx", ".m", ".mm", ".mi", ".mii",
})

# Separated GCC/Clang driver options that unconditionally consume the immediately following
# argv token as an operand on BOTH GCC 12 and NDK Clang 21 (verified via `-E -dM`).
# Note: `--write-dependencies` and `--write-user-dependencies` are ZERO-arg GCC aliases for
# `-MD`/`-MMD` (in `_KNOWN_ZERO_ARG_EXACT`); Darwin/disagreeing flags stay out of this set so
# they fail closed as `unknown_flags`.
_DRIVER_VALUE_FLAGS = frozenset({
    "-I", "--include-directory", "-isystem", "-iquote",
    "-idirafter", "--include-directory-after", "-iprefix", "--prefix", "--include-prefix",
    "-iwithprefix", "--include-with-prefix", "--include-with-prefix-after",
    "-iwithprefixbefore", "--include-with-prefix-before", "-imultilib", "-iplugindir",
    "--system-header-prefix", "--no-system-header-prefix",
    "-F", "-iframework", "-iframeworkwithsysroot",
    "-framework", "-weak_framework", "-reexport_framework",
    "-filelist", "-allowable_client", "-order_file", "-segaddr",
    "-u", "-e", "-z", "-h", "-soname", "-rpath", "-rpath-link",
    "-wrap", "-Map",
    "-MF", "-MT", "-MQ", "-MJ", "-aux-info", "-dumpdir",
    "--dependency-file", "-serialize-diagnostics", "--serialize-diagnostics",
    "-param", "--param", "-V", "-b", "-G", "-mllvm", "-install_name",
    "-fdiagnostics-format", "-mtune", "-gcc-toolchain", "--gcc-toolchain",
    "--sysroot-suffix", "-A",
})

# Explicit exact allowlist of known zero-operand compiler/driver flags (NO broad `-f`/`-m`/`-W` wildcards!).
_KNOWN_ZERO_ARG_EXACT = frozenset({
    "-c", "-MD", "-MMD", "--write-dependencies", "--write-user-dependencies",
    "-MP", "-MG", "-P", "-C", "-CC", "-H",
    "-dM", "-dD", "-dN", "-dI", "-dU", "-g", "-g0", "-g1", "-g2", "-g3",
    "-ggdb", "-ggdb0", "-ggdb1", "-ggdb2", "-ggdb3",
    "-gdwarf", "-gdwarf-2", "-gdwarf-3", "-gdwarf-4", "-gdwarf-5",
    "-O", "-O0", "-O1", "-O2", "-O3", "-Os", "-Oz", "-Og", "-Ofast",
    "-s", "-w", "-v", "-pipe", "-ansi",
    "-pedantic", "-pedantic-errors", "-pthread", "-rdynamic", "-shared", "--shared",
    "-static", "-static-libgcc", "-static-libstdc++", "-nostdlib", "-nostdinc",
    "-nostdinc++", "-nodefaultlibs", "-nostartfiles", "-no-canonical-prefixes",
    "-Qunused-arguments", "-trigraphs", "-undef", "-pie", "-no-pie", "-nopie",
    "-fPIC", "-fpic", "-fPIE", "-fpie",
    "-fdata-sections", "-ffunction-sections",
    "-fno-omit-frame-pointer", "-fomit-frame-pointer",
    "-fno-pie", "-fno-pic", "-fno-PIE", "-fno-PIC",
    "-fstack-protector", "-fstack-protector-strong", "-fstack-protector-all", "-fno-stack-protector",
    "-funwind-tables", "-fno-unwind-tables",
    "-fasynchronous-unwind-tables", "-fno-asynchronous-unwind-tables",
    "-fno-strict-aliasing", "-fstrict-aliasing",
    "-fno-exceptions", "-fexceptions", "-fno-rtti", "-frtti",
    "-fno-common", "-fcommon", "-fwrapv", "-fno-plt",
    "-fcolor-diagnostics", "-fdiagnostics-color", "-fno-color-diagnostics",
    "-fmerge-all-constants", "-fno-builtin", "-fshort-enums",
    "-funsigned-char", "-fsigned-char", "-fno-semantic-interposition",
    "-fvisibility-inlines-hidden", "-frecord-gcc-switches",
    "-mstrict-align", "-mfix-cortex-a53-835769",
    "-moutline-atomics", "-mno-outline-atomics",
    "-flto=thin", "-fno-lto",
    "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-Wformat", "-Wformat-security",
    "-Wshadow", "-Wconversion", "-Wstrict-prototypes", "-Wmissing-prototypes",
    "-Wold-style-definition", "-Wundef", "-Wcast-align", "-Wpointer-arith",
    "-Wwrite-strings", "-Wswitch", "-Wimplicit-fallthrough", "-Wunused",
    "-Wunused-function", "-Wunused-parameter", "-Wunused-variable",
    "-Wsign-compare", "-Waddress-of-packed-member", "-Wmissing-field-initializers",
    "-Wtype-limits", "-Wclobbered", "-Wempty-body", "-Wignored-qualifiers",
    "-Wuninitialized", "-Wmaybe-uninitialized", "-Wreturn-type", "-Wparentheses",
    "-Wsequence-point", "-Wstrict-aliasing", "-Wnull-dereference",
})

# Explicit joined/value-bearing flag prefixes that are strictly self-contained (never consume next token).
_KNOWN_SELF_CONTAINED_PREFIXES = (
    "-I", "-isystem", "-iquote", "-idirafter", "-MF", "-MT", "-MQ",
    "--include-directory=", "--include-directory-after=",
    "-fprofile-generate=", "-fprofile-use=",
    "-fprofile-instr-generate=", "-fprofile-instr-use=",
    "--system-header-prefix=", "--no-system-header-prefix=",
    "-std=", "--std=", "-mtune=",
    "-fvisibility=", "-fsanitize=", "-fno-sanitize-recover=", "-fdiagnostics-color=",
    "-fdiagnostics-format=", "-fmacro-prefix-map=", "-ffile-prefix-map=", "-fdebug-prefix-map=",
    "-Wno-", "-Werror=", "-Wformat=", "-Wimplicit-fallthrough=", "-Wframe-larger-than=",
    "-Wstrict-aliasing=", "-Wstack-usage=",
    "--param=", "-param=", "-gcc-toolchain=", "--gcc-toolchain=",
)

# Non-object/non-binary-producing informational or partial compiler/driver modes.
_NON_PRODUCING_MODES = frozenset({
    "-E", "--preprocess", "-fsyntax-only", "-fdriver-only", "-S", "-M", "-MM", "-###",
    "--version", "-version", "--help", "-help", "--help-hidden", "-help-hidden",
    "--target-help", "-dumpversion", "-dumpfullversion", "-dumpmachine", "-dumpspecs",
})

# Forwarded linker informational modes that never produce an output shared library.
_LINKER_INFO_FLAGS = frozenset({
    "--help", "-help", "--version", "-version", "-v", "-V", "--target-help",
})

# Linker flags (in -Wl, / -Xlinker) that unconditionally consume the NEXT forwarded token.
# NOTE: `--build-id` is intentionally NOT here: bare `--build-id` takes ZERO separate operands
# (optional style is joined `--build-id=<style>` only!).
_LINKER_REQUIRED_ARG_FLAGS = frozenset({
    "-o", "--output", "-Map", "--Map",
    "-soname", "--soname", "-h", "-rpath", "--rpath",
    "-rpath-link", "--rpath-link", "-z", "-u", "--undefined",
    "-e", "--entry", "--dynamic-linker", "-dynamic-linker",
    "-wrap", "--wrap", "--exclude-libs", "-exclude-libs",
    "--retain-symbols-file", "--export-dynamic-symbol", "--export-dynamic-symbol-list",
    "--plugin", "--plugin-opt", "-m", "--oformat", "--output-format",
    "--auxiliary", "--filter", "-F", "--out-implib", "--dependency-file",
})

# Explicit allowlist of zero-operand linker flags in -Wl, / -Xlinker.
_LINKER_ZERO_ARG_EXACT = frozenset({
    "--build-id", "--allow-shlib-undefined", "--no-allow-shlib-undefined",
    "--start-group", "--end-group", "-(", "-)",
    "--fatal-warnings", "--no-fatal-warnings",
    "--gc-sections", "--no-gc-sections",
    "--as-needed", "--no-as-needed",
    "--no-undefined", "--no-undefined-version", "--undefined-version",
    "--eh-frame-hdr", "--fix-cortex-a53-843419",
    "-Bsymbolic", "-Bsymbolic-functions",
    "--whole-archive", "--no-whole-archive",
    "--export-dynamic", "-E",
    "--rosegment", "--no-rosegment",
    "--warn-common", "--strip-all", "-s", "--strip-debug", "-S",
    "--shared", "-shared", "-pie", "--pic-executable",
    "-static", "-Bstatic", "-Bdynamic",
    "-O0", "-O1", "-O2", "-O3",
    "--icf=all", "--icf=safe", "--icf=none",
})

# Explicit allowlist of joined `=` linker option prefixes in -Wl, / -Xlinker.
_LINKER_JOINED_EQ_PREFIXES = (
    "--build-id=", "--unresolved-symbols=", "--wrap=", "--exclude-libs=",
    "--soname=", "-soname=", "--rpath=", "-rpath=", "--rpath-link=", "-rpath-link=",
    "--hash-style=", "--icf=", "--pack-dyn-relocs=", "--compress-debug-sections=",
    "--max-page-size=", "--common-page-size=", "--plugin-opt=", "-z=",
)

# Flags that select a non-default ABI, endianness, or target architecture.
_ARCH_OVERRIDE_EXACT = frozenset({
    "-m32", "-m64", "-mx32", "-m16", "-mthumb", "-marm",
    "-mbig-endian", "-EB", "-mbe8", "-mbe32", "-mlittle-endian", "-EL",
    "-mgeneral-regs-only",
})
_ARCH_OVERRIDE_PREFIXES = ("-march=", "-mabi=", "-mcpu=")
_ARCH_OVERRIDE_SEPARATE = frozenset({"-march", "-mabi", "-mcpu"})

# Linker binary basename validator (rejects archivers/ranlib/compilers passed to --ld-path / -fuse-ld).
_LINKER_BIN_RE = re.compile(
    r"^(?:ld|lld|ld\.lld|ld\.bfd|ld\.gold|mold|"
    r"[A-Za-z0-9_.-]+-(?:ld|lld|ld\.lld|ld\.bfd|ld\.gold))(?:\.[0-9]+|-[0-9]+)?$"
)


def is_linker_binary_name(exe_or_name: str) -> bool:
    """Return True iff `exe_or_name` names a real linker executable/flavor (never llvm-ar/clang/etc.)."""
    base = exe_or_name.rsplit("/", 1)[-1]
    return bool(_LINKER_BIN_RE.match(base))


@dataclass(frozen=True)
class ShellStage:
    argv: tuple[str, ...]
    unresolved_tokens: tuple[str, ...] = ()
    op: str = ""  # leading control operator before this stage: "", ";", "&&", "||", "|", "&"
    has_output_redirect: bool = False


def _scan_unresolved_shell_tokens(chunk: str) -> tuple[str, ...]:
    """Identify tokens containing unquoted or double-quoted shell expansion (`$` or `` ` ``).

    Single-quoted segments (`'$ORIGIN'`) and backslash-escaped `\\$` / `` \\` `` are literal
    and not flagged as unresolved shell expansions.
    """
    if "$" not in chunk and "`" not in chunk:
        return ()
    unresolved: list[str] = []
    cur: list[str] = []
    tok_has_exp = False
    in_sq = False
    in_dq = False
    i = 0
    n = len(chunk)

    def _flush() -> None:
        nonlocal cur, tok_has_exp
        if cur:
            if tok_has_exp:
                unresolved.append("".join(cur))
            cur = []
            tok_has_exp = False

    while i < n:
        ch = chunk[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            else:
                cur.append(ch)
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                nxt = chunk[i + 1]
                if nxt in ('"', "\\", "$", "`", "\n"):
                    cur.append(nxt)
                else:
                    cur.append(ch)
                    cur.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
            if ch == "`":
                tok_has_exp = True
                cur.append(ch)
                i += 1
                continue
            if ch == "$" and i + 1 < n and (
                chunk[i + 1] in ("{", "(", "@", "*", "#", "?", "$", "-", "!")
                or chunk[i + 1].isalnum()
                or chunk[i + 1] == "_"
            ):
                tok_has_exp = True
            cur.append(ch)
            i += 1
            continue
        # Unquoted
        if ch in (" ", "\t", "\r", "\n"):
            _flush()
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(chunk[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "`":
            tok_has_exp = True
            cur.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and (
            chunk[i + 1] in ("{", "(", "@", "*", "#", "?", "$", "-", "!", "'", '"')
            or chunk[i + 1].isalnum()
            or chunk[i + 1] == "_"
        ):
            tok_has_exp = True
        cur.append(ch)
        i += 1
    _flush()
    return tuple(unresolved)


def _chunk_has_output_redirect(chunk: str) -> bool:
    """Return True if `chunk` contains any unquoted shell output redirection (`>`, `>>`, `>|`)."""
    if ">" not in chunk:
        return False
    in_sq = False
    in_dq = False
    i = 0
    n = len(chunk)
    while i < n:
        ch = chunk[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == ">":
            return True
        i += 1
    return False


@lru_cache(maxsize=16384)
def _split_shell_stages_meta_cached(cmd_line: str) -> tuple[ShellStage, ...]:
    if not any(c in cmd_line for c in "'\"\\`#$&|;>\n"):
        toks = tuple(cmd_line.split())
        return (ShellStage(toks, (), "", False),) if toks else ()
    if cmd_line.startswith(": && ") and not any(c in cmd_line[5:] for c in "'\"\\`#$&|;>\n"):
        toks = tuple(cmd_line[5:].split())
        return (
            (ShellStage((":",), (), "", False), ShellStage(toks, (), "&&", False))
            if toks
            else (ShellStage((":",), (), "", False),)
        )

    n = len(cmd_line)
    chunks: list[tuple[str, str]] = []  # (leading_op, chunk)
    buf: list[str] = []
    cur_op = ""
    i = 0
    in_sq = False
    in_dq = False
    paren_depth = 0
    in_bt = False

    while i < n:
        ch = cmd_line[i]
        if in_sq:
            buf.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(cmd_line[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_bt:
            if ch == "\\" and i + 1 < n:
                buf.append(ch)
                buf.append(cmd_line[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == "`":
                in_bt = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                raise CommandParseError(f"trailing backslash in command: {cmd_line[:120]}")
            buf.append(ch)
            buf.append(cmd_line[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            buf.append(ch)
            i += 1
            continue
        if ch == "`":
            in_bt = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd_line[i + 1] == "(":
            paren_depth += 1
            buf.append("$(")
            i += 2
            continue
        if paren_depth > 0:
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch == "#" and (not buf or buf[-1] in (" ", "\t")):
            while i < n and cmd_line[i] != "\n":
                i += 1
            continue
        if cmd_line[i : i + 2] in ("&&", "||"):
            op = cmd_line[i : i + 2]
            chunk = "".join(buf).strip()
            if chunk:
                chunks.append((cur_op, chunk))
            cur_op = op
            buf = []
            i += 2
            continue
        # Preserve FD redirections (`2>&1`, `>&`, `<&`, `&>`, `&>>`) without splitting on `&`.
        if ch == "&":
            prev_ch = cmd_line[i - 1] if i > 0 else ""
            next_ch = cmd_line[i + 1] if i + 1 < n else ""
            if prev_ch in (">", "<") or next_ch == ">":
                buf.append(ch)
                i += 1
                continue
            chunk = "".join(buf).strip()
            if chunk:
                chunks.append((cur_op, chunk))
            cur_op = "&"
            buf = []
            i += 1
            continue
        if ch in (";", "|", "\n"):
            chunk = "".join(buf).strip()
            if chunk:
                chunks.append((cur_op, chunk))
            cur_op = ";" if ch == "\n" else ch
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1

    if in_sq or in_dq or in_bt or paren_depth != 0:
        raise CommandParseError(f"unbalanced quotes/substitution in command: {cmd_line[:120]}")
    tail = "".join(buf).strip()
    if tail:
        chunks.append((cur_op, tail))

    stages: list[ShellStage] = []
    for op, chunk in chunks:
        if "'" not in chunk and '"' not in chunk and "\\" not in chunk:
            toks = tuple(chunk.split())
        else:
            try:
                toks = tuple(shlex.split(chunk, posix=True))
            except ValueError as exc:
                raise CommandParseError(f"malformed shell stage: {exc}: {chunk[:120]}") from exc
        if toks:
            unresolved = _scan_unresolved_shell_tokens(chunk)
            stages.append(ShellStage(toks, unresolved, op, _chunk_has_output_redirect(chunk)))
    return tuple(stages)


@dataclass(frozen=True)
class UnwrappedCommand:
    argv: tuple[str, ...]
    used_exec: bool = False
    env_path_override: str | None = None
    env_path_unset: bool = False
    use_default_path: bool = False
    # Each entry: (wrapper_exe, path_override_at_step, path_unset_at_step, use_default_path_at_step)
    wrapper_steps: tuple[tuple[str, str | None, bool, bool], ...] = ()
    wrapper_error: str = ""


def unwrap_command_prefix_with_meta(tokens: list[str] | tuple[str, ...]) -> UnwrappedCommand:
    """Parse leading shell assignments, execution-preserving `env`, `exec`, `command`, and modeled build wrappers.

    - Preserves `used_exec` so callers can enforce POSIX process-replacement reachability.
    - Tracks command-scoped `PATH` override/unset (`PATH=...`, `env PATH=...`, `env -i`, `env -u PATH`)
      and POSIX default-path lookup (`command -p`).
    - Records every external wrapper binary (`env`, `ccache`, `sccache`, `time`) with its effective
      lookup context so callers verify wrapper existence/executability.
    - Fails closed (`wrapper_error != ""`) on non-allowlisted compiler environment overrides
      (e.g. `CCC_OVERRIDE_OPTIONS`, `CPATH`, `CCACHE_PREFIX`, `LD_PRELOAD`) and on informational
      or unmodeled wrapper options (`env --version`, `env -S`, `env -C`, `exec -a`, `command -v`,
      `ccache --version`, `taskset`, `nice`, `ionice`).
    """
    toks = list(tokens)
    i = 0
    n = len(toks)
    used_exec = False
    env_path_override: str | None = None
    env_path_unset = False
    use_default_path = False
    wrapper_steps: list[tuple[str, str | None, bool, bool]] = []

    def _err(msg: str, rest_idx: int) -> UnwrappedCommand:
        return UnwrappedCommand(
            tuple(toks[rest_idx:]),
            used_exec=used_exec,
            env_path_override=env_path_override,
            env_path_unset=env_path_unset,
            use_default_path=use_default_path,
            wrapper_steps=tuple(wrapper_steps),
            wrapper_error=msg,
        )

    while i < n:
        tok = toks[i]
        base = tok.rsplit("/", 1)[-1]
        if "=" in tok and not tok.startswith("-") and _ENV_IDENT_RE.match(tok):
            k, v = tok.split("=", 1)
            if k not in _HARMLESS_PRODUCER_ENV_VARS:
                return _err(f"disallowed compiler/build environment override: {k}", i)
            if k == "PATH":
                env_path_override = v
                env_path_unset = False
            i += 1
            continue
        if base == "exec":
            used_exec = True
            i += 1
            if i < n and toks[i] == "--":
                i += 1
            elif i < n and toks[i].startswith("-"):
                return _err(f"unsupported exec option: {toks[i]}", i)
            continue
        if base == "env":
            wrapper_steps.append((tok, env_path_override, env_path_unset, use_default_path))
            use_default_path = False
            i += 1
            while i < n:
                t = toks[i]
                if t == "--":
                    i += 1
                    break
                if t in ("-i", "--ignore-environment"):
                    env_path_override = None
                    env_path_unset = True
                    i += 1
                    continue
                if t in ("-u", "--unset"):
                    if i + 1 >= n:
                        return _err(f"missing operand for env {t}", n)
                    if toks[i + 1] == "PATH":
                        env_path_override = None
                        env_path_unset = True
                    i += 2
                    continue
                if t.startswith("-u") and len(t) > 2:
                    if t[2:] == "PATH":
                        env_path_override = None
                        env_path_unset = True
                    i += 1
                    continue
                if t.startswith("--unset="):
                    if t.split("=", 1)[1] == "PATH":
                        env_path_override = None
                        env_path_unset = True
                    i += 1
                    continue
                if t.startswith("-"):
                    return _err(f"unsupported env option: {t}", i)
                if "=" in t and _ENV_IDENT_RE.match(t):
                    k, v = t.split("=", 1)
                    if k not in _HARMLESS_PRODUCER_ENV_VARS:
                        return _err(f"disallowed compiler/build environment override: {k}", i)
                    if k == "PATH":
                        env_path_override = v
                        env_path_unset = False
                    i += 1
                    continue
                break
            continue
        if base == "command":
            i += 1
            while i < n and toks[i].startswith("-"):
                t = toks[i]
                if t == "--":
                    i += 1
                    break
                if t == "-p":
                    use_default_path = True
                    i += 1
                    continue
                return _err(f"unsupported command builtin option: {t}", i)
            continue
        if base in _WRAPPER_BINS:
            wrapper_steps.append((tok, env_path_override, env_path_unset, use_default_path))
            use_default_path = False
            i += 1
            if i < n and toks[i].startswith("-"):
                return _err(f"unsupported {base} wrapper option: {toks[i]}", i)
            continue
        break
    return UnwrappedCommand(
        tuple(toks[i:]),
        used_exec=used_exec,
        env_path_override=env_path_override,
        env_path_unset=env_path_unset,
        use_default_path=use_default_path,
        wrapper_steps=tuple(wrapper_steps),
        wrapper_error="",
    )


def unwrap_command_prefix(tokens: list[str] | tuple[str, ...]) -> list[str]:
    """Strip leading execution-preserving env assignments, env, ccache/sccache/distcc/time wrappers."""
    uw = unwrap_command_prefix_with_meta(tokens)
    if uw.wrapper_error:
        return []
    return list(uw.argv)


def stage_is_unconditionally_reachable(stages: list[ShellStage], target_idx: int) -> bool:
    """Return True iff `stages[target_idx]` executes unconditionally.

    Rejects `||`, `|`, `&`, `false && ...`, wrapper errors, early shell termination
    (`exit`, `return`), and process replacement (`exec ...`) in any preceding stage.
    """
    if target_idx < 0 or target_idx >= len(stages):
        return False
    prev_statically_false = False
    for idx in range(target_idx + 1):
        st = stages[idx]
        if idx > 0:
            if st.op in ("||", "|", "&"):
                return False
            if st.op == "&&" and prev_statically_false:
                return False
            if st.op == ";":
                prev_statically_false = False
        uw = unwrap_command_prefix_with_meta(st.argv)
        if uw.wrapper_error:
            return False
        head = uw.argv[0].rsplit("/", 1)[-1] if uw.argv else ""
        if idx < target_idx:
            if uw.used_exec:
                return False
            if head in ("exit", "return"):
                return False
        if head == "false":
            prev_statically_false = True
        elif head in (":", "true"):
            prev_statically_false = False
        else:
            prev_statically_false = False
    return True


def is_safe_producer_aux_stage(stage: ShellStage) -> bool:
    """Return True iff a non-compiler/non-archiver stage on a producer edge is a known harmless CMake/shell step."""
    if stage.has_output_redirect or stage.unresolved_tokens:
        return False
    uw = unwrap_command_prefix_with_meta(stage.argv)
    if uw.wrapper_error or uw.used_exec:
        return False
    if not uw.argv:
        return True
    head = uw.argv[0].rsplit("/", 1)[-1]
    if head in (":", "true"):
        return True
    if head == "cd" and len(uw.argv) == 2 and not uw.argv[1].startswith("-"):
        return True
    if head == "mkdir":
        return True
    if head == "cmake" and len(uw.argv) >= 3 and uw.argv[1] == "-E":
        if uw.argv[2] in ("cmake_transform_depfile", "make_directory", "echo"):
            return True
    return False


def compute_stage_cwd(stages: list[ShellStage], target_idx: int, initial_cwd: Path) -> Path:
    """Compute effective working directory for `stages[target_idx]` following preceding safe `cd` steps."""
    cwd = initial_cwd.resolve()
    for idx in range(min(target_idx, len(stages))):
        uw = unwrap_command_prefix_with_meta(stages[idx].argv)
        if not uw.wrapper_error and not uw.used_exec and uw.argv:
            head = uw.argv[0].rsplit("/", 1)[-1]
            if head == "cd" and len(uw.argv) == 2 and not uw.argv[1].startswith("-"):
                dest = Path(uw.argv[1])
                cwd = dest.resolve() if dest.is_absolute() else (cwd / dest).resolve()
    return cwd


def _posix_default_path() -> str:
    try:
        val = os.confstr("CS_PATH")
        if val:
            return val
    except (AttributeError, ValueError, OSError):
        pass
    return "/bin:/usr/bin"


def resolve_stage_executable(
    raw_exe: str,
    cwd: Path,
    env_path_override: str | None = None,
    env_path_unset: bool = False,
    inherited_path: str | None = None,
    use_default_path: bool = False,
) -> tuple[Path | None, str]:
    """Resolve an executable using the command's own cwd, PATH, and POSIX `command -p` semantics.

    Relative entries in PATH (including empty `""` / `"."` / `"../bin"`) are resolved against
    `cwd` rather than the inspector process's working directory.
    Returns `(resolved_path, "")` on success, or `(None, inspection_error)` if the executable
    is missing, non-executable, or unresolvable.
    """
    if not raw_exe:
        return None, "empty executable path"
    if "/" in raw_exe:
        cand = Path(raw_exe) if Path(raw_exe).is_absolute() else (cwd / raw_exe)
        if not cand.is_file() or not os.access(cand, os.X_OK):
            return None, f"explicit executable missing or not executable: {cand}"
        return cand.resolve(), ""
    if use_default_path:
        search_path = _posix_default_path()
    else:
        if env_path_unset:
            return None, f"bare executable {raw_exe!r} cannot be resolved with unset PATH"
        search_path = (
            env_path_override
            if env_path_override is not None
            else (inherited_path if inherited_path is not None else os.environ.get("PATH", ""))
        )
    if not search_path:
        return None, f"bare executable {raw_exe!r} has empty effective PATH"
    for entry in search_path.split(os.pathsep):
        if not entry:
            search_dir = cwd
        else:
            p = Path(entry)
            search_dir = p if p.is_absolute() else (cwd / p)
        cand = search_dir / raw_exe
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve(), ""
    return None, f"bare executable {raw_exe!r} not found in effective PATH"


def split_shell_stages_with_meta(cmd_line: str) -> list[ShellStage]:
    """Split a shell command line into ordered `ShellStage`s with unresolved-expansion metadata."""
    return list(_split_shell_stages_meta_cached(cmd_line))


def split_shell_stages(cmd_line: str) -> list[list[str]]:
    """Split a shell command line on unquoted &&, ||, ;, |, or newline into shlex argv lists."""
    return [list(stage.argv) for stage in _split_shell_stages_meta_cached(cmd_line)]


def is_compiler_binary(exe: str) -> bool:
    base = exe.rsplit("/", 1)[-1]
    return base in _COMPILER_NAMES or bool(_COMPILER_SUFFIX_RE.search(base))


def is_c_compiler_binary(exe: str) -> bool:
    base = exe.rsplit("/", 1)[-1]
    if "++" in base:
        return False
    return is_compiler_binary(exe)


def is_archiver_binary(exe: str) -> bool:
    base = exe.rsplit("/", 1)[-1]
    return bool(_ARCHIVER_RE.search(base))


def is_ranlib_binary(exe: str) -> bool:
    base = exe.rsplit("/", 1)[-1]
    return bool(_RANLIB_RE.search(base))


@dataclass
class ArchiveOp:
    kind: str  # "replace", "append", "index", "remove_file", "unsupported"
    archive_paths: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    nested_archives: list[str] = field(default_factory=list)
    ordered_inputs: list[tuple[str, str]] = field(default_factory=list)  # ("obj"|"arc", raw_path)
    detail: str = ""
    executable: str = ""
    env_path_override: str | None = None
    env_path_unset: bool = False
    use_default_path: bool = False
    wrapper_steps: tuple[tuple[str, str | None, bool, bool], ...] = ()


def parse_archiver_command(tokens: list[str] | tuple[str, ...]) -> ArchiveOp | None:
    """Classify an unwrapped shell stage as an archive creation/append/index/removal operation."""
    uw = unwrap_command_prefix_with_meta(tokens)
    if uw.wrapper_error:
        return ArchiveOp(kind="unsupported", detail=uw.wrapper_error)
    unwrapped = list(uw.argv)
    if not unwrapped:
        return None
    exe = unwrapped[0]
    base = exe.rsplit("/", 1)[-1]
    if base == "rm":
        arcs = [t for t in unwrapped[1:] if not t.startswith("-") and t.endswith(".a")]
        if arcs:
            return ArchiveOp(
                kind="remove_file", archive_paths=arcs, executable=exe,
                env_path_override=uw.env_path_override, env_path_unset=uw.env_path_unset,
                use_default_path=uw.use_default_path, wrapper_steps=uw.wrapper_steps,
            )
        return None
    if base == "cmake" and len(unwrapped) >= 4 and unwrapped[1] == "-E" and unwrapped[2] in ("rm", "remove"):
        arcs = [t for t in unwrapped[3:] if not t.startswith("-") and t.endswith(".a")]
        if arcs:
            return ArchiveOp(
                kind="remove_file", archive_paths=arcs, executable=exe,
                env_path_override=uw.env_path_override, env_path_unset=uw.env_path_unset,
                use_default_path=uw.use_default_path, wrapper_steps=uw.wrapper_steps,
            )
        return None
    if is_ranlib_binary(exe):
        for t in unwrapped[1:]:
            if t in ("--version", "-V", "--help", "-h") or (t.startswith("-") and t not in ("-D", "-U", "--")):
                return ArchiveOp(kind="unsupported", detail=f"unsupported ranlib option {t}", executable=exe)
        arcs = [t for t in unwrapped[1:] if not t.startswith("-") and t.endswith(".a")]
        if arcs:
            return ArchiveOp(
                kind="index",
                archive_paths=arcs,
                executable=exe,
                env_path_override=uw.env_path_override,
                env_path_unset=uw.env_path_unset,
                use_default_path=uw.use_default_path,
                wrapper_steps=uw.wrapper_steps,
            )
        return ArchiveOp(kind="unsupported", detail="ranlib without archive operand", executable=exe)
    if not is_archiver_binary(exe):
        return None
    args = unwrapped[1:]
    if not args:
        return ArchiveOp(kind="unsupported", detail="ar without arguments", executable=exe)
    for t in args:
        if t in ("--version", "-V", "--help", "-h"):
            return ArchiveOp(kind="unsupported", detail=f"informational ar option {t}", executable=exe)
    idx = 0
    keyletters = ""
    while idx < len(args):
        t = args[idx]
        if t.startswith("--"):
            return ArchiveOp(kind="unsupported", detail=f"unmodeled ar long option {t}", executable=exe)
        keyletters = t.lstrip("-")
        idx += 1
        break
    if not keyletters:
        return ArchiveOp(kind="unsupported", detail="ar missing keyletters", executable=exe)
    # Strict per-keyletter allowlist: rejects informational `V` (`ar qcV`), `h`, `t`, `p`, `x`,
    # `m`, `d`, `M`, `T`, `a`, `b`, `i`, `N`, `f`, and any unknown modifier!
    bad_letters = [ch for ch in keyletters if ch not in _SAFE_AR_KEYLETTERS]
    if bad_letters:
        return ArchiveOp(
            kind="unsupported",
            detail=f"unsupported ar keyletter(s) {''.join(bad_letters)!r} in '{keyletters}'",
            executable=exe,
        )
    if "r" in keyletters and "q" in keyletters:
        return ArchiveOp(kind="unsupported", detail=f"ambiguous ar keyletters '{keyletters}'", executable=exe)
    rest_raw = args[idx:]
    for t in rest_raw:
        if t.startswith("-"):
            return ArchiveOp(kind="unsupported", detail=f"unexpected ar flag after keyletters: {t}", executable=exe)
    if not rest_raw:
        return ArchiveOp(kind="unsupported", detail=f"ar '{keyletters}' missing archive path", executable=exe)
    arc_path = rest_raw[0]
    if not arc_path.endswith(".a"):
        return ArchiveOp(kind="unsupported", detail=f"ar target is not .a: {arc_path}", executable=exe)
    raw_members = rest_raw[1:]
    members: list[str] = []
    nested: list[str] = []
    ordered_inputs: list[tuple[str, str]] = []
    for m in raw_members:
        if m.endswith(".o"):
            members.append(m)
            ordered_inputs.append(("obj", m))
        elif m.endswith(".a"):
            nested.append(m)
            ordered_inputs.append(("arc", m))
        else:
            return ArchiveOp(
                kind="unsupported",
                archive_paths=[arc_path],
                detail=f"unexpected non-object archive input: {m}",
                executable=exe,
            )
    if "r" in keyletters:
        return ArchiveOp(
            kind="replace",
            archive_paths=[arc_path],
            members=members,
            nested_archives=nested,
            ordered_inputs=ordered_inputs,
            executable=exe,
            env_path_override=uw.env_path_override,
            env_path_unset=uw.env_path_unset,
            use_default_path=uw.use_default_path,
            wrapper_steps=uw.wrapper_steps,
        )
    if "q" in keyletters:
        return ArchiveOp(
            kind="append",
            archive_paths=[arc_path],
            members=members,
            nested_archives=nested,
            ordered_inputs=ordered_inputs,
            executable=exe,
            env_path_override=uw.env_path_override,
            env_path_unset=uw.env_path_unset,
            use_default_path=uw.use_default_path,
            wrapper_steps=uw.wrapper_steps,
        )
    if "s" in keyletters and not raw_members:
        return ArchiveOp(
            kind="index",
            archive_paths=[arc_path],
            executable=exe,
            env_path_override=uw.env_path_override,
            env_path_unset=uw.env_path_unset,
            use_default_path=uw.use_default_path,
            wrapper_steps=uw.wrapper_steps,
        )
    return ArchiveOp(
        kind="unsupported",
        archive_paths=[arc_path],
        detail=f"unmodeled ar op '{keyletters}'",
        executable=exe,
    )


def simulate_archive_ops(
    ops: list[tuple[ArchiveOp, Path]],
    target_norm: str,
    norm_fn,
    *,
    require_reset: bool = True,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Simulate exact ordered GNU ar membership (requiring proven clean state & pre-op replace matching).

    - Starts with unknown prior archive state (`known_empty = False`) because warm build directories
      may retain pre-existing `.a` members on disk; requires a proven `remove_file` (`rm`/`cmake -E rm`)
      before accepting `append`/`replace` when `require_reset=True`.
    - For GNU `ar r`, replacement matches ONLY pre-operation members (not duplicates added earlier in
      the same `ar r` invocation), faithfully matching GNU binutils `ar 2.40` behavior.
    """
    entries: list[tuple[str, str]] = []
    errors: list[str] = []
    known_empty = not require_reset
    for op, cwd in ops:
        norm_arcs = [norm_fn(a, cwd) for a in op.archive_paths]
        if op.kind == "unsupported":
            errors.append(op.detail or "unsupported archive op")
            continue
        if target_norm not in norm_arcs:
            continue
        if op.kind == "remove_file":
            entries = []
            known_empty = True
            continue
        if op.kind == "index":
            continue
        if not known_empty:
            errors.append(
                f"archive '{target_norm}' updated without prior removal/reset (unknown initial members)"
            )
            known_empty = True
        if op.kind == "append":
            for mkind, mraw in op.ordered_inputs:
                entries.append((mkind, norm_fn(mraw, cwd)))
        elif op.kind == "replace":
            pre_len = len(entries)
            replaced_positions: set[int] = set()
            for mkind, mraw in op.ordered_inputs:
                mnorm = norm_fn(mraw, cwd)
                mbase = mnorm.rsplit("/", 1)[-1]
                replaced = False
                for pos in range(pre_len):
                    if pos in replaced_positions:
                        continue
                    if entries[pos][1].rsplit("/", 1)[-1] == mbase:
                        entries[pos] = (mkind, mnorm)
                        replaced_positions.add(pos)
                        replaced = True
                        break
                if not replaced:
                    entries.append((mkind, mnorm))
    return entries, errors


@dataclass
class DriverAudit:
    argv: list[str]
    executable: str
    macro_ops: list[tuple[str, str]] = field(default_factory=list)
    sysroots: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    forced_includes: list[str] = field(default_factory=list)
    response_files: list[str] = field(default_factory=list)
    linker_args: list[str] = field(default_factory=list)
    linker_sysroots: list[str] = field(default_factory=list)
    linker_selectors: list[tuple[str, str]] = field(default_factory=list)
    library_selectors: list[str] = field(default_factory=list)
    library_search_dirs: list[str] = field(default_factory=list)
    linker_input_flags: list[str] = field(default_factory=list)
    arch_overrides: list[str] = field(default_factory=list)
    lang_overrides: list[str] = field(default_factory=list)
    driver_modes: list[str] = field(default_factory=list)
    opaque_forwarded: list[str] = field(default_factory=list)
    ambiguous_macro_flags: list[str] = field(default_factory=list)
    unknown_flags: list[str] = field(default_factory=list)
    unresolved_shell_tokens: list[str] = field(default_factory=list)
    output_paths: list[str] = field(default_factory=list)
    object_inputs: list[str] = field(default_factory=list)
    archive_inputs: list[str] = field(default_factory=list)
    shared_lib_inputs: list[str] = field(default_factory=list)
    source_inputs: list[str] = field(default_factory=list)
    other_positional_inputs: list[str] = field(default_factory=list)
    is_compile_only: bool = False
    is_shared: bool = False
    has_dry_run_mode: bool = False
    dry_run_flags: list[str] = field(default_factory=list)
    has_linker_info_mode: bool = False
    wrapper_errors: list[str] = field(default_factory=list)
    env_path_override: str | None = None
    env_path_unset: bool = False
    use_default_path: bool = False
    wrapper_steps: tuple[tuple[str, str | None, bool, bool], ...] = ()
    used_exec: bool = False

    def is_effective_c_frontend(self) -> bool:
        """Return True iff driver binary + `--driver-mode` + `-x` select a pure C frontend."""
        if not is_c_compiler_binary(self.executable):
            return False
        for mode in self.driver_modes:
            if mode.lower() not in ("gcc", "cc", "c"):
                return False
        for lang in self.lang_overrides:
            if lang not in ("c", "none"):
                return False
        return True


def _split_csv_escaped(raw: str) -> list[str]:
    """Split comma-separated forwarded arguments while PRESERVING empty fields (`""`)."""
    return raw.split(",")


def _consume_forwarded_stream(seq: list[str], audit: DriverAudit, *, kind: str) -> None:
    """Inspect a forwarded argument stream (`linker`, `preproc`, `clang`, or `assembler`) with barriers."""
    for tok in seq:
        if tok == _STREAM_BARRIER:
            continue
        if tok.startswith("@") and len(tok) > 1:
            audit.response_files.append(tok[1:])

    i = 0
    n = len(seq)
    while i < n:
        tok = seq[i]
        if tok == _STREAM_BARRIER:
            i += 1
            continue
        if tok.startswith("@") and len(tok) > 1:
            i += 1
            continue
        if tok == "":
            audit.opaque_forwarded.append(f"{kind}:<empty>")
            i += 1
            continue

        def _has_adj_arg() -> bool:
            return i + 1 < n and seq[i + 1] != _STREAM_BARRIER

        if kind == "assembler":
            if tok in _ASSEMBLER_INFO_FLAGS or tok.startswith("--print-"):
                audit.has_dry_run_mode = True
                audit.dry_run_flags.append(f"-Wa,{tok}")
            elif tok in _SAFE_ASSEMBLER_FLAGS:
                pass
            else:
                audit.opaque_forwarded.append(f"assembler:{tok}")
            i += 1
            continue

        if kind == "linker":
            audit.linker_args.append(tok)
            if tok in _LINKER_INFO_FLAGS or tok.startswith("--print-"):
                audit.has_linker_info_mode = True
                audit.dry_run_flags.append(f"-Wl,{tok}")
                i += 1
                continue
            if tok in ("-EB", "--be8", "-EL"):
                audit.arch_overrides.append(f"-Wl,{tok}")
                i += 1
                continue
            if tok.startswith("--sysroot="):
                audit.linker_sysroots.append(tok.split("=", 1)[1])
            elif tok == "--sysroot":
                if not _has_adj_arg():
                    audit.opaque_forwarded.append(f"linker:separated-flag:{tok}")
                    i += 1
                    continue
                audit.linker_sysroots.append(seq[i + 1])
                audit.linker_args.append(seq[i + 1])
                i += 2
                continue
            elif tok in ("-l", "--library"):
                if not _has_adj_arg():
                    audit.opaque_forwarded.append(f"linker:separated-flag:{tok}")
                    i += 1
                    continue
                audit.linker_args.append(seq[i + 1])
                audit.library_selectors.append(seq[i + 1])
                i += 2
                continue
            elif tok.startswith("-l") and len(tok) > 2:
                audit.library_selectors.append(tok[2:])
            elif tok.startswith("--library="):
                audit.library_selectors.append(tok.split("=", 1)[1])
            elif tok in ("-L", "--library-path"):
                if not _has_adj_arg():
                    audit.opaque_forwarded.append(f"linker:separated-flag:{tok}")
                    i += 1
                    continue
                audit.linker_args.append(seq[i + 1])
                audit.library_search_dirs.append(seq[i + 1])
                i += 2
                continue
            elif tok.startswith("-L") and len(tok) > 2:
                audit.library_search_dirs.append(tok[2:])
            elif tok.startswith("--library-path="):
                audit.library_search_dirs.append(tok.split("=", 1)[1])
            elif tok in ("-T", "--script", "-script", "--just-symbols", "-just-symbols",
                         "-R", "--version-script", "-version-script",
                         "--dynamic-list", "-dynamic-list", "--defsym", "-defsym"):
                if not _has_adj_arg():
                    audit.opaque_forwarded.append(f"linker:separated-flag:{tok}")
                    i += 1
                    continue
                audit.linker_args.append(seq[i + 1])
                audit.linker_input_flags.append(f"{tok} {seq[i + 1]}")
                i += 2
                continue
            elif tok.startswith(("-T", "--script=", "--just-symbols=", "--version-script=",
                                 "--dynamic-list=", "--defsym=")) and len(tok) > 2:
                audit.linker_input_flags.append(tok)
            elif tok in _LINKER_REQUIRED_ARG_FLAGS:
                if not _has_adj_arg():
                    audit.opaque_forwarded.append(f"linker:separated-flag:{tok}")
                    i += 1
                    continue
                audit.linker_args.append(seq[i + 1])
                if tok in ("-o", "--output"):
                    audit.output_paths.append(seq[i + 1])
                i += 2
                continue
            elif tok.startswith("-o") and len(tok) > 2:
                audit.output_paths.append(tok[2:])
            elif tok.startswith("--output="):
                audit.output_paths.append(tok.split("=", 1)[1])
            elif tok in _LINKER_ZERO_ARG_EXACT or tok.startswith(_LINKER_JOINED_EQ_PREFIXES):
                pass
            elif not tok.startswith("-"):
                _classify_positional_input(tok, audit)
            else:
                audit.opaque_forwarded.append(f"linker:{tok}")
            i += 1
            continue

        # Preprocessor / Clang frontend forwarded options
        if tok == "-D":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.macro_ops.append(("D", seq[i + 1]))
            i += 2
            continue
        if tok.startswith("-D") and len(tok) > 2:
            audit.macro_ops.append(("D", tok[2:]))
            i += 1
            continue
        if tok == "--define-macro":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.macro_ops.append(("D", seq[i + 1]))
            i += 2
            continue
        if tok.startswith("--define-macro="):
            audit.macro_ops.append(("D", tok.split("=", 1)[1]))
            i += 1
            continue
        if tok == "-U":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.macro_ops.append(("U", seq[i + 1]))
            i += 2
            continue
        if tok.startswith("-U") and len(tok) > 2:
            audit.macro_ops.append(("U", tok[2:]))
            i += 1
            continue
        if tok == "--undefine-macro":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.macro_ops.append(("U", seq[i + 1]))
            i += 2
            continue
        if tok.startswith("--undefine-macro="):
            audit.macro_ops.append(("U", tok.split("=", 1)[1]))
            i += 1
            continue

        # Sysroot inside forwarded -Wp, / -Xpreprocessor / -Xclang
        if tok == "--sysroot":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.sysroots.append(seq[i + 1])
            i += 2
            continue
        if tok.startswith("--sysroot="):
            audit.sysroots.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "-isysroot":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.sysroots.append(seq[i + 1])
            i += 2
            continue
        if tok.startswith("-isysroot="):
            audit.sysroots.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-isysroot") and len(tok) > len("-isysroot"):
            audit.sysroots.append(tok[len("-isysroot"):])
            i += 1
            continue

        # Target triple inside -Xclang
        if kind == "clang" and tok in ("-triple", "--target", "-target"):
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.targets.append(seq[i + 1])
            i += 2
            continue
        if kind == "clang" and (tok.startswith("-triple=") or tok.startswith("--target=")):
            audit.targets.append(tok.split("=", 1)[1])
            i += 1
            continue

        # Language override inside -Xclang
        if kind == "clang" and tok == "-x":
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.lang_overrides.append(seq[i + 1])
            i += 2
            continue

        # Forced includes / imacros / PCH (separated, `=`, and joined `-include...`/`--include...`)
        if tok in ("-include", "--include", "-imacros", "--imacros", "-include-pch", "--include-pch"):
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            audit.forced_includes.append(f"{tok} {seq[i + 1]}")
            i += 2
            continue
        if tok.startswith(("-include=", "--include=", "-imacros=", "--imacros=", "-include-pch=", "--include-pch=")):
            audit.forced_includes.append(tok)
            i += 1
            continue
        if (
            (tok.startswith("-include") and len(tok) > len("-include"))
            or (
                tok.startswith("--include")
                and len(tok) > len("--include")
                and not tok.startswith(("--include-directory", "--include-prefix", "--include-with-prefix", "--include-barrier"))
            )
            or (tok.startswith("-imacros") and len(tok) > len("-imacros"))
            or (tok.startswith("--imacros") and len(tok) > len("--imacros"))
        ):
            audit.forced_includes.append(tok)
            i += 1
            continue

        # Known harmless forwarded preprocessor flags vs value-taking flags vs opaque flags.
        # NOTE: `-MD` and `-MMD` in forwarded `-Wp,`/`-Xpreprocessor` consume the next depfile token!
        if tok in _HARMLESS_PREPROC_EXACT:
            i += 1
            continue
        if tok in _PREPROC_VALUE_FLAGS:
            if not _has_adj_arg():
                audit.opaque_forwarded.append(f"{kind}:separated-flag:{tok}")
                i += 1
                continue
            i += 2
            continue
        if tok.startswith(_HARMLESS_PREPROC_JOINED_PREFIXES):
            i += 1
            continue
        audit.opaque_forwarded.append(f"{kind}:{tok}")
        i += 1


def _classify_positional_input(tok: str, audit: DriverAudit) -> None:
    if tok.endswith(".o") or tok.endswith(".obj"):
        audit.object_inputs.append(tok)
    elif tok.endswith(".a"):
        audit.archive_inputs.append(tok)
    elif tok.endswith(".so") or ".so." in tok.rsplit("/", 1)[-1]:
        audit.shared_lib_inputs.append(tok)
    else:
        dot = tok.rfind(".")
        suffix = tok[dot:] if dot >= 0 else ""
        if suffix in _SOURCE_SUFFIXES:
            audit.source_inputs.append(tok)
        else:
            audit.other_positional_inputs.append(tok)


@lru_cache(maxsize=16384)
def _normalize_driver_args_cached(
    tokens: tuple[str, ...],
    unresolved_tokens: tuple[str, ...],
) -> DriverAudit:
    """Cached implementation of `normalize_driver_args` (callers treat `DriverAudit` as read-only)."""
    return _normalize_driver_args_impl(tokens, unresolved_tokens)


def normalize_driver_args(
    tokens: list[str] | tuple[str, ...],
    *,
    unresolved_tokens: tuple[str, ...] | list[str] = (),
) -> DriverAudit:
    """Parse compiler/linker argv into a single normalized `DriverAudit` with full operand ownership."""
    return _normalize_driver_args_cached(tuple(tokens), tuple(unresolved_tokens))


def _normalize_driver_args_impl(
    tokens: tuple[str, ...],
    unresolved_tokens: tuple[str, ...],
) -> DriverAudit:
    uw = unwrap_command_prefix_with_meta(tokens)
    unwrapped = list(uw.argv) if not uw.wrapper_error else []
    exe = unwrapped[0] if unwrapped else ""
    audit = DriverAudit(
        argv=unwrapped,
        executable=exe,
        unresolved_shell_tokens=list(unresolved_tokens),
        wrapper_errors=[uw.wrapper_error] if uw.wrapper_error else [],
        env_path_override=uw.env_path_override,
        env_path_unset=uw.env_path_unset,
        use_default_path=uw.use_default_path,
        wrapper_steps=uw.wrapper_steps,
        used_exec=uw.used_exec,
    )
    if not unwrapped:
        return audit

    # GCC/Clang expand `@response-file` operands BEFORE option-operand binding (so `-D @rsp` expands!).
    for tok in unwrapped[1:]:
        if tok.startswith("@") and len(tok) > 1:
            audit.response_files.append(tok[1:])

    linker_stream: list[str] = []
    preproc_stream: list[str] = []
    clang_stream: list[str] = []
    asm_stream: list[str] = []

    def _insert_barriers(*, skip: str = "") -> None:
        if skip != "linker" and linker_stream and linker_stream[-1] != _STREAM_BARRIER:
            linker_stream.append(_STREAM_BARRIER)
        if skip != "preproc" and preproc_stream and preproc_stream[-1] != _STREAM_BARRIER:
            preproc_stream.append(_STREAM_BARRIER)
        if skip != "clang" and clang_stream and clang_stream[-1] != _STREAM_BARRIER:
            clang_stream.append(_STREAM_BARRIER)

    i = 1
    n = len(unwrapped)
    end_of_opts = False
    while i < n:
        tok = unwrapped[i]
        if end_of_opts:
            _insert_barriers()
            _classify_positional_input(tok, audit)
            i += 1
            continue
        if tok == "--":
            _insert_barriers()
            end_of_opts = True
            i += 1
            continue
        if tok.startswith("@") and len(tok) > 1:
            _insert_barriers()
            i += 1
            continue

        # Forwarded options: adjacent forwarded options of the same kind merge cleanly
        # (`-Wl,--sysroot -Wl,/other`, `-Xclang -D -Xclang FOO=1`), while any intervening
        # non-matching driver token inserts `_STREAM_BARRIER` so separated pairs like
        # `-Wl,-rpath -lpthread -Wl,<lib>` cannot silently consume across driver tokens!
        if tok.startswith("-Wp,"):
            _insert_barriers(skip="preproc")
            preproc_stream.extend(_split_csv_escaped(tok[4:]))
            i += 1
            continue
        if tok == "-Xpreprocessor" and i + 1 < n:
            _insert_barriers(skip="preproc")
            preproc_stream.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-Xpreprocessor="):
            _insert_barriers(skip="preproc")
            preproc_stream.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "-Xclang" and i + 1 < n:
            _insert_barriers(skip="clang")
            clang_stream.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-Xclang="):
            _insert_barriers(skip="clang")
            clang_stream.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-Wl,"):
            _insert_barriers(skip="linker")
            linker_stream.extend(_split_csv_escaped(tok[4:]))
            i += 1
            continue
        if tok == "-Xlinker" and i + 1 < n:
            _insert_barriers(skip="linker")
            linker_stream.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-Xlinker="):
            _insert_barriers(skip="linker")
            linker_stream.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "-Xassembler" and i + 1 < n:
            _insert_barriers()
            asm_stream.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-Xassembler="):
            _insert_barriers()
            asm_stream.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-Wa,"):
            _insert_barriers()
            asm_stream.extend(_split_csv_escaped(tok[4:]))
            i += 1
            continue

        _insert_barriers()

        # Compile/link/dry-run modes
        if tok == "-c":
            audit.is_compile_only = True
            i += 1
            continue
        if tok in ("-shared", "--shared"):
            audit.is_shared = True
            i += 1
            continue
        if tok in _NON_PRODUCING_MODES or tok.startswith("-print-") or tok.startswith("--print-"):
            audit.has_dry_run_mode = True
            audit.dry_run_flags.append(tok)
            i += 1
            continue

        # Driver mode (`--driver-mode=g++` / `-driver-mode=g++`)
        if tok in ("--driver-mode", "-driver-mode") and i + 1 < n:
            audit.driver_modes.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith(("--driver-mode=", "-driver-mode=")):
            audit.driver_modes.append(tok.split("=", 1)[1])
            i += 1
            continue

        # Output path (`-o` / `--output`)
        if tok in ("-o", "--output") and i + 1 < n:
            audit.output_paths.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-o") and len(tok) > 2:
            audit.output_paths.append(tok[2:])
            i += 1
            continue
        if tok.startswith("--output="):
            audit.output_paths.append(tok.split("=", 1)[1])
            i += 1
            continue

        # Language override (`-x <lang>`, `-x<lang>`, `--language <lang>`, `--language=<lang>`)
        if tok in ("-x", "--language") and i + 1 < n:
            audit.lang_overrides.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-x") and len(tok) > 2:
            audit.lang_overrides.append(tok[2:])
            i += 1
            continue
        if tok.startswith("--language="):
            audit.lang_overrides.append(tok.split("=", 1)[1])
            i += 1
            continue

        # Library selectors & search dirs (`-l`, `--library`, `-L`, `--library-path`)
        if tok in ("-l", "--library") and i + 1 < n:
            audit.library_selectors.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-l") and len(tok) > 2:
            audit.library_selectors.append(tok[2:])
            i += 1
            continue
        if tok.startswith("--library="):
            audit.library_selectors.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in ("-L", "--library-path") and i + 1 < n:
            audit.library_search_dirs.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-L") and len(tok) > 2:
            audit.library_search_dirs.append(tok[2:])
            i += 1
            continue
        if tok.startswith("--library-path="):
            audit.library_search_dirs.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok in ("-T", "--script", "-script", "--just-symbols", "-just-symbols",
                   "-R", "--version-script", "-version-script",
                   "--dynamic-list", "-dynamic-list", "--defsym", "-defsym") and i + 1 < n:
            audit.linker_input_flags.append(f"{tok} {unwrapped[i + 1]}")
            i += 2
            continue
        if tok.startswith(("-T", "--script=", "--just-symbols=", "--version-script=",
                           "--dynamic-list=", "--defsym=")) and len(tok) > 2:
            audit.linker_input_flags.append(tok)
            i += 1
            continue

        # Direct macro definitions & undefinitions
        if tok == "-D" and i + 1 < n:
            audit.macro_ops.append(("D", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("-D") and len(tok) > 2:
            audit.macro_ops.append(("D", tok[2:]))
            i += 1
            continue
        if tok == "--define-macro" and i + 1 < n:
            audit.macro_ops.append(("D", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("--define-macro="):
            audit.macro_ops.append(("D", tok.split("=", 1)[1]))
            i += 1
            continue
        if tok == "-U" and i + 1 < n:
            audit.macro_ops.append(("U", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("-U") and len(tok) > 2:
            audit.macro_ops.append(("U", tok[2:]))
            i += 1
            continue
        if tok == "--undefine-macro" and i + 1 < n:
            audit.macro_ops.append(("U", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("--undefine-macro="):
            audit.macro_ops.append(("U", tok.split("=", 1)[1]))
            i += 1
            continue

        # Sysroots (all GCC/Clang spellings)
        if tok == "--sysroot" and i + 1 < n:
            audit.sysroots.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("--sysroot="):
            audit.sysroots.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok == "-isysroot" and i + 1 < n:
            audit.sysroots.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("-isysroot="):
            audit.sysroots.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-isysroot") and len(tok) > len("-isysroot"):
            audit.sysroots.append(tok[len("-isysroot"):])
            i += 1
            continue

        # Target triples (all Clang spellings)
        if tok in ("--target", "-target") and i + 1 < n:
            audit.targets.append(unwrapped[i + 1])
            i += 2
            continue
        if tok.startswith("--target="):
            audit.targets.append(tok.split("=", 1)[1])
            i += 1
            continue
        if tok.startswith("-target="):
            audit.targets.append(tok.split("=", 1)[1])
            i += 1
            continue

        # Driver linker selectors (`-fuse-ld=`, `--ld-path=`, `-B`)
        if tok.startswith("-fuse-ld="):
            audit.linker_selectors.append(("-fuse-ld", tok.split("=", 1)[1]))
            i += 1
            continue
        if tok == "--ld-path" and i + 1 < n:
            audit.linker_selectors.append(("--ld-path", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("--ld-path="):
            audit.linker_selectors.append(("--ld-path", tok.split("=", 1)[1]))
            i += 1
            continue
        if tok == "-B" and i + 1 < n:
            audit.linker_selectors.append(("-B", unwrapped[i + 1]))
            i += 2
            continue
        if tok.startswith("-B") and len(tok) > 2:
            audit.linker_selectors.append(("-B", tok[2:]))
            i += 1
            continue

        # ABI / Architecture / Endianness overrides
        if tok in _ARCH_OVERRIDE_EXACT or tok.startswith(_ARCH_OVERRIDE_PREFIXES):
            audit.arch_overrides.append(tok)
            i += 1
            continue
        if tok in _ARCH_OVERRIDE_SEPARATE and i + 1 < n:
            audit.arch_overrides.append(f"{tok}={unwrapped[i + 1]}")
            i += 2
            continue
        if tok == "-arch" and i + 1 < n:
            audit.arch_overrides.append(f"-arch {unwrapped[i + 1]}")
            i += 2
            continue

        # Forced includes / imacros / PCH (separated, `=`, and joined `-include...`/`--include...`)
        # Checked AFTER `--include-directory*`? Handle `--include-directory*` / `--include-prefix*` explicitly first!
        if tok in ("-include", "--include", "-imacros", "--imacros", "-include-pch", "--include-pch") and i + 1 < n:
            audit.forced_includes.append(f"{tok} {unwrapped[i + 1]}")
            i += 2
            continue
        if tok.startswith(("-include=", "--include=", "-imacros=", "--imacros=", "-include-pch=", "--include-pch=")):
            audit.forced_includes.append(tok)
            i += 1
            continue
        if (
            (tok.startswith("-include") and len(tok) > len("-include"))
            or (
                tok.startswith("--include")
                and len(tok) > len("--include")
                and not tok.startswith(("--include-directory", "--include-prefix", "--include-with-prefix", "--include-barrier"))
            )
            or (tok.startswith("-imacros") and len(tok) > len("-imacros"))
            or (tok.startswith("--imacros") and len(tok) > len("--imacros"))
        ):
            audit.forced_includes.append(tok)
            i += 1
            continue

        # Opaque driver config/spec files that can inject hidden macros, sysroots, or link flags
        if tok in ("--config", "-specs") and i + 1 < n:
            audit.opaque_forwarded.append(f"driver:{tok} {unwrapped[i + 1]}")
            i += 2
            continue
        if tok.startswith(("--config=", "-specs=")):
            audit.opaque_forwarded.append(f"driver:{tok}")
            i += 1
            continue

        # Other known value-taking compiler/linker options: consume operand so it is NEVER
        # misinterpreted as a macro op (`-I -DSAKAMOTO...`, `-framework -DSAKAMOTO...`,
        # `-filelist -DSAKAMOTO...`, `--include-directory -DSAKAMOTO...`) or positional input!
        if tok in _DRIVER_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue

        # Strict allowlist check for remaining flags (NO broad `-f`/`-m`/`-W` zero-arg wildcards!):
        if tok.startswith("-"):
            if tok not in _KNOWN_ZERO_ARG_EXACT and not tok.startswith(_KNOWN_SELF_CONTAINED_PREFIXES):
                audit.unknown_flags.append(tok)
                if (
                    "=" not in tok
                    and i + 1 < n
                    and unwrapped[i + 1].startswith(("-D", "-U", "--define-macro", "--undefine-macro"))
                ):
                    audit.ambiguous_macro_flags.append(f"{tok} {unwrapped[i + 1]}")
            i += 1
            continue

        # Positional input
        _classify_positional_input(tok, audit)
        i += 1

    # Process forwarded streams in exact command-line order with driver-token barriers
    if preproc_stream:
        _consume_forwarded_stream(preproc_stream, audit, kind="preproc")
    if clang_stream:
        _consume_forwarded_stream(clang_stream, audit, kind="clang")
    if linker_stream:
        _consume_forwarded_stream(linker_stream, audit, kind="linker")
    if asm_stream:
        _consume_forwarded_stream(asm_stream, audit, kind="assembler")

    return audit


def parse_protected_macro_ops(
    macro_ops: list[tuple[str, str]],
    macro_name: str,
) -> tuple[list[tuple[str, str]], list[str]]:
    """Extract effective operations targeting `macro_name` with compiler-agreeing whitespace handling."""
    hits: list[tuple[str, str]] = []
    anomalies: list[str] = []
    for op, raw in macro_ops:
        stripped = raw.lstrip(" \t\v\f")
        m = _MACRO_IDENT_RE.match(stripped)
        if not m:
            if macro_name in raw:
                anomalies.append(f"unparseable -{op} targeting {macro_name}: {raw!r}")
            continue
        ident, rest = m.group(1), m.group(2)
        if ident != macro_name:
            continue
        if op == "U":
            if rest.strip(" \t\v\f") != "":
                anomalies.append(f"unexpected trailing tokens in -U {raw!r}")
            hits.append(("U", ""))
            continue
        rest_l = rest.lstrip(" \t\v\f")
        if rest_l == "":
            hits.append(("D", "1"))
            continue
        if rest_l.startswith("("):
            anomalies.append(f"function-like -D for protected macro {macro_name}: {raw!r}")
            hits.append(("D", rest_l))
            continue
        if rest_l.startswith("="):
            val = rest_l[1:].strip(" \t\v\f")
            hits.append(("D", val))
            continue
        anomalies.append(f"non-canonical -D syntax for {macro_name}: {raw!r}")
        hits.append(("D", rest_l))
    return hits, anomalies


# =============================================================================
# Pure-Python Ninja 1.11 Specification Evaluator (Zero `ninja` Subprocess Exec)
# =============================================================================

_NINJA_RULE_VARS = frozenset({
    "command",
    "depfile",
    "deps",
    "msvc_deps_prefix",
    "description",
    "dyndep",
    "generator",
    "restat",
    "rspfile",
    "rspfile_content",
    "pool",
})
_NINJA_SUPPORTED_VERSION = (1, 11, 1)
# Exact Ninja GetShellEscapedString safe character set (verified empirically against Ninja 1.11.1).
_NINJA_SHELL_SAFE_RE = re.compile(r"^[A-Za-z0-9_./+-]+$")
_NINJA_IDENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
# Internal zero-width token boundary marking a `$\n[ ]*` line continuation.
_CONT_BOUNDARY = "\x00"


def _ninja_shell_quote(path: str) -> str:
    """Match Ninja's GetShellEscapedString quoting for $in / $out."""
    if path and _NINJA_SHELL_SAFE_RE.match(path):
        return path
    return "'" + path.replace("'", "'\"'\"'") + "'"


def _ninja_canonicalize_path(path: str) -> str:
    """Match Ninja's CanonicalizePath (collapses `./`, duplicate `/`, and `dir/../`)."""
    if not path or path == "/":
        return path
    if (
        "//" not in path
        and "/." not in path
        and not path.startswith("./")
        and not path.endswith("/")
        and path != "."
    ):
        return path
    is_abs = path.startswith("/")
    parts: list[str] = []
    for seg in path.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if parts and parts[-1] != "..":
                parts.pop()
            elif not is_abs:
                parts.append("..")
        else:
            parts.append(seg)
    if is_abs:
        return "/" + "/".join(parts)
    return "/".join(parts) if parts else "."


@lru_cache(maxsize=64)
def _ninja_logical_lines(text: str, filename: str) -> tuple[tuple[int, bool, str], ...]:
    """Lex Ninja physical lines into `(lineno, is_indented, content)` per official Ninja grammar.

    - Non-empty files MUST terminate with a newline (matching Ninja 1.11.1 EOF handling).
    - Comment lines (optional spaces/tabs followed by `#`) are skipped without ending blocks
      and without participating in `$` line continuations.
    - Blank lines are emitted as `(lineno, False, "")` so callers terminate indented blocks.
    - Odd trailing `$` joins the next physical line across an explicit `_CONT_BOUNDARY` marker,
      stripping leading ASCII spaces (`' '`) on the continued line while preserving variable token
      boundaries (so `$a$\n  b` evaluates `$a` + `b`, never `$ab`).
    """
    norm_text = text.replace("\r\n", "\n")
    if norm_text and not norm_text.endswith("\n"):
        raise NinjaInspectionError(f"{filename}: unexpected EOF (missing trailing newline)")
    raw_lines = norm_text[:-1].split("\n") if norm_text else []
    out: list[tuple[int, bool, str]] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        line = raw_lines[i]
        lineno = i + 1
        stripped_ws = line.lstrip(" \t")
        if stripped_ws.startswith("#"):
            i += 1
            continue
        if stripped_ws == "":
            out.append((lineno, False, ""))
            i += 1
            continue
        if line[0] == "\t":
            raise NinjaInspectionError(f"{filename}:{lineno}: unexpected tab indentation")
        is_indented = line[0] == " "
        buf = line
        while True:
            tail_dollars = 0
            k = len(buf) - 1
            while k >= 0 and buf[k] == "$":
                tail_dollars += 1
                k -= 1
            if tail_dollars % 2 == 1:
                if i + 1 >= n:
                    raise NinjaInspectionError(f"{filename}:{lineno}: trailing '$' continuation at EOF")
                buf = buf[:-1] + _CONT_BOUNDARY + raw_lines[i + 1].lstrip(" ")
                i += 1
            else:
                break
        out.append((lineno, is_indented, buf))
        i += 1
    return tuple(out)


def _ninja_expand(
    raw: str,
    lookup_fn,
    *,
    filename: str = "build.ninja",
    lineno: int = 0,
) -> str:
    """Expand Ninja `$var`, `${var}`, `$$`, `$ `, `$:` and reject any invalid `$-escape`."""
    if "$" not in raw:
        return raw.replace(_CONT_BOUNDARY, "") if _CONT_BOUNDARY in raw else raw
    out: list[str] = []
    has_cont = _CONT_BOUNDARY in raw
    i = 0
    n = len(raw)
    while i < n:
        nxt_d = raw.find("$", i)
        if nxt_d < 0:
            chunk = raw[i:]
            out.append(chunk.replace(_CONT_BOUNDARY, "") if has_cont else chunk)
            break
        if nxt_d > i:
            chunk = raw[i:nxt_d]
            out.append(chunk.replace(_CONT_BOUNDARY, "") if has_cont else chunk)
            i = nxt_d
        # raw[i] == '$'
        if i + 1 >= n:
            raise NinjaInspectionError(f"{filename}:{lineno}: bad $-escape at end of string")
        nxt = raw[i + 1]
        if nxt == "$":
            out.append("$")
            i += 2
        elif nxt in (" ", ":"):
            out.append(nxt)
            i += 2
        elif nxt == "{":
            end = raw.find("}", i + 2)
            if end < 0:
                raise NinjaInspectionError(f"{filename}:{lineno}: unterminated ${{...}} reference")
            name = raw[i + 2 : end]
            if not name or not _NINJA_IDENT_RE.match(name):
                raise NinjaInspectionError(f"{filename}:{lineno}: invalid variable name '${{{name}}}'")
            out.append(lookup_fn(name))
            i = end + 1
        elif nxt.isalnum() or nxt in ("_", "-"):
            j = i + 1
            while j < n and (raw[j].isalnum() or raw[j] in ("_", "-")):
                j += 1
            name = raw[i + 1 : j]
            out.append(lookup_fn(name))
            i = j
        else:
            raise NinjaInspectionError(
                f"{filename}:{lineno}: bad $-escape '${nxt}' (literal $ must be written as $$)"
            )
    return "".join(out)


@dataclass
class _NinjaScope:
    """Lexical Ninja BindingEnv preserving live parent scope chain across `subninja`."""
    vars: dict[str, str] = field(default_factory=dict)
    parent: _NinjaScope | None = None

    def get(self, name: str, default: str = "") -> str:
        cur: _NinjaScope | None = self
        while cur is not None:
            if name in cur.vars:
                return cur.vars[name]
            cur = cur.parent
        return default

    def contains_local(self, name: str) -> bool:
        """Check ONLY this scope's own bindings (NOT parent scopes), matching Ninja's LookupWithFallback."""
        return name in self.vars


def _parse_ninja_ident(raw: str, filename: str, lineno: int, label: str) -> str:
    """Validate a Ninja identifier token without accepting tabs or `$`-split continuations."""
    if "\t" in raw:
        raise NinjaInspectionError(f"{filename}:{lineno}: unexpected tab in {label} '{raw!r}'")
    cleaned = raw.strip(" ")
    if _CONT_BOUNDARY in cleaned:
        raise NinjaInspectionError(
            f"{filename}:{lineno}: {label} cannot be split across '$' line continuation"
        )
    if not cleaned or not _NINJA_IDENT_RE.match(cleaned):
        raise NinjaInspectionError(f"{filename}:{lineno}: invalid {label} '{cleaned}'")
    return cleaned


_FAST_NINJA_SEG_SPLIT_RE = re.compile(r"( +|\|\||\|@|\|)")


def _ninja_split_paths_and_delims(
    segment: str,
    lookup_fn,
    *,
    filename: str,
    lineno: int,
    allow_delims: bool = True,
    reject_unescaped_colon: bool = False,
) -> list[tuple[str, str]]:
    """Lex a Ninja build output/input segment into `(kind, value)` tokens.

    `kind` is `'delim'` (`'|'`, `'||'`, `'|@'`) or `'path'` (canonicalized expanded path).
    Per Ninja 1.11.1 lexer:
    - Only ASCII space (`' '`) separates paths; tabs (`'\\t'`) remain part of the path.
    - Empty expanded path (`$unknown` as an entire path) raises `NinjaInspectionError`.
    - Unescaped `:` in input/default paths raises `NinjaInspectionError`.
    - Handles adjacent delimiters with no surrounding whitespace (`a.o|b.o`, `a.c|imp||ord|@val`).
    """
    if "$" not in segment and _CONT_BOUNDARY not in segment:
        if reject_unescaped_colon and ":" in segment:
            raise NinjaInspectionError(f"{filename}:{lineno}: unexpected unescaped ':' in path")
        if not allow_delims or "|" not in segment:
            return [("path", _ninja_canonicalize_path(p)) for p in segment.split(" ") if p]
        out_fast: list[tuple[str, str]] = []
        for part in _FAST_NINJA_SEG_SPLIT_RE.split(segment):
            if not part or part[0] == " ":
                continue
            if part in ("|", "||", "|@"):
                out_fast.append(("delim", part))
            else:
                out_fast.append(("path", _ninja_canonicalize_path(part)))
        return out_fast

    tokens: list[tuple[str, str]] = []
    cur: list[str] = []
    i = 0
    n = len(segment)
    lookup = lookup_fn.get if isinstance(lookup_fn, (dict, _NinjaScope)) else lookup_fn

    def _flush() -> None:
        if cur:
            raw_tok = "".join(cur)
            cur.clear()
            if raw_tok.replace(_CONT_BOUNDARY, "") == "":
                return
            expanded = _ninja_expand(raw_tok, lookup, filename=filename, lineno=lineno)
            if not expanded:
                raise NinjaInspectionError(f"{filename}:{lineno}: empty expanded path ({raw_tok!r})")
            tokens.append(("path", _ninja_canonicalize_path(expanded)))

    while i < n:
        ch = segment[i]
        if ch == _CONT_BOUNDARY:
            cur.append(ch)
            i += 1
            continue
        if ch == " ":
            _flush()
            i += 1
            continue
        if ch == "$" and i + 1 < n:
            cur.append(ch)
            cur.append(segment[i + 1])
            i += 2
            continue
        if reject_unescaped_colon and ch == ":":
            raise NinjaInspectionError(f"{filename}:{lineno}: unexpected unescaped ':' in path")
        if allow_delims and ch == "|":
            _flush()
            if i + 1 < n and segment[i + 1] == "|":
                tokens.append(("delim", "||"))
                i += 2
            elif i + 1 < n and segment[i + 1] == "@":
                tokens.append(("delim", "|@"))
                i += 2
            else:
                tokens.append(("delim", "|"))
                i += 1
            continue
        cur.append(ch)
        i += 1
    _flush()
    return tokens


def _ninja_find_unquoted_colon(line: str) -> int:
    if "$" not in line:
        return line.find(":")
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "$" and i + 1 < n:
            i += 2
            continue
        if ch == ":":
            return i
        i += 1
    return -1


@dataclass
class EvaluatedNinjaEdge:
    rule_name: str
    explicit_outs: list[str]
    implicit_outs: list[str]
    explicit_ins: list[str]
    implicit_ins: list[str]
    order_only_ins: list[str]
    validation_ins: list[str]
    edge_vars: dict[str, str]
    scope: _NinjaScope
    scope_rules: dict[str, dict[str, str]]
    source_file: str
    lineno: int
    effective_command: str = ""


@dataclass
class EvaluatedNinjaGraph:
    edges: list[EvaluatedNinjaEdge] = field(default_factory=list)
    output_to_edge: dict[str, EvaluatedNinjaEdge] = field(default_factory=dict)
    known_nodes: set[str] = field(default_factory=set)
    defaults: list[str] = field(default_factory=list)
    rspfile_hits: list[str] = field(default_factory=list)

    def expand_edge_command(self, edge: EvaluatedNinjaEdge) -> str:
        if edge.rule_name == "phony":
            return ""
        # Exact Ninja 1.11.1 `BindingEnv::LookupWithFallback` precedence:
        # 1. If the edge has local bindings, `edge.edge_vars` is `edge->env_->bindings_` and
        #    `edge.scope` is `edge->env_->parent_`: check local -> rule -> scope(ancestors).
        # 2. If the edge has NO local bindings, `edge.scope` IS `edge->env_`: check ONLY
        #    `edge.scope.vars` (NOT ancestors!) -> rule -> `edge.scope.parent`(ancestors)!
        if "command" in edge.edge_vars:
            return edge.edge_vars["command"]
        if not edge.edge_vars and edge.scope.contains_local("command"):
            return edge.scope.vars["command"]
        rule = edge.scope_rules.get(edge.rule_name)
        if rule is None:
            raise NinjaInspectionError(
                f"{edge.source_file}:{edge.lineno}: unknown ninja rule '{edge.rule_name}'"
            )
        cmd_tpl = rule.get("command", "")
        if not cmd_tpl:
            raise NinjaInspectionError(
                f"{edge.source_file}:{edge.lineno}: rule '{edge.rule_name}' has empty command"
            )
        builtin_vars = {
            "in": " ".join(_ninja_shell_quote(p) for p in edge.explicit_ins),
            "in_newline": "\n".join(_ninja_shell_quote(p) for p in edge.explicit_ins),
            "out": " ".join(_ninja_shell_quote(p) for p in edge.explicit_outs),
        }
        resolving: set[str] = set()

        def _lookup(name: str) -> str:
            if name in builtin_vars:
                return builtin_vars[name]
            if name in edge.edge_vars:
                return edge.edge_vars[name]
            if not edge.edge_vars and edge.scope.contains_local(name):
                return edge.scope.vars[name]
            if name in rule:
                if name in resolving:
                    raise NinjaInspectionError(
                        f"{edge.source_file}:{edge.lineno}: cycle in rule variables involving '{name}'"
                    )
                resolving.add(name)
                try:
                    return _ninja_expand(rule[name], _lookup, filename=edge.source_file, lineno=edge.lineno)
                finally:
                    resolving.remove(name)
            if not edge.edge_vars:
                return edge.scope.parent.get(name, "") if edge.scope.parent is not None else ""
            return edge.scope.get(name, "")

        resolving.add("command")
        try:
            return _ninja_expand(cmd_tpl, _lookup, filename=edge.source_file, lineno=edge.lineno)
        finally:
            resolving.remove("command")


def _parse_ninja_file_recursive(
    build_dir: Path,
    rel_file: str,
    file_scope: _NinjaScope,
    rules: dict[str, dict[str, str]],
    pools: set[str],
    graph: EvaluatedNinjaGraph,
    include_stack: tuple[Path, ...],
) -> None:
    path = (build_dir / rel_file).resolve() if not Path(rel_file).is_absolute() else Path(rel_file).resolve()
    if path in include_stack:
        raise NinjaInspectionError(f"ninja include cycle detected: {rel_file}")
    if not path.is_file():
        raise NinjaInspectionError(f"missing ninja file: {path}")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise NinjaInspectionError(f"cannot read ninja file {path}: {exc}") from exc

    logical = _ninja_logical_lines(text, rel_file)
    idx = 0
    total = len(logical)
    file_lookup = file_scope.get

    while idx < total:
        lineno, is_indented, line = logical[idx]
        if not line:
            idx += 1
            continue
        if is_indented:
            raise NinjaInspectionError(f"{rel_file}:{lineno}: unexpected indent")

        if line.startswith("include ") or line.startswith("subninja "):
            is_sub = line.startswith("subninja ")
            target_raw = line.split(None, 1)[1].strip()
            target_path = _ninja_expand(target_raw, file_lookup, filename=rel_file, lineno=lineno)
            if is_sub:
                # Ninja `subninja` creates a lexical child BindingEnv linked to the LIVE parent scope
                # (so parent rebindings after `subninja` are visible during late command expansion!).
                child_scope = _NinjaScope(parent=file_scope)
                child_rules = dict(rules)
                child_pools = set(pools)
                _parse_ninja_file_recursive(
                    build_dir, target_path, child_scope, child_rules, child_pools, graph, include_stack + (path,)
                )
            else:
                _parse_ninja_file_recursive(
                    build_dir, target_path, file_scope, rules, pools, graph, include_stack + (path,)
                )
            idx += 1
            continue

        if line.startswith("rule "):
            rule_name = _parse_ninja_ident(line[5:], rel_file, lineno, "rule name")
            if rule_name == "phony" or rule_name in rules:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: duplicate rule '{rule_name}'")
            rule_vars: dict[str, str] = {}
            idx += 1
            while idx < total:
                b_lineno, b_indented, b_line = logical[idx]
                if not b_indented:
                    break
                if "=" not in b_line:
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: expected '=' in rule binding")
                k, v = b_line.split("=", 1)
                key = _parse_ninja_ident(k, rel_file, b_lineno, "rule binding")
                if key == "dyndep":
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: unsupported dyndep binding")
                if key not in _NINJA_RULE_VARS:
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: unexpected rule variable '{key}'")
                val = v.lstrip(" \t")
                _ninja_expand(val, lambda _n: "", filename=rel_file, lineno=b_lineno)
                rule_vars[key] = val
                if key in ("rspfile", "rspfile_content"):
                    graph.rspfile_hits.append(f"{rel_file}:{b_lineno}")
                idx += 1
            if "command" not in rule_vars or not rule_vars["command"].replace(_CONT_BOUNDARY, "").strip():
                raise NinjaInspectionError(f"{rel_file}:{lineno}: rule '{rule_name}' missing non-empty 'command'")
            rules[rule_name] = rule_vars
            continue

        if line.startswith("pool "):
            pool_name = _parse_ninja_ident(line[5:], rel_file, lineno, "pool name")
            if pool_name in pools:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: duplicate pool '{pool_name}'")
            pool_depth: int | None = None
            idx += 1
            while idx < total and logical[idx][1]:
                b_lineno, _b_indented, b_line = logical[idx]
                if "=" not in b_line:
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: expected '=' in pool binding")
                pk, pv = b_line.split("=", 1)
                pkey = _parse_ninja_ident(pk, rel_file, b_lineno, "pool binding")
                if pkey != "depth":
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: unexpected pool variable '{pkey}'")
                pval = _ninja_expand(pv.lstrip(" \t"), file_lookup, filename=rel_file, lineno=b_lineno).strip()
                if not pval.isdigit() or int(pval) < 0:
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: invalid pool depth '{pval}'")
                pool_depth = int(pval)
                idx += 1
            if pool_depth is None:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: pool '{pool_name}' missing required 'depth'")
            pools.add(pool_name)
            continue

        if line == "default" or line.startswith("default "):
            raw_defs = line[8:] if line.startswith("default ") else ""
            def_paths: list[str] = []
            for kind, tok in _ninja_split_paths_and_delims(
                raw_defs, file_scope, filename=rel_file, lineno=lineno,
                allow_delims=False, reject_unescaped_colon=True,
            ):
                if kind == "path":
                    if tok not in graph.known_nodes:
                        raise NinjaInspectionError(f"{rel_file}:{lineno}: unknown default target '{tok}'")
                    def_paths.append(tok)
            if not def_paths:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: expected target name after 'default'")
            graph.defaults.extend(def_paths)
            idx += 1
            continue

        if line.startswith("build "):
            rest = line[6:]
            colon_pos = _ninja_find_unquoted_colon(rest)
            if colon_pos < 0:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: missing ':' in build edge")
            lhs = rest[:colon_pos]
            rhs = rest[colon_pos + 1 :].lstrip(" ")

            rhs_clean = rhs.lstrip(_CONT_BOUNDARY + " ")
            m_rule = re.match(r"^([A-Za-z0-9_.-]+)(.*)$", rhs_clean)
            if not m_rule:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: build edge missing valid rule name")
            rule_name = m_rule.group(1)
            ins_raw = m_rule.group(2)
            if rule_name != "phony" and rule_name not in rules:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: unknown build rule '{rule_name}'")

            # Parse edge-local bindings FIRST (each RHS evaluated against enclosing file_scope),
            # validating binding identifier syntax identically to top-level assignments!
            edge_vars: dict[str, str] = {}
            idx += 1
            while idx < total:
                b_lineno, b_indented, b_line = logical[idx]
                if not b_indented:
                    break
                if "=" not in b_line:
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: expected '=' in build binding")
                k, v = b_line.split("=", 1)
                key = _parse_ninja_ident(k, rel_file, b_lineno, "build binding")
                if key == "dyndep":
                    raise NinjaInspectionError(f"{rel_file}:{b_lineno}: unsupported dyndep binding")
                val = _ninja_expand(v.lstrip(" \t"), file_lookup, filename=rel_file, lineno=b_lineno)
                edge_vars[key] = val
                if key in ("rspfile", "rspfile_content"):
                    graph.rspfile_hits.append(f"{rel_file}:{b_lineno}")
                idx += 1

            path_lookup = (
                (lambda name, ev=edge_vars, fs=file_scope: ev[name] if name in ev else fs.get(name, ""))
                if edge_vars
                else file_lookup
            )

            lhs_tokens = _ninja_split_paths_and_delims(lhs, path_lookup, filename=rel_file, lineno=lineno)
            explicit_outs: list[str] = []
            implicit_outs: list[str] = []
            in_imp_out = False
            for kind, tok in lhs_tokens:
                if kind == "delim":
                    if tok == "|" and not in_imp_out:
                        in_imp_out = True
                        continue
                    raise NinjaInspectionError(f"{rel_file}:{lineno}: unexpected delimiter '{tok}' in outputs")
                if in_imp_out:
                    implicit_outs.append(tok)
                else:
                    explicit_outs.append(tok)
            if not explicit_outs and not implicit_outs:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: build edge has no outputs")

            rhs_tokens = _ninja_split_paths_and_delims(
                ins_raw, path_lookup, filename=rel_file, lineno=lineno,
                allow_delims=True, reject_unescaped_colon=True,
            )
            explicit_ins: list[str] = []
            implicit_ins: list[str] = []
            order_only_ins: list[str] = []
            validation_ins: list[str] = []
            section_stage = 0
            _DELIM_STAGE = {"|": 1, "||": 2, "|@": 3}
            for kind, tok in rhs_tokens:
                if kind == "delim":
                    nxt_stage = _DELIM_STAGE[tok]
                    if nxt_stage <= section_stage:
                        raise NinjaInspectionError(
                            f"{rel_file}:{lineno}: out-of-order or duplicate delimiter '{tok}' in build inputs"
                        )
                    section_stage = nxt_stage
                    continue
                if section_stage == 0:
                    explicit_ins.append(tok)
                elif section_stage == 1:
                    implicit_ins.append(tok)
                elif section_stage == 2:
                    order_only_ins.append(tok)
                else:
                    validation_ins.append(tok)

            # Validate declared pool (edge-level or rule-level expanded with effective edge env!)
            eff_pool = edge_vars.get("pool")
            if eff_pool is None and rule_name != "phony":
                raw_rpool = rules[rule_name].get("pool", "")
                if raw_rpool:
                    eff_pool = _ninja_expand(
                        raw_rpool,
                        path_lookup,
                        filename=rel_file,
                        lineno=lineno,
                    )
            if eff_pool and eff_pool not in pools:
                raise NinjaInspectionError(f"{rel_file}:{lineno}: unknown pool name '{eff_pool}'")

            edge = EvaluatedNinjaEdge(
                rule_name=rule_name,
                explicit_outs=explicit_outs,
                implicit_outs=implicit_outs,
                explicit_ins=explicit_ins,
                implicit_ins=implicit_ins,
                order_only_ins=order_only_ins,
                validation_ins=validation_ins,
                edge_vars=edge_vars,
                scope=file_scope,
                scope_rules=rules,
                source_file=rel_file,
                lineno=lineno,
            )
            graph.edges.append(edge)
            for out_p in explicit_outs + implicit_outs:
                if out_p in graph.output_to_edge:
                    raise NinjaInspectionError(
                        f"{rel_file}:{lineno}: multiple rules generate '{out_p}'"
                    )
                graph.output_to_edge[out_p] = edge
                graph.known_nodes.add(out_p)
            graph.known_nodes.update(explicit_ins)
            graph.known_nodes.update(implicit_ins)
            graph.known_nodes.update(order_only_ins)
            graph.known_nodes.update(validation_ins)
            continue

        if "=" in line:
            k, v = line.split("=", 1)
            key = _parse_ninja_ident(k, rel_file, lineno, "variable assignment")
            if key == "dyndep":
                raise NinjaInspectionError(f"{rel_file}:{lineno}: unsupported top-level dyndep binding")
            file_scope.vars[key] = _ninja_expand(v.lstrip(" \t"), file_lookup, filename=rel_file, lineno=lineno)
            if key == "ninja_required_version":
                ver_str = file_scope.vars[key].strip()
                ver_parts = ver_str.split(".")
                if not ver_parts or not all(p.isdigit() for p in ver_parts):
                    raise NinjaInspectionError(f"{rel_file}:{lineno}: invalid ninja_required_version '{ver_str}'")
                ver_tuple = tuple(int(p) for p in ver_parts) + (0,) * max(0, 3 - len(ver_parts))
                if ver_tuple[:3] > _NINJA_SUPPORTED_VERSION:
                    raise NinjaInspectionError(
                        f"{rel_file}:{lineno}: unsupported ninja_required_version '{ver_str}'"
                    )
            idx += 1
            continue

        raise NinjaInspectionError(f"{rel_file}:{lineno}: unrecognized ninja statement: {line[:80]}")


def parse_ninja_build_dir(build_dir: Path) -> EvaluatedNinjaGraph:
    """Parse and evaluate all edges in `build_dir/build.ninja` (plus `include`/`subninja`)."""
    graph = EvaluatedNinjaGraph()
    _parse_ninja_file_recursive(build_dir, "build.ninja", _NinjaScope(), {}, {"console"}, graph, ())
    for edge in graph.edges:
        if edge.rule_name != "phony":
            edge.effective_command = graph.expand_edge_command(edge)
    return graph


@dataclass
class NativeEdgeAudit:
    """Shared effective producer-stage analysis used by Host, Plugin, and Android consumers."""
    compiler_stages: list[tuple[DriverAudit, Path, int]] = field(default_factory=list)
    archive_ops: list[tuple[ArchiveOp, Path, int]] = field(default_factory=list)
    inspection_errors: list[str] = field(default_factory=list)


def audit_native_edge(
    edge: EvaluatedNinjaEdge,
    build_dir: Path,
    *,
    _resolve_cache: dict | None = None,
) -> NativeEdgeAudit:
    """Analyze all shell stages of a Ninja native producer edge with unified reachability/cwd/wrapper checks."""
    res = NativeEdgeAudit()
    if edge.rule_name == "phony":
        return res
    cmd = edge.effective_command
    if not cmd or not cmd.strip():
        res.inspection_errors.append(f"empty command for edge {edge.explicit_outs[:1]}")
        return res
    try:
        stages = split_shell_stages_with_meta(cmd)
    except CommandParseError as exc:
        res.inspection_errors.append(f"unparseable shell command: {exc}")
        return res
    if not stages:
        res.inspection_errors.append(f"no shell stages for edge {edge.explicit_outs[:1]}")
        return res

    # Track shell-persistent PATH assignments and incremental `cd` working directory across stages.
    shell_path_override: str | None = None
    shell_path_unset = False
    cwd_key = ("__cwd__", build_dir) if _resolve_cache is not None else None
    if cwd_key is not None and cwd_key in _resolve_cache:
        cwd = _resolve_cache[cwd_key]
    else:
        cwd = build_dir.resolve()
        if cwd_key is not None:
            _resolve_cache[cwd_key] = cwd

    def _effective_path(step_override: str | None, step_unset: bool) -> tuple[str | None, bool]:
        if step_unset:
            return None, True
        if step_override is not None:
            return step_override, False
        return shell_path_override, shell_path_unset

    for st_idx, st in enumerate(stages):
        if st.unresolved_tokens:
            res.inspection_errors.append(f"unresolved shell expansion {st.unresolved_tokens[0]!r}")
        if st.has_output_redirect:
            res.inspection_errors.append("unexpected shell output redirection in producer command")
        uw = unwrap_command_prefix_with_meta(st.argv)
        if uw.wrapper_error:
            res.inspection_errors.append(uw.wrapper_error)
            continue
        if not uw.argv:
            # Assignment-only shell stage (`PATH=...`) persists to subsequent stages in the same shell.
            if uw.env_path_unset:
                shell_path_override = None
                shell_path_unset = True
            elif uw.env_path_override is not None:
                shell_path_override = uw.env_path_override
                shell_path_unset = False
            continue
        # Verify every wrapper binary (`ccache`, `env`, etc.) exists and is executable!
        wrapper_bad = False
        for w_exe, w_po, w_pu, w_dp in uw.wrapper_steps:
            eff_po, eff_pu = _effective_path(w_po, w_pu)
            cache_key = (w_exe, str(cwd), eff_po, eff_pu, w_dp) if _resolve_cache is not None else None
            if cache_key is not None and cache_key in _resolve_cache:
                w_resolved, w_err = _resolve_cache[cache_key]
            else:
                w_resolved, w_err = resolve_stage_executable(
                    w_exe,
                    cwd,
                    env_path_override=eff_po,
                    env_path_unset=eff_pu,
                    use_default_path=w_dp,
                )
                if cache_key is not None:
                    _resolve_cache[cache_key] = (w_resolved, w_err)
            if w_resolved is None:
                res.inspection_errors.append(f"wrapper executable error ({w_exe}): {w_err}")
                wrapper_bad = True
        if wrapper_bad:
            continue
        # Handle `cd` working-directory transition for subsequent stages (only after wrapper validation).
        if not uw.used_exec and uw.argv[0].rsplit("/", 1)[-1] == "cd" and len(uw.argv) == 2 and not uw.argv[1].startswith("-"):
            dest = Path(uw.argv[1])
            cwd = dest.resolve() if dest.is_absolute() else (cwd / dest).resolve()
            continue
        reachable = stage_is_unconditionally_reachable(stages, st_idx)
        exe = uw.argv[0]
        eff_po, eff_pu = _effective_path(uw.env_path_override, uw.env_path_unset)
        if is_compiler_binary(exe):
            if not reachable:
                res.inspection_errors.append(f"conditionally unreachable compiler stage ({exe})")
                continue
            audit = normalize_driver_args(st.argv, unresolved_tokens=st.unresolved_tokens)
            # Propagate shell-persistent PATH into a fresh copy if needed (avoid mutating cached object!).
            if audit.env_path_override != eff_po or audit.env_path_unset != eff_pu:
                from dataclasses import replace as _dc_replace
                audit = _dc_replace(audit, env_path_override=eff_po, env_path_unset=eff_pu)
            res.compiler_stages.append((audit, cwd, st_idx))
            continue
        arc_op = parse_archiver_command(st.argv)
        if arc_op is not None:
            if not reachable:
                res.inspection_errors.append(f"conditionally unreachable archiver stage ({exe})")
                continue
            arc_op.env_path_override = eff_po
            arc_op.env_path_unset = eff_pu
            res.archive_ops.append((arc_op, cwd, st_idx))
            continue
        if not is_safe_producer_aux_stage(st):
            res.inspection_errors.append(f"unsupported stage in producer command: {exe}")
    return res


def collect_reachable_edges(
    graph: EvaluatedNinjaGraph,
    targets: list[str],
    *,
    require_targets_exist: bool = True,
) -> list[EvaluatedNinjaEdge]:
    """Return topologically ordered producer edges reachable from `targets`.

    Matches Ninja 1.11.1 `-t commands` dependency traversal: follows `explicit_ins`,
    `implicit_ins`, and `order_only_ins`, and does NOT treat `|@` validation deps as
    producer inputs of `targets`.
    """
    visited_edges: set[int] = set()
    active_targets: set[str] = set()
    ordered: list[EvaluatedNinjaEdge] = []

    def _visit(target: str) -> None:
        canon = _ninja_canonicalize_path(target)
        edge = graph.output_to_edge.get(canon)
        if edge is None:
            return
        eid = id(edge)
        if eid in visited_edges:
            return
        if canon in active_targets:
            raise NinjaInspectionError(f"ninja dependency cycle involving '{canon}'")
        active_targets.add(canon)
        for dep in edge.explicit_ins + edge.implicit_ins + edge.order_only_ins:
            _visit(dep)
        active_targets.remove(canon)
        visited_edges.add(eid)
        ordered.append(edge)

    for tgt in targets:
        canon = _ninja_canonicalize_path(tgt)
        if require_targets_exist and canon not in graph.known_nodes:
            raise NinjaInspectionError(f"ninja target not found: {tgt}")
        _visit(canon)
    return ordered


def _collect_reachable_commands(graph: EvaluatedNinjaGraph, targets: list[str]) -> list[str]:
    return [
        edge.effective_command
        for edge in collect_reachable_edges(graph, targets, require_targets_exist=True)
        if edge.effective_command.strip()
    ]


def get_default_targets(graph: EvaluatedNinjaGraph) -> list[str]:
    """Return the exact Ninja default targets (explicit `default` list, or all unconsumed outputs)."""
    if graph.defaults:
        return list(graph.defaults)
    all_inputs: set[str] = set()
    for edge in graph.edges:
        all_inputs.update(edge.explicit_ins)
        all_inputs.update(edge.implicit_ins)
        all_inputs.update(edge.order_only_ins)
    roots: list[str] = []
    for edge in graph.edges:
        for out_p in edge.explicit_outs + edge.implicit_outs:
            if out_p not in all_inputs:
                roots.append(out_p)
    return roots


def verify_wrapper_steps(
    wrapper_steps: tuple[tuple[str, str | None, bool, bool], ...],
    cwd: Path,
    *,
    inherited_path: str | None = None,
    _resolve_cache: dict | None = None,
) -> list[str]:
    """Verify every external wrapper binary in `wrapper_steps` resolves to an existing executable."""
    errs: list[str] = []
    for w_exe, w_po, w_pu, w_dp in wrapper_steps:
        ck = (w_exe, str(cwd), w_po, w_pu, inherited_path, w_dp) if _resolve_cache is not None else None
        if ck is not None and ck in _resolve_cache:
            w_resolved, w_err = _resolve_cache[ck]
        else:
            w_resolved, w_err = resolve_stage_executable(
                w_exe,
                cwd,
                env_path_override=w_po,
                env_path_unset=w_pu,
                inherited_path=inherited_path,
                use_default_path=w_dp,
            )
            if ck is not None:
                _resolve_cache[ck] = (w_resolved, w_err)
        if w_resolved is None:
            errs.append(f"wrapper executable error ({w_exe}): {w_err}")
    return errs


def query_ninja_default_commands(build_dir: Path) -> list[str]:
    """Return effective commands for Ninja's default target set (matching `ninja -t commands`)."""
    graph = parse_ninja_build_dir(build_dir)
    return _collect_reachable_commands(graph, get_default_targets(graph))


def query_ninja_target_commands(build_dir: Path, targets: list[str]) -> list[str]:
    """Return effective commands for explicit targets (matching `ninja -t commands <targets...>`)."""
    graph = parse_ninja_build_dir(build_dir)
    return _collect_reachable_commands(graph, targets)


def query_ninja_all_declared_edges(build_dir: Path) -> list[EvaluatedNinjaEdge]:
    """Return every declared edge in `build_dir` with its evaluated effective command."""
    return parse_ninja_build_dir(build_dir).edges


def query_ninja_effective_commands(
    build_dir: Path,
    targets: list[str] | None = None,
) -> list[str]:
    """Evaluate effective Ninja commands in pure Python matching `ninja -C <dir> -t commands [targets...]`."""
    if targets is None:
        return query_ninja_default_commands(build_dir)
    return query_ninja_target_commands(build_dir, targets)


def query_ninja_target_graph(
    build_dir: Path,
    target: str,
) -> tuple[list[str], list[str]]:
    """Return `(inputs, outputs)` for `target` from pure-Python Ninja graph evaluation."""
    graph = parse_ninja_build_dir(build_dir)
    canon = _ninja_canonicalize_path(target)
    edge = graph.output_to_edge.get(canon)
    if edge is None:
        raise NinjaInspectionError(f"ninja target not found in {build_dir}: {target}")
    inputs = list(edge.explicit_ins) + list(edge.implicit_ins)
    outputs = list(edge.explicit_outs) + list(edge.implicit_outs)
    return inputs, outputs


def ninja_files_have_rspfile(build_dir: Path) -> list[str]:
    """Detect rspfile declarations across build.ninja and all transitively included/subninja files."""
    return list(parse_ninja_build_dir(build_dir).rspfile_hits)


@lru_cache(maxsize=1)
def _load_build_cache_module():
    import importlib.util

    bc_path = Path(__file__).resolve().with_name("build-cache.py")
    spec = importlib.util.spec_from_file_location("_sakamoto_build_cache_ro", bc_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {bc_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def validate_cache_root_readonly(repo_root: Path, raw_cache_root: str) -> Path:
    """Validate Build Cache v2 root strictly in read-only mode matching tools/product/build-cache.py.

    Performs zero filesystem writes/locks/mkdirs. Preserves exact path semantics (no `.strip()`,
    rejects `..`, rejects symlinks, enforces checkout `build-output/` containment, rejects legacy
    cache overlap, and validates `.sakamoto-product-build-cache` marker schema if present or required).
    Raises `ValueError` on any violation.
    """
    if not raw_cache_root:
        raise ValueError("empty build cache root")
    bc = _load_build_cache_module()
    try:
        resolved_repo = bc.resolve_repo_root(str(repo_root))
        cache_root = bc.resolve_non_symlink_path(raw_cache_root, "build cache root", resolved_repo)
    except SystemExit as exc:
        raise ValueError(f"invalid build cache root {raw_cache_root!r}: {exc}") from exc

    build_output = resolved_repo / "build-output"
    try:
        rel_to_bo = cache_root.relative_to(build_output)
    except ValueError as exc:
        raise ValueError(f"build cache v2 root must stay inside {build_output}: {cache_root}") from exc
    if not rel_to_bo.parts:
        raise ValueError(f"build cache v2 root must be a subdirectory of {build_output}: {cache_root}")
    legacy_root = build_output / bc.LEGACY_CACHE_DIR_NAME
    if bc.paths_overlap(cache_root, legacy_root):
        raise ValueError(f"build cache v2 root must not overlap legacy v1 cache directory: {cache_root}")
    if cache_root == resolved_repo:
        raise ValueError(f"build cache root must not be repository root: {cache_root}")
    try:
        bc.reject_symlinks_under(resolved_repo, build_output)
        bc.reject_symlinks_under(build_output, cache_root)
    except SystemExit as exc:
        raise ValueError(str(exc)) from exc

    if cache_root.exists():
        if cache_root.is_symlink() or not cache_root.is_dir():
            raise ValueError(f"build cache root is not a real directory: {cache_root}")
        marker = cache_root / bc.CACHE_MARKER_NAME
        if not marker.exists():
            if any(cache_root.iterdir()):
                raise ValueError(
                    f"unowned non-empty build cache directory (missing {bc.CACHE_MARKER_NAME}): {cache_root}"
                )
        else:
            if marker.is_symlink() or not marker.is_file():
                raise ValueError(f"invalid build cache marker: {marker}")
            content = marker.read_text(encoding="utf-8").strip()
            if content != bc.CACHE_SCHEMA:
                raise ValueError(
                    f"unsupported build cache schema in {marker}: found {content!r}, expected {bc.CACHE_SCHEMA!r}"
                )
    return cache_root
