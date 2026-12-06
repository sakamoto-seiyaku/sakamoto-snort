#!/usr/bin/env python3
"""Keep the official API generator's no-import depfile valid for Ninja."""
from pathlib import Path
import subprocess
import sys


def _generator_command(generator: str, args: list[str]) -> list[str]:
    gen_path = Path(generator)
    if gen_path.suffix == ".py":
        return [sys.executable, "-B", generator, *args]
    if gen_path.is_file():
        try:
            with gen_path.open("rb") as handle:
                first_line = handle.readline(256)
        except OSError:
            first_line = b""
        if first_line.startswith(b"#!") and b"python" in first_line:
            return [sys.executable, "-B", generator, *args]
    return [generator, *args]


def main():
    generator, *args = sys.argv[1:]
    result = subprocess.run(_generator_command(generator, args))
    if result.returncode or '-MF' not in args:
        return result.returncode
    # The pinned generator omits the main input from its depfile. With no
    # imports this becomes an empty dependency list; CMake drops the transformed
    # depfile and Ninja consequently regenerates/recompiles on every build.
    # Retain imported dependencies and include the actual main input as well.
    depfile = Path(args[args.index('-MF') + 1])
    source = args[args.index('--input') + 1]
    escaped = source.replace('\\', '\\\\').replace('$', '$$').replace(' ', '\\ ').replace('#', '\\#')
    content = depfile.read_text().rstrip()
    if content.endswith('\\'):
        content += '\n  ' + escaped + '\n'
    else:
        content += ' ' + escaped + '\n'
    depfile.write_text(content)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
