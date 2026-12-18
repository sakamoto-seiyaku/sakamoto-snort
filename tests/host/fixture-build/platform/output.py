"""Build-tree-only output for platform source extractors."""
from pathlib import Path
import sys

FIXTURE_BUILD = Path(__file__).resolve().parents[1]
if str(FIXTURE_BUILD) not in sys.path:
    sys.path.insert(0, str(FIXTURE_BUILD))

from safe_io import write_if_changed_nofollow  # noqa: E402


def emit(text):
    path = Path(sys.argv[1])
    write_if_changed_nofollow(path, text.encode("utf-8"))
