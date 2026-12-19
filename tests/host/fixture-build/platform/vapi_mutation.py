"""Remove exactly one ownership check from one production bridge function."""
from pathlib import Path
import re
import sys

from output import emit

source = Path(sys.argv[2]).read_text()
label, mutation = sys.argv[3:]
targets = [
    ('network', 'sakamoto_product_session_publish_network', 'called', ''),
    ('root_stop', 'sakamoto_product_session_stop_root', 'called', ''),
    ('status', 'query_status', 'callback_called', ''),
    ('rule_configuration', 'sakamoto_product_session_skimg2_publish', 'called',
     ' || call.invalid_reply\n      || call.code == SAKAMOTO_PRODUCT_STALE_HANDLE'),
]


def mutate(function, fence):
    body = re.search(rf'^{function} \(.*?^}}', source, re.MULTILINE | re.DOTALL)
    if body is None or body.group().count(fence) != 1:
        raise SystemExit(f'{function}: missing or ambiguous fence')
    start = body.start() + body.group().index(fence)
    modified = (source[:start] + '/* missing retirement fence */'
                + source[start + len(fence):])
    emit(modified)


for name, function, callback, extra in targets:
    if name.replace('_', '-') == label:
        break
else:
    raise SystemExit(f"Unknown VAPI operation: {label}")

if mutation == "fence":
    mutate(function, f'if (rv != VAPI_OK || !call.{callback}{extra}) session->connected = 0;')
elif mutation == "unsent":
    mutate(function, f'release_unsent_request (session, rv, call.{callback}, message);')
else:
    raise SystemExit(f"Unknown VAPI mutation: {mutation}")
