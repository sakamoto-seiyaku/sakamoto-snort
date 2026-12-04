#!/usr/bin/env python3
"""Ensure each missing post-dispatch fence turns the real bridge contract red."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / 'src/product/native/sakamoto_product_vapi.c').read_text()
targets = [
    ('network', 'sakamoto_product_session_publish_network', 'called', ''),
    ('root_stop', 'sakamoto_product_session_stop_root', 'called', ''),
    ('status', 'query_status', 'callback_called', ''),
    ('rule_configuration', 'sakamoto_product_session_rule_config', 'called',
     ' || call.invalid_reply\n      || call.code == SAKAMOTO_PRODUCT_STALE_HANDLE'),
]


def run_missing_fence(label, function, fence, diagnostic):
    body = re.search(rf'^{function} \(.*?^}}', source, re.MULTILINE | re.DOTALL)
    assert body is not None, f'missing function: {function}'
    assert body.group().count(fence) == 1, f'{function}: missing or ambiguous fence'
    start = body.start() + body.group().index(fence)
    modified = (source[:start] + '/* missing retirement fence */'
                + source[start + len(fence):])
    with tempfile.TemporaryDirectory(prefix='s243-vapi-negative-') as work:
        bridge = Path(work) / 'bridge.c'
        bridge.write_text(modified)
        run = subprocess.run(['bash', str(ROOT / 'tests/host/product_vapi_callback_contract.sh')],
                             env=dict(os.environ, SAKAMOTO_VAPI_BRIDGE_TEST_SOURCE=str(bridge)),
                             capture_output=True, text=True, timeout=20)
        assert run.returncode != 0, label + ' missing fence passed'
        assert diagnostic in run.stderr, label + ': wrong failure: ' + run.stderr
        print(label + ' missing fence: rejected')
for label, function, callback, extra in targets:
    run_missing_fence(label, function,
                      f'if (rv != VAPI_OK || !call.{callback}{extra}) session->connected = 0;',
                      'retired')
    run_missing_fence(label + '_unsent', function,
                      f'release_unsent_request (session, rv, call.{callback}, message);',
                      'not reclaimed')
print('VAPI retirement mutation checks: PASS')
