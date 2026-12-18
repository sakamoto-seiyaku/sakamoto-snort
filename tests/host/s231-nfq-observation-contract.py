#!/usr/bin/env python3
"""Keep fragment-visibility diagnostics outside PacketFacts and policy."""
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
adapter=(ROOT/'src/product/adapters/root/product_root_nfqueue_adapter.c').read_text()
header=(ROOT/'src/product/core/packet/product_packet.h').read_text()
helper=(ROOT/'tests/device/helpers/s231-net.c').read_text()
assert 'case NFQA_SKB_INFO:' in adapter and 'case NFQA_CAP_LEN:' in adapter
assert 'packet->skb_info_present = 1' in adapter and 'packet->captured_length_present = 1' in adapter
assert 'skb_info' not in header and 'captured_length' not in header
trace=adapter.index('s231 event=nfq_payload')
obligation = adapter.rindex('obligation_id =', 0, trace)
limit = adapter.rindex('product_packet_graph_trace_limit ()', obligation, trace)
lock = adapter.rindex('flockfile (stderr)', limit, trace)
payload = adapter.index('product_diagnostic_write_hex (stderr, packet.payload, packet.payload_length)', trace)
unlock = adapter.index('funlockfile (stderr)', lock)
submit = adapter.index('submitted =', trace)
assert obligation < limit < lock < trace < payload < unlock < submit
assert trace < adapter.index('submitted = product_packet_graph_submit_external', trace)
assert 'NF_INET_LOCAL_OUT' in adapter and 'NF_INET_LOCAL_IN' in adapter
assert 'AF_PACKET' in helper and 'IP_HDRINCL' in helper and 'IPV6_HDRINCL' in helper
assert 'vlib_' not in helper and 'nfq_set_verdict' not in helper
assert 'CAP_NET_RAW' in helper and 'setuid (uid)' in helper
print('S231 bounded pre-transfer NFQA observation, unknown attribute presence, independent kernel-only generator: PASS')
