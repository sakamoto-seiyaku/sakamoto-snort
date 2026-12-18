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
read_dispatch=adapter.rindex('product_root_nfqueue_read_dispatch (',0,trace)
read_body=adapter[read_dispatch:trace]
assert 'read_tlim = product_packet_graph_trace_limit ()' in read_body
assert 'read_lane_tlim' in read_body and 'trace_seen = read_lane_tlim && lane->packets_seen < read_lane_tlim' in read_body
assert adapter.rfind('if (trace_seen)',0,trace)>adapter.rfind('obligation_id =',0,trace)
assert trace<adapter.index('submitted = product_packet_graph_submit_external',trace)
trace_tail=adapter[trace:adapter.index('submitted =',trace)]
assert 'product_diagnostic_write_hex (stderr, packet.payload, packet.payload_length)' in trace_tail or 'packet.payload[octet]' in trace_tail
assert 'flockfile (stderr)' in adapter[adapter.rfind('if (trace_seen)',0,trace):trace]
assert 'funlockfile (stderr)' in trace_tail
assert 'NF_INET_LOCAL_OUT' in adapter and 'NF_INET_LOCAL_IN' in adapter
assert 'AF_PACKET' in helper and 'IP_HDRINCL' in helper and 'IPV6_HDRINCL' in helper
assert 'vlib_' not in helper and 'nfq_set_verdict' not in helper
assert 'CAP_NET_RAW' in helper and 'setuid (uid)' in helper
print('S231 bounded pre-transfer NFQA observation, unknown attribute presence, independent kernel-only generator: PASS')
