#!/usr/bin/env python3
"""Audit the S209 mutation/snapshot boundary; real concurrency is verified on wire."""
from pathlib import Path
import re
ROOT=Path(__file__).resolve().parents[2]
graph="\n".join((ROOT/p).read_text() for p in (
    'src/product/vpp/product_packet_graph_internal.h',
    'src/product/vpp/product_packet_graph.c',
    'src/product/vpp/graph/product_graph_lifecycle.c',
    'src/product/vpp/flow/product_flow_evaluate.c',
    'src/product/vpp/flow/product_flow_scope.c',
    'src/product/vpp/dns/product_dns_datapath.c',
    'src/product/vpp/diagnostics/product_graph_status.c',
))
entry=(ROOT/'src/product/runtime/flow/product_flow_entry.c').read_text()
header=(ROOT/'src/product/runtime/flow/product_flow_entry.h').read_text()
plugin=(ROOT/'src/product/vpp/product_core_plugin.c').read_text()
def body(name):
 m=re.search(r'\n'+name+r' \([^;]*?\n\{',graph,re.S);assert m,name
 start=m.end();level=1
 for i in range(start,len(graph)):
  level+=(graph[i]=='{')-(graph[i]=='}')
  if level==0:return graph[start:i]
 raise AssertionError('unclosed function '+name)
for name in ['product_packet_graph_policy_stage_snapshot','product_packet_graph_policy_stage_snapshot_ex','product_packet_graph_flow_observe','product_packet_graph_l4_view_evaluate']:
 f=body(name);assert 'policy_writer_lock' not in f,name
f=body('product_packet_graph_flow_observe')
assert 'vlib_get_worker_index (vm->thread_index)' in f and 'flow_pools[worker]' in f
assert 'clib_atomic' not in f and '__atomic' not in f
assert 'product_owner_assign' not in f and 'flow_pools[owner]' not in f
assert 'evaluation->generation' in f and 'evaluation->revision' in f and 'evaluation->snapshot_hash' in f
for forbidden in ['pthread','mutex','spinlock','__atomic','clib_atomic','publish_revision','active_policy_revision']:
 assert forbidden not in entry and forbidden not in header,forbidden
for field in ['policy_generation == policy->generation','policy_revision == policy->revision','policy_snapshot_hash == policy->snapshot_hash']:
 assert field in entry,field
publish_dns=body('product_packet_graph_publish_dns_config')
assert 'flow_pools[' not in publish_dns and 'flow_pools_flush' not in publish_dns and 'product_flow_entry_' not in publish_dns
assert publish_dns.index('dns_bank_readers[inactive_bank]')<publish_dns.index('bank->dns = *dns')<publish_dns.index('seq + 1U')<publish_dns.index('dns_active_bank, inactive_bank')
assert '__ATOMIC_SEQ_CST' in publish_dns
publish_skimg2=body('product_packet_graph_skimg2_publish_path')
assert 'flow_pools[' not in publish_skimg2 and 'flow_pools_flush' not in publish_skimg2 and 'product_flow_entry_' not in publish_skimg2
assert 'product_skimg2_slot_publish' in publish_skimg2 and 'policy_publish_sequence' in publish_skimg2
claim=body('product_policy_snapshot_acquire_dns_slot');release=body('product_policy_snapshot_release')
assert 'snapshot->position = PRODUCT_L4_POLICY_POSITION_ALL' in claim, 'public complete-view callers require an initialized selector'
assert claim.index('__atomic_fetch_add')<claim.index('snapshot->dns_bank =') and '__ATOMIC_SEQ_CST' in claim and '__ATOMIC_SEQ_CST' in release
owner=body('product_packet_graph_policy_on_owner')
assert owner.index('product_policy_snapshot_acquire') < owner.index('product_packet_graph_flow_observe') < owner.index('product_packet_graph_policy_stage_snapshot') < owner.rindex('product_packet_graph_flow_observe') < owner.index('product_policy_snapshot_release')
assert 'if (post_flow)' in owner
assert 'early.evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH' in owner
assert 'result == PRODUCT_PACKET_OK && !post_flow' in owner
assert 'PRODUCT_L4_POLICY_POSITION_PRE' in owner and 'PRODUCT_L4_POLICY_POSITION_POST' in owner
assert 'lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE' in owner
stage=body('product_packet_graph_policy_stage_snapshot')
stage_ex=body('product_packet_graph_policy_stage_snapshot_ex')
assert 'product_packet_graph_policy_stage_snapshot_ex' in stage
assert 'if (early_winner)' in stage_ex and 'matched_view = *early_winner' in stage_ex
assert 'product_packet_graph_policy_gate_drop' not in graph
assert 'product_policy_snapshot_acquire' not in stage and 'policy_publish_sequence' not in stage
assert 'product_policy_snapshot_acquire' not in stage_ex and 'policy_publish_sequence' not in stage_ex
assert 'gate_table;' not in graph
assert re.search(r'VL_API_PRODUCT_CORE_SKIMG2_PUBLISH, 1',plugin)
assert re.search(r'VL_API_PRODUCT_CORE_DNS_CONFIG, 1',plugin)
assert 'VLIB_INITS ("product_packet_graph_init")' in plugin
dns_eval=body('product_packet_graph_skimg2_dns_response_evaluate')
assert 'any_shadow_deferred' in dns_eval and 'sk_res.shadow_deferred' in dns_eval
assert 'result->skimg2_deferred_to_post = 1;' in dns_eval
dns_boot=body('product_packet_graph_dns_boot_load')
assert dns_boot.index('explicit_boot_dns') < dns_boot.index('!tdir || !tdir[0]')
assert 'tdir = "/run/sakamoto/skimg2";' in dns_boot
assert 'strncmp (boot_dns, tdir, tlen) != 0' in dns_boot
assert 'policy_packet_lock_acquisitions' in body('product_packet_graph_policy_writer_lock')
print('S209 current-worker counters, no Flow locks, immutable reader lifetime and writer-only publication audit: PASS')
