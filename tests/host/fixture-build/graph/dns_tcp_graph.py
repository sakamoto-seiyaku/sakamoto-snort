#!/usr/bin/env python3
"""Actual Root/VPN TCP graph glue + shared DNS core with controlled Flow/VPP dependencies.

This is a Host semantic/integration seam, not NFQUEUE, Android caller or wire proof.
The Product functions and record producer are extracted unchanged at build time.
"""
from pathlib import Path
import sys
from common import ROOT, write
from product_root_dns_mark_fixture import tcp_selected_fixture
import re

SOURCE = (ROOT / 'src/product/vpp/product_packet_graph.c').read_text()

def function(name, result):
    match = re.search(r'\n(?:void )?' + name + r'\s*\([^;]*?\n\{', SOURCE, re.S)
    assert match, name
    tokens = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|[{}]', re.S)
    depth = 0
    for token in tokens.finditer(SOURCE, match.end() - 1):
        if token.group() == '{': depth += 1
        elif token.group() == '}':
            depth -= 1
            if not depth: return result + '\n' + re.sub(r'^void ', '', SOURCE[match.start() + 1:token.end()]) + '\n'
    raise AssertionError(name)

def typedef(name):
    end = re.search(r'\}\s*' + name + r'\s*;', SOURCE)
    assert end, name
    start = list(re.finditer(r'\btypedef\s+struct\b', SOURCE[:end.start()]))[-1].start()
    return SOURCE[start:end.end()] + '\n'

prefix = r"""
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "core/dns/product_dns_tcp.h"
#include "core/dns/product_dns_proxy.h"
#include "core/dns/product_dns_assoc.h"
#include "runtime/flow/product_flow_entry.h"
#include "sakamoto_product_observation.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef struct {unsigned thread_index;} vlib_main_t;
typedef struct {u32 current_length;u8 pre_data[128], bytes[4096];} vlib_buffer_t;
static vlib_buffer_t buffer;
static u64 clock_us=100;
static unsigned flow_present, flow_observations, retire_during_flow;
static u64 fresh_protocols;
static u64 return_incarnation, return_session, return_epoch;
static product_flow_entry_t entry;
static char pool_marker;
static vlib_main_t vm={1};
typedef struct {
 u64 observed,complete,unknown_caller,allowed,dropped,unchecked;
 u64 malformed,unsupported,capacity,copy_gap;
 u32 codec_peak_bytes;
} product_dns_owner_status_t;
typedef struct {
 u64 generation;
 product_dns_owner_status_t dns[2];
 product_dns_owner_t dns_requests[2];
 product_dns_tcp_owner_t dns_tcp[2];
 product_dns_tcp_deferred_scratch_t *dns_tcp_deferred[2];
 product_flow_runtime_t *flow_pools[2];
 u64 skimg2_shadows;
} product_packet_graph_main_t;
static product_packet_graph_main_t product_packet_graph_main;
typedef struct { u64 skimg2_shadows; } product_policy_frame_telemetry_t;
typedef struct {
 u64 generation;product_dns_proxy_route_t dns;
} bank_t;
static bank_t bank;
static product_dns_test_policy_t test_policy;
typedef struct {
 bank_t *dns_bank;
 struct {u64 generation,revision,snapshot_hash;} identity;
 unsigned trace;
 const void *skimg2;
 product_policy_frame_telemetry_t *frame_tel;
 product_dns_assoc_admission_t assoc;
} product_policy_snapshot_t;
typedef struct {
 const product_policy_snapshot_t *base;
 u32 pending_pre_shadows;
} product_dns_tcp_match_ctx_t;
static inline void product_packet_graph_sub_skimg2_shadows(
 product_packet_graph_main_t *graph, product_policy_frame_telemetry_t *frame_tel, u32 overlap) {
 if (!overlap) return;
 if (frame_tel) {
  frame_tel->skimg2_shadows = frame_tel->skimg2_shadows >= overlap ? frame_tel->skimg2_shadows - overlap : 0;
 } else {
  graph->skimg2_shadows = graph->skimg2_shadows >= overlap ? graph->skimg2_shadows - overlap : 0;
 }
}
static uint32_t product_skimg2_scope_count(const void *h) { (void)h; return 0; }
static int product_skimg2_rule_name(const void *h, uint32_t idx, const char **name, uint16_t *len) {
 (void)h; (void)idx; (void)name; (void)len; return 0;
}
static product_l4_policy_status_t eval_test_policy(
 const product_dns_test_policy_t *p, const product_l4_policy_packet_t *packet,
 const char *domain, uint16_t domain_len, product_l4_policy_position_t position,
 product_l4_policy_match_result_t *out) {
 if (!packet || !out) return PRODUCT_L4_POLICY_STATUS_INVALID_ARGUMENT;
 (void)product_dns_test_policy_eval;
 memset(out, 0, sizeof(*out));
 out->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
 out->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
 out->stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
 if (!p || p->count == 0) return PRODUCT_L4_POLICY_STATUS_OK;
 int used[16] = {0};
 for (uint32_t step = 0; step < p->count && step < 16; ++step) {
  uint32_t best = UINT32_MAX;
  for (uint32_t i = 0; i < p->count && i < 16; ++i) {
   if (used[i]) continue;
   if (best == UINT32_MAX || p->rules[i].priority < p->rules[best].priority ||
       (p->rules[i].priority == p->rules[best].priority && p->rules[i].order < p->rules[best].order))
    best = i;
  }
  if (best == UINT32_MAX) break;
  used[best] = 1;
  const product_dns_test_rule_t *r = &p->rules[best];
  if (position == PRODUCT_L4_POLICY_POSITION_PRE &&
      (r->require_app_proto_known || (r->match_mode != 0 && r->domain != NULL))) {
   out->evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
   out->no_match_reason = PRODUCT_L4_POLICY_NO_MATCH_NONE;
   out->skimg2_deferred_to_post = 1;
   product_packet_graph_main.skimg2_shadows += out->skimg2_shadow_count;
   return PRODUCT_L4_POLICY_STATUS_OK;
  }
  if (r->or_protocol == 0xFEu) {
   if (r->uid != UINT32_MAX && (!packet->uid_known || packet->uid != r->uid)) continue;
   int dm = (packet->domain_available && domain && domain_len > 0 && r->domain &&
             product_dns_test_domain_matches(domain, domain_len, r->domain, r->match_mode));
   int dir_m = (packet->direction == r->direction);
   if (!dm && !dir_m) continue;
  } else if (!product_dns_test_rule_matches(packet, domain, domain_len, r)) {
   continue;
  }
  if (r->mode == 1) {
   if (out->skimg2_shadow_count == 0) {
    out->skimg2_shadow_rule_id = r->rule_id;
    out->skimg2_shadow_rule_index = best;
    out->skimg2_shadow_winner_rank = step;
    out->skimg2_shadow_reason_id = r->reason_id;
    out->skimg2_shadow_declared_action = r->action;
   }
   out->skimg2_shadow_count++;
   continue;
  }
  out->evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
  out->rule_id = r->rule_id;
  out->rule_index = best;
  out->winner_rank = step;
  out->reason_id = r->reason_id;
  out->action = r->action;
  out->actual_action = r->action;
  out->mode = r->mode;
  out->stage_verdict = (r->action == PRODUCT_L4_POLICY_ACTION_DROP)
   ? PRODUCT_L4_POLICY_VERDICT_DROP : PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
  product_packet_graph_main.skimg2_shadows += out->skimg2_shadow_count;
  return PRODUCT_L4_POLICY_STATUS_OK;
 }
 product_packet_graph_main.skimg2_shadows += out->skimg2_shadow_count;
 return PRODUCT_L4_POLICY_STATUS_OK;
}
static product_l4_policy_status_t product_packet_graph_dns_tcp_skimg2_match(
 void *opaque, const product_l4_policy_packet_t *packet,
 const product_dns_response_t *facts, uint8_t stage,
 product_l4_policy_position_t position, product_l4_policy_match_result_t *match) {
 product_dns_tcp_match_ctx_t *mctx = (product_dns_tcp_match_ctx_t *)opaque;
 const product_policy_snapshot_t *snap = mctx ? mctx->base : NULL;
 const product_dns_test_policy_t *p = snap ? (const product_dns_test_policy_t *)snap->skimg2 : NULL;
 product_l4_policy_status_t st;
 if (stage == 2 && facts && facts->name_count > 0) {
  product_l4_policy_match_result_t best;
  product_l4_policy_match_result_t best_shadow;
  memset(&best, 0, sizeof(best));
  memset(&best_shadow, 0, sizeof(best_shadow));
  best.evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
  best.stage_verdict = PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
  int have_best = 0, have_shadow = 0;
  u32 total_shadows = 0;
  for (uint8_t i = 0; i < facts->name_count; ++i) {
   product_l4_policy_match_result_t cand;
   st = eval_test_policy(p, packet, facts->names[i].name, facts->names[i].length, position, &cand);
   if (st != PRODUCT_L4_POLICY_STATUS_OK) return st;
   if (cand.skimg2_shadow_count > 0) {
    total_shadows = product_policy_sat_add_u32(total_shadows, cand.skimg2_shadow_count);
    if (!have_shadow || cand.skimg2_shadow_winner_rank < best_shadow.skimg2_shadow_winner_rank) {
     best_shadow = cand; have_shadow = 1;
    }
   }
   if (cand.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH &&
       (!have_best || cand.winner_rank < best.winner_rank)) {
    best = cand; have_best = 1;
   } else if (!have_best && cand.skimg2_deferred_to_post) {
    best = cand;
   }
  }
  if (have_shadow) {
   best.skimg2_shadow_count = total_shadows;
   best.skimg2_shadow_rule_id = best_shadow.skimg2_shadow_rule_id;
   best.skimg2_shadow_rule_index = best_shadow.skimg2_shadow_rule_index;
   best.skimg2_shadow_winner_rank = best_shadow.skimg2_shadow_winner_rank;
   best.skimg2_shadow_reason_id = best_shadow.skimg2_shadow_reason_id;
   best.skimg2_shadow_declared_action = best_shadow.skimg2_shadow_declared_action;
  }
  *match = best;
  st = PRODUCT_L4_POLICY_STATUS_OK;
 } else {
  const char *name = (facts && facts->question.name_length > 0) ? facts->question.name : NULL;
  uint16_t nlen = (facts && facts->question.name_length > 0) ? facts->question.name_length : 0;
  st = eval_test_policy(p, packet, name, nlen, position, match);
 }
 if (mctx) {
  if (position == PRODUCT_L4_POLICY_POSITION_PRE) {
   mctx->pending_pre_shadows =
    (st == PRODUCT_L4_POLICY_STATUS_OK && match->evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH)
     ? match->skimg2_shadow_count : 0;
  } else if (position == PRODUCT_L4_POLICY_POSITION_POST) {
   if (mctx->pending_pre_shadows > 0 && st == PRODUCT_L4_POLICY_STATUS_OK) {
    u32 overlap = mctx->pending_pre_shadows < match->skimg2_shadow_count
     ? mctx->pending_pre_shadows : match->skimg2_shadow_count;
    product_packet_graph_sub_skimg2_shadows(&product_packet_graph_main, snap ? snap->frame_tel : NULL, overlap);
   }
   mctx->pending_pre_shadows = 0;
  } else {
   mctx->pending_pre_shadows = 0;
  }
 }
 return st;
}
static int product_packet_graph_dns_tcp_skimg2_is_domain_drop(
 void *opaque, const product_l4_policy_match_result_t *match) {
 const product_dns_tcp_match_ctx_t *mctx = (const product_dns_tcp_match_ctx_t *)opaque;
 const product_policy_snapshot_t *snap = mctx ? mctx->base : NULL;
 const product_dns_test_policy_t *p = snap ? (const product_dns_test_policy_t *)snap->skimg2 : NULL;
 if (!p || !match || match->evaluation != PRODUCT_L4_POLICY_EVALUATION_MATCH ||
     match->actual_action != PRODUCT_L4_POLICY_ACTION_DROP || match->rule_index >= p->count)
  return 0;
 return p->rules[match->rule_index].domain != NULL;
}
typedef struct {
 u64 generation,revision,snapshot_hash,rule_id;
 u32 rule_index,reason_id;
 u8 stage,verdict,matched,declared_action,actual_action,mode,terminal_preserved;
} product_packet_graph_policy_evaluation_t;
#define PRODUCT_PACKET_GRAPH_POLICY_STAGE_L4 1
#define PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT 1
#define PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP 2
#define clib_memset memset
#define clib_memcpy_fast memcpy
static unsigned vlib_get_worker_index(unsigned thread) {assert(thread==1);return 0;}
/* Every TCP answer event reaches the association owner. */
static void product_packet_graph_dns_associate(vlib_main_t *vm,const product_packet_lease_t *lease,
 const product_dns_response_t *response,const uint8_t *wire,size_t length,
 const product_packet_graph_policy_evaluation_t *evaluation,product_dns_assoc_admission_t *result) {
 (void)vm;(void)lease;(void)response;(void)evaluation;(void)wire;(void)length;
 result->admitted=1;
}
static double vlib_time_now(vlib_main_t *v) {assert(v==&vm);return (double)clock_us/1000000.0;}
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *v,u32 index) {assert(v==&vm && index==3);return &buffer;}
static void *vlib_buffer_get_current(vlib_buffer_t *b) {return b->bytes;}
#include "vpp/product_packet_view.h"
static struct {u64 revision;} network={5};
static __typeof__(network) *product_network_snapshot_current(void) {return &network;}
/* Original TCP fixture has no proxy owner; full Root work accounting is
 * exercised by product_root_dns_adapter_test.c. */
static u64 root_dns_tcp_other_bytes(unsigned owner) {assert(owner<2);return 0;}
uint64_t product_flow_entry_current_incarnation(product_flow_runtime_t *pool,
 const product_owner_assignment_t *assignment,uint64_t generation,uint64_t now)
{(void)assignment;(void)now;assert(pool==(void*)&pool_marker && generation==77);return flow_present?entry.incarnation:0;}
const product_flow_entry_t *product_flow_entry_current(product_flow_runtime_t *pool,
 const product_owner_assignment_t *assignment,uint64_t generation,uint64_t now,uint32_t *slot)
{(void)assignment;(void)now;assert(pool==(void*)&pool_marker && generation==77);*slot=flow_present?3:UINT32_MAX;return flow_present?&entry:NULL;}
static int product_vpn_tun_return_context(u64 generation,u64 token,u64 *inc,u64 *session,u64 *epoch)
{assert(generation==77 && token);*inc=return_incarnation;*session=return_session;*epoch=return_epoch;return !!return_session;}
static unsigned product_packet_graph_worker_count(void) {return 2;}
static void product_packet_graph_flow_observe(vlib_main_t *v,u32 index,product_packet_lease_t *lease,
 const product_packet_graph_policy_evaluation_t *evaluation,int trace,product_flow_entry_observation_t *out)
{
 assert(v==&vm && index==3 && evaluation->generation==77 && !trace);
 ++flow_observations;memset(out,0,sizeof(*out));
 if(retire_during_flow) {
   product_dns_tcp_end(&product_packet_graph_main.dns_tcp[0],77,entry.incarnation);
   ++entry.incarnation;retire_during_flow=0;
 }
 entry.recog = NULL;
 static product_flow_recog_t entry_recog;
 entry.recog = &entry_recog;
 entry_recog.lpi.protocols=fresh_protocols;entry_recog.lpi.available=!!fresh_protocols;
 out->entry=&entry;out->slot=3;
 out->tracker.facts.state=PRODUCT_CT_ESTABLISHED;
 out->tracker.facts.direction=lease->platform.direction==3?PRODUCT_FLOW_DIRECTION_ORIG:PRODUCT_FLOW_DIRECTION_REPLY;
}
static product_dns_observation_record_t records[256];
static unsigned record_count;
static void product_observation_dns(vlib_main_t *v,const product_dns_observation_record_t *record)
{
 assert(v==&vm && record_count<256);records[record_count]=*record;
 records[record_count].length=product_dns_observation_wire_bytes(record);records[record_count].version=product_dns_observation_wire_version(record);
 records[record_count].flags=PRODUCT_OBSERVATION_DNS;++record_count;
}
"""

suffix = r"""
static product_packet_lease_t lease;
static product_policy_snapshot_t snapshot;
static const uint8_t frame[]={0,29,0x12,0x34,1,0,0,1,0,0,0,0,0,0,
 7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
static product_dns_test_rule_t rule(unsigned id,unsigned action,unsigned list)
{
 return (product_dns_test_rule_t){.uid=10123,.rule_id=id,.reason_id=id,
 .action=(uint8_t)action,.match_mode=PRODUCT_DNS_TEST_MATCH_EXACT,
 .domain=(list==0?"example.com":"alias.test")};
}
static void reset(unsigned family)
{
 for(unsigned n=0;n<2;++n) {
  product_dns_tcp_stop(&product_packet_graph_main.dns_tcp[n]);
  product_dns_owner_stop(&product_packet_graph_main.dns_requests[n]);
  product_dns_tcp_start(&product_packet_graph_main.dns_tcp[n],77);
  product_dns_owner_start(&product_packet_graph_main.dns_requests[n],77);
 }
 product_packet_graph_main.generation=77;
 product_packet_graph_main.flow_pools[0]=(void*)&pool_marker;
 product_packet_graph_main.skimg2_shadows=0;
 memset(&bank,0,sizeof(bank));bank.generation=77;
 memset(&test_policy,0,sizeof(test_policy));
 snapshot=(product_policy_snapshot_t){.dns_bank=&bank,.skimg2=&test_policy,.identity={77,3,123}};
 lease=(product_packet_lease_t){.policy_owner_ready=1,.origin_obligation_id=10};
 lease.platform=(product_platform_packet_facts_t){.uid=10123,.availability=9,
  .direction=PRODUCT_PACKET_DIRECTION_OUTPUT,.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE};
 lease.facts=(product_packet_facts_t){.protocol=6,.ip_family=family,
  .l3_status=PRODUCT_PACKET_L3_COMPLETE,.l4_status=PRODUCT_PACKET_L4_COMPLETE,
  .source_port=40000,.destination_port=53,.transport_offset=40,.l4_header_length=20,
  .source_address={192,0,2,2},.destination_address={192,0,2,53}};
 if(family==4) {
  memset(lease.facts.source_address,0,16);memset(lease.facts.destination_address,0,16);
  memcpy(lease.facts.source_address+12,(uint8_t[]){192,0,2,2},4);
  memcpy(lease.facts.destination_address+12,(uint8_t[]){192,0,2,53},4);
 }
 if(family==6) {
  memset(lease.facts.source_address,0,16);memset(lease.facts.destination_address,0,16);
  lease.facts.source_address[0]=lease.facts.destination_address[0]=0x20;
  lease.facts.source_address[1]=lease.facts.destination_address[1]=1;
  lease.facts.source_address[15]=2;lease.facts.destination_address[15]=53;
 }
 lease.assignment.source_is_a=1;lease.assignment.valid=1;
 memset(&entry,0,sizeof(entry));entry.incarnation=8;entry.origin_is_endpoint_a=1;
 flow_present=flow_observations=retire_during_flow=record_count=0;fresh_protocols=0;
 return_incarnation=return_session=return_epoch=0;
}
static product_dns_tcp_graph_t packet_copied(uint32_t sequence,const uint8_t *bytes,size_t length,uint8_t flags,size_t copied)
{
 product_dns_tcp_graph_t context;
 lease.facts.tcp_sequence=sequence;lease.facts.tcp_flags=flags;
 lease.facts.transport_length=20+length;lease.facts.packet_length=60+length;
 assert(copied<=length);
 buffer.current_length=60+copied;if(length) memcpy(buffer.bytes+60,bytes,length);
 uint8_t untouched[4096];memcpy(untouched,buffer.bytes,buffer.current_length);
 ++lease.origin_obligation_id;++clock_us;
 product_packet_graph_dns_tcp_prepare(&vm,3,&lease,&snapshot,&context);
 assert(!memcmp(untouched,buffer.bytes,buffer.current_length));
 assert(lease.terminal_intent==PRODUCT_PACKET_INTENT_NONE); // Normal owner stage settles the one packet verdict.
 return context;
}
static product_dns_tcp_graph_t packet(uint32_t sequence,const uint8_t *bytes,size_t length,uint8_t flags)
{return packet_copied(sequence,bytes,length,flags,length);}
static void anchor(void)
{
 packet(100,NULL,0,2);
 assert(!product_packet_graph_main.dns_tcp[0].active); // Unadmitted SYN reserves nothing.
 flow_present=1;packet(100,NULL,0,2);
 assert(product_packet_graph_main.dns_tcp[0].active==1 && !flow_observations);
}
static void fresh_post_facts_and_rank_advance_flow_once_for_coalesced_frames(void)
{
 for(unsigned family=4;family<=6;family+=2) {
  reset(family);anchor();
  product_dns_test_rule_t rules[]={rule(313,2,0),rule(314,1,0)};
  rules[0].require_app_proto_known=1; rules[0].require_app_proto_mask=UINT64_C(1)<<4;
  rules[1].priority=1;
  test_policy.rules[0]=rules[0]; test_policy.rules[1]=rules[1]; test_policy.count=2;
  fresh_protocols=UINT64_C(1)<<4;
  product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
  assert(context.complete && context.flow_observed && context.match.rule_id==313);
  assert(context.match.actual_action==2 && flow_observations==1 && record_count==1);
  assert(records[0].protocol==6 && records[0].winner==313 && records[0].message_sequence==1);
  assert(records[0].tcp_sequence==101 && records[0].packet_direction==3);
  assert(records[0].family==family && records[0].caller==1 && records[0].domain_available);
  assert(records[0].length==704 && records[0].version==8);
 }
 reset(4);anchor();product_dns_test_rule_t allow=rule(314,1,0);
 test_policy.rules[0]=allow; test_policy.count=1;
 uint8_t combined[sizeof(frame)*3];for(unsigned n=0;n<3;++n) memcpy(combined+n*sizeof(frame),frame,sizeof(frame));
 product_dns_tcp_graph_t context=packet(101,combined,sizeof(combined),0x18);
 assert(context.complete && context.match.rule_id==314 && flow_observations==1 && record_count==3);
 for(unsigned n=0;n<3;++n) {
  assert(records[n].token==records[0].token && records[n].message_sequence==n+1);
  assert(records[n].coverage==1 && records[n].actual_action==1);
 }
}
static void pre_drop_skips_flow_and_incomplete_bytes_keep_the_normal_final_decision(void)
{
 reset(4);anchor();product_dns_test_rule_t deny=rule(315,2,0);deny.domain=NULL;
 test_policy.rules[0]=deny; test_policy.count=1;
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(context.complete && context.match.rule_id==315 && !context.flow_observed && !flow_observations);
 reset(4);anchor();context=packet(101,frame,1,0x18);
 assert(!context.complete && context.pending_valid && !context.flow_observed && !record_count);
 product_packet_graph_policy_evaluation_t final={.generation=77,.revision=3,.snapshot_hash=123,
  .matched=1,.rule_id=315,.declared_action=2,.actual_action=2,.verdict=PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP};
 product_flow_entry_observation_t flow={.entry=&entry,.slot=3};
 product_packet_graph_dns_record(&vm,&lease,&snapshot,&context.pending.facts.question,NULL,0,&final,&flow);
 assert(record_count==1 && records[0].coverage==PRODUCT_DNS_TCP_PENDING);
 assert(records[0].winner==315 && records[0].actual_action==2 && !records[0].domain_available && !records[0].name_length);
}
static void current_flow_retirement_cannot_reuse_or_free_an_active_byte_borrow(void)
{
 reset(4);anchor();product_dns_test_rule_t deny=rule(316,2,0);
 test_policy.rules[0]=deny; test_policy.count=1;retire_during_flow=1;
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(context.flow_observed && !context.complete && context.pending_valid && flow_observations==1);
 assert(context.pending.facts.question.coverage==PRODUCT_DNS_TCP_MIDSTREAM);
 assert(!context.pending.facts.question.name_length && !context.pending.facts.question.packet.domain_available);
 assert(!product_packet_graph_main.dns_tcp[0].active && !product_packet_graph_main.dns_tcp[0].allocated_bytes);
}
static void insufficient_coverage_keeps_actual_root_records_and_generic_verdict(void)
{
 for(unsigned family=4;family<=6;family+=2)
  for(unsigned scenario=0;scenario<7;++scenario) {
   reset(family);product_dns_tcp_graph_t context;unsigned expected;
   if(scenario==0) {
    flow_present=1;context=packet(101,frame,sizeof(frame),0x18);expected=PRODUCT_DNS_TCP_MIDSTREAM;
   } else {
    anchor();
    if(scenario==1) {context=packet(132,frame,sizeof(frame),0x18);expected=PRODUCT_DNS_TCP_GAP;}
    else if(scenario==2) {
     packet(101,frame,10,0x18);uint8_t changed[10];memcpy(changed,frame,10);changed[4]^=1;
     context=packet(101,changed,sizeof(changed),0x18);expected=PRODUCT_DNS_TCP_CONFLICT;
    } else if(scenario==3) {
     context=packet_copied(101,frame,sizeof(frame),0x18,10);expected=PRODUCT_DNS_COPY_GAP;
    } else if(scenario==4) {
     context=packet(101+65537,frame,1,0x18);expected=PRODUCT_DNS_CAPACITY;
    } else if(scenario==5) {
     packet(101,frame,1,0x18);clock_us+=PRODUCT_DNS_REQUEST_US;
     product_dns_tcp_expire(&product_packet_graph_main.dns_tcp[0],clock_us);
     context=packet(102,frame+1,sizeof(frame)-1,0x18);expected=PRODUCT_DNS_TCP_EXPIRED;
    } else {
     product_dns_test_rule_t generic=rule(999,2,0);generic.domain=NULL;
     test_policy.rules[0]=generic; test_policy.count=1;
     uint8_t malformed[13]={0,11};context=packet(101,malformed,sizeof(malformed),0x18);
     expected=PRODUCT_DNS_MALFORMED;
    }
   }
   if(scenario==6) {
    assert(!context.complete && !context.pending_valid && record_count==1);
    assert(records[0].coverage==expected && records[0].family==family && records[0].message_sequence==1);
    assert(records[0].actual_action==2 && records[0].winner==999 && !records[0].domain_available);
    continue;
   }
   assert(!context.complete && context.pending_valid && context.pending.facts.question.coverage==expected);
   product_packet_graph_policy_evaluation_t final={.generation=77,.revision=3,.snapshot_hash=123,
    .matched=1,.rule_id=999,.declared_action=2,.actual_action=2,.verdict=PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP};
   product_flow_entry_observation_t flow={.entry=&entry,.slot=3};
   product_packet_graph_dns_record(&vm,&lease,&snapshot,&context.pending.facts.question,NULL,0,&final,&flow);
   assert(record_count==1 && records[0].coverage==expected && records[0].family==family);
   assert(records[0].actual_action==2 && records[0].winner==999 && !records[0].domain_available);
   assert(!records[0].name_length && records[0].message_sequence==(scenario==6?1:0));
  }
 reset(4);flow_present=1;lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
 lease.facts.source_port=53;lease.facts.destination_port=40000;
 product_dns_tcp_graph_t context=packet(501,frame,sizeof(frame),0x18);
 assert(context.pending_valid && context.pending.stage==2 && context.pending.facts.correlation==PRODUCT_DNS_UNMATCHED);
 assert(context.pending.facts.question.coverage==PRODUCT_DNS_TCP_MIDSTREAM);
}
static void injected_packets_do_not_acquire_original_path_framing(void)
{
 reset(4);
 lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_GRAPH_INJECTED;
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(!context.complete && !context.pending_valid && !product_packet_graph_main.dns_tcp[0].active);
}
static void vpn_direct_queries_share_framing_and_per_message_policy(void)
{
 for(unsigned family=4;family<=6;family+=2) {
  reset(family);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
  anchor();
  product_dns_test_rule_t deny=rule(314,2,0);
  test_policy.rules[0]=deny; test_policy.count=1;
  product_dns_tcp_graph_t context=packet(101,frame,1,0x18);
  assert(!context.complete && context.pending_valid);
  context=packet(102,frame+1,sizeof(frame)-1,0x18);
  assert(context.complete && context.match.rule_id==314 && context.match.actual_action==2);
  assert(record_count==1 && records[0].adapter_profile==2 && records[0].protocol==6);
  assert(records[0].caller==PRODUCT_DNS_CALLER_PLATFORM_APP && records[0].message_sequence==1);
 }
}
static void vpn_split_unknown_caller_keeps_current_packet_uid_for_generic_policy(void)
{
 unsigned failures=0;
 for(unsigned family=4;family<=6;family+=2)
  for(unsigned current_known=0;current_known<2;++current_known)
   for(unsigned post=0;post<2;++post) {
  reset(family);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
  lease.platform.uid=current_known?UINT32_MAX:2000;
  lease.platform.availability=current_known?0:PRODUCT_PLATFORM_UID_KNOWN;
  anchor();
  product_dns_test_rule_t rules[]={rule(314,2,0),rule(315,2,0)};
  rules[0].uid=rules[1].uid=2000;rules[1].priority=1;rules[1].domain=NULL;
  if(post) {
   rules[1].require_app_proto_known=1; rules[1].require_app_proto_mask=UINT64_C(1)<<4;
   fresh_protocols=UINT64_C(1)<<4;
  }
  test_policy.rules[0]=rules[0]; test_policy.rules[1]=rules[1]; test_policy.count=2;
  product_dns_tcp_graph_t context=packet(101,frame,1,0x18);
  assert(!context.complete && context.pending_valid);
  lease.platform.uid=current_known?2000:UINT32_MAX;
  lease.platform.availability=current_known?PRODUCT_PLATFORM_UID_KNOWN:0;
  context=packet(102,frame+1,sizeof(frame)-1,0x18);
  assert(context.complete && record_count==1);
  if(context.match.actual_action!=(current_known?2:0) || context.match.rule_id!=(current_known?315:0)) {
   fprintf(stderr,"split UID family=%u current_known=%u post=%u actual_action=%u winner=%llu expected_action=%u\n",
    family,current_known,post,context.match.actual_action,(unsigned long long)context.match.rule_id,current_known?2:0);
   ++failures;
  }
  assert(records[0].caller==PRODUCT_DNS_CALLER_UNKNOWN && !records[0].domain_available);
  assert(records[0].uid==(current_known?UINT32_MAX:2000)); // first-byte identity is immutable
  assert(records[0].packet_uid==(current_known?2000:UINT32_MAX));
 }
 assert(!failures);
}
static void retained_unknown_question_rechecks_current_uid_without_rewriting_admission(void)
{
 reset(4);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
 lease.platform.uid=UINT32_MAX;lease.platform.availability=0;anchor();
 product_dns_test_rule_t generic=rule(315,2,0);generic.uid=2000;generic.domain=NULL;
 test_policy.rules[0]=generic; test_policy.count=1;
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(context.complete && record_count==1 && records[0].actual_action==1);
 lease.platform.uid=2000;lease.platform.availability=PRODUCT_PLATFORM_UID_KNOWN;
 ++snapshot.identity.revision;
 context=packet(132,frame,1,0x18);
 assert(!context.complete && context.pending_valid && record_count==1);
 product_l4_policy_packet_t current;product_packet_graph_l4_packet_projection(&lease,&current);
 product_l4_policy_match_result_t actual;
 assert(!eval_test_policy(&test_policy,&current,NULL,0,PRODUCT_L4_POLICY_POSITION_ALL,&actual));
 assert(actual.rule_id==315 && actual.actual_action==2);
 lease.platform.uid=UINT32_MAX;lease.platform.availability=0;++snapshot.identity.revision;
 context=packet(132,frame,1,0x18);
 assert(!context.complete && record_count==2 && records[1].actual_action==1);
 assert(records[1].tcp_continuation && records[1].packet_uid==UINT32_MAX && !records[1].winner);
 assert(records[0].actual_action==1 && !records[0].winner && records[0].policy_revision==3);
}
static void retained_query_generic_output_rule_cannot_drop_a_current_input_packet(void)
{
 reset(4);anchor();
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(context.complete && record_count==1 && records[0].actual_action==1);
 product_dns_test_rule_t generic=rule(315,2,0);
 generic.domain=NULL;generic.direction=PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
 test_policy.rules[0]=generic; test_policy.count=1;++snapshot.identity.revision;
 lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
 lease.facts.source_port=53;lease.facts.destination_port=40000;
 uint8_t address[16];memcpy(address,lease.facts.source_address,16);
 memcpy(lease.facts.source_address,lease.facts.destination_address,16);
 memcpy(lease.facts.destination_address,address,16);
 packet(500,NULL,0,0x12);
 context=packet(501,frame,1,0x18);
 product_l4_policy_packet_t current;product_packet_graph_l4_packet_projection(&lease,&current);
 product_l4_policy_match_result_t actual;
 assert(!eval_test_policy(&test_policy,&current,NULL,0,PRODUCT_L4_POLICY_POSITION_ALL,&actual));
 assert(!actual.evaluation && !context.complete && context.pending_valid);
 if(record_count!=1 || records[0].actual_action!=1 || records[0].policy_revision!=3) for(unsigned n=0;n<record_count;++n)
  fprintf(stderr,"retained generic normal n=%u action=%u winner=%llu continuation=%u revision=%llu\n",
   n,records[n].actual_action,(unsigned long long)records[n].winner,records[n].tcp_continuation,(unsigned long long)records[n].policy_revision);
 assert(record_count==1 && records[0].actual_action==1 && records[0].policy_revision==3);
}
static void retained_mixed_dns_or_packet_rule_keeps_its_whole_rule_restriction(void)
{
 reset(4);lease.platform.uid=2000;lease.platform.availability=PRODUCT_PLATFORM_UID_KNOWN;anchor();
 product_dns_test_rule_t mixed=rule(316,2,0);mixed.uid=2000;
 mixed.or_protocol=0xFEu; mixed.direction=3;
 test_policy.rules[0]=mixed; test_policy.count=1;
 product_dns_tcp_graph_t context=packet(101,frame,sizeof(frame),0x18);
 assert(context.complete && context.match.rule_id==316 && context.match.actual_action==2);
 assert(records[0].caller==PRODUCT_DNS_CALLER_UNKNOWN && !records[0].domain_available);
 lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
 lease.facts.source_port=53;lease.facts.destination_port=40000;
 uint8_t address[16];memcpy(address,lease.facts.source_address,16);
 memcpy(lease.facts.source_address,lease.facts.destination_address,16);
 memcpy(lease.facts.destination_address,address,16);
 packet(500,NULL,0,0x12);context=packet(501,frame,1,0x18);
 assert(context.complete && context.match.rule_id==316 && context.match.actual_action==2);
 assert(record_count==2 && records[1].tcp_continuation && records[1].winner==316);
}
static void vpn_direct_binding_preserves_original_query_and_actual_return_context(void)
{
 for(unsigned family=4;family<=6;family+=2) {
  reset(family);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
  lease.platform.availability|=PRODUCT_PLATFORM_CONTEXT_KNOWN;lease.platform.network_context_id=3;
  anchor();
  /* The Direct input accepts SYN before the asynchronous protect/bind reply. */
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,0,0,0);
  product_packet_graph_dns_transport_bound(&vm,77,71,9,7,1);
  packet(101,frame,sizeof(frame),0x18);
  const uint64_t query_token=lease.origin_obligation_id;
  product_packet_graph_dns_request_transport(&vm,77,query_token,8,71,9,7,1);
  lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
  lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
  lease.platform.availability=PRODUCT_PLATFORM_CONTEXT_KNOWN;lease.platform.network_context_id=7;
  lease.facts.source_port=53;lease.facts.destination_port=40000;
  uint8_t address[16];memcpy(address,lease.facts.source_address,16);
  memcpy(lease.facts.source_address,lease.facts.destination_address,16);
  memcpy(lease.facts.destination_address,address,16);
  return_incarnation=8;return_session=71;return_epoch=9;
  packet(500,NULL,0,0x12);
  uint8_t response[sizeof(frame)];memcpy(response,frame,sizeof(frame));response[4]=0x81;response[5]=0x80;
  product_dns_tcp_graph_t context=packet(501,response,sizeof(response),0x18);
  assert(context.complete && record_count==2);
  assert(records[1].correlation==PRODUCT_DNS_CORRELATED && records[1].query_token==query_token);
  assert(records[1].query_incarnation==8 && records[1].transport_session==71 && records[1].underlay_epoch==9);
  assert(records[1].caller==PRODUCT_DNS_CALLER_PLATFORM_APP && records[1].packet_uid==UINT32_MAX);
  assert(records[1].network==7 && records[1].adapter_profile==2 && records[1].packet_direction==1);
  assert(product_packet_graph_main.dns_tcp[0].active==1);
 }
}
static void prebroker_synack_anchors_only_the_exact_selected_tcp_session(void)
{
 for(unsigned family=4;family<=6;family+=2)
  for(unsigned bound_before=0;bound_before<2;++bound_before) {
  reset(family);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;anchor();
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,0,0,0);
  if(bound_before) product_packet_graph_dns_transport_bound(&vm,77,71,9,7,1);
  packet(101,frame,sizeof(frame),0x18);
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,bound_before?9:0,7,bound_before);
  lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
  lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;lease.platform.availability=0;
  lease.facts.source_port=53;lease.facts.destination_port=40000;
  uint8_t address[16];memcpy(address,lease.facts.source_address,16);
  memcpy(lease.facts.source_address,lease.facts.destination_address,16);
  memcpy(lease.facts.destination_address,address,16);
  return_incarnation=8;return_session=71;return_epoch=0;
  /* The local handshake was stamped before the broker completed, even when
   * its queued graph execution happens after the real binding publication. */
  packet(500,NULL,0,0x12);
  if(!bound_before) product_packet_graph_dns_transport_bound(&vm,77,71,9,7,1);
  /* Zero-epoch DNS data remains ineligible and cannot consume the frame. */
  uint8_t response[sizeof(frame)];memcpy(response,frame,sizeof(frame));response[4]=0x81;response[5]=0x80;
  product_dns_tcp_graph_t context=packet(501,response,sizeof(response),0x18);
  assert(!context.complete && context.pending_valid && record_count==1);
  return_epoch=9;lease.platform.availability=PRODUCT_PLATFORM_CONTEXT_KNOWN;
  lease.platform.network_context_id=7;
  context=packet(501,response,sizeof(response),0x18);
  assert(context.complete && record_count==2 && records[1].coverage==PRODUCT_DNS_QUERY_COMPLETE);
  assert(records[1].transport_session==71 && records[1].underlay_epoch==9);
 }
}
static void invalid_prebroker_handshakes_cannot_anchor_current_reverse_bytes(void)
{
 for(unsigned scenario=0;scenario<7;++scenario) {
  reset(scenario%2?6:4);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;anchor();
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,0,0,0);
  packet(101,frame,sizeof(frame),0x18);
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,0,0,0);
  lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
  lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;lease.platform.availability=0;
  lease.facts.source_port=53;lease.facts.destination_port=40000;
  uint8_t address[16];memcpy(address,lease.facts.source_address,16);
  memcpy(lease.facts.source_address,lease.facts.destination_address,16);
  memcpy(lease.facts.destination_address,address,16);
  return_incarnation=8;return_session=71;return_epoch=0;
  if(scenario==0) return_incarnation=7;
  if(scenario==1) return_session=70;
  if(scenario==2) return_incarnation=return_session=0;
  if(scenario==3) ++network.revision;
  if(scenario==4) {lease.platform.availability=PRODUCT_PLATFORM_CONTEXT_KNOWN;lease.platform.network_context_id=7;}
  uint8_t one=0;
  packet(999,scenario==5?&one:NULL,scenario==5?1:0,scenario==6?2:0x12);
  return_incarnation=8;return_session=71;return_epoch=0;network.revision=5;
  lease.platform.availability=0;
  packet(500,NULL,0,0x12);
  product_packet_graph_dns_transport_bound(&vm,77,71,9,7,1);
  return_epoch=9;lease.platform.availability=PRODUCT_PLATFORM_CONTEXT_KNOWN;lease.platform.network_context_id=7;
  uint8_t response[sizeof(frame)];memcpy(response,frame,sizeof(frame));response[4]=0x81;response[5]=0x80;
  product_dns_tcp_graph_t context=packet(501,response,sizeof(response),0x18);
  assert(context.complete && record_count==2 && records[1].coverage==PRODUCT_DNS_QUERY_COMPLETE);
  assert(records[1].correlation==PRODUCT_DNS_CORRELATED && records[1].underlay_epoch==9);
 }
}
static void return_stamp_survives_an_unavailable_current_flow(void)
{
 reset(4);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
 product_dns_tcp_graph_t context={.lease=&lease,.flow_observed=1};
 product_l4_policy_packet_t packet={0};
 product_dns_identity_t identity={.generation=77,.incarnation=8,.transport_session=71,.underlay_epoch=9};
 assert(!product_packet_graph_dns_tcp_flow_facts(&context,&packet,&identity));
 assert(identity.incarnation==8 && identity.transport_session==71 && identity.underlay_epoch==9);
 assert(!packet.ct_state_known && !packet.flow_direction_known);
}
static void stale_direct_returns_cannot_change_current_framing_or_reopen_a_closed_flow(void)
{
 for(unsigned scenario=0;scenario<7;++scenario) {
  reset(scenario%2?6:4);lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;anchor();
  product_packet_graph_dns_request_transport(&vm,77,lease.origin_obligation_id,8,71,9,0,0);
  packet(101,frame,sizeof(frame),0x18);uint64_t query_token=lease.origin_obligation_id;
  product_packet_graph_dns_request_transport(&vm,77,query_token,8,71,9,0,0);
  lease.platform.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN;
  lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
  lease.facts.source_port=53;lease.facts.destination_port=40000;
  uint8_t address[16];memcpy(address,lease.facts.source_address,16);
  memcpy(lease.facts.source_address,lease.facts.destination_address,16);
  memcpy(lease.facts.destination_address,address,16);
  return_incarnation=8;return_session=71;return_epoch=9;
  packet(500,NULL,0,0x12);
  if(scenario==0) return_incarnation=7;
  if(scenario==1) return_session=70;
  if(scenario==2) return_epoch=8;
  if(scenario==3) return_session=return_epoch=return_incarnation=0;
  if(scenario==4) ++network.revision;
  if(scenario==5) {lease.platform.availability|=PRODUCT_PLATFORM_CONTEXT_KNOWN;lease.platform.network_context_id=3;}
  if(scenario==6) {
   /* Old-generation/incarnation events have no effect on the current flow. */
   product_dns_tcp_end(&product_packet_graph_main.dns_tcp[0],76,8);
   product_dns_tcp_end(&product_packet_graph_main.dns_tcp[0],77,7);
   product_packet_graph_dns_request_transport(&vm,76,query_token,8,99,99,0,0);
   product_packet_graph_dns_transport_bound(&vm,76,71,99,0,0);
   product_packet_graph_dns_request_transport(&vm,77,query_token,7,99,99,0,0);
   return_session=99;
  }
  uint8_t response[sizeof(frame)];memcpy(response,frame,sizeof(frame));response[4]=0x81;response[5]=0x80;
  product_dns_tcp_graph_t context=packet(501,response,7,0x18);
  assert(!context.complete && context.pending_valid && context.pending.facts.question.coverage==PRODUCT_DNS_TCP_MIDSTREAM);
  assert(product_packet_graph_main.dns_tcp[0].active==1 && record_count==1);
  return_incarnation=8;return_session=71;return_epoch=9;network.revision=5;lease.platform.availability=0;
  context=packet(501,response,sizeof(response),0x18);
  assert(context.complete && record_count==2 && records[1].correlation==PRODUCT_DNS_CORRELATED);
  assert(records[1].query_token==query_token && records[1].message_sequence==1);
  product_dns_tcp_end(&product_packet_graph_main.dns_tcp[0],77,8);
  assert(!product_packet_graph_main.dns_tcp[0].active && !product_packet_graph_main.dns_tcp[0].allocated_bytes);
  context=packet(501,response,sizeof(response),0x18);
  assert(!context.complete && context.pending_valid && !product_packet_graph_main.dns_tcp[0].active);
  product_dns_tcp_stop(&product_packet_graph_main.dns_tcp[0]);
  product_dns_owner_stop(&product_packet_graph_main.dns_requests[0]);
  product_packet_graph_dns_request_transport(&vm,77,query_token,8,71,9,0,0);
  product_packet_graph_dns_transport_bound(&vm,77,71,9,0,0);
  context=packet(501,response,sizeof(response),0x18);
  assert(!context.complete && !context.pending_valid && !product_packet_graph_main.dns_tcp[0].active);
 }
}
static void every_coalesced_malformed_frame_keeps_its_own_normal_identity(void)
{
 for(unsigned family=4;family<=6;family+=2)
  for(unsigned response=0;response<2;++response)
   for(unsigned deny=0;deny<2;++deny)
    for(unsigned mixed=0;mixed<2;++mixed) {
    reset(family);anchor();
    if(response) {
     lease.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
     lease.facts.source_port=53;lease.facts.destination_port=40000;
     uint8_t address[16];memcpy(address,lease.facts.source_address,16);
     memcpy(lease.facts.source_address,lease.facts.destination_address,16);
     memcpy(lease.facts.destination_address,address,16);
     packet(500,NULL,0,0x12);
    }
    if(deny) {
     product_dns_test_rule_t generic=rule(999,2,0);generic.domain=NULL;
     test_policy.rules[0]=generic; test_policy.count=1;
    }
    const uint8_t malformed[]={0,3,0x12,0x34,0x81,0,3,0x56,0x78,0x81};
    uint8_t wire[sizeof(malformed)+sizeof(frame)];size_t size=sizeof(malformed);
    if(mixed) {
     memcpy(wire,malformed,5);memcpy(wire+5,frame,sizeof(frame));
     if(response) {wire[9]=0x81;wire[10]=0x80;}
     memcpy(wire+5+sizeof(frame),malformed+5,5);size+=sizeof(frame);
    } else memcpy(wire,malformed,size);
    product_dns_tcp_graph_t context=packet(response?501:101,wire,size,0x18);
    if(context.pending_valid) {
     product_packet_graph_policy_evaluation_t final={.generation=77,.revision=3,.snapshot_hash=123,
      .matched=deny,.rule_id=deny?999:0,.declared_action=deny?2:0,.actual_action=deny?2:0,
      .verdict=deny?PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP:PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT};
     product_packet_graph_dns_record(&vm,&lease,&snapshot,&context.pending.facts.question,
      response?&context.pending.facts:NULL,context.pending.facts.correlation,&final,&context.flow);
    }
    assert(record_count==2+mixed && "every framed malformed message must reach normal history");
    for(unsigned n=0;n<2+mixed;++n) {
     unsigned valid=mixed && n==1;
     assert(records[n].coverage==(valid?PRODUCT_DNS_QUERY_COMPLETE:PRODUCT_DNS_MALFORMED));
     assert(records[n].message_sequence==n+1);
     assert(records[n].token==records[0].token && records[n].stage==(response?2:1));
     assert(records[n].actual_action==(deny?2:1) && records[n].winner==(deny?999:0));
     assert(records[n].family==family);
     if(!valid) assert(!records[n].domain_available && !records[n].name_length);
    }
    assert(context.complete==(int)mixed && flow_observations==(deny?0:1));
   }
}
static product_l4_policy_status_t test_scoped_custom_match(
 void *ctx,const product_l4_policy_packet_t *packet,const product_dns_response_t *facts,
 uint8_t stage,product_l4_policy_position_t position,product_l4_policy_match_result_t *match)
{
 (void)ctx;(void)packet;(void)facts;(void)stage;(void)position;
 memset(match,0,sizeof(*match));
 match->evaluation=PRODUCT_L4_POLICY_EVALUATION_MATCH;
 match->rule_id=777; match->action=PRODUCT_L4_POLICY_ACTION_ALLOW;
 match->actual_action=PRODUCT_L4_POLICY_ACTION_ALLOW;
 match->stage_verdict=PRODUCT_L4_POLICY_VERDICT_PASS_NEXT;
 match->skimg2_scope_id=42;
 return PRODUCT_L4_POLICY_STATUS_OK;
}
typedef struct {
 unsigned calls;
 product_dns_tcp_event_t events[8];
 product_dns_tcp_event_t last;
} scope_retransmit_obs_t;
static void scope_retransmit_observer(void *ctx,const product_dns_tcp_event_t *ev)
{
 scope_retransmit_obs_t *o=ctx;
 if (o->calls < 8) o->events[o->calls]=*ev;
 o->calls++;
 o->last=*ev;
}
static void scoped_tcp_dns_retransmission_preserves_scope_and_defers_correlation(void)
{
 reset(4);
 flow_present=1; entry.incarnation=88;
 product_dns_context_t dns={.domains_available=1,.caller=PRODUCT_DNS_CALLER_PLATFORM_APP};
 product_packet_graph_l4_packet_projection(&lease,&dns.packet);
 product_dns_identity_t id={.generation=77,.network_revision=5,.now_us=100,.profile=1,.incarnation=88};
 product_dns_tcp_owner_t *tcp_owner=&product_packet_graph_main.dns_tcp[0];
 product_dns_owner_t *req_owner=&product_packet_graph_main.dns_requests[0];
 /* 1) SYN anchors sequence 1000 -> base=1001 */
 product_dns_tcp_input_t syn={.context=dns,.identity=id,.policy={77,3,123,0},
  .sequence=1000,.flags=2,.token=101,.custom_match=test_scoped_custom_match,.defer_remember=1};
 scope_retransmit_obs_t obs={0};
 product_dns_tcp_process(tcp_owner,req_owner,&syn,scope_retransmit_observer,&obs);
 product_dns_tcp_txn_commit(tcp_owner);
 assert(obs.calls==0);
 /* 2) Sol P1-1: Coalesced TWO frames (frame1 + frame2) in ONE TCP segment with defer_remember=1:
  *    - Both frames emit scope_id=42 & needs_remember=1, req_owner->active == 0!
  *    - Owner budget tracks lazy txn allocation cleanly (< PRODUCT_DNS_WORK_BYTES).
  *    - Simulate SCOPE rejection via product_dns_tcp_txn_rollback() -> rolls back BOTH frames & counters! */
 static const uint8_t frame2[]={0,28,0x56,0x78,1,0,0,1,0,0,0,0,0,0,
  6,'s','e','c','o','n','d',3,'c','o','m',0,0,1,0,1};
 uint8_t two_frames[sizeof(frame)+sizeof(frame2)];
 memcpy(two_frames, frame, sizeof(frame));
 memcpy(two_frames + sizeof(frame), frame2, sizeof(frame2));
 product_dns_tcp_input_t qin={.context=dns,.identity=id,.policy={77,3,123,0},
  .bytes=two_frames,.copied=sizeof(two_frames),.length=sizeof(two_frames),.sequence=1001,.flags=0x18,.token=101,
  .custom_match=test_scoped_custom_match,.defer_remember=1};
 product_dns_tcp_process(tcp_owner,req_owner,&qin,scope_retransmit_observer,&obs);
 assert(obs.calls==2 && obs.events[0].match.skimg2_scope_id==42 && obs.events[1].match.skimg2_scope_id==42);
 assert(obs.events[0].needs_remember==1 && obs.events[1].needs_remember==1);
 assert(product_dns_owner_active(req_owner,100)==0);
 assert(tcp_owner->allocated_bytes > 0 && tcp_owner->allocated_bytes <= PRODUCT_DNS_WORK_BYTES);
 /* Roll back the rejected coalesced segment! */
 product_dns_tcp_txn_rollback(tcp_owner);
 assert(tcp_owner->messages == 0);
 /* 3) Split/partial retransmission of frame 1 first (half bytes, then rest of frame 1) + frame 2:
  *    MUST NOT drop frame 1 or frame 2 to OLD_BYTES; BOTH MUST replay scope_id=42! */
 size_t split_pt = sizeof(frame) / 2;
 memset(&obs,0,sizeof(obs));
 product_dns_tcp_input_t part1 = qin;
 part1.bytes = two_frames; part1.copied = split_pt; part1.length = split_pt; part1.sequence = 1001;
 product_dns_tcp_process(tcp_owner,req_owner,&part1,scope_retransmit_observer,&obs);
 assert(obs.calls==1 && obs.events[0].facts.question.coverage==PRODUCT_DNS_TCP_PENDING); /* incomplete frame 1 buffered cleanly */
 product_dns_tcp_txn_commit(tcp_owner);

 memset(&obs,0,sizeof(obs));
 product_dns_tcp_input_t part2 = qin;
 part2.bytes = two_frames + split_pt;
 part2.copied = sizeof(two_frames) - split_pt;
 part2.length = sizeof(two_frames) - split_pt;
 part2.sequence = 1001 + (uint32_t)split_pt;
 product_dns_tcp_process(tcp_owner,req_owner,&part2,scope_retransmit_observer,&obs);
 assert(obs.calls==2 && obs.events[0].match.skimg2_scope_id==42 && obs.events[1].match.skimg2_scope_id==42);
 assert(obs.events[0].facts.question.coverage==PRODUCT_DNS_QUERY_COMPLETE);
 assert(obs.events[1].facts.question.coverage==PRODUCT_DNS_QUERY_COMPLETE);
 /* 4) Now SCOPE admits the split retransmission: commit txn + commit remember -> responses correlate! */
 product_dns_tcp_txn_commit(tcp_owner);
 product_dns_policy_identity_t pol={77,3,123,777};
 for (unsigned k = 0; k < 2; ++k) {
  product_dns_correlation_t corr=product_dns_remember(req_owner,&obs.events[k].facts.question,&id,101,&pol);
  assert(corr==PRODUCT_DNS_CORRELATED);
  product_dns_tcp_record_correlation(tcp_owner,77,88,obs.events[k].message_sequence,corr);
 }
 assert(product_dns_owner_active(req_owner,100)==2);
 /* 5) Sol New P1-A + P2-1: Reverse-order replies for coalesced queries sharing token=101!
  *    Reply for Q2 (second.com, id=0x5678) arrives FIRST -> committing it MUST mark ONLY Q2
  *    as replied and MUST leave Q1 (example.com, id=0x1234) unreplied so Q1's later reply matches! */
 static const uint8_t resp2_wire[]={0x56,0x78,0x81,0x80,0,1,0,1,0,0,0,0,
  6,'s','e','c','o','n','d',3,'c','o','m',0,0,1,0,1,
  0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,198,51,100,10};
 static const uint8_t resp1_wire[]={0x12,0x34,0x81,0x80,0,1,0,1,0,0,0,0,
  7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1,
  0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,198,51,100,9};
 product_dns_context_t rctx=dns;
 rctx.packet.direction=1; rctx.packet.source_port=53; rctx.packet.destination_port=40000;
 memcpy(rctx.packet.source_address,dns.packet.destination_address,16);
 memcpy(rctx.packet.destination_address,dns.packet.source_address,16);
 product_dns_response_t resp2, resp1;
 product_dns_inspect_response_ex(resp2_wire,sizeof(resp2_wire),&rctx,&id,req_owner,&resp2,0);
 assert(resp2.correlation==PRODUCT_DNS_CORRELATED && resp2.reply_commit==PRODUCT_DNS_REPLY_COMMIT_MATCHED);
 assert(resp2.matched_request_seq!=0 && resp2.matched_request_slot<PRODUCT_DNS_REQUESTS);
 assert(req_owner->matched==0 && req_owner->unmatched==0);
 product_dns_commit_response_reply(req_owner,77,&resp2);
 assert(req_owner->matched==1 && req_owner->unmatched==0 && resp2.reply_commit==PRODUCT_DNS_REPLY_COMMIT_NONE);
 /* Verify EXACT slot: Q2 replied==1, Q1 still replied==0! */
 assert(req_owner->requests[resp2.matched_request_slot].replied==1);
 unsigned q1_replied = 99, q2_replied = 99;
 for (unsigned ri = 0; ri < PRODUCT_DNS_REQUESTS; ++ri) {
  if (!req_owner->requests[ri].active) continue;
  if (req_owner->requests[ri].query.id == 0x1234) q1_replied = req_owner->requests[ri].replied;
  if (req_owner->requests[ri].query.id == 0x5678) q2_replied = req_owner->requests[ri].replied;
 }
 assert(q1_replied == 0 && q2_replied == 1);
 /* Second commit (e.g. continuation) is a strict no-op! */
 product_dns_commit_response_reply(req_owner,77,&resp2);
 assert(req_owner->matched==1 && req_owner->unmatched==0);
 /* Now Q1 reply arrives -> MUST correlate and commit exact Q1 slot! */
 product_dns_inspect_response_ex(resp1_wire,sizeof(resp1_wire),&rctx,&id,req_owner,&resp1,0);
 assert(resp1.correlation==PRODUCT_DNS_CORRELATED && resp1.reply_commit==PRODUCT_DNS_REPLY_COMMIT_MATCHED);
 assert(resp1.matched_request_slot != resp2.matched_request_slot);
 product_dns_commit_response_reply(req_owner,77,&resp1);
 assert(req_owner->matched==2 && req_owner->unmatched==0);
 assert(req_owner->requests[resp1.matched_request_slot].replied==1);
 /* Wrong generation or NONE commit MUST NOT increment unmatched! */
 product_dns_response_t skipped_resp = {0};
 skipped_resp.correlation = PRODUCT_DNS_AMBIGUOUS;
 skipped_resp.reply_commit = PRODUCT_DNS_REPLY_COMMIT_NONE;
 product_dns_commit_response_reply(req_owner,77,&skipped_resp);
 assert(req_owner->unmatched==0);

 /* 6) Sol New P1-D: DNS transaction storage unavailable under budget pressure emits txn_unavailable=1! */
 product_dns_tcp_owner_t *oom_tcp = calloc(1, sizeof(*oom_tcp));
 assert(oom_tcp != NULL);
 product_dns_tcp_start(oom_tcp, 77);
 oom_tcp->external_bytes = PRODUCT_DNS_WORK_BYTES;
 memset(&obs, 0, sizeof(obs));
 product_dns_tcp_process(oom_tcp, req_owner, &qin, scope_retransmit_observer, &obs);
 assert(obs.calls == 1 && obs.events[0].txn_unavailable == 1);
 assert(oom_tcp->active == 0 && oom_tcp->txn == NULL);
 product_dns_tcp_stop(oom_tcp);
 free(oom_tcp);

 /* 7) Neon P2-2: Replacement client SYN+data rolled back by product_dns_tcp_txn_rollback MUST
  *    preserve existing server-side framing anchor (side[1]) and flow->context! */
 {
  product_dns_tcp_input_t srv_syn = qin;
  srv_syn.context = rctx;
  srv_syn.identity = id;
  srv_syn.bytes = NULL;
  srv_syn.copied = 0;
  srv_syn.length = 0;
  srv_syn.sequence = 5000;
  srv_syn.flags = 0x12; /* SYN|ACK */
  srv_syn.defer_remember = 1;
  memset(&obs, 0, sizeof(obs));
  product_dns_tcp_process(tcp_owner, req_owner, &srv_syn, scope_retransmit_observer, &obs);
  product_dns_tcp_txn_commit(tcp_owner);
  product_dns_tcp_input_t rep_syn = qin;
  rep_syn.identity.incarnation = 0;
  rep_syn.sequence = 9000;
  rep_syn.flags = 0x02; /* SYN */
  rep_syn.context.packet.uid = 9999;
  rep_syn.defer_remember = 1;
  memset(&obs, 0, sizeof(obs));
  product_dns_tcp_process(tcp_owner, req_owner, &rep_syn, scope_retransmit_observer, &obs);
  product_dns_tcp_txn_rollback(tcp_owner);
  uint8_t srv_frame[2 + sizeof(resp1_wire)];
  srv_frame[0] = 0; srv_frame[1] = (uint8_t)sizeof(resp1_wire);
  memcpy(srv_frame + 2, resp1_wire, sizeof(resp1_wire));
  product_dns_tcp_input_t srv_data = srv_syn;
  srv_data.sequence = 5001;
  srv_data.flags = 0x18;
  srv_data.bytes = srv_frame;
  srv_data.copied = sizeof(srv_frame);
  srv_data.length = sizeof(srv_frame);
  memset(&obs, 0, sizeof(obs));
  product_dns_tcp_process(tcp_owner, req_owner, &srv_data, scope_retransmit_observer, &obs);
  product_dns_tcp_txn_commit(tcp_owner);
  assert(obs.calls == 1 && obs.events[0].stage == 2);
  assert(tcp_owner->midstream == 0);
 }
}
static void coalesced_frames_preserve_shadow_and_priority_and_drop_veto(void)
{
 static const uint8_t alias_frame[]={0,28,0x12,0x35,1,0,0,1,0,0,0,0,0,0,
  5,'a','l','i','a','s',4,'t','e','s','t',0,0,1,0,1};
 uint8_t both[sizeof(frame)+sizeof(alias_frame)];
 memcpy(both,frame,sizeof(frame));
 memcpy(both+sizeof(frame),alias_frame,sizeof(alias_frame));

 /* Case A: Frame 1 SHADOW DROP (example.com, id=410) + Frame 2 NO_MATCH (alias.test)
  * -> coalesced packet match MUST preserve Frame 1 SHADOW attribution! */
 reset(4);anchor();
 product_dns_test_rule_t sh=rule(410,PRODUCT_L4_POLICY_ACTION_DROP,0); sh.mode=1; sh.priority=0;
 test_policy.rules[0]=sh; test_policy.count=1;
 product_dns_tcp_graph_t ctx=packet(101,both,sizeof(both),0x18);
 assert(ctx.complete && ctx.status==PRODUCT_L4_POLICY_STATUS_OK);
 assert(ctx.match.evaluation==PRODUCT_L4_POLICY_EVALUATION_MATCH);
 assert(ctx.match.rule_id==410 && ctx.match.mode==1);
 assert(ctx.match.action==PRODUCT_L4_POLICY_ACTION_DROP && ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
 assert(ctx.match.skimg2_shadow_count==1 && ctx.match.skimg2_shadow_rule_id==410);

 /* Case B: Frame 1 high-priority ENFORCE ALLOW (example.com, id=411, prio=0)
  *       + Frame 2 low-priority SHADOW DROP (alias.test, id=410, prio=1)
  * -> MUST preserve Frame 1 ENFORCE ALLOW without priority inversion AND keep shadow_count==1! */
 reset(4);anchor();
 product_dns_test_rule_t enf_allow=rule(411,PRODUCT_L4_POLICY_ACTION_ALLOW,0); enf_allow.priority=0;
 product_dns_test_rule_t sh_low=rule(410,PRODUCT_L4_POLICY_ACTION_DROP,1); sh_low.mode=1; sh_low.priority=1;
 test_policy.rules[0]=enf_allow; test_policy.rules[1]=sh_low; test_policy.count=2;
 ctx=packet(101,both,sizeof(both),0x18);
 assert(ctx.complete && ctx.status==PRODUCT_L4_POLICY_STATUS_OK);
 assert(ctx.match.evaluation==PRODUCT_L4_POLICY_EVALUATION_MATCH);
 assert(ctx.match.rule_id==411 && ctx.match.mode==0 && ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
 assert(ctx.match.skimg2_shadow_count==1 && ctx.match.skimg2_shadow_rule_id==410);

 /* Case C: Frame 1 high-priority SHADOW DROP (example.com, id=410, prio=0)
  *       + Frame 2 low-priority ENFORCE DROP (alias.test, id=412, prio=1)
  * -> MUST veto as ENFORCE DROP attributed to Frame 2 while keeping shadow_count==1! */
 reset(4);anchor();
 product_dns_test_rule_t sh_hi=rule(410,PRODUCT_L4_POLICY_ACTION_DROP,0); sh_hi.mode=1; sh_hi.priority=0;
 product_dns_test_rule_t enf_drop=rule(412,PRODUCT_L4_POLICY_ACTION_DROP,1); enf_drop.priority=1;
 test_policy.rules[0]=sh_hi; test_policy.rules[1]=enf_drop; test_policy.count=2;
 ctx=packet(101,both,sizeof(both),0x18);
 assert(ctx.complete && ctx.status==PRODUCT_L4_POLICY_STATUS_OK);
 assert(ctx.match.evaluation==PRODUCT_L4_POLICY_EVALUATION_MATCH);
 assert(ctx.match.rule_id==412 && ctx.match.mode==0 && ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_DROP);
 assert(ctx.match.skimg2_shadow_count==1 && ctx.match.skimg2_shadow_rule_id==410);
 assert(product_packet_graph_main.skimg2_shadows==1);

 /* Case D: Single TCP DNS frame with PRE non-domain SHADOW (id=420) falling through PRE->POST
  * -> skimg2_shadows MUST be deduplicated to 1 (never double-counted as 2)! */
 reset(4);anchor();
 product_dns_test_rule_t pre_sh=rule(420,PRODUCT_L4_POLICY_ACTION_DROP,0);
 pre_sh.domain=NULL; pre_sh.match_mode=0; pre_sh.mode=1; pre_sh.priority=0;
 test_policy.rules[0]=pre_sh; test_policy.count=1;
 ctx=packet(101,frame,sizeof(frame),0x18);
 assert(ctx.complete && ctx.match.rule_id==420 && ctx.match.mode==1);
 assert(ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW && ctx.match.skimg2_shadow_count==1);
 assert(product_packet_graph_main.skimg2_shadows==1);

 /* Case E: K=2 coalesced TCP DNS frames with PRE non-domain SHADOW -> skimg2_shadows == 2 (never 4)! */
 reset(4);anchor();
 test_policy.rules[0]=pre_sh; test_policy.count=1;
 ctx=packet(101,both,sizeof(both),0x18);
 assert(ctx.complete && ctx.match.rule_id==420 && ctx.match.mode==1);
 assert(ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
 assert(product_packet_graph_main.skimg2_shadows==2);

 /* Case F1: Higher-priority PRE SHADOW (prio=0, id=420) + lower-priority POST ENFORCE ALLOW (prio=1, id=421)
  * -> PRE increments 1 + POST(ALL) increments 1 -> deduplicated to exact 1, and shadow attribution wins! */
 reset(4);anchor();
 product_dns_test_rule_t post_allow=rule(421,PRODUCT_L4_POLICY_ACTION_ALLOW,0);
 post_allow.domain=NULL; post_allow.match_mode=0; post_allow.priority=1;
 post_allow.require_app_proto_known=1; post_allow.require_app_proto_mask=UINT64_C(1)<<4;
 test_policy.rules[0]=pre_sh; test_policy.rules[1]=post_allow; test_policy.count=2;
 fresh_protocols=UINT64_C(1)<<4;
 ctx=packet(101,frame,sizeof(frame),0x18);
 assert(ctx.complete && ctx.match.rule_id==420 && ctx.match.mode==1);
 assert(ctx.match.action==PRODUCT_L4_POLICY_ACTION_DROP && ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
 assert(ctx.match.skimg2_shadow_count==1 && ctx.match.skimg2_shadow_rule_id==420);
 assert(product_packet_graph_main.skimg2_shadows==1);

 /* Case F2: Higher-priority POST ENFORCE ALLOW (prio=0, id=421) short-circuits lower-priority PRE SHADOW (prio=1, id=420)
  * -> PRE defers at prio=0 before reaching prio=1; POST(ALL) matches prio=0 ENFORCE ALLOW immediately -> exact 0 shadows! */
 reset(4);anchor();
 post_allow.priority=0;
 product_dns_test_rule_t pre_sh_lo=pre_sh; pre_sh_lo.priority=1;
 test_policy.rules[0]=post_allow; test_policy.rules[1]=pre_sh_lo; test_policy.count=2;
 fresh_protocols=UINT64_C(1)<<4;
 ctx=packet(101,frame,sizeof(frame),0x18);
 assert(ctx.complete && ctx.match.rule_id==421 && ctx.match.mode==0 && ctx.match.actual_action==PRODUCT_L4_POLICY_ACTION_ALLOW);
 assert(ctx.match.skimg2_shadow_count==0);
 assert(product_packet_graph_main.skimg2_shadows==0);
}
int main(void)
{
 const char *selected=getenv("SAKAMOTO_TCP_GRAPH_CASE");
 if(selected && !strcmp(selected,"uid")) {
  vpn_split_unknown_caller_keeps_current_packet_uid_for_generic_policy();goto cleanup;
 }
 if(selected && !strcmp(selected,"retained-generic")) {
  retained_query_generic_output_rule_cannot_drop_a_current_input_packet();goto cleanup;
 }
 coalesced_frames_preserve_shadow_and_priority_and_drop_veto();
 scoped_tcp_dns_retransmission_preserves_scope_and_defers_correlation();
 stale_direct_returns_cannot_change_current_framing_or_reopen_a_closed_flow();
 prebroker_synack_anchors_only_the_exact_selected_tcp_session();
 invalid_prebroker_handshakes_cannot_anchor_current_reverse_bytes();
 return_stamp_survives_an_unavailable_current_flow();
 vpn_direct_binding_preserves_original_query_and_actual_return_context();
 vpn_direct_queries_share_framing_and_per_message_policy();
 vpn_split_unknown_caller_keeps_current_packet_uid_for_generic_policy();
 retained_unknown_question_rechecks_current_uid_without_rewriting_admission();
 retained_query_generic_output_rule_cannot_drop_a_current_input_packet();
 retained_mixed_dns_or_packet_rule_keeps_its_whole_rule_restriction();
 every_coalesced_malformed_frame_keeps_its_own_normal_identity();
 fresh_post_facts_and_rank_advance_flow_once_for_coalesced_frames();
 pre_drop_skips_flow_and_incomplete_bytes_keep_the_normal_final_decision();
 current_flow_retirement_cannot_reuse_or_free_an_active_byte_borrow();
 insufficient_coverage_keeps_actual_root_records_and_generic_verdict();
 injected_packets_do_not_acquire_original_path_framing();
cleanup:
 for(unsigned n=0;n<2;++n) {product_dns_tcp_stop(&product_packet_graph_main.dns_tcp[n]);product_dns_owner_stop(&product_packet_graph_main.dns_requests[n]);}
 puts("Root/VPN TCP graph PRE/Flow/POST, Direct lineage, coalesced identity, coverage and retirement: PASS");
}
"""

prefix_fixed = prefix.replace(
        'typedef struct {\n u64 generation;',
        '#define PRODUCT_DNS_TCP_MAX_PACKET_SCOPES 16U\n'
        '#define PRODUCT_DNS_TCP_MAX_DEFERRED 16U\n'
        + (ROOT / 'tests/host/product_dns_test_policy.h').read_text() + '\n'
        + typedef('product_dns_tcp_deferred_t')
        + typedef('product_dns_tcp_deferred_scratch_t')
        + 'typedef struct {\n u64 generation;',
        1,
    )

write(Path(sys.argv[1]), prefix_fixed + tcp_selected_fixture()
        + '\n#include "core/graph/product_dns_context.h"\n'
        + function('product_packet_graph_dns_identity', 'static product_dns_identity_t')
        + function('product_packet_graph_dns_request_transport', 'void')
        + function('product_packet_graph_dns_transport_bound', 'void')
        + function('product_packet_graph_dns_record', 'static void')
        + typedef('product_dns_tcp_graph_t')
        + function('product_packet_graph_dns_tcp_flow_facts', 'static int')
        + function('product_packet_graph_dns_tcp_add_scope', 'static void')
        + function('product_packet_graph_dns_tcp_record', 'static void')
        + function('product_packet_graph_dns_tcp_prepare', 'static void') + suffix)
