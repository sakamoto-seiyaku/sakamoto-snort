#!/usr/bin/env python3
"""Actual TUN return acceptance/completion with native scheduling dependencies.

Credit/stamp and write helpers are production headers. Graph scheduling is a
controlled seam here; product_external_batch_test separately executes the actual
Product graph helpers and pinned VPP native enqueue inline when supplied.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PRODUCT = ROOT / "src/product/vpp"
source = (PRODUCT / "product_vpn_tun_adapter.c").read_text()
tun_header = (PRODUCT / "product_vpn_tun_adapter.h").read_text()
adapter_header = (PRODUCT / "product_root_dns_adapter.h").read_text()
graph_header = (PRODUCT / "product_packet_graph.h").read_text()


def adapter_declaration(name):
    match = re.search(r"(?m)^(?:int|void)\s+" + re.escape(name) + r"\([^;]+;", adapter_header, re.S)
    assert match, name
    return match.group()


def function(name):
    match = re.search(r"(?m)^.*\b" + re.escape(name) + r"\s*\(", source)
    assert match, name
    opening = source.index("{", match.end())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


owner_begin = source.rfind("typedef struct", 0, source.index("product_vpn_return_credit_t credit;"))
owner_end = source.index("static u32 active_owner_count", owner_begin)
tun_begin = source.index("typedef enum {\n  TUN_READ_ACTIVE", owner_end)
tun_end = source.index("extern vlib_node_registration_t", tun_begin)
prefix = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/un.h>
#include <unistd.h>
#include "product_packet.h"
#include "product_packet_completion.h"
#include "product_vpn_flow_stack.h"
#include "product_vpn_return_credit.h"
#include "product_vpn_return_stamp.h"
#include "product_vpn_tun_write.h"
#include "sakamoto_product_observation.h"
typedef uint8_t u8; typedef uint16_t u16; typedef int16_t i16; typedef uint32_t u32; typedef uint64_t u64;
typedef double f64;
typedef struct {u32 thread_index;} vlib_main_t;
typedef struct clib_file_s clib_file_t;
typedef struct {u32 node_index;} vlib_node_runtime_t;
typedef struct {u8 opaque[40],opaque2[56],data[10240];u16 current_length;i16 current_data;u8 ref_count;} vlib_buffer_t;
typedef struct {u32 bi; u8 *base; u16 headroom; u16 max_payload;} product_vpn_tun_return_buf_t;
#define TUN_CONTROL_SLOTS 4
#define CLIB_CACHE_LINE_BYTES 64
#define clib_memset memset
#define clib_memcpy_fast memcpy
#if TEST_TCP_BATCH
#define SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT 1
#endif
#include "product_vpn_pending_slots.h"
#include "product_runtime_topology.h"
#include "product_linux_tun_vnet.h"
typedef struct {u32 file;int fd;} tun_control_t;
"""
prefix += tun_header[tun_header.index("enum {"):tun_header.index("/* The native packet graph")]
prefix += '#define TUN_PENDING PRODUCT_VPN_TUN_CAPTURE_CAPACITY\n'
prefix += '_Static_assert(PRODUCT_VPN_TUN_CAPTURE_CAPACITY == 256 && PRODUCT_VPN_RETURN_CAPACITY == 128, "ledger sizes");\n'
prefix += graph_header[graph_header.index("#define PRODUCT_PACKET_GRAPH_VPN_BATCH_SIZE"):
                       graph_header.index("int product_packet_graph_stage_vpn_return")]
prefix += "\n".join(adapter_declaration(name) for name in (
    "product_root_dns_vpn_return_admit", "product_root_dns_vpn_reply_complete",
    "product_root_dns_vpn_reply_freed")) + "\n"
deps = r"""
static tun_result_t tun_totals(void);
static unsigned handoffs,drain_irqs;
static void tun_credit_interrupt(tun_lane_t *lane){assert(lane);++drain_irqs;}
static u64 product_packet_graph_handoff_debt(void){return handoffs;}
static u32 owners=2;
static struct {u32 index;} product_packet_terminal_node={19};
static unsigned selected_writer;
#define static_always_inline static inline
#define product_vpn_tun_return_held(vm,frame) 0
static void vlib_buffer_enqueue_to_single_next(vlib_main_t *vm, vlib_node_runtime_t *node,
 u32 *bi, u32 next, u32 count){
 assert(vm && node && bi && !next && count==1 && !selected_writer);
 selected_writer=vm->thread_index;
}
static void product_completion_return(vlib_main_t *vm, vlib_node_runtime_t *node, u32 bi,
 const product_packet_completion_frame_t *frame){
 assert(vm && node && bi<64 && !selected_writer);
 selected_writer=frame->obligation.origin_worker+1;
}
static u32 accepting;
static u32 product_packet_graph_accepting(void){return accepting;}
static u32 active_owner_count(void){return owners;}
static u32 vlib_get_worker_index(u32 thread){assert(thread);return thread-1;}
static u32 vlib_get_worker_thread_index(u32 worker){return worker+1;}
static u32 vlib_get_thread_index(void){return 1;}
static u64 trace_monotonic_ns(void){return 0;}
static u64 product_packet_graph_trace_limit(void){return 0;}
static vlib_buffer_t buffers[64];
static u8 live[64],freed[64];
static unsigned allocated,alloc_calls,alloc_fail,next_calls,fallback_calls,scheduled,callback_active,graph_runs;
static unsigned graph_reject,credit_wakes,stops,quiesces;
static f64 return_hold_until[PRODUCT_VPN_RETURN_WORKERS];
static void product_vpn_flow_stack_driver_return_recovered(u32 owner,u64 generation){
 assert(generation==tun.generation && owner<owners);
 u32 room=product_vpn_return_credit_available(&returns[owner].credit,generation);
 assert(room==1 || room==16);
 assert(!returns[owner].credit.wake_armed);
 ++credit_wakes;
}
static void tun_pause_reads(vlib_main_t *vm,tun_lane_t *lane,tun_pause_t why){assert(lane && vm && why==TUN_PAUSE_STOP);}
static void tun_delete_read_file(tun_lane_t *lane){assert(lane && tun.graph_quiesced);}
static void product_vpn_flow_stack_driver_quiesce(void){assert(tun.draining);++quiesces;}
static void product_packet_graph_quiesce(vlib_main_t *vm){assert(vm && quiesces==1);accepting=0;}
static u64 product_packet_graph_buffer_debt(void){return scheduled-tun_totals().completed;}
static u64 product_packet_graph_obligation_debt(void){return scheduled-tun_totals().completed;}
static u64 product_packet_graph_completion_frame_debt(void){return 0;}
static int product_vpn_flow_stack_driver_stopped(void){return quiesces && scheduled==tun_totals().completed;}
static void product_vpn_uid_resolver_stop(void){}
static void product_network_snapshot_stop(void){}
static void product_packet_graph_stop_external(vlib_main_t *vm){assert(vm && !accepting);++stops;}
static product_adapter_obligation_t obligations[64];
static product_platform_packet_facts_t saved_platform[64];
static u32 publication_order[64];
static u32 alloc_max_batch;
static int vlib_buffer_alloc(vlib_main_t *vm,u32 *index,u32 count){
 assert(vm && vm->thread_index<=owners && count>=1 && count<=sizeof(returns[0].cached_buffers)/sizeof(returns[0].cached_buffers[0]));
 ++alloc_calls;
 if(alloc_fail)return 0;
 u32 n=count;
 if(alloc_max_batch && n>alloc_max_batch)n=alloc_max_batch;
 if(allocated+n>64)n=64-allocated;
 assert(n>0);
 for(u32 i=0;i<n;++i){index[i]=allocated++;live[index[i]]=1;buffers[index[i]].ref_count=1;}
 return (int)n;
}
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *vm,u32 index){assert(vm && index<allocated && live[index]);return buffers+index;}
static void vlib_buffer_reset(vlib_buffer_t *buffer){buffer->current_length=0;buffer->current_data=0;}
static u8 *vlib_buffer_get_current(vlib_buffer_t *buffer){return buffer->data+buffer->current_data;}
static u32 vlib_buffer_get_default_data_size(vlib_main_t *vm){assert(vm);return sizeof(buffers[0].data);}
static void vlib_buffer_free(vlib_main_t *vm,u32 *index,u32 count){
 assert(vm && count>=1);
 for(u32 i=0;i<count;++i){
  assert(index[i]<allocated && live[index[i]] && buffers[index[i]].ref_count>=1);
  if(--buffers[index[i]].ref_count==0){
   assert(!freed[index[i]]);
   live[index[i]]=0;freed[index[i]]++;
  }
 }
}
static unsigned resume_calls, trim_calls;
static tun_resume_t last_resume_reason;
static void tun_resume_reads(vlib_main_t *vm,tun_resume_t reason){
 assert(vm->thread_index==owners+1 && tun.lanes[0].read_paused!=0);
 if(reason==TUN_RESUME_RETURN) assert(tun.lanes[0].read_paused==TUN_PAUSE_NATIVE_BUFFER);
 else assert(reason==TUN_RESUME_ORIGINAL);
 ++resume_calls;
 last_resume_reason=reason;
}
static int schedule_return(vlib_main_t *vm,u32 index,const product_platform_packet_facts_t *platform,
 const product_adapter_obligation_t *obligation){
 assert(callback_active && !graph_runs && vm->thread_index<=owners && live[index]);
 assert(obligation->origin_worker==owners && obligation->packet_id==vm->thread_index);
 assert(obligation->queue_generation==tun.generation);
 u64 incarnation=0;
 assert(product_vpn_return_stamp_lookup(&returns[vm->thread_index-1].stamps,tun.generation,obligation->token,&incarnation));
 assert(incarnation==700+scheduled);
 assert(product_vpn_return_credit_used(&returns[vm->thread_index-1].credit));
 if(graph_reject)return 0;
 obligations[index]=*obligation;saved_platform[index]=*platform;publication_order[scheduled++]=index;
 return 1;
}
int product_packet_graph_stage_vpn_return(vlib_main_t *vm,product_packet_graph_vpn_batch_t *batch,
 u32 index,const product_platform_packet_facts_t *platform,const product_adapter_obligation_t *obligation){
 assert(batch && batch->node && batch->node->node_index==19 && batch->next==2);
 next_calls++;return schedule_return(vm,index,platform,obligation);
}
static int product_packet_graph_submit_external(vlib_main_t *vm,u32 index,
 const product_platform_packet_facts_t *platform,const product_adapter_obligation_t *obligation){
 fallback_calls++;return schedule_return(vm,index,platform,obligation);
}
void product_root_dns_vpn_return_admit(vlib_main_t *vm,u32 index,
 const product_adapter_obligation_t *obligation,const product_platform_packet_facts_t *platform){
 assert(vm && index<allocated && obligation && platform);
}
void product_root_dns_vpn_reply_complete(vlib_main_t *vm,u32 index,
 const product_packet_completion_frame_t *frame,u8 delivery){
 assert(vm && index<allocated && live[index] && frame && delivery<=PRODUCT_DNS_DELIVERY_OUTCOME_UNKNOWN);
}
void product_root_dns_vpn_reply_freed(vlib_main_t *vm,u32 index,
 const product_packet_completion_frame_t *frame){
 assert(vm && index<allocated && !live[index] && frame);
 u64 incarnation;
 assert(product_vpn_return_stamp_lookup(&returns[frame->obligation.packet_id-1].stamps,
   tun.generation,frame->obligation.token,&incarnation));
}
"""
production = "\n".join(function(name) for name in (
    "tun_origin", "tun_drain_local_releases", "return_sequence_limit", "return_token_owner", "return_token_make", "tun_return_room",
    "product_vpn_tun_return_peek", "product_vpn_tun_return_available", "tun_release_credit",
    "product_vpn_tun_trim_owner_buffer_cache",
    "product_vpn_tun_acquire_return_bufs", "product_vpn_tun_release_return_bufs",
    "tun_owner_local_allowed", "tun_owner_local_return_capable",
    "tun_owner_local_return_permitted", "tun_update_spillover",
    "product_vpn_tun_submit_return_zerocopy",
    "product_vpn_tun_submit_return", "tun_return_valid",
    "tun_local_return_valid",
    "product_vpn_tun_local_return", "product_vpn_tun_local_ingress",
    "product_vpn_tun_policy_revision",
    "product_vpn_tun_flush_approved",
    "product_vpn_tun_complete_from_graph", "tun_totals",
    "product_vpn_tun_return_freed", "product_vpn_tun_return_freed_batch", "tun_capture_cache_drain",
    "tun_return_cache_drain", "tun_stop"))
production, _trim_sub = re.subn(
    r"(product_vpn_tun_trim_owner_buffer_cache\s*\([^)]*\)\s*\{)",
    r"\1\n ++trim_calls;",
    production,
    count=1,
)
assert _trim_sub == 1
graph = (PRODUCT / "product_packet_graph.c").read_text()
dispatch = graph.index("static_always_inline void\nproduct_terminal_completion")
production += graph[dispatch:graph.index("\n}", dispatch) + 2]
terminal = graph[graph.index("VLIB_NODE_FN (product_packet_terminal_node)"):
                 graph.index("VLIB_REGISTER_NODE (product_packet_terminal_node)")]
assert terminal.index("PRODUCT_COMPLETION_FLOW_STACK_RETURN") < terminal.index("product_terminal_completion (")
assert "#define product_completion_return product_terminal_completion" in graph
suffix = r"""
static vlib_main_t owner_vm={1};
static vlib_node_runtime_t node={19};
static product_packet_graph_vpn_batch_t batch={.node=&node,.next=2};
static void reset(void){
 memset(&tun,0,sizeof(tun));tun.queues=1;memset(results,0,sizeof(results));memset(returns,0,sizeof(returns));memset(buffers,0,sizeof(buffers));
 memset(local_releases,0,sizeof(local_releases));
 memset(live,0,sizeof(live));memset(freed,0,sizeof(freed));
 allocated=alloc_calls=alloc_fail=alloc_max_batch=next_calls=fallback_calls=scheduled=callback_active=graph_runs=graph_reject=0;
 credit_wakes=stops=quiesces=drain_irqs=0;tun.vm=&owner_vm;tun.lanes[0].tun_file=~0U;
 tun.generation=7041;tun.lanes[0].capture.generation=tun.generation;tun.lanes[0].origin_worker=owners;tun.lanes[0].tun_fd=19;tun.enabled=1;accepting=1;
 for(unsigned i=0;i<owners;i++){
  assert(!product_vpn_return_credit_init(&returns[i].credit,tun.generation,128));
  returns[i].stamps.generation=tun.generation;
 }
}
static product_vpn_flow_stack_output_result_t output(vlib_node_runtime_t *source_node){
 const u8 a[]={0x45,1,2},b[]={3,4,5,6,7};
 product_vpn_flow_stack_span_t spans[]={{a,sizeof(a)},{b,sizeof(b)}};
 product_platform_packet_facts_t platform={.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN,
   .direction=PRODUCT_PACKET_DIRECTION_INPUT,.uid=10456,.network_context_id=4};
 callback_active=1;
 product_vpn_flow_stack_output_result_t result=product_vpn_tun_submit_return(&owner_vm,source_node?&batch:NULL,
   spans,2,sizeof(a)+sizeof(b),&platform,tun.generation,10,11,700+scheduled,701);
 callback_active=0;assert(!graph_runs);
 if(result==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED){
  u32 index=publication_order[scheduled-1];
  const u8 expected[]={0x45,1,2,3,4,5,6,7};
  assert(buffers[index].current_length==8 && !memcmp(buffers[index].data,expected,8));
  assert(saved_platform[index].uid==10456 && saved_platform[index].network_context_id==4);
 }
 return result;
}
static void rejection_paths(void){
 reset();
 for(u32 owner=0;owner<owners;owner++){
  u64 token=return_token_make(owner,return_sequence_limit(),127);
  assert((token>>63)==1 && (token&127)==127 && return_token_owner(token)==owner);
  assert(return_token_make(owner,2,0)-return_token_make(owner,1,0)==128);
 }
 assert(product_vpn_tun_return_available(0,tun.generation)==128);
 assert(!product_vpn_tun_return_available(owners,tun.generation));
 assert(!product_vpn_tun_return_available(0,tun.generation-1));
 accepting=0;assert(!product_vpn_tun_return_available(0,tun.generation));accepting=1;
 for(u32 n=1;n<=128;n++){
  assert(product_vpn_return_credit_take(&returns[0].credit,tun.generation));
  assert(product_vpn_tun_return_available(0,tun.generation)==128-n);
 }
 for(u32 n=1;n<=128;n++){
  assert(!product_vpn_return_credit_release(&returns[0].credit,tun.generation));
  assert(product_vpn_tun_return_available(0,tun.generation)==n);
 }
 assert(returns[0].credit.peak==128 && returns[0].credit.empty_transitions==1 && returns[0].credit.recoveries==1);
 returns[0].next_token=return_sequence_limit()-1;
 assert(product_vpn_tun_return_available(0,tun.generation)==1);
 graph_reject=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED);
 assert(returns[0].next_token==return_sequence_limit() && freed[0]==1);
 assert(!product_vpn_tun_return_available(0,tun.generation));
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY);
 assert(returns[0].sequence_exhausted==1 && !returns[0].no_credit && allocated==1);
 assert(!product_vpn_return_credit_used(&returns[0].credit) && product_vpn_return_stamp_empty(&returns[0].stamps));
 reset();graph_reject=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED);
 assert(next_calls==1 && !fallback_calls && !scheduled && allocated==1 && freed[0]==1);
 assert(!product_vpn_return_credit_used(&returns[0].credit) && product_vpn_return_stamp_empty(&returns[0].stamps));
 reset();returns[0].fault_reject_at=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED);
 assert(!next_calls && !fallback_calls && allocated==1 && freed[0]==1);
 assert(!product_vpn_return_credit_used(&returns[0].credit) && product_vpn_return_stamp_empty(&returns[0].stamps));
 reset();alloc_fail=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY);
 assert(!allocated && !next_calls && !fallback_calls && !product_vpn_return_credit_used(&returns[0].credit));
 assert(product_vpn_return_stamp_empty(&returns[0].stamps));
 reset();returns[0].credit.capacity=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY);
 assert(allocated==1 && next_calls==1 && scheduled==1 && returns[0].no_credit==1);
 assert(!product_vpn_tun_return_available(0,tun.generation) && !returns[0].sequence_exhausted);
 assert(returns[0].credit.peak==1 && returns[0].credit.empty_transitions==1 && !returns[0].credit.recoveries);
 vlib_main_t io_vm={owners+1};u32 index=publication_order[0];
 product_packet_completion_frame_t completion={.obligation=obligations[index],.producer_thread=1,
  .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
  .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
 assert(product_vpn_tun_complete_from_graph(&io_vm,index,&completion));
 vlib_buffer_free(&io_vm,&index,1);product_vpn_tun_return_freed(&io_vm,index,&completion);
 assert(!product_vpn_return_credit_used(&returns[0].credit) && product_vpn_return_stamp_empty(&returns[0].stamps));
 assert(product_vpn_tun_return_available(0,tun.generation)==1 && returns[0].credit.recoveries==1);
 assert(credit_wakes==1);
 reset();tun.graph_quiesced=1;
 assert(!product_vpn_tun_return_available(0,tun.generation));
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED && !allocated);
 reset();owner_vm.thread_index=owners+1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED && !allocated);owner_vm.thread_index=1;
}
static void early_recovery(void){
 reset();
 returns[0].credit.capacity=32;
 for(unsigned i=0;i<24;i++)assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(product_vpn_tun_return_peek(0,tun.generation)==8 && !returns[0].credit.wake_armed);
 assert(product_vpn_tun_return_available(0,tun.generation)==8 && returns[0].credit.wake_armed);
 vlib_main_t io={owners+1};
 for(unsigned i=0;i<24;i++){
  u32 index=publication_order[23-i];
  product_packet_completion_frame_t c={.obligation=obligations[index],.producer_thread=1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
    .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  assert(product_vpn_tun_complete_from_graph(&io,index,&c));
  vlib_buffer_free(&io,&index,1);
  uint64_t lineage;
  assert(product_vpn_return_stamp_lookup(&returns[0].stamps,tun.generation,c.obligation.token,&lineage));
  assert(product_vpn_return_credit_used(&returns[0].credit)==24-i);
  product_vpn_tun_return_freed(&io,index,&c);
  assert(!product_vpn_return_stamp_lookup(&returns[0].stamps,tun.generation,c.obligation.token,&lineage));
  assert(credit_wakes==(i>=7));
 }
 assert(!returns[0].credit.recoveries && product_vpn_return_stamp_empty(&returns[0].stamps));
 assert(tun_stop()==0 && stops==1);
}
static void stop_with_original(unsigned capacity_failure){
 reset();
 vlib_main_t io={owners+1};
 u32 index=allocated++;
 live[index]=1; buffers[index].ref_count=1;
 ++scheduled;
 tun.lanes[0].capture.last_token=254;
 u64 token=product_vpn_pending_next(&tun.lanes[0].capture);
 product_vpn_pending_commit(&tun.lanes[0].capture,token,index);
 assert(token==255 && tun.lanes[0].capture.occupied[3]==(UINT64_C(1)<<63));
 product_packet_completion_frame_t c={
  .obligation={.token=token,.queue_generation=tun.generation,
    .kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,.origin_worker=owners},
  .producer_thread=1,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
  .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
 if(capacity_failure){
  c.producer_thread=owners;
  c.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  c.runtime_drop_reason=PRODUCT_PACKET_DROP_NONE;
  c.flow_stack_result=PRODUCT_VPN_FLOW_STACK_NO_CAPACITY+1;
 }
 tun.original_hold_until=1;return_hold_until[0]=1;
 tun.lanes[0].hold.pending=1;
 assert(vlib_buffer_alloc(&owner_vm,tun.lanes[0].cached_buffers,1)==1);
 tun.lanes[0].cached_count=1;
 assert(tun_stop()==1 && tun.draining && !tun.original_hold_until && !quiesces);
 assert(!tun.lanes[0].cached_count && freed[tun.lanes[0].cached_buffers[0]]==1 && tun.lanes[0].capture_alloc_unused==1);
 assert(drain_irqs==1);drain_irqs=0;tun.lanes[0].hold.pending=0;
 assert(!product_vpn_tun_complete_from_graph(&io,index+1,&c));
 assert(!product_vpn_tun_complete_from_graph(&owner_vm,index,&c));
 assert(tun.lanes[0].capture.count==1 && tun_stop()==1 && !quiesces);
 assert(product_vpn_tun_complete_from_graph(&io,index,&c));
 assert(!tun.lanes[0].capture.occupied[3]);
 assert(tun.lanes[0].stack_pressure_owners==(capacity_failure ? UINT64_C(1)<<(owners-1) : 0));
 assert(!product_vpn_tun_complete_from_graph(&io,index,&c));
 vlib_buffer_free(&io,&index,1);
 product_vpn_tun_return_freed(&io,index,&c);
 assert(tun_stop()==0 && quiesces==1 && stops==1 && !return_hold_until[0]);
 assert(!tun.lanes[0].capture.count && !product_packet_graph_buffer_debt() && !product_packet_graph_obligation_debt());
}
static void stop_with_returns(void){
 reset();
 returns[0].credit.capacity=32;
 for(unsigned i=0;i<32;i++){
  if(i==11){
   graph_reject=1;
   assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED && freed[11]);
   assert(product_vpn_return_credit_used(&returns[0].credit)==11 && scheduled==11);
   graph_reject=0;
   returns[0].fault_stale_at=returns[0].output_calls+1;
   assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED && allocated==12);
  }
  assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 }
 assert(!product_vpn_tun_return_peek(0,tun.generation) && !returns[0].credit.wake_armed);
 assert(!product_vpn_tun_return_available(0,tun.generation) && returns[0].credit.wake_armed);
 assert(tun_stop()==1 && tun.draining && tun.graph_quiesced && !stops);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED && allocated==33);
 vlib_main_t io={owners+1};
 for(unsigned i=0;i<32;i++){
  u32 index=publication_order[i];
  product_packet_completion_frame_t c={.obligation=obligations[index],.producer_thread=1,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
   .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  c.obligation.queue_generation--;
  assert(!product_vpn_tun_complete_from_graph(&io,index,&c));
  c.obligation.queue_generation++;
  c.flags|=PRODUCT_COMPLETION_REPLAY_PROBE;
  assert(!product_vpn_tun_complete_from_graph(&io,index,&c));
  c.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN;
  assert(product_vpn_tun_complete_from_graph(&io,index,&c));
  assert(tun_stop()==1 && quiesces==1 && !stops);
  vlib_buffer_free(&io,&index,1);
  product_vpn_tun_return_freed(&io,index,&c);
  /* Other tokens can still be live. A spent token cannot complete twice. */
  assert(!product_vpn_tun_complete_from_graph(&io,index,&c));
  assert(credit_wakes==1 && product_vpn_return_credit_used(&returns[0].credit)==31-i);
 }
 assert(tun_totals().completed==32 && tun_totals().rejected==96 && product_vpn_return_stamp_empty(&returns[0].stamps));
 assert(tun_stop()==0 && stops==1 && tun.lanes[0].tun_fd==-1);
 for(unsigned i=0;i<allocated;i++)assert(freed[i]==1);
}
static void mixed_completion(u32 producing_owner){
 owner_vm.thread_index=producing_owner+1;reset();int fd[2];assert(!pipe2(fd,O_NONBLOCK|O_CLOEXEC));tun.lanes[0].tun_fd=fd[1];
 for(unsigned i=0;i<6;i++)assert(output(i==5?0:&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(next_calls==5 && fallback_calls==1 && scheduled==6 && !graph_runs);
 assert(product_vpn_return_credit_used(&returns[producing_owner].credit)==6);
 for(u32 i=0;i<owners;++i)
  assert(product_vpn_tun_return_available(i,tun.generation)==(i==producing_owner?122u:128u));
 assert(returns[producing_owner].copy_calls==6 && returns[producing_owner].copy_bytes==48);
 results[owners].fault_write_short_at=2;results[owners].fault_write_eagain_at=3;
 vlib_main_t io_vm={owners+1};
 for(unsigned i=0;i<6;i++){
  u32 index=publication_order[i];assert(index==i && !callback_active);graph_runs++;
  product_packet_completion_frame_t completion={.obligation=obligations[index],.producer_thread=producing_owner+1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
  if(i==0){completion.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;completion.runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4;}
  if(i==1){completion.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;completion.runtime_drop_reason=PRODUCT_PACKET_DROP_PRIMARY_HANDOFF_CONGESTION;}
  assert(product_vpn_tun_complete_from_graph(&io_vm,index,&completion));
  assert(live[index] && !freed[index]);
  assert(product_vpn_return_credit_used(&returns[producing_owner].credit)==6-i);
  vlib_buffer_free(&io_vm,&index,1);
  product_vpn_tun_return_freed(&io_vm,index,&completion);
  assert(product_vpn_tun_return_available(producing_owner,tun.generation)==123+i);
  assert(!live[index] && freed[index]==1 && product_vpn_return_credit_used(&returns[producing_owner].credit)==5-i);
 }
 assert(tun_totals().completed==6 && tun_totals().policy_drops==1 && tun_totals().runtime_drops==1);
 assert(tun_totals().tun_write_attempts==4 && tun_totals().tun_writes==2 && tun_totals().tun_write_failed==2);
 assert(tun_totals().tun_write_short==1 && tun_totals().tun_write_eagain==1 && !tun_totals().tun_write_error);
 assert(product_vpn_return_stamp_empty(&returns[producing_owner].stamps));
 u8 bytes[32];assert(read(fd[0],bytes,sizeof(bytes))==16);close(fd[0]);close(fd[1]);
}
static void owner_completion(u32 owner, int local, int other_terminal){
 owner_vm.thread_index=owner+1;reset();
 tun.owner_local_return=local;
 int fd[2];assert(!pipe2(fd,O_NONBLOCK|O_CLOEXEC));tun.lanes[0].tun_fd=fd[1];
 for(u32 i=0;i<6;i++) {
  assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
  buffers[i].data[1]=i;
 }
 vlib_main_t io={vlib_get_worker_thread_index(owners)}, terminal={other_terminal ? (owner+1)%owners+1 : owner+1};
 int direct=local && !other_terminal;
 assert(tun_stop()==1 && tun.graph_quiesced && !stops);
 for(u32 i=0;i<6;i++){
  product_packet_completion_frame_t c={.obligation=obligations[i],.producer_thread=terminal.thread_index,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
  assert(product_vpn_tun_local_return(&terminal,i,&c)==direct);
  c.obligation.packet_id=0;assert(!product_vpn_tun_local_return(&terminal,i,&c));
  c.obligation.packet_id=owner+1;
  assert(!product_vpn_tun_local_return(&terminal,(i+1)%6,&c));
  c.obligation.token^=128; assert(!product_vpn_tun_local_return(&terminal,i,&c)); c.obligation.token^=128;
  c.obligation.queue_generation--; assert(!product_vpn_tun_local_return(&terminal,i,&c)); c.obligation.queue_generation++;
  c.flags|=PRODUCT_COMPLETION_REPLAY_PROBE;assert(!product_vpn_tun_local_return(&terminal,i,&c));
  c.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN;
  if(i==2){c.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;c.runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4;}
  if(i==3){c.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME;c.runtime_drop_reason=PRODUCT_PACKET_DROP_INVALID_ENVELOPE;}
  if(i==4)c.flags|=PRODUCT_COMPLETION_FRAGMENT_MEMBER;
  selected_writer=0;
  product_terminal_completion(&terminal,&node,i,&c);
  assert(selected_writer==(direct ? owner_vm.thread_index : io.thread_index));
  vlib_main_t *writer=selected_writer==io.thread_index?&io:&owner_vm;
  assert(product_vpn_tun_complete_from_graph(writer,i,&c));
  assert(tun_stop()==1 && !stops && tun.lanes[0].tun_fd==fd[1]);
  assert(product_vpn_return_credit_used(&returns[owner].credit)==6-i);
  u32 bi=i;vlib_buffer_free(writer,&bi,1);
  product_vpn_tun_return_freed(writer,i,&c);
  assert(!product_vpn_tun_local_return(&terminal,i,&c));
 }
 tun_result_t total=tun_totals();
 assert(total.tun_writes==4 && total.tun_write_bytes==32 && total.tun_write_max==8);
 assert(total.completed==6 && total.policy_drops==1 && total.runtime_drops==1);
 assert(results[owner].tun_writes==(direct?4U:0U) && results[owners].tun_writes==(direct?0U:4U));
 u8 bytes[40];assert(read(fd[0],bytes,sizeof(bytes))==32);
 assert(bytes[1]==0 && bytes[9]==1 && bytes[17]==4 && bytes[25]==5);
 assert(!total.active_writers && product_vpn_return_stamp_empty(&returns[owner].stamps));
 results[owner].active_writers=1;assert(tun_stop()==1 && !stops);results[owner].active_writers=0;
 handoffs=1;assert(tun_stop()==1 && !stops);handoffs=0;
 assert(tun_stop()==0 && stops==1 && tun.lanes[0].tun_fd==-1);close(fd[0]);close(fd[1]);
}
static void approved_window(int fail) {
  reset();
  int pipefd[2];
  assert(!pipe2(pipefd, O_NONBLOCK | O_CLOEXEC));
  tun.framing = LINUX_VNET_HDR;
  tun.vnet_offload_caps = PRODUCT_VNET_CAP_ALL;
  tun.mq = 1;
  tun_lane_t *lane = &tun.lanes[0];
  lane->origin_worker = 0;
  lane->tun_fd = fail ? -1 : pipefd[1];
  product_packet_completion_frame_t frames[5];
  u32 indices[5];
  u8 valid[5];
  for (unsigned i = 0; i < 5; ++i) {
    assert(vlib_buffer_alloc(&owner_vm, &indices[i], 1));
    u64 token = return_token_make(0, i+1, i);
    returns[0].buffers[token % PRODUCT_VPN_RETURN_CAPACITY] = indices[i];
    assert(product_vpn_return_credit_take(&returns[0].credit, tun.generation));
    assert(product_vpn_return_stamp_publish_context(&returns[0].stamps,
      tun.generation, token, 1, 2, 3));
    product_vpn_tun_policy_revision(token, 4);
    frames[i] = (product_packet_completion_frame_t){
      .obligation = {.kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,.packet_id=1,
                     .queue_generation=tun.generation,.token=token},
      .producer_thread=1,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,
      .terminal_intent=i==2 ? PRODUCT_PACKET_INTENT_DROP_RUNTIME : PRODUCT_PACKET_INTENT_PASS_ADAPTER,
      .runtime_drop_reason=i==2 ? PRODUCT_PACKET_DROP_POLICY_L4 : 0};
    /* Five IPv6 UDP datagrams. The intervening DROP must end the first run. */
    u8 *p = buffers[indices[i]].data;
    p[0]=0x60; p[5]=12; p[6]=17; p[45]=12; p[47]=1; p[48]=i;
    buffers[indices[i]].current_length=52;
    valid[i]=product_vpn_tun_complete_from_graph(&owner_vm,indices[i],&frames[i]);
    assert(valid[i]==(i==2 ? 1 : PRODUCT_TUN_DEFERRED_WRITE));
  }
  assert(!results[0].tun_write_attempts);
  product_vpn_tun_flush_approved(&owner_vm, indices, frames, valid, 5);
  assert(lane->tx_gso_calls==2 && lane->tx_gso_segments==4 && !lane->tx_single_writes);
  assert(results[0].policy_drops==1 && results[0].local_returns==5 && results[0].tun_write_attempts==4);
  assert(results[0].tun_write_failed==4U*fail && results[0].tun_writes==4U*(1-fail));
  u8 wire[150];
  ssize_t n=read(pipefd[0],wire,sizeof(wire));
  if (fail) assert(n==-1 && errno==EAGAIN);
  else {
    assert(n==132 && wire[1]==5 && wire[67]==5);
    assert(wire[58]==0 && wire[62]==1 && wire[124]==3 && wire[128]==4);
  }
  assert(product_vpn_return_credit_used(&returns[0].credit)==5);
  for(unsigned i=0;i<5;i++){
    assert(live[indices[i]]);
    vlib_buffer_free(&owner_vm,&indices[i],1);
    product_vpn_tun_return_freed(&owner_vm,indices[i],&frames[i]);
  }
  assert(!product_vpn_return_credit_used(&returns[0].credit));
  assert(product_vpn_return_stamp_empty(&returns[0].stamps));
  close(pipefd[0]); close(pipefd[1]);
}
static void return_buf_cache_test(void){
 /* 1. Steady batch refill (16 + 16 = 32 across 2 calls; 17 submitted, 15 cached) + tun_stop drain. */
 reset();
 tun.return_buf_cache=1;
 returns[0].credit.capacity=32;
 for(unsigned i=0;i<17;i++)assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(alloc_calls==2 && returns[0].return_alloc_calls==2 && returns[0].return_alloc_buffers==32);
 assert(returns[0].cached_count==15 && allocated==32);
 vlib_main_t io={owners+1};
 for(unsigned i=0;i<17;i++){
  u32 index=publication_order[i];
  product_packet_completion_frame_t c={.obligation=obligations[index],.producer_thread=1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
    .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  assert(product_vpn_tun_complete_from_graph(&io,index,&c));
  vlib_buffer_free(&io,&index,1);
  product_vpn_tun_return_freed(&io,index,&c);
 }
 assert(tun_stop()==0 && stops==1);
 assert(returns[0].cached_count==0);
 for(u32 bi=0;bi<32;bi++)assert(!live[bi] && freed[bi]==1);

 /* 2. Credit cap truncation (rem < 16): capacity=10 -> single batch allocates exactly 10, 9 cached. */
 reset();
 tun.return_buf_cache=1;
 returns[0].credit.capacity=10;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(alloc_calls==1 && returns[0].return_alloc_buffers==10 && returns[0].cached_count==9);
 /* Pre-accept rejection (graph_reject=1) while holding cached buffers frees rejected buffer only. */
 graph_reject=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED);
 assert(returns[0].cached_count==8 && product_vpn_return_credit_used(&returns[0].credit)==1);
 graph_reject=0;
 {
  u32 idx=publication_order[0];
  product_packet_completion_frame_t c={.obligation=obligations[idx],.producer_thread=1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
    .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  assert(product_vpn_tun_complete_from_graph(&io,idx,&c));
  vlib_buffer_free(&io,&idx,1);
  product_vpn_tun_return_freed(&io,idx,&c);
 }
 assert(tun_stop()==0 && returns[0].cached_count==0);
 for(u32 bi=0;bi<10;bi++)assert(!live[bi] && freed[bi]==1);

 /* 3. Partial allocation (1 <= got < want) + allocation failure (got == 0) + cache disabled (0). */
 reset();
 tun.return_buf_cache=1;
 alloc_max_batch=5;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(alloc_calls==1 && returns[0].return_alloc_buffers==5 && returns[0].cached_count==4);
 for(unsigned i=0;i<4;i++)assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(alloc_calls==1 && returns[0].cached_count==0);
 alloc_fail=1;
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY);
 assert(returns[0].no_buffer==1 && returns[0].cached_count==0);
 alloc_fail=0; alloc_max_batch=0;
 for(unsigned i=0;i<5;i++){
  u32 idx=publication_order[i];
  product_packet_completion_frame_t c={.obligation=obligations[idx],.producer_thread=1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
    .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  assert(product_vpn_tun_complete_from_graph(&io,idx,&c));
  vlib_buffer_free(&io,&idx,1);
  product_vpn_tun_return_freed(&io,idx,&c);
 }
 assert(tun_stop()==0);
 for(u32 bi=0;bi<5;bi++)assert(!live[bi] && freed[bi]==1);

 /* 4. return_buf_cache=0 allocates strictly 1 buffer per packet and leaves cached_count=0. */
 reset();
 tun.return_buf_cache=0;
 for(unsigned i=0;i<4;i++)assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(alloc_calls==4 && returns[0].return_alloc_buffers==4 && returns[0].cached_count==0);
 for(unsigned i=0;i<4;i++){
  u32 idx=publication_order[i];
  product_packet_completion_frame_t c={.obligation=obligations[idx],.producer_thread=1,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
    .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
  assert(product_vpn_tun_complete_from_graph(&io,idx,&c));
  vlib_buffer_free(&io,&idx,1);
  product_vpn_tun_return_freed(&io,idx,&c);
 }
 assert(tun_stop()==0);
 for(u32 bi=0;bi<4;bi++)assert(!live[bi] && freed[bi]==1);
}
static void zerocopy_return_paths(void){
 reset();
 tun.return_buf_cache=1;
 product_vpn_tun_return_buf_t zbufs[4];
 assert(product_vpn_tun_acquire_return_bufs(&owner_vm,4,zbufs)==4);
 assert(alloc_calls==1 && returns[0].cached_count==12);
 for(unsigned i=0;i<4;i++){
  assert(zbufs[i].headroom==64 && zbufs[i].max_payload==10240-64);
  assert(zbufs[i].base==buffers[zbufs[i].bi].data);
 }
 /* Release 2 unused buffers straight back to owner cache without vlib_buffer_free. */
 u32 unused[2]={zbufs[2].bi,zbufs[3].bi};
 product_vpn_tun_release_return_bufs(&owner_vm,unused,2);
 assert(returns[0].cached_count==14 && !freed[unused[0]] && !freed[unused[1]]);
 /* Shared buffer (ref_count==2, e.g. TCP ZC aborted while in VPP graph) must NOT
  * be cached into owner->cached_buffers[]; it must decrement ref_count 2->1 only. */
 buffers[zbufs[1].bi].ref_count=2;
 product_vpn_tun_release_return_bufs(&owner_vm,&zbufs[1].bi,1);
 assert(returns[0].cached_count==14 && buffers[zbufs[1].bi].ref_count==1 && live[zbufs[1].bi] && !freed[zbufs[1].bi]);

 /* Submit buffer 0 zero-copy at offset 36 (headroom 64 - 28B IPv4+UDP hdr). */
 const u8 wire[36]={0x45,0,0,36,0,1,0,0,64,17,0,0,10,0,0,1,10,0,0,2,0x12,0x34,0x56,0x78,0,16,0,0,
                    'z','c','r','e','t','u','r','n'};
 memcpy(zbufs[0].base+36,wire,sizeof(wire));
 product_platform_packet_facts_t platform={.provenance=PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN,
   .direction=PRODUCT_PACKET_DIRECTION_INPUT,.uid=10456,.network_context_id=4};
 callback_active=1;
 assert(product_vpn_tun_submit_return_zerocopy(&owner_vm,&batch,zbufs[0].bi,36,sizeof(wire),
   &platform,tun.generation,1,11,700,701)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 callback_active=0;
 assert(returns[0].zerocopy_returns==1 && returns[0].zerocopy_return_bytes==sizeof(wire));
 assert(returns[0].copy_calls==0 && returns[0].copy_bytes==0);
 assert(buffers[zbufs[0].bi].current_data==36 && buffers[zbufs[0].bi].current_length==sizeof(wire));
 assert(!memcmp(vlib_buffer_get_current(&buffers[zbufs[0].bi]),wire,sizeof(wire)));

 /* Oversized offset+total rejects and returns buffer 1 to cache (zero leak). */
 assert(product_vpn_tun_submit_return_zerocopy(&owner_vm,&batch,zbufs[1].bi,10200,100,
   &platform,tun.generation,2,11,701,702)==PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED);
 assert(returns[0].cached_count==15);

 /* Complete buffer 0 and verify clean drain & zero leaks on stop. */
 vlib_main_t io={owners+1};
 u32 idx=zbufs[0].bi;
 product_packet_completion_frame_t c={.obligation=obligations[idx],.producer_thread=1,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_DROP_RUNTIME,
   .runtime_drop_reason=PRODUCT_PACKET_DROP_POLICY_L4};
 assert(product_vpn_tun_complete_from_graph(&io,idx,&c));
 vlib_buffer_free(&io,&idx,1);
 product_vpn_tun_return_freed(&io,idx,&c);
 assert(tun_stop()==0 && stops==1);
 for(u32 bi=0;bi<allocated;bi++)assert(!live[bi] && freed[bi]==1);
}
static void local_ingress_completion(void){
 reset();
 tun.local_ingress_complete=1;
 tun.lanes[0].read_paused=TUN_PAUSE_PENDING_FULL;
 __atomic_store_n(&tun.lanes[0].read_paused_atomic,(u32)TUN_PAUSE_PENDING_FULL,__ATOMIC_RELEASE);
 u32 bi0=allocated++, bi1=allocated++;
 live[bi0]=live[bi1]=1; buffers[bi0].ref_count=buffers[bi1].ref_count=1; scheduled+=2;
 u64 tok0=product_vpn_pending_next(&tun.lanes[0].capture);
 product_vpn_pending_commit(&tun.lanes[0].capture,tok0,bi0);
 u64 tok1=product_vpn_pending_next(&tun.lanes[0].capture);
 product_vpn_pending_commit(&tun.lanes[0].capture,tok1,bi1);
 assert(tun.lanes[0].capture.count==2);

 product_packet_completion_frame_t c0={
   .obligation={.token=tok0,.queue_generation=tun.generation,
     .kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,.origin_worker=owners},
   .producer_thread=1,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER,
   .flow_stack_result=PRODUCT_VPN_FLOW_STACK_ACCEPTED+1};
 /* Negative gates: trace, fragment, replay, return, wrong producer must reject local ingress. */
 c0.flags=PRODUCT_COMPLETION_TRACE; assert(!product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 c0.flags=PRODUCT_COMPLETION_FRAGMENT_MEMBER; assert(!product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 c0.flags=PRODUCT_COMPLETION_REPLAY_PROBE; assert(!product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 c0.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN; assert(!product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 c0.flags=0; c0.producer_thread=2; assert(!product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 c0.producer_thread=1;
 assert(product_vpn_tun_local_ingress(&owner_vm,bi0,&c0));
 assert(product_vpn_tun_complete_from_graph(&owner_vm,bi0,&c0));
 vlib_buffer_free(&owner_vm,&bi0,1);
 product_vpn_tun_return_freed(&owner_vm,bi0,&c0);
 /* Must wake paused tun_io exactly once (coalesced). */
 assert(drain_irqs==1);

 product_packet_completion_frame_t c1={
   .obligation={.token=tok1,.queue_generation=tun.generation,
     .kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,.origin_worker=owners},
   .producer_thread=1,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER,
   .flow_stack_result=PRODUCT_VPN_FLOW_STACK_NO_CAPACITY+1};
 assert(product_vpn_tun_complete_from_graph(&owner_vm,bi1,&c1));
 vlib_buffer_free(&owner_vm,&bi1,1);
 product_vpn_tun_return_freed(&owner_vm,bi1,&c1);
 assert(drain_irqs==1);

 assert(tun_drain_local_releases(&tun.lanes[0])==2);
 assert(tun.lanes[0].capture.count==0);
 assert(tun.lanes[0].stack_accepted_originals==1 && tun.lanes[0].stack_rejected_originals==1);
 assert(tun.lanes[0].stack_pressure_owners==(UINT64_C(1)<<0));
 assert(tun_totals().completed==2 && tun_totals().local==2 && tun_totals().local_captures==2);
 assert(tun_stop()==0 && stops==1);
}
static void owner_local_spillover(void){
 /* Cut 11a-A3: non-masked owner stays remote below 64 credits, spills over
  * locally at >=64, holds hysteresis above 4, and exits cleanly at <=4. */
 owners=2; owner_vm.thread_index=1; reset();
 tun.owner_local_return=1;
 tun.owner_local_return_mask=(1ULL<<1); /* only owner 1 statically allowed */
 tun.owner_local_spillover=1;
 int fd[2]; assert(!pipe2(fd,O_NONBLOCK|O_CLOEXEC)); tun.lanes[0].tun_fd=fd[1];
 vlib_main_t io={vlib_get_worker_thread_index(owners)};
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(!returns[0].spillover_active && !returns[0].spillover_entries);
 product_packet_completion_frame_t c0={.obligation=obligations[0],.producer_thread=owner_vm.thread_index,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
 assert(!product_vpn_tun_local_return(&owner_vm,0,&c0));
 /* Simulate credit pressure reaching 63 before submit -> 64 triggers spillover. */
 __atomic_store_n(&returns[0].credit.in_use,63,__ATOMIC_RELAXED);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(returns[0].spillover_active==1 && returns[0].spillover_entries==1);
 product_packet_completion_frame_t c1={.obligation=obligations[1],.producer_thread=owner_vm.thread_index,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
 assert(product_vpn_tun_local_return(&owner_vm,1,&c1));
 /* Complete & free c1 directly on owner_vm while spillover_active==1 (must not abort!). */
 assert(product_vpn_tun_complete_from_graph(&owner_vm,1,&c1));
 { u32 bi=1; vlib_buffer_free(&owner_vm,&bi,1); product_vpn_tun_return_freed(&owner_vm,1,&c1); }
 /* Drop to 5 credits: hysteresis keeps spillover active without thrashing. */
 __atomic_store_n(&returns[0].credit.in_use,4,__ATOMIC_RELAXED);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED); /* used becomes 5 */
 assert(returns[0].spillover_active==1 && returns[0].spillover_entries==1);
 product_packet_completion_frame_t c2={.obligation=obligations[2],.producer_thread=owner_vm.thread_index,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
 assert(product_vpn_tun_local_return(&owner_vm,2,&c2));
 /* Drop to 3 credits -> next submit (used=4 <= 4) exits spillover cleanly. */
 __atomic_store_n(&returns[0].credit.in_use,3,__ATOMIC_RELAXED);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED); /* used becomes 4 */
 assert(returns[0].spillover_active==0 && returns[0].spillover_entries==1);
 /* P1-1 regression: c2 was already routed locally by terminal while spillover_active==1,
  * then spillover_active flipped 1->0 before origin-completion ran. It must still
  * complete and release its return credit/stamp with rejected==0! */
 assert(product_vpn_tun_complete_from_graph(&owner_vm,2,&c2));
 assert(results[0].rejected==0);
 { u32 bi=2; vlib_buffer_free(&owner_vm,&bi,1); product_vpn_tun_return_freed(&owner_vm,2,&c2); }
 product_packet_completion_frame_t c3={.obligation=obligations[3],.producer_thread=owner_vm.thread_index,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
 assert(!product_vpn_tun_local_return(&owner_vm,3,&c3));
 /* Complete remaining 2 submitted packets (0,3) via central io writer and verify clean stop. */
 __atomic_store_n(&returns[0].credit.in_use,2,__ATOMIC_RELAXED);
 for(u32 i=0;i<4;++i){
  if(i==1 || i==2) continue;
  product_packet_completion_frame_t ci={.obligation=obligations[i],.producer_thread=owner_vm.thread_index,
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
  assert(product_vpn_tun_complete_from_graph(&io,i,&ci));
  u32 bi=i; vlib_buffer_free(&io,&bi,1);
  product_vpn_tun_return_freed(&io,i,&ci);
 }
 assert(tun_stop()==0 && stops==1);
 /* INFO-2: statically allowed owner 1 never increments spillover_entries. */
 __atomic_store_n(&returns[1].credit.in_use,80,__ATOMIC_RELAXED);
 tun_update_spillover(1,&returns[1]);
 assert(!returns[1].spillover_active && !returns[1].spillover_entries);
 /* P1-2 regression: all-LITTLE topology (owner_local_return==0, mask==0, spillover==1)
  * must still engage spillover and allow local return completion. */
 reset();
 tun.owner_local_return=0;
 tun.owner_local_return_mask=0;
 tun.owner_local_spillover=1;
 tun.lanes[0].tun_fd=fd[1];
 __atomic_store_n(&returns[0].credit.in_use,63,__ATOMIC_RELAXED);
 assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 assert(returns[0].spillover_active==1 && returns[0].spillover_entries==1);
 product_packet_completion_frame_t cl={.obligation=obligations[0],.producer_thread=owner_vm.thread_index,
   .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER};
 assert(product_vpn_tun_local_return(&owner_vm,0,&cl));
 assert(product_vpn_tun_complete_from_graph(&owner_vm,0,&cl));
 { u32 bi=0; vlib_buffer_free(&owner_vm,&bi,1); product_vpn_tun_return_freed(&owner_vm,0,&cl); }
 __atomic_store_n(&returns[0].credit.in_use,0,__ATOMIC_RELAXED);
 /* Cut 12b: batch return_freed releases multiple credits in one pass. */
 reset();
 tun.owner_local_return=1;
 tun.owner_local_return_mask=2ULL;
 tun.owner_local_spillover=1;
 tun.lanes[0].tun_fd=fd[1];
 for(u32 k=0;k<3;++k)
   assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
 {
  product_packet_completion_frame_t bf[3]={
    {.obligation=obligations[0],.producer_thread=owner_vm.thread_index,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER},
    {.obligation=obligations[1],.producer_thread=owner_vm.thread_index,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER},
    {.obligation=obligations[2],.producer_thread=owner_vm.thread_index,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER},
  };
  u32 bi[3]={0,1,2}; u8 valid[3]={1,1,1};
  for(u32 k=0;k<3;++k) {
    assert(product_vpn_tun_complete_from_graph(&io,bi[k],&bf[k]));
    vlib_buffer_free(&io,&bi[k],1);
  }
  __atomic_store_n(&returns[0].credit.in_use,3,__ATOMIC_RELAXED);
  product_vpn_tun_return_freed_batch(&io,bi,bf,valid,3);
  assert(product_vpn_return_credit_used(&returns[0].credit)==0);
  /* Cut 12c P2-3a: sparse valid mask & all-zero valid mask release only valid entries. */
  assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
  product_packet_completion_frame_t sp_f[3]={
    {.obligation={.origin_worker=owners,.packet_id=0}},
    {.obligation=obligations[3],.producer_thread=owner_vm.thread_index,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER},
    {.obligation={.origin_worker=owners,.packet_id=0}},
  };
  u32 sp_bi[3]={0,3,0}; u8 sp_zero[3]={0,0,0}; u8 sp_mid[3]={0,1,0};
  assert(product_vpn_tun_complete_from_graph(&io,3,&sp_f[1]));
  vlib_buffer_free(&io,&sp_bi[1],1);
  __atomic_store_n(&returns[0].credit.in_use,1,__ATOMIC_RELAXED);
  resume_calls=0; drain_irqs=0; trim_calls=0;
  tun.lanes[0].read_paused=TUN_PAUSE_NATIVE_BUFFER;
  product_vpn_tun_return_freed_batch(&io,sp_bi,sp_f,sp_zero,3);
  assert(product_vpn_return_credit_used(&returns[0].credit)==1 && resume_calls==0 && drain_irqs==0 && trim_calls==0);
  product_vpn_tun_return_freed_batch(&io,sp_bi,sp_f,sp_mid,3);
  assert(product_vpn_return_credit_used(&returns[0].credit)==0 && resume_calls==1 &&
         last_resume_reason==TUN_RESUME_RETURN && trim_calls==0);
  /* Cut 12c P2-3b: mixed origin (packet_id==0) + return on origin worker prioritizes
   * TUN_RESUME_ORIGINAL in a single resume call. */
  assert(output(&node)==PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED);
  product_packet_completion_frame_t mix_f[2]={
    {.obligation=obligations[4],.producer_thread=owner_vm.thread_index,.flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN,.terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER},
    {.obligation={.origin_worker=owners,.packet_id=0}},
  };
  u32 mix_bi[2]={4,0}; u8 mix_v[2]={1,1};
  assert(product_vpn_tun_complete_from_graph(&io,4,&mix_f[0]));
  vlib_buffer_free(&io,&mix_bi[0],1);
  __atomic_store_n(&returns[0].credit.in_use,1,__ATOMIC_RELAXED);
  resume_calls=0;
  tun.lanes[0].read_paused=TUN_PAUSE_NATIVE_BUFFER;
  product_vpn_tun_return_freed_batch(&io,mix_bi,mix_f,mix_v,2);
  assert(product_vpn_return_credit_used(&returns[0].credit)==0 && resume_calls==1 &&
         last_resume_reason==TUN_RESUME_ORIGINAL);
  tun.lanes[0].read_paused=0;
  /* Cut 12c P2-3c & P2-2: non-origin worker batch with 2 packet_id==0 entries
   * triggers a single hoisted trim_owner_buffer_cache() and a single Dekker
   * SEQ_CST local_release_wake + tun_credit_interrupt when lane is paused. */
  product_packet_completion_frame_t non_orig[2]={
    {.obligation={.origin_worker=owners,.packet_id=0}},
    {.obligation={.origin_worker=owners,.packet_id=0}},
  };
  u32 non_bi[2]={0,1}; u8 non_v[2]={1,1};
  drain_irqs=0; trim_calls=0;
  __atomic_store_n(&tun.lanes[0].local_release_wake,0U,__ATOMIC_RELAXED);
  __atomic_store_n(&tun.lanes[0].read_paused_atomic,TUN_PAUSE_PENDING_FULL,__ATOMIC_RELEASE);
  product_vpn_tun_return_freed_batch(&owner_vm,non_bi,non_orig,non_v,2);
  assert(trim_calls==1 && drain_irqs==1 &&
         __atomic_load_n(&tun.lanes[0].local_release_wake,__ATOMIC_ACQUIRE)==1U);
  __atomic_store_n(&tun.lanes[0].local_release_wake,0U,__ATOMIC_RELAXED);
  __atomic_store_n(&tun.lanes[0].read_paused_atomic,0U,__ATOMIC_RELEASE);
 }
 assert(tun_stop()==0 && stops==1);
 close(fd[0]); close(fd[1]);
 puts("PASS congestion-gated owner-local return spillover hysteresis, batch return_freed, mid-loop 1->0 completion, and all-LITTLE mask=0");
}
int main(void){
 approved_window(0); approved_window(1);
 owner_local_spillover();
 for(owners=1;owners<=3;owners+=2){
  owner_vm.thread_index=1;rejection_paths();early_recovery();return_buf_cache_test();
  zerocopy_return_paths();local_ingress_completion();
  stop_with_original(0);stop_with_original(1);stop_with_returns();
  for(u32 owner=0;owner<owners;owner++){
   mixed_completion(owner);
   owner_completion(owner,1,0); owner_completion(owner,0,0);
   if(owners>1)owner_completion(owner,1,1);
  }
 }
 puts("PASS producer-local and central terminal selection, ordered writes, DNS/free/credit and writer fence");
 printf("PASS actual TUN return TCP=%u: N1/N3 all owners, native-next selection and NULL fallback, callback-before-graph, single multi-span packet copy, reject/free/stamp/credit conservation, mixed policy/runtime/write/short/EAGAIN completion\n",TEST_TCP_BATCH);
 return 0;
}
"""
for field in ("return_credit_peak", "return_credit_empty_transitions",
              "return_credit_recoveries", "return_credit_sequence_exhausted"):
    assert f"{field}=%" in function("tun_status")
assert "tun_drain_local_releases(&tun.lanes[0]) &&" in function("tun_status")
assert "tun_credit_interrupt(&tun.lanes[0])" in function("tun_status")
assert "(drained || lane->capture.count < TUN_PENDING)" in function("VLIB_NODE_FN(product_vpn_tun_credit_node)")
assert "(sequence << 7) | slot" in function("return_token_make")
with tempfile.TemporaryDirectory(prefix="sakamoto-vpn-return-") as temporary:
    directory = Path(temporary)
    c_source, executable = directory / "return.c", directory / "return"
    c_source.write_text(prefix + source[owner_begin:owner_end] + source[tun_begin:tun_end]
                        + deps + production + suffix)
    for mode in (0, 1):
        subprocess.run([os.environ.get("CC", "cc"), "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                        "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1",
                        f"-DTEST_TCP_BATCH={mode}", "-I", str(PRODUCT),
                        "-I", str(ROOT / "src/product/include"), str(c_source),
                        str(PRODUCT / "product_linux_tun_vnet.c"), "-o", str(executable)], check=True, timeout=30)
        subprocess.run([str(executable)], check=True, timeout=5)
print("tun_source_sha256=" + hashlib.sha256(source.encode()).hexdigest())
