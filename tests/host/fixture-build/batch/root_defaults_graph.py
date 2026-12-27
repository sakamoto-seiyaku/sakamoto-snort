"""Exercise the actual shared startup and production handoff credit defaults."""
from pathlib import Path
import sys
import re

from batch_common import ROOT, read_packet_graph_sources, write_fixture

# Exercise the real shared startup method, not only its selector, so Root
# defaults cannot leak into VPN or survive a diagnostic change on restart.
graph_source = read_packet_graph_sources(ROOT)
def graph_function(name):
    match=re.search(r'(?m)^'+re.escape(name)+r'\s*\(',graph_source)
    begin=graph_source.rfind('\n',0,match.start()-1)+1
    opening=graph_source.index('{',match.end());depth=1;end=opening+1
    while depth:
        depth+=(graph_source[end]=='{')-(graph_source[end]=='}');end+=1
    return graph_source[begin:end]+'\n'
graph_prefix=r'''
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <unistd.h>
#include "core/packet/product_packet.h"
#include "adapters/root/product_root_defaults.h"
#include "runtime/topology/product_runtime_topology.h"
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef uint64_t u64;
typedef struct {u32 thread_index;} vlib_main_t;
#define PRODUCT_GRAPH_WORKERS 2
static struct { int32_t lwp; } vlib_worker_threads[4];
#define vec_len(a) (sizeof(a)/sizeof((a)[0]))
static u32 vlib_get_worker_thread_index(u32 worker){return worker+1;}
#define PRODUCT_GRAPH_PRIMARY_SLOTS 64
#define PRODUCT_GRAPH_COMPLETION_SLOTS 128
#define PRODUCT_GRAPH_DIAGNOSTIC_HANDOFF_CREDITS 48
#define PRODUCT_EVIDENCE_ADD(field,n) ((void)0)
#define PRODUCT_EVIDENCE_SUB(field,n) ((void)0)
#define clib_atomic_fetch_add_relax(p,n) __atomic_fetch_add((p),(n),__ATOMIC_RELAXED)
#define clib_atomic_fetch_sub_relax(p,n) __atomic_fetch_sub((p),(n),__ATOMIC_RELAXED)
#define clib_atomic_cmp_and_swap_acq_relax_n(p,e,n,w) __atomic_compare_exchange_n((p),(e),(n),(w),__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)
#define PRODUCT_GRAPH_HANDOFF_CREDITS TEST_PRODUCTION_HANDOFF_CREDITS
#define SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT 1
#define clib_memset memset
#define clib_warning(...) ((void)0)
#define ASSERT assert
#define clib_atomic_load_acq_n(p) (*(p))
#define clib_atomic_store_rel_n(p,v) (*(p)=(v))
typedef struct {
 vlib_main_t *vlib_main;product_adapter_obligation_kind_t adapter_kind;u32 owner_count;
 u64 generation,lifecycle_obligations,lifecycle_buffers,lifecycle_handoffs,lifecycle_completion_frames;
 u32 enabled,accepting,trace_packets,trace_limit,policy_hold_next_us[2],misroute_next,flow_capacity;
 u64 primary_published,primary_received,primary_rejected,primary_rejected_credit,primary_rejected_enqueue,owner_delivery_checks,owner_delivery_failures;
 u64 published_by_owner[2],credit_reject_by_owner[2],enqueue_reject_by_owner[2];
 u64 completion_returns,completion_deferred,completion_retry_attempts,completion_pending_returns;
 u32 dns_bank_readers[2],dns_active_bank,dns_publish_sequence,policy_publish_sequence;
 struct { u64 generation, dns_revision; } dns_banks[2];
 u64 l4_policy_view_active,lifecycle_terminal_intents,lifecycle_settlements,lifecycle_returns;
 u32 primary_credit_limit,primary_ring_slots,completion_ring_slots;
 struct { u32 value; } handoff_credits[2];
 u32 primary_frame_queue,completion_return_frame_queue;
 u8 window_credit;
 uint8_t vpn_multi_queue;
 product_runtime_owner_map_t owner_map;
 u8 linux_exe_map_refresh_pending;
 int linux_exe_map_refresh_efd;
 unsigned long linux_exe_map_refresh_file_index;
 int skimg2_slot;
} product_packet_graph_main_t;
static product_packet_graph_main_t product_packet_graph_main = {
  .linux_exe_map_refresh_efd = -1,
  .linux_exe_map_refresh_file_index = ~0UL,
};
static int skimg2_allow_lease_last = -1;
static int skimg2_allow_lease_fail = 0;
#define PRODUCT_SKIMG_OK 0
static void product_packet_graph_policy_writer_lock(product_packet_graph_main_t *g){(void)g;}
static void product_packet_graph_policy_writer_unlock(product_packet_graph_main_t *g){(void)g;}
static u32 product_dns_bank_readers_total(const product_packet_graph_main_t *g, u32 bank){
 return __atomic_load_n(&g->dns_bank_readers[bank], __ATOMIC_SEQ_CST);
}
static int product_skimg2_slot_is_active(const int *slot){
 (void)slot;
 return 0;
}
static int product_skimg2_slot_set_allow_lease(int *slot, int allow){
 assert(slot == &product_packet_graph_main.skimg2_slot);
 if (skimg2_allow_lease_fail) return 1;
 skimg2_allow_lease_last = allow;
 return PRODUCT_SKIMG_OK;
}
static int product_skimg2_slot_sync_worker_count(int *slot, u32 wc){
 assert(slot == &product_packet_graph_main.skimg2_slot);
 (void)wc;
 return PRODUCT_SKIMG_OK;
}
static u64 product_packet_batch_stats[3];
static unsigned calls,flow_end_debt,vpn_mode,policy_ready=1;
static unsigned product_flow_end_buffer_debt(void){return flow_end_debt;}
static u32 vlib_num_workers(void){return vpn_mode?3:2;}
static int product_packet_graph_fragment_start(vlib_main_t *vm){assert(vm);calls++;return 1;}
static void product_packet_graph_fragment_abort(void){calls++;}
static unsigned product_vpn_tun_product_mode(void){return vpn_mode;}
static unsigned ring_ready=1,ring_slots[2];
static void product_capacity_set_empty_ring(u32 queue,u32 slots){assert(queue<2 && ring_ready);ring_slots[queue]=slots;}
static int product_capacity_ring_empty(u32 queue){assert(queue<2);return ring_ready;}
static u32 product_packet_graph_worker_count(void){return product_packet_graph_main.owner_count;}
typedef int clib_error_t;typedef struct {} vlib_cli_command_t;
typedef struct {u32 mode,credits,primary,completion,trailing;} unformat_input_t;
#define UNFORMAT_END_OF_INPUT 0
#define clib_error_return(...) ((clib_error_t*)1)
#define vlib_cli_output(vm,...) ((void)(vm))
static int unformat_check_input(unformat_input_t *input){return input->trailing;}
static int unformat(unformat_input_t *input,const char *pattern,...){
 if(!strcmp(pattern,"off"))return input->mode==0;
 if(input->mode!=1)return 0;
 va_list args;va_start(args,pattern);
 *va_arg(args,u32*)=input->credits;*va_arg(args,u32*)=input->primary;*va_arg(args,u32*)=input->completion;
 va_end(args);return 1;
}
typedef enum {PRODUCT_HANDOFF_PRIMARY,PRODUCT_HANDOFF_CORRECTIVE} product_handoff_stage_t;
static int product_packet_graph_flow_pools_reset(product_packet_graph_main_t *g){assert(g);calls++;return 1;}
static void product_packet_graph_flow_pools_abort(product_packet_graph_main_t *g){assert(g);calls++;}
static int product_core_policy_start(u64 gen){assert(gen);calls++;return policy_ready;}
/* Root DNS lifetime is a controlled dependency of this startup/default seam. */
static int product_root_dns_adapter_start(vlib_main_t *vm,u64 gen,unsigned owners){
 assert(vm && gen==product_packet_graph_main.generation && owners==product_packet_graph_main.owner_count);return 1;
}
static void product_root_dns_adapter_stop(vlib_main_t *vm){assert(vm);}
static void product_linux_sock_diag_start(u64 gen){(void)gen;}
static void product_linux_sock_diag_stop(void){}
static void product_dns_bridge_changed(void){}
'''
graph_prefix = '#define TEST_PRODUCTION_HANDOFF_CREDITS ' + re.search(r'^#define PRODUCT_GRAPH_HANDOFF_CREDITS (\d+)$', graph_source, re.M).group(1) + '\n' + graph_prefix
graph_code=graph_prefix+''.join(graph_function(name) for name in ('product_packet_graph_default_handoff_credits','product_window_credit_enabled','product_capacity_configure_empty','product_handoff_credit_take_up_to','product_handoff_credit_reserve','product_handoff_credit_release','product_capacity_cli','product_packet_graph_handoff_credits','product_packet_graph_start_external','product_packet_graph_validate_root_lanes'))+r'''
int main(void){
 vlib_main_t vm={0};product_packet_graph_main_t *g=&product_packet_graph_main;
 assert(product_packet_graph_handoff_credits()==48);
 const char *align="SAKAMOTO_PRODUCT_ROOT_NFQUEUE_OWNER_ALIGN";
 assert(!setenv(align,"bad",1));
 assert(!product_packet_graph_start_external(&vm,42,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(!unsetenv(align));
 g->completion_return_frame_queue=1;
 assert(product_packet_graph_start_external(&vm,42,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(skimg2_allow_lease_last==0);
 assert(g->primary_credit_limit==48 && g->enabled && g->accepting && g->adapter_kind==PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE);
 assert(g->owner_map.root_hash_owners==2 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC && !setenv(align,"0",1));
 unsigned before=calls;
 assert(!product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE) && calls==before);
 g->enabled=g->accepting=0;g->primary_credit_limit=1;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(g->primary_credit_limit==48 && g->generation==43 && !g->owner_map.root_hash_owners && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_CANONICAL_HASH);
 assert(!setenv(align,"1",1));
 g->enabled=g->accepting=0;g->primary_credit_limit=1;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(g->primary_credit_limit==48 && g->generation==43 && g->owner_map.root_hash_owners==2 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_EXPLICIT_NFT_JHASH);
 assert(!setenv(align,"nft_jhash",1));
 g->enabled=g->accepting=0;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(g->owner_map.root_hash_owners==2 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_EXPLICIT_NFT_JHASH);
 assert(!setenv(align,"lane_local",1));
 g->enabled=g->accepting=0;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(g->owner_map.root_hash_owners==2 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC);
 product_packet_graph_validate_root_lanes(2, 0);
 assert(g->owner_map.root_hash_owners==2 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC);
 product_packet_graph_validate_root_lanes(1, 0);
 assert(g->owner_map.root_hash_owners==0 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_CANONICAL_HASH);
 g->enabled=g->accepting=0;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC);
 product_packet_graph_validate_root_lanes(2, 1);
 assert(g->owner_map.root_hash_owners==0 && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_CANONICAL_HASH);
 assert(!setenv(align,"canonical",1));
 g->enabled=g->accepting=0;
 assert(product_packet_graph_start_external(&vm,43,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE));
 assert(!g->owner_map.root_hash_owners && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_CANONICAL_HASH);
 assert(!unsetenv(align));
 g->enabled=g->accepting=0;vpn_mode=1;
 assert(product_packet_graph_start_external(&vm,44,PRODUCT_ADAPTER_OBLIGATION_VPN_TUN));
 assert(skimg2_allow_lease_last==1);
 assert(g->primary_credit_limit==48 && !g->trace_limit && g->adapter_kind==PRODUCT_ADAPTER_OBLIGATION_VPN_TUN);
 assert(!g->owner_map.root_hash_owners && g->owner_map.nfq_steering_mode==PRODUCT_NFQ_STEERING_CANONICAL_HASH);
 assert(g->primary_ring_slots==64 && g->completion_ring_slots==128);
 assert(ring_slots[0]==64 && ring_slots[1]==128);
 assert(g->handoff_credits[0].value==48 && g->handoff_credits[1].value==48);
 for(u32 selected=32;selected<=48;selected+=16){
  unformat_input_t input={.mode=1,.credits=selected,.primary=64,.completion=128};
  assert(!product_capacity_cli(&vm,&input,0));
  assert(product_packet_graph_handoff_credits()==selected);
  for(u32 owner=0;owner<2;owner++){
   for(u32 i=0;i<selected;i++)assert(product_handoff_credit_reserve(g,owner,PRODUCT_HANDOFF_PRIMARY,100+i));
   assert(!product_handoff_credit_reserve(g,owner,PRODUCT_HANDOFF_PRIMARY,999));
   assert(g->lifecycle_handoffs==selected && g->handoff_credits[owner].value==0);
   /* Capacity cannot change while these exact credits remain unsettled. */
   unformat_input_t off={0};assert(product_capacity_cli(&vm,&off,0));
   for(u32 i=0;i<selected;i++)product_handoff_credit_release(g,owner,1);
   assert(!g->lifecycle_handoffs && g->handoff_credits[owner].value==selected);
  }
 }
 for(u32 mode=0;mode<12;mode++){
  unformat_input_t input={.mode=1,.credits=32,.primary=64,.completion=128};
  if(mode==0)input.credits=49;
  if(mode==1)input.primary=63;
  if(mode==2)input.completion=127;
  if(mode==3)input.trailing=1;
  if(mode==4)g->accepting=0;
  if(mode==5)g->lifecycle_obligations=1;
  if(mode==6)g->lifecycle_buffers=1;
  if(mode==7)g->lifecycle_handoffs=1;
  if(mode==8)g->lifecycle_completion_frames=1;
  if(mode==9)g->completion_pending_returns=1;
  if(mode==10)ring_ready=0;
  if(mode==11)input.mode=2;
  const product_packet_graph_main_t before=*g;
  assert(product_capacity_cli(&vm,&input,0));
  assert(!memcmp(&before,g,sizeof(before)));
  g->accepting=1;g->lifecycle_obligations=g->lifecycle_buffers=g->lifecycle_handoffs=0;
  g->lifecycle_completion_frames=g->completion_pending_returns=0;ring_ready=1;
 }
 unformat_input_t control={.mode=1,.credits=32,.primary=2,.completion=2};
 assert(!product_capacity_cli(&vm,&control,0));
 assert(g->primary_credit_limit==32 && g->primary_ring_slots==2 && g->completion_ring_slots==2);
 unformat_input_t zero={.mode=1,.credits=0,.primary=2,.completion=2};
 assert(!product_capacity_cli(&vm,&zero,0));
 assert(!product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,100));
 assert(!g->lifecycle_handoffs);
 unformat_input_t off={0};assert(!product_capacity_cli(&vm,&off,0));
 assert(g->primary_credit_limit==48 && g->handoff_credits[0].value==48 && g->handoff_credits[1].value==48);
 assert(g->primary_ring_slots==64 && g->completion_ring_slots==128);
 assert(ring_slots[0]==64 && ring_slots[1]==128);
 g->enabled=g->accepting=0;before=calls;
 assert(!product_packet_graph_start_external(&vm,45,PRODUCT_ADAPTER_OBLIGATION_NONE) && calls==before);
 g->lifecycle_buffers=1;
 assert(!product_packet_graph_start_external(&vm,45,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE) && calls==before);
 g->lifecycle_buffers=0;policy_ready=0;
 assert(!product_packet_graph_start_external(&vm,45,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE) && !g->enabled && !g->accepting);
 policy_ready=1; skimg2_allow_lease_fail=1;
 assert(!product_packet_graph_start_external(&vm,45,PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE) && !g->enabled && !g->accepting);
 skimg2_allow_lease_fail=0;
 puts("PASS actual startup:Root48/VPN48 credits,actual configure/off reset,32/48 overrides,reserve/exhaust/release settlement,invalid bounds/empty gates,restart resets diagnostics,live debt/invalid adapter/publication failure never report ready");
}
'''


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]),
                  graph_code)
