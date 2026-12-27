"""Exercise the actual NFQUEUE verdict preparation, sender and settlement.

Compile the same origin-window helpers for scalar, sendmmsg and packed sendto.
The socket dependency decodes the intended wire messages, independently of the
injected native result. It proves datagram framing and exactly one identity
settlement/loan return; a full send result does not prove kernel callbacks ran.
sendmmsg failures preserve its successful prefix and uncertain boundary. Packed
failures apply to the whole datagram and must never trigger a verdict retry.
"""
from pathlib import Path
import sys
import re

from batch_common import ROOT, write_fixture
from product_root_dns_mark_fixture import mark_fixture

PRODUCT = ROOT / "src/product"
source = (PRODUCT / "adapters/root/product_root_nfqueue_adapter.c").read_text()
mode_config = re.search(
    r"(?m)^#ifndef SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE\n.*?^#endif",
    source, re.DOTALL).group(0) + "\n"


def function(name):
    match = re.search(r"(?m)^" + re.escape(name) + r"\s*\(", source)
    if not match:
        raise RuntimeError("Missing production function: " + name)
    start = source.rfind("\n", 0, match.start() - 1) + 1
    opening = source.index("{", match.end())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end] + "\n"


def declaration(name, kind="struct"):
    end = source.index("} " + name + ";") + len("} " + name + ";")
    start = source.rfind("typedef " + kind, 0, end)
    return source[start:end] + "\n"


prefix = r'''
#define _GNU_SOURCE
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "bridge/product_packet_completion.h"
#include "bridge/product_packet_batch.h"
#include "core/dns/product_dns.h"
#include "sakamoto_product_observation.h"
#include "adapters/root/product_root_dns_admission.h"
#include "core/reject/product_reject_packet.h"
typedef struct {
  const uint8_t *data;
  uint32_t length;
  uint32_t wire_length;
} product_packet_view_t;
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
typedef uint64_t u64; typedef unsigned long uword;
typedef struct { u32 thread_index; } vlib_main_t;
typedef struct {
  product_adapter_obligation_t obligation;
  product_platform_packet_facts_t platform;
} product_buffer_platform_metadata_t;
typedef product_buffer_platform_metadata_t product_root_buffer_platform_metadata_t;
typedef struct {
  u32 flow_id_prefix[2],flow_id;
  u8 data[2048], opaque[sizeof(product_buffer_platform_metadata_t)], opaque2[56];
  int16_t current_data; u16 current_length;
} vlib_buffer_t;
static inline product_packet_view_t product_packet_view(
  const vlib_buffer_t *buffer, const product_platform_packet_facts_t *platform) {
  (void)platform;
  uint32_t captured = buffer ? buffer->current_length : 0U;
  product_packet_view_t v = { buffer ? (buffer->data + buffer->current_data) : NULL, captured, captured };
  return v;
}
#include "adapters/root/product_root_receive_pool.h"
#define PRODUCT_ROOT_NFQUEUE_MAX_LANES PRODUCT_ROOT_COMPLETION_MAX_LANES
#define PRODUCT_ROOT_NFQUEUE_PENDING_CAPACITY PRODUCT_ROOT_COMPLETION_CAPACITY
#define SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS 1
#define clib_memset memset
#define clib_memcpy_fast memcpy
#define clib_max(a,b) ((a) > (b) ? (a) : (b))
#define clib_min(a,b) ((a) < (b) ? (a) : (b))
#define clib_atomic_fetch_add_relax(p,n) __atomic_fetch_add(p,n,__ATOMIC_RELAXED)
#define clib_atomic_fetch_sub_relax(p,n) __atomic_fetch_sub(p,n,__ATOMIC_RELAXED)
#define ASSERT assert
#define PRODUCT_EXECUTION_OWNER_UNKNOWN UINT32_MAX
static u32 vlib_get_worker_thread_index(u32 w) { return w+1; }
static u32 vlib_get_worker_index(u32 t) { return t-1; }
static u32 product_packet_graph_worker_count(void) { return 2; }
static u32 product_packet_graph_trace_limit(void) { return 0; }
static vlib_buffer_t buffers[PRODUCT_PACKET_BATCH_SIZE + 1];
static int replacement_active;
static u32 admission_observations;
static void product_root_dns_adapter_admission_observe(vlib_main_t *v,u64 token,
 const product_platform_packet_facts_t *platform,
 const product_root_dns_admission_facts_t *facts,u8 coverage,u8 delivery) {
 assert(v && token && platform && facts && facts->resolver_port==53);
 assert(coverage==PRODUCT_DNS_CAPACITY || coverage==PRODUCT_DNS_COPY_GAP);
 assert(delivery==PRODUCT_DNS_DELIVERY_RESOURCE_DROP || delivery==PRODUCT_DNS_DELIVERY_WRITE_FAILED || delivery==PRODUCT_DNS_DELIVERY_OUTCOME_UNKNOWN);
 admission_observations++;
}
static void product_observation_basic(vlib_main_t *v,unsigned outcome,u32 bytes) {
 (void)v;(void)outcome;(void)bytes;assert(0); /* no fragment emitter in this fixture */
}
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *v,u32 i) {
  assert(v && i < PRODUCT_PACKET_BATCH_SIZE + 1); return &buffers[i];
}
#define vlib_buffer_get_current(b) ((b)->data + (b)->current_data)
'''

types = "".join(declaration(name, kind) for name, kind in (
    ("product_root_nfqueue_fault_mode_t", "enum"),
    ("product_root_nfqueue_pending_t", "struct"),
    ("product_root_nfqueue_lane_t", "struct"),
    ("product_root_nfqueue_main_t", "struct"),
    ("product_nfqueue_verdict_request_t", "union"),
    ("product_root_verdict_work_t", "struct")))

outcomes = source[source.index("enum\n{\n  PRODUCT_VERDICT_SUCCEEDED"):source.index("};", source.index("enum\n{\n  PRODUCT_VERDICT_SUCCEEDED")) + 2]

dependencies = r'''
static product_root_nfqueue_main_t product_root_nfqueue_main;
static __thread int product_root_nfqueue_last_errno;
static __thread ssize_t product_root_nfqueue_last_send_result;
static int attempts[256], returns[256], verdicts[256], calls, partial_id=-1;
static int sendto_calls, sendmmsg_calls, write_fault_errno=EFAULT;
static int fail_id=-1, unknown_write_id=-1, wrong_length_id=-1;
static u32 sent_order[256], sent_count;
static u32 call_messages[64], datagram_messages[64], datagram_count;
static u32 expected_marks[256],wire_lengths[256];
static u32 batch_verdict_calls, batch_verdict_last_id, batch_verdict_last_verdict;
static int batch_eopnotsupp;
static u32 allow_fault_wire_id, fault_wire_ids;
/* One guard element catches writes beyond the selected 64-packet window. */
#define FIXTURE_WINDOW 64U
static product_packet_completion_frame_t completions[FIXTURE_WINDOW + 1];
static u32 indices[FIXTURE_WINDOW + 1];
_Static_assert(sizeof(product_nfqueue_verdict_request_t)==40,"verdict capacity includes optional MARK attribute");
_Static_assert(_Alignof(product_nfqueue_verdict_request_t)>=NLMSG_ALIGNTO,"aligned requests");
static void product_root_nfqueue_return_receive(product_root_nfqueue_lane_t *lane,
  u32 slot, u32 index) {
  assert(slot == index && !returns[index]++);
  assert(!lane->pending[index % PRODUCT_ROOT_NFQUEUE_PENDING_CAPACITY].active);
}
static u32 decode(int fd, const void *bytes, size_t length) {
  const struct nlmsghdr *nlh=bytes;
  assert((uintptr_t)bytes % NLMSG_ALIGNTO == 0);
  assert((length == 32 || length == 40) && length == nlh->nlmsg_len);
  assert(nlh->nlmsg_flags == NLM_F_REQUEST && !nlh->nlmsg_pid);
  assert(nlh->nlmsg_type == ((NFNL_SUBSYS_QUEUE<<8) | NFQNL_MSG_VERDICT));
  const struct nfgenmsg *gen=NLMSG_DATA(nlh);
  assert(gen->nfgen_family == AF_UNSPEC && gen->version == NFNETLINK_V0);
  assert(ntohs(gen->res_id) == (u32)fd);
  const struct nfattr *attr=(const void*)((const char*)gen+NLMSG_ALIGN(sizeof(*gen)));
  assert(NFA_TYPE(attr) == NFQA_VERDICT_HDR && attr->nfa_len == 12);
  const struct nfqnl_msg_verdict_hdr *hdr=NFA_DATA(attr);
  u32 id=ntohl(hdr->id);
  if (allow_fault_wire_id && id == UINT32_MAX) {
    fault_wire_ids++;
    return id;
  }
  assert(nlh->nlmsg_seq == id);
  assert(id < 256 && !returns[id] && !attempts[id]++);
  wire_lengths[id]=length;
  if(length != (expected_marks[id] ? 40U : 32U))
    fprintf(stderr,"mark wire mismatch mode=%u id=%u length=%zu expected_mark=%08x verdict=%u\n",
      SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE,id,length,expected_marks[id],ntohl(hdr->verdict));
  assert(length == (expected_marks[id] ? 40U : 32U));
  const struct nfattr *next=(const void*)((const char*)attr+NFA_ALIGN(attr->nfa_len));
  if(expected_marks[id]) {
    assert(NFA_TYPE(next)==NFQA_MARK && next->nfa_len==8);
    u32 network_mark;memcpy(&network_mark,NFA_DATA(next),sizeof(network_mark));
    assert(ntohl(network_mark)==expected_marks[id]);
    next=(const void*)((const char*)next+NFA_ALIGN(next->nfa_len));
  }
  assert((const char*)next==(const char*)bytes+length);
  verdicts[id]=ntohl(hdr->verdict);
  sent_order[sent_count++]=id;
  return id;
}
static void destination(const struct sockaddr *address,socklen_t length) {
  assert(length == sizeof(struct sockaddr_nl));
  const struct sockaddr_nl *kernel=(const struct sockaddr_nl*)address;
  assert(kernel->nl_family == AF_NETLINK && !kernel->nl_pid && !kernel->nl_groups);
}
static ssize_t fixture_sendto(int fd,const void *bytes,size_t length,int flags,
  const struct sockaddr *address,socklen_t address_length) {
  destination(address,address_length);
  assert(length && length <= PRODUCT_PACKET_BATCH_SIZE*40 && length%NLMSG_ALIGNTO==0);
  {
    const struct nlmsghdr *first = bytes;
    if (length == 32 && first->nlmsg_len == 32
        && first->nlmsg_type == ((NFNL_SUBSYS_QUEUE<<8) | NFQNL_MSG_VERDICT_BATCH)) {
      assert(first->nlmsg_flags == NLM_F_REQUEST && !first->nlmsg_pid);
      const struct nfgenmsg *gen = NLMSG_DATA(first);
      assert(gen->nfgen_family == AF_UNSPEC && gen->version == NFNETLINK_V0);
      assert(ntohs(gen->res_id) == (u32)fd);
      const struct nfattr *attr = (const void*)((const char*)gen + NLMSG_ALIGN(sizeof(*gen)));
      assert(NFA_TYPE(attr) == NFQA_VERDICT_HDR && attr->nfa_len == 12);
      const struct nfqnl_msg_verdict_hdr *hdr = NFA_DATA(attr);
      batch_verdict_calls++;
      batch_verdict_last_id = ntohl(hdr->id);
      batch_verdict_last_verdict = ntohl(hdr->verdict);
      assert(first->nlmsg_seq == batch_verdict_last_id);
      if (batch_eopnotsupp) { errno = EOPNOTSUPP; return -1; }
      if (flags) { errno = EOPNOTSUPP; return -1; }
      for (u32 id = 0; id <= batch_verdict_last_id && id < 256; ++id)
        if (!returns[id] && !attempts[id])
          { attempts[id]++; verdicts[id] = batch_verdict_last_verdict; }
      return (ssize_t)length;
    }
  }
  int remaining=(int)length, failed=0, bad_write=0, short_write=0;
  u32 count=0,decoded_bytes=0;
  for (const struct nlmsghdr *nlh=bytes; NLMSG_OK(nlh,remaining);
       nlh=NLMSG_NEXT(nlh,remaining)) {
    u32 id=decode(fd,nlh,nlh->nlmsg_len); count++;decoded_bytes+=nlh->nlmsg_len;
    failed |= (int)id==fail_id;
    bad_write |= (int)id==unknown_write_id;
    short_write |= (int)id==wrong_length_id;
  }
  assert(remaining==0 && count && decoded_bytes==length && calls<64 && datagram_count<64);
  call_messages[calls++]=count; sendto_calls++;
  datagram_messages[datagram_count++]=count;
  if (failed || flags) { errno=EOPNOTSUPP; return -1; }
  if (bad_write) { errno=write_fault_errno; return -1; }
  if (short_write) return length-1;
  return length;
}
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 2
static int fixture_sendmmsg(int fd,struct mmsghdr *messages,unsigned int count,int flags) {
  assert(count > 0 && count <= PRODUCT_PACKET_BATCH_SIZE && calls<64);
  call_messages[calls++]=count; sendmmsg_calls++;
  for (u32 i=0;i<count;i++) {
    struct msghdr *m=&messages[i].msg_hdr;
    assert(m->msg_iovlen==1 && m->msg_namelen==sizeof(struct sockaddr_nl));
    destination(m->msg_name,m->msg_namelen);
    assert(datagram_count<64); datagram_messages[datagram_count++]=1;
    u32 id=decode(fd,m->msg_iov[0].iov_base,m->msg_iov[0].iov_len);
    if ((int)id==unknown_write_id) { errno=write_fault_errno; return i ? (int)i : -1; }
    if ((int)id==partial_id || (int)id==fail_id || flags) {
      errno=i ? 0x5555 : EOPNOTSUPP; return i ? (int)i : -1;
    }
    messages[i].msg_len=m->msg_iov[0].iov_len-((int)id==wrong_length_id);
  }
  return count;
}
#endif
#define sendto fixture_sendto
#define sendmmsg fixture_sendmmsg
'''

helpers = "\n".join(function(name) for name in (
    "product_root_nfqueue_pending_find", "product_root_nfqueue_pending_deactivate",
    "product_root_nfqueue_dns_query_candidate",
    "product_nfnl_type", "product_nfnl_addattr", "product_nfnl_send",
    "product_nfnl_fill_header", "product_nfqueue_fill_verdict",
    "product_nfqueue_send_verdict", "product_root_nfqueue_record_verdict_attempt",
    "product_root_nfqueue_send_counted_verdict",
    "product_root_nfqueue_prepare_completion", "product_root_nfqueue_finish_completion",
    "product_root_nfqueue_complete_from_graph", "product_root_nfqueue_send_verdict_window",
    "product_root_nfqueue_complete_batch_from_graph", "product_root_nfqueue_consume_control"))

suffix = r'''
static vlib_main_t vm={1};
static void packet(u32 i,u16 destination,int response) {
  memset(&buffers[i],0,sizeof(buffers[i]));buffers[i].data[0]=0x45;
  buffers[i].data[2]=0;buffers[i].data[3]=48;buffers[i].data[8]=64;
  buffers[i].data[9]=IPPROTO_UDP;buffers[i].data[20]=0x9c;buffers[i].data[21]=0x40;
  buffers[i].data[22]=destination>>8;buffers[i].data[23]=destination;
  buffers[i].data[24]=0;buffers[i].data[25]=28;buffers[i].data[28]=0x12;
  buffers[i].data[29]=0x34;buffers[i].data[30]=response?0x81:0x01;
  buffers[i].current_length=48;
  product_buffer_platform_metadata_t platform={
    .platform={.direction=PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE,
      .reserved=replacement_active?PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE:0}};
  memcpy(buffers[i].opaque,&platform,sizeof(platform));
}
static void packet6long(u32 i,int active) {
  memset(&buffers[i],0,sizeof(buffers[i]));buffers[i].data[0]=0x60;
  buffers[i].data[4]=1;buffers[i].data[5]=28;buffers[i].data[6]=0;buffers[i].data[7]=64;
  buffers[i].data[40]=17;buffers[i].data[41]=32;
  buffers[i].data[304]=0x9c;buffers[i].data[305]=0x40;
  buffers[i].data[306]=0;buffers[i].data[307]=53;buffers[i].data[308]=0;buffers[i].data[309]=20;
  buffers[i].data[312]=0x12;buffers[i].data[313]=0x34;buffers[i].data[314]=1;
  buffers[i].current_length=324;
  product_buffer_platform_metadata_t platform={
    .platform={.direction=PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE,
      .reserved=active?PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE:0}};
  memcpy(buffers[i].opaque,&platform,sizeof(platform));
}
static void reset(u32 n) {
  memset(&product_root_nfqueue_main,0,sizeof(product_root_nfqueue_main));
  memset(attempts,0,sizeof(attempts)); memset(returns,0,sizeof(returns));
  memset(verdicts,0,sizeof(verdicts)); memset(expected_marks,0,sizeof(expected_marks));
  memset(wire_lengths,0,sizeof(wire_lengths));calls=sent_count=0;
  memset(call_messages,0,sizeof(call_messages));
  memset(datagram_messages,0,sizeof(datagram_messages));
  sendto_calls=sendmmsg_calls=datagram_count=0; write_fault_errno=EFAULT;
  batch_verdict_calls=batch_verdict_last_id=batch_verdict_last_verdict=0; batch_eopnotsupp=0;
  allow_fault_wire_id=fault_wire_ids=0;
  partial_id=fail_id=unknown_write_id=wrong_length_id=-1;
  replacement_active=0;
  admission_observations=0;
  product_root_nfqueue_main.generation=42; product_root_nfqueue_main.lane_count=4;
  for (u32 l=0;l<4;l++) {
    product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[l];
    lane->generation=42; lane->lane_index=l; lane->worker_index=l%2;
    lane->fd=lane->queue_id=176+l; lane->socket_ready=1;
  }
  for (u32 i=0;i<n;i++) {
    packet(i,443,0);
    indices[i]=i;
    completions[i]=(product_packet_completion_frame_t){
      .obligation={.token=100+i,.queue_generation=42,.packet_id=i,
        .origin_lane=0,.origin_worker=0,.kind=PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE},
      .producer_thread=1,.terminal_intent=i%2 ? PRODUCT_PACKET_INTENT_DROP_RUNTIME : PRODUCT_PACKET_INTENT_PASS_ADAPTER,
      .flags=PRODUCT_COMPLETION_POLICY_QUALIFIED|PRODUCT_COMPLETION_POLICY_QUALIFIED_MATCHED};
    product_root_nfqueue_pending_t *p=&product_root_nfqueue_main.lanes[0].pending[i];
    p->completion=completions[i]; p->buffer_index=i; p->receive_slot=i; p->active=1;
    product_root_nfqueue_main.lanes[0].pending_active_slots |= UINT64_C(1)<<i;
    product_root_nfqueue_main.lanes[0].pending_count++;
    product_root_nfqueue_main.pending_count++;
  }
}
static void run(u32 n) {
  u8 returned[FIXTURE_WINDOW + 1]; memset(returned,0xff,sizeof(returned));
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,n,returned);
  for (u32 i=0;i<n;i++) {
    u32 id=indices[i];
    assert(returned[i]==1 && attempts[id]==1 && returns[id]==1);
  }
  for (u32 i=n;i<FIXTURE_WINDOW+1;i++) assert(returned[i]==0xff);
  for (u32 l=0;l<4;l++) {
    assert(!product_root_nfqueue_main.lanes[l].pending_active_slots);
    assert(!product_root_nfqueue_main.lanes[l].pending_active_slots_high);
  }
  assert(product_root_nfqueue_main.pending_count==0);
  assert(product_root_nfqueue_main.verdict_attempts==n);
  assert(product_root_nfqueue_main.internal_settlements==n);
  assert(product_root_nfqueue_main.buffer_returns==n);
}
static void pre_core_verdict_results(void) {
  reset(0);
  product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
  assert(product_root_nfqueue_send_counted_verdict(
    &product_root_nfqueue_main,lane,7,NF_DROP)==PRODUCT_VERDICT_SUCCEEDED);
  assert(product_root_nfqueue_main.verdict_succeeded==1);
  assert(!product_root_nfqueue_main.verdict_failed && attempts[7]==1);

  reset(0); lane=&product_root_nfqueue_main.lanes[0]; wrong_length_id=7;
  assert(product_root_nfqueue_send_counted_verdict(
    &product_root_nfqueue_main,lane,7,NF_DROP)==PRODUCT_VERDICT_OUTCOME_UNKNOWN);
  assert(product_root_nfqueue_main.verdict_failed==1);
  assert(product_root_nfqueue_main.verdict_outcome_unknown==1);
  assert(!product_root_nfqueue_main.verdict_succeeded);

  reset(0); lane=&product_root_nfqueue_main.lanes[0]; fail_id=7;
  assert(product_root_nfqueue_send_counted_verdict(
    &product_root_nfqueue_main,lane,7,NF_DROP)==PRODUCT_VERDICT_FAILED_DEFINITE);
  assert(product_root_nfqueue_main.verdict_failed==1);
  assert(product_root_nfqueue_main.verdict_failed_definite==1);
  assert(!product_root_nfqueue_main.verdict_succeeded);
}
static void successful_windows(void) {
  const u32 lengths[]={0,1,2,7,15,16,17,47,48,49,63,64};
  for (u32 at=0;at<sizeof(lengths)/sizeof(lengths[0]);at++) {
    u32 n=lengths[at]; reset(n); run(n);
    assert(sent_count==n && product_root_nfqueue_main.verdict_succeeded==n);
    assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==1 ? (int)n : (n!=0)));
    assert(sendmmsg_calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==2 ? calls : 0));
    assert(sendto_calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==2 ? 0 : calls));
    assert(datagram_count==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? (n!=0) : n));
    for (u32 i=0;i<datagram_count;i++)
      assert(datagram_messages[i]==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? n : 1));
    if (n) assert(call_messages[0]==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==1 ? 1 : n));
  }
  reset(16); run(16);
  assert(product_root_nfqueue_main.verdict_succeeded==16);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_matched_allow_succeeded==8);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_matched_drop_succeeded==8);
  for (u32 i=0;i<16;i++) assert(verdicts[i]==(i%2 ? NF_DROP : NF_ACCEPT));
  product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
  assert(lane->graph_verdict_windows==1 && lane->graph_verdict_window_messages==16);
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 1
  assert(lane->graph_sendto_calls==16 && !lane->graph_sendmmsg_calls && !lane->graph_packed_calls);
#elif SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 2
  assert(lane->graph_sendmmsg_calls==1 && lane->graph_sendmmsg_requested==16);
  assert(lane->graph_sendmmsg_sent==16 && !lane->graph_sendto_calls && !lane->graph_packed_calls);
#else
  assert(lane->graph_packed_calls==1 && lane->graph_packed_requested==16);
  assert(lane->graph_packed_sent==16 && lane->graph_packed_bytes==512);
  assert(lane->graph_packed_mixed_calls==1 && lane->graph_packed_max_messages==16);
  assert(!lane->graph_sendto_calls && !lane->graph_sendmmsg_calls);
#endif
  reset(8);
  const u32 order[]={6,1,5,0,7,2,4,3};
  product_packet_completion_frame_t original[8]; memcpy(original,completions,sizeof(original));
  for (u32 i=0;i<8;i++) { indices[i]=order[i]; completions[i]=original[order[i]]; }
  run(8);
  for (u32 i=0;i<8;i++) {
    assert(sent_order[i]==order[i]);
    assert(verdicts[i]==(i%2 ? NF_DROP : NF_ACCEPT));
  }
}
static void sendmmsg_boundaries(void) {
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 2
  reset(8); partial_id=2; run(8); assert(calls==2);
  assert(product_root_nfqueue_main.verdict_succeeded==7);
  assert(product_root_nfqueue_main.verdict_outcome_unknown==1);
  assert(product_root_nfqueue_main.verdict_failed_definite==0);
  assert(product_root_nfqueue_main.lanes[0].graph_sendmmsg_requested==13);
  assert(product_root_nfqueue_main.lanes[0].graph_sendmmsg_sent==7);
  assert(product_root_nfqueue_main.lanes[0].graph_sendmmsg_partial_calls==1);
  for (u32 i=0;i<8;i++) assert(sent_order[i]==i);
  reset(4); fail_id=0; run(4); assert(calls==2);
  assert(product_root_nfqueue_main.verdict_succeeded==3);
  assert(product_root_nfqueue_main.verdict_failed_definite==1);
  reset(4); partial_id=3; run(4); assert(calls==1);
  assert(product_root_nfqueue_main.verdict_succeeded==3 && product_root_nfqueue_main.verdict_outcome_unknown==1);
  reset(4); unknown_write_id=0; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==3 && product_root_nfqueue_main.verdict_outcome_unknown==1);
  reset(4); unknown_write_id=0; write_fault_errno=EINTR; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==3 && product_root_nfqueue_main.verdict_outcome_unknown==1);
  reset(4); wrong_length_id=1; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==3 && product_root_nfqueue_main.verdict_outcome_unknown==1);
#endif
}
static void sendto_results(void) {
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE != 2
  reset(4); fail_id=2; run(4);
  u32 failed=SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? 4 : 1;
  assert(product_root_nfqueue_main.verdict_succeeded==4-failed);
  assert(product_root_nfqueue_main.verdict_failed_definite==failed);
  assert(!product_root_nfqueue_main.verdict_outcome_unknown);
  reset(4); unknown_write_id=0; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==4-failed);
  assert(product_root_nfqueue_main.verdict_failed_definite==failed);
  assert(!product_root_nfqueue_main.verdict_outcome_unknown);
  reset(4); unknown_write_id=0; write_fault_errno=EINTR; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==4-failed);
  assert(product_root_nfqueue_main.verdict_failed_definite==failed);
  reset(4); wrong_length_id=1; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==4-failed);
  assert(product_root_nfqueue_main.verdict_outcome_unknown==failed);
  assert(!product_root_nfqueue_main.verdict_failed_definite);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_succeeded==4-failed);
  assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? 1 : 4));
#endif
}
static void partitions_and_settlement(void) {
  reset(4); product_root_nfqueue_main.lanes[0].verdict_fault_next=1; run(4);
  assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==1 ? 4 : 2));
  assert(product_root_nfqueue_main.verdict_succeeded==3 && product_root_nfqueue_main.verdict_failed_definite==1);
  reset(4); product_root_nfqueue_main.fault_mode=PRODUCT_ROOT_NFQUEUE_FAULT_VERDICT_FAILED_DEFINITE; run(4);
  assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? 1 : 4));
  assert(product_root_nfqueue_main.verdict_failed_definite==4 && !product_root_nfqueue_main.verdict_succeeded);
  reset(6);
  for (u32 i=2;i<4;i++) {
    completions[i].obligation.origin_lane=2;
    product_root_nfqueue_main.lanes[2].pending[i]=product_root_nfqueue_main.lanes[0].pending[i];
    product_root_nfqueue_main.lanes[2].pending[i].completion=completions[i];
    product_root_nfqueue_main.lanes[0].pending[i].active=0;
    product_root_nfqueue_main.lanes[0].pending_active_slots &= ~(UINT64_C(1)<<i);
    product_root_nfqueue_main.lanes[2].pending_active_slots |= UINT64_C(1)<<i;
    product_root_nfqueue_main.lanes[0].pending_count--;
    product_root_nfqueue_main.lanes[2].pending_count++;
  }
  run(6); assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==1 ? 6 : 3));
  for (u32 i=0;i<6;i++) assert(sent_order[i]==i);
  assert(product_root_nfqueue_main.lanes[0].graph_verdict_windows==2);
  assert(product_root_nfqueue_main.lanes[2].graph_verdict_windows==1);
  reset(4); product_root_nfqueue_main.lanes[0].draining=1; run(4);
  assert(product_root_nfqueue_main.verdict_succeeded==4);
  reset(4); for (u32 i=1;i<4;i+=2) completions[i].producer_thread=2;
  run(4);
  assert(product_root_nfqueue_main.origin_local_completions==2);
  assert(product_root_nfqueue_main.origin_remote_completions==2);
  reset(4); completions[1].obligation.queue_generation=41;
  completions[2].flags|=PRODUCT_COMPLETION_REPLAY_PROBE;
  completions[3].obligation.kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN;
  u8 returned[4]; product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,4,returned);
  assert(returned[0] && !returned[1] && !returned[2] && !returned[3]);
  assert(attempts[0]==1 && !attempts[1] && !attempts[2] && !attempts[3]);
  assert(product_root_nfqueue_main.stale_completion_drops==2);
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,1,returned);
  assert(!returned[0] && attempts[0]==1 && returns[0]==1);
  assert(product_root_nfqueue_main.lanes[0].duplicate_completion_drops==1);
  reset(4); run(4); int previous_calls=calls;
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,4,returned);
  assert(calls==previous_calls && product_root_nfqueue_main.duplicate_completion_drops==4);
  for (u32 i=0;i<4;i++) assert(!returned[i] && attempts[i]==1 && returns[i]==1);
  reset(4); completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  completions[1].processing_bypass_reason=PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
  run(4); assert(verdicts[1]==NF_ACCEPT);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_succeeded==3);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_matched_allow_succeeded==2);
  assert(product_root_nfqueue_main.lanes[0].policy_qualified_matched_drop_succeeded==1);
  reset(4); replacement_active=1; packet(1,53,0);
  completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  completions[1].processing_bypass_reason=PRODUCT_PACKET_BYPASS_REASSEMBLY_RESOURCE;
  run(4); assert(verdicts[1]==NF_DROP);
  assert(product_root_nfqueue_main.lanes[0].ingress_dns_drop_attempts==1);
  assert(admission_observations==1);
  reset(4); replacement_active=1; packet(1,53,0); replacement_active=0;
  completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  completions[1].processing_bypass_reason=PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
  run(4); assert(verdicts[1]==NF_DROP);
  assert(admission_observations==1);
  reset(4); packet(1,53,0); replacement_active=1;
  completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  completions[1].processing_bypass_reason=PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
  run(4); assert(verdicts[1]==NF_ACCEPT);
  assert(!admission_observations);
  reset(4); packet6long(1,1); completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  run(4); assert(verdicts[1]==NF_DROP);
  assert(admission_observations==1);
  reset(4); replacement_active=1; packet(1,53,1);
  completions[1].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  completions[1].processing_bypass_reason=PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED;
  run(4); assert(verdicts[1]==NF_ACCEPT);
  reset(1); completions[0].terminal_intent=PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,1,returned);
  assert(!returned[0] && !calls && !attempts[0] && !returns[0]);
  assert(product_root_nfqueue_main.pending_count==1 && product_root_nfqueue_main.stale_completion_drops==1);
  reset(1); product_root_nfqueue_main.lanes[0].socket_ready=0;
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,1,returned);
  assert(!returned[0] && !calls && product_root_nfqueue_main.pending_count==1);
  assert(product_root_nfqueue_main.stale_completion_drops==1);
  for (u32 invalid=0;invalid<4;invalid++) {
    reset(1);
    switch (invalid) {
      case 0: completions[0].obligation.origin_worker=1; break;
      case 1: indices[0]=1; break;
      case 2: completions[0].obligation.packet_id=10; break;
      case 3: completions[0].obligation.origin_lane=4; break;
    }
    product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,1,returned);
    assert(!returned[0] && !calls && !sent_count && !returns[0]);
    assert(product_root_nfqueue_main.pending_count==1 && product_root_nfqueue_main.stale_completion_drops==1);
  }
  reset(1); assert(product_root_nfqueue_complete_from_graph(&vm,0,completions));
  assert(calls==1 && returns[0]==1 && attempts[0]==1);
}
/* Exercise formerly hidden upper indexes in all actual senders. The sender
 * dependency decodes every original identity before its individual pool return. */
static void full_window_boundaries(void) {
  const u32 positions[]={15,16,17,47,48,49,63};
  for (u32 at=0;at<sizeof(positions)/sizeof(positions[0]);at++) {
    u32 boundary=positions[at];
    reset(FIXTURE_WINDOW); wrong_length_id=(int)boundary; run(FIXTURE_WINDOW);
    u32 uncertain=SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? FIXTURE_WINDOW : 1;
    assert(product_root_nfqueue_main.verdict_outcome_unknown==uncertain);
    assert(product_root_nfqueue_main.verdict_succeeded==FIXTURE_WINDOW-uncertain);
    assert(!product_root_nfqueue_main.verdict_failed_definite);
    reset(FIXTURE_WINDOW); unknown_write_id=(int)boundary; run(FIXTURE_WINDOW);
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 2
    assert(product_root_nfqueue_main.verdict_outcome_unknown==1);
    assert(product_root_nfqueue_main.verdict_succeeded==FIXTURE_WINDOW-1);
    assert(calls==(boundary==FIXTURE_WINDOW-1 ? 1 : 2));
#else
    u32 failed=SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==3 ? FIXTURE_WINDOW : 1;
    assert(product_root_nfqueue_main.verdict_failed_definite==failed);
    assert(product_root_nfqueue_main.verdict_succeeded==FIXTURE_WINDOW-failed);
#endif
    for (u32 i=0;i<FIXTURE_WINDOW;i++) assert(sent_order[i]==i);
  }
  reset(FIXTURE_WINDOW);
  product_packet_completion_frame_t original[FIXTURE_WINDOW];
  memcpy(original,completions,sizeof(original));
  for (u32 i=0;i<FIXTURE_WINDOW;i++) {
    u32 id=(i*17)%FIXTURE_WINDOW;
    indices[i]=id; completions[i]=original[id];
  }
  run(FIXTURE_WINDOW);
  for (u32 i=0;i<FIXTURE_WINDOW;i++) assert(sent_order[i]==(i*17)%FIXTURE_WINDOW);

  /* Four contiguous lane windows, each containing mixed ALLOW/DROP outcomes. */
  reset(FIXTURE_WINDOW);
  for (u32 i=16;i<FIXTURE_WINDOW;i++) if ((i/16)%2) {
    completions[i].obligation.origin_lane=2;
    product_root_nfqueue_main.lanes[2].pending[i]=product_root_nfqueue_main.lanes[0].pending[i];
    product_root_nfqueue_main.lanes[2].pending[i].completion=completions[i];
    product_root_nfqueue_main.lanes[0].pending[i].active=0;
    product_root_nfqueue_main.lanes[0].pending_active_slots &= ~(UINT64_C(1)<<i);
    product_root_nfqueue_main.lanes[2].pending_active_slots |= UINT64_C(1)<<i;
    product_root_nfqueue_main.lanes[0].pending_count--;
    product_root_nfqueue_main.lanes[2].pending_count++;
  }
  run(FIXTURE_WINDOW);
  assert(calls==(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE==1 ? FIXTURE_WINDOW : 4));
  assert(product_root_nfqueue_main.lanes[0].graph_verdict_windows==2);
  assert(product_root_nfqueue_main.lanes[2].graph_verdict_windows==2);
  for (u32 i=0;i<FIXTURE_WINDOW;i++) assert(sent_order[i]==i);

  /* Non-prefix invalid identities do not settle or return their original pool
   * loans. Restoring those same identities permits exactly their first attempt. */
  reset(FIXTURE_WINDOW);
  const u32 rejected[]={1,17,48,63};
  for (u32 i=0;i<sizeof(rejected)/sizeof(rejected[0]);i++)
    completions[rejected[i]].obligation.queue_generation=41;
  u8 returned[FIXTURE_WINDOW+1]; memset(returned,0xff,sizeof(returned));
  product_root_nfqueue_complete_batch_from_graph(&vm,indices,completions,FIXTURE_WINDOW,returned);
  assert(returned[FIXTURE_WINDOW]==0xff);
  assert(product_root_nfqueue_main.pending_count==4);
  for (u32 i=0;i<FIXTURE_WINDOW;i++) {
    int invalid=i==1 || i==17 || i==48 || i==63;
    assert(returned[i]==!invalid && attempts[i]==!invalid && returns[i]==!invalid);
  }
  for (u32 i=0;i<sizeof(rejected)/sizeof(rejected[0]);i++) {
    u32 at=rejected[i]; completions[at].obligation.queue_generation=42;
    product_root_nfqueue_complete_batch_from_graph(&vm,indices+at,completions+at,1,returned);
    assert(returned[0] && attempts[at]==1 && returns[at]==1);
  }
  assert(product_root_nfqueue_main.pending_count==0);
  assert(product_root_nfqueue_main.internal_settlements==FIXTURE_WINDOW);
  assert(product_root_nfqueue_main.buffer_returns==FIXTURE_WINDOW);
  assert(!product_root_nfqueue_main.lanes[0].pending_active_slots);
}
static u32 control_reply(u8 *bytes,int error,u32 sequence,u32 extra) {
  u32 length=NLMSG_LENGTH(sizeof(struct nlmsgerr))+extra;
  memset(bytes,0,length);
  struct nlmsghdr *nlh=(struct nlmsghdr*)bytes;
  nlh->nlmsg_len=length; nlh->nlmsg_type=NLMSG_ERROR; nlh->nlmsg_seq=sequence;
  struct nlmsgerr *reply=NLMSG_DATA(nlh);
  reply->error=error; reply->msg.nlmsg_len=32;
  reply->msg.nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_VERDICT;
  reply->msg.nlmsg_seq=sequence;
  return length;
}
static void control_envelopes(void) {
  reset(1);
  product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
  union { u8 bytes[128]; struct nlmsghdr alignment; } buffer;
  u32 one=control_reply(buffer.bytes,0,10,0);
  assert(product_root_nfqueue_consume_control(lane,buffer.bytes,one)==1);
  assert(lane->control_replies==1 && !lane->control_errors && !lane->control_malformed);
  one=control_reply(buffer.bytes,-ENOENT,21,0);
  u32 two=control_reply(buffer.bytes+one,-EPERM,22,0);
  assert(product_root_nfqueue_consume_control(lane,buffer.bytes,one+two)==1);
  assert(lane->control_replies==3 && lane->control_errors==2);
  assert(lane->control_first_error==ENOENT && lane->control_first_sequence==21);
  assert(lane->control_last_error==EPERM && lane->control_last_sequence==22);
  one=control_reply(buffer.bytes,0,23,1); /* Last message need not include trailing alignment. */
  assert(product_root_nfqueue_consume_control(lane,buffer.bytes,one)==1);
  assert(lane->control_replies==4 && lane->control_errors==2);
  assert(lane->control_first_sequence==21 && lane->control_last_sequence==22);

  one=control_reply(buffer.bytes,-EINVAL,30,0);
  ((struct nlmsghdr*)buffer.bytes)->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_PACKET;
  assert(!product_root_nfqueue_consume_control(lane,buffer.bytes,one));
  assert(!product_root_nfqueue_consume_control(lane,buffer.bytes,15));
  assert(!lane->control_malformed && lane->control_replies==4 && lane->control_errors==2);
  for (u32 invalid=0;invalid<7;invalid++) {
    one=control_reply(buffer.bytes,-EINVAL,31,0);
    struct nlmsghdr *nlh=(struct nlmsghdr*)buffer.bytes;
    struct nlmsgerr *reply=NLMSG_DATA(nlh);
    switch (invalid) {
      case 0: nlh->nlmsg_len=one+4; break;
      case 1: nlh->nlmsg_len=NLMSG_HDRLEN; break;
      case 2: reply->error=EINVAL; break;
      case 3: reply->error=INT32_MIN; break;
      case 4: reply->msg.nlmsg_len=NLMSG_HDRLEN-1; break;
      case 5:
        two=control_reply(buffer.bytes+one,-ENOENT,32,0);
        ((struct nlmsghdr*)(buffer.bytes+one))->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_PACKET;
        one+=two; break;
      case 6: buffer.bytes[one++]=0; break;
    }
    assert(!product_root_nfqueue_consume_control(lane,buffer.bytes,one));
    assert(lane->control_malformed==invalid+1);
    assert(lane->control_replies==4 && lane->control_errors==2); /* No partial-envelope counting. */
    assert(lane->control_first_sequence==21 && lane->control_last_sequence==22);
  }
  assert(!calls && !sent_count && !attempts[0] && !returns[0]);
  assert(product_root_nfqueue_main.pending_count==1 && lane->pending[0].active);
  assert(!product_root_nfqueue_main.internal_settlements && !product_root_nfqueue_main.verdict_attempts);
}
static void diagnostic_guard_expiry(void) {
  reset(0);
  product_root_nfqueue_lane_t *lane=&product_root_nfqueue_main.lanes[0];
  lane->verdict_id_fault_next=1;
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,4095,0);
  assert(lane->verdict_id_fault_next && !lane->verdict_id_probe_expired);
  assert(lane->last_verdict_packet_id==4095 && lane->verdict_packet_id_known);

  reset(0); lane->verdict_id_fault_next=1;
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,4096,0);
  assert(lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
  assert(lane->last_verdict_packet_id==4096 && lane->verdict_attempts==1);
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,0,0);
  assert(lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
  assert(lane->last_verdict_packet_id==0 && lane->verdict_attempts==2);
  assert(product_root_nfqueue_main.verdict_attempts==2);

  reset(0); lane->verdict_id_fault_next=1;
  lane->verdict_attempts=product_root_nfqueue_main.verdict_attempts=4094;
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,10,0);
  assert(lane->verdict_attempts==4095 && !lane->verdict_id_probe_expired && lane->verdict_id_fault_next);
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,11,0);
  assert(lane->verdict_attempts==4096 && lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
  assert(product_root_nfqueue_main.verdict_attempts==4096);

  reset(0); lane->verdict_id_fault_next=1;
  product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,4096,1);
  assert(lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
  assert(lane->verdict_attempts==1 && product_root_nfqueue_main.verdict_attempts==0);

  for (u32 loss=0;loss<3;loss++) {
    reset(0); lane->verdict_id_fault_next=1;
    if (loss==0) lane->identity_losses=1;
    else if (loss==1) lane->reserve_losses=1;
    else lane->receive_overruns=1;
    product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,7,0);
    assert(lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
    lane->identity_losses=lane->reserve_losses=lane->receive_overruns=0;
    product_root_nfqueue_record_verdict_attempt(&product_root_nfqueue_main,lane,8,0);
    assert(lane->verdict_id_probe_expired && !lane->verdict_id_fault_next);
    assert(lane->verdict_attempts==2 && product_root_nfqueue_main.verdict_attempts==2);
    assert(!calls && !sent_count && !product_root_nfqueue_main.pending_count);
    assert(!product_root_nfqueue_main.internal_settlements && !product_root_nfqueue_main.buffer_returns);
  }
}
static void tcp_redirect(u32 i,unsigned family,u32 original) {
  memset(&buffers[i],0,sizeof(buffers[i]));u32 at=family==4?20:48;
  buffers[i].data[0]=family==4?0x45:0x60;
  if(family==4) {buffers[i].data[3]=40;buffers[i].data[9]=6;}
  else {buffers[i].data[5]=28;buffers[i].data[6]=60;buffers[i].data[40]=6;}
  buffers[i].data[at]=0x9c;buffers[i].data[at+1]=0x40;
  buffers[i].data[at+3]=53;buffers[i].data[at+13]=2;buffers[i].current_length=at+20;
  product_root_dns_capture_mark(&buffers[i],original);
  product_buffer_platform_metadata_t platform={.platform={
    .direction=PRODUCT_PACKET_DIRECTION_OUTPUT,.provenance=PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE,
    .reserved=PRODUCT_PLATFORM_ADMISSION_DNS_REPLACEMENT_ACTIVE|PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID|
      (1U<<PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_SHIFT)}};
  memcpy(buffers[i].opaque,&platform,sizeof(platform));
  completions[i].terminal_intent=PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  completions[i].root_dns_redirect_owner=1;
}
static void transparent_tcp_marks(void) {
  reset(8);
  const u32 original[]={0,0x1007b,0x8001007b,0x1007b|(1U<<PRODUCT_ROOT_DNS_TCP_MARK_SHIFT)};
  for(u32 i=0;i<8;i+=2) {
    tcp_redirect(i,i&2?6:4,original[i/2]);
    expected_marks[i]=original[i/2]|(1U<<PRODUCT_ROOT_DNS_TCP_MARK_SHIFT);
  }
  run(8);
  for(u32 i=0;i<8;++i)assert(wire_lengths[i]==(i%2?32U:40U));
  /* POLICY_QUALIFIED is statistics, not redirect authority. A canonical
   * origin/owner/mark-qualified frame with flags0 remains a marked ACCEPT. */
  reset(1);tcp_redirect(0,4,0x8001007b);completions[0].flags=0;
  expected_marks[0]=0x8001007b|(1U<<PRODUCT_ROOT_DNS_TCP_MARK_SHIFT);run(1);
  assert(verdicts[0]==NF_ACCEPT && wire_lengths[0]==40);
  assert(!product_root_nfqueue_main.lanes[0].policy_qualified_matched_allow_succeeded);
  for(unsigned bad=0;bad<8;++bad) {
    reset(1);tcp_redirect(0,4,0x1007b);
    product_buffer_platform_metadata_t platform;memcpy(&platform,buffers[0].opaque,sizeof(platform));
    if(bad==0)product_root_dns_capture_mark(&buffers[0],0x1007b|(2U<<PRODUCT_ROOT_DNS_TCP_MARK_SHIFT));
    if(bad==1)platform.platform.direction=PRODUCT_PACKET_DIRECTION_INPUT;
    if(bad==2)platform.platform.provenance=PRODUCT_PACKET_PROVENANCE_VPN_TUN;
    if(bad==3)platform.platform.reserved&=~PRODUCT_PLATFORM_ADMISSION_DNS_TCP_MARK_VALID;
    if(bad==4)completions[0].producer_thread=2;
    if(bad==5)completions[0].root_dns_redirect_owner=2;
    if(bad==6)buffers[0].data[23]=54;
    if(bad==7) {
      platform.platform.reserved=(platform.platform.reserved&~PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_MASK)|
        (3U<<PRODUCT_PLATFORM_ADMISSION_DNS_TCP_OWNER_SHIFT);
      completions[0].root_dns_redirect_owner=3;
    }
    memcpy(buffers[0].opaque,&platform,sizeof(platform));run(1);
    assert(verdicts[0]==NF_DROP && wire_lengths[0]==32 && !expected_marks[0]);
  }
}

static void verdict_batch_fast_path(void) {
#if SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE == 3
  /* 1. Contiguous homogeneous window matching pending_count & last_packet_id -> single 32B VERDICT_BATCH. */
  reset(8);
  product_root_nfqueue_lane_t *lane = &product_root_nfqueue_main.lanes[0];
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  run(8);
  assert(batch_verdict_calls == 1 && batch_verdict_last_id == 7 && batch_verdict_last_verdict == NF_ACCEPT);
  assert(lane->graph_verdict_batch_calls == 1 && lane->graph_verdict_batch_messages == 8);
  assert(lane->graph_packed_calls == 0 && !lane->pending_count);
  /* 2. Mixed ACCEPT/DROP -> falls back to per-ID packed NFQNL_MSG_VERDICT. */
  reset(8);
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  run(8);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1);
  /* 3. Pending count > window count (other packets still in-flight) -> falls back to per-ID. */
  reset(8);
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  lane->pending_count = 9;
  run(8);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1);
  /* 4. Non-contiguous / out-of-order IDs -> falls back to per-ID. */
  reset(8);
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  {
    product_packet_completion_frame_t tmp = completions[6];
    completions[6] = completions[7]; completions[7] = tmp;
    u32 idx_tmp = indices[6]; indices[6] = indices[7]; indices[7] = idx_tmp;
  }
  run(8);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1);
  /* 5. Prior recv_enobufs -> falls back to per-ID. */
  reset(8);
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  lane->recv_enobufs = 1;
  run(8);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1);
  /* 6. Kernel EOPNOTSUPP -> disables verdict_batch_enabled and immediately falls back to packed per-ID. */
  reset(8);
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  batch_eopnotsupp = 1;
  run(8);
  assert(batch_verdict_calls == 1 && !lane->verdict_batch_enabled);
  assert(lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1 && lane->graph_packed_sent == 8);
  /* 7. Prior lane->verdict_failed > 0 -> MUST NOT use VERDICT_BATCH (prevents sweeping a failed NF_DROP). */
  reset(8);
  for (u32 i = 0; i < 8; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 7;
  lane->verdict_failed = 1;
  run(8);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1 && lane->graph_packed_sent == 8);
  /* 8a. Same-lane send_flags split triggered via verdict_fault_next (item 0 fails with MSG_OOB). */
  reset(4);
  for (u32 i = 0; i < 4; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 3;
  lane->verdict_fault_next = 1;
  run(4);
  assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->verdict_failed == 1 && lane->graph_packed_calls >= 1);
  /* 8b. Direct suppress_batch gate: verdict_failed==0, pending_count==0, contiguous [0,1] ending at last_packet_id=1,
   *     yet work[0].suppress_batch=1 MUST disable VERDICT_BATCH so an already-deactivated split item is never swept. */
  reset(2);
  {
    product_root_verdict_work_t sw[2];
    memset(sw, 0, sizeof(sw));
    lane->verdict_batch_enabled = 1;
    lane->verdict_failed = 0;
    lane->verdict_id_faulted = 0;
    lane->pending_count = 0;
    lane->pending_active_slots = 0;
    lane->last_packet_id = 1;
    for (u32 i = 0; i < 2; ++i) {
      lane->pending[i].active = 0;
      sw[i].vm = &vm;
      sw[i].lane = lane;
      sw[i].pending = &lane->pending[i];
      sw[i].buffer_index = i;
      sw[i].verdict = NF_ACCEPT;
      sw[i].send_flags = 0;
      sw[i].origin_local = 1;
      sw[i].batch_nm = 1;
    }
    sw[0].suppress_batch = 1;
    product_root_nfqueue_send_verdict_window(sw, 2);
    assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1 && lane->graph_packed_sent == 2);
  }
  /* 9. Sticky verdict_id_faulted latch: faulted ID on batch 1 permanently disables VERDICT_BATCH on clean batch 2. */
  reset(3);
  for (u32 i = 0; i < 3; ++i) {
    completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
  }
  lane->verdict_batch_enabled = 1;
  lane->last_packet_id = 2;
  lane->verdict_id_fault_next = 1;
  allow_fault_wire_id = 1;
  {
    u8 ret9[4]; memset(ret9, 0xff, sizeof(ret9));
    product_root_nfqueue_complete_batch_from_graph(&vm, indices, completions, 3, ret9);
    for (u32 i = 0; i < 3; ++i) assert(ret9[i] == 1 && returns[i] == 1);
  }
  assert(fault_wire_ids == 1 && lane->verdict_id_faulted == 1 && batch_verdict_calls == 0);
  /* Clean batch 2 with verdict_failed==0, verdict_id_fault_next==0, pending_count==0 MUST still avoid VERDICT_BATCH. */
  {
    u8 sticky = lane->verdict_id_faulted;
    reset(4);
    lane->verdict_id_faulted = sticky;
    for (u32 i = 0; i < 4; ++i) {
      completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
      lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
    }
    lane->verdict_batch_enabled = 1;
    lane->last_packet_id = 3;
    run(4);
    assert(batch_verdict_calls == 0 && lane->graph_verdict_batch_calls == 0 && lane->graph_packed_calls == 1 && lane->graph_packed_sent == 4);
  }
  /* 10. Cut 7a ct_fastpath_promote bit 7: preserves netd/orphan bits, ORs 0x10000000, skips capacity_bypass & already-marked. */
  {
    reset(3);
    for (u32 i = 0; i < 3; ++i) {
      completions[i].terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
      lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_PASS_ADAPTER;
      product_root_buffer_platform_metadata_t pm = {0};
      pm.platform.provenance = PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
      pm.platform.direction = (i == 1) ? PRODUCT_PACKET_DIRECTION_INPUT : PRODUCT_PACKET_DIRECTION_OUTPUT;
      memcpy(buffers[i].opaque, &pm, sizeof(pm));
    }
    /* Packet 0: netd mark 0x00010327 + orphan bit 0x08000000 -> promotes with 0x18010327 */
    buffers[0].flow_id = 0x08010327U;
    completions[0].root_dns_redirect_owner = PRODUCT_ROOT_COMPLETION_FASTPATH_PROMOTE;
    expected_marks[0] = 0x18010327U;
    /* Packet 1: INPUT already has 0x10000000 -> no redundant NFQA_MARK */
    buffers[1].flow_id = 0x10000001U;
    completions[1].root_dns_redirect_owner = PRODUCT_ROOT_COMPLETION_FASTPATH_PROMOTE;
    /* Packet 2: capacity_bypass MUST NOT promote */
    buffers[2].flow_id = 0x00010002U;
    completions[2].terminal_intent = PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
    completions[2].processing_bypass_reason = PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
    completions[2].root_dns_redirect_owner = PRODUCT_ROOT_COMPLETION_FASTPATH_PROMOTE;
    lane->verdict_batch_enabled = 1;
    lane->last_packet_id = 2;
    run(3);
    assert(lane->ct_fastpath_promotions == 1);
    assert(wire_lengths[0] == 40U && wire_lengths[1] == 32U && wire_lengths[2] == 32U);
    assert(batch_verdict_calls == 0); /* Packet 0 had set_mark=1 so packed per-ID used cleanly */
  }
  /* 11. C-P1-01: >128B TCP packet emits REJECT via product_packet_view (no silent
   * degradation to DROP), while PRODUCT_COMPLETION_FRAGMENT_MEMBER suppresses REJECT. */
  {
    reset(2);
    /* Build valid 256-byte IPv4 TCP packet (>128B) in both buffers[0] and buffers[1]. */
    for (u32 i = 0; i < 2; ++i) {
      memset(buffers[i].data, 0, 256);
      buffers[i].current_data = 0;
      buffers[i].current_length = 256;
      buffers[i].data[0] = 0x45;
      buffers[i].data[2] = 0x01; buffers[i].data[3] = 0x00; /* total length = 256 */
      buffers[i].data[8] = 64; buffers[i].data[9] = 6; /* TCP */
      buffers[i].data[12] = 10; buffers[i].data[15] = 1;
      buffers[i].data[16] = 93; buffers[i].data[19] = 184;
      buffers[i].data[20] = 0xc0; buffers[i].data[21] = 0x01; /* sport */
      buffers[i].data[22] = 0x01; buffers[i].data[23] = 0xbb; /* dport 443 */
      buffers[i].data[32] = 0x50; /* data offset 20B */
      buffers[i].data[33] = 0x18; /* PSH+ACK */
      completions[i].terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
      completions[i].runtime_drop_reason = PRODUCT_PACKET_DROP_POLICY_L4_REJECT;
      lane->pending[i].completion.terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
      lane->pending[i].completion.runtime_drop_reason = PRODUCT_PACKET_DROP_POLICY_L4_REJECT;
      product_root_buffer_platform_metadata_t pm = {0};
      pm.platform.provenance = PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE;
      pm.platform.direction = PRODUCT_PACKET_DIRECTION_OUTPUT;
      memcpy(buffers[i].opaque, &pm, sizeof(pm));
    }
    /* Buffer 0: normal >128B TCP packet -> REJECT via NF_REPEAT + reject mark bit */
    expected_marks[0] = PRODUCT_ROOT_REJECT_MARK_BIT;
    /* Buffer 1: fragment member -> REJECT MUST be suppressed (stays NF_DROP) */
    completions[1].flags = PRODUCT_COMPLETION_FRAGMENT_MEMBER;
    lane->pending[1].completion.flags = PRODUCT_COMPLETION_FRAGMENT_MEMBER;
    u32 idx[2] = { 0, 1 };
    u8 ret[2] = { 0, 0 };
    product_root_nfqueue_complete_batch_from_graph(&vm, idx, completions, 2, ret);
    assert(ret[0] == 1 && ret[1] == 1);
    assert(verdicts[0] == NF_REPEAT && verdicts[1] == NF_DROP);
    assert(lane->reject_repeat_verdicts == 1U);
    product_packet_view_t v0 = product_packet_view(&buffers[0], NULL);
    assert(v0.length == 256U && product_reject_should_emit_for_root(v0.data, v0.length) == 1);
  }
#endif
}

int main(void) {
  transparent_tcp_marks();
  pre_core_verdict_results();
  successful_windows(); sendmmsg_boundaries(); sendto_results(); partitions_and_settlement();
  full_window_boundaries();
  control_envelopes();
  diagnostic_guard_expiry();
  verdict_batch_fast_path();
  printf("NFQUEUE independent verdict window mode=%u: PASS\n",SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE);
}
'''


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]),
                  prefix + mark_fixture() + mode_config + types + outcomes + dependencies + helpers + suffix,
                  sources={"adapter_source": source})
