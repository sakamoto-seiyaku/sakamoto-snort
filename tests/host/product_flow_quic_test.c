/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#undef NDEBUG /* Assertions drive the producer even in a Release benchmark. */
#include "product_flow_entry.h"
#include "product_hello.h"
#include "product_protocol_catalog.h"
#include "product_l4_policy.h"
#include "product_domain_consumer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
#include "fixtures/quic-v1-rfc9001.h"

/* Inspect private derivation and PN state before terminal SNI cleanup.
 * Keep the public producer and benchmark linked to the library as usual. */
#define product_quic_init local_quic_init
#define product_flow_quic_observe local_quic_observe
#include "../../src/product/adapters/crypto/product_flow_quic.c"
#undef product_flow_quic_observe
#undef product_quic_init

/* Private parser probes also need an owner for on-demand CRYPTO storage. */
static product_flow_entry_t *udp_entry(product_flow_runtime_t **pool)
{
  assert(!product_flow_runtime_create(pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .source_port=42000,.destination_port=443,.l4_header_length=8,
    .transport_length=1208,.packet_length=1228};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  assert(!product_flow_entry_observe(*pool,&owner,&input,0,&o));
  product_flow_entry_t *entry=NULL;
  assert(!product_flow_runtime_active_entry(*pool,o.slot,7,o.entry->incarnation,&entry));
  assert(!entry->cold);
  return entry;
}

static void rfc_keys_and_packet_number(void)
{
  /* RFC 9001 Appendix A.1, client keys for the DCID in Appendix A.2. */
  static const uint8_t key[16]={0x1f,0x36,0x96,0x13,0xdd,0x76,0xd5,0x46,
    0x77,0x30,0xef,0xcb,0xe3,0xb1,0xa2,0x2d};
  static const uint8_t iv[12]={0xfa,0x04,0x4b,0x2f,0x42,0xa3,0xfd,0x3b,
    0x46,0xfb,0x25,0x5c};
  static const uint8_t hp[16]={0x9f,0x50,0x44,0x9e,0x04,0xa0,0xe8,0x10,
    0x28,0x3a,0x1e,0x99,0x33,0xad,0xed,0xd2};
  initial_keys_t keys;
  assert(!initial_keys(rfc_initial+6,rfc_initial[5],&keys));
  assert(!memcmp(keys.key,key,sizeof key));
  assert(!memcmp(keys.iv,iv,sizeof iv));
  assert(!memcmp(keys.hp,hp,sizeof hp));

  product_flow_runtime_t *pool=NULL;
  product_flow_entry_t *entry=udp_entry(&pool);
  unsigned consumed=0;
  uint8_t bad[sizeof rfc_initial];
  memcpy(bad,rfc_initial,sizeof bad);
  bad[sizeof bad-1]^=1;
  assert(initial(bad,sizeof bad,entry,&consumed)==PRODUCT_SNI_QUIC_AUTH);
  assert(!entry->cold && !product_flow_sni(entry)->bytes && !product_flow_sni(entry)->result);
  assert(initial(rfc_initial,sizeof rfc_initial-1,entry,&consumed)==PRODUCT_SNI_MALFORMED);
  assert(!entry->cold && !product_flow_sni(entry)->work);
  assert(initial(rfc_initial,sizeof rfc_initial,entry,&consumed)==PRODUCT_SNI_COMPLETE);
  assert(consumed==sizeof rfc_initial && entry->cold->quic_crypto.anchored);
  assert(entry->cold->quic_crypto.largest_pn==2);

  /* Just inside the half-window the duplicate authenticates as PN 2.
   * At the boundary it maps to 2^32+2, so the RFC tag must fail. */
  const uint64_t half_window=UINT64_C(1)<<31;
  entry->cold->quic_crypto.largest_pn=half_window;
  assert(initial(rfc_initial,sizeof rfc_initial,entry,&consumed)==PRODUCT_SNI_RUNNING);
  assert(entry->cold->quic_crypto.largest_pn==half_window);
  entry->cold->quic_crypto.largest_pn=half_window+1;
  assert(initial(rfc_initial,sizeof rfc_initial,entry,&consumed)==PRODUCT_SNI_QUIC_AUTH);
  assert(entry->cold->quic_crypto.largest_pn==half_window+1);
  product_flow_runtime_destroy(pool);
}

static void rfc_work_budget(void)
{
  /* A.2 carries a 241-byte ClientHello, charged once for reassembly
   * and once for parsing. One byte less must stop before publication. */
  const unsigned hello=241,work=sizeof rfc_initial+2*hello;
  for(unsigned shortfall=0;shortfall<=1;++shortfall) {
    product_flow_runtime_t *pool=NULL;
    product_flow_entry_t *entry=udp_entry(&pool);
    product_flow_recog_acquire(entry)->sni.work=QUIC_WORK_LIMIT-work+shortfall;
    product_flow_quic_observe(entry,rfc_initial,sizeof rfc_initial);
    assert(!entry->cold);
    assert(product_flow_sni(entry)->bytes==hello && !product_flow_sni_retained_bytes(entry));
    assert(product_flow_sni(entry)->work==(shortfall?QUIC_WORK_LIMIT-hello+1:QUIC_WORK_LIMIT));
    assert(product_flow_sni(entry)->stop==(shortfall?PRODUCT_SNI_BYTE_BUDGET:PRODUCT_SNI_COMPLETE));
    assert(product_flow_sni(entry)->result==(shortfall?PRODUCT_SNI_UNAVAILABLE:PRODUCT_SNI_NAME));
    product_flow_runtime_destroy(pool);
  }
}

/* Literal complete winners for unavailable/name/absence. The first query
 * warms an ALLOW before the public producer updates facts on the same Flow. */
static void cache_transition(const product_flow_entry_t *entry,unsigned result)
{
  product_l4_policy_rule_t rules[3];
  for(unsigned i=0;i<3;++i) rules[i]=(product_l4_policy_rule_t){
    .rule_id=11+i,.reason_id=101+i,.priority=1+i,.order=2+i,.uid=17,
    .action=i==2?1:2,.mode=i==0?1:0,.network_context_id=UINT32_MAX,
    .ifindex=UINT32_MAX,.source_port_last=65535,.destination_port_last=65535};
  rules[0].expression_length=2;rules[0].expression[0]=16;rules[0].expression[1]=1;
  rules[1].expression_length=3;memcpy(rules[1].expression,(uint8_t[]){16,1,3},3);
  for(unsigned plan=0;plan<3;++plan) {
    product_l4_policy_compile_budget_t budget=product_l4_policy_default_budget();
    if(plan) budget.direct_entries=0;
    if(plan==2) budget.factor_rules=0;
    product_l4_policy_view_t view;
    assert(!product_l4_policy_compile_with_budget(&view,rules,3,&budget));
    product_policy_cache_t cache={0};
    product_policy_cache_identity_t identity={7,1,33,entry->incarnation};
    product_l4_policy_packet_t packet={.uid=17,.uid_known=1,.family=4,.protocol=17};
    product_l4_policy_match_result_t actual;
    for(unsigned i=0;i<2;++i) {
      assert(!product_l4_policy_match_cached(&cache,&view,&packet,&identity,0,&actual));
      assert(actual.rule_id==13 && actual.reason_id==103 && actual.actual_action==1);
    }
    assert(cache.hits==1 && cache.misses==1);
    packet.sni_result=product_flow_sni(entry)->result;packet.protocol_set=product_flow_lpi(entry)->protocols;
    packet.protocol_set_known=product_flow_lpi(entry)->available;
    unsigned winner=result==PRODUCT_SNI_ABSENT?0:result==PRODUCT_SNI_NAME?1:2;
    for(unsigned i=0;i<2;++i) {
      assert(!product_l4_policy_match_cached(&cache,&view,&packet,&identity,0,&actual));
      assert(actual.rule_id==11+winner && actual.reason_id==101+winner);
      assert(actual.priority==1+winner && actual.order==2+winner);
      assert(actual.winner_rank==1+winner && actual.mode==rules[winner].mode);
      assert(actual.action==rules[winner].action);
      assert(actual.actual_action==(winner==1?2:1));
    }
    if(result) assert(cache.misses==2 && cache.hits==2);
  }
}
static void unfinished_budget(void)
{
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .source_port=42000,.destination_port=443,.l4_header_length=8,
    .transport_length=9,.packet_length=29};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=100};
  product_flow_entry_observation_t o;
  for(unsigned i=0;i<20;++i) {
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,
                                       (const uint8_t *)"x",1));
    ++input.timestamp;
  }
  assert(product_flow_sni(o.entry)->stop==PRODUCT_SNI_PACKET_BUDGET && !product_flow_sni(o.entry)->result);
  assert(product_flow_sni(o.entry)->attempts==20 && product_flow_sni(o.entry)->bytes==0);
  assert(!product_flow_runtime_flush(pool));
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,
                                     (const uint8_t *)"x",1));
  assert(!product_flow_runtime_set_deadline(pool,o.slot,7,o.entry->incarnation,
    60000000,PRODUCT_CT_TIMEOUT_OTHER_FIRST));
  uint32_t closed=99;
  assert(!product_flow_runtime_run_due(pool,input.timestamp+PRODUCT_SNI_TIMEOUT_US,1,&closed));
  assert(!closed && o.entry->linked && product_flow_sni(o.entry)->stop==PRODUCT_SNI_TIMEOUT);
  assert(!product_flow_sni(o.entry)->result && o.entry->deadline_us==60000000);
  product_flow_runtime_destroy(pool);
}
static void benchmark(void)
{
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .source_port=42000,.destination_port=443,.l4_header_length=8,
    .transport_length=1208,.packet_length=1228};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  const unsigned iterations=10000;
  struct timespec start,end;
  assert(!clock_gettime(CLOCK_MONOTONIC,&start));
  for(unsigned i=0;i<iterations;++i) {
    product_flow_entry_observation_t o;
    assert(!product_flow_runtime_flush(pool));
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,rfc_initial,sizeof rfc_initial));
    assert(product_flow_sni(o.entry)->result==PRODUCT_SNI_NAME && !strcmp(product_flow_sni(o.entry)->name,"example.com"));
    ++input.timestamp;
  }
  assert(!clock_gettime(CLOCK_MONOTONIC,&end));
  uint64_t elapsed=(uint64_t)(end.tv_sec-start.tv_sec)*UINT64_C(1000000000)+end.tv_nsec-start.tv_nsec;
  printf("{\"iterations\":%u,\"elapsed_ns\":%llu,\"ns_per_flow_cycle\":%.3f,\"flow_entry_bytes\":%zu,\"sni_state_bytes\":%zu,\"tcp_cache_bytes\":%zu}\n",
    iterations,(unsigned long long)elapsed,(double)elapsed/iterations,
    sizeof(product_flow_entry_t),sizeof(product_sni_state_t),sizeof(product_tcp_byte_cache_t));
  product_flow_runtime_destroy(pool);
}

/* A sequence file carries independent per-packet expectations. The producer
 * sees borrowed scratch reused immediately after each call, like real buffers. */
static void sequence(const char *path)
{
  FILE *file=fopen(path,"rb");assert(file);
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .source_port=42000,.destination_port=443,.l4_header_length=8};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  unsigned size,result,stop,retained,side,advance,step=0;
  uint8_t packet[5000];
  while(fscanf(file,"%u %u %u %u %u %u\n",&size,&result,&stop,&retained,&side,&advance)==6) {
    assert(size<=sizeof packet && fread(packet,1,size,file)==size);
    input.timestamp+=advance;
    if(!size) {
      uint32_t closed=99;
      assert(!product_flow_runtime_run_due(pool,input.timestamp,1,&closed));
      assert(!closed && o.entry->linked);
    } else {
    f.source_address[0]=side?11:10;f.destination_address[0]=side?10:11;
    f.source_port=side?443:42000;f.destination_port=side?42000:443;
    assert(!product_owner_assign(&layout,&f,&owner));
    f.transport_length=(uint16_t)(size+8);f.packet_length=size+28;
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,packet,size));
    }
    if(!step) assert(!product_flow_runtime_set_deadline(pool,o.slot,7,o.entry->incarnation,
      60000000,PRODUCT_CT_TIMEOUT_OTHER_FIRST));
    memset(packet,0xa5,sizeof packet);
    if(product_flow_sni(o.entry)->result!=result || product_flow_sni(o.entry)->stop!=stop)
      fprintf(stderr,"%s step %u: got %u/%u wanted %u/%u\n",path,step,
        product_flow_sni(o.entry)->result,product_flow_sni(o.entry)->stop,result,stop);
    assert(product_flow_sni(o.entry)->result==result && product_flow_sni(o.entry)->stop==stop);
    assert(product_flow_sni_retained_bytes(o.entry)==retained);
    assert(!strcmp(product_flow_sni(o.entry)->name,result==1?"example.test":""));
    cache_transition(o.entry,result);
    domain_consumer(o.entry,result,result==1?"example.test":"",17);
    /* Policy revisions retain both partial ranges and already published facts. */
    ++input.policy.revision;
    ++step;++input.timestamp;
  }
  assert(step && feof(file));fclose(file);
  product_flow_runtime_destroy(pool);
}

typedef struct { unsigned calls; } ended_t;
static void ended(void *context,const product_flow_entry_t *entry,uint32_t slot,
                  product_flow_end_reason_t reason)
{
  (void)slot;assert(reason==PRODUCT_FLOW_END_CLOSED);
  assert(!entry->linked && product_flow_sni(entry)->stop);
  assert(!product_flow_sni_retained_bytes(entry));
  assert(!entry->cold);
  ++((ended_t *)context)->calls;
}
static uint64_t now_ns(void)
{
  struct timespec value;assert(!clock_gettime(CLOCK_MONOTONIC,&value));
  return (uint64_t)value.tv_sec*UINT64_C(1000000000)+value.tv_nsec;
}
static void load(const char *path,unsigned capacity,unsigned cycles)
{
  assert(capacity && capacity<=1024 && cycles);
  FILE *file=fopen(path,"rb");assert(file);
  struct load_step { unsigned size,result,stop,retained,side,advance;uint8_t packet[4096]; } steps[32];
  unsigned count=0;
  while(count<32) {
    struct load_step *v=&steps[count];
    if(fscanf(file,"%u %u %u %u %u %u\n",&v->size,&v->result,&v->stop,
      &v->retained,&v->side,&v->advance)!=6) break;
    assert(v->size && v->size<=4096 && !v->side && !v->advance);
    assert(fread(v->packet,1,v->size,file)==v->size);++count;
  }
  assert(count && feof(file));fclose(file);
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,capacity));
  ended_t ends={0};assert(!product_flow_runtime_set_end_callback(pool,ended,&ends));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .destination_port=443,.l4_header_length=8};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  unsigned slots[1024];uint64_t incarnations[1024];
  uint64_t peak_retained=0,peak_work=0,max_packet_ns=0,packet_ns=0;unsigned peak_ranges=0;
  uint64_t start=now_ns();
  for(unsigned round=0;round<cycles;++round) {
    for(unsigned part=0;part<count;++part) {
      struct load_step *v=&steps[part];uint64_t total=0;
      f.transport_length=(uint16_t)(v->size+8);f.packet_length=v->size+28;
      for(unsigned i=0;i<capacity;++i) {
        f.source_port=(uint16_t)(10000+i);assert(!product_owner_assign(&layout,&f,&owner));
        product_flow_entry_observation_t o;uint64_t before=now_ns();
        assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
        if(!part) assert(o.created && !product_flow_sni(o.entry)->attempts && !product_flow_sni_retained_bytes(o.entry));
        else assert(!o.created && o.entry->incarnation==incarnations[i]);
        assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,v->packet,v->size));
        uint64_t elapsed=now_ns()-before;packet_ns+=elapsed;
        if(elapsed>max_packet_ns) max_packet_ns=elapsed;
        assert(product_flow_sni(o.entry)->result==v->result && product_flow_sni(o.entry)->stop==v->stop);
        assert(product_flow_sni_retained_bytes(o.entry)==v->retained);
        total+=v->retained;slots[i]=o.slot;incarnations[i]=o.entry->incarnation;
        if(product_flow_sni(o.entry)->work>peak_work) peak_work=product_flow_sni(o.entry)->work;
        if(v->stop) assert(!o.entry->cold);
        if(o.entry->cold && o.entry->cold->quic_crypto.range_count>peak_ranges)
          peak_ranges=o.entry->cold->quic_crypto.range_count;
      }
      if(total>peak_retained) peak_retained=total;
      assert(product_flow_runtime_snapshot(pool).active_entries==capacity);++input.timestamp;
    }
    f.source_port=20000;assert(!product_owner_assign(&layout,&f,&owner));
    product_flow_entry_observation_t extra;
    assert(product_flow_entry_observe(pool,&owner,&input,0,&extra)==PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED);
    for(unsigned i=0;i<capacity;++i) {
      assert(!product_flow_runtime_close(pool,slots[i],7,incarnations[i],PRODUCT_FLOW_END_CLOSED));
      assert(product_flow_entry_identify(pool,slots[i],7,incarnations[i],&f,steps[0].packet,steps[0].size)
        ==PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE);
      assert(!product_flow_runtime_release_end(pool,slots[i],7,incarnations[i],PRODUCT_FLOW_END_CLOSED));
    }
    assert(!product_flow_runtime_snapshot(pool).active_entries);++input.timestamp;
  }
  assert(ends.calls==capacity*cycles);
  product_flow_runtime_snapshot_t snapshot=product_flow_runtime_snapshot(pool);
  uint64_t elapsed=now_ns()-start;
  printf("{\"capacity\":%u,\"cycles\":%u,\"steps\":%u,\"elapsed_ns\":%llu,\"ns_per_flow_cycle\":%.3f,\"mean_packet_ns\":%.3f,\"max_packet_ns\":%llu,\"entry_bytes\":%zu,\"quic_bytes\":%zu,\"owner_bytes\":%llu,\"peak_retained\":%llu,\"peak_ranges\":%u,\"peak_work\":%llu,\"releases\":%llu}\n",
    capacity,cycles,count,(unsigned long long)elapsed,(double)elapsed/(capacity*cycles),
    (double)packet_ns/(capacity*cycles*count),(unsigned long long)max_packet_ns,
    sizeof(product_flow_entry_t),sizeof(product_quic_crypto_t),(unsigned long long)snapshot.allocated_bytes,
    (unsigned long long)peak_retained,peak_ranges,(unsigned long long)peak_work,
    (unsigned long long)snapshot.release_count);
  product_flow_runtime_destroy(pool);
}

int main(int argc,char **argv)
{
  if(argc==5 && !strcmp(argv[1],"--load")) {
    assert(!product_lpi_init());load(argv[2],(unsigned)atoi(argv[3]),(unsigned)atoi(argv[4]));return 0;
  }
  if(argc==3 && !strcmp(argv[1],"--sequence")) {
    assert(!product_lpi_init());sequence(argv[2]);return 0;
  }
  if(argc==2 && !strcmp(argv[1],"--benchmark")) {
    assert(!product_lpi_init());benchmark();return 0;
  }
  const uint8_t *wire=rfc_initial;unsigned size=sizeof rfc_initial;
  unsigned expected_result=PRODUCT_SNI_NAME,expected_stop=PRODUCT_SNI_COMPLETE;
  const char *name="example.com";uint8_t buffer[5000];
  if(argc==5) {
    FILE *file=fopen(argv[1],"rb");assert(file);
    size=(unsigned)fread(buffer,1,sizeof buffer,file);assert(!ferror(file));
    assert(feof(file));fclose(file);wire=buffer;
    expected_result=(unsigned)atoi(argv[2]);expected_stop=(unsigned)atoi(argv[3]);name=argv[4];
  } else assert(argc==1);
  assert(!product_lpi_init());
  if(argc==1) {
    rfc_keys_and_packet_number();
    rfc_work_budget();
    unfinished_budget();
  }
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=17,
    .source_port=42000,.destination_port=443,.l4_header_length=8,
    .transport_length=1208,.packet_length=1228};
  f.transport_length=(uint16_t)(size+8);f.packet_length=size+28;
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  /* A preceding opaque UDP payload is not confirmed absence or a permanent
   * non-TCP rejection. The later Initial can publish in the same incarnation. */
  f.transport_length=9;f.packet_length=29;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,
                                     (const uint8_t *)"x",1));
  assert(!product_flow_sni(o.entry)->result && !product_flow_sni(o.entry)->stop && !o.entry->cold);
  uint64_t incarnation=o.entry->incarnation;
  f.transport_length=(uint16_t)(size+8);f.packet_length=size+28;input.timestamp=2;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(o.entry->incarnation==incarnation);
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,
                                     wire,size));
  if(product_flow_sni(o.entry)->result!=expected_result || product_flow_sni(o.entry)->stop!=expected_stop)
    fprintf(stderr,"%s: result %u stop %u, wanted %u/%u\n",argc>1?argv[1]:"RFC",product_flow_sni(o.entry)->result,product_flow_sni(o.entry)->stop,expected_result,expected_stop);
  assert(product_flow_sni(o.entry)->result==expected_result);
  assert(product_flow_sni(o.entry)->stop==expected_stop);
  assert(!strcmp(product_flow_sni(o.entry)->name,name));
  if(expected_result) assert(product_flow_lpi(o.entry)->protocols & product_protocol_bit(1004));
  assert(!(product_flow_lpi(o.entry)->protocols & product_protocol_bit(1003)));
  if(expected_stop) assert(!product_flow_sni_retained_bytes(o.entry));
  cache_transition(o.entry,expected_result);
  domain_consumer(o.entry,expected_result,name,17);
  /* Published parser state is stable across a policy revision and fenced
   * against stale identities; a reused slot starts an independent attempt. */
  product_sni_state_t saved=*product_flow_sni(o.entry);
  assert(product_flow_entry_identify(pool,o.slot,8,incarnation,&f,wire,size)
         ==PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION);
  assert(product_flow_entry_identify(pool,o.slot,7,incarnation+1,&f,wire,size)
         ==PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE);
  input.policy.revision=2;input.timestamp=3;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_entry_identify(pool,o.slot,7,incarnation,&f,wire,size));
  if(saved.stop) assert(!memcmp(&saved,product_flow_sni(o.entry),sizeof saved));
  assert(!product_flow_runtime_flush(pool));
  input.timestamp=4;assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(o.entry->incarnation!=incarnation && !product_flow_sni(o.entry)->result && !product_flow_sni(o.entry)->stop);
  product_flow_runtime_destroy(pool);
  if(argc==1) puts("RFC9001 QUIC v1 Initial through the public Flow producer: PASS");
}
