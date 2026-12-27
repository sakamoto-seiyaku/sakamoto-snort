/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#undef NDEBUG /* Assertions drive the producer even in a Release benchmark. */
#include "product_flow_entry.h"
#include "product_hello.h"
#include "product_protocol_catalog.h"
#include "product_policy_types.h"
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

static void cache_transition(const product_flow_entry_t *entry,unsigned result)
{
  assert(product_flow_sni(entry)->result==result);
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
    assert(product_flow_sni(o.entry)->result==result);
    if(result==1) assert(!strcmp(product_flow_sni(o.entry)->name,"example.test"));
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

static void non_quic_udp_never_sets_handshake_seen(void)
{
  /* M-P0-1: ordinary non-QUIC/non-DTLS UDP flows (e.g. WireGuard/RTP/STUN)
   * spanning 25+ packets MUST terminate without setting handshake_seen, so they
   * NEVER trigger sni_over_budget fail-closed drops. */
  product_flow_runtime_t *pool = NULL;
  assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
  product_packet_facts_t f = {
    .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 17,
    .source_port = 51820, .destination_port = 51820, .l4_header_length = 8,
    .transport_length = 40, .packet_length = 60
  };
  f.source_address[0] = 10; f.destination_address[0] = 11;
  product_worker_layout_t layout = { 1, 1 };
  product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout, &f, &owner));
  uint8_t wg_payload[32];
  memset(wg_payload, 0, sizeof(wg_payload));
  wg_payload[0] = 0x04; /* WireGuard transport data (bit 7 == 0, not QUIC long header) */
  product_flow_entry_observation_t o;
  for (uint64_t pkt = 1; pkt <= 25; ++pkt) {
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = pkt * 1000ULL };
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, wg_payload, sizeof(wg_payload)));
  }
  assert(product_flow_sni(o.entry)->stop != 0U);
  assert(product_flow_sni(o.entry)->result == 0U);
  assert(product_flow_sni(o.entry)->handshake_seen == 0U);
  product_flow_runtime_destroy(pool);
  puts("M-P0-1 non-QUIC UDP 25+ packets keep handshake_seen=0: PASS");
}

static void r2_p0_2_quic_evasion_adversarial(void)
{
  product_worker_layout_t layout = { 1, 1 };
  product_owner_assignment_t owner;
  product_packet_facts_t f = {
    .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 17,
    .source_port = 43001, .destination_port = 443, .l4_header_length = 8
  };
  f.source_address[0] = 10; f.destination_address[0] = 11;
  assert(!product_owner_assign(&layout, &f, &owner));

  /* 1. Oversized QUIC v1 Initial (>4096B) MUST set handshake_seen=1 and BYTE_BUDGET. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    uint8_t big[4200];
    memset(big, 0, sizeof(big));
    big[0] = 0xc3U; /* QUIC v1 Long Header Initial */
    big[1] = 0x00U; big[2] = 0x00U; big[3] = 0x00U; big[4] = 0x01U;
    f.transport_length = (uint16_t)(sizeof(big) + 8U);
    f.packet_length = sizeof(big) + 28U;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1 };
    product_flow_entry_observation_t o;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, big, sizeof(big)));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
    assert(product_flow_sni(o.entry)->result == 0U);
    product_flow_runtime_destroy(pool);
  }

  /* 2. Undersized (<1200B) QUIC v1 Initial MUST set handshake_seen=1 + MALFORMED. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    uint8_t small[128];
    memset(small, 0, sizeof(small));
    small[0] = 0xc0U;
    small[1] = 0x00U; small[2] = 0x00U; small[3] = 0x00U; small[4] = 0x01U;
    f.transport_length = (uint16_t)(sizeof(small) + 8U);
    f.packet_length = sizeof(small) + 28U;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1 };
    product_flow_entry_observation_t o;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, small, sizeof(small)));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_MALFORMED);
    assert(product_flow_sni(o.entry)->result == 0U);
    product_flow_runtime_destroy(pool);
  }

  /* 3. QUIC v2 (0x6b3343cf) MUST set handshake_seen=1 + QUIC_VERSION. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    uint8_t v2[1200];
    memset(v2, 0, sizeof(v2));
    v2[0] = 0xd0U; /* QUIC v2 Initial long header */
    v2[1] = 0x6bU; v2[2] = 0x33U; v2[3] = 0x43U; v2[4] = 0xcfU;
    f.transport_length = (uint16_t)(sizeof(v2) + 8U);
    f.packet_length = sizeof(v2) + 28U;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1 };
    product_flow_entry_observation_t o;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, v2, sizeof(v2)));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_QUIC_VERSION);
    assert(product_flow_sni(o.entry)->result == 0U);
    product_flow_runtime_destroy(pool);
  }

  /* 4. Early QUIC v1 0-RTT / Handshake long header before Initial MUST set handshake_seen=1,
   *    MUST NOT stop with UNSUPPORTED, and still parse a subsequent Initial OR fail-closed on budget. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    uint8_t hs[1200];
    memset(hs, 0, sizeof(hs));
    hs[0] = 0xe0U; /* QUIC v1 Handshake long header (type=2) */
    hs[1] = 0x00U; hs[2] = 0x00U; hs[3] = 0x00U; hs[4] = 0x01U;
    f.transport_length = (uint16_t)(sizeof(hs) + 8U);
    f.packet_length = sizeof(hs) + 28U;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1 };
    product_flow_entry_observation_t o;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, hs, sizeof(hs)));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == 0U);
    /* Subsequent genuine RFC Initial still extracts SNI "example.com"! */
    f.transport_length = (uint16_t)(sizeof(rfc_initial) + 8U);
    f.packet_length = sizeof(rfc_initial) + 28U;
    input.timestamp = 2;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, rfc_initial, sizeof(rfc_initial)));
    assert(product_flow_sni(o.entry)->result == PRODUCT_SNI_NAME);
    assert(strcmp(product_flow_sni(o.entry)->name, "example.com") == 0);
    product_flow_runtime_destroy(pool);
  }

  /* 5. R3: 1200B QUIC v1 Initial with corrupted GCM tag -> PRODUCT_SNI_QUIC_AUTH
   *    with handshake_seen=1 and product_sni_is_over_budget_failure()==1. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    uint8_t bad_gcm[sizeof(rfc_initial)];
    memcpy(bad_gcm, rfc_initial, sizeof(rfc_initial));
    bad_gcm[sizeof(bad_gcm) - 1U] ^= 0xffU;
    f.transport_length = (uint16_t)(sizeof(bad_gcm) + 8U);
    f.packet_length = sizeof(bad_gcm) + 28U;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1 };
    product_flow_entry_observation_t o;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, bad_gcm, sizeof(bad_gcm)));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_QUIC_AUTH);
    assert(product_flow_sni(o.entry)->result == 0U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 1);
    product_flow_runtime_destroy(pool);
  }
  puts("R2-P0-2 + R3 QUIC >4096B, <1200B, v2, early Handshake, and bad-GCM QUIC_AUTH: PASS");
}

static void r4_udp_precursor_late_handshake_latch(void)
{
  product_worker_layout_t layout = { 1, 1 };
  product_packet_facts_t f = {
    .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 17,
    .source_port = 54321, .destination_port = 443, .l4_header_length = 8
  };
  f.source_address[0] = 10; f.destination_address[0] = 11;
  product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout, &f, &owner));

  /* (a) 1B {0xc0} stops QUIC with handshake_seen=0 -> real QUIC v1 Initial MUST
   *     latch handshake_seen=1 and bump names_revision so 2B fail-closed fires. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    product_flow_entry_observation_t o;
    const uint8_t b1[1] = { 0xc0 };
    f.transport_length = 9; f.packet_length = 29;
    product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 100 };
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, b1, 1));
    assert(product_flow_sni(o.entry)->stop != PRODUCT_SNI_RUNNING);
    assert(product_flow_sni(o.entry)->handshake_seen == 0U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 0);
    uint32_t rev_before = o.entry->names_revision;

    f.transport_length = (uint16_t)(8 + sizeof rfc_initial);
    f.packet_length = 20 + f.transport_length;
    input.timestamp = 200;
    assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, rfc_initial, sizeof rfc_initial));
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(o.entry->names_revision == rev_before + 1U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 1);
    product_flow_runtime_destroy(pool);
  }

  /* (b) 20x 1B "x" exhausts PACKET_BUDGET (and LPI -> identify_done=1) with
   *     handshake_seen=0 -> packet 21 QUIC v2 Initial triggers late UDP latch. */
  {
    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    product_flow_entry_observation_t o;
    const uint8_t bx[1] = { 'x' };
    f.transport_length = 9; f.packet_length = 29;
    for (uint64_t pkt = 1; pkt <= PRODUCT_SNI_MAX_PACKETS; ++pkt) {
      product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = pkt * 100ULL };
      assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
      assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, bx, 1));
    }
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_PACKET_BUDGET);
    assert(product_flow_sni(o.entry)->handshake_seen == 0U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 0);
    uint32_t rev_before = o.entry->names_revision;

    uint8_t quic_v2[64];
    memset(quic_v2, 0, sizeof(quic_v2));
    quic_v2[0] = 0xd0;
    quic_v2[1] = 0x6b; quic_v2[2] = 0x33; quic_v2[3] = 0x43; quic_v2[4] = 0xcf;
    assert(product_sni_udp_is_handshake_magic(quic_v2, sizeof(quic_v2)) == 1);
    assert(product_flow_entry_latch_late_udp_handshake(pool, o.slot, 7, o.entry->incarnation) == 1);
    assert(product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(o.entry->names_revision == rev_before + 1U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 1);
    /* Second call is idempotent (no duplicate revision bump); stale incarnation fails. */
    assert(product_flow_entry_latch_late_udp_handshake(pool, o.slot, 7, o.entry->incarnation) == 0);
    assert(product_flow_entry_latch_late_udp_handshake(pool, o.slot, 7, o.entry->incarnation + 1U) == 0);
    assert(o.entry->names_revision == rev_before + 1U);
    product_flow_runtime_destroy(pool);
  }

  /* (c) Spec R5 P0-1: inline timeout inside product_flow_quic_observe (NO run_due):
   *     1B "x" -> timestamp += PRODUCT_SNI_TIMEOUT_US -> real QUIC v1/v2 or DTLS
   *     MUST mark handshake_seen=1 on the timing-out packet itself! */
  {
    const uint8_t dtls_ch[25] = {
      22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12,
      1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    uint8_t quic_v2[64];
    memset(quic_v2, 0, sizeof(quic_v2));
    quic_v2[0] = 0xd0;
    quic_v2[1] = 0x6b; quic_v2[2] = 0x33; quic_v2[3] = 0x43; quic_v2[4] = 0xcf;

    const uint8_t *probes[3] = { rfc_initial, quic_v2, dtls_ch };
    const uint32_t lens[3] = { (uint32_t)sizeof(rfc_initial), (uint32_t)sizeof(quic_v2), (uint32_t)sizeof(dtls_ch) };
    for (unsigned p = 0; p < 3U; ++p) {
      product_flow_runtime_t *pool = NULL;
      assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
      product_flow_entry_observation_t o;
      const uint8_t bx[1] = { 'x' };
      f.transport_length = 9; f.packet_length = 29;
      product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 1000 };
      assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
      assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, bx, 1));
      assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_RUNNING);
      assert(product_flow_sni(o.entry)->handshake_seen == 0U);

      /* Advance timestamp past PRODUCT_SNI_TIMEOUT_US WITHOUT calling run_due. */
      input.timestamp = 1000ULL + PRODUCT_SNI_TIMEOUT_US + 1ULL;
      f.transport_length = (uint16_t)(8U + lens[p]);
      f.packet_length = 20U + f.transport_length;
      assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
      assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, probes[p], lens[p]));
      assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_TIMEOUT);
      assert(product_flow_sni(o.entry)->handshake_seen == 1U);
      assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 1);
      product_flow_runtime_destroy(pool);
    }
  }

  /* (d) Spec P2-2 complete UDP precursor matrix:
   *     {bogus QUIC version, 4097B 'x' byte-budget, run_due timeout} x {QUIC v1, QUIC v2, DTLS CH}
   *     all start with handshake_seen=0 after precursor, and latch handshake_seen=1 on real handshake. */
  {
    const uint8_t dtls_ch[25] = {
      22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 12,
      1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    };
    uint8_t quic_v2[64];
    memset(quic_v2, 0, sizeof(quic_v2));
    quic_v2[0] = 0xd0;
    quic_v2[1] = 0x6b; quic_v2[2] = 0x33; quic_v2[3] = 0x43; quic_v2[4] = 0xcf;
    const uint8_t *probes[3] = { rfc_initial, quic_v2, dtls_ch };
    const uint32_t lens[3] = { (uint32_t)sizeof(rfc_initial), (uint32_t)sizeof(quic_v2), (uint32_t)sizeof(dtls_ch) };

    uint8_t big_x[4097];
    memset(big_x, 'x', sizeof(big_x));
    uint8_t bogus_ver[1200];
    memset(bogus_ver, 0, sizeof(bogus_ver));
    bogus_ver[0] = 0xc0;
    bogus_ver[1] = 0xba; bogus_ver[2] = 0xad; bogus_ver[3] = 0xf0; bogus_ver[4] = 0x0d;

    for (unsigned kind = 0; kind < 3U; ++kind) {
      for (unsigned p = 0; p < 3U; ++p) {
        product_flow_runtime_t *pool = NULL;
        assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
        product_flow_entry_observation_t o;
        product_flow_entry_packet_t input = { .facts = &f, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 100 };
        if (kind == 0U) {
          /* Bogus non-v1/v2 version stops with QUIC_VERSION, handshake_seen=0 */
          f.transport_length = (uint16_t)(8U + sizeof(bogus_ver));
          f.packet_length = 20U + f.transport_length;
          assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
          assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, bogus_ver, sizeof(bogus_ver)));
          assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_QUIC_VERSION);
        } else if (kind == 1U) {
          /* 4097B 'x' stops with BYTE_BUDGET, handshake_seen=0 */
          f.transport_length = (uint16_t)(8U + sizeof(big_x));
          f.packet_length = 20U + f.transport_length;
          assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
          assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, big_x, sizeof(big_x)));
          assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
        } else {
          /* 1B 'x' + run_due timer timeout stops with TIMEOUT, handshake_seen=0 */
          const uint8_t bx[1] = { 'x' };
          f.transport_length = 9; f.packet_length = 29;
          assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
          assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, bx, 1));
          assert(!product_flow_runtime_set_deadline(pool, o.slot, 7, o.entry->incarnation,
            60000000ULL, PRODUCT_CT_TIMEOUT_OTHER_FIRST));
          uint32_t closed = 99;
          assert(!product_flow_runtime_run_due(pool, 100ULL + PRODUCT_SNI_TIMEOUT_US + 1ULL, 4, &closed));
          assert(closed == 0U && o.entry->linked);
          assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_TIMEOUT);
        }
        assert(product_flow_sni(o.entry)->handshake_seen == 0U);
        assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 0);
        uint32_t rev_before = o.entry->names_revision;

        input.timestamp = 200ULL + PRODUCT_SNI_TIMEOUT_US + 10ULL;
        f.transport_length = (uint16_t)(8U + lens[p]);
        f.packet_length = 20U + f.transport_length;
        assert(!product_flow_entry_observe(pool, &owner, &input, 0, &o));
        assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &f, probes[p], lens[p]));
        assert(product_flow_sni(o.entry)->handshake_seen == 1U);
        assert(o.entry->names_revision == rev_before + 1U);
        assert(product_sni_is_over_budget_failure(product_flow_sni(o.entry)) == 1);
        product_flow_runtime_destroy(pool);
      }
    }
  }
  puts("R4/R5 UDP precursor matrix (1B 0xc0 / 20x 'x' / bogus ver / 4097B 'x' / inline & run_due timeout x QUIC v1/v2/DTLS): PASS");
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
    non_quic_udp_never_sets_handshake_seen();
    r2_p0_2_quic_evasion_adversarial();
    r4_udp_precursor_late_handshake_latch();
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
  assert(product_flow_sni(o.entry)->result==expected_result);
  if(expected_result==PRODUCT_SNI_NAME) assert(!strcmp(product_flow_sni(o.entry)->name,name));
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
