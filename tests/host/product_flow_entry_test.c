/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const product_worker_layout_t layout={2,UINT64_C(0x6f776e65722d3137)};
static product_packet_facts_t facts(unsigned family,unsigned protocol,unsigned port) {
  product_packet_facts_t f={0};
  f.l3_status=PRODUCT_PACKET_L3_COMPLETE;f.l4_status=PRODUCT_PACKET_L4_COMPLETE;
  f.ip_family=family;f.protocol=protocol;f.source_port=port;f.destination_port=443;
  if(protocol==6) { f.tcp_flags=16;f.l4_header_length=f.transport_length=20;f.tcp_window=8192; }
  f.source_address[15]=1;f.destination_address[15]=2;
  if(family==6)f.source_address[0]=f.destination_address[0]=0x20;
  return f;
}
static product_owner_assignment_t assign(product_packet_facts_t f) {
  product_owner_assignment_t a;
  assert(product_owner_assign(&layout,&f,&a)==PRODUCT_PACKET_OK);return a;
}
static product_owner_assignment_t reverse(product_packet_facts_t f) {
  unsigned char tmp[16];memcpy(tmp,f.source_address,16);
  memcpy(f.source_address,f.destination_address,16);memcpy(f.destination_address,tmp,16);
  unsigned port=f.source_port;f.source_port=f.destination_port;f.destination_port=port;
  return assign(f);
}
static product_flow_entry_packet_t packet(unsigned direction,unsigned bytes,unsigned time) {
  return (product_flow_entry_packet_t){.policy={1,0,0},.uid=10001,.network_context=7,.packet_bytes=bytes,.device_direction=direction,.timestamp=time};
}
static void observe(product_flow_runtime_t *pool,const product_owner_assignment_t *a,
                    product_flow_entry_packet_t p,product_flow_entry_observation_t *o) {
  /* These storage vectors deliberately inject assigned identities, including
   * full-hash collisions. Supply corresponding decoded-facts fixtures too. */
  product_packet_facts_t f=facts(a->key.ip_family,a->key.protocol,0);
  if(a->key.kind==PRODUCT_OWNER_KEY_ICMP_QUERY) {
    f.l4_status=PRODUCT_PACKET_L4_OTHER_TERMINAL;
    f.icmp_identity_known=1;f.icmp_identifier=a->key.transport.query.identifier;
    f.icmp_type=a->key.ip_family==4?8:128;
  }
  p.facts=&f;
  assert(product_flow_entry_observe(pool,a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
}

static void prefetch(product_flow_runtime_t *runtime,
                     const product_owner_assignment_t *assignment) {
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_flow_runtime_prefetch(runtime,assignment,PRODUCT_FLOW_PREFETCH_BUCKET);
  product_flow_runtime_prefetch(runtime,assignment,PRODUCT_FLOW_PREFETCH_INDEX);
  product_flow_runtime_prefetch(runtime,assignment,PRODUCT_FLOW_PREFETCH_STATE);
#else
  (void)runtime;(void)assignment;
#endif
}

static void prepared_window_order(void) {
  /* Every future tuple is a miss during preparation. Adjacent and separated
   * packets must still see earlier creates and ordered direction/accounting.
   * Full-hash collisions force the compact index to compare complete keys. */
  product_flow_runtime_t *prepared=NULL,*reference=NULL;
  assert(!product_flow_runtime_create(&prepared,0,2,1,4));
  assert(!product_flow_runtime_create(&reference,0,2,1,4));
  product_owner_assignment_t keys[6];
  const unsigned sequence[]={0,1,0,0,1,0};
  for(unsigned i=0;i<6;i++) {
    keys[i]=assign(facts(sequence[i]?6:4,17,23000+sequence[i]));
    keys[i].execution_owner=0;
    keys[i].canonical_hash=UINT64_C(0x123400001234);
    if(i==2 || i==4)keys[i].source_is_a^=1;
  }
  product_flow_runtime_snapshot_t before=product_flow_runtime_snapshot(prepared);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  for(unsigned stage=PRODUCT_FLOW_PREFETCH_BUCKET;stage<=PRODUCT_FLOW_PREFETCH_STATE;stage++)
    for(unsigned i=0;i<6;i++)
      product_flow_runtime_prefetch(prepared,&keys[i],(product_flow_prefetch_stage_t)stage);
  product_flow_runtime_prefetch(NULL,&keys[0],PRODUCT_FLOW_PREFETCH_STATE);
  product_flow_runtime_prefetch(prepared,NULL,PRODUCT_FLOW_PREFETCH_STATE);
  product_owner_assignment_t invalid=keys[0];invalid.valid=0;
  prefetch(prepared,&invalid);
  invalid=keys[0];invalid.execution_owner=1;prefetch(prepared,&invalid);
  product_flow_runtime_prefetch(prepared,&keys[0],(product_flow_prefetch_stage_t)99);
#endif
  product_flow_runtime_snapshot_t after=product_flow_runtime_snapshot(prepared);
  assert(!memcmp(&before,&after,sizeof before));
  assert(!product_flow_entry_current_incarnation(prepared,&keys[0],1,1));
  for(unsigned i=0;i<6;i++) {
    product_flow_entry_observation_t a,b;
    product_flow_entry_packet_t p=packet(i&1?1:3,40+i,i+1);
    p.policy=(product_flow_policy_identity_t){1,1,101};
    observe(prepared,&keys[i],p,&a);
    observe(reference,&keys[i],p,&b);
    prefetch(prepared,&keys[(i+1)%6]);
    prefetch(prepared,&keys[i]);
    assert(a.slot==b.slot && a.created==b.created && a.reused==b.reused);
    assert(a.flow_direction==b.flow_direction && !memcmp(a.entry,b.entry,sizeof *a.entry));
    assert(!product_flow_entry_set_decision(prepared,a.entry,&p.policy,1,91,7));
    assert(!product_flow_entry_set_decision(reference,b.entry,&p.policy,1,91,7));
    const product_flow_entry_t *interior=(const product_flow_entry_t *)((const char *)a.entry+1);
    assert(product_flow_entry_set_decision(prepared,interior,&p.policy,1,91,7)
           ==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT);
  }
  const product_flow_entry_t *a=product_flow_runtime_entry(prepared,0);
  const product_flow_entry_t *b=product_flow_runtime_entry(prepared,1);
  assert(a->packets==4 && a->bytes==170 && a->side_packets[0]==3 && a->side_packets[1]==1);
  assert(b->packets==2 && b->bytes==85 && b->side_packets[0]==1 && b->side_packets[1]==1);
  before=product_flow_runtime_snapshot(prepared);after=product_flow_runtime_snapshot(reference);
  assert(!memcmp(&before,&after,sizeof before));
  prefetch(prepared,&keys[0]);
  assert(!product_flow_runtime_flush(prepared));
  prefetch(prepared,&keys[0]);
  assert(!product_flow_entry_current_incarnation(prepared,&keys[0],1,7));
  product_flow_entry_observation_t fresh;
  observe(prepared,&keys[0],packet(3,64,7),&fresh);
  assert(fresh.created && fresh.slot==0 && fresh.entry->incarnation>2);
  assert(product_flow_runtime_snapshot(prepared).allocated_bytes==before.allocated_bytes);
  product_flow_runtime_destroy(prepared);product_flow_runtime_destroy(reference);
}

static void mixed_capacity(void) {
  product_flow_runtime_t *runtime=NULL;
  assert(product_flow_runtime_create(&runtime,0,2,1,3)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_owner_assignment_t keys[3];
  product_flow_entry_observation_t o;
  for(unsigned protocol=0;protocol<3;protocol++) {
    product_packet_facts_t f=facts(6,protocol==0?6:protocol==1?17:58,12345);
    f.icmp_identity_known=1;f.icmp_type=128;f.icmp_identifier=17;
    keys[protocol]=assign(f);
    /* Deliberate full-hash collisions on one owner exercise complete keys. */
    keys[protocol].execution_owner=0;keys[protocol].canonical_hash=UINT64_C(0x123400001234);
    observe(runtime,&keys[protocol],packet(3,64,1),&o);
    assert(o.created && o.slot==protocol);
  }
  product_flow_runtime_snapshot_t s=product_flow_runtime_snapshot(runtime);
  assert(s.capacity==3 && s.active_entries==3 && s.high_watermark==3);
  assert(s.allocated_bytes>=3*sizeof(product_flow_entry_t));
  for(unsigned protocol=0;protocol<3;protocol++) {
    assert(s.protocol[protocol].active==1 && s.protocol[protocol].creates==1);
    product_owner_assignment_t hit=keys[protocol];
    /* Reserved/irrelevant bytes cannot split a typed identity. */
    if(protocol==2)hit.key.transport.query.reserved=65535;
    else hit.key.query_class=255;
    hit.source_is_a^=1;
    observe(runtime,&hit,packet(1,80,2),&o);
    assert(o.reused && o.slot==protocol && o.flow_direction==2);
    assert(o.entry->side_packets[0]==1 && o.entry->side_packets[1]==1);
    assert(o.entry->side_bytes[0]==64 && o.entry->side_bytes[1]==80);
    product_owner_assignment_t miss=keys[protocol];
    if(protocol==2)miss.key.transport.query.identifier++;
    else miss.key.transport.ports.a++;
    product_flow_entry_packet_t p=packet(3,64,3);
    product_packet_facts_t f=facts(miss.key.ip_family,miss.key.protocol,0);
    if(protocol==2) {
      f.l4_status=PRODUCT_PACKET_L4_OTHER_TERMINAL;
      f.icmp_identity_known=1;f.icmp_identifier=miss.key.transport.query.identifier;
      f.icmp_type=128;
    }
    p.facts=&f;
    assert(product_flow_entry_observe(runtime,&miss,&p,0,&o)==PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED);
    assert(!o.entry && !o.created);
    assert(product_flow_entry_observe(runtime,&miss,&p,1,&o)==PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP);
  }
  s=product_flow_runtime_snapshot(runtime);
  assert(s.allocation_count==3 && s.reuse_count==3 && s.capacity_rejection_count==3 && s.early_drop_count==3);
  for(unsigned protocol=0;protocol<3;protocol++)
    assert(s.protocol[protocol].hits==1 && s.protocol[protocol].capacity_misses==1);
  uint64_t old=product_flow_runtime_entry(runtime,0)->incarnation;
  product_flow_runtime_flush(runtime);
  assert(!product_flow_runtime_entry(runtime,0));
  observe(runtime,&keys[0],packet(3,64,4),&o);
  assert(o.created && o.slot==0 && o.entry->incarnation>old);
  assert(product_flow_runtime_snapshot(runtime).capacity==3);
  product_flow_runtime_destroy(runtime);
  runtime=NULL;
  assert(product_flow_runtime_create(&runtime,0,2,2,3)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_flow_entry_packet_t stale=packet(3,64,5);
  assert(product_flow_entry_observe(runtime,&keys[0],&stale,0,&o)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION);
  assert(!product_flow_entry_pool_active_count(runtime));
  assert(product_flow_runtime_snapshot(runtime).revision_mismatch_count==1);
  product_flow_runtime_destroy(runtime);
}

static uint32_t ended_slot;
static uint64_t ended_incarnation;
static void record_uid_replacement(void *context,const product_flow_entry_t *entry,
                                   uint32_t slot,product_flow_end_reason_t reason) {
  (void)context;assert(reason==PRODUCT_FLOW_END_REPLACED);
  ended_slot=slot;ended_incarnation=entry->incarnation;
}
static void record_any_end(void *context,const product_flow_entry_t *entry,
                           uint32_t slot,product_flow_end_reason_t reason) {
  (void)slot;(void)reason;
  if(context) *(uint64_t *)context = entry->incarnation;
}

static void vpn_capacity(void) {
  const uint32_t capacity=8192;
  const product_worker_layout_t vpn={1,layout.hash_seed};
  product_flow_runtime_t *pool=NULL;
  product_flow_entry_observation_t o;
  product_packet_facts_t f=facts(4,17,10000);
  product_owner_assignment_t a;
  product_flow_entry_packet_t p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,64,1);
  p.facts=&f;
  assert(!product_flow_runtime_create(&pool,0,1,1,capacity));
  assert(!product_flow_runtime_set_end_callback(pool,record_uid_replacement,NULL));
  assert(!product_flow_runtime_entry(pool,capacity-1));
  for(uint32_t i=0;i<2;i++) {
    f.source_port=10000+i;
    assert(product_owner_assign(&vpn,&f,&a)==PRODUCT_PACKET_OK);
    assert(!product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o));
    assert(o.created && o.slot==i && o.entry->incarnation==i+1);
    assert(!product_flow_runtime_close(pool,i,1,i+1,PRODUCT_FLOW_END_REPLACED));
    assert(ended_slot==i && ended_incarnation==i+1);
    assert(!product_flow_entry_current_incarnation(pool,&a,1,1));
  }
  /* Neither pending END was reusable. Releasing in ascending order puts
   * slot 1, then 0, ahead of the untouched suffix beginning at slot 2. */
  for(uint32_t i=0;i<2;i++)
    assert(!product_flow_runtime_release_end(pool,i,1,i+1,PRODUCT_FLOW_END_REPLACED));
  for(uint32_t i=0;i<capacity;i++) {
    f.source_port=20000+i;
    assert(product_owner_assign(&vpn,&f,&a)==PRODUCT_PACKET_OK);
    assert(!product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o));
    assert(o.created && o.slot==(i<2 ? 1-i : i) && o.entry->incarnation==i+3);
    assert(o.entry->packets==1 && !o.entry->end_reason && !o.entry->deadline_us);
    assert(!product_flow_runtime_set_deadline(pool,o.slot,1,o.entry->incarnation,
                                             100+i,PRODUCT_CT_TIMEOUT_OTHER_FIRST));
  }
  product_flow_runtime_snapshot_t s=product_flow_runtime_snapshot(pool);
  assert(s.capacity==capacity && s.active_entries==capacity && s.high_watermark==capacity);
  assert(s.timer_entries==capacity && product_flow_runtime_next_deadline(pool)==100);

  /* The last tuple disappears from lookup but continues to consume capacity
   * until its END returns. Each failed attempt counts, even for one tuple. */
  uint64_t old=o.entry->incarnation;
  assert(!product_flow_runtime_close(pool,capacity-1,1,old,PRODUCT_FLOW_END_REPLACED));
  assert(ended_slot==capacity-1 && ended_incarnation==old);
  assert(product_flow_runtime_flush(pool)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE);
  for(unsigned i=0;i<2;i++)
    assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)
           ==PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED);
  s=product_flow_runtime_snapshot(pool);
  assert(s.active_entries==capacity && s.linked_entries==capacity-1 && s.ending_entries==1);
  assert(s.timer_entries==capacity-1 && s.capacity_rejection_count==2);
  assert(s.protocol[1].capacity_misses==2 && !o.entry && !o.created);
  assert(!product_flow_runtime_release_end(pool,ended_slot,1,old,PRODUCT_FLOW_END_REPLACED));
  assert(!product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o));
  assert(o.created && o.slot==capacity-1 && o.entry->incarnation==old+1);
  assert(product_flow_runtime_release_end(pool,ended_slot,1,old,PRODUCT_FLOW_END_REPLACED)
         ==PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND);

  assert(!product_flow_runtime_flush(pool));
  s=product_flow_runtime_snapshot(pool);
  assert(s.flush_count==1 && s.administrative_release_count==capacity);
  assert(!s.active_entries && !s.timer_entries && s.high_watermark==capacity);
  assert(product_flow_runtime_next_deadline(pool)==UINT64_MAX);
  assert(!product_flow_entry_current_incarnation(pool,&a,1,1));
  assert(!product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o));
  assert(o.created && o.slot==0 && o.entry->incarnation==old+2 && o.entry->packets==1);
  product_flow_runtime_destroy(pool);

  pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,2,capacity));
  s=product_flow_runtime_snapshot(pool);
  assert(!s.high_watermark && !s.protocol[1].capacity_misses && !s.flush_count);
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)
         ==PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION);
  p.policy.generation=2;
  assert(!product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o));
  assert(o.created && o.slot==0 && o.entry->incarnation==1);
  product_flow_runtime_destroy(pool);
}

static void unknown_uid_enrichment(void) {
  product_packet_facts_t f=facts(4,17,32111);
  product_owner_assignment_t a=assign(f);
  product_flow_runtime_t *pool=NULL;
  product_flow_entry_observation_t o;
  assert(product_flow_runtime_create(&pool,a.execution_owner,2,1,16)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(product_flow_runtime_set_end_callback(pool,record_uid_replacement,NULL)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_flow_entry_packet_t p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,72,10);
  p.uid=PRODUCT_FLOW_ENTRY_UID_UNKNOWN;p.facts=&f;
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_DROP,&o)==PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP);
  assert(!product_flow_entry_enrich_uid(pool,&a,1,1,12345,11));
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(o.created && o.entry->uid==PRODUCT_FLOW_ENTRY_UID_UNKNOWN);
  const product_flow_entry_t *entry=o.entry;
  uint64_t incarnation=entry->incarnation;
  product_packet_facts_t reply=f;
  unsigned char address[16];memcpy(address,reply.source_address,16);
  memcpy(reply.source_address,reply.destination_address,16);
  memcpy(reply.destination_address,address,16);
  unsigned port=reply.source_port;reply.source_port=reply.destination_port;
  reply.destination_port=port;
  product_owner_assignment_t reverse=assign(reply);
  product_flow_entry_packet_t returned=packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT,72,10);
  returned.uid=PRODUCT_FLOW_ENTRY_UID_UNKNOWN;returned.facts=&reply;
  assert(product_flow_entry_observe_existing(pool,&reverse,&returned,
      PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,incarnation,&o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(o.reused && o.entry->incarnation==incarnation && entry->side_packets[1]==1);
  assert(product_flow_entry_current_incarnation(pool,&a,1,11)==incarnation);
  assert(!product_flow_entry_enrich_uid(pool,&a,2,incarnation,12345,11));
  assert(!product_flow_entry_enrich_uid(pool,&a,1,incarnation+1,12345,11));
  assert(product_flow_entry_enrich_uid(pool,&a,1,incarnation,12345,11)==1);
  assert(entry->uid==12345 && entry->packets==2 && entry->bytes==144);
  prefetch(pool,&a);
  assert(product_flow_entry_enrich_uid(pool,&a,1,incarnation,23456,12)==2);
  assert(entry->uid==12345);
  assert(!product_flow_entry_current_incarnation(pool,&a,1,12));
  assert(ended_incarnation==incarnation);
  prefetch(pool,&a);
  assert(product_flow_runtime_release_end(pool,ended_slot,1,incarnation,
      PRODUCT_FLOW_END_REPLACED)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_flow_runtime_flush(pool);
  product_flow_runtime_destroy(pool);
}

static void stale_return_after_uid_replacement(void) {
  product_packet_facts_t outbound=facts(4,17,45774);
  product_packet_facts_t reply=outbound;
  unsigned char address[16];memcpy(address,reply.source_address,16);
  memcpy(reply.source_address,reply.destination_address,16);
  memcpy(reply.destination_address,address,16);
  unsigned port=reply.source_port;reply.source_port=reply.destination_port;
  reply.destination_port=port;
  product_owner_assignment_t a=assign(outbound),r=assign(reply);
  product_flow_runtime_t *pool=NULL;
  product_flow_entry_observation_t o;
  assert(product_flow_runtime_create(&pool,a.execution_owner,2,1,16)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(product_flow_runtime_set_end_callback(pool,record_uid_replacement,NULL)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_flow_entry_packet_t p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,72,10);
  p.uid=PRODUCT_FLOW_ENTRY_UID_UNKNOWN;p.facts=&outbound;
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(o.created);
  uint64_t old=o.entry->incarnation;
  assert(product_flow_entry_enrich_uid(pool,&a,1,old,12630,10)==1);
  assert(product_flow_entry_enrich_uid(pool,&a,1,old,12631,11)==2);
  assert(!product_flow_entry_current_incarnation(pool,&a,1,11));
  product_flow_entry_packet_t returned=packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT,72,11);
  returned.uid=12630;returned.facts=&reply;
  assert(product_flow_entry_observe_existing(pool,&r,&returned,
      PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,old,&o)==PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND);
  assert(!product_flow_entry_current_incarnation(pool,&a,1,11));
  assert(product_flow_runtime_release_end(pool,ended_slot,1,old,
      PRODUCT_FLOW_END_REPLACED)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  p.timestamp=12;
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(o.created && o.entry->uid==PRODUCT_FLOW_ENTRY_UID_UNKNOWN && o.entry->incarnation!=old);
  uint64_t current=o.entry->incarnation;
  uint32_t live_slot=o.slot;
  returned.timestamp=13;
  assert(product_flow_entry_observe_existing(pool,&r,&returned,
      PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,old,&o)==PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND);
  assert(product_flow_entry_current_incarnation(pool,&a,1,13)==current);
  uint32_t out_slot = UINT32_MAX;
  assert(product_flow_entry_current_incarnation_hinted(pool,&a,1,13,UINT32_MAX,&out_slot)==current);
  assert(out_slot == live_slot);
  uint32_t out_slot2 = UINT32_MAX;
  assert(product_flow_entry_current_incarnation_hinted(pool,&a,1,13,out_slot,&out_slot2)==current);
  assert(out_slot2 == live_slot);
  uint32_t out_slot3 = UINT32_MAX;
  assert(product_flow_entry_current_incarnation_hinted(pool,&a,1,13,out_slot ^ 1U,&out_slot3)==current);
  assert(out_slot3 == live_slot);
  assert(product_flow_entry_enrich_uid(pool,&a,1,current,12631,12)==1);
  assert(product_flow_entry_observe_existing(pool,&r,&returned,
      PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,old,&o)==PRODUCT_FLOW_ENTRY_STATUS_NOT_FOUND);
  returned.uid=12631;
  assert(product_flow_entry_observe_existing(pool,&r,&returned,
      PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,current,&o)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(o.reused && o.entry->incarnation==current && o.entry->uid==12631);
  assert(product_flow_runtime_close(pool,o.slot,1,current,
      PRODUCT_FLOW_END_REPLACED)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(product_flow_runtime_release_end(pool,ended_slot,1,current,
      PRODUCT_FLOW_END_REPLACED)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(product_flow_runtime_flush(pool)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  product_flow_runtime_destroy(pool);
}

int main(void) {
  prepared_window_order();
  unknown_uid_enrichment();
  stale_return_after_uid_replacement();
  product_flow_runtime_t *invalid=NULL;
  assert(product_flow_runtime_create(&invalid,0,2,1,0)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT && !invalid);
  assert(product_flow_runtime_create(&invalid,0,2,1,UINT32_MAX)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT && !invalid);
  assert(product_flow_runtime_create(&invalid,2,2,1,3)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT && !invalid);
  assert(product_flow_runtime_create(&invalid,0,2,0,3)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT && !invalid);
  mixed_capacity();
  vpn_capacity();
  /* S221: Echo queries share FlowEntry storage with TCP and UDP. */
  for (unsigned family=4;family<=6;family+=2) {
    product_packet_facts_t echo=facts(family,family==4?1:58,0);
    echo.icmp_identity_known=1;echo.icmp_type=family==4?8:128;
    echo.icmp_identifier=321;
    product_owner_assignment_t query=assign(echo);
    assert(query.key.kind==PRODUCT_OWNER_KEY_ICMP_QUERY);
    product_flow_runtime_t *echo_pool=NULL;
    product_flow_entry_observation_t echo_observation;
    assert(product_flow_runtime_create(&echo_pool,query.execution_owner,2,1,128)==PRODUCT_FLOW_ENTRY_STATUS_OK);
    observe(echo_pool,&query,packet(3,64,1),&echo_observation);
    assert(echo_observation.created);
    product_flow_runtime_destroy(echo_pool);
  }
  for(unsigned family=4;family<=6;family+=2)for(unsigned protocol=6;protocol<=17;protocol+=11) {
    product_packet_facts_t f=facts(family,protocol,40000);
    product_owner_assignment_t a=assign(f),reply=reverse(f);
    product_flow_runtime_t *pool=NULL;
    product_flow_entry_observation_t o;
    assert(product_flow_runtime_create(&pool,a.execution_owner,2,1,128)==PRODUCT_FLOW_ENTRY_STATUS_OK);
    product_flow_entry_packet_t p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,120,10);
    assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_DROP,&o)==PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP);
    assert(!o.entry && !product_flow_runtime_snapshot(pool).active_entries && !product_flow_runtime_snapshot(pool).allocation_count);
    /* A reverse/midstream packet, not the earlier dropped packet, defines ORIG. */
    p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT,80,11);observe(pool,&reply,p,&o);
    const product_flow_entry_t *entry=o.entry;
    assert(o.created && o.flow_direction==PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_ORIG);
    assert(entry->origin_is_endpoint_a==reply.source_is_a && entry->flow_origin_device_direction==1);
    assert(entry->policy_revision==0 && entry->decision==PRODUCT_FLOW_ENTRY_DECISION_NONE);
    p=packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,120,12);p.uid=20002;p.network_context=99;p.policy=(product_flow_policy_identity_t){1,1,101};
    observe(pool,&a,p,&o);
    assert(o.reused && o.entry==entry && o.flow_direction==PRODUCT_FLOW_ENTRY_FLOW_DIRECTION_REPLY && o.revision_invalidated);
    assert(entry->uid==10001 && entry->network_context==7 && entry->packets==2 && entry->bytes==200);
    assert(product_flow_entry_set_decision(pool,entry,&p.policy,PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT,9001,77)==PRODUCT_FLOW_ENTRY_STATUS_OK);
    product_flow_entry_t before=*entry;
    product_flow_policy_identity_t old=p.policy;
    p=packet(3,100,13);p.policy=(product_flow_policy_identity_t){1,2,202};
    /* Publishing elsewhere has no pool API and cannot mutate this entry. */
    assert(memcmp(&before,entry,sizeof(before))==0);
    assert(product_flow_entry_set_decision(pool,entry,&p.policy,1,1,1)==PRODUCT_FLOW_ENTRY_STATUS_STALE_REVISION);
    observe(pool,&reply,p,&o);
    assert(o.revision_invalidated && o.entry==entry && entry->decision==PRODUCT_FLOW_ENTRY_DECISION_NONE);
    assert(entry->packets==3 && entry->bytes==300 && entry->first_seen==11 && entry->flow_origin_device_direction==1);
    assert(entry->origin_is_endpoint_a==reply.source_is_a && o.flow_direction==1);
    before=*entry;
    p=packet(0,90,14);p.policy=(product_flow_policy_identity_t){1,2,303};
    assert(memcmp(&before,entry,sizeof(before))==0);
    observe(pool,&a,p,&o);
    assert(o.revision_invalidated && entry->policy_snapshot_hash==303 && entry->packets==4 && entry->bytes==390);
    p.timestamp=15;observe(pool,&a,p,&o);assert(!o.revision_invalidated && entry->packets==5);
    /* A previously acquired old snapshot may finish; the next new packet
     * must invalidate its decision again, never reuse a stale identity. */
    product_flow_policy_identity_t current=p.policy;
    p.policy=old;p.timestamp=16;observe(pool,&a,p,&o);
    assert(o.revision_invalidated && entry->policy_revision==1);
    assert(product_flow_entry_set_decision(pool,entry,&old,1,11,7)==PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(product_flow_entry_set_decision(pool,entry,&current,1,22,8)==PRODUCT_FLOW_ENTRY_STATUS_STALE_REVISION);
    p.policy=current;p.timestamp=17;observe(pool,&a,p,&o);
    assert(o.revision_invalidated && entry->decision==0 && entry->winner_rule_id==0 && entry->reason_id==0);
    p.policy.generation=2;p.timestamp=18;
    assert(product_flow_entry_observe(pool,&a,&p,0,&o)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION);
    assert(entry->policy_generation==1 && entry->policy_revision==2 && entry->policy_snapshot_hash==303);
    assert(entry->packets==7 && entry->bytes==660 && entry->first_seen==11 && entry->uid==10001);
    p.policy.generation=1;
    before=*entry;
    assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_DROP,&o)==PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP);
    assert(memcmp(&before,entry,sizeof(before))==0);
    product_flow_runtime_t *wrong=NULL;
    assert(product_flow_runtime_create(&wrong,a.execution_owner^1,2,1,128)==PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(product_flow_entry_observe(wrong,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_OWNER);
    assert(!product_flow_runtime_snapshot(wrong).active_entries && product_flow_runtime_snapshot(wrong).wrong_owner_count==1);
    assert(product_flow_entry_set_decision(wrong,entry,&p.policy,PRODUCT_FLOW_ENTRY_DECISION_DROP,1,1)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT);
    assert(memcmp(&before,entry,sizeof(before))==0);
    product_flow_runtime_flush(pool);assert(!product_flow_runtime_snapshot(pool).active_entries && !entry->in_use);
    product_flow_runtime_destroy(wrong);
    product_flow_runtime_destroy(pool);
  }
  /* Fully equal endpoints stay ORIG even when device direction changes. */
  product_packet_facts_t f=facts(4,17,443);memcpy(f.destination_address,f.source_address,16);
  product_owner_assignment_t a=assign(f),r=reverse(f);
  assert(a.source_is_a==r.source_is_a);
  product_flow_runtime_t *pool=NULL;product_flow_entry_observation_t o;
  assert(product_flow_runtime_create(&pool,a.execution_owner,2,1,128)==PRODUCT_FLOW_ENTRY_STATUS_OK);
  observe(pool,&a,packet(1,28,1),&o);const product_flow_entry_t *same=o.entry;
  observe(pool,&r,packet(3,28,2),&o);assert(o.entry==same && o.flow_direction==1 && same->flow_origin_device_direction==1);
  /* A hash collision still compares the complete typed key. */
  product_packet_facts_t other=facts(6,17,40001);product_owner_assignment_t collision=assign(other);
  while(collision.execution_owner!=a.execution_owner){other.source_port++;collision=assign(other);}
  collision.canonical_hash=a.canonical_hash;
  observe(pool,&collision,packet(3,48,3),&o);
  assert(o.created && o.entry!=same && product_flow_runtime_snapshot(pool).active_entries==2);
  observe(pool,&a,packet(3,28,4),&o);assert(o.entry==same && same->packets==3);
  product_flow_runtime_flush(pool);
  /* Fixed capacity rejects the new identity without replacing existing state. */
  unsigned port=10000;
  for(unsigned i=0;i<128;i++) {
    do {f=facts(4,6,port++);a=assign(f);}while(a.execution_owner!=product_flow_runtime_snapshot(pool).worker_index);
    observe(pool,&a,packet(3,40,i),&o);assert(o.created);
  }
  product_flow_entry_t first=*product_flow_runtime_entry(pool,0);
  do {f=facts(4,6,port++);a=assign(f);}while(a.execution_owner!=product_flow_runtime_snapshot(pool).worker_index);
  product_flow_entry_packet_t p=packet(3,40,100);
  p.facts=&f;
  assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_CAPACITY_EXCEEDED);
  assert(product_flow_runtime_snapshot(pool).active_entries==128 && memcmp(&first,product_flow_runtime_entry(pool,0),sizeof(first))==0);
  a.valid=0;assert(product_flow_entry_observe(pool,&a,&p,PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT,&o)==PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET);
  product_flow_runtime_flush(pool);assert(product_flow_entry_pool_active_count(pool)==0);
  product_flow_runtime_destroy(pool);
  /* Sol P1-3 & P1-5: Real FlowRuntime TCP FIN/RST rollback (including expiry heap deadline!)
   * AND coalesced HTTP parser rollback (rejected target A + target B replays target A on retry)! */
  {
    product_packet_facts_t hf = facts(4, 6, 80);
    product_owner_assignment_t ha = assign(hf), hrep = reverse(hf);
    product_flow_runtime_t *hpool = NULL;
    product_flow_entry_observation_t ho;
    assert(product_flow_runtime_create(&hpool, ha.execution_owner, 2, 1, 16) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    /* 3-way TCP handshake + deadline install (matching product_packet_graph_flow_observe) */
    product_flow_entry_packet_t hp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 60, 1000000ULL);
    hf.tcp_flags = 0x02; hf.tcp_sequence = 100; hp.facts = &hf;
    assert(product_flow_entry_observe(hpool, &ha, &hp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    uint32_t hslot = ho.slot; uint64_t hinc = ho.entry->incarnation;
    assert(product_flow_runtime_set_deadline(hpool, hslot, 1, hinc, 1000000ULL + 30000000ULL, ho.tracker.timeout) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    product_packet_facts_t rf = hf;
    memcpy(rf.source_address, hf.destination_address, 16);
    memcpy(rf.destination_address, hf.source_address, 16);
    rf.source_port = hf.destination_port; rf.destination_port = hf.source_port;
    rf.tcp_flags = 0x12; rf.tcp_sequence = 500; rf.tcp_acknowledgment = 101;
    hp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 60, 1000100ULL); hp.facts = &rf;
    assert(product_flow_entry_observe(hpool, &hrep, &hp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    hf.tcp_flags = 0x10; hf.tcp_sequence = 101; hf.tcp_acknowledgment = 501;
    hp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 1000200ULL); hp.facts = &hf;
    assert(product_flow_entry_observe(hpool, &ha, &hp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.tracker.timeout == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);
    assert(product_flow_runtime_set_deadline(hpool, hslot, 1, hinc, 1000200ULL + 300000000ULL, ho.tracker.timeout) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->timeout_class == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);
    /* P1-3: Snapshot pre-FIN CT state + deadline, observe FIN (shortens deadline), then restore! */
    product_tcp_state_t saved_tcp = ho.entry->protocol_state.tcp;
    product_ct_timeout_t saved_tclass = (product_ct_timeout_t)ho.entry->timeout_class;
    uint64_t saved_deadline = ho.entry->deadline_us;
    hf.tcp_flags = 0x11; /* FIN|ACK */
    hp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 1000300ULL); hp.facts = &hf;
    assert(product_flow_entry_observe(hpool, &ha, &hp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.tracker.timeout == PRODUCT_CT_TIMEOUT_TCP_CLOSING);
    assert(product_flow_runtime_set_deadline(hpool, hslot, 1, hinc, 1000300ULL + 5000000ULL, ho.tracker.timeout) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    uint64_t fin_deadline = ho.entry->deadline_us;
    assert(ho.entry->timeout_class == PRODUCT_CT_TIMEOUT_TCP_CLOSING && fin_deadline < saved_deadline);
    assert(product_flow_entry_restore_tcp_state(hpool, hslot, 1, hinc, &saved_tcp, saved_tclass, saved_deadline) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->timeout_class == PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED && ho.entry->deadline_us == saved_deadline);
    /* Advance past fin_deadline (but before saved_deadline): heap MUST NOT prematurely expire this flow! */
    uint32_t expired_cnt = 99;
    assert(product_flow_runtime_run_due(hpool, fin_deadline + 1000ULL, 16, &expired_cnt) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(expired_cnt == 0 && product_flow_entry_pool_active_count(hpool) == 1);

    /* P1-3b: Ordinary non-FIN TCP ACK/data packet also mutates CT state and refreshes deadline;
     *        restoring MUST undo both tracker progress and the refreshed deadline in the timer heap! */
    saved_tcp = ho.entry->protocol_state.tcp;
    saved_tclass = (product_ct_timeout_t)ho.entry->timeout_class;
    saved_deadline = ho.entry->deadline_us;
    hf.tcp_flags = 0x18; hf.tcp_sequence = 101; hf.transport_length = 20U + 100U;
    hp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 152, 1005000ULL); hp.facts = &hf;
    assert(product_flow_entry_observe(hpool, &ha, &hp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(product_flow_runtime_set_deadline(hpool, hslot, 1, hinc, 1005000ULL + 300000000ULL, ho.tracker.timeout) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->deadline_us > saved_deadline);
    assert(memcmp(&ho.entry->protocol_state.tcp, &saved_tcp, sizeof(saved_tcp)) != 0);
    assert(product_flow_entry_restore_tcp_state(hpool, hslot, 1, hinc, &saved_tcp, saved_tclass, saved_deadline) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->deadline_us == saved_deadline);
    assert(memcmp(&ho.entry->protocol_state.tcp, &saved_tcp, sizeof(saved_tcp)) == 0);
    /* Reset transport_length for subsequent HTTP/SOCKS tests */
    hf.transport_length = 20U;

    /* P1-5: Coalesced HTTP requests (scoped a.example + unscoped b.example) in ONE TCP segment:
     *       Snapshot BEFORE identify -> identify parses both a.example & b.example -> SCOPE rejects ->
     *       restore snapshot -> retry MUST replay a.example (cannot skip to b.example)! */
    static const char coalesced[] =
      "GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n"
      "GET /b HTTP/1.1\r\nHost: b.example\r\n\r\n";
    product_flow_http_snapshot_t *hsnap = calloc(1, sizeof(*hsnap));
    assert(hsnap != NULL);
    product_flow_http_snapshot_capture(ho.entry, hsnap);
    assert(hsnap->valid == 1);
    hf.tcp_flags = 0x18; hf.tcp_sequence = 101;
    hf.transport_length = 20U + (uint16_t)(sizeof(coalesced) - 1);
    assert(product_flow_entry_identify(hpool, hslot, 1, hinc, &hf, (const uint8_t *)coalesced, (uint32_t)(sizeof(coalesced) - 1)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->cold != NULL && ho.entry->cold->http.pending_count == 2);
    assert(ho.entry->cold->pending[0].name_length == 9 && memcmp(ho.entry->cold->pending[0].name, "a.example", 9) == 0);
    assert(ho.entry->cold->pending[1].name_length == 9 && memcmp(ho.entry->cold->pending[1].name, "b.example", 9) == 0);
    /* SCOPE rejected coalesced segment -> restore parser progress! */
    assert(product_flow_http_snapshot_restore(hpool, hslot, 1, hinc, hsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->cold == NULL && ho.entry->http_mode == 0);
    /* Retransmit the same segment -> a.example MUST be re-parsed as pending[0] (NOT skipped as old bytes)! */
    assert(product_flow_entry_identify(hpool, hslot, 1, hinc, &hf, (const uint8_t *)coalesced, (uint32_t)(sizeof(coalesced) - 1)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert(ho.entry->cold != NULL && ho.entry->cold->http.pending_count == 2);
    assert(ho.entry->cold->pending[0].name_length == 9 && memcmp(ho.entry->cold->pending[0].name, "a.example", 9) == 0);
    assert(ho.entry->cold->pending[1].name_length == 9 && memcmp(ho.entry->cold->pending[1].name, "b.example", 9) == 0);

    /* P1-5b: SOCKS5 transactional rollback on a fresh flow (client greeting + CONNECT a.example) */
    {
      product_packet_facts_t sf = facts(PRODUCT_FLOW_ENTRY_FAMILY_IPV4, PRODUCT_FLOW_ENTRY_PROTOCOL_TCP, 1080);
      sf.source_port = 42001;
      product_owner_assignment_t sa, srep;
      assert(product_owner_assign(&layout, &sf, &sa) == PRODUCT_PACKET_OK);
      sa.execution_owner = ha.execution_owner;
      srep = sa; srep.source_is_a = !sa.source_is_a;
      product_flow_entry_observation_t so = {0};
      product_flow_entry_packet_t sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 60, 2000000ULL);
      sf.tcp_flags = 0x02; sf.tcp_sequence = 300; sp.facts = &sf;
      assert(product_flow_entry_observe(hpool, &sa, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      uint32_t sslot = so.slot; uint64_t sinc = so.entry->incarnation;
      product_packet_facts_t srf = sf;
      memcpy(srf.source_address, sf.destination_address, 16);
      memcpy(srf.destination_address, sf.source_address, 16);
      srf.source_port = sf.destination_port; srf.destination_port = sf.source_port;
      srf.tcp_flags = 0x12; srf.tcp_sequence = 700; srf.tcp_acknowledgment = 301;
      sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 60, 2000100ULL); sp.facts = &srf;
      assert(product_flow_entry_observe(hpool, &srep, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      sf.tcp_flags = 0x10; sf.tcp_sequence = 301; sf.tcp_acknowledgment = 701;
      sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 2000200ULL); sp.facts = &sf;
      assert(product_flow_entry_observe(hpool, &sa, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      static const uint8_t s5_greet[] = { 0x05, 0x01, 0x00 };
      static const uint8_t s5_srv[]   = { 0x05, 0x00 };
      static const uint8_t s5_req[]   = { 0x05, 0x01, 0x00, 0x03, 9, 'a','.','e','x','a','m','p','l','e', 0x01, 0xbb };
      sf.tcp_flags = 0x18; sf.tcp_sequence = 301; sf.transport_length = 20U + sizeof(s5_greet);
      sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52 + sizeof(s5_greet), 2000300ULL); sp.facts = &sf;
      assert(product_flow_entry_observe(hpool, &sa, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_entry_identify(hpool, sslot, 1, sinc, &sf, s5_greet, sizeof(s5_greet)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      srf.tcp_flags = 0x18; srf.tcp_sequence = 701; srf.tcp_acknowledgment = 301U + sizeof(s5_greet);
      srf.transport_length = 20U + sizeof(s5_srv);
      sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 52 + sizeof(s5_srv), 2000400ULL); sp.facts = &srf;
      assert(product_flow_entry_observe(hpool, &srep, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_entry_identify(hpool, sslot, 1, sinc, &srf, s5_srv, sizeof(s5_srv)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      /* Snapshot right BEFORE SOCKS5 CONNECT target segment */
      product_flow_http_snapshot_capture(so.entry, hsnap);
      assert(hsnap->valid == 1);
      sf.tcp_sequence = 301U + sizeof(s5_greet); sf.tcp_acknowledgment = 701U + sizeof(s5_srv);
      sf.transport_length = 20U + sizeof(s5_req);
      sp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52 + sizeof(s5_req), 2000500ULL); sp.facts = &sf;
      assert(product_flow_entry_observe(hpool, &sa, &sp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &so) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_entry_identify(hpool, sslot, 1, sinc, &sf, s5_req, sizeof(s5_req)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(so.entry->http_mode == PRODUCT_HTTP_SOCKS && so.entry->cold != NULL);
      assert(so.entry->cold->http.pending_count == 1 && so.entry->cold->pending[0].name_length == 9
             && memcmp(so.entry->cold->pending[0].name, "a.example", 9) == 0);
      /* SCOPE rejects SOCKS5 CONNECT -> restore -> retry MUST re-parse a.example! */
      assert(product_flow_http_snapshot_restore(hpool, sslot, 1, sinc, hsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(so.entry->cold == NULL || so.entry->cold->http.pending_count == 0);
      assert(product_flow_entry_identify(hpool, sslot, 1, sinc, &sf, s5_req, sizeof(s5_req)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(so.entry->http_mode == PRODUCT_HTTP_SOCKS && so.entry->cold != NULL);
      assert(so.entry->cold->http.pending_count == 1 && so.entry->cold->pending[0].name_length == 9
             && memcmp(so.entry->cold->pending[0].name, "a.example", 9) == 0);
    }

    /* Neon P1-2: Existing established TCP flow receiving partial TLS ClientHello (triggers SNI
     * reassembly with 5s sni.deadline_us and allocates non-HTTP entry->cold) then hitting SCOPE
     * DROP MUST release entry->cold, restore entry->recog->sni, reschedule pool->heap BEFORE restoring
     * TCP state, and NOT prematurely expire 5s later in product_flow_runtime_run_due! */
    {
      product_packet_facts_t tf = facts(4, 6, 443);
      tf.source_port = 43001;
      product_owner_assignment_t ta = assign(tf), trep = reverse(tf);
      product_flow_runtime_t *spool = NULL;
      assert(product_flow_runtime_create(&spool, ta.execution_owner, 2, 1, 16) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      product_flow_entry_observation_t to = {0};
      product_flow_entry_packet_t tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 60, 5000000ULL);
      tf.tcp_flags = 0x02; tf.tcp_sequence = 500; tp.facts = &tf;
      assert(product_flow_entry_observe(spool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      uint32_t tslot = to.slot; uint64_t tinc = to.entry->incarnation;
      product_packet_facts_t trf = tf;
      memcpy(trf.source_address, tf.destination_address, 16);
      memcpy(trf.destination_address, tf.source_address, 16);
      trf.source_port = tf.destination_port; trf.destination_port = tf.source_port;
      trf.tcp_flags = 0x12; trf.tcp_sequence = 900; trf.tcp_acknowledgment = 501;
      tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 60, 5000100ULL); tp.facts = &trf;
      assert(product_flow_entry_observe(spool, &trep, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      tf.tcp_flags = 0x10; tf.tcp_sequence = 501; tf.tcp_acknowledgment = 901;
      tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 5000200ULL); tp.facts = &tf;
      assert(product_flow_entry_observe(spool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_runtime_set_deadline(spool, tslot, 1, tinc, 5000200ULL + 300000000ULL, PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(to.entry->cold == NULL && product_flow_sni(to.entry)->deadline_us == 0);
      /* Capture BOTH snapshots before initial TLS ClientHello fragment */
      product_tcp_state_t saved_t_tcp = to.entry->protocol_state.tcp;
      product_ct_timeout_t saved_t_cls = (product_ct_timeout_t)to.entry->timeout_class;
      uint64_t saved_t_dl = to.entry->deadline_us;
      product_flow_http_snapshot_capture(to.entry, hsnap);
      assert(hsnap->valid == 1 && hsnap->had_direct_target == 0 && hsnap->had_non_http_cold == 0);
      /* Feed partial TLS 1.2 ClientHello (declares 200-byte record, delivers only 16 bytes -> triggers SNI reassembly + 5s deadline + cold alloc!) */
      static const uint8_t partial_tls[] = {
        0x16, 0x03, 0x01, 0x00, 0xc8, 0x01, 0x00, 0x00,
        0xc4, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd, 0xee
      };
      uint64_t t_tls = 5001000ULL;
      tf.tcp_flags = 0x18; tf.tcp_sequence = 501; tf.transport_length = 20U + sizeof(partial_tls);
      tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52 + sizeof(partial_tls), t_tls); tp.facts = &tf;
      assert(product_flow_entry_observe(spool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_entry_identify(spool, tslot, 1, tinc, &tf, partial_tls, sizeof(partial_tls)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(to.entry->cold != NULL && product_flow_sni(to.entry)->deadline_us == t_tls + PRODUCT_SNI_TIMEOUT_US);
      /* SCOPE rejects packet: restore HTTP/SNI snapshot BEFORE TCP CT/deadline */
      assert(product_flow_http_snapshot_restore(spool, tslot, 1, tinc, hsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(product_flow_entry_restore_tcp_state(spool, tslot, 1, tinc, &saved_t_tcp, saved_t_cls, saved_t_dl) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(to.entry->cold == NULL && product_flow_sni(to.entry)->deadline_us == 0 && product_flow_sni(to.entry)->bytes == 0);
      /* Advance timer wheel past t_tls + 5s SNI timeout -> MUST NOT prematurely kill established TCP flow! */
      uint32_t expired_cnt = 99;
      assert(product_flow_runtime_run_due(spool, t_tls + PRODUCT_SNI_TIMEOUT_US + 1000000ULL, 16, &expired_cnt) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(expired_cnt == 0);
      assert(product_flow_entry_pool_active_count(spool) == 1);
      assert(to.entry->in_use == 1 && to.entry->linked == 1);
      product_flow_runtime_destroy(spool);
    }
    /* Cut 3c: Hinted O(1) lookup/observe, prefetch hint slot, and identify_done CL-2 fast flag */
    {
      product_flow_runtime_t *cpool = NULL;
      assert(product_flow_runtime_create(&cpool, 0, 1, 1, 8) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      const product_worker_layout_t single_layout = {1, UINT64_C(0x6f776e65722d3137)};
      product_packet_facts_t uf = facts(4, 17, 41000);
      uf.l4_header_length = 8; uf.transport_length = 8;
      product_packet_facts_t ufb = facts(4, 17, 41001);
      ufb.l4_header_length = 8; ufb.transport_length = 8;
      product_owner_assignment_t ua, ub;
      assert(product_owner_assign(&single_layout, &uf, &ua) == PRODUCT_PACKET_OK);
      assert(product_owner_assign(&single_layout, &ufb, &ub) == PRODUCT_PACKET_OK);
      product_flow_entry_packet_t up = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 128, 7000000U);
      up.facts = &uf;
      product_flow_entry_observation_t uo;
      assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, UINT32_MAX, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.created == 1 && uo.entry != NULL);
      uint32_t slot_a = uo.slot;
      up.facts = &ufb;
      assert(product_flow_entry_observe_hinted(cpool, &ub, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, 9999U, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.created == 1 && uo.slot != slot_a);
      uint32_t slot_b = uo.slot;
      /* Valid hint hits O(1); wrong-slot hint safely falls back to find_entry */
      uint32_t found = UINT32_MAX;
      assert(product_flow_entry_current_hinted(cpool, &ua, 1, 7000100ULL, slot_a, &found) != NULL && found == slot_a);
      assert(product_flow_entry_current_hinted(cpool, &ua, 1, 7000100ULL, slot_b, &found) != NULL && found == slot_a);
      assert(product_flow_entry_current_hinted(cpool, &ua, 1, 7000100ULL, 9999U, &found) != NULL && found == slot_a);
      up.facts = &uf;
      assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a);
      assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_b, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a);
      /* Cut 3e: product_flow_entry_observe_verified fast-path + mismatch fallbacks */
      uint64_t inc_a = uo.entry->incarnation;
      assert(product_flow_direct_target(uo.entry) == 0);
      assert(product_flow_entry_observe_verified(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, inc_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a && uo.entry->incarnation == inc_a);
      /* Stale incarnation falls back cleanly to find_entry_hinted and still finds slot_a */
      assert(product_flow_entry_observe_verified(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, inc_a + 999ULL, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a && uo.entry->incarnation == inc_a);
      /* Cross-flow assignment mismatch (ub passed with slot_a/inc_a) MUST NOT alias slot_a */
      up.facts = &ufb;
      assert(product_flow_entry_observe_verified(cpool, &ub, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, inc_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_b);
      /* Out-of-bounds verified_slot and verified_incarnation==0 fall back cleanly */
      up.facts = &uf;
      assert(product_flow_entry_observe_verified(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, 9999U, inc_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a && uo.entry->incarnation == inc_a);
      assert(product_flow_entry_observe_verified(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, 0ULL, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.reused == 1 && uo.slot == slot_a && uo.entry->incarnation == inc_a);
      /* Drive UDP recognition to packet-budget stop -> entry->http.identify_done flips to 1 */
      static const uint8_t payload[16] = { 0x01, 0x02, 0x03, 0x04 };
      uf.transport_length = 8U + sizeof(payload);
      up.facts = &uf;
      for (unsigned k = 0; k < PRODUCT_LPI_MAX_ATTEMPTS + 2U; ++k) {
        assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(product_flow_entry_identify(cpool, slot_a, 1, uo.entry->incarnation, &uf, payload, sizeof(payload)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      }
      assert(uo.entry->http.identify_done == 1U);
      assert(product_flow_entry_is_identify_done(uo.entry) == 1);
      assert(product_flow_sni(uo.entry)->deadline_us == 0);
      assert(product_flow_scheduled_deadline(uo.entry) == uo.entry->deadline_us);
      /* Cut 7a: one-shot ct_fastpath_promoted lifecycle, dedup, DROP reset, policy rev reset & pool reset */
      assert(uo.entry->http.ct_fastpath_promoted == 0U);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation ^ 1ULL) == 0);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation) == 1);
      assert(uo.entry->http.ct_fastpath_promoted == 1U);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation) == 0);
      /* Advance from bootstrap rev 0 -> rev 1 resets ct_fastpath_promoted */
      up.policy.revision = 1; up.policy.snapshot_hash = 0x1111ULL;
      assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.revision_invalidated == 1U && uo.entry->http.ct_fastpath_promoted == 0U);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation) == 1);
      /* DROP decision clears ct_fastpath_promoted */
      assert(product_flow_entry_set_decision(cpool, uo.entry, &up.policy, PRODUCT_FLOW_ENTRY_DECISION_DROP, 11, 22) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.entry->http.ct_fastpath_promoted == 0U);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation) == 1);
      /* Pool-wide reset (CLI/barrier epoch reset) clears ct_fastpath_promoted */
      product_flow_runtime_reset_ct_fastpath(cpool);
      assert(uo.entry->http.ct_fastpath_promoted == 0U);
      assert(product_flow_entry_mark_ct_fastpath_promoted(cpool, slot_a, uo.entry->incarnation) == 1);
      /* Policy revision advance clears ct_fastpath_promoted */
      up.policy.revision = 2; up.policy.snapshot_hash = 0x2222ULL;
      assert(product_flow_entry_observe_hinted(cpool, &ua, &up, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, slot_a, &uo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
      assert(uo.revision_invalidated == 1U && uo.entry->http.ct_fastpath_promoted == 0U);
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
      /* Verify 3-stage wave prefetch (bucket -> index -> match -> state) unconditionally hits */
      product_flow_runtime_prefetch_bucket(cpool, ua.canonical_hash);
      uint32_t idx_a = product_flow_runtime_prefetch_index_slot(cpool, ua.canonical_hash);
      assert(idx_a != UINT32_MAX);
      uint32_t hint_a = product_flow_runtime_match_index_slot(cpool, idx_a, ua.canonical_hash);
      assert(hint_a == slot_a);
      assert(product_flow_runtime_prefetch_hint_slot(cpool, ua.canonical_hash) == slot_a);
      assert(product_flow_runtime_match_index_slot(cpool, idx_a, ua.canonical_hash ^ 1ULL) == UINT32_MAX);
      product_flow_runtime_prefetch_slot_state(cpool, hint_a);
      assert(product_flow_runtime_prefetch_index_slot(NULL, ua.canonical_hash) == UINT32_MAX);
      assert(product_flow_runtime_prefetch_hint_slot(NULL, ua.canonical_hash) == UINT32_MAX);
#endif
      /* P2-3: Unlinked/closing slot (in_use==1 && linked==0) MUST be rejected by find_entry_hinted */
      {
        product_flow_runtime_t *epool = NULL;
        assert(product_flow_runtime_create(&epool, 0, 1, 1, 8) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(product_flow_runtime_set_end_callback(epool, record_uid_replacement, NULL) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        product_flow_entry_observation_t eo = {0};
        product_flow_entry_packet_t ep = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 64, 7000000ULL);
        ep.facts = &uf;
        assert(product_flow_entry_observe(epool, &ua, &ep, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &eo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        uint32_t eslot = eo.slot; uint64_t einc = eo.entry->incarnation;
        assert(product_flow_runtime_close(epool, eslot, 1, einc, PRODUCT_FLOW_END_REPLACED) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(product_flow_runtime_entry(epool, eslot)->in_use == 1 && product_flow_runtime_entry(epool, eslot)->linked == 0);
        assert(product_flow_entry_current_hinted(epool, &ua, 1, 7000200ULL, eslot, &found) == NULL && found == UINT32_MAX);
        /* observe_verified must NOT hit unlinked/closing slot with matching incarnation */
        ep.timestamp = 7000210ULL;
        assert(product_flow_entry_observe_verified(epool, &ua, &ep, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, eslot, einc, &eo) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(eo.created == 1 && eo.slot != eslot && eo.entry->incarnation != einc);
        assert(product_flow_runtime_release_end(epool, eslot, 1, einc, PRODUCT_FLOW_END_REPLACED) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        product_flow_runtime_destroy(epool);
      }
      /* P2-3: TCP non-HTTP flow reaches identify_done==1, then snapshot_restore resets it 1 -> 0 */
      {
        product_packet_facts_t tf = facts(4, 6, 8443);
        tf.source_port = 44001;
        product_owner_assignment_t ta, trep;
        assert(product_owner_assign(&single_layout, &tf, &ta) == PRODUCT_PACKET_OK);
        product_packet_facts_t trf = tf;
        memcpy(trf.source_address, tf.destination_address, 16);
        memcpy(trf.destination_address, tf.source_address, 16);
        trf.source_port = tf.destination_port; trf.destination_port = tf.source_port;
        assert(product_owner_assign(&single_layout, &trf, &trep) == PRODUCT_PACKET_OK);
        product_flow_entry_observation_t to = {0};
        product_flow_entry_packet_t tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 60, 8000000ULL);
        tf.tcp_flags = 0x02; tf.tcp_sequence = 100; tp.facts = &tf;
        assert(product_flow_entry_observe(cpool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        uint32_t tslot = to.slot; uint64_t tinc = to.entry->incarnation;
        trf.tcp_flags = 0x12; trf.tcp_sequence = 200; trf.tcp_acknowledgment = 101;
        tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 60, 8000100ULL); tp.facts = &trf;
        assert(product_flow_entry_observe(cpool, &trep, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        tf.tcp_flags = 0x10; tf.tcp_sequence = 101; tf.tcp_acknowledgment = 201;
        tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 8000200ULL); tp.facts = &tf;
        assert(product_flow_entry_observe(cpool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        /* Capture snapshot before driving non-HTTP binary payload to stop */
        product_flow_http_snapshot_capture(to.entry, hsnap);
        assert(to.entry->http.identify_done == 0U);
        static const uint8_t bin_pay[24] = { 0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44 };
        tf.tcp_flags = 0x18; tf.transport_length = 20U + sizeof(bin_pay);
        for (unsigned k = 0; k < PRODUCT_LPI_MAX_ATTEMPTS + 2U; ++k) {
          tf.tcp_sequence = 101U + k * (uint32_t)sizeof(bin_pay);
          tp = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52 + sizeof(bin_pay), 8001000ULL + k * 100ULL);
          tp.facts = &tf;
          assert(product_flow_entry_observe(cpool, &ta, &tp, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &to) == PRODUCT_FLOW_ENTRY_STATUS_OK);
          assert(product_flow_entry_identify(cpool, tslot, 1, tinc, &tf, bin_pay, sizeof(bin_pay)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        }
        assert(to.entry->http_mode == PRODUCT_HTTP_NOT_HTTP);
        assert(to.entry->http.identify_done == 1U && product_flow_entry_is_identify_done(to.entry) == 1);
        /* Rollback via product_flow_http_snapshot_restore MUST clear identify_done 1 -> 0 */
        assert(product_flow_http_snapshot_restore(cpool, tslot, 1, tinc, hsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(to.entry->http.identify_done == 0U && product_flow_entry_is_identify_done(to.entry) == 0);
      }
      /* P2-3: TCP HTTP direct-target flow MUST keep identify_done==0 even after LPI+SNI stop */
      {
        product_packet_facts_t hf2 = facts(4, 6, 8080);
        hf2.source_port = 44002;
        product_owner_assignment_t ha2, hrep2;
        assert(product_owner_assign(&single_layout, &hf2, &ha2) == PRODUCT_PACKET_OK);
        product_packet_facts_t hrf2 = hf2;
        memcpy(hrf2.source_address, hf2.destination_address, 16);
        memcpy(hrf2.destination_address, hf2.source_address, 16);
        hrf2.source_port = hf2.destination_port; hrf2.destination_port = hf2.source_port;
        assert(product_owner_assign(&single_layout, &hrf2, &hrep2) == PRODUCT_PACKET_OK);
        product_flow_entry_observation_t ho2 = {0};
        product_flow_entry_packet_t hp2 = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 60, 9000000ULL);
        hf2.tcp_flags = 0x02; hf2.tcp_sequence = 500; hp2.facts = &hf2;
        assert(product_flow_entry_observe(cpool, &ha2, &hp2, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho2) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        uint32_t hslot2 = ho2.slot; uint64_t hinc2 = ho2.entry->incarnation;
        hrf2.tcp_flags = 0x12; hrf2.tcp_sequence = 600; hrf2.tcp_acknowledgment = 501;
        hp2 = packet(PRODUCT_FLOW_ENTRY_DIRECTION_INPUT, 60, 9000100ULL); hp2.facts = &hrf2;
        assert(product_flow_entry_observe(cpool, &hrep2, &hp2, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho2) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        hf2.tcp_flags = 0x10; hf2.tcp_sequence = 501; hf2.tcp_acknowledgment = 601;
        hp2 = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52, 9000200ULL); hp2.facts = &hf2;
        assert(product_flow_entry_observe(cpool, &ha2, &hp2, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho2) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        static const uint8_t http_req[] = "GET http://keep.example/ HTTP/1.1\r\nHost: keep.example\r\n\r\n";
        hf2.tcp_flags = 0x18; hf2.transport_length = 20U + (uint16_t)(sizeof(http_req) - 1U);
        for (unsigned k = 0; k < PRODUCT_LPI_MAX_ATTEMPTS + 2U; ++k) {
          hf2.tcp_sequence = 501U + k * (uint32_t)(sizeof(http_req) - 1U);
          hp2 = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 52 + (sizeof(http_req) - 1U), 9001000ULL + k * 100ULL);
          hp2.facts = &hf2;
          assert(product_flow_entry_observe(cpool, &ha2, &hp2, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho2) == PRODUCT_FLOW_ENTRY_STATUS_OK);
          assert(product_flow_entry_identify(cpool, hslot2, 1, hinc2, &hf2, http_req, sizeof(http_req) - 1U) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        }
        assert(ho2.entry->http_mode == PRODUCT_HTTP_ACTIVE);
        assert(product_flow_lpi(ho2.entry)->stop_reason != 0 && product_flow_sni(ho2.entry)->stop != 0);
        assert(ho2.entry->http.identify_done == 0U && product_flow_entry_is_identify_done(ho2.entry) == 0);
        /* Cut 6c-fix P1-2: bounded GSO capture (avail < wire) MUST inspect prefix and mark stream gap unavailable. */
        {
          uint8_t gso_prefix[4040];
          static const char gso_hdr[] =
            "POST /upload HTTP/1.1\r\nHost: blocked.gso.example\r\nContent-Length: 9000\r\n\r\n";
          memcpy(gso_prefix, gso_hdr, sizeof(gso_hdr) - 1U);
          memset(gso_prefix + (sizeof(gso_hdr) - 1U), 'B', sizeof(gso_prefix) - (sizeof(gso_hdr) - 1U));
          hf2.is_gso = 1;
          hf2.tcp_flags = 0x18;
          hf2.tcp_sequence = 501U + (PRODUCT_LPI_MAX_ATTEMPTS + 2U) * (uint32_t)(sizeof(http_req) - 1U);
          hf2.transport_length = 20U + 9080U;
          hp2 = packet(PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT, 40U + 9080U, 9005000ULL);
          hp2.facts = &hf2;
          assert(product_flow_entry_observe(cpool, &ha2, &hp2, PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, &ho2) == PRODUCT_FLOW_ENTRY_STATUS_OK);
          assert(product_flow_entry_identify(cpool, hslot2, 1, hinc2, &hf2, gso_prefix, sizeof(gso_prefix)) == PRODUCT_FLOW_ENTRY_STATUS_OK);
          assert(ho2.entry->http_state->pending_count == 1);
          assert(ho2.entry->cold->pending[0].kind == PRODUCT_HTTP_TARGET_NAME);
          assert(strcmp(ho2.entry->cold->pending[0].name, "blocked.gso.example") == 0);
          /* Unseen tail past 4040 B marks parser unavailable so later keep-alive never reuses stale current. */
          assert(ho2.entry->http_state->unavailable == 1);
          /* Non-GSO truncated payload MUST still return INVALID_PACKET. */
          hf2.is_gso = 0;
          assert(product_flow_entry_identify(cpool, hslot2, 1, hinc2, &hf2, gso_prefix, sizeof(gso_prefix)) == PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET);
        }
      }
      /* Cut 3d: product_owner_assign fast modulo parity across worker_count=1, power-of-2, non-power-of-2 */
      {
        const uint32_t wcounts[] = { 1U, 2U, 3U, 4U, 5U, 8U, 12U, 16U };
        for (size_t wi = 0; wi < sizeof(wcounts) / sizeof(wcounts[0]); ++wi) {
          product_worker_layout_t wl = { wcounts[wi], UINT64_C(0x6f776e65722d3137) };
          product_owner_assignment_t wa;
          assert(product_owner_assign(&wl, &uf, &wa) == PRODUCT_PACKET_OK);
          assert(wa.execution_owner == (uint16_t)(wa.canonical_hash % wcounts[wi]));
        }
      }
      /* Cut 4a: lazy recog slab lifecycle (NULL until identify/close, LIFO recycle, zeroed on reuse) */
      {
        assert(sizeof(product_flow_entry_t) == 256);
        assert(offsetof(product_flow_entry_t, canonical_hash) < 192);
        assert(offsetof(product_flow_entry_t, key) == 192);
        product_flow_runtime_t *rpool = NULL;
        assert(product_flow_runtime_create(&rpool, 0, 1, 88, 2) == 0);
        uint64_t r_ended = 0;
        assert(product_flow_runtime_set_end_callback(rpool, record_any_end, &r_ended) == 0);
        product_packet_facts_t rf = uf;
        rf.source_port = 52001; rf.destination_port = 443;
        rf.transport_length = 8 + 4; rf.packet_length = 20 + 8 + 4;
        product_owner_assignment_t ra;
        assert(product_owner_assign(&single_layout, &rf, &ra) == PRODUCT_PACKET_OK);
        product_flow_entry_packet_t rp = {
          .facts = &rf, .policy = { 88, 1, 9 }, .uid = 17,
          .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
          .packet_bytes = rf.packet_length, .timestamp = 1000
        };
        product_flow_entry_observation_t ro;
        assert(product_flow_entry_observe(rpool, &ra, &rp, 0, &ro) == 0 && ro.created);
        /* Pure observe never acquires recog slab; read-only accessors return zeroed sentinel */
        assert(ro.entry->recog == NULL);
        assert(product_flow_sni(ro.entry)->stop == 0 && product_flow_lpi(ro.entry)->stop_reason == 0);
        assert(product_flow_entry_is_identify_done(ro.entry) == 0);
        static const uint8_t rpay[4] = { 0xfb, 0xfa, 0xed, 0xff };
        assert(product_flow_entry_identify(rpool, ro.slot, 88, ro.entry->incarnation, &rf, rpay, sizeof(rpay)) == 0);
        assert(ro.entry->recog != NULL);
        const product_flow_recog_t *first_recog = ro.entry->recog;
        assert(product_flow_lpi(ro.entry)->attempts == 1);
        uint64_t rinc = ro.entry->incarnation;
        assert(product_flow_runtime_close(rpool, ro.slot, 88, rinc, PRODUCT_FLOW_END_CLOSED) == 0);
        assert(r_ended == rinc);
        assert(product_flow_lpi(ro.entry)->stop_reason == PRODUCT_LPI_STOP_FLOW_END);
        assert(product_flow_runtime_release_end(rpool, ro.slot, 88, rinc, PRODUCT_FLOW_END_CLOSED) == 0);
        /* Next flow reuses recycled recog slab with cleanly zeroed state */
        rp.timestamp = 2000;
        assert(product_flow_entry_observe(rpool, &ra, &rp, 0, &ro) == 0 && ro.created);
        assert(ro.entry->recog == NULL);
        assert(product_flow_entry_identify(rpool, ro.slot, 88, ro.entry->incarnation, &rf, rpay, sizeof(rpay)) == 0);
        assert(ro.entry->recog == first_recog);
        assert(product_flow_lpi(ro.entry)->attempts == 1 && product_flow_lpi(ro.entry)->stop_reason == 0);
        product_flow_runtime_destroy(rpool);
        rpool = NULL;

        /* P2-4(1..5): recog==NULL early close, pure TCP ACK, run_due expiry,
         * HTTP snapshot capture/restore with recog==NULL & post-identify recog,
         * and full-capacity flush + full-capacity re-acquire without abort(). */
        assert(product_flow_runtime_create(&rpool, 0, 1, 89, 2) == 0);
        r_ended = 0;
        assert(product_flow_runtime_set_end_callback(rpool, record_any_end, &r_ended) == 0);

        /* (1) Early close on recog == NULL publishes FLOW_END & recycles cleanly */
        product_flow_entry_packet_t ep = {
          .facts = &rf, .policy = { 89, 1, 9 }, .uid = 17,
          .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
          .packet_bytes = rf.packet_length, .timestamp = 1000
        };
        assert(product_flow_entry_observe(rpool, &ra, &ep, 0, &ro) == 0 && ro.created);
        assert(ro.entry->recog == NULL);
        uint64_t einc = ro.entry->incarnation;
        assert(product_flow_runtime_close(rpool, ro.slot, 89, einc, PRODUCT_FLOW_END_CLOSED) == 0);
        assert(r_ended == einc);
        assert(ro.entry->recog == NULL);
        assert(product_flow_sni(ro.entry)->stop == PRODUCT_SNI_FLOW_END);
        assert(product_flow_lpi(ro.entry)->stop_reason == PRODUCT_LPI_STOP_FLOW_END);
        assert(product_flow_runtime_release_end(rpool, ro.slot, 89, einc, PRODUCT_FLOW_END_CLOSED) == 0);

        /* (2) Pure TCP ACK identify while recog == NULL keeps entry->recog == NULL
         * (4) HTTP snapshot capture + restore while recog == NULL keeps entry->recog == NULL;
         *     capture while recog == NULL + identify acquiring recog + restore zeroes sni/prefix */
        product_packet_facts_t tf0 = facts(4, 6, 443);
        tf0.source_port = 52101;
        tf0.tcp_flags = 0x10; /* pure ACK */
        tf0.transport_length = 20; tf0.l4_header_length = 20; tf0.packet_length = 40;
        product_owner_assignment_t ta0;
        assert(product_owner_assign(&single_layout, &tf0, &ta0) == PRODUCT_PACKET_OK);
        product_flow_entry_packet_t tp0 = {
          .facts = &tf0, .policy = { 89, 1, 9 }, .uid = 17,
          .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
          .packet_bytes = 40, .timestamp = 2000
        };
        assert(product_flow_entry_observe(rpool, &ta0, &tp0, 0, &ro) == 0 && ro.created);
        assert(ro.entry->recog == NULL);
        assert(product_flow_entry_identify(rpool, ro.slot, 89, ro.entry->incarnation, &tf0, NULL, 0) == 0);
        assert(ro.entry->recog == NULL);
        product_flow_http_snapshot_t *rsnap = calloc(1, sizeof(*rsnap));
        assert(rsnap != NULL);
        product_flow_http_snapshot_capture(ro.entry, rsnap);
        assert(rsnap->valid);
        assert(product_flow_http_snapshot_restore(rpool, ro.slot, 89, ro.entry->incarnation, rsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(ro.entry->recog == NULL);
        /* Now identify with TLS-like payload so recog is acquired, then rollback to pre-recog snap */
        static const uint8_t partial_tls[16] = { 0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c, 0x03, 0x03, 1, 2, 3, 4, 5 };
        tf0.transport_length = 20 + sizeof(partial_tls); tf0.packet_length = 20 + tf0.transport_length;
        assert(product_flow_entry_identify(rpool, ro.slot, 89, ro.entry->incarnation, &tf0, partial_tls, sizeof(partial_tls)) == 0);
        assert(ro.entry->recog != NULL && product_flow_sni(ro.entry)->deadline_us != 0);
        assert(product_flow_http_snapshot_restore(rpool, ro.slot, 89, ro.entry->incarnation, rsnap) == PRODUCT_FLOW_ENTRY_STATUS_OK);
        assert(ro.entry->recog != NULL && product_flow_sni(ro.entry)->deadline_us == 0 && product_flow_sni(ro.entry)->stop == 0);
        free(rsnap);

        /* (3) run_due expires a flow whose entry->recog == NULL */
        product_packet_facts_t uf2 = uf;
        uf2.source_port = 52202; uf2.destination_port = 5353;
        uf2.transport_length = 8 + 4; uf2.packet_length = 20 + 8 + 4;
        product_owner_assignment_t ua2;
        assert(product_owner_assign(&single_layout, &uf2, &ua2) == PRODUCT_PACKET_OK);
        product_flow_entry_packet_t up2 = {
          .facts = &uf2, .policy = { 89, 1, 9 }, .uid = 17,
          .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
          .packet_bytes = uf2.packet_length, .timestamp = 3000
        };
        product_flow_entry_observation_t uo2;
        assert(product_flow_entry_observe(rpool, &ua2, &up2, 0, &uo2) == 0 && uo2.created);
        assert(uo2.entry->recog == NULL);
        assert(product_flow_runtime_set_deadline(rpool, uo2.slot, 89, uo2.entry->incarnation,
                                                 5000, uo2.tracker.timeout) == 0);
        uint32_t closed_due = 0;
        assert(product_flow_runtime_run_due(rpool, 6000, 4, &closed_due) == 0 && closed_due == 1);
        assert(uo2.entry->end_reason == PRODUCT_FLOW_END_EXPIRED);
        assert(product_flow_runtime_release_end(rpool, uo2.slot, 89, uo2.entry->incarnation,
                                                PRODUCT_FLOW_END_EXPIRED) == 0);

        /* (5) Full-capacity recog fill -> flush() -> full-capacity re-acquire without abort() */
        assert(product_flow_runtime_flush(rpool) == 0);
        for (uint16_t k = 0; k < 2; ++k) {
          product_packet_facts_t kf = uf;
          kf.source_port = (uint16_t)(53000 + k); kf.destination_port = 443;
          kf.transport_length = 8 + 4; kf.packet_length = 20 + 8 + 4;
          product_owner_assignment_t ka;
          assert(product_owner_assign(&single_layout, &kf, &ka) == PRODUCT_PACKET_OK);
          product_flow_entry_packet_t kp = {
            .facts = &kf, .policy = { 89, 1, 9 }, .uid = 17,
            .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
            .packet_bytes = kf.packet_length, .timestamp = 10000 + k
          };
          assert(product_flow_entry_observe(rpool, &ka, &kp, 0, &ro) == 0 && ro.created);
          assert(product_flow_entry_identify(rpool, ro.slot, 89, ro.entry->incarnation, &kf, rpay, sizeof(rpay)) == 0);
          assert(ro.entry->recog != NULL);
        }
        assert(product_flow_runtime_flush(rpool) == 0);
        for (uint16_t k = 0; k < 2; ++k) {
          product_packet_facts_t kf = uf;
          kf.source_port = (uint16_t)(53100 + k); kf.destination_port = 443;
          kf.transport_length = 8 + 4; kf.packet_length = 20 + 8 + 4;
          product_owner_assignment_t ka;
          assert(product_owner_assign(&single_layout, &kf, &ka) == PRODUCT_PACKET_OK);
          product_flow_entry_packet_t kp = {
            .facts = &kf, .policy = { 89, 1, 9 }, .uid = 17,
            .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
            .packet_bytes = kf.packet_length, .timestamp = 20000 + k
          };
          assert(product_flow_entry_observe(rpool, &ka, &kp, 0, &ro) == 0 && ro.created);
          assert(product_flow_entry_identify(rpool, ro.slot, 89, ro.entry->incarnation, &kf, rpay, sizeof(rpay)) == 0);
          assert(ro.entry->recog != NULL);
        }
        product_flow_runtime_destroy(rpool);

        /* (6) Cut 5b: >=256 flows with cold+recog drain to 0 -> MADV_DONTNEED
         * reclaims demand-paged arenas and next allocation restarts cleanly at slot 0. */
        product_flow_runtime_t *mpool = NULL;
        assert(product_flow_runtime_create(&mpool, 0, 1, 91, 512) == 0);
        uint64_t m_ended = 0;
        assert(product_flow_runtime_set_end_callback(mpool, record_any_end, &m_ended) == 0);
        uint32_t m_slots[300];
        uint64_t m_incs[300];
        static const uint8_t partial_tls2[16] = {
          0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00,
          0x3c, 0x03, 0x03, 1, 2, 3, 4, 5
        };
        for (uint32_t k = 0; k < 300; ++k) {
          product_packet_facts_t mf = facts(4, 6, 443);
          mf.source_port = (uint16_t)(40000 + k);
          mf.tcp_flags = 0x18;
          mf.transport_length = 20 + sizeof(partial_tls2);
          mf.l4_header_length = 20;
          mf.packet_length = 20 + mf.transport_length;
          product_owner_assignment_t ma;
          assert(product_owner_assign(&single_layout, &mf, &ma) == PRODUCT_PACKET_OK);
          product_flow_entry_packet_t mp = {
            .facts = &mf, .policy = { 91, 1, 9 }, .uid = 17,
            .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
            .packet_bytes = mf.packet_length, .timestamp = 50000 + k
          };
          assert(product_flow_entry_observe(mpool, &ma, &mp, 0, &ro) == 0 && ro.created);
          assert(ro.slot == k);
          assert(product_flow_entry_identify(mpool, ro.slot, 91, ro.entry->incarnation,
                                             &mf, partial_tls2, sizeof(partial_tls2)) == 0);
          assert(ro.entry->recog != NULL && ro.entry->cold != NULL);
          m_slots[k] = ro.slot;
          m_incs[k] = ro.entry->incarnation;
        }
        for (uint32_t k = 0; k < 300; ++k) {
          assert(product_flow_runtime_close(mpool, m_slots[k], 91, m_incs[k],
                                            PRODUCT_FLOW_END_CLOSED) == 0);
          assert(product_flow_runtime_release_end(mpool, m_slots[k], 91, m_incs[k],
                                                  PRODUCT_FLOW_END_CLOSED) == 0);
        }
        assert(product_flow_entry_pool_active_count(mpool) == 0);
        /* Re-observe must restart cleanly at slot 0 with fresh zeroed state. */
        {
          product_packet_facts_t mf = facts(4, 6, 443);
          mf.source_port = 49999;
          mf.tcp_flags = 0x02;
          mf.transport_length = 20; mf.l4_header_length = 20; mf.packet_length = 40;
          product_owner_assignment_t ma;
          assert(product_owner_assign(&single_layout, &mf, &ma) == PRODUCT_PACKET_OK);
          product_flow_entry_packet_t mp = {
            .facts = &mf, .policy = { 91, 1, 9 }, .uid = 17,
            .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
            .packet_bytes = 40, .timestamp = 90000
          };
          assert(product_flow_entry_observe(mpool, &ma, &mp, 0, &ro) == 0 && ro.created);
          assert(ro.slot == 0 && ro.entry->recog == NULL && ro.entry->cold == NULL);
          assert(ro.entry->packets == 1 && ro.entry->end_reason == PRODUCT_FLOW_END_NONE);
        }
        assert(product_flow_runtime_flush(mpool) == 0);
        /* Direct-target HTTP end-retention drain reclamation (>= 32 http_ends). */
        {
          static const char http_req[] = "GET /drain HTTP/1.1\r\nHost: drain.example.test\r\n\r\n";
          uint32_t h_slots[40];
          uint64_t h_incs[40];
          for (uint32_t k = 0; k < 40; ++k) {
            product_packet_facts_t hf = facts(4, 6, 80);
            hf.source_port = (uint16_t)(52000 + k);
            hf.tcp_flags = 0x18;
            hf.transport_length = 20 + (uint32_t)(sizeof(http_req) - 1U);
            hf.l4_header_length = 20;
            hf.packet_length = 20 + hf.transport_length;
            product_owner_assignment_t ha;
            assert(product_owner_assign(&single_layout, &hf, &ha) == PRODUCT_PACKET_OK);
            product_flow_entry_packet_t hp = {
              .facts = &hf, .policy = { 91, 1, 9 }, .uid = 17,
              .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
              .packet_bytes = hf.packet_length, .timestamp = 95000 + k
            };
            assert(product_flow_entry_observe(mpool, &ha, &hp, 0, &ro) == 0 && ro.created);
            assert(product_flow_entry_identify(mpool, ro.slot, 91, ro.entry->incarnation,
                                               &hf, (const uint8_t *)http_req,
                                               sizeof(http_req) - 1U) == 0);
            assert(product_flow_direct_target(ro.entry) && ro.entry->http_state != NULL);
            h_slots[k] = ro.slot;
            h_incs[k] = ro.entry->incarnation;
          }
          for (uint32_t k = 0; k < 40; ++k) {
            assert(product_flow_runtime_close(mpool, h_slots[k], 91, h_incs[k],
                                              PRODUCT_FLOW_END_CLOSED) == 0);
            assert(product_flow_runtime_release_end(mpool, h_slots[k], 91, h_incs[k],
                                                    PRODUCT_FLOW_END_CLOSED) == 0);
          }
          assert(product_flow_entry_pool_active_count(mpool) == 0);
          /* Re-open a direct HTTP flow after http_ends MADV_DONTNEED reclaim. */
          {
            product_packet_facts_t hf = facts(4, 6, 80);
            hf.source_port = 52999;
            hf.tcp_flags = 0x18;
            hf.transport_length = 20 + (uint32_t)(sizeof(http_req) - 1U);
            hf.l4_header_length = 20;
            hf.packet_length = 20 + hf.transport_length;
            product_owner_assignment_t ha;
            assert(product_owner_assign(&single_layout, &hf, &ha) == PRODUCT_PACKET_OK);
            product_flow_entry_packet_t hp = {
              .facts = &hf, .policy = { 91, 1, 9 }, .uid = 17,
              .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
              .packet_bytes = hf.packet_length, .timestamp = 99000
            };
            assert(product_flow_entry_observe(mpool, &ha, &hp, 0, &ro) == 0 && ro.created);
            /* Active flow prevents idle arena reclaim. */
            assert(product_flow_runtime_reclaim_idle(mpool) == 0U);
            assert(product_flow_entry_identify(mpool, ro.slot, 91, ro.entry->incarnation,
                                               &hf, (const uint8_t *)http_req,
                                               sizeof(http_req) - 1U) == 0);
            assert(product_flow_runtime_close(mpool, ro.slot, 91, ro.entry->incarnation,
                                              PRODUCT_FLOW_END_CLOSED) == 0);
            assert(ro.entry->http_state != NULL && ro.entry->http_state->has_current);
            assert(product_flow_runtime_release_end(mpool, ro.slot, 91, ro.entry->incarnation,
                                                    PRODUCT_FLOW_END_CLOSED) == 0);
            /* Once active_entries == 0, reclaim returns >= 40 touched slots and then resets to 0. */
            assert(product_flow_runtime_reclaim_idle(mpool) >= 40U);
            assert(product_flow_runtime_reclaim_idle(mpool) == 0U);
          }
          assert(product_flow_runtime_flush(mpool) == 0);
        }
        product_flow_runtime_destroy(mpool);
      }
      product_flow_runtime_destroy(cpool);
    }
    free(hsnap);
    product_flow_runtime_destroy(hpool);
  }
  /* M-P1-4: Unlocked subject upgrade (0 -> A) AND unlocked subject transition (A -> B)
   * MUST update subject_id/subject_kind, invalidate cached decision & ct_fastpath_promoted,
   * and set observation.subject_upgraded = 1. Locked subject MUST NOT be overwritten. */
  {
    product_flow_runtime_t *spool = NULL;
    assert(product_flow_runtime_create(&spool, 0, 1, 88, 8) == 0);
    product_worker_layout_t slayout = { .worker_count = 1 };
    product_packet_facts_t sf = facts(4, 17, 443);
    sf.source_port = 51001;
    product_owner_assignment_t sa;
    assert(product_owner_assign(&slayout, &sf, &sa) == PRODUCT_PACKET_OK);
    product_flow_entry_observation_t so;
    product_flow_policy_identity_t spol = { 88, 1, 1 };
    /* 1. Create flow with subject_id = 0 (unlocked), commit cached decision + ct_fastpath_promoted. */
    product_flow_entry_packet_t sp0 = {
      .facts = &sf, .policy = spol, .uid = PRODUCT_FLOW_ENTRY_UID_UNKNOWN,
      .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
      .packet_bytes = sf.packet_length, .timestamp = 1000
    };
    assert(product_flow_entry_observe(spool, &sa, &sp0, 0, &so) == 0 && so.created);
    assert(product_flow_entry_set_decision(
      spool, so.entry, &spol, PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT, 42, 7) == 0);
    assert(product_flow_entry_mark_ct_fastpath_promoted(spool, so.slot, so.entry->incarnation) == 1);
    assert(so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT
           && so.entry->http.ct_fastpath_promoted == 1);
    /* 2. Upgrade unlocked subject 0 -> A (0xaaa1): MUST invalidate decision & ct_fastpath_promoted. */
    product_flow_entry_packet_t spA = sp0;
    spA.subject_id = 0xaaa1ULL;
    spA.subject_kind = 1U; /* UID */
    spA.subject_flags = 0U; /* unlocked */
    spA.timestamp = 1001;
    assert(product_flow_entry_observe(spool, &sa, &spA, 0, &so) == 0);
    assert(so.subject_upgraded == 1U);
    assert(so.entry->subject_id == 0xaaa1ULL && so.entry->subject_kind == 1U);
    assert(so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_NONE
           && so.entry->http.ct_fastpath_promoted == 0);
    /* 3. Re-commit decision, then switch unlocked subject A -> B (0xbbb2): MUST invalidate again! */
    assert(product_flow_entry_set_decision(
      spool, so.entry, &spol, PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT, 42, 7) == 0);
    assert(product_flow_entry_mark_ct_fastpath_promoted(spool, so.slot, so.entry->incarnation) == 1);
    product_flow_entry_packet_t spB = spA;
    spB.subject_id = 0xbbb2ULL;
    spB.subject_kind = 2U;
    spB.subject_flags = 0U;
    spB.timestamp = 1003;
    assert(product_flow_entry_observe(spool, &sa, &spB, 0, &so) == 0);
    assert(so.subject_upgraded == 1U);
    assert(so.entry->subject_id == 0xbbb2ULL && so.entry->subject_kind == 2U);
    assert(so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_NONE
           && so.entry->http.ct_fastpath_promoted == 0);
    /* 4. Lock subject C (0xccc3), commit decision, then verify D (0xddd4) does NOT overwrite locked subject. */
    product_flow_entry_packet_t spC = spB;
    spC.subject_id = 0xccc3ULL;
    spC.subject_kind = 3U;
    spC.subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
    spC.timestamp = 1004;
    assert(product_flow_entry_observe(spool, &sa, &spC, 0, &so) == 0);
    assert(so.subject_upgraded == 1U && so.entry->subject_id == 0xccc3ULL);
    assert(product_flow_entry_set_decision(
      spool, so.entry, &spol, PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT, 42, 7) == 0);
    product_flow_entry_packet_t spD = spC;
    spD.subject_id = 0xddd4ULL;
    spD.subject_flags = 0U;
    spD.timestamp = 1005;
    assert(product_flow_entry_observe(spool, &sa, &spD, 0, &so) == 0);
    assert(so.subject_upgraded == 0U && so.entry->subject_id == 0xccc3ULL
           && so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT);

    /* 5. Standards R7 P1-2: Same subject_id unlocked S -> LOCKED S (same kind):
     * MUST latch LOCKED while keeping cached decision, then reject later unlocked override. */
    product_packet_facts_t sf_same = facts(4, 17, 443);
    sf_same.source_port = 51002;
    product_owner_assignment_t sa_same;
    assert(product_owner_assign(&slayout, &sf_same, &sa_same) == PRODUCT_PACKET_OK);
    product_flow_entry_packet_t sp_same = {
      .facts = &sf_same, .policy = spol, .uid = 1000,
      .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
      .packet_bytes = sf_same.packet_length, .timestamp = 2000,
      .subject_id = 0xeee5ULL, .subject_kind = 1U, .subject_flags = 0U,
    };
    assert(product_flow_entry_observe(spool, &sa_same, &sp_same, 0, &so) == 0 && so.created);
    assert((so.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U);
    assert(product_flow_entry_set_decision(
      spool, so.entry, &spol, PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT, 55, 8) == 0);
    sp_same.subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
    sp_same.timestamp = 2001;
    assert(product_flow_entry_observe(spool, &sa_same, &sp_same, 0, &so) == 0);
    assert((so.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U);
    assert(so.subject_upgraded == 0U && so.entry->subject_id == 0xeee5ULL
           && so.entry->subject_kind == 1U
           && so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT);
    /* Subsequent unlocked different subject MUST NOT overwrite locked S. */
    sp_same.subject_id = 0xfff6ULL;
    sp_same.subject_flags = 0U;
    sp_same.timestamp = 2002;
    assert(product_flow_entry_observe(spool, &sa_same, &sp_same, 0, &so) == 0);
    assert(so.subject_upgraded == 0U && so.entry->subject_id == 0xeee5ULL);

    /* 6. Standards R7 P1-2: Same subject_id unlocked S (kind=1) -> LOCKED S (kind=2):
     * MUST latch LOCKED, update subject_kind, invalidate decision/ct_fastpath_promoted,
     * set subject_upgraded=1, and reject later unlocked override. */
    product_packet_facts_t sf_kind = facts(4, 17, 443);
    sf_kind.source_port = 51003;
    product_owner_assignment_t sa_kind;
    assert(product_owner_assign(&slayout, &sf_kind, &sa_kind) == PRODUCT_PACKET_OK);
    product_flow_entry_packet_t sp_kind = {
      .facts = &sf_kind, .policy = spol, .uid = 1000,
      .device_direction = PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
      .packet_bytes = sf_kind.packet_length, .timestamp = 3000,
      .subject_id = 0xeee7ULL, .subject_kind = 1U, .subject_flags = 0U,
    };
    assert(product_flow_entry_observe(spool, &sa_kind, &sp_kind, 0, &so) == 0 && so.created);
    assert(product_flow_entry_set_decision(
      spool, so.entry, &spol, PRODUCT_FLOW_ENTRY_DECISION_PASS_NEXT, 56, 9) == 0);
    assert(product_flow_entry_mark_ct_fastpath_promoted(spool, so.slot, so.entry->incarnation) == 1);
    sp_kind.subject_kind = 2U;
    sp_kind.subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
    sp_kind.timestamp = 3001;
    assert(product_flow_entry_observe(spool, &sa_kind, &sp_kind, 0, &so) == 0);
    assert((so.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U);
    assert(so.subject_upgraded == 1U && so.entry->subject_id == 0xeee7ULL
           && so.entry->subject_kind == 2U
           && so.entry->decision == PRODUCT_FLOW_ENTRY_DECISION_NONE
           && so.entry->http.ct_fastpath_promoted == 0U);
    sp_kind.subject_id = 0xfff8ULL;
    sp_kind.subject_flags = 0U;
    sp_kind.timestamp = 3002;
    assert(product_flow_entry_observe(spool, &sa_kind, &sp_kind, 0, &so) == 0);
    assert(so.subject_upgraded == 0U && so.entry->subject_id == 0xeee7ULL);
    product_flow_runtime_destroy(spool);
  }
  puts("S208/S209/S221 owner-local FlowRuntime, typed pool, TCP CT restore and HTTP rollback properties: PASS");
  return 0;
}
