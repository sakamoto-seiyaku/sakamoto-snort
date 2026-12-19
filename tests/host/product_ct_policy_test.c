/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_policy_types.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static product_packet_facts_t facts(unsigned family,unsigned protocol)
{
  product_packet_facts_t f={
    .l3_status=PRODUCT_PACKET_L3_COMPLETE,.l4_status=PRODUCT_PACKET_L4_COMPLETE,
    .ip_family=family,.protocol=protocol,.source_port=41000,.destination_port=443,
    .packet_length=40,.l4_header_length=20,.transport_length=20,.tcp_window=8192,
    .tcp_flags=2,.tcp_sequence=100,
  };
  f.source_address[15]=1;f.destination_address[15]=2;
  if(family==6) f.source_address[0]=f.destination_address[0]=0x20;
  return f;
}

static void reverse(product_packet_facts_t *f)
{
  uint8_t address[16];memcpy(address,f->source_address,16);
  memcpy(f->source_address,f->destination_address,16);
  memcpy(f->destination_address,address,16);
  uint16_t port=f->source_port;f->source_port=f->destination_port;f->destination_port=port;
}

static product_flow_entry_observation_t observe(product_flow_runtime_t *runtime,
  product_packet_facts_t *f, product_flow_policy_identity_t identity, unsigned device_direction)
{
  const product_worker_layout_t layout={1,123};
  product_owner_assignment_t assignment;
  assert(product_owner_assign(&layout,f,&assignment)==PRODUCT_PACKET_OK);
  product_flow_entry_packet_t packet={.facts=f,.policy=identity,.uid=17,
    .packet_bytes=f->packet_length,.device_direction=device_direction,.timestamp=1};
  product_flow_entry_observation_t observation;
  assert(product_flow_entry_observe(runtime,&assignment,&packet,0,&observation)==0);
  return observation;
}

static void flow_changes(unsigned family,unsigned protocol,unsigned first_device_direction)
{
  product_flow_runtime_t *runtime=NULL;
  assert(product_flow_runtime_create(&runtime,0,1,1,8)==0);
  product_flow_policy_identity_t identity={1,1,100};
  product_packet_facts_t f=facts(family,protocol);
  product_flow_entry_observation_t o=observe(runtime,&f,identity,first_device_direction);
  assert(o.created && o.tracker.facts.state==PRODUCT_CT_NEW);
  assert(o.tracker.facts.direction==PRODUCT_FLOW_DIRECTION_ORIG);
  uint64_t incarnation=o.entry->incarnation;
  assert(product_flow_entry_set_decision(runtime,o.entry,&identity,1,12,12)==0);

  reverse(&f);f.tcp_flags=18;f.tcp_sequence=500;f.tcp_acknowledgment=101;
  unsigned second_direction=first_device_direction==1?3:1;
  o=observe(runtime,&f,identity,second_direction);
  assert(o.reused && o.entry->incarnation==incarnation);
  assert(o.tracker.facts.state==PRODUCT_CT_ESTABLISHED && o.tracker.facts.direction==PRODUCT_FLOW_DIRECTION_REPLY);
  assert(product_flow_entry_set_decision(runtime,o.entry,&identity,2,11,11)==0);
  assert(o.entry->packets==2 && o.entry->side_packets[1]==1);

  /* A dropped reply is still observed: the following ORIG is established.
   * A policy replacement cannot clear the incarnation or the tracker state. */
  identity=(product_flow_policy_identity_t){1,2,200};
  assert(o.entry->incarnation==incarnation && o.entry->packets==2);
  reverse(&f);f.tcp_flags=16;f.tcp_sequence=101;f.tcp_acknowledgment=501;
  o=observe(runtime,&f,identity,first_device_direction);
  assert(o.revision_invalidated && o.entry->incarnation==incarnation && o.entry->packets==3);
  assert(o.tracker.facts.state==PRODUCT_CT_ESTABLISHED && o.tracker.facts.direction==PRODUCT_FLOW_DIRECTION_ORIG);
  assert(product_flow_entry_set_decision(runtime,o.entry,&identity,1,11,11)==0);
  assert(o.entry->incarnation==incarnation && o.entry->side_packets[0]==2);
  product_flow_runtime_destroy(runtime);
}

static void invalid_without_entry(void)
{
  product_flow_runtime_t *runtime=NULL;
  assert(product_flow_runtime_create(&runtime,0,1,1,1)==0);
  product_packet_facts_t f=facts(4,6);f.tcp_flags=18; /* Unsolicited SYN+ACK. */
  product_flow_entry_observation_t o=observe(runtime,&f,(product_flow_policy_identity_t){1,1,100},1);
  assert(!o.entry && o.tracker.facts.state==PRODUCT_CT_INVALID && o.tracker.facts.direction==0);
  assert(product_flow_runtime_snapshot(runtime).active_entries==0);
  product_flow_runtime_destroy(runtime);
}

int main(void)
{
  invalid_without_entry();
  for(unsigned family=4;family<=6;family+=2)
    for(unsigned protocol=6;protocol<=17;protocol+=11)
      for(unsigned direction=1;direction<=3;direction+=2)
        flow_changes(family,protocol,direction);
  puts("T07 CT flow tracker: both protocols/families/directions, invalid, policy revision lifecycle PASS");
}
