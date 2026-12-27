/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_fragment.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void ipv6_extensions(void)
{
  /* Hop-by-hop -> Fragment -> Destination Options -> UDP identity. */
  uint8_t packet[72] = {0x60};
  packet[5] = sizeof(packet) - 40;
  packet[6] = 0;
  packet[40] = 44;
  packet[48] = 60;
  packet[51] = 1;
  packet[55] = 7;
  packet[56] = 17;
  packet[64] = 0x12; packet[65] = 0x34;
  packet[66] = 0x56; packet[67] = 0x78;
  packet[69] = 8;
  product_fragment_piece_t piece;
  product_packet_facts_t facts;
  assert(product_fragment_parse(packet, sizeof(packet), &piece, &facts) == 1);
  assert(piece.header_length == 56 && piece.length == 16);
  assert(piece.key.protocol == 60 && facts.protocol == 17);
  assert(facts.source_port == 0x1234 && facts.destination_port == 0x5678);
  product_worker_layout_t layout={ .worker_count=2, .hash_seed=1 };
  product_owner_assignment_t assignment;
  assert(product_owner_assign(&layout,&facts,&assignment)==PRODUCT_PACKET_OK);
  uint8_t assembled[64];
  memcpy(assembled,packet,48);memcpy(assembled+48,packet+56,16);
  assembled[5]=24;assembled[40]=60;
  product_packet_ingress_t ingress={ .data=assembled, .length=sizeof(assembled),
    .origin_obligation_id=1 };
  product_packet_lease_t lease;
  assert(product_packet_admit_selected(&layout,&ingress,&assignment,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.transport_offset==56 && lease.facts.protocol==17);
  assert(lease.assignment.canonical_hash==assignment.canonical_hash);
  assert(product_packet_admit(&layout,&ingress,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.transport_offset==56 && lease.facts.protocol==17);
  assert(lease.assignment.canonical_hash==assignment.canonical_hash);
  /* Non-first payload must not be decoded as extension headers. */
  packet[51] = 9;
  memset(packet + 56, 255, 16);
  assert(product_fragment_parse(packet, sizeof(packet), &piece, &facts) == 1);
  assert(piece.offset == 8 && facts.l3_status == PRODUCT_PACKET_L3_UNAVAILABLE);
  packet[51] = 1;
  assert(product_fragment_parse(packet, sizeof(packet), &piece, &facts) == -1);
}

static void middle_duplicate(void)
{
  product_fragment_table_t table;
  assert(product_fragment_table_init(&table, 2, 4, 1000));
  product_fragment_piece_t p = { .key = { .family=4, .protocol=17 },
    .length=8, .more=1 };
  product_fragment_bundle_t out;
  product_owner_assignment_t owner = {0};
  assert(product_fragment_push(&table, &p, &owner, 0, &out) == PRODUCT_FRAGMENT_WAIT);
  p.offset=8; p.buffer_index=1;
  assert(product_fragment_push(&table, &p, NULL, 1, &out) == PRODUCT_FRAGMENT_WAIT);
  p.buffer_index=2;
  assert(product_fragment_push(&table, &p, NULL, 2, &out) == PRODUCT_FRAGMENT_WAIT);
  p.offset=16; p.more=0; p.buffer_index=3;
  assert(product_fragment_push(&table, &p, NULL, 3, &out) == PRODUCT_FRAGMENT_COMPLETE);
  assert(out.count==4 && out.total_length==24 && table.active==0);
  for (unsigned i=0;i<4;i++) assert(out.pieces[i].buffer_index==i);
  assert(out.pieces[0].selected && !out.pieces[1].selected);
  assert(out.pieces[2].selected && out.pieces[3].selected);
  product_fragment_table_destroy(&table);
}

static void capacity_and_retirement(void)
{
  product_fragment_table_t table;
  assert(product_fragment_table_init(&table, 65, 33, 1000));
  product_fragment_piece_t p = { .key = { .family=4, .protocol=17 },
    .offset=8, .length=8, .more=1 };
  product_fragment_bundle_t out;
  for (unsigned i=0;i<65;i++) {
    p.key.identification=i; p.buffer_index=i;
    assert(product_fragment_push(&table,&p,NULL,100,&out)==PRODUCT_FRAGMENT_WAIT);
  }
  p.key.identification=65; p.buffer_index=65;
  assert(product_fragment_push(&table,&p,NULL,101,&out)==PRODUCT_FRAGMENT_CONTEXT_FULL);
  assert(out.count==1 && out.pieces[0].buffer_index==65 && table.active==65);
  assert(!product_fragment_take_expired(&table,1099,0,&out));
  unsigned expired=0;
  while (product_fragment_take_expired(&table,1100,0,&out)) {
    assert(out.count==1 && out.pieces[0].buffer_index<65); expired++;
  }
  assert(expired==65 && table.active==0);
  for (unsigned i=0;i<33;i++) {
    p.offset=(i+1)*8; p.buffer_index=i;
    assert(product_fragment_push(&table,&p,NULL,2000,&out)==PRODUCT_FRAGMENT_WAIT);
  }
  p.buffer_index=33;
  assert(product_fragment_push(&table,&p,NULL,2001,&out)==PRODUCT_FRAGMENT_BUNDLE_FULL);
  assert(out.count==34 && table.active==0);
  for (unsigned i=0;i<34;i++) assert(out.pieces[i].buffer_index==i);
  assert(product_fragment_push(&table,&p,NULL,3000,&out)==PRODUCT_FRAGMENT_WAIT);
  assert(product_fragment_take_expired(&table,3000,1,&out));
  assert(out.count==1 && !table.active);
  product_fragment_table_destroy(&table);
  assert(!product_fragment_table_init(&table,UINT32_MAX-1,UINT32_MAX-1,1000));
}

static void overlap_selection_and_placement(void)
{
  product_fragment_table_t table;
  assert(product_fragment_table_init(&table, 1, 6, 1000));
  product_fragment_piece_t p = { .key = { .family=4, .protocol=17 },
    .length=8, .more=1 };
  product_owner_assignment_t assignment={0};
  product_fragment_bundle_t out;
  assert(product_fragment_push(&table,&p,&assignment,0,&out)==PRODUCT_FRAGMENT_WAIT);
  p.offset=8; p.length=16;
  assert(product_fragment_push(&table,&p,NULL,0,&out)==PRODUCT_FRAGMENT_WAIT);
  p.length=8;
  assert(product_fragment_push(&table,&p,NULL,0,&out)==PRODUCT_FRAGMENT_WAIT);
  p.offset=16;
  assert(product_fragment_push(&table,&p,NULL,0,&out)==PRODUCT_FRAGMENT_WAIT);
  p.offset=24; p.more=0;
  assert(product_fragment_push(&table,&p,NULL,0,&out)==PRODUCT_FRAGMENT_COMPLETE);
  assert(out.count==5 && !out.pieces[1].selected);
  assert(out.pieces[0].selected && out.pieces[2].selected &&
         out.pieces[3].selected && out.pieces[4].selected);
  product_fragment_table_destroy(&table);
  product_worker_layout_t layout={ .worker_count=7 };
  p.key.source[15]=1; p.key.destination[15]=2;
  uint16_t worker=product_fragment_worker(&layout,&p.key);
  p.key.identification=UINT32_MAX; p.key.protocol=6;
  p.key.source[15]=2; p.key.destination[15]=1;
  assert(product_fragment_worker(&layout,&p.key)==worker);
  layout.worker_count=0;
  assert(product_fragment_worker(&layout,&p.key)==PRODUCT_EXECUTION_OWNER_UNKNOWN);
}

static void extension_budget(void)
{
  product_worker_layout_t layout={ .worker_count=2 };
  uint8_t packet[304]={0x60};
  packet[4]=1; packet[5]=8; packet[6]=0;
  packet[40]=17; packet[41]=31; /* exactly 256 extension bytes */
  packet[296]=0x12; packet[297]=0x34; packet[301]=8;
  product_packet_ingress_t ingress={ .data=packet, .length=sizeof(packet),
    .origin_obligation_id=1 };
  product_packet_lease_t lease;
  assert(product_packet_admit(&layout,&ingress,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.l3_header_length==296 && lease.facts.transport_offset==296);
  assert(lease.facts.source_port==0x1234 && lease.facts.l4_status==PRODUCT_PACKET_L4_COMPLETE);
  packet[41]=32; /* over byte budget, no guessed ports */
  assert(product_packet_admit(&layout,&ingress,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.l4_status==PRODUCT_PACKET_L4_UNAVAILABLE && !lease.facts.source_port);
  memset(packet+40,0,sizeof(packet)-40);
  packet[4]=0; packet[5]=80; ingress.length=120;
  packet[104]=17; packet[113]=1; packet[117]=8;
  assert(product_packet_admit(&layout,&ingress,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.l4_status==PRODUCT_PACKET_L4_UNAVAILABLE);
  packet[96]=17; packet[105]=1; packet[109]=8;
  packet[5]=72; ingress.length=112;
  assert(product_packet_admit(&layout,&ingress,&lease)==PRODUCT_PACKET_OK);
  assert(lease.facts.l4_status==PRODUCT_PACKET_L4_COMPLETE && lease.facts.transport_offset==104);
}

static void ipv6_extension_and_v4_mapped_bounds(void)
{
  /* C-P0-06: >8 IPv6 extension headers before Fragment Header must be rejected. */
  {
    uint8_t pkt[40 + 9 * 8 + 8 + 8];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60;
    uint16_t pay = (uint16_t)(sizeof(pkt) - 40U);
    pkt[4] = (uint8_t)(pay >> 8);
    pkt[5] = (uint8_t)pay;
    pkt[6] = 60; /* DestOpts */
    pkt[7] = 64;
    pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 1;
    pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 2;
    for (unsigned i = 0; i < 9; ++i) {
      pkt[40 + i * 8] = (i == 8) ? 44 : 60;
      pkt[40 + i * 8 + 1] = 0; /* 8 bytes each */
    }
    pkt[40 + 9 * 8] = 17; /* UDP */
    pkt[40 + 9 * 8 + 3] = 1; /* MF=1, offset=0 */
    product_fragment_piece_t piece;
    product_packet_facts_t first_id;
    assert(product_fragment_parse(pkt, sizeof(pkt), &piece, &first_id) < 0);
  }

  /* M-P1-2: IPv6 extension chain >256 bytes (header_length > 304) must be rejected
   * so reassembly and product_packet_admit_selected share the exact same 256B limit. */
  {
    uint8_t pkt[40 + 264 + 8 + 8];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60;
    uint16_t pay = (uint16_t)(sizeof(pkt) - 40U);
    pkt[4] = (uint8_t)(pay >> 8);
    pkt[5] = (uint8_t)pay;
    pkt[6] = 60;
    pkt[7] = 64;
    pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 1;
    pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 2;
    pkt[40] = 44; /* Fragment */
    pkt[41] = 32; /* (32+1)*8 = 264 bytes -> total header 40+264+8 = 312 > 304 */
    pkt[40 + 264] = 17;
    pkt[40 + 264 + 3] = 1;
    product_fragment_piece_t piece;
    product_packet_facts_t first_id;
    assert(product_fragment_parse(pkt, sizeof(pkt), &piece, &first_id) < 0);
  }

  /* Positive boundary: exactly 256 bytes of IPv6 extension headers (header_length == 304)
   * reassembles AND parses cleanly through product_packet_admit_selected with complete L4! */
  {
    uint8_t f1[40 + 256 + 8 + 8];
    uint8_t f2[40 + 256 + 8 + 8];
    memset(f1, 0, sizeof(f1));
    memset(f2, 0, sizeof(f2));
    uint16_t pay = (uint16_t)(sizeof(f1) - 40U);
    f1[0] = 0x60; f1[4] = (uint8_t)(pay >> 8); f1[5] = (uint8_t)pay; f1[6] = 60; f1[7] = 64;
    f1[8] = 0x20; f1[9] = 0x01; f1[23] = 1;
    f1[24] = 0x20; f1[25] = 0x01; f1[39] = 2;
    f1[40] = 44; f1[41] = 31; /* (31+1)*8 = 256 bytes */
    f1[40 + 256] = 17; /* UDP */
    f1[40 + 256 + 3] = 1; /* MF=1, offset=0 */
    f1[40 + 256 + 7] = 0x77; /* id = 0x77 */
    /* UDP header in frag1: src=50000, dst=443, len=16 */
    f1[40 + 256 + 8] = 0xc3; f1[40 + 256 + 9] = 0x50;
    f1[40 + 256 + 10] = 0x01; f1[40 + 256 + 11] = 0xbb;
    f1[40 + 256 + 12] = 0x00; f1[40 + 256 + 13] = 16;
    memcpy(f2, f1, 40 + 256 + 8);
    f2[40 + 256 + 3] = 8; /* offset=8, MF=0 */
    memcpy(f2 + 40 + 256 + 8, "PAYLOAD!", 8);

    product_worker_layout_t layout = { .worker_count = 2, .hash_seed = 1 };
    product_fragment_table_t t;
    assert(product_fragment_table_init(&t, 4, 4, 1000));
    product_fragment_piece_t p1, p2;
    product_packet_facts_t fid;
    product_owner_assignment_t first_assign;
    assert(product_fragment_parse(f1, sizeof(f1), &p1, &fid) == 1);
    assert(p1.header_length == 304U);
    assert(product_owner_assign(&layout, &fid, &first_assign) == PRODUCT_PACKET_OK);
    assert(product_fragment_parse(f2, sizeof(f2), &p2, &fid) == 1);
    product_fragment_bundle_t b;
    assert(product_fragment_push(&t, &p1, &first_assign, 100, &b) == PRODUCT_FRAGMENT_WAIT);
    assert(product_fragment_push(&t, &p2, NULL, 101, &b) == PRODUCT_FRAGMENT_COMPLETE);
    assert(b.count == 2U && b.total_length == 16U);
    uint8_t out_pkt[40 + 256 + 16];
    size_t unfrag_hdr = (size_t)p1.header_length - 8U; /* 40 + 256 = 296 */
    memcpy(out_pkt, f1, unfrag_hdr);
    out_pkt[p1.previous_next_header] = 17U; /* UDP */
    uint16_t full_plen = (uint16_t)((unfrag_hdr - 40U) + 16U);
    out_pkt[4] = (uint8_t)(full_plen >> 8);
    out_pkt[5] = (uint8_t)(full_plen & 0xFFU);
    memcpy(out_pkt + unfrag_hdr, f1 + p1.header_length, 8U);
    memcpy(out_pkt + unfrag_hdr + 8U, f2 + p2.header_length, 8U);
    size_t out_len = unfrag_hdr + 16U;
    assert(out_len == 40U + 256U + 16U);
    product_packet_ingress_t ing = { .data = out_pkt, .length = out_len, .origin_obligation_id = 1 };
    product_packet_lease_t lease;
    assert(product_packet_admit_selected(&layout, &ing, &first_assign, &lease) == PRODUCT_PACKET_OK);
    assert(lease.facts.l4_status == PRODUCT_PACKET_L4_COMPLETE);
    assert(lease.facts.protocol == 17U && lease.facts.source_port == 50000U && lease.facts.destination_port == 443U);
    assert(product_packet_admit(&layout, &ing, &lease) == PRODUCT_PACKET_OK);
    assert(lease.facts.l4_status == PRODUCT_PACKET_L4_COMPLETE);
    assert(lease.facts.protocol == 17U && lease.facts.source_port == 50000U && lease.facts.destination_port == 443U);
    product_fragment_table_destroy(&t);
  }

  /* Positive boundary: exactly 8 extension headers and header_length == 112 <= 512 accepted. */
  {
    uint8_t pkt[40 + 8 * 8 + 8 + 8];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60;
    uint16_t pay = (uint16_t)(sizeof(pkt) - 40U);
    pkt[4] = (uint8_t)(pay >> 8);
    pkt[5] = (uint8_t)pay;
    pkt[6] = 60;
    pkt[7] = 64;
    pkt[8] = 0x20; pkt[9] = 0x01; pkt[23] = 1;
    pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 2;
    for (unsigned i = 0; i < 8; ++i) {
      pkt[40 + i * 8] = (i == 7) ? 44 : 60;
      pkt[40 + i * 8 + 1] = 0;
    }
    pkt[40 + 8 * 8] = 17;
    pkt[40 + 8 * 8 + 3] = 1;
    product_fragment_piece_t piece;
    product_packet_facts_t first_id;
    assert(product_fragment_parse(pkt, sizeof(pkt), &piece, &first_id) == 1);
    assert(piece.header_length == 112U && piece.previous_next_header == 40U + 7U * 8U);
  }

  /* C-P1-06: ::ffff:0:0/96 IPv4-mapped IPv6 packet & fragment rejected. */
  {
    uint8_t pkt[48];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 0x60; pkt[5] = 8; pkt[6] = 17; pkt[7] = 64;
    /* src = ::ffff:192.0.2.1 */
    pkt[18] = 0xff; pkt[19] = 0xff; pkt[20] = 192; pkt[21] = 0; pkt[22] = 2; pkt[23] = 1;
    pkt[24] = 0x20; pkt[25] = 0x01; pkt[39] = 2;
    pkt[40] = 0x12; pkt[41] = 0x34; pkt[42] = 0x00; pkt[43] = 0x35; pkt[45] = 8;
    product_worker_layout_t layout = { .worker_count = 2 };
    product_packet_ingress_t ingress = { .data = pkt, .length = sizeof(pkt), .origin_obligation_id = 1 };
    product_packet_lease_t lease;
    assert(product_packet_admit(&layout, &ingress, &lease) != PRODUCT_PACKET_OK);
  }
}

int main(void)
{
  ipv6_extensions();
  middle_duplicate();
  capacity_and_retirement();
  overlap_selection_and_placement();
  extension_budget();
  ipv6_extension_and_v4_mapped_bounds();
  product_fragment_table_t table;
  assert(product_fragment_table_init(&table, 65, 33, 1000));
  assert(table.capacity == 65 && table.original_limit == 33);
  product_fragment_table_destroy(&table);
  puts("fragment core contract PASS");
  return 0;
}
