/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_policy_types.h"
#include "product_skimg2.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static product_skimg2_handle_t *sni_absent_skimg2(void)
{
  static product_skimg2_handle_t *cached = NULL;
  if (cached) return cached;
  uint8_t pred[8] = { SKIMG2_OP_SNI_ABSENT };
  const uint32_t hdr_sz = 64, dir_sz = 5 * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 40;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += 8;
  uint8_t *b = calloc(1, off); assert(b);
  skimg2_header_t h; memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION; h.section_count = 5;
  h.generation = 7; h.revision = 1; h.total_bytes = off;
  h.default_action_idx = 0; h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));
  skimg_section_desc_t d[5] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref,  4, 1,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, 40, 1, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred,  1, 1,  1 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));
  skimg2_bind_t bind = { SKIMG2_SUBJECT_UID, 0, 17, 0, 1 };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rref = 0; memcpy(b + off_rref, &rref, 4);
  skimg2_rule_t rule; memset(&rule, 0, sizeof(rule));
  rule.rule_id = 501; rule.winner_rank = 0; rule.action_idx = 1;
  rule.pred_off = 0; rule.pred_len = 1;
  rule.position = SKIMG2_POS_POST; rule.mode = SKIMG2_MODE_ENFORCE; rule.reason_id = 501;
  memcpy(b + off_rule, &rule, sizeof(rule));
  skimg2_action_t acts[2]; memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_ALLOW; acts[1].access = SKIMG2_ACCESS_DROP;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, 1);
  uint32_t pcrc = product_skimg2_crc32c_bytes(b + 64, off - 64); memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = product_skimg2_crc32c_bytes(b, 64); memcpy(b + 44, &hcrc, 4);
  char tmpl[] = "/tmp/skimg2-sni-XXXXXX";
  int fd = mkstemp(tmpl); assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd); free(b);
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &cached, &err) == 1 && cached != NULL);
  unlink(tmpl);
  return cached;
}
/* RFC8446 ClientHello with TLS1.2 legacy version, one suite and null
 * compression, no extensions. Literal independent expected absence. */
static const uint8_t absent[]={22,3,1,0,45,1,0,0,41,3,3,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
  0,0,2,0,0x2f,1,0};
static void named_split(void)
{
  uint8_t hello[80];memcpy(hello,absent,sizeof absent);
  const uint8_t ext[]={0,22,0,0,0,18,0,16,0,0,13,
    'E','x','a','m','p','l','e','.','t','e','s','t','s'};
  memcpy(hello+sizeof absent,ext,sizeof ext);
  unsigned n=sizeof absent+sizeof ext;hello[4]=(uint8_t)(n-5);hello[8]=(uint8_t)(n-9);
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=16,.tcp_window=65535,.tcp_sequence=100};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_observation_t o;
  for(unsigned at=0;at<n;) {
    unsigned size=n-at>7?7:n-at;
    f.transport_length=20+size;f.packet_length=20+f.transport_length;
    product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=at+1};
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));assert(o.entry);
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,hello+at,size));
    at+=size;f.tcp_sequence+=size;
    if(at<n) assert(product_flow_sni(o.entry)->result==PRODUCT_SNI_UNAVAILABLE);
  }
  assert(product_flow_sni(o.entry)->result==PRODUCT_SNI_NAME);
  assert(!strcmp(product_flow_sni(o.entry)->name,"example.tests"));
  assert(!o.entry->cold);
  product_flow_runtime_destroy(pool);
}
static void parser_deadline(void)
{
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=16,.tcp_window=65535,.tcp_sequence=100,.transport_length=30,.packet_length=50};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=100};
  product_flow_entry_observation_t o;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_runtime_set_deadline(pool,o.slot,7,o.entry->incarnation,
    60000000,PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED));
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,absent,10));
  assert(product_flow_runtime_next_deadline(pool)==100+PRODUCT_SNI_TIMEOUT_US);
  product_flow_feature_snapshot_t snapshot;
  product_flow_sync_features (&snapshot, o.entry, 1);
  assert (!snapshot.names.sni_stop);
  uint32_t closed=99;
  assert(!product_flow_runtime_run_due(pool,100+PRODUCT_SNI_TIMEOUT_US,1,&closed));
  assert(!closed && o.entry->linked && o.entry->deadline_us==60000000);
  assert(product_flow_sni(o.entry)->stop==PRODUCT_SNI_TIMEOUT && !product_flow_sni(o.entry)->result);
  assert (snapshot.copied_names_revision != o.entry->names_revision);
  assert (snapshot.copied_recognition_revision == o.entry->recognition_revision);
  product_flow_sync_features (&snapshot, o.entry, 0);
  assert (snapshot.names.sni_stop == PRODUCT_SNI_TIMEOUT);
  assert(!o.entry->cold);
  assert(product_flow_runtime_next_deadline(pool)==60000000);
  product_flow_runtime_destroy(pool);
}

static product_sni_state_t sample_capture(const uint8_t *bytes,unsigned length,unsigned split,
                                          int sequence_gap,int publish,int is_gso)
{
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=16,.tcp_window=65535,.tcp_sequence=100};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_observation_t o;
  unsigned at=0;
  do {
    unsigned count=length-at;
    if(!at && split && count>split) count=split;
    f.is_gso=is_gso;
    f.transport_length=20+count;f.packet_length=20+f.transport_length;
    product_flow_entry_packet_t input={.facts=&f,.policy={7,publish && at?2:1,1},.uid=17,.timestamp=at+1};
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));assert(o.entry);
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,bytes+at,count));
    at+=count;f.tcp_sequence+=count;
    if(at<length) f.tcp_sequence+=(uint32_t)sequence_gap;
  } while(at<length);
  if(is_gso) {
    assert(product_flow_lpi(o.entry)->attempts==1 && product_flow_lpi(o.entry)->bytes==PRODUCT_LPI_MAX_BYTES);
    assert(product_flow_lpi(o.entry)->stop_reason==PRODUCT_LPI_STOP_BYTE_BUDGET);
  }
  product_sni_state_t result=*product_flow_sni(o.entry);
  {
    product_skimg2_handle_t *img = sni_absent_skimg2();
    product_skimg2_packet_t pkt; memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, 17 };
    pkt.subject_count = 1;
    pkt.family = 4; pkt.protocol = 6; pkt.position = SKIMG2_POS_ALL;
    pkt.sni_result = result.result;
    if (result.result == PRODUCT_SNI_NAME) {
      pkt.domain = result.name; pkt.domain_len = strlen (result.name); pkt.domain_available = 1;
    }
    product_skimg2_eval_result_t eval;
    product_skimg2_eval(img, &pkt, &eval);
    if (result.result == PRODUCT_SNI_ABSENT) {
      assert(eval.matched && eval.rule_id == 501 && eval.action.access == SKIMG2_ACCESS_DROP);
    } else {
      assert(!eval.matched && eval.action.access == SKIMG2_ACCESS_ALLOW);
    }
  }
  if(result.stop) assert(!o.entry->cold);
  if(result.result) assert(product_flow_lpi(o.entry)->protocols&4);
  assert(o.entry->linked);
  product_flow_runtime_destroy(pool);
  return result;
}
static product_sni_state_t sample(const uint8_t *bytes,unsigned length,unsigned split,
                                  int sequence_gap,int publish)
{
  return sample_capture(bytes,length,split,sequence_gap,publish,0);
}
static void boundaries(void)
{
  for(unsigned split=1;split<sizeof absent;++split) {
    product_sni_state_t s=sample(absent,sizeof absent,split,0,1);
    assert(s.result==PRODUCT_SNI_ABSENT && s.stop==PRODUCT_SNI_COMPLETE);
    s=sample(absent,sizeof absent,split,1,0);
    assert(!s.result && !s.stop);
    s=sample(absent,sizeof absent,split,-1,0);
    assert(!s.result);
  }
  for(unsigned n=1;n<sizeof absent;++n) {
    product_sni_state_t s=sample(absent,n,0,0,0);
    assert(!s.result && !s.stop);
  }
  /* A >2 KiB ClientHello with a padding extension followed by bulk data.
   * The full record (including the extension) must be present to confirm. */
  static uint8_t aggregate[65212-40]={0};
  memcpy(aggregate,absent,sizeof absent);
  memcpy(aggregate+sizeof absent,(uint8_t[]){8,4,0,21,8,0},6);
  aggregate[3]=aggregate[7]=8; aggregate[4]+=6; aggregate[8]+=6;
  product_sni_state_t coalesced=sample_capture(aggregate,sizeof aggregate,0,0,0,1);
  assert(coalesced.result==PRODUCT_SNI_ABSENT && coalesced.stop==PRODUCT_SNI_COMPLETE);
  /* Every possible TLS-record split, including across handshake/vector headers. */
  for(unsigned cut=1;cut<sizeof absent-5;++cut) {
    uint8_t wire[sizeof absent+5];
    memcpy(wire,absent,5);wire[3]=0;wire[4]=(uint8_t)cut;
    memcpy(wire+5,absent+5,cut);
    memcpy(wire+5+cut,absent,5);wire[9+cut]=(uint8_t)(sizeof absent-5-cut);
    memcpy(wire+10+cut,absent+5+cut,sizeof absent-5-cut);
    product_sni_state_t s=sample(wire,sizeof wire,17,0,0);
    assert(s.result==PRODUCT_SNI_ABSENT && s.stop==PRODUCT_SNI_COMPLETE);
  }
  const unsigned offsets[]={8,43,44,45,48,49};
  const uint8_t values[]={1,33,255,1,0,1};
  for(unsigned i=0;i<sizeof offsets/sizeof offsets[0];++i) {
    uint8_t bad[sizeof absent];memcpy(bad,absent,sizeof bad);bad[offsets[i]]=values[i];
    product_sni_state_t s=sample(bad,sizeof bad,0,0,0);
    assert(!s.result && s.stop==PRODUCT_SNI_MALFORMED);
  }
  uint8_t huge[4097]={22,3,1,16,0};
  product_sni_state_t s=sample(huge,sizeof huge,0,0,0);
  assert(!s.result && s.stop==PRODUCT_SNI_BYTE_BUDGET);
  uint8_t extensions[sizeof absent+10];memcpy(extensions,absent,sizeof absent);
  /* Duplicate unknown extensions cannot confirm absence. */
  memcpy(extensions+sizeof absent,(uint8_t[]){0,8,0,40,0,0,0,40,0,0},10);
  extensions[4]+=10;extensions[8]+=10;
  s=sample(extensions,sizeof extensions,0,0,0);
  assert(!s.result && s.stop==PRODUCT_SNI_MALFORMED);
  puts("TLS truncation, malformed vectors, record/TCP splits and unsupported sequence boundaries: PASS");
}


static void budgets_and_reuse(void)
{
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=16,.tcp_window=65535,.tcp_sequence=100,.transport_length=21,.packet_length=41};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_observation_t o;
  for(unsigned i=0;i<20;++i) {
    product_flow_entry_packet_t input={.facts=&f,.policy={7,i<10?1:2,1},.uid=17,.timestamp=i+1};
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));assert(o.entry);
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,absent+i,1));
    ++f.tcp_sequence;
  }
  assert(product_flow_sni(o.entry)->stop==PRODUCT_SNI_PACKET_BUDGET && !product_flow_sni(o.entry)->result);
  assert(product_flow_sni(o.entry)->attempts==20 && !o.entry->cold);
  uint64_t old=o.entry->incarnation;
  product_sni_state_t before=*product_flow_sni(o.entry);
  assert(!product_flow_entry_identify(pool,o.slot,7,old,&f,absent,1));
  assert(!memcmp(&before,product_flow_sni(o.entry),sizeof before));
  assert(product_flow_entry_identify(pool,o.slot,8,old,&f,absent,1)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_GENERATION);
  assert(product_flow_entry_identify(pool,o.slot,7,old+1,&f,absent,1)==PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE);
  assert(!product_flow_runtime_flush(pool));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,2,1},.uid=17,.timestamp=30};
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(o.entry->incarnation!=old && !product_flow_sni(o.entry)->stop && !product_flow_sni(o.entry)->result);
  assert(!o.entry->cold);
  product_flow_runtime_destroy(pool);
  puts("TLS independent packet budget, policy retention and same-slot generation fence: PASS");
}
static void name_boundaries(void)
{
  const char *names[]={"a.test","xn--bcher-kva.example","EXAMPLE.TEST","-bad.test","bad-.test",
    "bad..test","bad.test.","bad_test","127.0.0.1","https://x","x\n.test"};
  for(unsigned i=0;i<sizeof names/sizeof names[0];++i) {
    unsigned n=(unsigned)strlen(names[i]);uint8_t hello[400];
    memcpy(hello,absent,sizeof absent);
    unsigned at=sizeof absent;
    hello[at++]=0;hello[at++]=(uint8_t)(n+9);hello[at++]=0;hello[at++]=0;
    hello[at++]=0;hello[at++]=(uint8_t)(n+5);hello[at++]=0;hello[at++]=(uint8_t)(n+3);
    hello[at++]=0;hello[at++]=0;hello[at++]=(uint8_t)n;
    memcpy(hello+at,names[i],n);at+=n;hello[4]=(uint8_t)(at-5);hello[8]=(uint8_t)(at-9);
    product_sni_state_t result=sample(hello,at,11,0,0);
    if(i<3) assert(result.result==PRODUCT_SNI_NAME && result.stop==PRODUCT_SNI_COMPLETE);
    else assert(!result.result && result.stop==PRODUCT_SNI_MALFORMED);
    /* Truncated extensions never publish the prefix name. */
    result=sample(hello,at-1,0,0,0);assert(!result.result);
  }
}

static void syn_gap(void)
{
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=2,.tcp_window=65535,.tcp_sequence=100,.transport_length=20,.packet_length=40};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,NULL,0));
  f.tcp_sequence=102;f.tcp_flags=16;f.transport_length=20+sizeof absent;
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,absent,sizeof absent));
  assert(!product_flow_sni(o.entry)->result && !product_flow_sni(o.entry)->stop);
  product_flow_runtime_destroy(pool);
}
static void reordered_hello(void)
{
  product_flow_runtime_t *pool=NULL;assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=2,.tcp_window=65535,.tcp_sequence=UINT32_MAX-10,
    .transport_length=20,.packet_length=40};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,NULL,0));
  const unsigned offsets[]={25,25,0}, sizes[]={25,25,25};
  for(unsigned i=0;i<3;++i) {
    f.tcp_sequence=UINT32_MAX-9+offsets[i];f.tcp_flags=16;
    f.transport_length=20+sizes[i];f.packet_length=40+sizes[i];input.timestamp++;
    assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
    assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,absent+offsets[i],sizes[i]));
    if(i<2) assert(!product_flow_sni(o.entry)->result && !product_flow_sni(o.entry)->stop && product_flow_sni(o.entry)->bytes==25);
  }
  assert(product_flow_sni(o.entry)->result==PRODUCT_SNI_ABSENT && product_flow_sni(o.entry)->bytes==50);
  assert(!o.entry->cold);
  product_flow_runtime_destroy(pool);
}
/* Owner API transcript: independent literal wire offsets, never parser-derived. */
typedef struct {
  product_flow_runtime_t *pool;
  product_packet_facts_t facts;
  product_owner_assignment_t owner;
  product_flow_entry_observation_t observation;
  uint64_t tick;
} stream_case_t;
static void stream_send(stream_case_t *c,unsigned side,uint32_t sequence,
                        const uint8_t *data,unsigned size,unsigned flags)
{
  product_packet_facts_t f=c->facts;
  if(side) {
    f.source_address[0]=11;f.destination_address[0]=10;
    f.source_port=443;f.destination_port=42000;
  }
  f.tcp_sequence=sequence;f.tcp_flags=(uint8_t)flags;
  f.transport_length=20+size;f.packet_length=40+size;
  product_worker_layout_t layout={1,1};
  assert(!product_owner_assign(&layout,&f,&c->owner));
  product_flow_entry_packet_t packet={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=++c->tick};
  assert(!product_flow_entry_observe(c->pool,&c->owner,&packet,0,&c->observation));
  assert(!product_flow_entry_identify(c->pool,c->observation.slot,7,
    c->observation.entry->incarnation,&f,data,size));
}
static stream_case_t stream_case(void)
{
  stream_case_t c={.facts={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,.tcp_window=65535}};
  c.facts.source_address[0]=10;c.facts.destination_address[0]=11;
  product_worker_layout_t layout={1,1};assert(!product_owner_assign(&layout,&c.facts,&c.owner));
  assert(!product_flow_runtime_create(&c.pool,0,1,7,1));
  stream_send(&c,0,99,NULL,0,2);
  assert (!c.observation.entry->cold);
  return c;
}
static void reorder_matrix(void)
{
  unsigned cases=0;
  for(unsigned a=0;a<4;++a) for(unsigned b=0;b<4;++b)
    for(unsigned d=0;d<4;++d) for(unsigned e=0;e<4;++e) {
      if(a==b || a==d || a==e || b==d || b==e || d==e) continue;
      stream_case_t c=stream_case();unsigned order[]={a,b,d,e};
      for(unsigned i=0;i<4;++i) {
        unsigned offset=order[i]*12,size=order[i]==3?14:12;
        stream_send(&c,0,100+offset,absent+offset,size,16);
        uint32_t credited=product_flow_sni(c.observation.entry)->bytes;
        stream_send(&c,0,100+offset,absent+offset,size,16);
        assert(product_flow_sni(c.observation.entry)->bytes==credited);
      }
      assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT);
      assert(product_flow_sni(c.observation.entry)->bytes==50);
      assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT);
      product_flow_runtime_destroy(c.pool);++cases;
    }
  assert(cases==24);
  /* Overlapping equal bytes merge; contradictory overlap fails closed for
   * parsing only, preserving the linked Flow and its published TLS fact. */
  stream_case_t c=stream_case();
  stream_send(&c,0,100,absent,30,16);
  stream_send(&c,0,120,absent+20,30,16);
  assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT && product_flow_sni(c.observation.entry)->bytes==50);
  product_flow_runtime_destroy(c.pool);
  c=stream_case();stream_send(&c,0,100,absent,30,16);
  uint8_t bad[30];memcpy(bad,absent+20,30);bad[0]^=1;
  stream_send(&c,0,120,bad,30,16);
  assert(product_flow_sni(c.observation.entry)->stop==PRODUCT_SNI_SEQUENCE && !product_flow_sni(c.observation.entry)->result);
  assert(c.observation.entry->linked && !c.observation.entry->cold);
  product_flow_runtime_destroy(c.pool);
  puts("24 TCP orderings, exact duplicates, equal/conflicting overlap: PASS");
}
static void sparse_and_duplex(void)
{
  stream_case_t c=stream_case();
  for(unsigned i=0;i<17;++i) stream_send(&c,0,101+2*i,absent,1,16);
  assert(product_flow_sni(c.observation.entry)->stop==PRODUCT_SNI_BYTE_BUDGET);
  assert(!product_flow_sni(c.observation.entry)->result && !c.observation.entry->cold);
  assert(product_flow_sni(c.observation.entry)->bytes==16 && c.observation.entry->linked);
  product_flow_runtime_destroy(c.pool);
  c=stream_case();stream_send(&c,0,4195,absent,1,16);
  assert(!product_flow_sni(c.observation.entry)->stop && product_flow_sni(c.observation.entry)->bytes==1);
  stream_send(&c,0,4196,absent,1,16);
  assert(product_flow_sni(c.observation.entry)->stop==PRODUCT_SNI_BYTE_BUDGET && !product_flow_sni(c.observation.entry)->result);
  product_flow_runtime_destroy(c.pool);
  c=stream_case();stream_send(&c,1,999,NULL,0,18);
  stream_send(&c,0,125,absent+25,25,16);
  stream_send(&c,1,1020,absent+20,30,16);
  assert(product_flow_sni(c.observation.entry)->bytes==55 && !product_flow_sni(c.observation.entry)->result);
  stream_send(&c,1,1000,absent,20,16);
  assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT && product_flow_sni(c.observation.entry)->bytes==75);
  assert(!c.observation.entry->cold);
  product_flow_runtime_destroy(c.pool);
  puts("Independent direction spaces, 16 sparse ranges and 4096-byte span bound: PASS");
}
static void recognition_stopped_before_reassembly(void)
{
  uint8_t wire[3556]={0};memcpy(wire,absent,sizeof absent);
  wire[3]=13;wire[4]=223; /* record payload 3551 */
  wire[6]=0;wire[7]=13;wire[8]=219; /* body 3547 */
  wire[50]=13;wire[51]=176; /* extensions 3504 */
  wire[52]=0;wire[53]=42;wire[54]=13;wire[55]=172; /* padding 3500 */
  stream_case_t c=stream_case();
  for(unsigned i=0;i<10;++i) stream_send(&c,0,156,wire+56,3500,16);
  assert(product_flow_lpi(c.observation.entry)->stop_reason);
  assert(!product_flow_sni(c.observation.entry)->result && product_flow_sni(c.observation.entry)->bytes==3500);
  product_flow_feature_snapshot_t snapshot;
  product_flow_sync_features (&snapshot, c.observation.entry, 1);
  uint32_t attempts = snapshot.recognition.payload_packets[0];
  unsigned prior_results = snapshot.recognition.count;
  const product_flow_cold_t *cold = c.observation.entry->cold;
  assert (cold && cold->tcp_bytes.length[0] == 3500);
  stream_send(&c,0,100,wire,56,16);
  assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT);
  assert(product_flow_lpi(c.observation.entry)->available && (product_flow_lpi(c.observation.entry)->protocols&4));
  assert (snapshot.copied_names_revision != c.observation.entry->names_revision);
  assert (snapshot.copied_recognition_revision != c.observation.entry->recognition_revision);
  product_flow_sync_features (&snapshot, c.observation.entry, 0);
  assert (snapshot.names.sni_result == PRODUCT_SNI_ABSENT);
  assert (snapshot.recognition.payload_packets[0] == attempts);
  assert (snapshot.recognition.count == prior_results + 1);
  assert (snapshot.recognition.sequence[prior_results].id == 1003);
  assert (snapshot.recognition.sequence[prior_results].payload_packet == attempts);
  static const unsigned char zero[sizeof (product_tcp_byte_cache_t)];
  assert (!c.observation.entry->cold);
  assert (!memcmp (&cold->tcp_bytes, zero, sizeof zero));
  product_flow_runtime_destroy(c.pool);
}
static void record_split_and_pre_flow_drop(void)
{
  uint8_t wire[55];
  memcpy(wire,absent,5);wire[4]=17;memcpy(wire+5,absent+5,17);
  memcpy(wire+22,absent,5);wire[26]=28;memcpy(wire+27,absent+22,28);
  stream_case_t c=stream_case();
  stream_send(&c,0,122,wire+22,33,16);
  stream_send(&c,0,100,wire,22,16);
  assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT && product_flow_sni(c.observation.entry)->bytes==55);
  product_flow_runtime_destroy(c.pool);
  c=stream_case();stream_send(&c,0,100,absent,20,16);
  const product_flow_entry_t *entry=c.observation.entry;
  uint64_t packets=entry->packets;
  product_packet_facts_t f=c.facts;f.tcp_sequence=120;f.tcp_flags=16;
  f.transport_length=50;f.packet_length=70;
  product_flow_entry_packet_t packet={.facts=&f,.policy={7,2,1},.uid=17,.timestamp=++c.tick};
  product_flow_entry_observation_t dropped;
  assert(product_flow_entry_observe(c.pool,&c.owner,&packet,PRODUCT_FLOW_ENTRY_VERDICT_DROP,&dropped)
         ==PRODUCT_FLOW_ENTRY_STATUS_EARLY_DROP);
  assert(!dropped.entry && entry->packets==packets && product_flow_sni(entry)->bytes==20 && !product_flow_sni(entry)->result);
  stream_send(&c,0,120,absent+20,30,16);
  assert(product_flow_sni(c.observation.entry)->result==PRODUCT_SNI_ABSENT && entry->packets==packets+1);
  product_flow_runtime_destroy(c.pool);
}
static void overlap_work_budget(void)
{
  /* A padded 4096-byte Hello remains incomplete while long equal overlaps
   * advance its prefix one byte at a time. Work, not bytes/ranges/time/packets,
   * must terminate this attempt before the seventeenth 4000-byte comparison. */
  uint8_t wire[4096]={0};memcpy(wire,absent,sizeof absent);
  wire[3]=15;wire[4]=251;wire[7]=15;wire[8]=247;
  wire[50]=15;wire[51]=204;wire[52]=0;wire[53]=21;wire[54]=15;wire[55]=200;
  stream_case_t c=stream_case();
  stream_send(&c,0,100,wire,4000,16);
  uint64_t published=product_flow_lpi(c.observation.entry)->protocols;
  for(unsigned offset=1;offset<=16;++offset) stream_send(&c,0,100+offset,wire+offset,4000,16);
  assert(product_flow_sni(c.observation.entry)->stop==PRODUCT_SNI_BYTE_BUDGET && !product_flow_sni(c.observation.entry)->result);
  assert(product_flow_sni(c.observation.entry)->attempts==17 && product_flow_sni(c.observation.entry)->bytes==4015);
  assert(product_flow_sni(c.observation.entry)->work==128120 && c.observation.entry->linked);
  assert(product_flow_lpi(c.observation.entry)->protocols==published && !c.observation.entry->cold);
  product_flow_runtime_destroy(c.pool);
  puts("Long equal overlaps exhaust work before packet/byte/span/metadata/time limits: PASS");
}
int main(void)
{
  assert(!product_lpi_init());
  reordered_hello();
  reorder_matrix();
  sparse_and_duplex();
  recognition_stopped_before_reassembly();
  record_split_and_pre_flow_drop();
  overlap_work_budget();
  named_split();
  parser_deadline();
  boundaries();
  budgets_and_reuse();
  name_boundaries();
  syn_gap();
  product_flow_runtime_t *pool=NULL;
  assert(!product_flow_runtime_create(&pool,0,1,7,1));
  product_packet_facts_t f={.l3_status=1,.l4_status=1,.ip_family=4,.protocol=6,
    .source_port=42000,.destination_port=443,.l4_header_length=20,
    .tcp_flags=16,.tcp_window=65535,.tcp_sequence=100};
  f.source_address[0]=10;f.destination_address[0]=11;
  product_worker_layout_t layout={1,1};product_owner_assignment_t owner;
  assert(!product_owner_assign(&layout,&f,&owner));
  f.transport_length=20+sizeof absent;f.packet_length=20+f.transport_length;
  product_flow_entry_packet_t input={.facts=&f,.policy={7,1,1},.uid=17,.timestamp=1};
  product_flow_entry_observation_t o;
  assert(!product_flow_entry_observe(pool,&owner,&input,0,&o));
  assert(o.entry);
  assert(!product_flow_entry_identify(pool,o.slot,7,o.entry->incarnation,&f,absent,sizeof absent));
  assert(product_flow_sni(o.entry)->result==PRODUCT_SNI_ABSENT);
  product_flow_runtime_destroy(pool);
  puts("TLS complete ClientHello confirms absence: PASS");
}
