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
  /* C-P0-10: 16 KiB TCP ClientHello cache accommodates modern PQ ClientHello
   * (~5 KiB with key_share/padding), while exceeding 16384-5 bytes stops at BYTE_BUDGET. */
  {
    static uint8_t pq_ch[5200]={0};
    const char *host="pq-clienthello.example.test";
    uint16_t hlen=(uint16_t)strlen(host);
    uint16_t pad_len=4800;
    uint16_t sni_ext_len=(uint16_t)(5+hlen);
    uint16_t exts_len=(uint16_t)((4+pad_len)+(4+sni_ext_len));
    uint16_t body_len=(uint16_t)(2+32+1+2+2+1+1+2+exts_len);
    uint16_t rec_len=(uint16_t)(4+body_len);
    size_t pos=0;
    pq_ch[pos++]=22; pq_ch[pos++]=3; pq_ch[pos++]=1;
    pq_ch[pos++]=(uint8_t)(rec_len>>8); pq_ch[pos++]=(uint8_t)rec_len;
    pq_ch[pos++]=1; pq_ch[pos++]=0;
    pq_ch[pos++]=(uint8_t)(body_len>>8); pq_ch[pos++]=(uint8_t)body_len;
    pq_ch[pos++]=3; pq_ch[pos++]=3;
    pos+=32; /* random */
    pq_ch[pos++]=0; /* session_id len */
    pq_ch[pos++]=0; pq_ch[pos++]=2; pq_ch[pos++]=0x13; pq_ch[pos++]=0x01; /* cipher */
    pq_ch[pos++]=1; pq_ch[pos++]=0; /* compression */
    pq_ch[pos++]=(uint8_t)(exts_len>>8); pq_ch[pos++]=(uint8_t)exts_len;
    pq_ch[pos++]=0; pq_ch[pos++]=21; /* padding ext */
    pq_ch[pos++]=(uint8_t)(pad_len>>8); pq_ch[pos++]=(uint8_t)pad_len;
    pos+=pad_len;
    pq_ch[pos++]=0; pq_ch[pos++]=0; /* server_name ext */
    pq_ch[pos++]=(uint8_t)(sni_ext_len>>8); pq_ch[pos++]=(uint8_t)sni_ext_len;
    pq_ch[pos++]=(uint8_t)((3+hlen)>>8); pq_ch[pos++]=(uint8_t)(3+hlen);
    pq_ch[pos++]=0;
    pq_ch[pos++]=(uint8_t)(hlen>>8); pq_ch[pos++]=(uint8_t)hlen;
    memcpy(pq_ch+pos,host,hlen); pos+=hlen;
    product_sni_state_t pq_s=sample(pq_ch,pos,0,0,0);
    assert(pq_s.result==PRODUCT_SNI_NAME && pq_s.stop==PRODUCT_SNI_COMPLETE);
    assert(pq_s.name_length==hlen && memcmp(pq_s.name,host,hlen)==0);
  }
  uint8_t huge[PRODUCT_TCP_CACHE_SIDE_BYTES+1]={22,3,1,0x3f,0xfc}; /* record payload 16380 > 16384-5 */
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
  c=stream_case();stream_send(&c,0,4196,absent,1,16);
  assert(!product_flow_sni(c.observation.entry)->stop && product_flow_sni(c.observation.entry)->bytes==1);
  stream_send(&c,0,100+PRODUCT_TCP_CACHE_SIDE_BYTES-1,absent,1,16);
  assert(!product_flow_sni(c.observation.entry)->stop && product_flow_sni(c.observation.entry)->bytes==2);
  stream_send(&c,0,100+PRODUCT_TCP_CACHE_SIDE_BYTES,absent,1,16);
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
  puts("Independent direction spaces, 16 sparse ranges and 16384-byte span bound: PASS");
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
static void non_tls_small_prefix_and_handshake_seen_distinction(void)
{
  /* M-P0-1: non-TLS TCP prefixes (<5B) MUST terminate immediately as
   * PRODUCT_SNI_UNSUPPORTED with handshake_seen == 0 so plain TCP streams
   * never trigger sni_over_budget fail-closed drops. */
  stream_case_t c = stream_case();
  const uint8_t get3[3] = { 'G', 'E', 'T' };
  stream_send(&c, 0, 100, get3, sizeof(get3), 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_UNSUPPORTED);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 0U);
  product_flow_runtime_destroy(c.pool);

  /* Single non-0x16 byte MUST also reject immediately with handshake_seen == 0. */
  c = stream_case();
  const uint8_t one = 'X';
  stream_send(&c, 0, 100, &one, 1, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_UNSUPPORTED);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 0U);
  product_flow_runtime_destroy(c.pool);

  /* Genuine TLS record header (0x16 0x03 0x01 ...) that times out before completion
   * MUST set handshake_seen == 1 and stop == PRODUCT_SNI_TIMEOUT with result == 0. */
  c = stream_case();
  const uint8_t tls_hdr[8] = { 0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01 };
  stream_send(&c, 0, 100, tls_hdr, sizeof(tls_hdr), 16);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  assert(product_flow_sni(c.observation.entry)->stop == 0U);
  c.tick += 6000000ULL;
  const uint8_t more[4] = { 0xaa, 0xbb, 0xcc, 0xdd };
  stream_send(&c, 0, 108, more, sizeof(more), 16);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_TIMEOUT);
  assert(product_flow_sni(c.observation.entry)->result == 0U);
  product_flow_runtime_destroy(c.pool);
  puts("M-P0-1 non-TLS small prefix vs genuine TLS handshake_seen distinction: PASS");
}
static void r2_p0_2_tcp_evasion_adversarial(void)
{
  /* 1. TCP 1-byte {0x16} and 2-byte {0x16, 0x03} TLS prefixes MUST set handshake_seen=1
   *    so exhausting timeout/budget still triggers 2B fail-closed. */
  stream_case_t c = stream_case();
  const uint8_t b1[1] = { 0x16 };
  stream_send(&c, 0, 100, b1, 1, 16);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  c.tick += 6000000ULL;
  stream_send(&c, 0, 101, b1, 1, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_TIMEOUT);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  product_flow_runtime_destroy(c.pool);

  c = stream_case();
  const uint8_t b2[2] = { 0x16, 0x03 };
  stream_send(&c, 0, 100, b2, 2, 16);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  c.tick += 6000000ULL;
  stream_send(&c, 0, 102, b1, 1, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_TIMEOUT);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  product_flow_runtime_destroy(c.pool);

  /* 2. TCP non-GSO oversized first packet (first==0 && length>16384):
   *    - TLS prefix (0x16 0x03 0x01) -> handshake_seen=1 + BYTE_BUDGET
   *    - Plaintext prefix ("GET ") -> handshake_seen=0 + UNSUPPORTED (no false drop) */
  uint8_t *big = calloc(1, PRODUCT_TCP_CACHE_SIDE_BYTES + 64U);
  assert(big != NULL);
  big[0] = 0x16; big[1] = 0x03; big[2] = 0x01; big[3] = 0x40; big[4] = 0x20;
  c = stream_case();
  stream_send(&c, 0, 100, big, PRODUCT_TCP_CACHE_SIDE_BYTES + 64U, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  product_flow_runtime_destroy(c.pool);

  memcpy(big, "GET / HTTP/1.1\r\n", 16);
  c = stream_case();
  stream_send(&c, 0, 100, big, PRODUCT_TCP_CACHE_SIDE_BYTES + 64U, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_UNSUPPORTED);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 0U);
  product_flow_runtime_destroy(c.pool);
  free(big);

  /* 3. Pre-emptive high-offset out-of-order segment (first >= 16384 before offset 0)
   *    MUST set handshake_seen=1 when stopping with BYTE_BUDGET so attacker cannot
   *    disable SNI inspection before sending a real ClientHello. */
  c = stream_case();
  const uint8_t bait[4] = { 0xde, 0xad, 0xbe, 0xef };
  stream_send(&c, 0, 100U + PRODUCT_TCP_CACHE_SIDE_BYTES, bait, sizeof(bait), 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
  assert(product_flow_sni(c.observation.entry)->result == 0U);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  /* Subsequent real ClientHello cannot slip past without handshake_seen=1 remaining latched. */
  stream_send(&c, 0, 100U, absent, sizeof(absent), 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  product_flow_runtime_destroy(c.pool);

  /* 4. 17 out-of-order high-offset segments (contiguous==0) exhausting segment/packet budget
   *    MUST ALSO latch handshake_seen=1. */
  c = stream_case();
  for (unsigned i = 0; i < 17U; ++i)
    stream_send(&c, 0, 101U + 2U * i, bait, 1U, 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  product_flow_runtime_destroy(c.pool);

  /* 5. R3: Out-of-order high-offset segment expired by product_flow_runtime_run_due()
   *    (timer-driven TIMEOUT) MUST latch handshake_seen=1 via central stop invariant. */
  c = stream_case();
  stream_send(&c, 0, 200U, bait, sizeof(bait), 16);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_RUNNING);
  assert(product_flow_runtime_set_deadline(
           c.pool, c.observation.slot, 7, c.observation.entry->incarnation,
           c.tick + 60000000ULL, PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED)
         == PRODUCT_FLOW_ENTRY_STATUS_OK);
  uint32_t closed = 0;
  assert(product_flow_runtime_run_due(c.pool, c.tick + PRODUCT_SNI_TIMEOUT_US + 1000ULL,
                                      16U, &closed) == PRODUCT_FLOW_ENTRY_STATUS_OK);
  assert(closed == 0U);
  assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_TIMEOUT);
  assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
  assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 1);
  product_flow_runtime_destroy(c.pool);

  /* 6. R3: 9x out-of-order retransmissions of [512, 14512) consuming TLS work budget
   *    followed by [0, 512):
   *    - TLS ClientHello head -> handshake_seen=1 + BYTE_BUDGET
   *    - Plaintext HTTP head -> handshake_seen=0 + UNSUPPORTED (no false drop) */
  {
    uint8_t *tail = calloc(1, 14000U);
    uint8_t head[512];
    assert(tail != NULL);
    memset(tail, 0x41, 14000U);
    memset(head, 0x42, sizeof(head));
    memcpy(head, absent, sizeof(absent));
    c = stream_case();
    for (unsigned i = 0; i < 9U; ++i)
      stream_send(&c, 0, 100U + 512U, tail, 14000U, 16);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_RUNNING);
    stream_send(&c, 0, 100U, head, sizeof(head), 16);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_BYTE_BUDGET);
    assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 1);
    product_flow_runtime_destroy(c.pool);

    memset(head, 'A', sizeof(head));
    memcpy(head, "GET / HTTP/1.1\r\n", 16);
    c = stream_case();
    for (unsigned i = 0; i < 9U; ++i)
      stream_send(&c, 0, 100U + 512U, tail, 14000U, 16);
    stream_send(&c, 0, 100U, head, sizeof(head), 16);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_UNSUPPORTED);
    assert(product_flow_sni(c.observation.entry)->handshake_seen == 0U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 0);
    product_flow_runtime_destroy(c.pool);
    free(tail);
  }

  /* 7. R3: Single-packet 5-byte malformed TLS records (size==0 and size==16385)
   *    MUST set handshake_seen=1 before returning PRODUCT_SNI_MALFORMED. */
  {
    const uint8_t mal_zero[5] = { 0x16, 0x03, 0x01, 0x00, 0x00 };
    const uint8_t mal_over[5] = { 0x16, 0x03, 0x01, 0x40, 0x01 };
    c = stream_case();
    stream_send(&c, 0, 100U, mal_zero, sizeof(mal_zero), 16);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_MALFORMED);
    assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 1);
    product_flow_runtime_destroy(c.pool);

    c = stream_case();
    stream_send(&c, 0, 100U, mal_over, sizeof(mal_over), 16);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_MALFORMED);
    assert(product_flow_sni(c.observation.entry)->handshake_seen == 1U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 1);
    product_flow_runtime_destroy(c.pool);
  }
  puts("R2-P0-2 + R3 TCP 1-2B prefix, oversized first pkt, run_due timeout, TLS_WORK_LIMIT, 5B malformed: PASS");
}
static void r4_single_packet_tls_http_and_snapshot_and_dtls_regression(void)
{
  /* 1. Standards R4 P0-1: single-packet complete TLS ClientHello MUST set
   *    entry->http_mode = PRODUCT_HTTP_NOT_HTTP so product_flow_entry_is_identify_done()
   *    reaches 1 immediately (unblocking flow_plans and ct-fastpath). */
  {
    uint8_t hello[80]; memcpy(hello, absent, sizeof absent);
    const uint8_t ext[] = { 0, 22, 0, 0, 0, 18, 0, 16, 0, 0, 13,
      'E', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't', 's' };
    memcpy(hello + sizeof absent, ext, sizeof ext);
    unsigned n = sizeof absent + sizeof ext;
    hello[4] = (uint8_t)(n - 5); hello[8] = (uint8_t)(n - 9);

    stream_case_t c = stream_case();
    stream_send(&c, 0, 100U, hello, n, 16);
    assert(product_flow_sni(c.observation.entry)->result == PRODUCT_SNI_NAME);
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_COMPLETE);
    assert(!strcmp(product_flow_sni(c.observation.entry)->name, "example.tests"));
    assert(c.observation.entry->http_mode == PRODUCT_HTTP_NOT_HTTP);
    /* Advance LPI to its normal 20-packet completion window with TLS app data,
     * then verify product_flow_entry_is_identify_done() reaches 1 (previously
     * stuck at 0 forever because http_mode stayed PRODUCT_HTTP_UNDECIDED). */
    const uint8_t tls_app[16] = { 0x17, 0x03, 0x03, 0x00, 0x0b, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };
    uint32_t next_seq = 100U + n;
    for (unsigned pkt = 1; pkt < 20; ++pkt) {
      stream_send(&c, 0, next_seq, tls_app, sizeof(tls_app), 16);
      next_seq += sizeof(tls_app);
    }
    assert(product_flow_lpi(c.observation.entry)->stop_reason != 0U);
    assert(product_flow_entry_is_identify_done(c.observation.entry) == 1);
    product_flow_runtime_destroy(c.pool);
  }

  /* 2. Standards R4 P1-1: SYN(seq=1000) -> snapshot capture -> split "GE"(seq=1001)
   *    -> snapshot restore MUST restore syn_started==1 and syn_sequence[0]==1001
   *    so retransmitted full HTTP request parses Host cleanly without BYTE_BUDGET. */
  {
    stream_case_t c = { .facts = { .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 6,
      .source_port = 42000, .destination_port = 80, .l4_header_length = 20, .tcp_window = 65535 } };
    c.facts.source_address[0] = 10; c.facts.destination_address[0] = 11;
    product_worker_layout_t layout = { 1, 1 };
    assert(!product_owner_assign(&layout, &c.facts, &c.owner));
    assert(!product_flow_runtime_create(&c.pool, 0, 1, 7, 1));
    stream_send(&c, 0, 1000U, NULL, 0, 2); /* SYN -> syn_sequence[0] = 1001 */
    assert((c.observation.entry->syn_started & 1U) == 1U);
    assert(c.observation.entry->recog != NULL);
    assert(c.observation.entry->recog->syn_sequence[0] == 1001U);

    product_flow_http_snapshot_t snap;
    product_flow_http_snapshot_capture(c.observation.entry, &snap);
    assert(snap.valid == 1U && snap.syn_started == 1U && snap.had_recog == 1U);

    const uint8_t split_ge[2] = { 'G', 'E' };
    stream_send(&c, 0, 1001U, split_ge, sizeof(split_ge), 16);
    assert(c.observation.entry->http.prefix_length == 2U);

    assert(product_flow_http_snapshot_restore(
      c.pool, c.observation.slot, 7, c.observation.entry->incarnation, &snap)
      == PRODUCT_FLOW_ENTRY_STATUS_OK);
    assert((c.observation.entry->syn_started & 1U) == 1U);
    assert(c.observation.entry->http.prefix_length == 0U);
    assert(c.observation.entry->recog->syn_sequence[0] == 1001U);

    const char *req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    stream_send(&c, 0, 1001U, (const uint8_t *)req, (uint32_t)strlen(req), 16);
    assert(c.observation.entry->http_mode == PRODUCT_HTTP_ACTIVE);
    assert(c.observation.entry->http_state != NULL);
    assert(c.observation.entry->http_state->pending_count == 1U);
    assert(c.observation.entry->cold != NULL);
    assert(!strcmp(c.observation.entry->cold->pending[0].name, "example.com"));
    assert(product_flow_sni(c.observation.entry)->stop == PRODUCT_SNI_UNSUPPORTED);
    assert(product_flow_sni(c.observation.entry)->handshake_seen == 0U);
    assert(product_sni_is_over_budget_failure(product_flow_sni(c.observation.entry)) == 0);
    product_flow_runtime_destroy(c.pool);
  }

  /* 3. Spec R4 P0-1(c): 1B "x" UDP precursor -> split DTLS 1.2 ClientHello frag 0
   *    -> server HelloVerifyRequest reply (must NOT stop DTLS as UNSUPPORTED)
   *    -> client DTLS ClientHello frag 1 -> SNI extracted cleanly. */
  {
    /* Build DTLS 1.2 ClientHello body (with 1B cookie_len=0 after session_id_len=0) */
    const uint8_t sni_ext[] = {
      0x00, 0x16, /* extensions_len = 22 */
      0x00, 0x00, 0x00, 0x12, /* server_name ext len 18 */
      0x00, 0x10, /* server_name_list len 16 */
      0x00, 0x00, 0x0d, /* host_name len 13 */
      'e','x','a','m','p','l','e','.','t','e','s','t','s'
    };
    uint8_t body[66];
    unsigned blen = 0;
    body[blen++] = 0xfe; body[blen++] = 0xfd; /* DTLS 1.2 */
    memset(body + blen, 0x11, 32); blen += 32; /* random */
    body[blen++] = 0; /* session_id len */
    body[blen++] = 0; /* DTLS cookie len */
    body[blen++] = 0; body[blen++] = 2; /* cipher_suites len = 2 */
    body[blen++] = 0x00; body[blen++] = 0x2f;
    body[blen++] = 1; body[blen++] = 0; /* compression methods */
    memcpy(body + blen, sni_ext, sizeof(sni_ext)); blen += sizeof(sni_ext);
    assert(blen == 66U);

    /* Fragment 0: bytes [0, 33), Fragment 1: bytes [33, 66) */
    uint8_t dtls_f0[13 + 12 + 33], dtls_f1[13 + 12 + 33];
    const uint8_t rec_hdr[13] = { 22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 45 };
    memcpy(dtls_f0, rec_hdr, 13);
    dtls_f0[13] = 1; /* ClientHello */
    dtls_f0[14] = 0; dtls_f0[15] = 0; dtls_f0[16] = (uint8_t)blen;
    dtls_f0[17] = 0; dtls_f0[18] = 0; /* message_seq = 0 */
    dtls_f0[19] = 0; dtls_f0[20] = 0; dtls_f0[21] = 0; /* frag_offset = 0 */
    dtls_f0[22] = 0; dtls_f0[23] = 0; dtls_f0[24] = 33; /* frag_len = 33 */
    memcpy(dtls_f0 + 25, body, 33);

    memcpy(dtls_f1, rec_hdr, 13);
    dtls_f1[10] = 2;
    dtls_f1[13] = 1;
    dtls_f1[14] = 0; dtls_f1[15] = 0; dtls_f1[16] = (uint8_t)blen;
    dtls_f1[17] = 0; dtls_f1[18] = 0;
    dtls_f1[19] = 0; dtls_f1[20] = 0; dtls_f1[21] = 33; /* frag_offset = 33 */
    dtls_f1[22] = 0; dtls_f1[23] = 0; dtls_f1[24] = 33;
    memcpy(dtls_f1 + 25, body + 33, 33);

    /* Server HelloVerifyRequest (handshake type = 3, which would fail type!=1 if mis-fed) */
    uint8_t srv_hvr[13 + 12 + 4] = {
      22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1, 0, 16,
      3, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 4,
      0xfe, 0xfd, 1, 0xaa
    };

    product_flow_runtime_t *pool = NULL;
    assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
    product_packet_facts_t fc = { .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 17,
      .source_port = 43210, .destination_port = 4433, .l4_header_length = 8 };
    fc.source_address[0] = 10; fc.destination_address[0] = 11;
    product_packet_facts_t fs = { .l3_status = 1, .l4_status = 1, .ip_family = 4, .protocol = 17,
      .source_port = 4433, .destination_port = 43210, .l4_header_length = 8 };
    fs.source_address[0] = 11; fs.destination_address[0] = 10;
    product_worker_layout_t layout = { 1, 1 };
    product_owner_assignment_t oc, os;
    assert(!product_owner_assign(&layout, &fc, &oc));
    assert(!product_owner_assign(&layout, &fs, &os));
    product_flow_entry_observation_t o;

    /* Pkt 1: 1B "x" precursor (s->attempts becomes 1, cold remains NULL) */
    fc.transport_length = 9; fc.packet_length = 29;
    product_flow_entry_packet_t pc = { .facts = &fc, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 100 };
    assert(!product_flow_entry_observe(pool, &oc, &pc, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &fc, (const uint8_t *)"x", 1));
    assert(product_flow_sni(o.entry)->attempts == 1U && product_flow_sni(o.entry)->stop == 0U);
    assert(o.entry->cold == NULL);

    /* Pkt 2: Client DTLS frag 0 -> adopts DTLS, anchors q->direction = ORIG */
    fc.transport_length = (uint16_t)(8 + sizeof(dtls_f0)); fc.packet_length = fc.transport_length + 20;
    pc.timestamp = 200;
    assert(!product_flow_entry_observe(pool, &oc, &pc, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &fc, dtls_f0, sizeof(dtls_f0)));
    assert(product_flow_sni(o.entry)->dtls == 1U && product_flow_sni(o.entry)->handshake_seen == 1U);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_RUNNING);
    assert(o.entry->cold != NULL && o.entry->cold->quic_crypto.direction == PRODUCT_FLOW_DIRECTION_ORIG);

    /* Pkt 3: Server HelloVerifyRequest reply -> ignored by direction anchor (NO UNSUPPORTED!) */
    fs.transport_length = (uint16_t)(8 + sizeof(srv_hvr)); fs.packet_length = fs.transport_length + 20;
    product_flow_entry_packet_t ps = { .facts = &fs, .policy = { 7, 1, 1 }, .uid = 17, .timestamp = 300 };
    assert(!product_flow_entry_observe(pool, &os, &ps, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &fs, srv_hvr, sizeof(srv_hvr)));
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_RUNNING);

    /* Pkt 4: Client DTLS frag 1 -> reassembles & extracts SNI cleanly */
    fc.transport_length = (uint16_t)(8 + sizeof(dtls_f1)); fc.packet_length = fc.transport_length + 20;
    pc.timestamp = 400;
    assert(!product_flow_entry_observe(pool, &oc, &pc, 0, &o));
    assert(!product_flow_entry_identify(pool, o.slot, 7, o.entry->incarnation, &fc, dtls_f1, sizeof(dtls_f1)));
    assert(product_flow_sni(o.entry)->result == PRODUCT_SNI_NAME);
    assert(product_flow_sni(o.entry)->stop == PRODUCT_SNI_COMPLETE);
    assert(!strcmp(product_flow_sni(o.entry)->name, "example.tests"));
    product_flow_runtime_destroy(pool);
  }
  puts("R4 single-packet TLS http_mode/identify_done, HTTP snapshot syn_sequence restore, DTLS late adoption + server reply anchor: PASS");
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
  non_tls_small_prefix_and_handshake_seen_distinction();
  r2_p0_2_tcp_evasion_adversarial();
  r4_single_packet_tls_http_and_snapshot_and_dtls_regression();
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
