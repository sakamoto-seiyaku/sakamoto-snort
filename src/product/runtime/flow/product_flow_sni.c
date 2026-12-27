/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_hello.h"
#include <string.h>

/* RFC5246 6.2/7.4.1.2 and RFC8446 4.1.2/5.1. Record spans refer into
 * the first packet or the sole reassembly cache, only during parsing. */
#define TLS_RECORDS 32U
#define TLS_EXTENSIONS 128U
#define TLS_WORK_LIMIT 131072U
typedef struct {
  const uint8_t *bytes;
  product_hello_span_t spans[TLS_RECORDS];
  unsigned count, span, offset, position, size;
} hello_reader_t;
static unsigned u16(const uint8_t *p) { return (unsigned)p[0]*256+p[1]; }
static unsigned take(hello_reader_t *r, unsigned n)
{
  unsigned value=0;
  while(n--) {
    while(r->span<r->count && r->offset==r->spans[r->span].size) {
      ++r->span;r->offset=0;
    }
    value=(value<<8)|r->bytes[r->spans[r->span].at+r->offset++];
    ++r->position;
  }
  return value;
}
static void skip(hello_reader_t *r,unsigned n)
{ while(n--) (void)take(r,1); }
static int vector(hello_reader_t *r,unsigned prefix,unsigned *size)
{
  if(prefix>r->size-r->position) return 0;
  *size=take(r,prefix);
  return *size<=r->size-r->position;
}
static int host_name(hello_reader_t *r,unsigned n,char name[PRODUCT_SNI_NAME_BYTES])
{
  if(!n || n>=PRODUCT_SNI_NAME_BYTES) return 0;
  unsigned label=0, numeric=1, previous=0, dots=0, octet=0, ip_valid=1;
  for(unsigned i=0;i<n;++i) {
    unsigned c=take(r,1);
    if(c>='A' && c<='Z') c+='a'-'A';
    if(c=='.') {
      if(!label || previous=='-') return 0;
      if(octet>255) ip_valid=0;
      ++dots;octet=0;label=0;
    } else {
      if(!((c>='a' && c<='z') || (c>='0' && c<='9') || c=='-')
         || (!label && c=='-') || ++label>63) return 0;
      if(c<'0' || c>'9') numeric=0;
      else if(octet<=255) octet=octet*10+c-'0';
    }
    name[i]=(char)c;previous=c;
  }
  name[n]=0;
  /* RFC6066 host_name excludes literal IPs, terminal dots and empty labels. */
  return label && previous!='-' && !(numeric && dots==3 && ip_valid && octet<=255);
}

static inline int tls_handshake_prefix(const uint8_t *p,unsigned n)
{
  return n>=1 && p[0]==22 && (n<2 || p[1]==3) && (n<3 || (p[2]>=1 && p[2]<=3));
}

/* 0 incomplete, otherwise terminal stop reason. Only COMPLETE publishes. */
static unsigned client_hello(const uint8_t *p,unsigned n,product_sni_state_t *s)
{
  hello_reader_t r={.bytes=p};
  unsigned at=0, wanted=0;
  while(at<n) {
    if(n-at<5) {
      if(at==0) {
        /* Reject obvious non-TLS prefixes immediately so plaintext/custom TCP
         * flows never stall in RUNNING or trigger over-budget fail-closed drops.
         * Even 1-2 byte TLS handshake prefixes (0x16 / 0x16 0x03) mark
         * handshake_seen so stalling to timeout/budget cannot fail open. */
        if(!tls_handshake_prefix(p,n))
          return PRODUCT_SNI_UNSUPPORTED;
        s->handshake_seen=1;
      }
      return PRODUCT_SNI_RUNNING;
    }
    if(p[at]!=22 || p[at+1]!=3 || p[at+2]<1 || p[at+2]>3) return PRODUCT_SNI_UNSUPPORTED;
    s->handshake_seen=1;
    unsigned size=u16(p+at+3);
    if(!size || size>16384) return PRODUCT_SNI_MALFORMED;
    if(size>PRODUCT_TCP_CACHE_SIDE_BYTES-5) return PRODUCT_SNI_BYTE_BUDGET;
    if(size>n-at-5) return PRODUCT_SNI_RUNNING;
    if(r.count==TLS_RECORDS) return PRODUCT_SNI_BYTE_BUDGET;
    r.spans[r.count].at=at+5;r.spans[r.count++].size=size;
    r.size+=size;at+=5+size;
    if(!wanted && r.size>=4) {
      unsigned type=take(&r,1);wanted=take(&r,3)+4;
      r.span=r.offset=r.position=0;
      if(type!=1) return PRODUCT_SNI_UNSUPPORTED;
      if(wanted<45) return PRODUCT_SNI_MALFORMED;
      if(wanted>PRODUCT_TCP_CACHE_SIDE_BYTES-5) return PRODUCT_SNI_BYTE_BUDGET;
    }
    if(wanted && r.size>=wanted) break;
  }
  if(!wanted || r.size<wanted) return PRODUCT_SNI_RUNNING;
  return product_sni_parse_hello(p,r.spans,r.count,r.size,s);
}
unsigned product_sni_parse_hello(const uint8_t *p,const product_hello_span_t *spans,
  unsigned count,unsigned total,product_sni_state_t *s)
{
  hello_reader_t r={.bytes=p,.count=count,.size=total};
  memcpy(r.spans,spans,count*sizeof *spans);
  if(total<4) return PRODUCT_SNI_RUNNING;
  unsigned type=take(&r,1),wanted=take(&r,3)+4;
  r.span=r.offset=r.position=0;
  if(type!=1) return PRODUCT_SNI_UNSUPPORTED;
  if(wanted<45) return PRODUCT_SNI_MALFORMED;
  if(wanted>PRODUCT_TCP_CACHE_SIDE_BYTES-5) return PRODUCT_SNI_BYTE_BUDGET;
  if(wanted>total) return PRODUCT_SNI_RUNNING;
  if(wanted>TLS_WORK_LIMIT-s->work) return PRODUCT_SNI_BYTE_BUDGET;
  s->work+=wanted;r.size=wanted;
  skip(&r,4);
  unsigned version=take(&r,2);
  if(version<0x0301 || version>0x0303) return PRODUCT_SNI_UNSUPPORTED;
  skip(&r,32);
  unsigned size;
  if(!vector(&r,1,&size) || size>32) return PRODUCT_SNI_MALFORMED;
  skip(&r,size);
  if(!vector(&r,2,&size) || !size || (size&1)) return PRODUCT_SNI_MALFORMED;
  skip(&r,size);
  if(!vector(&r,1,&size) || !size) return PRODUCT_SNI_MALFORMED;
  unsigned null_compression=0;
  for(unsigned i=0;i<size;++i) if(!take(&r,1)) null_compression=1;
  if(!null_compression) return PRODUCT_SNI_MALFORMED;
  char name[PRODUCT_SNI_NAME_BYTES]={0};
  unsigned name_length=0;
  if(r.position!=r.size) {
    if(!vector(&r,2,&size) || size!=r.size-r.position) return PRODUCT_SNI_MALFORMED;
    uint16_t extensions[TLS_EXTENSIONS];unsigned count=0;
    while(r.position<r.size) {
      if(r.size-r.position<4) return PRODUCT_SNI_MALFORMED;
      unsigned type=take(&r,2);
      if(count==TLS_EXTENSIONS) return PRODUCT_SNI_BYTE_BUDGET;
      for(unsigned i=0;i<count;++i) if(extensions[i]==type) return PRODUCT_SNI_MALFORMED;
      extensions[count++]=(uint16_t)type;
      if(!vector(&r,2,&size)) return PRODUCT_SNI_MALFORMED;
      if(type) {skip(&r,size);continue;}
      unsigned end=r.position+size, names;
      if(size<5 || !vector(&r,2,&names) || names!=size-2) return PRODUCT_SNI_MALFORMED;
      /* RFC6066 currently defines only host_name. Unknown NameType has no
       * defined framing to skip: keep the whole result unavailable. */
      if(take(&r,1)) return PRODUCT_SNI_UNSUPPORTED;
      if(!vector(&r,2,&name_length) || name_length!=end-r.position
         || !host_name(&r,name_length,name)) return PRODUCT_SNI_MALFORMED;
    }
  }
  s->result=name_length?PRODUCT_SNI_NAME:PRODUCT_SNI_ABSENT;
  s->name_length=(uint16_t)name_length;
  memcpy(s->name,name,sizeof name);
  return PRODUCT_SNI_COMPLETE;
}
uint32_t product_flow_sni_retained_bytes(const product_flow_entry_t *entry)
{
  if(!entry->cold || product_flow_direct_target(entry)) return 0;
  if(entry->key.protocol==17) return entry->cold->quic_crypto.length;
  const product_tcp_byte_cache_t *cache=&entry->cold->tcp_bytes;
  return cache->length[0]+cache->length[1];
}
void product_flow_sni_stop(product_flow_entry_t *entry,unsigned reason)
{
  /* The first stop publishes the final result and relinquishes this union.
   * A later stop (notably END) may find live HTTP/SOCKS state in its place.
   * Closing a flow that never needed recognition avoids faulting a 448B slot. */
  if(!entry->recog && reason == PRODUCT_SNI_FLOW_END) {
    ++entry->names_revision;
    if(entry->cold && !product_flow_direct_target(entry))
      product_flow_cold_release(entry);
    return;
  }
  product_flow_recog_t *recog = product_flow_recog_acquire(entry);
  if(recog->sni.stop) return;
  /* Central invariant: any TCP early termination (including timer-driven
   * product_flow_runtime_run_due TIMEOUT) that stops before offset 0 was ever
   * observed and ruled out as non-TLS MUST mark handshake_seen = 1 so it
   * cannot fail open past 2B domain enforcement or promote ct-fastpath. */
  if(entry->key.protocol==6
     && reason!=PRODUCT_SNI_COMPLETE
     && reason!=PRODUCT_SNI_UNSUPPORTED
     && reason!=PRODUCT_SNI_FLOW_END
     && (!entry->cold
         || (entry->cold->tcp_bytes.contiguous[0]==0
             && entry->cold->tcp_bytes.contiguous[1]==0))) {
    recog->sni.handshake_seen=1;
  }
  recog->sni.stop=(uint8_t)reason;
  recog->sni.deadline_us=0;
  ++entry->names_revision;
  if(entry->cold) product_flow_cold_release(entry);
}
int product_flow_sni_latch_late_udp_handshake(product_flow_entry_t *entry)
{
  if(!entry || entry->key.protocol!=17 || !entry->recog) return 0;
  product_sni_state_t *s=&entry->recog->sni;
  if(s->handshake_seen==0U
     && s->stop!=PRODUCT_SNI_RUNNING
     && s->stop!=PRODUCT_SNI_COMPLETE
     && s->stop!=PRODUCT_SNI_FLOW_END) {
    s->handshake_seen=1U;
    ++entry->names_revision;
    return 1;
  }
  return 0;
}
void product_flow_sni_observe(product_flow_entry_t *entry,
  const product_packet_facts_t *facts,const uint8_t *payload,uint32_t length)
{
  product_flow_recog_t *recog = product_flow_recog_acquire(entry);
  product_sni_state_t *s=&recog->sni;
  if(s->stop) {
    if(facts->protocol==17 && product_sni_udp_is_handshake_magic(payload,length))
      product_flow_sni_latch_late_udp_handshake(entry);
    return;
  }
  if(facts->protocol==17) {
    /* Allow late DTLS adoption after non-handshake UDP precursor packets (e.g.
     * STUN or 1B probes) as long as no QUIC handshake has been seen or buffered. */
    if(!s->dtls && !s->handshake_seen && !entry->cold && length
       && product_flow_dtls_candidate(payload,length)) {
      s->dtls=1;
      s->handshake_seen=1;
    }
    if(s->dtls) product_flow_dtls_observe(entry,payload,length);
    else product_flow_quic_observe(entry,payload,length);
    return;
  }
  if(facts->protocol!=6) {product_flow_sni_stop(entry,PRODUCT_SNI_UNSUPPORTED);return;}
  unsigned side=entry->last_flow_direction==PRODUCT_FLOW_DIRECTION_REPLY;
  product_tcp_byte_cache_t *cache=entry->cold ? &entry->cold->tcp_bytes : NULL;
  if(s->attempts && entry->last_seen-s->started_us>=PRODUCT_SNI_TIMEOUT_US) {
    if(!cache || cache->contiguous[side]==0) s->handshake_seen=1;
    product_flow_sni_stop(entry,PRODUCT_SNI_TIMEOUT);return;
  }
  uint32_t sequence=facts->tcp_sequence+!!(facts->tcp_flags&2);
  if(!length && !(facts->tcp_flags&2)) return;
  if(cache) {
    if(!cache->started[side]) {
      cache->started[side]=1;cache->base_sequence[side]=sequence;
    }
  } else if(!(entry->syn_started & (1U<<side))) {
    entry->syn_started |= (uint8_t)(1U<<side);
    recog->syn_sequence[side]=sequence;
  }
  if(!length) return;
  if(!s->attempts) {
    s->started_us=entry->last_seen;
    s->deadline_us=entry->last_seen>UINT64_MAX-PRODUCT_SNI_TIMEOUT_US
      ? UINT64_MAX : entry->last_seen+PRODUCT_SNI_TIMEOUT_US;
  }
  ++s->attempts;
  /* Unsigned subtraction handles wrap; the admitted window is far below
   * half the sequence space. Data preceding the anchored start is unsupported. */
  uint32_t first=sequence-(cache ? cache->base_sequence[side] : recog->syn_sequence[side]);
  /* A complete Hello can precede many kilobytes of coalesced data. Charge
   * only the intersection with the existing stream window; never extend it. */
  if(facts->is_gso && first<PRODUCT_TCP_CACHE_SIDE_BYTES &&
     length>PRODUCT_TCP_CACHE_SIDE_BYTES-first)
    length=PRODUCT_TCP_CACHE_SIDE_BYTES-first;
  if(first>=PRODUCT_TCP_CACHE_SIDE_BYTES || length>PRODUCT_TCP_CACHE_SIDE_BYTES-first
     || length>TLS_WORK_LIMIT-s->work) {
    /* Non-GSO oversized initial segment at offset 0: classify by TLS header
     * prefix so oversized plaintext never triggers 2B fail-closed while
     * oversized TLS ClientHello cannot bypass via early BYTE_BUDGET.
     * Out-of-order / high-offset exhaustion before offset 0 is ever seen
     * marks handshake_seen so an attacker cannot pre-exhaust the reassembly
     * window and then slip a real ClientHello past domain rules. */
    if(!first && (!cache || cache->contiguous[side]==0)) {
      if(!tls_handshake_prefix(payload,length)) {
        product_flow_sni_stop(entry,PRODUCT_SNI_UNSUPPORTED);return;
      }
      s->handshake_seen=1;
    } else if(!cache || cache->contiguous[side]==0) {
      s->handshake_seen=1;
    }
    product_flow_sni_stop(entry,PRODUCT_SNI_BYTE_BUDGET);return;
  }
  s->work+=length;
  if(!cache) {
    /* First span: charge exactly the same unique and contiguous bytes, but
     * parse directly from the synchronous borrow. A complete Hello or a
     * non-TLS head needs no reassembly slot, even transiently. */
    s->bytes+=length;
    if(!first) {
      s->work+=length; /* first span is at most 4096 bytes */
      /* HTTP takes uppercase origin bytes immediately, even before a
       * five-byte TLS header. Don't fault a transient TLS slot for them. */
      if(!side && length<5 && payload[0]>='A' && payload[0]<='Z' &&
         product_flow_http_lazy_cold(entry)) {
        product_flow_sni_stop(entry,PRODUCT_SNI_UNSUPPORTED);return;
      }
      unsigned stop=client_hello(payload,length,s);
      if(stop) {product_flow_sni_stop(entry,stop);return;}
    }
    cache=&product_flow_cold_acquire(entry)->tcp_bytes;
    for(unsigned i=0;i<2;++i) {
      cache->started[i]=(uint8_t)((entry->syn_started>>i)&1U);
      cache->base_sequence[i]=recog->syn_sequence[i];
    }
    memcpy(cache->bytes[side]+first,payload,length);
    cache->ranges[side][0].first=(uint16_t)first;
    cache->ranges[side][0].last=(uint16_t)(first+length);
    cache->range_count[side]=1;
    cache->length[side]=(uint16_t)length;
    if(!first) cache->contiguous[side]=(uint16_t)length;
    return;
  }
  unsigned last=first+length, count=cache->range_count[side], unique=length;
  unsigned begin=0,end=0, merged_first=first,merged_last=last;
  while(begin<count && cache->ranges[side][begin].last<first) ++begin;
  end=begin;
  while(end<count && cache->ranges[side][end].first<=last) {
    unsigned lo=cache->ranges[side][end].first,hi=cache->ranges[side][end].last;
    unsigned overlap_first=lo>first?lo:first,overlap_last=hi<last?hi:last;
    if(overlap_first<overlap_last) {
      unsigned overlap=overlap_last-overlap_first;
      if(memcmp(cache->bytes[side]+overlap_first,payload+overlap_first-first,overlap)) {
        if(cache->contiguous[side]==0) s->handshake_seen=1;
        product_flow_sni_stop(entry,PRODUCT_SNI_SEQUENCE);return;
      }
      unique-=overlap;
    }
    if(lo<merged_first) merged_first=lo;
    if(hi>merged_last) merged_last=hi;
    ++end;
  }
  if(count-(end-begin)==PRODUCT_TCP_CACHE_RANGES) {
    if(cache->contiguous[side]==0) s->handshake_seen=1;
    product_flow_sni_stop(entry,PRODUCT_SNI_BYTE_BUDGET);return;
  }
  if(unique) {
    memcpy(cache->bytes[side]+first,payload,length);
    memmove(&cache->ranges[side][begin+1],&cache->ranges[side][end],
      (count-end)*sizeof cache->ranges[side][0]);
    cache->ranges[side][begin].first=(uint16_t)merged_first;
    cache->ranges[side][begin].last=(uint16_t)merged_last;
    cache->range_count[side]=(uint8_t)(count-(end-begin)+1);
    cache->length[side]+=(uint16_t)unique;s->bytes+=unique;
  }
  unsigned contiguous=cache->range_count[side] && !cache->ranges[side][0].first
    ? cache->ranges[side][0].last:0;
  unsigned stop=PRODUCT_SNI_RUNNING;
  if(contiguous>cache->contiguous[side]) {
    cache->contiguous[side]=(uint16_t)contiguous;
    if(contiguous>TLS_WORK_LIMIT-s->work) {
      if(tls_handshake_prefix(cache->bytes[side],contiguous)) {
        s->handshake_seen=1;
        stop=PRODUCT_SNI_BYTE_BUDGET;
      } else {
        stop=PRODUCT_SNI_UNSUPPORTED;
      }
    } else {s->work+=contiguous;stop=client_hello(cache->bytes[side],contiguous,s);}
  }
  if(stop) product_flow_sni_stop(entry,stop);
  else if(s->attempts==PRODUCT_SNI_MAX_PACKETS) {
    if(cache->contiguous[side]==0) s->handshake_seen=1;
    product_flow_sni_stop(entry,PRODUCT_SNI_PACKET_BUDGET);
  }
}
