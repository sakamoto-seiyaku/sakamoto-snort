/* SPDX-License-Identifier: AGPL-3.0-only */
#include "../../runtime/flow/product_hello.h"
#include "mbedtls/aes.h"
#include "mbedtls/gcm.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include <string.h>

#define QUIC_PACKET_BYTES 4096U
#define QUIC_SPANS 32U
#define QUIC_FRAMES 64U
#define QUIC_PACKETS 8U
#include "../../core/recognition/product_quic_assembly.h"

int product_quic_init(void)
{
  /* Upstream hardware-capability probes cache their result on first use.
   * Prime AES, GCM, and ARMv8 SHA-256 on the existing serialized graph startup
   * path, before owner workers can race their first Initial. All packet contexts
   * and key schedules remain stack-local after this one-time preparation. */
  const uint8_t key[16]={0};
  const uint8_t block[64]={0};
  uint8_t digest[32];
  mbedtls_aes_context aes;mbedtls_aes_init(&aes);
  int rc=mbedtls_aes_setkey_enc(&aes,key,128);
  mbedtls_aes_free(&aes);
  mbedtls_gcm_context gcm;mbedtls_gcm_init(&gcm);
  if(!rc) rc=mbedtls_gcm_setkey(&gcm,MBEDTLS_CIPHER_ID_AES,key,128);
  mbedtls_gcm_free(&gcm);
  mbedtls_sha256_context sha;mbedtls_sha256_init(&sha);
  if(!rc) rc=mbedtls_sha256_starts(&sha,0);
  if(!rc) rc=mbedtls_sha256_update(&sha,block,sizeof block);
  if(!rc) rc=mbedtls_sha256_finish(&sha,digest);
  mbedtls_sha256_free(&sha);
  return rc;
}

/* RFC2104 with fixed small public Initial keys, over the upstream SHA-256
 * primitive. Stack contexts avoid the generic MD/HKDF API's heap allocation. */
typedef struct {
  mbedtls_sha256_context inner,outer;
} initial_hmac_t;

static int hmac_prepare(initial_hmac_t *h,const uint8_t *key,unsigned key_size)
{
  uint8_t pad[64];
  memset(pad,0x36,sizeof pad);
  for(unsigned i=0;i<key_size;++i) pad[i]^=key[i];
  int rc=mbedtls_sha256_starts(&h->inner,0);
  if(!rc) rc=mbedtls_sha256_update(&h->inner,pad,sizeof pad);
  for(unsigned i=0;i<sizeof pad;++i) pad[i]^=0x36^0x5c;
  if(!rc) rc=mbedtls_sha256_starts(&h->outer,0);
  if(!rc) rc=mbedtls_sha256_update(&h->outer,pad,sizeof pad);
  mbedtls_platform_zeroize(pad,sizeof pad);
  return rc;
}
static int hmac_finish(initial_hmac_t *h,const uint8_t *input,unsigned size,
                       uint8_t output[32])
{
  uint8_t inner[32];
  int rc=mbedtls_sha256_update(&h->inner,input,size);
  if(!rc) rc=mbedtls_sha256_finish(&h->inner,inner);
  if(!rc) rc=mbedtls_sha256_update(&h->outer,inner,sizeof inner);
  if(!rc) rc=mbedtls_sha256_finish(&h->outer,output);
  mbedtls_platform_zeroize(inner,sizeof inner);
  return rc;
}
/* RFC8446 HKDF-Expand-Label, empty context and <=32 output bytes: exactly
 * one RFC5869 expansion block. Labels below are fixed, never packet input. */
static int initial_label(initial_hmac_t *h,const char *label,unsigned size,
                         uint8_t *output)
{
  uint8_t info[32]={0},block[32];
  unsigned n=(unsigned)strlen(label);
  info[1]=(uint8_t)size;info[2]=(uint8_t)(6+n);
  memcpy(info+3,"tls13 ",6);memcpy(info+9,label,n);
  info[10+n]=1;
  int rc=hmac_finish(h,info,11+n,block);
  if(!rc) memcpy(output,block,size);
  mbedtls_platform_zeroize(block,sizeof block);
  return rc;
}
static int client_label(const initial_hmac_t *prepared,initial_hmac_t *scratch,
                        const char *label,unsigned size,uint8_t *output)
{
  mbedtls_sha256_clone(&scratch->inner,&prepared->inner);
  mbedtls_sha256_clone(&scratch->outer,&prepared->outer);
  return initial_label(scratch,label,size,output);
}
typedef struct {
  uint8_t key[16],iv[12],hp[16];
} initial_keys_t;

static int initial_keys(const uint8_t *dcid,unsigned dcid_size,initial_keys_t *keys)
{
  static const uint8_t salt[20]={0x38,0x76,0x2c,0xf7,0xf5,0x59,0x34,0xb3,
    0x4d,0x17,0x9a,0xe6,0xa4,0xc8,0x0c,0xad,0xcc,0xbb,0x7f,0x0a};
  uint8_t secret[32],client[32];
  initial_hmac_t scratch,prepared;
  mbedtls_sha256_init(&scratch.inner);
  mbedtls_sha256_init(&scratch.outer);
  mbedtls_sha256_init(&prepared.inner);
  mbedtls_sha256_init(&prepared.outer);
  /* Consume the one-shot states directly. Only the client secret's two
   * pad blocks are shared, and only across this Initial's three labels. */
  int rc=hmac_prepare(&scratch,salt,sizeof salt);
  if(!rc) rc=hmac_finish(&scratch,dcid,dcid_size,secret);
  if(!rc) rc=hmac_prepare(&scratch,secret,sizeof secret);
  if(!rc) rc=initial_label(&scratch,"client in",sizeof client,client);
  if(!rc) rc=hmac_prepare(&prepared,client,sizeof client);
  if(!rc) rc=client_label(&prepared,&scratch,"quic key",sizeof keys->key,keys->key);
  if(!rc) rc=client_label(&prepared,&scratch,"quic iv",sizeof keys->iv,keys->iv);
  if(!rc) rc=client_label(&prepared,&scratch,"quic hp",sizeof keys->hp,keys->hp);
  mbedtls_sha256_free(&prepared.outer);
  mbedtls_sha256_free(&prepared.inner);
  mbedtls_sha256_free(&scratch.outer);
  mbedtls_sha256_free(&scratch.inner);
  mbedtls_platform_zeroize(secret,sizeof secret);
  mbedtls_platform_zeroize(client,sizeof client);
  if(rc) mbedtls_platform_zeroize(keys,sizeof *keys);
  return rc;
}
static int varint(const uint8_t *p,unsigned n,unsigned *at,uint64_t *value)
{
  if(*at>=n) return 0;
  unsigned size=1U<<(p[*at]>>6);
  if(size>n-*at) return 0;
  uint64_t v=p[(*at)++]&63;
  for(unsigned i=1;i<size;++i) v=(v<<8)|p[(*at)++];
  *value=v;return 1;
}
static unsigned frames(const uint8_t *p,unsigned n,product_flow_entry_t *entry)
{
  product_quic_crypto_t *q=&entry->cold->quic_crypto;
  product_sni_state_t *state=&product_flow_recog_acquire(entry)->sni;
  unsigned at=0,count=0,frame_count=0;
  while(at<n) {
    if(!p[at]) {++at;continue;}
    if(++frame_count>QUIC_FRAMES) return PRODUCT_SNI_BYTE_BUDGET;
    uint64_t type;
    if(!varint(p,n,&at,&type)) return PRODUCT_SNI_MALFORMED;
    if(type==1) continue; /* PING */
    if(type==2 || type==3) {
      uint64_t largest,delay,ranges,first;
      if(!varint(p,n,&at,&largest) || !varint(p,n,&at,&delay)
         || !varint(p,n,&at,&ranges) || !varint(p,n,&at,&first)
         || first>largest) return PRODUCT_SNI_MALFORMED;
      if(ranges>32) return PRODUCT_SNI_BYTE_BUDGET;
      largest-=first;
      for(unsigned i=0;i<ranges;++i) {
        uint64_t gap,range;
        if(!varint(p,n,&at,&gap) || !varint(p,n,&at,&range)
           || gap+2>largest || range>largest-gap-2) return PRODUCT_SNI_MALFORMED;
        largest-=gap+2+range;
      }
      if(type==3) for(unsigned i=0;i<3;++i)
        if(!varint(p,n,&at,&delay)) return PRODUCT_SNI_MALFORMED;
      continue;
    }
    if(type!=6) return PRODUCT_SNI_UNSUPPORTED;
    uint64_t offset,size;
    if(!varint(p,n,&at,&offset) || !varint(p,n,&at,&size) || size>n-at)
      return PRODUCT_SNI_MALFORMED;
    if(!size) continue;
    if(offset>PRODUCT_QUIC_CRYPTO_BYTES || size>PRODUCT_QUIC_CRYPTO_BYTES-offset
       || count==QUIC_SPANS) return PRODUCT_SNI_BYTE_BUDGET;
    ++count;
    unsigned stop=product_quic_insert_crypto(q,state,(unsigned)offset,p+at,(unsigned)size);
    if(stop) return stop;
    at+=(unsigned)size;
  }
  unsigned contiguous=q->range_count && !q->ranges[0].first?q->ranges[0].last:0;
  if(contiguous<=q->contiguous) return PRODUCT_SNI_RUNNING;
  q->contiguous=(uint16_t)contiguous;
  product_hello_span_t span={0,contiguous};
  return product_sni_parse_hello(q->bytes,&span,1,contiguous,state);
}
static inline int quic_long_header_version(const uint8_t *p, uint32_t n, uint32_t *ver_out)
{
  if(n<5U || (p[0]&0xc0U)!=0xc0U) return 0;
  uint32_t v=((uint32_t)p[1]<<24)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<8)|p[4];
  if(v==0x00000001U || v==0x6b3343cfU) {
    if(ver_out) *ver_out=v;
    return 1;
  }
  return 0;
}
/* Skip a non-Initial QUIC v1 long-header packet (0-RTT / Handshake) inside a
 * coalesced datagram so an early 0-RTT/Handshake packet never permanently
 * stops SNI inspection with UNSUPPORTED before the Initial arrives. */
static unsigned quic_skip_non_initial_long(const uint8_t *p, unsigned n, unsigned *consumed)
{
  if(n<6U) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  uint8_t ltype=(uint8_t)((p[0]&0x30U)>>4);
  /* Retry (0x3) carries no Length field; wait for the follow-up Initial datagram. */
  if(ltype==3U) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  unsigned at=5U;
  unsigned dcid_size=p[at++];
  if(dcid_size>20U || dcid_size>n-at) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  at+=dcid_size;
  if(at>=n) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  unsigned scid_size=p[at++];
  if(scid_size>20U || scid_size>n-at) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  at+=scid_size;
  uint64_t length=0;
  if(!varint(p,n,&at,&length) || length>n-at) { *consumed=n; return PRODUCT_SNI_RUNNING; }
  *consumed=at+(unsigned)length;
  return PRODUCT_SNI_RUNNING;
}
static unsigned initial(const uint8_t *p,unsigned n,product_flow_entry_t *entry,
                        unsigned *consumed)
{
  product_quic_crypto_t *q=entry->cold ? &entry->cold->quic_crypto : NULL;
  if(n<5) return PRODUCT_SNI_MALFORMED;
  uint32_t version=(uint32_t)p[1]<<24|(uint32_t)p[2]<<16|(uint32_t)p[3]<<8|p[4];
  if(version==0x6b3343cfU) {
    product_flow_recog_acquire(entry)->sni.handshake_seen=1;
    return PRODUCT_SNI_QUIC_VERSION;
  }
  if(version!=1) return PRODUCT_SNI_QUIC_VERSION;
  product_flow_recog_acquire(entry)->sni.handshake_seen=1;
  if((p[0]&0x30)!=0) return quic_skip_non_initial_long(p,n,consumed);
  if(n<6) return PRODUCT_SNI_MALFORMED;
  unsigned at=5;
  unsigned dcid_size=p[at++];
  if(dcid_size>20 || dcid_size>n-at) return PRODUCT_SNI_MALFORMED;
  const uint8_t *dcid=p+at;at+=dcid_size;
  if(q && q->anchored && (q->dcid_size!=dcid_size || memcmp(q->dcid,dcid,dcid_size)))
    return PRODUCT_SNI_UNSUPPORTED;
  if(at==n) return PRODUCT_SNI_MALFORMED;
  unsigned scid_size=p[at++];
  if(scid_size>20 || scid_size>n-at) return PRODUCT_SNI_MALFORMED;
  at+=scid_size;
  uint64_t token,length;
  if(!varint(p,n,&at,&token) || token>n-at) return PRODUCT_SNI_MALFORMED;
  at+=(unsigned)token;
  if(!varint(p,n,&at,&length) || length<20 || length>n-at) return PRODUCT_SNI_MALFORMED;
  unsigned end=at+(unsigned)length;
  *consumed=end;
  /* A bounded copy restores the protected header in-place and supplies
   * authenticated plaintext for borrowed spans. No Flow retains this buffer. */
  uint8_t packet[QUIC_PACKET_BYTES];
  memcpy(packet,p,end);
  initial_keys_t keys;
  uint8_t mask[16];
  if(initial_keys(dcid,dcid_size,&keys)) return PRODUCT_SNI_CRYPTO_ERROR;
  mbedtls_aes_context aes;mbedtls_aes_init(&aes);
  int rc=mbedtls_aes_setkey_enc(&aes,keys.hp,128);
  if(!rc) rc=mbedtls_aes_crypt_ecb(&aes,MBEDTLS_AES_ENCRYPT,p+at+4,mask);
  mbedtls_aes_free(&aes);
  if(rc) {
    mbedtls_platform_zeroize(&keys,sizeof keys);
    return PRODUCT_SNI_CRYPTO_ERROR;
  }
  packet[0]^=mask[0]&15;
  unsigned pn_size=(packet[0]&3)+1;
  uint64_t pn=0;
  for(unsigned i=0;i<pn_size;++i) {
    packet[at+i]^=mask[i+1];pn=(pn<<8)|packet[at+i];
  }
  /* RFC9000 Appendix A.3 after the first observed PN window. A missing
   * earlier flight cannot be guessed; only authenticated packets advance it. */
  if(q && q->anchored) {
    uint64_t expected=q->largest_pn+1,window=UINT64_C(1)<<(8*pn_size);
    pn=(expected&~(window-1))|pn;
    if(pn+window/2<=expected && pn<(UINT64_C(1)<<62)-window) pn+=window;
    else if(pn>expected+window/2 && pn>=window) pn-=window;
  }
  for(unsigned i=0;i<8;++i) keys.iv[11-i]^=(uint8_t)(pn>>(8*i));
  unsigned header=at+pn_size,body=end-header-16;
  mbedtls_gcm_context gcm;mbedtls_gcm_init(&gcm);
  rc=mbedtls_gcm_setkey(&gcm,MBEDTLS_CIPHER_ID_AES,keys.key,128);
  if(!rc) rc=mbedtls_gcm_auth_decrypt(&gcm,body,keys.iv,sizeof keys.iv,packet,header,
    p+end-16,16,p+header,packet+header);
  mbedtls_gcm_free(&gcm);
  mbedtls_platform_zeroize(&keys,sizeof keys);
  if(rc==MBEDTLS_ERR_GCM_AUTH_FAILED) return PRODUCT_SNI_QUIC_AUTH;
  if(rc) return PRODUCT_SNI_CRYPTO_ERROR;
  if(packet[0]&12) return PRODUCT_SNI_MALFORMED;
  /* Invalid or unauthenticated Initials never need reassembly storage. */
  if(!q) q=&product_flow_cold_acquire(entry)->quic_crypto;
  if(!q->anchored) {
    memcpy(q->dcid,dcid,dcid_size);q->dcid_size=(uint8_t)dcid_size;
    q->direction=entry->last_flow_direction;q->anchored=1;q->largest_pn=pn;
  } else if(pn>q->largest_pn) q->largest_pn=pn;
  return frames(packet+header,body,entry);
}
void product_flow_quic_observe(product_flow_entry_t *entry,
  const uint8_t *payload,uint32_t length)
{
  product_sni_state_t *s=&product_flow_recog_acquire(entry)->sni;
  if(s->attempts && entry->last_seen-s->started_us>=PRODUCT_SNI_TIMEOUT_US) {
    if(length && product_sni_udp_is_handshake_magic(payload,length))
      s->handshake_seen=1;
    product_flow_sni_stop(entry,PRODUCT_SNI_TIMEOUT);return;
  }
  if(!length) return;
  if(!s->attempts) {
    s->started_us=entry->last_seen;
    s->deadline_us=entry->last_seen>UINT64_MAX-PRODUCT_SNI_TIMEOUT_US
      ? UINT64_MAX : entry->last_seen+PRODUCT_SNI_TIMEOUT_US;
  }
  ++s->attempts;
  /* Detect QUIC v1 / v2 Long Header magic BEFORE byte-budget and <1200B checks
   * so oversized (>4096B), undersized (<1200B), QUIC v2 (0x6b3343cf), and
   * early 0-RTT/Handshake packets all mark handshake_seen = 1 while arbitrary
   * non-QUIC UDP payloads remain handshake_seen = 0 and never false-drop. */
  uint32_t lh_ver=0;
  int is_quic_lh=quic_long_header_version(payload,length,&lh_ver);
  if(is_quic_lh) s->handshake_seen=1;
  if(length>QUIC_PACKET_BYTES || length>QUIC_WORK_LIMIT-s->work) {
    product_flow_sni_stop(entry,PRODUCT_SNI_BYTE_BUDGET);return;
  }
  s->work+=length;
  unsigned stop=PRODUCT_SNI_RUNNING;
  if((payload[0]&0xc0)==0xc0 && (!entry->cold
      || entry->cold->quic_crypto.direction==entry->last_flow_direction)) {
    /* QUIC v2 is not decrypted here: fail closed via QUIC_VERSION regardless
     * of datagram length. For QUIC v1, early 0-RTT/Handshake packets may be
     * <1200B and arrive before Initial: keep waiting for Initial instead of
     * stopping permanently. */
    if(is_quic_lh && lh_ver==0x6b3343cfU) stop=PRODUCT_SNI_QUIC_VERSION;
    else if(length<1200) {
      if(is_quic_lh && lh_ver==1U && (payload[0]&0x30U)!=0U)
        stop=PRODUCT_SNI_RUNNING;
      else
        stop=PRODUCT_SNI_MALFORMED;
    } else for(unsigned at=0,packets=0;at<length;) {
      if((payload[at]&0xc0)!=0xc0) break;
      if(++packets>QUIC_PACKETS) {stop=PRODUCT_SNI_BYTE_BUDGET;break;}
      unsigned consumed=0;
      stop=initial(payload+at,length-at,entry,&consumed);
      if(stop) break;
      if(!consumed || consumed>length-at) break;
      at+=consumed;
    }
  }
  if(stop) product_flow_sni_stop(entry,stop);
  else if(s->attempts==PRODUCT_SNI_MAX_PACKETS)
    product_flow_sni_stop(entry,PRODUCT_SNI_PACKET_BUDGET);
}
