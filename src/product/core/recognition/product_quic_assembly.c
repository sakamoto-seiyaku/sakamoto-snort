/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_quic_assembly.h"
#include <string.h>

/* Sorted, disjoint half-open ranges cover only copied CRYPTO bytes. Identical
 * overlaps are valid retransmissions; conflicting content cannot be assembled. */
unsigned product_quic_insert_crypto(product_quic_crypto_t *q,product_sni_state_t *s,
  unsigned first,const uint8_t *data,unsigned size)
{
  if(first>PRODUCT_QUIC_CRYPTO_BYTES || size>PRODUCT_QUIC_CRYPTO_BYTES-first ||
     s->work>QUIC_WORK_LIMIT || size>QUIC_WORK_LIMIT-s->work) return PRODUCT_SNI_BYTE_BUDGET;
  s->work+=size;
  unsigned last=first+size,begin=0,end,lo=first,hi=last,unique=size;
  while(begin<q->range_count && q->ranges[begin].last<first) ++begin;
  end=begin;
  while(end<q->range_count && q->ranges[end].first<=last) {
    unsigned left=q->ranges[end].first,right=q->ranges[end].last;
    unsigned overlap_first=left>first?left:first,overlap_last=right<last?right:last;
    if(overlap_first<overlap_last) {
      unsigned overlap=overlap_last-overlap_first;
      if(memcmp(q->bytes+overlap_first,data+overlap_first-first,overlap))
        return PRODUCT_SNI_MALFORMED;
      unique-=overlap;
    }
    if(left<lo) lo=left;
    if(right>hi) hi=right;
    ++end;
  }
  if(!unique) return PRODUCT_SNI_RUNNING;
  if(q->range_count-(end-begin)==PRODUCT_QUIC_CRYPTO_RANGES)
    return PRODUCT_SNI_BYTE_BUDGET;
  memcpy(q->bytes+first,data,size);
  memmove(q->ranges+begin+1,q->ranges+end,
          (q->range_count-end)*sizeof q->ranges[0]);
  q->ranges[begin].first=(uint16_t)lo;q->ranges[begin].last=(uint16_t)hi;
  q->range_count=(uint8_t)(q->range_count-(end-begin)+1);
  q->length+=(uint16_t)unique;s->bytes+=unique;
  return PRODUCT_SNI_RUNNING;
}
