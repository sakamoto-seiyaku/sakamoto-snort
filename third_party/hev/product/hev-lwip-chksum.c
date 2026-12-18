/* SPDX-License-Identifier: MIT */
#include "lwipopts.h"
#include <string.h>
#if defined(__aarch64__) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#include <arm_neon.h>
#define SAKAMOTO_CHKSUM_NEON 1
#elif defined(__x86_64__) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#include <emmintrin.h>
#define SAKAMOTO_CHKSUM_SSE2 1
#endif

#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
/* Standalone lwIP has no HEV owner. The owner supplies its bound runtime
 * choice without adding any writable state to the lwIP archive: production
 * keeps sakamoto_hev_scalar_chksum_owners == 0 so checksum() avoids TLS
 * lookup and weak-call indirection per packet. */
extern int hev_owner_scalar_chksum(void) __attribute__((weak));
extern uint32_t sakamoto_hev_scalar_chksum_owners __attribute__((weak));

static inline uint64_t add_word(uint64_t sum, uint64_t word)
{
  uint64_t next = sum + word;
  return next + (next < sum);
}

#if !defined(SAKAMOTO_CHKSUM_NEON) && !defined(SAKAMOTO_CHKSUM_SSE2)
/* 2^64 == 1 modulo 65535. End-around carry can therefore be delayed to
 * the end of each block, with no change to either representation of zero. */
static inline uint64_t add_block(uint64_t sum, const uint64_t w[8])
{
  uint64_t a = add_word(add_word(w[0], w[1]), add_word(w[2], w[3]));
  uint64_t b = add_word(add_word(w[4], w[5]), add_word(w[6], w[7]));
  return add_word(sum, add_word(a, b));
}
#endif

/* Specialize the two loops via compile-time do_copy so neither plain
 * checksumming nor fused copy+checksum has a per-block destination branch.
 * memcpy/unaligned SIMD loads handle odd addresses. */
static inline __attribute__((always_inline)) uint16_t
checksum(uint8_t *dst, const uint8_t *src, int len, int do_copy)
{
  if (len <= 0) return 0;
  if (&sakamoto_hev_scalar_chksum_owners &&
      __builtin_expect(__atomic_load_n(&sakamoto_hev_scalar_chksum_owners,
                                       __ATOMIC_RELAXED) != 0, 0) &&
      hev_owner_scalar_chksum && hev_owner_scalar_chksum()) {
    if (do_copy) memcpy(dst, src, (size_t)len);
    return lwip_standard_chksum(src, len);
  }
  uint64_t sum = 0;
#if defined(SAKAMOTO_CHKSUM_NEON)
  /* Short headers (<= 40 B, e.g. IPv4 20 B / IPv6 40 B) bypass NEON lane
   * setup/horizontal reduction and use the aligned-safe 64-bit memcpy path.
   * For larger payloads, process <= 65536 B per chunk with 4 independent
   * accumulators (128 B unrolled hot loop, <= 1024 * 2 * 65535 < 2^28/lane). */
  if (len > 40) {
    while (len >= 16) {
      int chunk = len > 65536 ? 65536 : len;
      uint32x4_t acc0 = vdupq_n_u32(0);
      uint32x4_t acc1 = vdupq_n_u32(0);
      uint32x4_t acc2 = vdupq_n_u32(0);
      uint32x4_t acc3 = vdupq_n_u32(0);
      while (chunk >= 128) {
        uint8x16_t v0 = vld1q_u8(src);
        uint8x16_t v1 = vld1q_u8(src + 16);
        uint8x16_t v2 = vld1q_u8(src + 32);
        uint8x16_t v3 = vld1q_u8(src + 48);
        uint8x16_t v4 = vld1q_u8(src + 64);
        uint8x16_t v5 = vld1q_u8(src + 80);
        uint8x16_t v6 = vld1q_u8(src + 96);
        uint8x16_t v7 = vld1q_u8(src + 112);
        if (do_copy) {
          vst1q_u8(dst, v0);
          vst1q_u8(dst + 16, v1);
          vst1q_u8(dst + 32, v2);
          vst1q_u8(dst + 48, v3);
          vst1q_u8(dst + 64, v4);
          vst1q_u8(dst + 80, v5);
          vst1q_u8(dst + 96, v6);
          vst1q_u8(dst + 112, v7);
          dst += 128;
        }
        acc0 = vpadalq_u16(acc0, vreinterpretq_u16_u8(v0));
        acc1 = vpadalq_u16(acc1, vreinterpretq_u16_u8(v1));
        acc2 = vpadalq_u16(acc2, vreinterpretq_u16_u8(v2));
        acc3 = vpadalq_u16(acc3, vreinterpretq_u16_u8(v3));
        acc0 = vpadalq_u16(acc0, vreinterpretq_u16_u8(v4));
        acc1 = vpadalq_u16(acc1, vreinterpretq_u16_u8(v5));
        acc2 = vpadalq_u16(acc2, vreinterpretq_u16_u8(v6));
        acc3 = vpadalq_u16(acc3, vreinterpretq_u16_u8(v7));
        src += 128;
        chunk -= 128;
        len -= 128;
      }
      while (chunk >= 64) {
        uint8x16_t v0 = vld1q_u8(src);
        uint8x16_t v1 = vld1q_u8(src + 16);
        uint8x16_t v2 = vld1q_u8(src + 32);
        uint8x16_t v3 = vld1q_u8(src + 48);
        if (do_copy) {
          vst1q_u8(dst, v0);
          vst1q_u8(dst + 16, v1);
          vst1q_u8(dst + 32, v2);
          vst1q_u8(dst + 48, v3);
          dst += 64;
        }
        acc0 = vpadalq_u16(acc0, vreinterpretq_u16_u8(v0));
        acc1 = vpadalq_u16(acc1, vreinterpretq_u16_u8(v1));
        acc2 = vpadalq_u16(acc2, vreinterpretq_u16_u8(v2));
        acc3 = vpadalq_u16(acc3, vreinterpretq_u16_u8(v3));
        src += 64;
        chunk -= 64;
        len -= 64;
      }
      while (chunk >= 16) {
        uint8x16_t v0 = vld1q_u8(src);
        if (do_copy) {
          vst1q_u8(dst, v0);
          dst += 16;
        }
        acc0 = vpadalq_u16(acc0, vreinterpretq_u16_u8(v0));
        src += 16;
        chunk -= 16;
        len -= 16;
      }
      uint32x4_t sum01 = vaddq_u32(acc0, acc1);
      uint32x4_t sum23 = vaddq_u32(acc2, acc3);
      uint64x2_t wide = vaddq_u64(vpaddlq_u32(sum01), vpaddlq_u32(sum23));
      sum = add_word(sum, vgetq_lane_u64(wide, 0));
      sum = add_word(sum, vgetq_lane_u64(wide, 1));
    }
  }
#elif defined(SAKAMOTO_CHKSUM_SSE2)
  /* Baseline x86-64 SSE2: skip vector setup for <= 40 B short headers.
   * Larger payloads use 32-bit lane widening with 65536 B chunking
   * (max per lane <= 4096 * 65535 < 2^28, merged <= 8192 * 65535 < 2^29). */
  if (len > 40) {
    const __m128i zero = _mm_setzero_si128();
    while (len >= 16) {
      int chunk = len > 65536 ? 65536 : len;
      __m128i acc0 = zero;
      __m128i acc1 = zero;
      while (chunk >= 64) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(const void *)src);
        __m128i v1 = _mm_loadu_si128((const __m128i *)(const void *)(src + 16));
        __m128i v2 = _mm_loadu_si128((const __m128i *)(const void *)(src + 32));
        __m128i v3 = _mm_loadu_si128((const __m128i *)(const void *)(src + 48));
        if (do_copy) {
          _mm_storeu_si128((__m128i *)(void *)dst, v0);
          _mm_storeu_si128((__m128i *)(void *)(dst + 16), v1);
          _mm_storeu_si128((__m128i *)(void *)(dst + 32), v2);
          _mm_storeu_si128((__m128i *)(void *)(dst + 48), v3);
          dst += 64;
        }
        acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v0, zero));
        acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v0, zero));
        acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v1, zero));
        acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v1, zero));
        acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v2, zero));
        acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v2, zero));
        acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v3, zero));
        acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v3, zero));
        src += 64;
        chunk -= 64;
        len -= 64;
      }
      while (chunk >= 16) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(const void *)src);
        if (do_copy) {
          _mm_storeu_si128((__m128i *)(void *)dst, v0);
          dst += 16;
        }
        acc0 = _mm_add_epi32(acc0, _mm_unpacklo_epi16(v0, zero));
        acc1 = _mm_add_epi32(acc1, _mm_unpackhi_epi16(v0, zero));
        src += 16;
        chunk -= 16;
        len -= 16;
      }
      __m128i total = _mm_add_epi32(acc0, acc1);
      uint32_t lanes[4];
      _mm_storeu_si128((__m128i *)(void *)lanes, total);
      uint64_t chunk_sum = (uint64_t)lanes[0] + lanes[1] + lanes[2] + lanes[3];
      sum = add_word(sum, chunk_sum);
    }
  }
#else
  while (len >= 64) {
    uint64_t words[8];
    memcpy(words, src, 64);
    if (do_copy) { memcpy(dst, words, 64); dst += 64; }
    sum = add_block(sum, words);
    src += 64;
    len -= 64;
  }
#endif
  while (len >= 8) {
    uint64_t word;
    memcpy(&word, src, 8);
    if (do_copy) { memcpy(dst, &word, 8); dst += 8; }
    sum = add_word(sum, word);
    src += 8;
    len -= 8;
  }
  /* Fold first: the remaining seven bytes cannot overflow a 64-bit
   * accumulator. Use fixed-size copies even for a short IPv4 header. */
  sum = (sum >> 32) + (uint32_t)sum;
  if (len & 4) {
    uint32_t word;
    memcpy(&word, src, 4);
    if (do_copy) { memcpy(dst, &word, 4); dst += 4; }
    src += 4;
    sum += word;
  }
  if (len & 2) {
    uint16_t word;
    memcpy(&word, src, 2);
    if (do_copy) { memcpy(dst, &word, 2); dst += 2; }
    src += 2;
    sum += word;
  }
  if (len & 1) {
    uint16_t tail = 0;
    memcpy(&tail, src, 1); /* pad on the wire, independent of CPU endian */
    if (do_copy) *dst = *src;
    sum += tail;
  }
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  return (uint16_t)((sum >> 16) + (uint16_t)sum);
}

uint16_t sakamoto_lwip_chksum(const void *dataptr, int len)
{ return checksum(NULL, dataptr, len, 0); }

uint16_t sakamoto_lwip_chksum_copy(void *dst, const void *src, uint16_t len)
{
  if (!dst) return sakamoto_lwip_chksum(src, len);
  return checksum(dst, src, len, 1);
}
#endif
