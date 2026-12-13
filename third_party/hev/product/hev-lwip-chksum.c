/* SPDX-License-Identifier: MIT */
#include "lwipopts.h"
#include <string.h>

#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
/* Standalone lwIP has no HEV owner. The owner supplies its bound runtime
 * choice without adding any writable state to the lwIP archive. */
extern int hev_owner_scalar_chksum(void) __attribute__((weak));

static inline uint64_t add_word(uint64_t sum, uint64_t word)
{
  uint64_t next = sum + word;
  return next + (next < sum);
}

/* 2^64 == 1 modulo 65535. End-around carry can therefore be delayed to
 * the end of each block, with no change to either representation of zero. */
static inline uint64_t add_block(uint64_t sum, const uint64_t w[8])
{
#if defined(__aarch64__)
  __asm__("adds %0, %0, %1\n\t"
          "adcs %0, %0, %2\n\t"
          "adcs %0, %0, %3\n\t"
          "adcs %0, %0, %4\n\t"
          "adcs %0, %0, %5\n\t"
          "adcs %0, %0, %6\n\t"
          "adcs %0, %0, %7\n\t"
          "adcs %0, %0, %8\n\t"
          "adc %0, %0, xzr"
          : "+&r"(sum)
          : "r"(w[0]), "r"(w[1]), "r"(w[2]), "r"(w[3]),
            "r"(w[4]), "r"(w[5]), "r"(w[6]), "r"(w[7]) : "cc");
  return sum;
#else
  uint64_t a = add_word(add_word(w[0], w[1]), add_word(w[2], w[3]));
  uint64_t b = add_word(add_word(w[4], w[5]), add_word(w[6], w[7]));
  return add_word(sum, add_word(a, b));
#endif
}

/* Specialize the two loops so plain checksumming has no per-block
 * destination branch. memcpy gives native words even at an odd address. */
static inline __attribute__((always_inline)) uint16_t
checksum(uint8_t *dst, const uint8_t *src, int len)
{
  if (len <= 0) return 0;
  if (hev_owner_scalar_chksum && hev_owner_scalar_chksum()) {
    if (dst) memcpy(dst, src, len);
    return lwip_standard_chksum(src, len);
  }
  uint64_t sum = 0;
  while (len >= 64) {
    uint64_t words[8];
    memcpy(words, src, 64);
    if (dst) { memcpy(dst, words, 64); dst += 64; }
    sum = add_block(sum, words);
    src += 64;
    len -= 64;
  }
  while (len >= 8) {
    uint64_t word;
    memcpy(&word, src, 8);
    if (dst) { memcpy(dst, &word, 8); dst += 8; }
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
    if (dst) { memcpy(dst, &word, 4); dst += 4; }
    src += 4;
    sum += word;
  }
  if (len & 2) {
    uint16_t word;
    memcpy(&word, src, 2);
    if (dst) { memcpy(dst, &word, 2); dst += 2; }
    src += 2;
    sum += word;
  }
  if (len & 1) {
    uint16_t tail = 0;
    memcpy(&tail, src, 1); /* pad on the wire, independent of CPU endian */
    if (dst) *dst = *src;
    sum += tail;
  }
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  return (uint16_t)((sum >> 16) + (uint16_t)sum);
}

uint16_t sakamoto_lwip_chksum(const void *dataptr, int len)
{ return checksum(NULL, dataptr, len); }

uint16_t sakamoto_lwip_chksum_copy(void *dst, const void *src, uint16_t len)
{ return checksum(dst, src, len); }
#endif
