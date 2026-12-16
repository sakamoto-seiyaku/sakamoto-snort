/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_isa_crc32c.h"
#include "product_platform_caps.h"

#include <pthread.h>
#include <string.h>

#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__)) && \
    defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include <arm_acle.h>
#define SAKAMOTO_HAVE_ARM64_CRC32_TARGET 1
#endif

#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#include <nmmintrin.h>
#define SAKAMOTO_HAVE_X86_SSE42_TARGET 1
#endif

#define CRC32C_POLY 0x82f63b78U

static pthread_once_t g_slicing8_once = PTHREAD_ONCE_INIT;
static uint32_t g_slicing8[8][256];

static void
slicing8_init (void)
{
  for (uint32_t i = 0; i < 256U; ++i)
    {
      uint32_t c = i;
      for (unsigned b = 0; b < 8U; ++b)
        c = (c >> 1) ^ ((c & 1U) ? CRC32C_POLY : 0U);
      g_slicing8[0][i] = c;
    }
  for (unsigned t = 1; t < 8U; ++t)
    {
      for (uint32_t i = 0; i < 256U; ++i)
        {
          uint32_t c = g_slicing8[t - 1][i];
          g_slicing8[t][i] = (c >> 8) ^ g_slicing8[0][c & 0xffU];
        }
    }
}

uint32_t
product_crc32c_update_sw (uint32_t crc, const uint8_t *bytes, size_t len)
{
  if (!bytes || !len)
    return crc;
  pthread_once (&g_slicing8_once, slicing8_init);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  while (len >= 8U)
    {
      uint32_t lo, hi;
      memcpy (&lo, bytes, 4U);
      memcpy (&hi, bytes + 4U, 4U);
      lo ^= crc;
      crc = g_slicing8[7][lo & 0xffU]
          ^ g_slicing8[6][(lo >> 8) & 0xffU]
          ^ g_slicing8[5][(lo >> 16) & 0xffU]
          ^ g_slicing8[4][(lo >> 24) & 0xffU]
          ^ g_slicing8[3][hi & 0xffU]
          ^ g_slicing8[2][(hi >> 8) & 0xffU]
          ^ g_slicing8[1][(hi >> 16) & 0xffU]
          ^ g_slicing8[0][(hi >> 24) & 0xffU];
      bytes += 8U;
      len -= 8U;
    }
#endif
  while (len--)
    crc = (crc >> 8) ^ g_slicing8[0][(crc ^ *bytes++) & 0xffU];
  return crc;
}

#if defined(SAKAMOTO_HAVE_ARM64_CRC32_TARGET)
__attribute__ ((noinline, target ("+crc")))
static uint32_t
crc32c_update_arm64_hw (uint32_t crc, const uint8_t *bytes, size_t len)
{
  while (len >= 32U)
    {
      uint64_t w0, w1, w2, w3;
      memcpy (&w0, bytes, 8U);
      memcpy (&w1, bytes + 8U, 8U);
      memcpy (&w2, bytes + 16U, 8U);
      memcpy (&w3, bytes + 24U, 8U);
      crc = __crc32cd (crc, w0);
      crc = __crc32cd (crc, w1);
      crc = __crc32cd (crc, w2);
      crc = __crc32cd (crc, w3);
      bytes += 32U;
      len -= 32U;
    }
  while (len >= 8U)
    {
      uint64_t w;
      memcpy (&w, bytes, 8U);
      crc = __crc32cd (crc, w);
      bytes += 8U;
      len -= 8U;
    }
  if (len >= 4U)
    {
      uint32_t w;
      memcpy (&w, bytes, 4U);
      crc = __crc32cw (crc, w);
      bytes += 4U;
      len -= 4U;
    }
  if (len >= 2U)
    {
      uint16_t w;
      memcpy (&w, bytes, 2U);
      crc = __crc32ch (crc, w);
      bytes += 2U;
      len -= 2U;
    }
  if (len)
    crc = __crc32cb (crc, *bytes);
  return crc;
}
#endif

#if defined(SAKAMOTO_HAVE_X86_SSE42_TARGET)
__attribute__ ((noinline, target ("sse4.2")))
static uint32_t
crc32c_update_x86_sse42 (uint32_t crc, const uint8_t *bytes, size_t len)
{
  uint64_t acc = crc;
  while (len >= 32U)
    {
      uint64_t w0, w1, w2, w3;
      memcpy (&w0, bytes, 8U);
      memcpy (&w1, bytes + 8U, 8U);
      memcpy (&w2, bytes + 16U, 8U);
      memcpy (&w3, bytes + 24U, 8U);
      acc = _mm_crc32_u64 (acc, w0);
      acc = _mm_crc32_u64 (acc, w1);
      acc = _mm_crc32_u64 (acc, w2);
      acc = _mm_crc32_u64 (acc, w3);
      bytes += 32U;
      len -= 32U;
    }
  while (len >= 8U)
    {
      uint64_t w;
      memcpy (&w, bytes, 8U);
      acc = _mm_crc32_u64 (acc, w);
      bytes += 8U;
      len -= 8U;
    }
  crc = (uint32_t) acc;
  if (len >= 4U)
    {
      uint32_t w;
      memcpy (&w, bytes, 4U);
      crc = _mm_crc32_u32 (crc, w);
      bytes += 4U;
      len -= 4U;
    }
  if (len >= 2U)
    {
      uint16_t w;
      memcpy (&w, bytes, 2U);
      crc = _mm_crc32_u16 (crc, w);
      bytes += 2U;
      len -= 2U;
    }
  if (len)
    crc = _mm_crc32_u8 (crc, *bytes);
  return crc;
}
#endif

uint32_t
product_crc32c_update (uint32_t crc, const uint8_t *bytes, size_t len)
{
  if (!bytes || !len)
    return crc;
  const uint64_t isa = product_platform_caps_get ()->isa_mask;
#if defined(SAKAMOTO_HAVE_ARM64_CRC32_TARGET)
  if (isa & PRODUCT_CAP_ISA_CRC32)
    return crc32c_update_arm64_hw (crc, bytes, len);
#elif defined(SAKAMOTO_HAVE_X86_SSE42_TARGET)
  if (isa & PRODUCT_CAP_ISA_SSE42)
    return crc32c_update_x86_sse42 (crc, bytes, len);
#else
  (void) isa;
#endif
  return product_crc32c_update_sw (crc, bytes, len);
}

const char *
product_crc32c_active_backend (void)
{
  const uint64_t isa = product_platform_caps_get ()->isa_mask;
#if defined(SAKAMOTO_HAVE_ARM64_CRC32_TARGET)
  if (isa & PRODUCT_CAP_ISA_CRC32)
    return "arm64-crc32";
#elif defined(SAKAMOTO_HAVE_X86_SSE42_TARGET)
  if (isa & PRODUCT_CAP_ISA_SSE42)
    return "x86-sse4.2";
#else
  (void) isa;
#endif
  return "sw-slicing8";
}
