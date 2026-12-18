/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_platform_caps.h"
#include "product_isa_crc32c.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int
main (void)
{
  product_platform_caps_t base, masked, invalid;
  product_platform_caps_probe (&base, NULL);
  assert (base.page_size >= 4096U && (base.page_size & (base.page_size - 1U)) == 0);
  assert (base.kernel_major >= 3U);
  assert (!base.forced_mask_applied);
  assert (base.isa_mask == base.raw_isa_mask);
#if defined(__x86_64__)
  assert (base.arch_id == 2);
  assert ((base.isa_mask & PRODUCT_CAP_ISA_SSE2) != 0);
#elif defined(__aarch64__)
  assert (base.arch_id == 1);
  assert ((base.isa_mask & PRODUCT_CAP_ISA_NEON) != 0);
#endif

  /* Forced scalar mask must strip all ISA bits while preserving raw_isa_mask. */
  product_platform_caps_probe (&masked, "0x0");
  assert (masked.forced_mask_applied == 1);
  assert (masked.forced_mask == 0);
  assert (masked.isa_mask == 0);
  assert (masked.raw_isa_mask == base.raw_isa_mask);

  /* Forced subset mask cannot fabricate capabilities absent on host hardware. */
  product_platform_caps_probe (&masked, "0xffffffffffffffff");
  assert (masked.forced_mask_applied == 1);
  assert (masked.isa_mask == base.raw_isa_mask);

  /* Invalid, negative, signed, and leading-space env strings are rejected. */
  const char *bad_envs[] = { "not-a-number", "-1", " -0x1", "+1", " 0x0" };
  for (size_t i = 0; i < sizeof (bad_envs) / sizeof (bad_envs[0]); ++i)
    {
      product_platform_caps_probe (&invalid, bad_envs[i]);
      assert (invalid.forced_mask_applied == 0);
      assert (invalid.isa_mask == base.raw_isa_mask);
    }

  /* Global singleton returns valid cached caps. */
  product_platform_caps_init ();
  const product_platform_caps_t *global = product_platform_caps_get ();
  assert (global != NULL);
  assert (global->page_size == base.page_size);

  char buf[512];
  size_t len = product_platform_caps_format (&base, buf, sizeof (buf));
  assert (len > 0 && len < sizeof (buf));
  assert (strstr (buf, "arch=") != NULL);
  assert (strstr (buf, "page_size=") != NULL);
  assert (strstr (buf, "isa_mask=0x") != NULL);
  assert (strstr (buf, "kernel_mask=0x") != NULL);

  product_platform_caps_probe (&masked, "0");
  size_t slen = product_platform_caps_format (&masked, buf, sizeof (buf));
  assert (slen > 0 && strstr (buf, "isa=scalar") != NULL);

  /* Active multi-branch CRC32C differential verification:
   * - Standard Castagnoli vector "123456789" -> 0xe3069283U
   * - Arbitrary lengths 0..131 & 4097, unaligned offsets 0..15, chunked streaming
   * - Bit-exact parity between active HW/dispatch backend and Slicing-by-8 SW. */
  const uint8_t std_vec[9] = "123456789";
  assert (~product_crc32c_update (UINT32_MAX, std_vec, 9U) == 0xe3069283U);
  assert (~product_crc32c_update_sw (UINT32_MAX, std_vec, 9U) == 0xe3069283U);
  assert (product_crc32c_update (UINT32_MAX, NULL, 0U) == UINT32_MAX);
  assert (product_crc32c_update_sw (UINT32_MAX, NULL, 0U) == UINT32_MAX);

  uint8_t sample[4200];
  for (size_t i = 0; i < sizeof (sample); ++i)
    sample[i] = (uint8_t) ((i * 131U + 17U) ^ (i >> 3));

  for (size_t off = 0; off < 16U; ++off)
    {
      for (size_t n = 0; n <= 131U; ++n)
        {
          uint32_t hw = ~product_crc32c_update (UINT32_MAX, sample + off, n);
          uint32_t sw = ~product_crc32c_update_sw (UINT32_MAX, sample + off, n);
          assert (hw == sw);
        }
      uint32_t hw_big = ~product_crc32c_update (UINT32_MAX, sample + off, 4097U);
      uint32_t sw_big = ~product_crc32c_update_sw (UINT32_MAX, sample + off, 4097U);
      assert (hw_big == sw_big);
      /* Multi-chunk streaming parity across awkward split sizes. */
      uint32_t c_hw = UINT32_MAX, c_sw = UINT32_MAX;
      size_t pos = 0;
      const size_t chunks[] = { 1U, 3U, 7U, 15U, 33U, 64U, 257U, 1023U, 2694U };
      for (size_t ci = 0; ci < sizeof (chunks) / sizeof (chunks[0]); ++ci)
        {
          c_hw = product_crc32c_update (c_hw, sample + off + pos, chunks[ci]);
          c_sw = product_crc32c_update_sw (c_sw, sample + off + pos, chunks[ci]);
          pos += chunks[ci];
        }
      assert (pos == 4097U);
      assert (~c_hw == hw_big && ~c_sw == sw_big);
    }

  const char *backend = product_crc32c_active_backend ();
  assert (backend != NULL && backend[0] != '\0');
#if defined(__x86_64__)
  if (global->isa_mask & PRODUCT_CAP_ISA_SSE42)
    assert (strcmp (backend, "x86-sse4.2") == 0);
  else
    assert (strcmp (backend, "sw-slicing8") == 0);
#elif defined(__aarch64__)
  if (global->isa_mask & PRODUCT_CAP_ISA_CRC32)
    assert (strcmp (backend, "arm64-crc32") == 0);
  else
    assert (strcmp (backend, "sw-slicing8") == 0);
#endif

  puts ("PASS product_platform_caps_test");
  return 0;
}
