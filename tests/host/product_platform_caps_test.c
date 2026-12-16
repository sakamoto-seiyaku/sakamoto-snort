/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_platform_caps.h"

#include <assert.h>
#include <stdio.h>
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

  puts ("PASS product_platform_caps_test");
  return 0;
}
