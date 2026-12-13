/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_fast_aging_hook.h"

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
#include <stdlib.h>

enum {
  PRODUCT_DEBUG_FAST_IDLE_MIN_MS = 500,
  PRODUCT_DEBUG_FAST_IDLE_MAX_MS = 30000,
};

static int s_env_latched;
static uint64_t s_latched_idle_us;

static uint64_t
parse_debug_fast_idle_us (void)
{
  const char *raw = getenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS");
  if (!raw || !raw[0])
    return 0;
  uint64_t ms = 0;
  unsigned digits = 0;
  for (const char *p = raw; *p; p++)
    {
      if (*p < '0' || *p > '9' || digits >= 6)
        return 0;
      ms = ms * 10 + (uint64_t) (*p - '0');
      digits++;
    }
  if (ms < PRODUCT_DEBUG_FAST_IDLE_MIN_MS || ms > PRODUCT_DEBUG_FAST_IDLE_MAX_MS)
    return 0;
  return ms * UINT64_C (1000);
}

void
product_flow_fast_aging_latch_env (void)
{
  /* VPP initializes once before workers start, including for a zero override. */
  if (s_env_latched)
    return;
  s_latched_idle_us = parse_debug_fast_idle_us ();
  s_env_latched = 1;
}

static inline uint64_t
debug_fast_idle_us (void)
{
  /* Standalone callers without plugin init can still change the environment. */
  return s_env_latched ? s_latched_idle_us : parse_debug_fast_idle_us ();
}

uint64_t
product_flow_debug_fast_idle_override_us (product_ct_timeout_t timeout)
{
  switch (timeout)
    {
    case PRODUCT_CT_TIMEOUT_OTHER_FIRST:
    case PRODUCT_CT_TIMEOUT_OTHER_MULTIPLE:
    case PRODUCT_CT_TIMEOUT_OTHER_BIDIR:
    case PRODUCT_CT_TIMEOUT_TCP_FIRST_PACKET:
    case PRODUCT_CT_TIMEOUT_TCP_OPENING:
    case PRODUCT_CT_TIMEOUT_TCP_CLOSING:
    case PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT:
    case PRODUCT_CT_TIMEOUT_TCP_CLOSED:
    case PRODUCT_CT_TIMEOUT_ICMP_FIRST:
    case PRODUCT_CT_TIMEOUT_ICMP_REPLY:
      return debug_fast_idle_us ();
    case PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED:
    case PRODUCT_CT_TIMEOUT_NONE:
    default:
      return 0;
    }
}

uint64_t
product_blocked_debug_fast_idle_override_us (void)
{
  return debug_fast_idle_us ();
}
#else
/* ISO C forbids an empty translation unit under -pedantic. */
typedef int product_flow_fast_aging_hook_disabled_t;
#endif
