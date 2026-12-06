/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "product_blocked_observation.h"
#include "product_flow_fast_aging_hook.h"
#include "product_flow_timeout.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static product_observation_record_t captured[16];
static unsigned captured_count;

static void
capture_record (void *unused, const product_observation_record_t *record)
{
  (void) unused;
  assert (captured_count < 16);
  captured[captured_count++] = *record;
}

static product_owner_assignment_t
make_udp_assignment (uint16_t port)
{
  product_owner_assignment_t a = {
    .valid = 1,
    .execution_owner = 0,
    .source_is_a = 1,
    .canonical_hash = port,
    .key = {
      .kind = PRODUCT_OWNER_KEY_L4_PORTS,
      .ip_family = 4,
      .protocol = 17,
      .transport.ports = { .a = port, .b = 44445 },
    },
  };
  a.key.address_a[12] = 10;
  a.key.address_a[15] = 1;
  a.key.address_b[12] = 10;
  a.key.address_b[15] = 2;
  return a;
}

static product_observation_attribution_t
make_attribution (void)
{
  product_observation_attribution_t a = {
    .policy_generation = 91,
    .policy_revision = 1,
    .policy_hash = 1234,
    .winner = 65537,
    .uid = 1001,
    .network = 3,
    .declared_action = 2,
    .actual_action = 2,
    .valid = 1,
  };
  memcpy (a.name, "drop", 5);
  return a;
}

static void
verify_production_timeouts_untouched (void)
{
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_OTHER_FIRST) == UINT64_C (60000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_OTHER_MULTIPLE) == UINT64_C (60000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_OTHER_BIDIR) == UINT64_C (30000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_FIRST_PACKET) == UINT64_C (30000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_OPENING) == UINT64_C (30000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED) == UINT64_C (86400000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_CLOSING) == UINT64_C (900000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT) == UINT64_C (45000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_TCP_CLOSED) == UINT64_C (30000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_ICMP_FIRST) == UINT64_C (60000000));
  assert (product_flow_timeout_us (PRODUCT_CT_TIMEOUT_ICMP_REPLY) == UINT64_C (30000000));

  uint64_t deadline = 0;
  assert (product_flow_deadline (PRODUCT_CT_TIMEOUT_TCP_CLOSED, 1000, &deadline));
  assert (deadline == UINT64_C (30001000));
  assert (product_flow_deadline (PRODUCT_CT_TIMEOUT_OTHER_FIRST, 1000, &deadline));
  assert (deadline == UINT64_C (60001000));
}

static void
verify_blocked_idle_horizon (uint64_t expected_idle_us)
{
  captured_count = 0;
  product_blocked_observation_t *o =
    product_blocked_observation_create (4, 91, 0, capture_record, 0);
  assert (o != NULL);
  product_owner_assignment_t a = make_udp_assignment (57202);
  product_observation_attribution_t attr = make_attribution ();
  const uint64_t start_us = UINT64_C (1000000);
  product_blocked_observation_observe (o, &a, 1001, 3, 3, 64, start_us,
                                       start_us + UINT64_C (1700000000000000), &attr);
  assert (captured_count == 1);
  assert (product_blocked_observation_active (o) == 1);
  assert (product_blocked_observation_deadline (o) == start_us + expected_idle_us);

  product_blocked_observation_flush_due (o, start_us + expected_idle_us - 1, 16);
  assert (product_blocked_observation_active (o) == 1);
  assert (captured_count == 1);

  product_blocked_observation_flush_due (o, start_us + expected_idle_us, 16);
  assert (product_blocked_observation_active (o) == 0);
  assert (product_blocked_observation_retired (o) == 1);
  assert (captured_count == 2);
  assert ((captured[1].flags & PRODUCT_OBSERVATION_END) != 0);
  assert (captured[1].end_reason == PRODUCT_OBSERVATION_END_IDLE);
  product_blocked_observation_destroy (o);
}

int
main (void)
{
  assert (unsetenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS") == 0);
  verify_production_timeouts_untouched ();
  verify_blocked_idle_horizon (UINT64_C (30000000));

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  /* Disabled by default even in Debug when env var is unset. */
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_TCP_CLOSED) == 0);
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_OTHER_FIRST) == 0);
  assert (product_blocked_debug_fast_idle_override_us () == 0);

  /* Reject empty, non-numeric, and out-of-range values cleanly. */
  const char *invalid[] = { "", "0", "499", "30001", "-3000", "3000ms", "abc", "9999999" };
  for (unsigned i = 0; i < sizeof (invalid) / sizeof (invalid[0]); i++)
    {
      assert (setenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", invalid[i], 1) == 0);
      assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_TCP_CLOSED) == 0);
      assert (product_blocked_debug_fast_idle_override_us () == 0);
      verify_blocked_idle_horizon (UINT64_C (30000000));
    }

  /* Explicit 3000ms override accelerates idle/closing/closed/UDP/ICMP, keeps TCP_ESTABLISHED & production API untouched. */
  assert (setenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", "3000", 1) == 0);
  verify_production_timeouts_untouched ();
  const product_ct_timeout_t accelerated[] = {
    PRODUCT_CT_TIMEOUT_OTHER_FIRST, PRODUCT_CT_TIMEOUT_OTHER_MULTIPLE,
    PRODUCT_CT_TIMEOUT_OTHER_BIDIR, PRODUCT_CT_TIMEOUT_TCP_FIRST_PACKET,
    PRODUCT_CT_TIMEOUT_TCP_OPENING, PRODUCT_CT_TIMEOUT_TCP_CLOSING,
    PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT, PRODUCT_CT_TIMEOUT_TCP_CLOSED,
    PRODUCT_CT_TIMEOUT_ICMP_FIRST, PRODUCT_CT_TIMEOUT_ICMP_REPLY,
  };
  for (unsigned i = 0; i < sizeof (accelerated) / sizeof (accelerated[0]); i++)
    assert (product_flow_debug_fast_idle_override_us (accelerated[i]) == UINT64_C (3000000));
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED) == 0);
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_NONE) == 0);
  assert (product_blocked_debug_fast_idle_override_us () == UINT64_C (3000000));
  verify_blocked_idle_horizon (UINT64_C (3000000));

  /* Boundary values 500ms and 30000ms accepted. */
  assert (setenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", "500", 1) == 0);
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_TCP_CLOSED) == UINT64_C (500000));
  assert (setenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", "30000", 1) == 0);
  assert (product_flow_debug_fast_idle_override_us (PRODUCT_CT_TIMEOUT_TCP_CLOSED) == UINT64_C (30000000));

  assert (unsetenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS") == 0);
  puts ("Flow fast-aging debug hook: default-off, bounds, TCP_ESTABLISHED preserved, 3s override PASS");
#else
  /* Production build ignores SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS completely. */
  assert (setenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS", "3000", 1) == 0);
  verify_production_timeouts_untouched ();
  verify_blocked_idle_horizon (UINT64_C (30000000));
  assert (unsetenv ("SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS") == 0);
  puts ("Flow fast-aging production build: hook zero-compiled and 30s/60s timeouts untouched PASS");
#endif
  return 0;
}
