/* SPDX-License-Identifier: AGPL-3.0-only */

#ifndef SAKAMOTO_PRODUCT_RESOURCE_SCOPE_H
#define SAKAMOTO_PRODUCT_RESOURCE_SCOPE_H

#include <stdatomic.h>
#include <stdint.h>

typedef enum
{
  SK_SCOPE_MODE_CAS = 0, /* NFQUEUE: exact shared burst, no local credit */
  SK_SCOPE_MODE_LEASE,
} sk_scope_mode_t;

typedef enum
{
  SK_SCOPE_ALLOW = 0,
  SK_SCOPE_RATE_LIMITED,
  SK_SCOPE_QUOTA_EXCEEDED,
  SK_SCOPE_RETIRED,
  SK_SCOPE_INVALID,
} sk_scope_result_t;

typedef struct
{
  uint64_t bytes_per_second;
  uint64_t quota_bytes; /* generation total, zero disables this limit */
  uint32_t burst_bytes;
  uint32_t max_connections; /* zero disables concurrent admission limits */
  uint32_t worker_count;    /* required for leases */
  sk_scope_mode_t mode;
} sk_scope_profile_t;

/* Bind all references to one scope per accounting key, not one per worker.
 * The first cache line is immutable while published. Lease hits without a
 * quota need not read the contended second line. */
typedef struct
{
  _Alignas (128) uint64_t generation;
  uint64_t start_ns;
  sk_scope_profile_t profile;
  uint32_t lease_cap;
  uint32_t ticks_per_byte;
  uint64_t ticks_per_second;
  _Alignas (64) _Atomic uint64_t finish_ticks;
  _Atomic uint64_t quota_used;
  _Atomic uint32_t connections;
} sk_resource_scope_t;

/* Zero-initialize one per (worker, scope). Never copy an outstanding lease.
 * A lease is prepaid, usable for <4 ms. In addition to the central burst,
 * each worker can hold at most lease_cap - 1 bytes when lease_cap > 0. */
typedef struct
{
  _Alignas (64) uint64_t generation;
  uintptr_t scope_id;
  uint64_t granted_ns;
  uint32_t remaining;
  uint32_t target;
} sk_resource_local_t;

_Static_assert (sizeof (sk_resource_scope_t) == 128, "shared scope size");
_Static_assert (_Alignof (sk_resource_scope_t) == 128, "shared scope alignment");
_Static_assert (sizeof (sk_resource_local_t) == 64, "worker scope size");
_Static_assert (_Alignof (sk_resource_local_t) == 64, "worker scope alignment");

/* Prepare before publication; do not mutate a live profile. Reload at the
 * worker barrier with a strictly newer generation. Start full on first bind,
 * empty on reload. Both return 0 for an invalid profile, leaving it unpublished.
 * Set both rate and burst to zero for quota-only enforcement. */
int sk_resource_scope_init (sk_resource_scope_t *scope,
                            const sk_scope_profile_t *profile,
                            uint64_t now_ns, uint64_t generation);
int sk_resource_scope_reload (sk_resource_scope_t *scope,
                              const sk_scope_profile_t *profile,
                              uint64_t now_ns, uint64_t generation);

/* Whole-packet policing on a monotonic clock. NULL scope means no binding;
 * NULL local uses single-packet CAS. A stale binding cannot authorize traffic. */
sk_scope_result_t sk_resource_scope_admit (sk_resource_scope_t *scope,
                                           sk_resource_local_t *local,
                                           uint64_t now_ns, uint32_t bytes,
                                           uint64_t generation);
void sk_resource_local_release (sk_resource_scope_t *scope,
                                sk_resource_local_t *local, uint64_t now_ns);

/* Acquire once at flow creation and release once at retirement. Rebind live
 * flows to a new generation before resuming after the barrier. */
sk_scope_result_t sk_resource_scope_open (sk_resource_scope_t *scope,
                                          uint64_t generation);
void sk_resource_scope_close (sk_resource_scope_t *scope, uint64_t generation);

#endif
