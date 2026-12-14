/* SPDX-License-Identifier: AGPL-3.0-only */

#include "product_resource_scope.h"

#define NS_PER_SECOND UINT64_C (1000000000)
#define LEASE_TTL_NS UINT64_C (4000000)

static int
prepare (sk_resource_scope_t *scope, const sk_scope_profile_t *profile,
         uint64_t now_ns, uint64_t generation, int full)
{
  if (!scope || !profile || !generation
      || ((profile->bytes_per_second == 0) != (profile->burst_bytes == 0))
      || (profile->mode != SK_SCOPE_MODE_CAS
          && profile->mode != SK_SCOPE_MODE_LEASE)
      || (profile->mode == SK_SCOPE_MODE_LEASE && !profile->worker_count))
    return 0;

  scope->generation = generation;
  scope->start_ns = now_ns;
  scope->profile = *profile;
  scope->lease_cap = 0;
  if (profile->mode == SK_SCOPE_MODE_LEASE)
    {
      /* At most two milliseconds of service and one worker's share of
       * central depth. This caps speculative credit, not single-flow rate. */
      uint64_t window = profile->bytes_per_second / 500;
      uint32_t share = profile->burst_bytes / profile->worker_count;
      scope->lease_cap = window < share ? (uint32_t) window : share;
    }
  uint64_t rate = profile->bytes_per_second;
  scope->ticks_per_byte = rate && rate <= NS_PER_SECOND
    ? (uint32_t) (NS_PER_SECOND / rate) : 1;
  scope->ticks_per_second = rate * scope->ticks_per_byte;
  uint64_t depth = (uint64_t) profile->burst_bytes * scope->ticks_per_byte;
  atomic_init (&scope->finish_ticks, full ? 0 : depth);
  atomic_init (&scope->quota_used, 0);
  atomic_init (&scope->connections, 0);
  return 1;
}

int
sk_resource_scope_init (sk_resource_scope_t *scope,
                        const sk_scope_profile_t *profile,
                        uint64_t now_ns, uint64_t generation)
{
  return prepare (scope, profile, now_ns, generation, 1);
}

int
sk_resource_scope_reload (sk_resource_scope_t *scope,
                          const sk_scope_profile_t *profile,
                          uint64_t now_ns, uint64_t generation)
{
  return scope && generation > scope->generation
    && prepare (scope, profile, now_ns, generation, 0);
}

typedef struct
{
  uint64_t floor, ceil;
} service_time_t;

/* For integral ns/byte the virtual clock is exactly the supplied clock.
 * Otherwise retain fractional progress across packets. Round down earned
 * service, but anchor a fresh burst UP: an idle bucket cannot spend the
 * fraction preceding its first packet. Split the product to avoid overflow. */
static service_time_t
service_time (const sk_resource_scope_t *scope, uint64_t now_ns)
{
  uint64_t elapsed = now_ns - scope->start_ns;
  uint64_t rate = scope->ticks_per_second;
  uint64_t depth = (uint64_t) scope->profile.burst_bytes * scope->ticks_per_byte;
  uint64_t limit = UINT64_MAX - depth - 1;
  if (rate == NS_PER_SECOND)
    {
      uint64_t ticks = elapsed < limit ? elapsed : limit;
      return (service_time_t) { ticks, ticks };
    }
  uint64_t seconds = elapsed / NS_PER_SECOND;
  uint64_t nanos = elapsed % NS_PER_SECOND;
  uint64_t fraction = nanos * (rate % NS_PER_SECOND);
  uint64_t partial = nanos * (rate / NS_PER_SECOND) + fraction / NS_PER_SECOND;
  if (partial >= limit || (seconds && rate > (limit - partial) / seconds))
    return (service_time_t) { limit, limit };
  uint64_t ticks = seconds * rate + partial;
  return (service_time_t) { ticks, ticks + (fraction % NS_PER_SECOND != 0) };
}

/* Refill and charge in one CAS. A dry bucket only needs a relaxed load. */
static uint32_t
grant_bytes (sk_resource_scope_t *scope, uint64_t now_ns,
             uint32_t needed, uint32_t wanted)
{
  service_time_t now = service_time (scope, now_ns);
  uint64_t unit = scope->ticks_per_byte;
  uint64_t depth = scope->profile.burst_bytes * unit;
  uint64_t old = atomic_load_explicit (&scope->finish_ticks, memory_order_relaxed);
  for (;;)
    {
      uint64_t debt = old > now.floor ? old - now.floor : 0;
      if (debt > depth - needed * unit)
        return 0;
      uint32_t grant = wanted;
      if (wanted * unit > depth - debt)
        grant = (uint32_t) ((depth - debt) / unit);
      uint64_t base = debt ? old : now.ceil;
      if (atomic_compare_exchange_weak_explicit (&scope->finish_ticks, &old,
            base + grant * unit, memory_order_relaxed, memory_order_relaxed))
        return grant;
    }
}

static int
bound (const sk_resource_scope_t *scope, const sk_resource_local_t *local)
{
  return local->scope_id == (uintptr_t) scope
    && local->generation == scope->generation;
}

void
sk_resource_local_release (sk_resource_scope_t *scope,
                           sk_resource_local_t *local, uint64_t now_ns)
{
  if (scope && bound (scope, local) && local->remaining
      && now_ns >= local->granted_ns)
    {
      uint64_t service = service_time (scope, now_ns).ceil;
      uint64_t credit = (uint64_t) local->remaining * scope->ticks_per_byte;
      uint64_t old = atomic_load_explicit (&scope->finish_ticks, memory_order_relaxed);
      while (old > service)
        {
          uint64_t next = old - service > credit ? old - credit : service;
          if (atomic_compare_exchange_weak_explicit (&scope->finish_ticks, &old,
                next, memory_order_relaxed, memory_order_relaxed))
            break;
        }
    }
  *local = (sk_resource_local_t) { 0 };
}

static int
charge_rate (sk_resource_scope_t *scope, sk_resource_local_t *local,
             uint64_t now_ns, uint32_t bytes)
{
  if (!scope->profile.bytes_per_second)
    return 1;
  if (bytes > scope->profile.burst_bytes)
    return 0;
  if (!local || !scope->lease_cap)
    return grant_bytes (scope, now_ns, bytes, bytes) != 0;

  /* Grow on rapid consumption, start again with a single packet after idle.
   * Return residual credit before a larger packet or an expired lease. */
  uint32_t target = bytes;
  if (now_ns >= local->granted_ns && now_ns - local->granted_ns < LEASE_TTL_NS)
    {
      if (local->remaining >= bytes)
        {
          local->remaining -= bytes;
          return 1;
        }
      uint64_t doubled = (uint64_t) local->target * 2;
      if (doubled > scope->lease_cap)
        doubled = scope->lease_cap;
      if (doubled > target)
        target = (uint32_t) doubled;
    }
  if (local->remaining)
    sk_resource_local_release (scope, local, now_ns);
  uint32_t grant = grant_bytes (scope, now_ns, bytes, target);
  local->scope_id = (uintptr_t) scope;
  local->generation = scope->generation;
  local->granted_ns = now_ns;
  local->target = grant;
  local->remaining = grant ? grant - bytes : 0;
  return grant != 0;
}

sk_scope_result_t
sk_resource_scope_admit (sk_resource_scope_t *scope, sk_resource_local_t *local,
                         uint64_t now_ns, uint32_t bytes, uint64_t generation)
{
  if (!scope)
    return SK_SCOPE_ALLOW;
  if (local && !bound (scope, local))
    *local = (sk_resource_local_t) {
      .scope_id = (uintptr_t) scope, .generation = scope->generation,
    };
  if (generation != scope->generation || now_ns < scope->start_ns)
    return SK_SCOPE_RATE_LIMITED;
  if (!bytes)
    return SK_SCOPE_ALLOW;

  /* Quota counts admitted bytes, not speculative lease grants. Reserve
   * before rate charging and cancel the reservation on a rate rejection. */
  uint64_t quota = scope->profile.quota_bytes;
  if (quota)
    {
      uint64_t used = atomic_load_explicit (&scope->quota_used, memory_order_relaxed);
      do
        {
          if (bytes > quota - used)
            return SK_SCOPE_QUOTA_EXCEEDED;
        }
      while (!atomic_compare_exchange_weak_explicit (&scope->quota_used, &used,
               used + bytes, memory_order_relaxed, memory_order_relaxed));
    }
  if (charge_rate (scope, local, now_ns, bytes))
    return SK_SCOPE_ALLOW;
  if (quota)
    atomic_fetch_sub_explicit (&scope->quota_used, bytes, memory_order_relaxed);
  return SK_SCOPE_RATE_LIMITED;
}

sk_scope_result_t
sk_resource_scope_open (sk_resource_scope_t *scope, uint64_t generation)
{
  if (!scope)
    return SK_SCOPE_ALLOW;
  if (generation != scope->generation)
    return SK_SCOPE_QUOTA_EXCEEDED;
  if (!scope->profile.max_connections)
    return SK_SCOPE_ALLOW;
  uint32_t count = atomic_load_explicit (&scope->connections, memory_order_relaxed);
  do
    {
      if (count >= scope->profile.max_connections)
        return SK_SCOPE_QUOTA_EXCEEDED;
    }
  while (!atomic_compare_exchange_weak_explicit (&scope->connections, &count,
           count + 1, memory_order_relaxed, memory_order_relaxed));
  return SK_SCOPE_ALLOW;
}

void
sk_resource_scope_close (sk_resource_scope_t *scope, uint64_t generation)
{
  if (!scope || generation != scope->generation || !scope->profile.max_connections)
    return;
  uint32_t count = atomic_load_explicit (&scope->connections, memory_order_relaxed);
  while (count > 0
         && !atomic_compare_exchange_weak_explicit (&scope->connections, &count,
              count - 1, memory_order_relaxed, memory_order_relaxed))
    {
    }
}
