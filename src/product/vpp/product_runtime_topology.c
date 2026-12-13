/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "product_runtime_topology.h"
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert (PRODUCT_OWNER_LUT_SIZE >= PRODUCT_VPP_MAX_FLOW_OWNERS &&
                !(PRODUCT_OWNER_LUT_SIZE & (PRODUCT_OWNER_LUT_SIZE - 1)),
                "one or more hash slots per owner, indexed by a mask");

static int
owner_weight_override (const char *list, uint32_t count, uint32_t *weights)
{
  for (uint32_t i = 0; i < count; ++i)
    {
      if (*list < '0' || *list > '9') return 0;
      char *end;
      errno = 0;
      unsigned long value = strtoul (list, &end, 10);
      if (errno || !value || value > UINT32_MAX ||
          *end != (i + 1 == count ? '\0' : ',')) return 0;
      weights[i] = (uint32_t) value;
      list = end + 1;
    }
  return 1;
}

static int
read_cpu_attribute (uint32_t cpu, const char *attribute, uint32_t *out)
{
  char path[128];
  snprintf (path, sizeof (path), "/sys/devices/system/cpu/cpu%u/%s",
            cpu, attribute);
  FILE *file = fopen (path, "r");
  if (!file) return 0;
  unsigned long value;
  int valid = fscanf (file, "%lu", &value) == 1 && value && value <= UINT32_MAX;
  fclose (file);
  if (!valid) return 0;
  *out = (uint32_t) value;
  return 1;
}

static int
single_pinned_cpu (int32_t tid, uint32_t *out_cpu)
{
  cpu_set_t allowed;
  if (tid <= 0 || sched_getaffinity (tid, sizeof (allowed), &allowed))
    return 0;
  uint32_t found = UINT32_MAX;
  for (uint32_t cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    if (CPU_ISSET (cpu, &allowed))
      {
        if (found != UINT32_MAX) return 0;
        found = cpu;
      }
  if (found == UINT32_MAX) return 0;
  *out_cpu = found;
  return 1;
}

static int
owner_cpu_weights (const uint32_t *cpus, uint32_t count, const char *attribute,
                   uint32_t *weights)
{
  for (uint32_t i = 0; i < count; ++i)
    if (!read_cpu_attribute (cpus[i], attribute, &weights[i]))
      return 0;
  /* Auto-discovered ALU/freq ratios (e.g., 3.1:1 on big.LITTLE) over-skew
   * syscall/Broker/copy-bound VPN owners (causing CPS imbalance and single-
   * owner pressure pauses). Gently dampen auto weights to <= 1.25x min while
   * keeping explicit SAKAMOTO_PRODUCT_OWNER_WEIGHTS overrides unclamped. */
  uint32_t min_w = weights[0];
  for (uint32_t i = 1; i < count; ++i)
    if (weights[i] < min_w) min_w = weights[i];
  uint64_t cap_w = ((uint64_t) min_w * 5U + 3U) / 4U;
  for (uint32_t i = 0; i < count; ++i)
    if (weights[i] > cap_w) weights[i] = (uint32_t) cap_w;
  return 1;
}

uint64_t
product_runtime_topology_owner_local_return_mask (uint32_t count,
                                                  const int32_t *owner_tids,
                                                  int32_t io_tid)
{
  if (!count || count > PRODUCT_VPP_MAX_FLOW_OWNERS || count > 64) return 0;
  uint64_t all_mask = count == 64 ? ~0ULL : ((1ULL << count) - 1ULL);
  if (!owner_tids || io_tid <= 0) return all_mask;
  uint32_t io_cpu = 0;
  if (!single_pinned_cpu (io_tid, &io_cpu)) return all_mask;
  uint32_t cpus[PRODUCT_VPP_MAX_FLOW_OWNERS];
  for (uint32_t i = 0; i < count; ++i)
    if (!single_pinned_cpu (owner_tids[i], &cpus[i])) return all_mask;
  static const char *const attrs[2] = {
    "cpu_capacity",
    "cpufreq/cpuinfo_max_freq",
  };
  for (uint32_t a = 0; a < 2; ++a)
    {
      uint32_t io_cap = 0;
      if (!read_cpu_attribute (io_cpu, attrs[a], &io_cap)) continue;
      uint64_t mask = 0;
      int ok = 1;
      for (uint32_t i = 0; i < count; ++i)
        {
          uint32_t cap = 0;
          if (!read_cpu_attribute (cpus[i], attrs[a], &cap))
            {
              ok = 0;
              break;
            }
          if (cap >= io_cap) mask |= (1ULL << i);
        }
      if (ok) return mask;
    }
  return all_mask;
}

static int
owner_weights (const int32_t *tids, uint32_t count, uint32_t *weights)
{
  const char *list = getenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS");
  if (list && *list) return owner_weight_override (list, count, weights);
  if (!tids) return 0;
  uint32_t cpus[PRODUCT_VPP_MAX_FLOW_OWNERS];
  for (uint32_t i = 0; i < count; ++i)
    {
      cpu_set_t allowed;
      if (tids[i] <= 0 || sched_getaffinity (tids[i], sizeof (allowed), &allowed))
        return 0;
      uint32_t found = UINT32_MAX;
      for (uint32_t cpu = 0; cpu < CPU_SETSIZE; ++cpu)
        if (CPU_ISSET (cpu, &allowed))
          {
            if (found != UINT32_MAX) return 0;
            found = cpu;
          }
      if (found == UINT32_MAX) return 0;
      cpus[i] = found;
    }
  /* Never mix scheduler capacity and kHz in one map. */
  return owner_cpu_weights (cpus, count, "cpu_capacity", weights) ||
         owner_cpu_weights (cpus, count, "cpufreq/cpuinfo_max_freq", weights);
}

void
product_runtime_topology_owner_map (product_runtime_owner_map_t *map,
                                    uint32_t count, const int32_t *tids)
{
  memset (map, 0, sizeof (*map));
  if (!count || count > PRODUCT_VPP_MAX_FLOW_OWNERS) return;
  if (count > 1 && owner_weights (tids, count, map->weight))
    for (uint32_t i = 1; i < count; ++i)
      map->weighted |= map->weight[i] != map->weight[0];

  /* Give every owner a slot, then award each remaining slot to the largest
   * deficit against its exact quota. Ties follow launcher order. */
  int64_t total = 0, deficit[PRODUCT_VPP_MAX_FLOW_OWNERS];
  for (uint32_t i = 0; i < count; ++i)
    {
      if (!map->weighted) map->weight[i] = 1;
      total += map->weight[i];
      map->slots[i] = 1;
    }
  for (uint32_t i = 0; i < count; ++i)
    deficit[i] = (int64_t) map->weight[i] * PRODUCT_OWNER_LUT_SIZE - total;
  for (uint32_t slot = count; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    {
      uint32_t best = 0;
      for (uint32_t i = 1; i < count; ++i)
        if (deficit[i] > deficit[best]) best = i;
      ++map->slots[best];
      deficit[best] -= total;
    }

  /* Keep every modulo bucket that fits its quota before filling holes. */
  uint8_t used[PRODUCT_VPP_MAX_FLOW_OWNERS] = {0};
  for (uint32_t slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    {
      uint32_t owner = slot % count;
      if (used[owner] < map->slots[owner])
        {
          map->owner_lut[slot] = owner;
          ++used[owner];
        }
      else
        map->owner_lut[slot] = UINT8_MAX;
    }
  uint32_t next = 0;
  for (uint32_t slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    if (map->owner_lut[slot] == UINT8_MAX)
      {
        while (used[next] == map->slots[next]) ++next;
        map->owner_lut[slot] = next;
        ++used[next];
      }
}

product_runtime_topology_t
product_runtime_topology_current (product_runtime_topology_profile_t profile)
{
  if (profile != PRODUCT_TOPOLOGY_ROOT && profile != PRODUCT_TOPOLOGY_VPN)
    return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
  const char *selected = getenv ("SAKAMOTO_PRODUCT_OWNER_COUNT");
  uint32_t owners = 2;
  if (selected && selected[0])
    {
      /* FRAME_QUEUE_MAX_NELTS is 64 in the pinned VPP. Its >= guard reserves
       * one slot beyond main, leaving at most 62 Root workers. Keep this bound tied to the pinned
       * frame-queue thread limit, not an arbitrary Product owner maximum. */
      if (selected[0] == '0')
        return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      for (const char *digit = selected; *digit; digit++)
        if (*digit < '0' || *digit > '9')
          return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      char *end = NULL;
      errno = 0;
      unsigned long parsed = strtoul (selected, &end, 10);
      if (errno || !end || *end || parsed < 1
          || parsed > PRODUCT_VPP_MAX_FLOW_OWNERS)
        return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      owners = (uint32_t) parsed;
    }
  /* VPN reserves one pinned VPP worker position for its TUN origin lane. */
  if (profile == PRODUCT_TOPOLOGY_VPN && owners >= PRODUCT_VPP_MAX_FLOW_OWNERS)
    return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
  if (profile == PRODUCT_TOPOLOGY_VPN)
    {
      /* The Android/Host launcher must supply this separately from ordered
       * owner CPUs. Native startup rejects a missing or malformed setting. */
      const char *io_cpu = getenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID");
      if (!io_cpu || !*io_cpu || io_cpu[0] == '0')
        return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      for (const char *digit = io_cpu; *digit; digit++)
        if (*digit < '0' || *digit > '9')
          return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      char *end = NULL;
      errno = 0;
      unsigned long parsed = strtoul (io_cpu, &end, 10);
      if (errno || !end || *end || parsed >= 1024)
        return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
    }
  return (product_runtime_topology_t) {
    .owner_count = owners,
    .vpp_worker_count = owners + (profile == PRODUCT_TOPOLOGY_VPN),
    .tun_io_worker = profile == PRODUCT_TOPOLOGY_VPN ? owners : UINT32_MAX,
  };
}

int
product_runtime_topology_valid (product_runtime_topology_profile_t profile,
                                product_runtime_topology_t topology,
                                uint32_t actual_vpp_workers)
{
  if (!topology.owner_count
      || topology.owner_count > topology.vpp_worker_count
      || actual_vpp_workers != topology.vpp_worker_count)
    return 0;
  if (profile == PRODUCT_TOPOLOGY_ROOT)
    return topology.owner_count <= PRODUCT_VPP_MAX_FLOW_OWNERS
           && topology.vpp_worker_count == topology.owner_count
           && topology.tun_io_worker == UINT32_MAX;
  if (profile == PRODUCT_TOPOLOGY_VPN)
    return topology.owner_count < PRODUCT_VPP_MAX_FLOW_OWNERS
           && topology.vpp_worker_count == topology.owner_count + 1
           && topology.tun_io_worker == topology.owner_count;
  return 0;
}

int
product_runtime_topology_is_owner (product_runtime_topology_t topology,
                                   uint32_t worker)
{
  return worker < topology.owner_count;
}
