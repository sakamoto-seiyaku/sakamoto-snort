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

/* Three-state cluster homogeneity check over a CPU affinity set:
 *  1: non-empty set and every CPU reports the exact same attribute value.
 *  0: attribute is absent/unreadable on this system (safe to try next attr).
 * -1: invalid/empty affinity or heterogeneous CPUs (must fail-closed, never
 *     fall back to a weaker attribute like max_freq). */
static int
eval_cluster_attribute_mask (uint64_t cpu_mask, const char *attribute,
                             product_runtime_cpu_attr_reader_t reader, void *ctx,
                             uint32_t *out)
{
  if (!cpu_mask || !reader) return -1;
  uint32_t uniform = 0;
  int found = 0;
  for (uint32_t cpu = 0; cpu < 64; ++cpu)
    if ((cpu_mask >> cpu) & 1ULL)
      {
        uint32_t value = 0;
        if (!reader (cpu, attribute, &value, ctx))
          return 0;
        if (!found)
          {
            uniform = value;
            found = 1;
          }
        else if (value != uniform)
          return -1;
      }
  if (!found) return -1;
  *out = uniform;
  return 1;
}

static int
pinned_cluster_attribute (int32_t tid, const char *attribute, uint32_t *out)
{
  cpu_set_t allowed;
  if (tid <= 0 || sched_getaffinity (tid, sizeof (allowed), &allowed))
    return -1;
  uint32_t uniform = 0;
  int found = 0;
  for (uint32_t cpu = 0; cpu < CPU_SETSIZE; ++cpu)
    if (CPU_ISSET (cpu, &allowed))
      {
        uint32_t value = 0;
        if (!read_cpu_attribute (cpu, attribute, &value))
          return 0;
        if (!found)
          {
            uniform = value;
            found = 1;
          }
        else if (value != uniform)
          return -1;
      }
  if (!found) return -1;
  *out = uniform;
  return 1;
}

uint64_t
product_runtime_topology_owner_local_return_mask_eval (
  uint32_t count, const uint64_t *owner_cpu_masks, uint64_t io_cpu_mask,
  product_runtime_cpu_attr_reader_t reader, void *ctx)
{
  if (!count || count > PRODUCT_VPP_MAX_FLOW_OWNERS || count > 64) return 0;
  uint64_t all_mask = count == 64 ? ~0ULL : ((1ULL << count) - 1ULL);
  if (!owner_cpu_masks || !io_cpu_mask || !reader) return all_mask;
  static const char *const attrs[2] = {
    "cpu_capacity",
    "cpufreq/cpuinfo_max_freq",
  };
  for (uint32_t a = 0; a < 2; ++a)
    {
      uint32_t io_cap = 0;
      int io_rc = eval_cluster_attribute_mask (io_cpu_mask, attrs[a], reader, ctx, &io_cap);
      if (io_rc < 0) return all_mask;
      if (io_rc == 0) continue;
      uint64_t mask = 0;
      int ok = 1;
      for (uint32_t i = 0; i < count; ++i)
        {
          uint32_t cap = 0;
          int rc = eval_cluster_attribute_mask (owner_cpu_masks[i], attrs[a], reader, ctx, &cap);
          if (rc < 0) return all_mask;
          if (rc == 0) { ok = 0; break; }
          if (cap >= io_cap) mask |= (1ULL << i);
        }
      if (ok) return mask;
    }
  return all_mask;
}

uint64_t
product_runtime_topology_owner_local_return_mask (uint32_t count,
                                                  const int32_t *owner_tids,
                                                  int32_t io_tid)
{
  if (!count || count > PRODUCT_VPP_MAX_FLOW_OWNERS || count > 64) return 0;
  uint64_t all_mask = count == 64 ? ~0ULL : ((1ULL << count) - 1ULL);
  if (!owner_tids || io_tid <= 0) return all_mask;
  static const char *const attrs[2] = {
    "cpu_capacity",
    "cpufreq/cpuinfo_max_freq",
  };
  for (uint32_t a = 0; a < 2; ++a)
    {
      uint32_t io_cap = 0;
      int io_rc = pinned_cluster_attribute (io_tid, attrs[a], &io_cap);
      if (io_rc < 0) return all_mask;
      if (io_rc == 0) continue;
      uint64_t mask = 0;
      int ok = 1;
      for (uint32_t i = 0; i < count; ++i)
        {
          uint32_t cap = 0;
          int rc = pinned_cluster_attribute (owner_tids[i], attrs[a], &cap);
          if (rc < 0) return all_mask;
          if (rc == 0)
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
  if (!tids) return 0;
  static const char *const attrs[2] = {
    "cpu_capacity",
    "cpufreq/cpuinfo_max_freq",
  };
  /* Never mix scheduler capacity and kHz in one map, and never fall back to
   * max_freq when cpu_capacity already proved a thread spans heterogeneous CPUs. */
  for (uint32_t a = 0; a < 2; ++a)
    {
      int ok = 1;
      for (uint32_t i = 0; i < count; ++i)
        {
          int rc = pinned_cluster_attribute (tids[i], attrs[a], &weights[i]);
          if (rc < 0) return 0;
          if (rc == 0)
            {
              ok = 0;
              break;
            }
        }
      if (ok) return 1;
    }
  return 0;
}

void
product_runtime_topology_owner_map (product_runtime_owner_map_t *map,
                                    uint32_t count, const int32_t *tids,
                                    product_runtime_topology_profile_t profile)
{
  uint32_t capacities[PRODUCT_VPP_MAX_FLOW_OWNERS];
  const char *list = getenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS");
  int discovered = count > 1 && count <= PRODUCT_VPP_MAX_FLOW_OWNERS &&
    !(list && *list) && owner_weights (tids, count, capacities);
  product_runtime_topology_map_capacities (map, count, discovered ? capacities : NULL, profile);
}

static void
fill_owner_lut (uint8_t *lut, uint8_t *slots_out, uint32_t count,
                const uint32_t *weight)
{
  /* Give every owner a slot, then award each remaining slot to the largest
   * deficit against its exact quota. Ties follow launcher order. */
  int64_t total = 0, deficit[PRODUCT_VPP_MAX_FLOW_OWNERS];
  uint8_t slots[PRODUCT_VPP_MAX_FLOW_OWNERS];
  for (uint32_t i = 0; i < count; ++i)
    {
      total += weight[i];
      slots[i] = 1;
    }
  for (uint32_t i = 0; i < count; ++i)
    deficit[i] = (int64_t) weight[i] * PRODUCT_OWNER_LUT_SIZE - total;
  for (uint32_t slot = count; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    {
      uint32_t best = 0;
      for (uint32_t i = 1; i < count; ++i)
        if (deficit[i] > deficit[best]) best = i;
      ++slots[best];
      deficit[best] -= total;
    }

  /* Keep every modulo bucket that fits its quota before filling holes. */
  uint8_t used[PRODUCT_VPP_MAX_FLOW_OWNERS] = {0};
  for (uint32_t slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    {
      uint32_t owner = slot % count;
      if (used[owner] < slots[owner])
        {
          lut[slot] = (uint8_t) owner;
          ++used[owner];
        }
      else
        lut[slot] = UINT8_MAX;
    }
  uint32_t next = 0;
  for (uint32_t slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    if (lut[slot] == UINT8_MAX)
      {
        while (used[next] == slots[next]) ++next;
        lut[slot] = (uint8_t) next;
        ++used[next];
      }
  if (slots_out) memcpy (slots_out, slots, count * sizeof (slots[0]));
}

void
product_runtime_topology_map_capacities (product_runtime_owner_map_t *map,
                                         uint32_t count, const uint32_t *capacities,
                                         product_runtime_topology_profile_t profile)
{
  memset (map, 0, sizeof (*map));
  if (!count || count > PRODUCT_VPP_MAX_FLOW_OWNERS) return;
  const char *list = getenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS");
  const char *option = getenv ("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT");
  int split = profile == PRODUCT_TOPOLOGY_VPN && (!option || strcmp (option, "0"));
  int valid = 0;
  uint32_t minimum = 0;
  if (list && *list)
    {
      split = 0; /* Explicit weights are never capped, for either protocol. */
      valid = owner_weight_override (list, count, map->weight);
    }
  else if (capacities)
    {
      minimum = capacities[0];
      for (uint32_t i = 1; i < count; ++i)
        if (capacities[i] < minimum) minimum = capacities[i];
      /* UDP can use up to 3x capacity (2x via SAKAMOTO_PRODUCT_UDP_LUT_CAP=2)
       * to match big.LITTLE core ratios. Root and unified VPN retain the
       * historical ceil(1.25x) cap. */
      const char *udp_cap = getenv ("SAKAMOTO_PRODUCT_UDP_LUT_CAP");
      uint64_t udp_mult = (udp_cap && !strcmp (udp_cap, "2")) ? 2 : 3;
      uint64_t cap = split ? (uint64_t) minimum * udp_mult :
                             ((uint64_t) minimum * 5 + 3) / 4;
      for (uint32_t i = 0; i < count; ++i)
        map->weight[i] = capacities[i] > cap ? (uint32_t) cap : capacities[i];
      valid = minimum != 0;
    }
  if (valid)
    for (uint32_t i = 1; i < count; ++i)
      map->weighted |= map->weight[i] != map->weight[0];
  if (!map->weighted)
    for (uint32_t i = 0; i < count; ++i) map->weight[i] = 1;

  fill_owner_lut (map->default_lut, map->slots, count, map->weight);

  /* Optional stateless capacity-weighted TCP LUT under split VPN mode
   * (SAKAMOTO_PRODUCT_TCP_LUT_CAP=2 or 3). Preserves 100% per-flow determinism
   * (ADR-0005) while shifting flow share toward higher-capacity owner cores. */
  const char *tcp_cap_env = getenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP");
  uint64_t tcp_mult = 0;
  if (split && valid && capacities && tcp_cap_env)
    {
      if (!strcmp (tcp_cap_env, "2")) tcp_mult = 2;
      else if (!strcmp (tcp_cap_env, "3")) tcp_mult = 3;
    }
  if (tcp_mult)
    {
      uint32_t tcp_weight[PRODUCT_VPP_MAX_FLOW_OWNERS];
      uint64_t cap = (uint64_t) minimum * tcp_mult;
      uint8_t tcp_diff = 0;
      for (uint32_t i = 0; i < count; ++i)
        {
          tcp_weight[i] = capacities[i] > cap ? (uint32_t) cap : capacities[i];
          if (i > 0 && tcp_weight[i] != tcp_weight[0]) tcp_diff = 1;
        }
      if (tcp_diff)
        {
          map->tcp_weighted = 1;
          fill_owner_lut (map->tcp_lut, NULL, count, tcp_weight);
          return;
        }
    }
  map->tcp_weighted = !split && map->weighted;
  for (uint32_t slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    map->tcp_lut[slot] = split ? (uint8_t) (slot % count) : map->default_lut[slot];
}

/* An invalid opt-in must not accidentally select the dedicated lane. */
static int
vpn_multi_queue (void)
{
#if defined(__linux__) && !defined(__ANDROID__)
  const char *value = getenv ("SAKAMOTO_PRODUCT_LINUX_TUN_MULTI_QUEUE");
  if (value && strcmp (value, "0")) return !strcmp (value, "1") ? 1 : -1;
#endif
  return 0;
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
  int mq = profile == PRODUCT_TOPOLOGY_VPN ? vpn_multi_queue () : 0;
  if (mq)
    {
      if (mq != 1 || owners > PRODUCT_LINUX_TUN_MAX_QUEUES)
        return (product_runtime_topology_t) { .tun_io_worker = UINT32_MAX };
      return (product_runtime_topology_t) { owners, owners, UINT32_MAX };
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
  int mq = profile == PRODUCT_TOPOLOGY_VPN ? vpn_multi_queue () : 0;
  if (mq)
    return mq == 1 && topology.owner_count <= PRODUCT_LINUX_TUN_MAX_QUEUES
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
