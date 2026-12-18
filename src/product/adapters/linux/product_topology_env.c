/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../../runtime/topology/product_runtime_topology.h"
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

void
product_runtime_topology_map_capacities (product_runtime_owner_map_t *map,
                                         uint32_t count, const uint32_t *capacities,
                                         product_runtime_topology_profile_t profile)
{
  product_runtime_topology_map_capacities_ex (
    map, count, capacities, profile,
    getenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS"),
    getenv ("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT"),
    getenv ("SAKAMOTO_PRODUCT_UDP_LUT_CAP"),
    getenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP"));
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
product_runtime_topology_parse (product_runtime_topology_profile_t profile,
                                const char *selected, const char *io_cpu)
{
  int mq = profile == PRODUCT_TOPOLOGY_VPN ? vpn_multi_queue () : 0;
  return product_runtime_topology_parse_ex (profile, selected, io_cpu, mq);
}

int
product_runtime_topology_valid (product_runtime_topology_profile_t profile,
                                product_runtime_topology_t topology,
                                uint32_t actual_vpp_workers)
{
  int mq = profile == PRODUCT_TOPOLOGY_VPN ? vpn_multi_queue () : 0;
  return product_runtime_topology_valid_ex (profile, topology, actual_vpp_workers, mq);
}

product_runtime_topology_t
product_runtime_topology_current (product_runtime_topology_profile_t profile)
{
  const char *owners = getenv ("SAKAMOTO_PRODUCT_OWNER_COUNT");
  const char *io_cpu = profile == PRODUCT_TOPOLOGY_VPN
    ? getenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID") : NULL;
  return product_runtime_topology_parse (profile, owners, io_cpu);
}
