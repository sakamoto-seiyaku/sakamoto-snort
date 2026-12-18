/* SPDX-License-Identifier: AGPL-3.0-only */
#include "../../runtime/topology/product_runtime_topology.h"
#include <stdlib.h>

product_runtime_topology_t
product_runtime_topology_current (product_runtime_topology_profile_t profile)
{
  const char *owners = getenv ("SAKAMOTO_PRODUCT_OWNER_COUNT");
  const char *io_cpu = profile == PRODUCT_TOPOLOGY_VPN
    ? getenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID") : NULL;
  return product_runtime_topology_parse (profile, owners, io_cpu);
}
