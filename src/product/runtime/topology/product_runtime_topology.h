/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_RUNTIME_TOPOLOGY_H
#define SAKAMOTO_PRODUCT_RUNTIME_TOPOLOGY_H

#include <stdint.h>
#include "../../include/sakamoto_product_limits.h"

/* Pinned VPP FRAME_QUEUE_MAX_NELTS is 64. Its >= guard requires main +
 * workers < 64, so the resource limit for Root owners is 62. */
#define PRODUCT_VPP_MAX_FLOW_OWNERS SAKAMOTO_PRODUCT_MAX_FLOW_OWNERS
#define PRODUCT_LINUX_TUN_MAX_QUEUES 4U
#define PRODUCT_OWNER_LUT_SIZE 64U

typedef enum
{
  PRODUCT_TOPOLOGY_ROOT,
  PRODUCT_TOPOLOGY_VPN,
  PRODUCT_TOPOLOGY_INVALID,
} product_runtime_topology_profile_t;

typedef enum
{
  PRODUCT_NFQ_STEERING_CANONICAL_HASH = 0,
  PRODUCT_NFQ_STEERING_EXPLICIT_NFT_JHASH = 1,
  PRODUCT_NFQ_STEERING_LANE_LOCAL_SYMMETRIC = 2,
} product_nfq_steering_mode_t;

/* Built once at graph startup, separately from the frequently queried
 * worker roles. Equal weights use the original full-hash modulo owner. */
typedef struct
{
  uint8_t default_lut[PRODUCT_OWNER_LUT_SIZE];
  uint8_t tcp_lut[PRODUCT_OWNER_LUT_SIZE];
  uint32_t weight[PRODUCT_VPP_MAX_FLOW_OWNERS];
  uint8_t slots[PRODUCT_VPP_MAX_FLOW_OWNERS];
  uint8_t weighted, tcp_weighted;
  uint8_t root_hash_owners; /* Active Root owner count when Root steering is enabled; 0 when disabled/non-Root. */
  uint8_t nfq_steering_mode; /* product_nfq_steering_mode_t */
} product_runtime_owner_map_t;

/* Ordered VPP owner thread IDs only, never the main or TUN lane. A complete
 * SAKAMOTO_PRODUCT_OWNER_WEIGHTS list overrides affinity for this generation. */
void product_runtime_topology_owner_map (product_runtime_owner_map_t *map,
                                         uint32_t count, const int32_t *tids,
                                         product_runtime_topology_profile_t profile);

/* Same generation policy for a known, ordered capacity snapshot. NULL means
 * no complete, comparable CPU data was available. */
void product_runtime_topology_map_capacities (product_runtime_owner_map_t *map,
                                              uint32_t count, const uint32_t *capacities,
                                              product_runtime_topology_profile_t profile);

void product_runtime_topology_map_capacities_ex (
  product_runtime_owner_map_t *map, uint32_t count, const uint32_t *capacities,
  product_runtime_topology_profile_t profile, const char *weights_override,
  const char *proto_split_option, const char *udp_cap_option,
  const char *tcp_cap_option);

/* Bitmask of FlowOwners whose pinned CPU capacity is >= the TUN IO worker's
 * pinned CPU capacity. On heterogeneous big.LITTLE CPUs, fast owners write
 * graph-approved TUN returns locally while slower little owners offload heavy
 * kernel skb allocation/receive work to a faster TUN IO core. Falls back to
 * all-owners local when affinity or capacity metadata is unavailable. */
uint64_t product_runtime_topology_owner_local_return_mask (uint32_t count,
                                                           const int32_t *owner_tids,
                                                           int32_t io_tid);

/* Pure evaluator over explicit affinity CPU masks and an injectable attribute
 * reader (returns 1 on valid attribute, 0 if missing). Exposed for unit tests
 * to verify homogeneous-cluster success vs heterogeneous fail-closed without
 * falling back across attributes. */
typedef int (*product_runtime_cpu_attr_reader_t) (uint32_t cpu, const char *attribute,
                                                  uint32_t *out, void *ctx);

uint64_t product_runtime_topology_owner_local_return_mask_eval (
  uint32_t count, const uint64_t *owner_cpu_masks, uint64_t io_cpu_mask,
  product_runtime_cpu_attr_reader_t reader, void *ctx);

/* A VPP worker position is not necessarily a FlowOwner position. VPN's TUN
 * origin lane is appended after the owners at position N. */
typedef struct
{
  uint32_t owner_count;
  uint32_t vpp_worker_count;
  uint32_t tun_io_worker; /* UINT32_MAX for Root or Linux owner-local queues. */
} product_runtime_topology_t;

product_runtime_topology_t
product_runtime_topology_parse (product_runtime_topology_profile_t profile,
                                const char *selected, const char *io_cpu);

product_runtime_topology_t
product_runtime_topology_parse_ex (product_runtime_topology_profile_t profile,
                                   const char *selected, const char *io_cpu,
                                   int vpn_multi_queue_mode);

product_runtime_topology_t
product_runtime_topology_current (product_runtime_topology_profile_t profile);

/* Validate role shape and the actual worker count before any capture opens. */
int product_runtime_topology_valid (product_runtime_topology_profile_t profile,
                                    product_runtime_topology_t topology,
                                    uint32_t actual_vpp_workers);

int product_runtime_topology_valid_ex (product_runtime_topology_profile_t profile,
                                       product_runtime_topology_t topology,
                                       uint32_t actual_vpp_workers,
                                       int vpn_multi_queue_mode);

int product_runtime_topology_is_owner (product_runtime_topology_t topology,
                                       uint32_t worker);

#endif
