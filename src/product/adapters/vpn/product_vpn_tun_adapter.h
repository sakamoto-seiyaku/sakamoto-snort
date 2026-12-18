/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_TUN_ADAPTER_H
#define SAKAMOTO_PRODUCT_VPN_TUN_ADAPTER_H
#include <vlib/vlib.h>
#include "../../bridge/product_packet_completion.h"
#include "product_vpn_flow_stack.h"
#include "../../vpp/product_vpn_pending_slots.h"
#include "../../runtime/topology/product_runtime_topology.h"

enum {
  PRODUCT_TUN_DEFERRED_WRITE = 2,
  PRODUCT_VPN_TUN_CAPTURE_CAPACITY = PRODUCT_VPN_PENDING_CAPACITY,
  PRODUCT_VPN_RETURN_WORKERS = PRODUCT_VPP_MAX_FLOW_OWNERS - 1,
  PRODUCT_VPN_RETURN_CAPACITY = 128U,
};
_Static_assert(PRODUCT_VPN_RETURN_CAPACITY == (1U << 7),
               "return tokens reserve seven bits independently of capture");

typedef struct product_vpn_admit_hold {
  product_vpn_admit_fifo_t queues[PRODUCT_VPN_RETURN_WORKERS];
  uint64_t pending, retained, retried, overflowed, drained_on_stop;
  uint32_t cursor;
} product_vpn_admit_hold_t;

/* The native packet graph runs for either product VPN or controlled validation. */
int product_vpn_tun_enabled (void);
int product_vpn_tun_vnet_enabled(void);
int product_vpn_tun_product_mode (void);
void product_vpn_tun_mode_init (void);
/* Product readiness requires the TUN, graph and every configured egress shard. */
int product_vpn_tun_product_ready (void);
int product_vpn_tun_start (vlib_main_t *vm, u64 generation);
u64 product_vpn_tun_attached (void);
u64 product_vpn_tun_captured (void);
/* Origin reclaim and CLI must never arm an owner waiter. */
uint32_t product_vpn_tun_return_peek(uint32_t owner, uint64_t generation);
/* Owner-only: arms recovery at low water. Does not reserve a credit. */
uint32_t product_vpn_tun_return_available(uint32_t owner, uint64_t generation);
/* N1 only: the owner crossing and the origin's armed recheck must agree. */
static inline uint32_t product_vpn_tun_primary_watermark(uint32_t capacity)
{
  return capacity < 32 ? capacity : 32;
}

/* Capture and individual FIFO waiters share an interrupt, not an arm. */
void product_vpn_tun_primary_recovered(uint64_t generation, uint32_t owner, int capture);
int product_vpn_tun_admit_pending(uint32_t owner);
int product_vpn_tun_admit_retain(uint32_t owner, uint32_t bi, uint64_t generation, uint64_t token);
/* Validation-only bounded delay; ownership stays in native completion storage. */
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
int product_vpn_tun_return_held(vlib_main_t *vm,
  const product_packet_completion_frame_t *completion);
#else
#define product_vpn_tun_return_held(vm, completion) 0
#endif
struct product_packet_graph_vpn_batch;
typedef struct {
  u32 bi;
  u8 *base;
  u16 headroom;
  u16 max_payload;
} product_vpn_tun_return_buf_t;
unsigned product_vpn_tun_acquire_return_bufs(
  vlib_main_t *vm, unsigned want, product_vpn_tun_return_buf_t *out);
void product_vpn_tun_release_return_bufs(
  vlib_main_t *vm, const u32 *bis, unsigned count);
/* Bound owner-thread VPP buffer-pool caches when owners free ingress buffers
 * allocated on tun_io so N * 512 per-thread caches never starve bp->n_avail. */
void product_vpn_tun_trim_owner_buffer_cache(vlib_main_t *vm);
product_vpn_flow_stack_output_result_t product_vpn_tun_submit_return_zerocopy(
  vlib_main_t *vm, struct product_packet_graph_vpn_batch *batch,
  u32 bi, u16 data_offset, u16 total,
  const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t underlay_epoch,
  uint64_t flow_incarnation, uint64_t transport_session);
product_vpn_flow_stack_output_result_t product_vpn_tun_submit_return(
  vlib_main_t *vm, struct product_packet_graph_vpn_batch *batch,
  const product_vpn_flow_stack_span_t *spans, unsigned count,
  size_t total, const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t underlay_epoch,
  uint64_t flow_incarnation, uint64_t transport_session);
/* Exact full-width lineage lookup for an admitted Product VPN return. */
int product_vpn_tun_return_context (u64 generation, u64 token,
  u64 *incarnation, u64 *session, u64 *epoch);
int product_vpn_tun_return_incarnation (u64 generation, u64 token,
  u64 *incarnation);

/* Select the local edge only for a live producer-owned return. The
 * obligation itself always retains the dedicated TUN origin. */
int product_vpn_tun_local_return(vlib_main_t *vm, u32 bi,
  const product_packet_completion_frame_t *completion);
/* Select the local edge for an ingress VPN packet (packet_id == 0) whose
 * capture slot release can be published via lock-free owner SPSC ring. */
int product_vpn_tun_local_ingress(vlib_main_t *vm, u32 bi,
  const product_packet_completion_frame_t *completion);
/* Shared completion node, on the selected endpoint. */
int product_vpn_tun_complete_from_graph (vlib_main_t *vm, u32 buffer_index,
  const product_packet_completion_frame_t *completion);
/* The decision snapshot is recorded on the already live return stamp. */
void product_vpn_tun_policy_revision(u64 token, u64 revision);
/* Finish adjacent approved VNET returns before reclaiming ANY native buffer. */
void product_vpn_tun_flush_approved(vlib_main_t *vm, const u32 *indices,
  const product_packet_completion_frame_t *frames, const u8 *valid, u32 count);
/* Only after a valid completion and native free; never for replay probes. */
void product_vpn_tun_return_freed(vlib_main_t *vm, u32 buffer_index,
  const product_packet_completion_frame_t *completion);
/* Batch counterpart hoisting per-owner buffer trim and Dekker wakeup checks once per flush. */
void product_vpn_tun_return_freed_batch(vlib_main_t *vm, const u32 *indices,
  const product_packet_completion_frame_t *frames, const u8 *valid, u32 count);

#endif
