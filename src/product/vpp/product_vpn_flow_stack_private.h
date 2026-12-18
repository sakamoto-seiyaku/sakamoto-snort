/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_FLOW_STACK_PRIVATE_H
#define SAKAMOTO_PRODUCT_VPN_FLOW_STACK_PRIVATE_H

#include "product_vpn_flow_stack.h"

/* Preserve the first ready timestamp. Even a coalesced publisher performs
 * a release RMW: either the driver takes that event with its acquire, or
 * the clear wins and a publisher posts a fresh interrupt. */
static inline int product_vpn_stack_publish(uint64_t *pending, uint64_t now)
{
  uint64_t first = __atomic_load_n(pending, __ATOMIC_RELAXED);
  while (!__atomic_compare_exchange_n(pending, &first, first ? first : now,
                                      0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    ;
  return first == 0;
}

static inline uint64_t product_vpn_stack_take_pending(uint64_t *pending)
{
  return __atomic_exchange_n(pending, 0, __ATOMIC_ACQ_REL);
}

/* Lifecycle/socket broker wiring only; ordinary packet callers do not see
 * socket descriptors. Submission borrows the original fd; SCM_RIGHTS creates
 * a broker-owned duplicate. Completion arrives later on this same owner. */
typedef int (*product_vpn_flow_stack_broker_fn)(void *opaque,
  uint64_t generation, uint64_t session, int original_fd);
typedef int (*product_vpn_flow_stack_broker_batch_fn)(void *opaque,
  uint64_t generation, const uint64_t *sessions, const int *fds, unsigned count);
typedef void (*product_vpn_flow_stack_direct_bound_fn)(void *opaque,
  uint64_t generation, uint64_t session, uint64_t epoch, uint32_t context, int context_known);
typedef void (*product_vpn_flow_stack_trace_fn)(void *opaque, const char *event,
  uint64_t serial, uint64_t session, uintptr_t object, size_t bytes,
  int result, unsigned kind);

typedef struct {
  uint32_t handle;
  uint8_t *base;
  uint16_t headroom;
  uint16_t max_payload;
} product_vpn_flow_stack_return_buf_t;

typedef unsigned (*product_vpn_flow_stack_acquire_return_bufs_fn)(
  void *opaque, unsigned want, product_vpn_flow_stack_return_buf_t *out);
typedef void (*product_vpn_flow_stack_release_return_bufs_fn)(
  void *opaque, const uint32_t *handles, unsigned count);
typedef product_vpn_flow_stack_output_result_t (*product_vpn_flow_stack_output_zerocopy_fn)(
  void *opaque, uint32_t handle, uint16_t data_offset, uint16_t total,
  const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t underlay_epoch,
  uint64_t flow_incarnation, uint64_t transport_session);
typedef int (*product_vpn_flow_stack_retain_input_buf_fn)(
  void *opaque, uint32_t handle);
typedef void (*product_vpn_flow_stack_release_input_bufs_fn)(
  void *opaque, const uint32_t *handles, unsigned count);
typedef int (*product_vpn_flow_stack_return_buf_busy_fn)(
  void *opaque, uint32_t handle);

typedef struct {
  uint64_t generation;
  uint32_t owner_index, max_sessions, max_pcbs, max_sockets, max_input_packets, max_pbufs;
  uint32_t max_packet_bytes, task_stack_bytes, broker_timeout_ms, idle_timeout_ms;
  uint32_t max_closing_pcbs;
  uint32_t tcp_tiered_ring, direct_connect;
  uint32_t udp_segment, reactor_hint;
  uint32_t tcp_socket_pool_size;
  uint32_t tcp_rcvbuf_bytes;
  uint32_t rx_zc_borrow_cap;
  uint32_t tx_zc_borrow_cap;
  uint32_t tcp_zc_enabled;
  uint32_t trusted_rx_checksum;
  uint32_t *pressure_active;
  uint32_t (*return_available)(uint32_t owner, uint64_t generation);
  product_vpn_flow_stack_output_fn output;
  product_vpn_flow_stack_acquire_return_bufs_fn acquire_return_bufs;
  product_vpn_flow_stack_release_return_bufs_fn release_return_bufs;
  product_vpn_flow_stack_output_zerocopy_fn output_zerocopy;
  product_vpn_flow_stack_retain_input_buf_fn retain_return_buf;
  product_vpn_flow_stack_return_buf_busy_fn return_buf_busy;
  product_vpn_flow_stack_retain_input_buf_fn retain_input_buf;
  product_vpn_flow_stack_release_input_bufs_fn release_input_bufs;
  product_vpn_flow_stack_broker_fn broker;
  product_vpn_flow_stack_broker_batch_fn broker_batch;
  product_vpn_flow_stack_direct_bound_fn direct_bound;
  void (*local_udp)(void *, uint64_t generation, uint64_t session, const uint8_t *, size_t);
  void (*local_tcp_done)(void *, uint64_t generation, uint64_t session, uint64_t token, int success);
  int (*local_tcp_output)(void *, uint64_t generation, uint64_t session, uint64_t token, int begin);
  void (*local_close)(void *, uint64_t generation, uint64_t session);
  product_vpn_flow_stack_trace_fn trace;
  void *opaque;
  /* Sample at session creation, after the platform has attached. */
  int (*tcp_push_per_round)(void);
} product_vpn_flow_stack_config_t;

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_local_udp(
  product_vpn_flow_stack_t *, const uint8_t *, size_t, const product_platform_packet_facts_t *,
  uint64_t generation, uint64_t incarnation, int local, product_vpn_flow_stack_transport_t *);
product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_zerocopy_context(
  product_vpn_flow_stack_t *, const uint8_t *, size_t, uint32_t handle, int has_handle,
  const product_platform_packet_facts_t *, uint64_t generation,
  uint64_t incarnation, product_vpn_flow_stack_transport_t *);
uint64_t product_vpn_flow_stack_local_udp_reservation(const product_vpn_flow_stack_t *);
int product_vpn_flow_stack_local_udp_reply_context(product_vpn_flow_stack_t *, uint64_t generation,
  uint64_t session, const uint8_t *, size_t, const product_vpn_flow_stack_transport_t *);
int product_vpn_flow_stack_local_udp_reply(product_vpn_flow_stack_t *, uint64_t generation,
  uint64_t session, const uint8_t *, size_t);

int product_vpn_flow_stack_local_tcp_next(product_vpn_flow_stack_t *, uint64_t generation,
  uint64_t *session, uint64_t *token, uint8_t *, size_t, size_t *);
int product_vpn_flow_stack_local_tcp_reply(product_vpn_flow_stack_t *, uint64_t generation,
  uint64_t session, uint64_t token, const uint8_t *, size_t, const product_vpn_flow_stack_transport_t *);
int product_vpn_flow_stack_local_tcp_abandon(product_vpn_flow_stack_t *, uint64_t generation,
  uint64_t session, uint64_t token);
uint64_t product_vpn_flow_stack_local_tcp_reservation(const product_vpn_flow_stack_t *);

product_vpn_flow_stack_t *product_vpn_flow_stack_create(
  const product_vpn_flow_stack_config_t *config);
/* Only the owning worker, outside an active HEV call. */
uint32_t product_vpn_flow_stack_notify_return_credit(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint32_t available);
int product_vpn_flow_stack_broker_complete(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t session, unsigned error, uint64_t underlay_epoch,
  uint32_t network_context, int context_known);
int product_vpn_flow_stack_invalidate_underlay(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t epoch);
int product_vpn_flow_stack_set_direct_underlay(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint32_t mode, uint64_t epoch, uint64_t net_handle,
  uint32_t context, int context_known);
void product_vpn_flow_stack_mark_reactor_ready(product_vpn_flow_stack_t *stack);
typedef struct {
  void *scheduler;
  void *lwip;
  int active;
} product_vpn_flow_stack_input_scope_t;
int product_vpn_flow_stack_input_scope_begin(product_vpn_flow_stack_t *stack,
  product_vpn_flow_stack_input_scope_t *scope);
void product_vpn_flow_stack_input_scope_end(product_vpn_flow_stack_t *stack,
  product_vpn_flow_stack_input_scope_t *scope);
void product_vpn_flow_stack_reclaim_idle(product_vpn_flow_stack_t *stack);

#endif
