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
  uint64_t generation;
  uint32_t owner_index, max_sessions, max_pcbs, max_sockets, max_input_packets, max_pbufs;
  uint32_t max_packet_bytes, task_stack_bytes, broker_timeout_ms, idle_timeout_ms;
  uint32_t max_closing_pcbs;
  uint32_t tcp_tiered_ring, direct_connect;
  uint32_t udp_segment, reactor_hint;
  uint32_t tcp_socket_pool_size;
  uint32_t tcp_rcvbuf_bytes;
  uint32_t *pressure_active;
  uint32_t (*return_available)(uint32_t owner, uint64_t generation);
  product_vpn_flow_stack_output_fn output;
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

#endif
