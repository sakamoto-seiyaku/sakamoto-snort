/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_flow_stack_private.h"
#include "hev-owner.h"
#include <stdlib.h>

struct product_vpn_flow_stack {
  hev_owner_t *owner;
  product_vpn_flow_stack_config_t config;
};

/* Dependency enums do not escape the implementation. Keep this mapping
 * exhaustive; a newly introduced dependency failure needs explicit handling. */
static const product_vpn_flow_stack_fault_t faults[] = {
#define FAULT(name) [HEV_OWNER_FAULT_##name] = PRODUCT_VPN_FLOW_STACK_FAULT_##name
  FAULT(NONE), FAULT(SESSION_CAPACITY), FAULT(PCB_CAPACITY), FAULT(SOCKET_CAPACITY),
  FAULT(PACKET_CREDIT), FAULT(PBUF_CAPACITY), FAULT(ALLOCATION), FAULT(SOCKET_CREATE),
  FAULT(BROKER_SUBMIT), FAULT(BROKER_TIMEOUT), FAULT(PROTECT), FAULT(BIND),
  FAULT(AUTHORIZATION), FAULT(CONNECT_REFUSED), FAULT(NETWORK_UNREACHABLE),
  FAULT(CONNECT), FAULT(SOCKET_IO), FAULT(OUTPUT_CAPACITY), FAULT(OUTPUT_REJECTED),
#undef FAULT
};
_Static_assert(sizeof(faults) / sizeof(faults[0]) == HEV_OWNER_FAULT_COUNT,
               "map every dependency failure");

const char *product_vpn_flow_stack_fault_name(product_vpn_flow_stack_fault_t fault)
{
  static const char *const names[] = {
    "NONE", "SESSION_CAPACITY", "PCB_CAPACITY", "SOCKET_CAPACITY", "PACKET_CREDIT",
    "PBUF_CAPACITY", "ALLOCATION", "SOCKET_CREATE", "BROKER_SUBMIT", "BROKER_TIMEOUT",
    "PROTECT", "BIND", "AUTHORIZATION", "CONNECT_REFUSED", "NETWORK_UNREACHABLE",
    "CONNECT", "SOCKET_IO", "OUTPUT_CAPACITY", "OUTPUT_REJECTED",
  };
  _Static_assert(sizeof(names) / sizeof(names[0]) == PRODUCT_VPN_FLOW_STACK_FAULT_COUNT,
                 "name every Product failure");
  return (unsigned)fault < PRODUCT_VPN_FLOW_STACK_FAULT_COUNT ? names[fault] : "UNKNOWN";
}

static hev_owner_output_result_t output(void *opaque,
  const hev_owner_span_t *spans, unsigned count, size_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t serial)
{
  product_vpn_flow_stack_t *stack = opaque;
  product_vpn_flow_stack_span_t borrowed[64];
  if (count > 64) return HEV_OWNER_OUTPUT_REJECTED;
  for (unsigned i = 0; i < count; ++i)
    borrowed[i] = (product_vpn_flow_stack_span_t){spans[i].data, spans[i].length};
  product_platform_packet_facts_t platform = {
    .uid = facts->uid, .network_context_id = facts->network_context,
    .direction = PRODUCT_PACKET_DIRECTION_INPUT,
    .provenance = PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN,
  };
  if (facts->availability & HEV_OWNER_UID_KNOWN)
    platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;
  if (facts->availability & HEV_OWNER_CONTEXT_KNOWN)
    platform.availability |= PRODUCT_PLATFORM_CONTEXT_KNOWN;
  if(facts->local_reply_token && (!stack->config.local_tcp_output ||
      !stack->config.local_tcp_output(stack->config.opaque,generation,
        facts->transport_session,facts->local_reply_token,1)))return HEV_OWNER_OUTPUT_NO_MEMORY;
  product_vpn_flow_stack_output_result_t sent=stack->config.output(stack->config.opaque, borrowed, count, total,
                              &platform, generation, serial, facts->underlay_epoch,
                              facts->flow_incarnation, facts->transport_session);
  if(facts->local_reply_token)stack->config.local_tcp_output(stack->config.opaque,generation,
    facts->transport_session,facts->local_reply_token,0);
  switch(sent) {
  case PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED: return HEV_OWNER_OUTPUT_ACCEPTED;
  case PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY: return HEV_OWNER_OUTPUT_NO_MEMORY;
  default: return HEV_OWNER_OUTPUT_REJECTED;
  }
}

static unsigned acquire_return_bufs_cb(void *opaque, unsigned want,
                                       hev_owner_return_buf_t *out)
{
  product_vpn_flow_stack_t *stack = opaque;
  product_vpn_flow_stack_return_buf_t tmp[16];
  if (want > 16U) want = 16U;
  unsigned got = stack->config.acquire_return_bufs(stack->config.opaque, want, tmp);
  if (got > want) got = want;
  for (unsigned i = 0; i < got; ++i)
    out[i] = (hev_owner_return_buf_t){
      tmp[i].handle, tmp[i].base, tmp[i].headroom, tmp[i].max_payload};
  return got;
}

static void release_return_bufs_cb(void *opaque, const uint32_t *handles, unsigned count)
{
  product_vpn_flow_stack_t *stack = opaque;
  stack->config.release_return_bufs(stack->config.opaque, handles, count);
}

static hev_owner_output_result_t output_zerocopy_cb(void *opaque,
  uint32_t handle, uint16_t data_offset, uint16_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t serial)
{
  product_vpn_flow_stack_t *stack = opaque;
  product_platform_packet_facts_t platform = {
    .uid = facts->uid, .network_context_id = facts->network_context,
    .direction = PRODUCT_PACKET_DIRECTION_INPUT,
    .provenance = PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN,
  };
  if (facts->availability & HEV_OWNER_UID_KNOWN)
    platform.availability |= PRODUCT_PLATFORM_UID_KNOWN;
  if (facts->availability & HEV_OWNER_CONTEXT_KNOWN)
    platform.availability |= PRODUCT_PLATFORM_CONTEXT_KNOWN;
  product_vpn_flow_stack_output_result_t sent = stack->config.output_zerocopy(
      stack->config.opaque, handle, data_offset, total, &platform,
      generation, serial, facts->underlay_epoch,
      facts->flow_incarnation, facts->transport_session);
  switch (sent) {
  case PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED: return HEV_OWNER_OUTPUT_ACCEPTED;
  case PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY: return HEV_OWNER_OUTPUT_NO_MEMORY;
  default: return HEV_OWNER_OUTPUT_REJECTED;
  }
}

static int retain_input_buf_cb(void *opaque, uint32_t handle)
{
  product_vpn_flow_stack_t *stack = opaque;
  return stack->config.retain_input_buf(stack->config.opaque, handle);
}

static void release_input_bufs_cb(void *opaque, const uint32_t *handles, unsigned count)
{
  product_vpn_flow_stack_t *stack = opaque;
  stack->config.release_input_bufs(stack->config.opaque, handles, count);
}

static int retain_return_buf_cb(void *opaque, uint32_t handle)
{
  product_vpn_flow_stack_t *stack = opaque;
  return stack->config.retain_return_buf(stack->config.opaque, handle);
}

static int return_buf_busy_cb(void *opaque, uint32_t handle)
{
  product_vpn_flow_stack_t *stack = opaque;
  return stack->config.return_buf_busy(stack->config.opaque, handle);
}

static int broker(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  product_vpn_flow_stack_t *stack = opaque;
  return stack->config.broker(stack->config.opaque, generation, session, fd);
}

static int broker_batch(void *opaque, uint64_t generation,
                        const uint64_t *sessions, const int *fds, unsigned count)
{
  product_vpn_flow_stack_t *stack = opaque;
  return stack->config.broker_batch(stack->config.opaque, generation, sessions, fds, count);
}

static void direct_bound(void *opaque, uint64_t generation, uint64_t session,
                         uint64_t epoch, uint32_t context, int context_known)
{
  product_vpn_flow_stack_t *stack = opaque;
  if (stack->config.direct_bound)
    stack->config.direct_bound(stack->config.opaque, generation, session,
                               epoch, context, context_known);
}

static void local_udp(void *opaque, uint64_t generation, uint64_t session,
  const uint8_t *message, size_t length)
{
  product_vpn_flow_stack_t *stack = opaque;
  stack->config.local_udp(stack->config.opaque, generation, session, message, length);
}
static void local_tcp_done(void *opaque,uint64_t generation,uint64_t session,uint64_t token,int success)
{
  product_vpn_flow_stack_t *stack=opaque;
  if(stack->config.local_tcp_done)stack->config.local_tcp_done(stack->config.opaque,generation,session,token,success);
}
static void local_close(void *opaque, uint64_t generation, uint64_t session)
{
  product_vpn_flow_stack_t *stack = opaque;
  if (stack->config.local_close) stack->config.local_close(stack->config.opaque, generation, session);
}

static void trace(void *opaque, const hev_owner_event_t *event)
{
  product_vpn_flow_stack_t *stack = opaque;
  if (stack->config.trace)
    stack->config.trace(stack->config.opaque, event->event, event->serial,
      event->session, event->object, event->bytes, event->result, event->kind);
}

product_vpn_flow_stack_t *product_vpn_flow_stack_create(
  const product_vpn_flow_stack_config_t *config)
{
  if (!config || !config->output || !config->broker) return NULL;
  product_vpn_flow_stack_t *stack = calloc(1, sizeof(*stack));
  if (!stack) return NULL;
  stack->config = *config;
  hev_owner_config_t dependency = {
    .generation = config->generation, .owner_index = config->owner_index,
    .max_sessions = config->max_sessions, .max_input_packets = config->max_input_packets,
    .max_pcbs = config->max_pcbs, .max_sockets = config->max_sockets,
    .max_closing_pcbs = config->max_closing_pcbs, .return_available = config->return_available,
    .tcp_tiered_ring = config->tcp_tiered_ring, .direct_connect = config->direct_connect,
    .udp_segment = config->udp_segment, .reactor_hint = config->reactor_hint,
    .tcp_socket_pool_size = config->tcp_socket_pool_size,
    .tcp_rcvbuf_bytes = config->tcp_rcvbuf_bytes,
    .rx_zc_borrow_cap = config->rx_zc_borrow_cap,
    .tx_zc_borrow_cap = config->tx_zc_borrow_cap,
    .tcp_zc_enabled = config->tcp_zc_enabled,
    .trusted_rx_checksum = config->trusted_rx_checksum,
    .pressure_active = config->pressure_active,
    .max_pbufs = config->max_pbufs, .max_packet_bytes = config->max_packet_bytes,
    .task_stack_bytes = config->task_stack_bytes,
    .broker_timeout_ms = config->broker_timeout_ms,
    .udp_idle_timeout_ms = config->idle_timeout_ms,
    .output = output,
    .acquire_return_bufs = config->acquire_return_bufs ? acquire_return_bufs_cb : NULL,
    .release_return_bufs = config->release_return_bufs ? release_return_bufs_cb : NULL,
    .output_zerocopy = config->output_zerocopy ? output_zerocopy_cb : NULL,
    .retain_return_buf = config->retain_return_buf ? retain_return_buf_cb : NULL,
    .return_buf_busy = config->return_buf_busy ? return_buf_busy_cb : NULL,
    .retain_input_buf = config->retain_input_buf ? retain_input_buf_cb : NULL,
    .release_input_bufs = config->release_input_bufs ? release_input_bufs_cb : NULL,
    .broker = broker,
    .broker_batch = config->broker_batch ? broker_batch : NULL,
    .direct_bound = config->direct_bound ? direct_bound : NULL,
    .trace = trace, .opaque = stack,
    .local_udp = config->local_udp ? local_udp : NULL, .local_close = local_close,
    .local_tcp_done=local_tcp_done,
    .tcp_push_per_round = config->tcp_push_per_round,
  };
  stack->owner = hev_owner_create(&dependency);
  if (!stack->owner) { free(stack); return NULL; }
  return stack;
}

static product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_impl(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  uint32_t handle, int has_handle,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t flow_incarnation, int local, product_vpn_flow_stack_transport_t *transport)
{
  if (transport) *transport = (product_vpn_flow_stack_transport_t){0};
  if (!stack || !platform) return PRODUCT_VPN_FLOW_STACK_FAILED;
  if (platform->provenance != PRODUCT_PACKET_PROVENANCE_VPN_TUN ||
      platform->direction != PRODUCT_PACKET_DIRECTION_OUTPUT)
    return PRODUCT_VPN_FLOW_STACK_UNSUPPORTED;
  hev_owner_facts_t facts = {.uid = platform->uid,
    .flow_incarnation = flow_incarnation};
  if (platform->availability & PRODUCT_PLATFORM_UID_KNOWN)
    facts.availability |= HEV_OWNER_UID_KNOWN;
  if (local==1) facts.availability |= HEV_OWNER_LOCAL_UDP;
  else if(local==2)facts.availability |= HEV_OWNER_LOCAL_TCP;
  hev_owner_input_context_t selected = {0};
  hev_owner_input_result_t result = has_handle
    ? hev_owner_input_zerocopy_context(stack->owner, l3, length, handle, 1, &facts, generation, &selected)
    : hev_owner_input_copy_context(stack->owner, l3, length, &facts, generation, &selected);
  if (transport && result == HEV_OWNER_INPUT_ACCEPTED)
    *transport = (product_vpn_flow_stack_transport_t) {
      selected.session, selected.underlay_epoch, selected.network_context, selected.context_known};
  switch (result) {
  case HEV_OWNER_INPUT_ACCEPTED: return PRODUCT_VPN_FLOW_STACK_ACCEPTED;
  case HEV_OWNER_INPUT_NO_CAPACITY: return PRODUCT_VPN_FLOW_STACK_NO_CAPACITY;
  case HEV_OWNER_INPUT_UNSUPPORTED: return PRODUCT_VPN_FLOW_STACK_UNSUPPORTED;
  case HEV_OWNER_INPUT_NOT_RUNNING: return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  case HEV_OWNER_INPUT_WRONG_GENERATION: return PRODUCT_VPN_FLOW_STACK_INVALID_GENERATION;
  default: return PRODUCT_VPN_FLOW_STACK_FAILED;
  }
}

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_local_udp(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t flow_incarnation, int local, product_vpn_flow_stack_transport_t *transport)
{
  return product_vpn_flow_stack_input_impl(stack, l3, length, 0, 0, platform,
    generation, flow_incarnation, local, transport);
}

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_zerocopy_context(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  uint32_t handle, int has_handle,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t incarnation, product_vpn_flow_stack_transport_t *transport)
{
  return product_vpn_flow_stack_input_impl(stack, l3, length, handle, has_handle,
    platform, generation, incarnation, 0, transport);
}

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_copy_context(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t incarnation, product_vpn_flow_stack_transport_t *transport)
{ return product_vpn_flow_stack_input_local_udp(stack, l3, length, platform,
    generation, incarnation, 0, transport); }
uint64_t product_vpn_flow_stack_local_udp_reservation(const product_vpn_flow_stack_t *stack)
{ return stack ? hev_owner_local_udp_reservation(stack->owner) : 0; }
uint64_t product_vpn_flow_stack_local_tcp_reservation(const product_vpn_flow_stack_t *stack)
{ return stack?hev_owner_local_tcp_reservation(stack->owner):0; }
int product_vpn_flow_stack_local_tcp_next(product_vpn_flow_stack_t *stack,uint64_t generation,
  uint64_t *session,uint64_t *token,uint8_t *message,size_t capacity,size_t *length)
{ return stack?hev_owner_local_tcp_next(stack->owner,generation,session,token,message,capacity,length):-1; }
int product_vpn_flow_stack_local_tcp_reply(product_vpn_flow_stack_t *stack,uint64_t generation,
  uint64_t session,uint64_t token,const uint8_t *message,size_t length,const product_vpn_flow_stack_transport_t *transport)
{
  hev_owner_binding_t binding={0};
  if(transport)binding=(hev_owner_binding_t){transport->underlay_epoch,transport->network_context,transport->context_known};
  return stack?hev_owner_local_tcp_reply(stack->owner,generation,session,token,message,length,&binding):-1;
}
int product_vpn_flow_stack_local_tcp_abandon(product_vpn_flow_stack_t *stack,uint64_t generation,
  uint64_t session,uint64_t token)
{ return stack?hev_owner_local_tcp_abandon(stack->owner,generation,session,token):-1; }
int product_vpn_flow_stack_local_udp_reply_context(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t session, const uint8_t *message, size_t length,
  const product_vpn_flow_stack_transport_t *transport)
{
  const hev_owner_binding_t binding = transport
    ? (hev_owner_binding_t){transport->underlay_epoch, transport->network_context, transport->context_known}
    : (hev_owner_binding_t){0};
  return stack ? hev_owner_local_udp_reply_context(stack->owner, generation, session, message, length, &binding) : -1;
}
int product_vpn_flow_stack_local_udp_reply(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t session, const uint8_t *message, size_t length)
{ return stack ? hev_owner_local_udp_reply(stack->owner, generation, session, message, length) : -1; }

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_copy(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t flow_incarnation)
{
  return product_vpn_flow_stack_input_copy_context(stack, l3, length, platform,
    generation, flow_incarnation, NULL);
}

product_vpn_flow_stack_step_result_t product_vpn_flow_stack_step(
  product_vpn_flow_stack_t *stack, uint32_t quanta, uint32_t max_us)
{
  if (!stack) return (product_vpn_flow_stack_step_result_t){.timeout_ms = -1};
  hev_owner_step_result_t r = hev_owner_step(stack->owner, quanta, max_us);
  return (product_vpn_flow_stack_step_result_t){r.quanta, r.runnable, r.timeout_ms, r.stopped};
}

uint32_t product_vpn_flow_stack_notify_return_credit(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint32_t available)
{
  if (!stack || generation != stack->config.generation) return 0;
  return hev_owner_notify_return_credit(stack->owner, generation, available);
}

void product_vpn_flow_stack_quiesce(product_vpn_flow_stack_t *stack)
{ if (stack) hev_owner_quiesce(stack->owner); }

int product_vpn_flow_stack_close(product_vpn_flow_stack_t *stack)
{
  if (!stack || hev_owner_destroy(stack->owner)) return -1;
  free(stack);
  return 0;
}

int product_vpn_flow_stack_poll_fd(const product_vpn_flow_stack_t *stack)
{ return stack ? hev_owner_poll_fd(stack->owner) : -1; }

void product_vpn_flow_stack_mark_reactor_ready(product_vpn_flow_stack_t *stack)
{ if (stack) hev_owner_mark_reactor_ready(stack->owner); }

int product_vpn_flow_stack_broker_complete(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t session, unsigned error, uint64_t epoch,
  uint32_t context, int context_known)
{
  if (!stack || (context_known != 0 && context_known != 1)) return -1;
  const hev_owner_binding_t binding = {epoch, context, (uint8_t)context_known};
  return hev_owner_broker_result(stack->owner, generation, session, error, &binding);
}

int product_vpn_flow_stack_invalidate_underlay(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint64_t epoch)
{ return stack ? hev_owner_invalidate_underlay(stack->owner, generation, epoch) : -1; }

int product_vpn_flow_stack_set_direct_underlay(product_vpn_flow_stack_t *stack,
  uint64_t generation, uint32_t mode, uint64_t epoch, uint64_t net_handle,
  uint32_t context, int context_known)
{
  if (!stack || (context_known != 0 && context_known != 1)) return -1;
  return hev_owner_set_direct_underlay(stack->owner, generation, mode, epoch,
                                       net_handle, context, (uint8_t)context_known);
}

static product_vpn_flow_stack_snapshot_t snapshot_from_hev(
  const hev_owner_snapshot_t *sp)
{
  product_vpn_flow_stack_snapshot_t result = {0};
  const hev_owner_snapshot_t s = *sp;
#define COPY(field) result.field = s.field
  COPY(input_accepted); COPY(input_rejected); COPY(input_copy_calls); COPY(input_copy_bytes);
  COPY(output_accepted); COPY(output_rejected);
  COPY(sessions_created); COPY(sessions_closed); COPY(sockets_created); COPY(sockets_closed);
  COPY(sessions_live); COPY(sessions_peak); COPY(udp_live); COPY(broker_pending); COPY(broker_peak);
  COPY(tcp_connecting); COPY(tcp_established); COPY(tcp_half_closed); COPY(tcp_detached);
  COPY(tcp_last_ack); COPY(tcp_time_wait); COPY(tcp_closing);
  COPY(tcp_pcb_live); COPY(udp_pcb_live); COPY(listener_pcb_live);
  COPY(tcp_fin_unsent); COPY(tcp_fin_unacked); COPY(closing_sessions);
  COPY(session_reject_tcp); COPY(session_reject_udp); COPY(pcb_reject_tcp); COPY(pcb_reject_udp);
  COPY(step_session_visits); COPY(step_local_visits); COPY(step_closing_visits);
  COPY(tcp_connect_calls); COPY(tcp_connect_total_us); COPY(tcp_connect_max_us);
  COPY(tcp_ring_bytes); COPY(tcp_ring_peak_bytes); COPY(tcp_tiered_allocations);
  COPY(tcp_return_deferrals);
  COPY(tcp_credit_waits); COPY(tcp_credit_wakes); COPY(tcp_credit_wake_timeouts);
  COPY(tcp_wait_sndbuf_zero_ns); COPY(tcp_wait_ring_full_ns);
  COPY(tcp_credit_waiters_live); COPY(tcp_credit_waiters_peak);
  COPY(tcp_fin_wait_1); COPY(tcp_fin_wait_2); COPY(tcp_close_wait);
  COPY(tcp_pool_hits); COPY(tcp_pool_misses); COPY(tcp_pool_refills);
  COPY(tcp_pool_expired); COPY(tcp_pool_invalidated);
  COPY(tcp_pool_cap); COPY(tcp_pool_ready); COPY(tcp_pool_pending);
  COPY(tcp_rcvbuf_bytes);
  COPY(direct_auth_hits); COPY(direct_auth_fallbacks);
  COPY(direct_underlay_epoch);
  COPY(direct_auth_mode); COPY(direct_auth_latched_fallback);
  COPY(ring_pool_hits); COPY(ring_pool_misses);
  COPY(udp_return_zc_packets); COPY(udp_return_zc_bytes); COPY(udp_return_zc_fallbacks);
  COPY(udp_ingress_zc_packets); COPY(udp_ingress_zc_bytes); COPY(udp_ingress_zc_fallbacks);
  COPY(tcp_return_zc_packets); COPY(tcp_return_zc_bytes); COPY(tcp_return_zc_fallbacks);
  COPY(tcp_ingress_zc_packets); COPY(tcp_ingress_zc_bytes); COPY(tcp_ingress_zc_fallbacks);
  COPY(vpp_rx_borrowed); COPY(vpp_rx_borrowed_peak);
  COPY(vpp_tx_borrowed); COPY(vpp_tx_borrowed_peak);
  for (unsigned i = 0; i < 9; ++i) {
    COPY(session_stage_live[i]); COPY(session_stage_highwater[i]);
  }
  COPY(udp_fast_enqueued); COPY(udp_fast_discarded);
  COPY(udp_bad_length); COPY(udp_bad_checksum);
  COPY(udp_fast_pending); COPY(udp_fast_ready);
  COPY(udp_fast_sparse_drains); COPY(udp_fast_bulk_drains);
  for (unsigned i = 0; i < 6; ++i) COPY(broker_wait_ms[i]);
  COPY(direct_sent); COPY(direct_received); COPY(broker_requested); COPY(broker_completed);
  COPY(udp_send_calls); COPY(udp_send_requested); COPY(udp_send_datagrams);
  COPY(udp_send_partial); COPY(udp_send_blocked); COPY(udp_send_max);
  COPY(input_occupancy); COPY(input_highwater); COPY(pressure_active); COPY(pressure_drain);
  COPY(pressure_enters); COPY(pressure_drains); COPY(fast_chksum);
  COPY(udp_gro_enabled); COPY(udp_gro_calls); COPY(udp_gro_segments); COPY(udp_gro_bytes);
  COPY(udp_gro_unsupported); COPY(udp_gro_max_segments);
  COPY(udp_gso_calls); COPY(udp_gso_segments); COPY(udp_gso_bytes);
  COPY(udp_gso_fallback); COPY(udp_gso_unsupported); COPY(udp_gso_max_segments);
  COPY(tcp_rx_rounds); COPY(tcp_read_calls); COPY(tcp_read_blocked);
  COPY(tcp_read_eagain); COPY(tcp_read_eintr); COPY(tcp_read_eof);
  COPY(tcp_commits); COPY(tcp_commit_bytes); COPY(tcp_write_blocked);
  COPY(tcp_output_calls); COPY(tcp_commit_max);
  COPY(tcp_idle_rounds); COPY(tcp_ring_full); COPY(tcp_sndbuf_full);
  COPY(tcp_window_full); COPY(tcp_cwnd_full); COPY(tcp_pending_rounds);
  COPY(tcp_ring_peak); COPY(tcp_pending_peak); COPY(tcp_flight_peak);
  COPY(tcp_mss_min); COPY(tcp_mss_max);
  COPY(tcp_buffer_bytes);
  COPY(tcp_interest_changes); COPY(tcp_read_pauses); COPY(tcp_read_resumes);
  for (unsigned i = 0; i < 7; ++i) {
    COPY(tcp_yields[i]); COPY(tcp_wait_ns[i]); COPY(tcp_ready_ns[i]);
  }
  for (unsigned i = 0; i < 8; ++i) {
    COPY(tcp_resume_rounds[i]); COPY(tcp_resume_idle[i]);
  }
  COPY(scheduler_io_polls); COPY(scheduler_io_events);
  COPY(local_udp_sessions); COPY(local_udp_peak);
  COPY(local_tcp_sessions); COPY(local_tcp_peak); COPY(local_tcp_pending); COPY(local_tcp_outputs);
  COPY(local_tcp_pending_peak); COPY(local_tcp_output_peak);
  COPY(local_tcp_bytes); COPY(local_tcp_peak_bytes); COPY(local_tcp_frames); COPY(local_tcp_delivered); COPY(local_tcp_failed);
  COPY(sessions); COPY(input_packets); COPY(pbufs); COPY(pbuf_peak); COPY(running); COPY(stopped);
  COPY(pcbs); COPY(pcb_peak); COPY(sockets); COPY(socket_peak); COPY(input_pbufs);
  COPY(pool_live); COPY(ram_live); COPY(ref_live);
  COPY(lwip_heap_live); COPY(lwip_heap_bytes); COPY(lwip_heap_peak_bytes);
  COPY(pcb_allocations); COPY(pcb_frees);
  COPY(fault_count); COPY(first_fault_ms); COPY(last_fault_ms); COPY(last_fault_session);
  COPY(last_fault_error);
  for (unsigned i = 0; i < HEV_OWNER_FAULT_COUNT; ++i)
    result.faults[faults[i]] = s.faults[i];
  result.last_fault = s.last_fault < HEV_OWNER_FAULT_COUNT
    ? faults[s.last_fault] : PRODUCT_VPN_FLOW_STACK_FAULT_NONE;
#undef COPY
  return result;
}

product_vpn_flow_stack_snapshot_t product_vpn_flow_stack_snapshot(
  const product_vpn_flow_stack_t *stack)
{
  if (!stack) return (product_vpn_flow_stack_snapshot_t){0};
  hev_owner_snapshot_t s = hev_owner_snapshot(stack->owner);
  return snapshot_from_hev(&s);
}

product_vpn_flow_stack_snapshot_t product_vpn_flow_stack_snapshot_barrier(
  const product_vpn_flow_stack_t *stack)
{
  if (!stack) return (product_vpn_flow_stack_snapshot_t){0};
  hev_owner_snapshot_t s = hev_owner_snapshot_barrier(stack->owner);
  return snapshot_from_hev(&s);
}

product_vpn_flow_stack_turn_summary_t product_vpn_flow_stack_turn_summary(
  const product_vpn_flow_stack_t *stack)
{
  product_vpn_flow_stack_turn_summary_t out = {0};
  if (!stack) return out;
  hev_owner_turn_summary_t s = hev_owner_turn_summary(stack->owner);
  out.udp_fast_sparse_drains = s.udp_fast_sparse_drains;
  out.udp_fast_bulk_drains = s.udp_fast_bulk_drains;
  out.udp_send_calls = s.udp_send_calls;
  out.tcp_rx_rounds = s.tcp_rx_rounds;
  out.tcp_commits = s.tcp_commits;
  out.tcp_output_calls = s.tcp_output_calls;
  out.input_packets = s.input_packets;
  out.input_occupancy = s.input_occupancy;
  out.pressure_drain = s.pressure_drain;
  out.tcp_credit_waiters_live = s.tcp_credit_waiters_live;
  out.local_tcp_active = s.local_tcp_active;
  out.sessions_live = s.sessions_live;
  return out;
}

int product_vpn_flow_stack_input_scope_begin(product_vpn_flow_stack_t *stack,
  product_vpn_flow_stack_input_scope_t *scope)
{
  if (!stack || !scope) return -1;
  hev_owner_input_scope_t inner = {0};
  if (hev_owner_input_scope_begin(stack->owner, &inner)) {
    scope->scheduler = NULL;
    scope->lwip = NULL;
    scope->active = 0;
    return -1;
  }
  scope->scheduler = inner.scheduler;
  scope->lwip = inner.lwip;
  scope->active = inner.active;
  return 0;
}

void product_vpn_flow_stack_input_scope_end(product_vpn_flow_stack_t *stack,
  product_vpn_flow_stack_input_scope_t *scope)
{
  if (!stack || !scope || !scope->active) return;
  hev_owner_input_scope_t inner = {
    .scheduler = scope->scheduler,
    .lwip = scope->lwip,
    .active = scope->active,
  };
  scope->scheduler = NULL;
  scope->lwip = NULL;
  scope->active = 0;
  hev_owner_input_scope_end(stack->owner, &inner);
}

void product_vpn_flow_stack_reclaim_idle(product_vpn_flow_stack_t *stack)
{
  if (!stack) return;
  hev_owner_reclaim_idle(stack->owner);
}
