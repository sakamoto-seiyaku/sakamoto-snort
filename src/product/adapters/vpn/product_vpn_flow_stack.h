/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_VPN_FLOW_STACK_H
#define SAKAMOTO_PRODUCT_VPN_FLOW_STACK_H

#include "../../core/packet/product_packet.h"
#include <stddef.h>
#include <stdint.h>

/* Independent packet storage. No VPP buffer index, FlowEntry, PCB or pbuf
 * crosses this interface. All operations after creation run on one owner. */
typedef struct product_vpn_flow_stack product_vpn_flow_stack_t;

typedef enum {
  PRODUCT_VPN_FLOW_STACK_ACCEPTED,
  PRODUCT_VPN_FLOW_STACK_NO_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_UNSUPPORTED,
  PRODUCT_VPN_FLOW_STACK_NOT_RUNNING,
  PRODUCT_VPN_FLOW_STACK_INVALID_GENERATION,
  PRODUCT_VPN_FLOW_STACK_FAILED,
} product_vpn_flow_stack_input_result_t;

typedef struct {
  const uint8_t *data;
  size_t length;
} product_vpn_flow_stack_span_t;

typedef enum {
  PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED,
  PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY,
  PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED,
} product_vpn_flow_stack_output_result_t;

/* Spans and facts are borrowed only until callback return. ACCEPTED means
 * the graph owns an independent copy, not that policy or TUN delivery passed.
 * Only infallible index publication may be deferred to the producing node's
 * return boundary. Never execute the shared graph recursively. */
typedef product_vpn_flow_stack_output_result_t (*product_vpn_flow_stack_output_fn)(
  void *opaque, const product_vpn_flow_stack_span_t *spans, unsigned count,
  size_t total, const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t underlay_epoch,
  uint64_t flow_incarnation, uint64_t transport_session);

typedef struct {
  uint32_t quanta, runnable;
  int timeout_ms;
  uint8_t stopped;
} product_vpn_flow_stack_step_result_t;

typedef enum {
  PRODUCT_VPN_FLOW_STACK_FAULT_NONE,
  PRODUCT_VPN_FLOW_STACK_FAULT_SESSION_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_FAULT_PCB_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_FAULT_SOCKET_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_FAULT_PACKET_CREDIT,
  PRODUCT_VPN_FLOW_STACK_FAULT_PBUF_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_FAULT_ALLOCATION,
  PRODUCT_VPN_FLOW_STACK_FAULT_SOCKET_CREATE,
  PRODUCT_VPN_FLOW_STACK_FAULT_BROKER_SUBMIT,
  PRODUCT_VPN_FLOW_STACK_FAULT_BROKER_TIMEOUT,
  PRODUCT_VPN_FLOW_STACK_FAULT_PROTECT,
  PRODUCT_VPN_FLOW_STACK_FAULT_BIND,
  PRODUCT_VPN_FLOW_STACK_FAULT_AUTHORIZATION,
  PRODUCT_VPN_FLOW_STACK_FAULT_CONNECT_REFUSED,
  PRODUCT_VPN_FLOW_STACK_FAULT_NETWORK_UNREACHABLE,
  PRODUCT_VPN_FLOW_STACK_FAULT_CONNECT,
  PRODUCT_VPN_FLOW_STACK_FAULT_SOCKET_IO,
  PRODUCT_VPN_FLOW_STACK_FAULT_OUTPUT_CAPACITY,
  PRODUCT_VPN_FLOW_STACK_FAULT_OUTPUT_REJECTED,
  PRODUCT_VPN_FLOW_STACK_FAULT_COUNT,
} product_vpn_flow_stack_fault_t;

typedef struct {
  uint64_t input_accepted, input_rejected, input_copy_calls, input_copy_bytes;
  uint64_t output_accepted, output_rejected;
  uint64_t sessions_created, sessions_closed, sockets_created, sockets_closed;
  /* Active transport slots exclude retired TCP records. PCB states are
   * inner TCP states; detached overlaps LAST_ACK/CLOSING/TIME_WAIT. */
  uint32_t sessions_live, sessions_peak, udp_live, broker_pending, broker_peak;
  uint32_t tcp_connecting, tcp_established, tcp_half_closed, tcp_detached;
  uint32_t tcp_last_ack, tcp_time_wait, tcp_closing;
  uint32_t tcp_pcb_live, udp_pcb_live, listener_pcb_live;
  uint32_t tcp_fin_unsent, tcp_fin_unacked, closing_sessions;
  uint64_t session_reject_tcp, session_reject_udp, pcb_reject_tcp, pcb_reject_udp;
  uint64_t step_session_visits, step_local_visits, step_closing_visits;
  uint64_t tcp_connect_calls, tcp_connect_total_us, tcp_connect_max_us;
  uint64_t tcp_ring_bytes, tcp_ring_peak_bytes, tcp_tiered_allocations;
  uint64_t broker_wait_ms[6]; /* completed: <1, <5, <20, <100, <500, >=500 */
  uint64_t tcp_return_deferrals;
  uint64_t direct_sent, direct_received, broker_requested, broker_completed;
  uint64_t udp_send_calls, udp_send_requested, udp_send_datagrams;
  uint64_t udp_send_partial, udp_send_blocked, udp_send_max;
  /* Credits count retained POOL buffers plus fast datagrams, not flows. */
  uint32_t input_occupancy, input_highwater, pressure_active, pressure_drain;
  uint64_t pressure_enters, pressure_drains;
  uint32_t udp_gro_enabled, fast_chksum;
  uint64_t udp_gro_calls, udp_gro_segments, udp_gro_bytes;
  uint64_t udp_gro_unsupported, udp_gro_max_segments;
  uint64_t udp_gso_calls, udp_gso_segments, udp_gso_bytes;
  uint64_t udp_gso_fallback, udp_gso_unsupported, udp_gso_max_segments;
  uint64_t tcp_rx_rounds, tcp_read_calls, tcp_read_blocked;
  uint64_t tcp_read_eagain, tcp_read_eintr, tcp_read_eof;
  uint64_t tcp_commits, tcp_commit_bytes, tcp_write_blocked, tcp_output_calls;
  uint64_t tcp_commit_max;
  uint64_t tcp_idle_rounds, tcp_ring_full, tcp_sndbuf_full;
  uint64_t tcp_window_full, tcp_cwnd_full, tcp_pending_rounds;
  uint64_t tcp_ring_peak, tcp_pending_peak, tcp_flight_peak;
  uint32_t tcp_mss_min, tcp_mss_max, tcp_buffer_bytes;
  uint64_t tcp_interest_changes, tcp_read_pauses, tcp_read_resumes;
  /* Opt-in TCP wait diagnostics. Reasons: runnable, upstream, inner_ack,
   * memory, upload, eof, other. Origins: continue, io, ack, recv, poll,
   * timer, other, start. Times sum session wall intervals, never CPU time. */
  uint64_t tcp_yields[7], tcp_wait_ns[7], tcp_ready_ns[7];
  uint64_t tcp_resume_rounds[8], tcp_resume_idle[8];
  uint64_t scheduler_io_polls, scheduler_io_events;
  uint32_t sessions, input_packets, pbufs, pbuf_peak;
  uint32_t pool_live, ram_live, ref_live;
  size_t lwip_heap_live, lwip_heap_bytes, lwip_heap_peak_bytes;
  uint32_t local_udp_sessions, local_udp_peak;
  uint32_t local_tcp_sessions, local_tcp_peak, local_tcp_pending, local_tcp_outputs;
  uint32_t local_tcp_pending_peak, local_tcp_output_peak;
  uint64_t local_tcp_bytes, local_tcp_peak_bytes, local_tcp_frames, local_tcp_delivered, local_tcp_failed;
  uint32_t pcbs, pcb_peak, sockets, socket_peak, input_pbufs;
  uint64_t pcb_allocations, pcb_frees;
  uint64_t faults[PRODUCT_VPN_FLOW_STACK_FAULT_COUNT];
  uint64_t fault_count, first_fault_ms, last_fault_ms, last_fault_session;
  product_vpn_flow_stack_fault_t last_fault;
  int last_fault_error;
  uint8_t running, stopped;
  uint64_t udp_fast_enqueued, udp_fast_discarded, udp_bad_length, udp_bad_checksum;
  uint32_t udp_fast_pending, udp_fast_ready;
  uint64_t tcp_credit_waits, tcp_credit_wakes, tcp_credit_wake_timeouts;
  uint64_t tcp_wait_sndbuf_zero_ns, tcp_wait_ring_full_ns;
  uint64_t udp_fast_sparse_drains, udp_fast_bulk_drains;
  uint32_t tcp_credit_waiters_live, tcp_credit_waiters_peak;
  /* 0..7 partition active slots; 8 is detached. Highwater is a coherent
   * occupancy sample, not the sum of independent per-stage maxima. */
  uint32_t session_stage_live[9], session_stage_highwater[9];
  uint32_t tcp_fin_wait_1, tcp_fin_wait_2, tcp_close_wait;
  uint64_t tcp_pool_hits, tcp_pool_misses, tcp_pool_refills;
  uint64_t tcp_pool_expired, tcp_pool_invalidated;
  uint32_t tcp_pool_cap, tcp_pool_ready, tcp_pool_pending;
  uint32_t tcp_rcvbuf_bytes;
  uint64_t direct_auth_hits, direct_auth_fallbacks;
  uint64_t direct_underlay_epoch;
  uint32_t direct_auth_mode, direct_auth_latched_fallback;
  uint64_t ring_pool_hits, ring_pool_misses;
  uint64_t udp_return_zc_packets, udp_return_zc_bytes, udp_return_zc_fallbacks;
  uint64_t udp_ingress_zc_packets, udp_ingress_zc_bytes, udp_ingress_zc_fallbacks;
  uint64_t tcp_return_zc_packets, tcp_return_zc_bytes, tcp_return_zc_fallbacks;
  uint64_t tcp_ingress_zc_packets, tcp_ingress_zc_bytes, tcp_ingress_zc_fallbacks;
  uint32_t vpp_rx_borrowed, vpp_rx_borrowed_peak;
  uint32_t vpp_tx_borrowed, vpp_tx_borrowed_peak;
} product_vpn_flow_stack_snapshot_t;

/* Cross-worker hint only. Never reserves capacity or gates control traffic. */
uint32_t product_vpn_flow_stack_pressure_active(uint32_t owner, uint64_t generation);

const char *product_vpn_flow_stack_fault_name(product_vpn_flow_stack_fault_t fault);

/* Copies the complete L3 input before returning. It does not wait for socket
 * authorization or run a transport task. Only reliable original-app identity
 * is retained; return network facts come from the actual socket binding. */
product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_copy(
  product_vpn_flow_stack_t *stack, const uint8_t *l3, size_t length,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t flow_incarnation);

/* Exact UDP transport selected by this synchronous input. An unbound session
 * has epoch=0; only the ordered broker completion may supply its later binding. */
typedef struct {
  uint64_t session, underlay_epoch;
  uint32_t network_context;
  uint8_t context_known;
} product_vpn_flow_stack_transport_t;
product_vpn_flow_stack_input_result_t product_vpn_flow_stack_input_copy_context(
  product_vpn_flow_stack_t *, const uint8_t *, size_t,
  const product_platform_packet_facts_t *, uint64_t generation,
  uint64_t flow_incarnation, product_vpn_flow_stack_transport_t *);

/* Each turn consumes bounded real transport work, including while draining.
 * timeout_ms is a transport timer, not the FlowRuntime Conntrack deadline. */
product_vpn_flow_stack_step_result_t product_vpn_flow_stack_step(
  product_vpn_flow_stack_t *stack, uint32_t quanta, uint32_t max_us);
void product_vpn_flow_stack_quiesce(product_vpn_flow_stack_t *stack);
/* Caller first drains accepted graph output and obtains stopped from step. */
int product_vpn_flow_stack_close(product_vpn_flow_stack_t *stack);
int product_vpn_flow_stack_poll_fd(const product_vpn_flow_stack_t *stack);
product_vpn_flow_stack_snapshot_t product_vpn_flow_stack_snapshot(
  const product_vpn_flow_stack_t *stack);
typedef struct {
  uint64_t udp_fast_sparse_drains, udp_fast_bulk_drains, udp_send_calls;
  uint64_t tcp_rx_rounds, tcp_commits, tcp_output_calls;
  uint32_t input_packets, input_occupancy, pressure_drain;
  uint32_t tcp_credit_waiters_live, local_tcp_active, sessions_live;
} product_vpn_flow_stack_turn_summary_t;
product_vpn_flow_stack_turn_summary_t product_vpn_flow_stack_turn_summary(
  const product_vpn_flow_stack_t *stack);
product_vpn_flow_stack_snapshot_t product_vpn_flow_stack_snapshot_barrier(
  const product_vpn_flow_stack_t *stack);

#endif
