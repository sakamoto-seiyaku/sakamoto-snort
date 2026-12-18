/* SPDX-License-Identifier: MIT */
#ifndef SAKAMOTO_HEV_OWNER_H
#define SAKAMOTO_HEV_OWNER_H

#include <stddef.h>
#include <stdint.h>

/* Dependency-private interface. Product callers use product_vpn_flow_stack.h;
 * only its HEV implementation sees this header or the socket broker hook. */
typedef struct hev_owner hev_owner_t;

enum { HEV_OWNER_UID_KNOWN = 1, HEV_OWNER_CONTEXT_KNOWN = 2, HEV_OWNER_LOCAL_UDP = 4, HEV_OWNER_LOCAL_TCP = 8 };
typedef struct {
  uint32_t uid;
  uint32_t network_context;
  uint64_t underlay_epoch;
  uint64_t flow_incarnation; /* admitted Product flow, zero if unavailable */
  uint64_t local_reply_token; /* Local TCP DNS frame, zero for ordinary output. */
  uint64_t transport_session; /* Exact owner-local session; never an App ID. */
  uint8_t availability;
} hev_owner_facts_t;

/* A successful bind/protect result identifies its actual binding. Network
 * classification may still be unavailable; success must not imply known. */
typedef struct {
  uint64_t underlay_epoch;
  uint32_t network_context;
  uint8_t context_known;
} hev_owner_binding_t;

typedef struct {
  uint64_t session, underlay_epoch;
  uint32_t network_context;
  uint8_t context_known;
} hev_owner_input_context_t;

typedef struct {
  const uint8_t *data;
  size_t length;
} hev_owner_span_t;

typedef enum {
  HEV_OWNER_INPUT_ACCEPTED = 0,
  HEV_OWNER_INPUT_NO_CAPACITY,
  HEV_OWNER_INPUT_UNSUPPORTED,
  HEV_OWNER_INPUT_NOT_RUNNING,
  HEV_OWNER_INPUT_WRONG_GENERATION,
  HEV_OWNER_INPUT_FAILED,
} hev_owner_input_result_t;

typedef enum {
  HEV_OWNER_OUTPUT_ACCEPTED = 0,
  HEV_OWNER_OUTPUT_NO_MEMORY,
  HEV_OWNER_OUTPUT_REJECTED,
} hev_owner_output_result_t;

/* Execution failures, never policy decisions or delivery acknowledgements.
 * Counters are owner-local and retained for this generation, including after
 * recovery. A packet-resource failure does not close its transport session. */
typedef enum {
  HEV_OWNER_FAULT_NONE,
  HEV_OWNER_FAULT_SESSION_CAPACITY,
  HEV_OWNER_FAULT_PCB_CAPACITY,
  HEV_OWNER_FAULT_SOCKET_CAPACITY,
  HEV_OWNER_FAULT_PACKET_CREDIT,
  HEV_OWNER_FAULT_PBUF_CAPACITY,
  HEV_OWNER_FAULT_ALLOCATION,
  HEV_OWNER_FAULT_SOCKET_CREATE,
  HEV_OWNER_FAULT_BROKER_SUBMIT,
  HEV_OWNER_FAULT_BROKER_TIMEOUT,
  HEV_OWNER_FAULT_PROTECT,
  HEV_OWNER_FAULT_BIND,
  HEV_OWNER_FAULT_AUTHORIZATION,
  HEV_OWNER_FAULT_CONNECT_REFUSED,
  HEV_OWNER_FAULT_NETWORK_UNREACHABLE,
  HEV_OWNER_FAULT_CONNECT,
  HEV_OWNER_FAULT_SOCKET_IO,
  HEV_OWNER_FAULT_OUTPUT_CAPACITY,
  HEV_OWNER_FAULT_OUTPUT_REJECTED,
  HEV_OWNER_FAULT_COUNT,
} hev_owner_fault_t;

typedef struct {
  uint32_t handle;
  uint8_t *base;
  uint16_t headroom;
  uint16_t max_payload;
} hev_owner_return_buf_t;

/* Output borrows all spans only until the callback returns. Acceptance means
 * the receiver owns an independent copy, never that delivery has completed. */
typedef hev_owner_output_result_t (*hev_owner_output_fn) (
  void *opaque, const hev_owner_span_t *spans, unsigned count, size_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t output_serial);

/* Owner-thread zero-copy return buffer lifecycle. output_zerocopy always
 * takes ownership of handle (releasing or freeing it on any rejection). */
typedef unsigned (*hev_owner_acquire_return_bufs_fn) (
  void *opaque, unsigned want, hev_owner_return_buf_t *out);
typedef void (*hev_owner_release_return_bufs_fn) (
  void *opaque, const uint32_t *handles, unsigned count);
typedef hev_owner_output_result_t (*hev_owner_output_zerocopy_fn) (
  void *opaque, uint32_t handle, uint16_t data_offset, uint16_t total,
  const hev_owner_facts_t *facts, uint64_t generation, uint64_t output_serial);

/* Owner-thread zero-copy ingress/return buffer refcount lifecycle. */
typedef int (*hev_owner_retain_input_buf_fn) (void *opaque, uint32_t handle);
typedef void (*hev_owner_release_input_bufs_fn) (
  void *opaque, const uint32_t *handles, unsigned count);
typedef int (*hev_owner_return_buf_busy_fn) (void *opaque, uint32_t handle);

/* Nonblocking request only. A zero result means a descriptor duplicate was
 * submitted; the original fd stays in its HEV session until owner teardown.
 * Completion is delivered separately on the same owner via broker_complete. */
typedef int (*hev_owner_broker_fn) (void *opaque, uint64_t generation,
                                   uint64_t session, int fd);
typedef int (*hev_owner_broker_batch_fn) (void *opaque, uint64_t generation,
                                          const uint64_t *sessions,
                                          const int *fds, unsigned count);
typedef void (*hev_owner_direct_bound_fn) (void *opaque, uint64_t generation,
                                           uint64_t session, uint64_t epoch,
                                           uint32_t context, int context_known);

typedef struct {
  const char *event;
  uint64_t serial;
  uint64_t session;
  uintptr_t object;
  size_t bytes;
  int result;
  unsigned kind;
} hev_owner_event_t;
typedef void (*hev_owner_trace_fn) (void *opaque, const hev_owner_event_t *event);

/* Hint only: never reserves a credit or gates protocol/control output. */
typedef uint32_t (*hev_owner_return_available_fn)(uint32_t owner, uint64_t generation);

#define HEV_OWNER_TCP_POOL_MAX 32U

typedef struct {
  uint64_t generation;
  uint32_t owner_index;
  uint32_t max_sessions;
  /* Zero selects max_sessions+2 PCBs (including two listeners), and
   * max_sessions sockets. Fixed before admission, not live resize knobs. */
  uint32_t max_pcbs, max_sockets;
  /* Each TCP admission reserves one retirement ticket until PCB death.
   * max_pcbs covers active PCBs + listeners; total PCBs <= max_pcbs +
   * max_closing_pcbs. At most one extra FIN-only RAM pbuf per ticket.
   * Zero selects the default, storage is allocated only on demand. */
  uint32_t max_closing_pcbs;
  uint32_t tcp_tiered_ring, direct_connect;
  uint32_t udp_segment, reactor_hint;
  /* Lazy per-owner shared pre-protected TCP socket pool cap across AF_INET/AF_INET6 (0 disables, <=16). */
  uint32_t tcp_socket_pool_size;
  /* Optional upstream Direct TCP SO_RCVBUF cap in bytes (0 leaves kernel autotuning; >=16384 applies). */
  uint32_t tcp_rcvbuf_bytes;
  /* Hard per-owner caps on borrowed zero-copy ingress/return buffers (0 disables). */
  uint32_t rx_zc_borrow_cap;
  uint32_t tx_zc_borrow_cap;
  uint32_t tcp_zc_enabled;
  /* Nonzero skips software UDP RX checksum verify for trusted local TUN input
   * (zero preserves strict RFC 768 checksum validation for unit tests). */
  uint32_t trusted_rx_checksum;
  /* Optional owner-lifetime publication slot; readers use atomic loads. */
  uint32_t *pressure_active;
  hev_owner_return_available_fn return_available;
  uint32_t max_input_packets;
  uint32_t max_pbufs;
  uint32_t max_packet_bytes;
  uint32_t task_stack_bytes;
  uint32_t broker_timeout_ms;
  uint32_t udp_idle_timeout_ms;
  hev_owner_output_fn output;
  hev_owner_acquire_return_bufs_fn acquire_return_bufs;
  hev_owner_release_return_bufs_fn release_return_bufs;
  hev_owner_output_zerocopy_fn output_zerocopy;
  hev_owner_retain_input_buf_fn retain_return_buf;
  hev_owner_return_buf_busy_fn return_buf_busy;
  hev_owner_retain_input_buf_fn retain_input_buf;
  hev_owner_release_input_bufs_fn release_input_bufs;
  hev_owner_broker_fn broker;
  hev_owner_broker_batch_fn broker_batch;
  hev_owner_direct_bound_fn direct_bound;
  /* Synchronous complete datagram borrow; callback must not reenter owner. */
  void (*local_udp)(void *, uint64_t generation, uint64_t session, const uint8_t *, size_t);
  void (*local_tcp_done)(void *, uint64_t generation, uint64_t session, uint64_t token, int success);
  void (*local_close)(void *, uint64_t generation, uint64_t session);
  hev_owner_trace_fn trace;
  void *opaque;
  /* Sample at session creation, after the platform has attached. */
  int (*tcp_push_per_round)(void);
} hev_owner_config_t;

typedef struct {
  uint64_t input_calls, input_accepted, input_rejected;
  uint64_t input_copy_calls, input_copy_bytes;
  uint64_t output_calls, output_accepted, output_rejected;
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
  /* Observations at Direct receive-round entry, not time-weighted occupancy. */
  uint64_t tcp_idle_rounds, tcp_ring_full, tcp_sndbuf_full;
  uint64_t tcp_window_full, tcp_cwnd_full, tcp_pending_rounds;
  uint64_t tcp_ring_peak, tcp_pending_peak, tcp_flight_peak;
  uint32_t tcp_mss_min, tcp_mss_max, tcp_buffer_bytes;
  uint64_t tcp_interest_changes, tcp_read_pauses, tcp_read_resumes;
  /* TCP wait diagnostics. Reasons: runnable, upstream, inner_ack,
   * memory, upload, eof, other. Origins: continue, io, ack, recv, poll,
   * timer, other, start. Times sum session wall intervals, never CPU time. */
  uint64_t tcp_yields[7], tcp_wait_ns[7], tcp_ready_ns[7];
  uint64_t tcp_resume_rounds[8], tcp_resume_idle[8];
  uint64_t scheduler_io_polls, scheduler_io_events;
  uint64_t task_quanta, steps, wrong_owner, stale_generation;
  uint32_t sessions, input_packets, input_peak, pbufs, pbuf_peak;
  uint32_t local_udp_sessions, local_udp_peak;
  uint32_t local_tcp_sessions, local_tcp_peak, local_tcp_pending, local_tcp_outputs;
  uint32_t local_tcp_pending_peak, local_tcp_output_peak;
  uint64_t local_tcp_bytes, local_tcp_peak_bytes, local_tcp_frames, local_tcp_delivered, local_tcp_failed;
  uint32_t pcbs, pcb_peak, sockets, socket_peak, input_pbufs;
  uint64_t pcb_allocations, pcb_frees;
  uint64_t faults[HEV_OWNER_FAULT_COUNT];
  uint64_t fault_count, first_fault_ms, last_fault_ms, last_fault_session;
  unsigned last_fault;
  int last_fault_error;
  uint64_t pool_allocations, pool_frees, ram_allocations, ram_frees;
  uint64_t ref_allocations, ref_frees;
  uint32_t pool_live, ram_live, ref_live;
  uint64_t lwip_heap_allocations, lwip_heap_frees;
  size_t lwip_heap_live, lwip_heap_bytes, lwip_heap_peak_bytes;
  uint8_t running, stopped;
  /* Slab datagrams count in input_packets, never in the lwIP pbuf totals. */
  uint64_t udp_fast_enqueued, udp_fast_discarded;
  uint64_t udp_bad_length, udp_bad_checksum;
  uint32_t udp_fast_pending, udp_fast_ready;
  uint64_t tcp_credit_waits;
  uint64_t tcp_credit_wakes;
  uint64_t tcp_credit_wake_timeouts;
  uint64_t tcp_wait_sndbuf_zero_ns;
  uint64_t tcp_wait_ring_full_ns;
  uint64_t udp_fast_sparse_drains;
  uint64_t udp_fast_bulk_drains;
  uint32_t tcp_credit_waiters_live;
  uint32_t tcp_credit_waiters_peak;
  /* 0..7 partition active slots; 8 counts independent retired PCBs.
   * Highwater is a coherent sample at peak/threshold crossing or refusal. */
  uint32_t session_stage_live[9]; /* 0:pre_hs 1:broker 2:connecting 3:estab 4:inner_fin 5:outer_eof 6:ring_ack 7:retiring 8:detached */
  uint32_t session_stage_highwater[9];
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
} hev_owner_stats_t;
typedef hev_owner_stats_t hev_owner_snapshot_t;

typedef struct {
  uint32_t quanta; /* Includes a bounded UDP drain turn, capped by the caller's budget. */
  uint32_t runnable;
  int timeout_ms; /* -1 means no HEV timer; not a FlowRuntime CT deadline. */
  uint8_t stopped;
} hev_owner_step_result_t;

/* Allocate/configure before admission. The first operational call binds the
 * thread; callers must serialize this initial handoff. All later calls,
 * including snapshots/close, execute on that thread. No callback may reenter
 * owner operations. Broker callbacks only submit; completion is a later call.
 * Mutable task/PCB state belongs to this owner, never a shared scheduler.
 * Known UID mismatch closes the old transport and rejects the trigger packet;
 * the tuple remains unavailable until task cleanup, then a later packet creates
 * a new session requiring a fresh broker result. Unknown is not a mismatch. */
hev_owner_t *hev_owner_create (const hev_owner_config_t *config);
/* Owner thread only. A recovery hint wakes FIFO tasks, never reserves output. */
uint32_t hev_owner_notify_return_credit (hev_owner_t *owner, uint64_t generation, uint32_t available);
/* Optional frame-scoped owner context binding: amortizes TLS context bind and
 * publish_input_pressure across a contiguous batch of hev_owner_input_* calls
 * on the same owner thread. Must be balanced with hev_owner_input_scope_end. */
typedef struct {
  void *scheduler;
  void *lwip;
  int active;
} hev_owner_input_scope_t;
int hev_owner_input_scope_begin (hev_owner_t *owner, hev_owner_input_scope_t *scope);
void hev_owner_input_scope_end (hev_owner_t *owner, hev_owner_input_scope_t *scope);
/* Reclaim idle ring_pool, lwIP slab cache, and coroutine stack_pool pages when
 * the owner has zero live sessions, pending UDP batches, or borrowed buffers. */
void hev_owner_reclaim_idle (hev_owner_t *owner);

hev_owner_input_result_t hev_owner_input_copy (
  hev_owner_t *owner, const uint8_t *l3, size_t length,
  const hev_owner_facts_t *facts, uint64_t generation);
/* Synchronous result of this exact admitted UDP input, before any broker wait. */
hev_owner_input_result_t hev_owner_input_copy_context (
  hev_owner_t *owner, const uint8_t *l3, size_t length,
  const hev_owner_facts_t *facts, uint64_t generation, hev_owner_input_context_t *context);
/* Same as hev_owner_input_copy_context, plus an optional immutable adapter
 * buffer handle eligible for bounded zero-copy retention on the owner thread. */
hev_owner_input_result_t hev_owner_input_zerocopy_context (
  hev_owner_t *owner, const uint8_t *l3, size_t length,
  uint32_t handle, int has_handle,
  const hev_owner_facts_t *facts, uint64_t generation, hev_owner_input_context_t *context);
uint64_t hev_owner_local_udp_reservation(const hev_owner_t *);
int hev_owner_local_udp_reply(hev_owner_t *, uint64_t generation, uint64_t session,
  const uint8_t *, size_t);
int hev_owner_local_udp_reply_context(hev_owner_t *, uint64_t generation, uint64_t session,
  const uint8_t *, size_t, const hev_owner_binding_t *);
/* Owner-local byte-stream endpoint. Complete frames are copied out only after
 * input/step has returned, so callbacks never reenter HEV. Every frame gets an
 * independent generation/session/token; DNS IDs carry no transport authority. */
#define HEV_OWNER_LOCAL_TCP_CLIENTS 8U
#define HEV_OWNER_LOCAL_TCP_PENDING 128U
#define HEV_OWNER_LOCAL_TCP_BYTES (2U * 1024U * 1024U)
#define HEV_OWNER_LOCAL_TCP_INLINE_BYTES 512U
int hev_owner_local_tcp_next(hev_owner_t *, uint64_t generation, uint64_t *session,
  uint64_t *token, uint8_t *message, size_t capacity, size_t *length);
/* 0=queued, -1=stale/closed/invalid, -2=output resource shortage; -2 keeps
 * the exact pending token for a small fallback. Inline storage is budgeted. */
int hev_owner_local_tcp_reply(hev_owner_t *, uint64_t generation, uint64_t session,
  uint64_t token, const uint8_t *, size_t, const hev_owner_binding_t *);
int hev_owner_local_tcp_abandon(hev_owner_t *, uint64_t generation, uint64_t session, uint64_t token);
uint64_t hev_owner_local_tcp_reservation(const hev_owner_t *);
hev_owner_step_result_t hev_owner_step (hev_owner_t *owner,
                                       uint32_t quanta, uint32_t max_us);
int hev_owner_broker_complete (hev_owner_t *owner, uint64_t generation,
                               uint64_t session, int success,
                               const hev_owner_binding_t *binding);
/* Same completion with the private broker's operation error preserved:
 * 2=protect, 3=bind, 4=authorization, 5=no underlay. Zero requires a nonzero
 * binding epoch. Epoch invalidations share the ordered broker control channel. */
int hev_owner_broker_result (hev_owner_t *owner, uint64_t generation,
                             uint64_t session, unsigned error,
                             const hev_owner_binding_t *binding);
/* Only the owner mutates sessions. Closes the matching bound epoch before
 * further input/I/O; task cleanup frees PCB/socket/queues. The same tuple can
 * subsequently create a new session. Does not mutate VPP FlowEntry state. */
int hev_owner_invalidate_underlay (hev_owner_t *owner, uint64_t generation,
                                   uint64_t epoch);
int hev_owner_set_direct_underlay (hev_owner_t *owner, uint64_t generation,
                                   uint32_t mode, uint64_t epoch,
                                   uint64_t net_handle, uint32_t context,
                                   uint8_t context_known);
void hev_owner_quiesce (hev_owner_t *owner);
/* Close storage only after stopped and all accepted callback work has drained. */
int hev_owner_destroy (hev_owner_t *owner);
hev_owner_snapshot_t hev_owner_snapshot (const hev_owner_t *owner);
/* Narrow hot-turn counters (no wall-clock read or full struct copy). */
typedef struct {
  uint64_t udp_fast_sparse_drains, udp_fast_bulk_drains, udp_send_calls;
  uint64_t tcp_rx_rounds, tcp_commits, tcp_output_calls;
  uint32_t input_packets, input_occupancy, pressure_drain;
  uint32_t tcp_credit_waiters_live, local_tcp_active, sessions_live;
} hev_owner_turn_summary_t;
hev_owner_turn_summary_t hev_owner_turn_summary (const hev_owner_t *owner);
/* Full snapshot when the owning worker is stopped at a VPP worker barrier. */
hev_owner_snapshot_t hev_owner_snapshot_barrier (const hev_owner_t *owner);
/* Separate from the stable by-value snapshot. Counts successful spans > MSS
 * and rounds that retried a rejected span at single-MSS granularity. */
typedef struct {
  uint64_t multi_mss_commits, multi_mss_fallback;
} hev_owner_tcp_writes_t;
hev_owner_tcp_writes_t hev_owner_tcp_writes (const hev_owner_t *owner);
int hev_owner_poll_fd (const hev_owner_t *owner);
void hev_owner_mark_reactor_ready (hev_owner_t *owner);
const char *hev_owner_upstream_revision (void);

#endif
