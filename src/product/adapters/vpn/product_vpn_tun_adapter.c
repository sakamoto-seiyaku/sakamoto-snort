/* SPDX-License-Identifier: AGPL-3.0-only */
/* Dedicated raw/VNET lane, or one Linux TUN queue per FlowOwner. On a
 * raw single-lane attachment, graph-approved returns can also write on
 * their generating Flow Stack worker during the attached generation. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "product_vpn_tun_adapter.h"
#include "product_dns_bridge.h"
#include "product_linux_tun_vnet.h"
#include "product_packet_graph.h"
#include "product_packet_batch.h"
#include "product_network_snapshot.h"
#include "product_vpn_flow_stack_driver.h"
#include "product_vpn_uid_resolver.h"
#include "product_vpn_return_credit.h"
#include "product_vpn_return_stamp.h"
#include "product_vpn_tun_write.h"
#include "product_reject_packet.h"
#include "product_runtime_topology.h"
#include <vlib/file.h>
#include <vlib/threads.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* Linux 6.6 UAPI; older host headers may not yet name the paired USO bits. */
#ifndef TUN_F_USO4
#define TUN_F_USO4 0x20
#define TUN_F_USO6 0x40
#endif

#define TUN_PENDING PRODUCT_VPN_TUN_CAPTURE_CAPACITY
#define TUN_TCP_MSS (SAKAMOTO_PRODUCT_VPN_TUN_MTU == 1500 ? 1360 : SAKAMOTO_PRODUCT_VPN_TUN_MTU - 60)
#define TUN_CAPTURE_BUDGET PRODUCT_HANDOFF_COMPLETION_WINDOW
#define TUN_CAPTURE_BATCH_CAPACITY PRODUCT_HANDOFF_COMPLETION_WINDOW
#define TUN_CAPTURE_ALLOC_BATCH 16U
#define TUN_BUFFER_RETRY_SECONDS 0.05
#define TUN_PRIMARY_RETRY_SECONDS 0.00025
#define TUN_WAIT_CAPTURE (UINT64_C(1) << 63)

_Static_assert(TUN_CAPTURE_BATCH_CAPACITY <= VLIB_FRAME_SIZE,
               "capture submission fits one native graph frame");

static u64 trace_monotonic_ns(void)
{
  struct timespec value;
  if (clock_gettime(CLOCK_MONOTONIC, &value)) return 0;
  return (u64)value.tv_sec * 1000000000 + value.tv_nsec;
}

static inline u64 tun_capture_ticks(void)
{
  return clib_cpu_time_now();
}
#define TUN_CONTROL_SLOTS 4
#define TUN_CONTROL_MAGIC 0x53323133U
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
#define TUN_CONTROL_ATTACH 1U
#endif
#define TUN_CONTROL_STOP 2U
#define TUN_CONTROL_BROKER 3U
#define TUN_CONTROL_ATTACH_UNKNOWN 4U
#define TUN_CONTROL_UID_BROKER 5U
#define TUN_CONTROL_ATTACH_LINUX_VNET 6U
#define TUN_CONTROL_REATTACH_UNKNOWN 7U

typedef struct { u32 file; int fd; } tun_control_t;
/* Producer-private counters and token sequence. Each credited in-flight
 * return holds only its FlowEntry incarnation in the bounded stamp slots;
 * the completion endpoint releases that token after native buffer free. */
typedef struct {
  product_vpn_return_credit_t credit;
  product_vpn_return_stamp_t stamps;
  u64 revision[PRODUCT_VPN_RETURN_STAMP_SLOTS];
  u64 next_token, packets, submitted, output_calls, copy_calls, copy_bytes;
  u64 zerocopy_returns, zerocopy_return_bytes;
  u64 native_batches, native_packets;
  u64 no_credit, no_stamp, no_buffer, submitted_bytes, large_packets, packet_max;
  u64 sequence_exhausted;
  u64 spillover_entries;
  u64 return_alloc_calls, return_alloc_buffers;
  u32 next_stamp_slot;
  u8 spillover_active;
  u32 cached_count, cached_buffers[16];
  u32 buffers[PRODUCT_VPN_RETURN_CAPACITY];
  u64 fault_allocate_at, fault_reject_at, fault_stale_at;
} __attribute__((aligned(CLIB_CACHE_LINE_BYTES))) tun_return_owner_t;
_Static_assert(PRODUCT_VPN_RETURN_STAMP_SLOTS == PRODUCT_VPN_RETURN_CAPACITY,
               "return stamps share the return-credit bound");
static tun_return_owner_t returns[PRODUCT_VPN_RETURN_WORKERS];
static u32 active_owner_count(void) { return product_packet_graph_worker_count(); }
/* Preserve the two-owner token layout for established generations. A layout
 * with more owners uses six owner bits, leaving a 50-bit per-owner sequence.
 * The stamp ledger still compares the entire token and generation. */
static u64 return_sequence_limit(void)
{ return active_owner_count() <= 2 ? (1ULL << 55) - 1 : (1ULL << 50) - 1; }
static u32 return_token_owner(u64 token)
{
  return active_owner_count() <= 2 ? (u32)((token >> 62) & 1U)
                                   : (u32)((token >> 57) & 63U);
}
static u64 return_token_make(u32 owner, u64 sequence, u32 slot)
{
  return (1ULL << 63) | ((u64)owner << (active_owner_count() <= 2 ? 62 : 57))
         | (sequence << 7) | slot;
}
/* Written only with workers at the control barrier; workers only read. */
static f64 return_hold_until[PRODUCT_VPN_RETURN_WORKERS];
typedef enum {
  TUN_READ_ACTIVE, TUN_PAUSE_PENDING_FULL,
  TUN_PAUSE_NATIVE_BUFFER, TUN_PAUSE_PRIMARY_PRESSURE, TUN_PAUSE_STOP
} tun_pause_t;
typedef enum {
  TUN_RESUME_ORIGINAL, TUN_RESUME_RETURN, TUN_RESUME_BUFFER_RETRY, TUN_RESUME_CREDIT
} tun_resume_t;
typedef struct {
  u64 completed, policy_drops, runtime_drops, errors, rejected, local, remote;
  u64 local_captures, remote_handoffs, local_returns;
  u64 tun_write_attempts, tun_writes, tun_write_failed;
  u64 tun_write_short, tun_write_eagain, tun_write_error;
  u64 tun_write_bytes, tun_write_large, tun_write_max;
  u64 reject_replies_sent;
  u32 active_writers;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  u64 fault_write_at, fault_write_short_at, fault_write_eagain_at;
#endif
} __attribute__((aligned(CLIB_CACHE_LINE_BYTES))) tun_result_t;

/* Indexed by executing worker, including the dedicated origin. Snapshots
 * and shutdown read these only with all workers at the barrier. */
static tun_result_t results[PRODUCT_VPP_MAX_FLOW_OWNERS];

typedef struct {
  u64 captured, submitted;
  u64 transport_unavailable, errors, transport_unsupported;
  u64 capture_batch_calls, capture_batch_packets, capture_batch_max;
  u64 capture_callbacks, capture_budget_exits, capture_callback_ticks, capture_callback_max_ticks;
  u64 capture_alloc_attempts, capture_alloc_failures, capture_read_pauses, capture_read_resumes;
  u64 capture_alloc_calls, capture_alloc_buffers, capture_alloc_unused;
  u64 pause_pending_full, pause_next_slot_busy, pause_native_buffer, pause_primary_pressure;
  u64 resume_original_freed, resume_return_freed, resume_buffer_retry, resume_credit_available;
  u64 resume_without_progress;
  u64 stack_accepted_originals, stack_rejected_originals;
  u64 fault_capture_alloc_at;
  u64 pregraph_returns;
  u64 rx_envelopes, rx_gso_tcp, rx_gso_udp, rx_segments_out, rx_csum_normalized;
  u64 rx_malformed, tx_gso_calls, tx_gso_segments, tx_gso_bytes, tx_single_writes;
  clib_file_t *tun_clib_file;
  u32 tun_file, last_read_count;
  u32 last_submit_loop, submitted_this_loop;
  u64 last_rejected, pressure_published;
  uint64_t rejected_by_owner[PRODUCT_VPN_RETURN_WORKERS];
  u64 pressure_owners, stack_pressure_owners;
  u32 admission_pressure, pressure_shift;
  u8 partial_wait, primary_probe;
  int tun_fd;
  u8 origin_worker, resume_pending;
  tun_pause_t read_paused;
  u32 read_paused_atomic __attribute__((aligned(CLIB_CACHE_LINE_BYTES)));
  u32 local_release_wake;
  u8 start_quantum __attribute__((aligned(CLIB_CACHE_LINE_BYTES)));
  /* Unsubmitted indices: origin worker only, or shutdown at the barrier. */
  u32 cached_count, cached_buffers[32];
  u64 primary_waiting;
  product_vpn_pending_slots_t capture;
  product_vpn_admit_hold_t hold;
  product_vnet_rx_t rx;
  u8 wire[PRODUCT_VNET_STORAGE];
} __attribute__((aligned(CLIB_CACHE_LINE_BYTES))) tun_lane_t;

typedef enum { RAW_IP, LINUX_VNET_HDR } tun_framing_t;
static struct {
  vlib_main_t *vm;
  u64 generation;
  f64 original_hold_until;
  u32 listener_file, snapshot_interface, capture_batch_limit;
  int listener_fd;
  u8 enabled, draining, stop_started, graph_quiesced;
  u8 mq, queues;
  tun_framing_t framing;
  u32 vnet_offload_caps;
  u8 owner_local_return, owner_local_spillover, local_ingress_complete, admit_hold, adaptive_alloc, capture_buf_cache, return_buf_cache;
  u32 admit_hold_limit;
  u64 owner_local_return_mask;
  tun_lane_t lanes[PRODUCT_LINUX_TUN_MAX_QUEUES];
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  u32 test_uid;
  u8 test_uid_known;
#endif
  char path[sizeof (((struct sockaddr_un *)0)->sun_path)];
  tun_control_t controls[TUN_CONTROL_SLOTS];
} tun = { .listener_fd = -1, .listener_file = ~0U, .queues = 1,
          .lanes = {{.tun_fd = -1, .tun_file = ~0U}} };

#define TUN_LOCAL_RELEASE_RING 512U
_Static_assert(TUN_LOCAL_RELEASE_RING > PRODUCT_VPN_TUN_CAPTURE_CAPACITY &&
               (TUN_LOCAL_RELEASE_RING & (TUN_LOCAL_RELEASE_RING - 1U)) == 0U,
               "local ingress release ring must be a power of two > capture capacity");
enum {
  TUN_LOCAL_REL_ADMITTED = 1U << 0,
  TUN_LOCAL_REL_REJECTED = 1U << 1,
  TUN_LOCAL_REL_NO_CAPACITY = 1U << 2,
  TUN_LOCAL_REL_UNSUPPORTED = 1U << 3,
  TUN_LOCAL_REL_UNAVAILABLE = 1U << 4,
};
typedef struct {
  u64 token;
  u32 buffer;
  u32 flags;
} tun_local_release_entry_t;
typedef struct {
  u32 head __attribute__((aligned(CLIB_CACHE_LINE_BYTES)));
  u32 tail __attribute__((aligned(CLIB_CACHE_LINE_BYTES)));
  tun_local_release_entry_t ring[TUN_LOCAL_RELEASE_RING];
} tun_local_release_q_t;
static tun_local_release_q_t local_releases[PRODUCT_VPN_RETURN_WORKERS];

static u32 tun_pending_count(void)
{
  u32 count = 0;
  for (u32 i = 0; i < tun.queues; ++i) count += tun.lanes[i].capture.count;
  return count;
}

extern vlib_node_registration_t product_vpn_tun_tail_node;
extern vlib_node_registration_t product_vpn_tun_buffer_retry_node;
extern vlib_node_registration_t product_vpn_tun_credit_node;
extern vlib_node_registration_t product_vpn_tun_primary_retry_node;

static tun_lane_t *tun_origin(vlib_main_t *vm)
{
  return &tun.lanes[tun.mq ? vlib_get_worker_index(vm->thread_index) : 0];
}

static u32 tun_drain_local_releases(tun_lane_t *lane)
{
  if (tun.mq || lane != &tun.lanes[0]) return 0;
  u32 owners_n = active_owner_count();
  if (owners_n > PRODUCT_VPN_RETURN_WORKERS) owners_n = PRODUCT_VPN_RETURN_WORKERS;
  u32 drained = 0;
  for (u32 owner = 0; owner < owners_n; ++owner) {
    tun_local_release_q_t *q = &local_releases[owner];
    u32 head = q->head;
    u32 tail = __atomic_load_n(&q->tail,
      lane->read_paused ? __ATOMIC_SEQ_CST : __ATOMIC_ACQUIRE);
    if (head == tail) continue;
    while (head != tail) {
      tun_local_release_entry_t e = q->ring[head & (TUN_LOCAL_RELEASE_RING - 1U)];
      ++head;
      ++drained;
      if (!product_vpn_pending_release(&lane->capture, tun.generation, e.token, e.buffer))
        abort();
      if (e.flags & TUN_LOCAL_REL_ADMITTED) {
        ++lane->stack_accepted_originals;
      } else if (e.flags & TUN_LOCAL_REL_REJECTED) {
        ++lane->stack_rejected_originals;
        if ((e.flags & TUN_LOCAL_REL_NO_CAPACITY) && owner < 64U)
          lane->stack_pressure_owners |= UINT64_C(1) << owner;
      } else if (e.flags & TUN_LOCAL_REL_UNSUPPORTED) {
        ++lane->transport_unsupported;
      } else if (e.flags & TUN_LOCAL_REL_UNAVAILABLE) {
        ++lane->transport_unavailable;
      }
    }
    __atomic_store_n(&q->head, head, __ATOMIC_RELEASE);
  }
  return drained;
}

static u32 tun_primary_hint(tun_lane_t *lane, u32 minimum)
{
  u32 available;
  if (active_owner_count() == 1) {
    available = product_packet_graph_primary_credit_available(0, tun.generation);
  } else {
    product_primary_pressure_t pressure;
    product_packet_graph_primary_pressure(tun.generation, &pressure);
    /* Repeated rejection on the same shard backs off 64 -> 32 -> 16 -> 8.
     * Count real publications, not fd wakes or the armed recheck. */
    if (pressure.rejected != lane->last_rejected || lane->stack_pressure_owners) {
      u64 rejected = lane->stack_pressure_owners;
      lane->stack_pressure_owners = 0;
      if (pressure.rejected != lane->last_rejected)
        rejected |= product_packet_graph_primary_reject_mask(tun.generation,
                                                              lane->rejected_by_owner);
      if (!(rejected & lane->pressure_owners)) lane->pressure_shift = 1;
      else if (lane->pressure_shift < 3) ++lane->pressure_shift;
      lane->pressure_owners = rejected;
      lane->last_rejected = pressure.rejected;
      lane->pressure_published = pressure.published;
    } else if (pressure.published - lane->pressure_published >= TUN_CAPTURE_BUDGET) {
      lane->pressure_owners = 0;
      lane->pressure_shift = 0;
    }
    /* Never freeze healthy sibling owners behind a 250 us global TUN pause
     * while total remaining credit across owners is non-zero (e.g. 64-flow TCP
     * ACK bursts). Keep 64 -> 32 -> 16 -> 8 window pacing and throttle to a
     * non-zero congested shard budget, pausing TUN only when all owners hit 0. */
    u64 active_congested = pressure.congested_owner_mask & lane->pressure_owners;
    lane->admission_pressure = lane->pressure_shift || active_congested;
    lane->partial_wait = 0;
    available = pressure.remaining;
    if (active_congested && pressure.min_owner_remaining > 0
        && pressure.min_owner_remaining < available)
      available = pressure.min_owner_remaining;
    u32 window = TUN_CAPTURE_BUDGET >> lane->pressure_shift;
    /* A skewed burst may all hash to the weakest owner. Limit the first
     * burst to its credit plus one FIFO, then leave room for retries.
     * When any owner approaches its hold limit, tighten capture softly
     * (without globally pausing healthy siblings or spinning credit wakes). */
    if (tun.admit_hold) {
      u32 limit = tun.admit_hold_limit ? tun.admit_hold_limit : PRODUCT_VPN_ADMIT_HOLD_LIMIT;
      u32 bound = pressure.min_owner_remaining + limit;
      if (lane->hold.pending) {
        u32 max_hold = 0, held_owners = 0;
        for (u64 m = lane->hold.pending; m; m &= m - 1) {
          u32 c = lane->hold.queues[__builtin_ctzll(m)].count;
          if (c > max_hold) max_hold = c;
          ++held_owners;
        }
        /* Scale softly with unheld sibling owners so one skewed shard never
         * chokes three healthy siblings down to 4 packets per TUN callback,
         * while preserving the exact 4/8 bound when <=1 free owner remains. */
        u32 owners_n = active_owner_count();
        u32 free_owners = owners_n > held_owners ? (owners_n - held_owners) : 1U;
        bound = ((max_hold >= limit) ? 4U : 8U) * free_owners;
      }
      if (window > bound) window = bound;
    }
    if (available > window) available = window;
  }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  /* An explicitly zero-sized diagnostic ledger has no recovery edge.
   * Pass one probe to the real admit rejection path (S301). */
  if (!available && product_packet_graph_primary_zero_configured(tun.generation)) return 1;
#endif
  return available >= minimum ? available : 0;
}

static void tun_credit_interrupt(tun_lane_t *lane)
{
  u32 thread = vlib_get_worker_thread_index(lane->origin_worker);
  vlib_node_set_interrupt_pending(vlib_get_main_by_index(thread), product_vpn_tun_credit_node.index);
}

void product_vpn_tun_primary_recovered(uint64_t generation, uint32_t owner, int capture)
{
  if (generation != tun.generation) return;
  u64 mask = (owner < 64 ? (UINT64_C(1) << owner) : 0) | (capture ? TUN_WAIT_CAPTURE : 0);
  /* Exchange even without a waiter: an arm racing this release must see
   * the returned credit on its acquire recheck. */
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_lane_t *lane = &tun.lanes[i];
    if (__atomic_fetch_and(&lane->primary_waiting, ~mask, __ATOMIC_SEQ_CST) & mask)
      tun_credit_interrupt(lane);
  }
}

static void tun_arm_admit(tun_lane_t *lane, u64 pending)
{
  __atomic_fetch_or(&lane->primary_waiting, pending, __ATOMIC_SEQ_CST);
  while (pending) {
    u32 owner = __builtin_ctzll(pending);
    if (product_packet_graph_primary_credit_available(owner, tun.generation))
      product_vpn_tun_primary_recovered(tun.generation, owner, 0);
    pending &= pending - 1;
  }
}

int product_vpn_tun_admit_pending(uint32_t owner)
{
  if (tun.mq || owner >= 64) return 0;
  return !!(tun.lanes[0].hold.pending & (UINT64_C(1) << owner));
}

int product_vpn_tun_admit_retain(uint32_t owner, uint32_t bi, uint64_t generation, uint64_t token)
{
  tun_lane_t *lane = &tun.lanes[0];
  if (tun.mq || !tun.admit_hold || tun.stop_started || generation != lane->capture.generation ||
      owner >= active_owner_count() || !token) return 0;
  product_vpn_pending_slot_t *slot = &lane->capture.slots[token % TUN_PENDING];
  if (slot->token != token || slot->buffer != bi) return 0;
  product_vpn_admit_fifo_t *fifo = &lane->hold.queues[owner];
  if (!product_vpn_admit_push_limit(fifo, bi, tun.admit_hold_limit)) {
    ++lane->hold.overflowed;
    return 0;
  }
  ++lane->hold.retained;
  if (fifo->count == 1) {
    u64 bit = UINT64_C(1) << owner;
    lane->hold.pending |= bit;
    tun_arm_admit(lane, bit);
  }
  return 1;
}

/* Only the origin worker can ADD. A return can replenish native storage,
 * but cannot retire an original or make a capture slot reusable. */
static clib_file_t *tun_lane_file(tun_lane_t *lane)
{
  if (lane->tun_clib_file) return lane->tun_clib_file;
  if (lane->tun_file == ~0U) return 0;
  return clib_file_get(&file_main, lane->tun_file);
}

static void tun_resume_reads(vlib_main_t *vm, tun_resume_t source)
{
  tun_lane_t *lane = tun_origin(vm);
  if (vm->thread_index != vlib_get_worker_thread_index(lane->origin_worker) ||
      !lane->read_paused || lane->tun_file == ~0U || lane->tun_fd < 0 ||
      __atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE)) return;
  if (source == TUN_RESUME_CREDIT && lane->read_paused != TUN_PAUSE_PRIMARY_PRESSURE) return;
  if ((source == TUN_RESUME_RETURN || source == TUN_RESUME_BUFFER_RETRY) &&
      lane->read_paused != TUN_PAUSE_NATIVE_BUFFER) return;
  (void)tun_drain_local_releases(lane);
  if (lane->capture.count >= TUN_PENDING) return;
  u32 watermark = active_owner_count() == 1
    ? product_vpn_tun_primary_watermark(product_packet_graph_handoff_credits()) : 1;
  /* Both sides exchange even when the old value is zero. If the owner
   * crossed first, acquire sees the batch on recheck. Otherwise it
   * consumes this arm and posts the VPP interrupt. A late IRQ is harmless. */
  __atomic_fetch_or(&lane->primary_waiting, TUN_WAIT_CAPTURE, __ATOMIC_SEQ_CST);
  if (!tun_primary_hint(lane, watermark)) {
    /* Slot or native storage recovery alone cannot bypass credit pressure. */
    lane->read_paused = TUN_PAUSE_PRIMARY_PRESSURE;
    __atomic_store_n(&lane->read_paused_atomic, (u32)TUN_PAUSE_PRIMARY_PRESSURE, __ATOMIC_RELEASE);
    /* A fully empty ledger wakes on the first credit of any shard. If
     * only some are blocked, race their recovery against one bounded
     * probe so an unrelated owner cannot be starved indefinitely. */
    if (!lane->partial_wait) lane->primary_probe = 1;
    else if (!vlib_node_is_scheduled(vm, product_vpn_tun_primary_retry_node.index))
      vlib_node_schedule(vm, product_vpn_tun_primary_retry_node.index,
                         TUN_PRIMARY_RETRY_SECONDS);
    return;
  }
  __atomic_fetch_and(&lane->primary_waiting, ~TUN_WAIT_CAPTURE, __ATOMIC_SEQ_CST);
  clib_file_t *file = tun_lane_file(lane);
  if (!file) return;
  file_main.file_update(file, UNIX_FILE_UPDATE_ADD);
  lane->read_paused = TUN_READ_ACTIVE;
  __atomic_store_n(&lane->read_paused_atomic, (u32)TUN_READ_ACTIVE, __ATOMIC_RELEASE);
  lane->resume_pending = 1;
  if (lane->rx.remaining)
    vlib_node_set_interrupt_pending(vm, product_vpn_tun_tail_node.index);
  switch (source) {
  case TUN_RESUME_ORIGINAL: ++lane->resume_original_freed; break;
  case TUN_RESUME_RETURN: ++lane->resume_return_freed; break;
  case TUN_RESUME_BUFFER_RETRY: ++lane->resume_buffer_retry; break;
  case TUN_RESUME_CREDIT: ++lane->resume_credit_available; break;
  }
  ++lane->capture_read_resumes;
  if (lane->capture_read_resumes <= 4 || !(lane->capture_read_resumes & 63))
    fprintf(stderr, "s301 event=tun_read_resume generation=%llu thread=%u captured=%llu alloc_failures=%llu\n",
      (unsigned long long)tun.generation, vm->thread_index,
      (unsigned long long)lane->captured, (unsigned long long)lane->capture_alloc_failures);
}

static void tun_pause_reads(vlib_main_t *vm, tun_lane_t *lane, tun_pause_t reason)
{
  if (lane->read_paused || lane->tun_file == ~0U) return;
  clib_file_t *file = tun_lane_file(lane);
  if (!file) return;
  file_main.file_update(file, UNIX_FILE_UPDATE_DELETE);
  lane->read_paused = reason;
  __atomic_store_n(&lane->read_paused_atomic, (u32)reason, __ATOMIC_SEQ_CST);
  switch (reason) {
  case TUN_PAUSE_PENDING_FULL: ++lane->pause_pending_full; break;
  case TUN_PAUSE_NATIVE_BUFFER: ++lane->pause_native_buffer; break;
  case TUN_PAUSE_PRIMARY_PRESSURE: ++lane->pause_primary_pressure; break;
  case TUN_PAUSE_STOP: break;
  case TUN_READ_ACTIVE: abort();
  }
  ++lane->capture_read_pauses;
  if (lane->capture_read_pauses <= 4 || !(lane->capture_read_pauses & 63))
    fprintf(stderr, "s301 event=tun_read_pause generation=%llu thread=%u captured=%llu pending=%u retry=%u\n",
      (unsigned long long)tun.generation, vm->thread_index,
      (unsigned long long)lane->captured, lane->capture.count, (unsigned)(reason == TUN_PAUSE_NATIVE_BUFFER));
  if (reason == TUN_PAUSE_PENDING_FULL && tun_drain_local_releases(lane)) {
    tun_resume_reads(vm, TUN_RESUME_ORIGINAL);
    return;
  }
  if (reason == TUN_PAUSE_PRIMARY_PRESSURE)
    tun_resume_reads(vm, TUN_RESUME_CREDIT);
  /* A completion can beat the one-shot. Don't schedule the same timer twice. */
  if (reason == TUN_PAUSE_NATIVE_BUFFER &&
      !vlib_node_is_scheduled(vm, product_vpn_tun_buffer_retry_node.index))
    vlib_node_schedule(vm, product_vpn_tun_buffer_retry_node.index,
                       TUN_BUFFER_RETRY_SECONDS);
}

static void tun_capture_cache_drain(vlib_main_t *vm, tun_lane_t *lane)
{
  if (!lane->cached_count) return;
  vlib_buffer_free(vm, lane->cached_buffers, lane->cached_count);
  lane->capture_alloc_unused += lane->cached_count;
  lane->cached_count = 0;
}

static void tun_return_cache_drain(vlib_main_t *vm, tun_return_owner_t *owner)
{
  if (!owner->cached_count) return;
  vlib_buffer_free(vm, owner->cached_buffers, owner->cached_count);
  owner->cached_count = 0;
}

static void tun_delete_read_file(tun_lane_t *lane)
{
  if (lane->tun_file == ~0U) return;
  /* clib_file_del issues EPOLL_CTL_DEL. Restore the subscription first if
   * exhaustion already removed it, so deletion remains well formed. */
  if (lane->read_paused) {
    clib_file_t *file = tun_lane_file(lane);
    if (file) file_main.file_update(file, UNIX_FILE_UPDATE_ADD);
    lane->read_paused = TUN_READ_ACTIVE;
    __atomic_store_n(&lane->read_paused_atomic, (u32)TUN_READ_ACTIVE, __ATOMIC_RELEASE);
  }
  lane->tun_clib_file = 0;
  clib_file_del_by_index(&file_main, lane->tun_file);
  lane->tun_file = ~0U;
}

VLIB_NODE_FN(product_vpn_tun_buffer_retry_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void)node; (void)frame;
  tun_resume_reads(vm, TUN_RESUME_BUFFER_RETRY);
  return 0;
}
VLIB_REGISTER_NODE(product_vpn_tun_buffer_retry_node) = {
  .name = "product-vpn-tun-buffer-retry", .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

VLIB_NODE_FN(product_vpn_tun_credit_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  tun_lane_t *lane = tun_origin(vm);
  (void)frame;
  if (vm->thread_index != vlib_get_worker_thread_index(lane->origin_worker)) return 0;
  __atomic_store_n(&lane->local_release_wake, 0, __ATOMIC_SEQ_CST);
  u32 drained = tun_drain_local_releases(lane);
  if (lane->hold.pending) {
    product_packet_graph_retry_admit(vm, node, &lane->hold, tun.stop_started);
    if (lane->hold.pending) {
      if (tun.stop_started) tun_credit_interrupt(lane);
      else tun_arm_admit(lane, lane->hold.pending);
    }
  }
  if (lane->read_paused == TUN_PAUSE_PENDING_FULL &&
      (drained || lane->capture.count < TUN_PENDING))
    tun_resume_reads(vm, TUN_RESUME_ORIGINAL);
  else if (lane->read_paused == TUN_PAUSE_NATIVE_BUFFER)
    tun_resume_reads(vm, TUN_RESUME_RETURN);
  tun_resume_reads(vm, TUN_RESUME_CREDIT);
  return 0;
}
VLIB_REGISTER_NODE(product_vpn_tun_credit_node) = {
  .name = "product-vpn-tun-credit", .type = VLIB_NODE_TYPE_INPUT,
  .vector_size = sizeof(u32), .n_next_nodes = 1,
  .next_nodes = { [PRODUCT_ADMIT_TERMINAL_EDGE] = "product-packet-terminal" },
  .state = VLIB_NODE_STATE_INTERRUPT,
};

VLIB_NODE_FN(product_vpn_tun_primary_retry_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  tun_lane_t *lane = tun_origin(vm);
  (void)node; (void)frame;
  if (vm->thread_index == vlib_get_worker_thread_index(lane->origin_worker) &&
      lane->read_paused == TUN_PAUSE_PRIMARY_PRESSURE && lane->partial_wait &&
      !__atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE)) {
    lane->primary_probe = 1;
    tun_resume_reads(vm, TUN_RESUME_CREDIT);
  }
  return 0;
}
VLIB_REGISTER_NODE(product_vpn_tun_primary_retry_node) = {
  .name = "product-vpn-tun-primary-retry", .type = VLIB_NODE_TYPE_SCHED,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

int product_vpn_tun_vnet_enabled(void) { return tun.framing == LINUX_VNET_HDR; }
u64 product_vpn_tun_attached (void) { return tun.lanes[0].tun_fd >= 0; }
u64 product_vpn_tun_captured (void) {
  u64 total = 0;
  for (u32 i = 0; i < tun.queues; ++i) total += tun.lanes[i].captured;
  return total;
}

int product_vpn_tun_product_ready (void) {
  return product_vpn_tun_product_mode () && tun.enabled && tun.lanes[0].tun_fd >= 0 &&
    !__atomic_load_n (&tun.draining, __ATOMIC_ACQUIRE) &&
    product_vpn_uid_resolver_ready () &&
    product_vpn_flow_stack_driver_ready () && product_packet_graph_enabled () &&
    product_packet_graph_accepting ();
}

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
int product_vpn_tun_return_held(vlib_main_t *vm,
  const product_packet_completion_frame_t *completion)
{
  const product_adapter_obligation_t *o = &completion->obligation;
  if (o->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
      o->queue_generation == tun.generation && !o->packet_id &&
      tun.original_hold_until > vlib_time_now(vm)) return 1;
  return o->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
    o->queue_generation == tun.generation && o->packet_id &&
    o->packet_id <= active_owner_count() &&
    (completion->flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
    return_hold_until[o->packet_id - 1] > vlib_time_now(vm);
}
#endif

static uint32_t tun_return_room(uint32_t owner, uint64_t generation, int arm)
{
  if (!generation || generation != tun.generation || !tun.enabled ||
      tun.graph_quiesced || tun.lanes[0].tun_fd < 0 || !product_packet_graph_accepting() ||
      owner >= active_owner_count() || owner >= PRODUCT_VPN_RETURN_WORKERS) return 0;
  tun_return_owner_t *producer = &returns[owner];
  u32 available = product_vpn_return_credit_available(&producer->credit, generation);
  u64 remaining = return_sequence_limit() - __atomic_load_n(&producer->next_token, __ATOMIC_RELAXED);
  if (arm && remaining && available <= PRODUCT_VPN_RETURN_LOW_WATERMARK) {
    int recovered;
    available = product_vpn_return_credit_arm(&producer->credit, generation, available, &recovered);
    if (recovered) product_vpn_flow_stack_driver_return_recovered(owner, generation);
  }
  return remaining < available ? (u32)remaining : available;
}

uint32_t product_vpn_tun_return_peek(uint32_t owner, uint64_t generation)
{
  return tun_return_room(owner, generation, 0);
}

uint32_t product_vpn_tun_return_available(uint32_t owner, uint64_t generation)
{
  return tun_return_room(owner, generation, 1);
}

/* Producer rollback can also cross an armed threshold. Never discard an
 * edge, and never enter HEV recursively from an output callback. */
static void tun_release_credit(u32 owner, u64 generation)
{
  int recovered = product_vpn_return_credit_release_edge(&returns[owner].credit, generation);
  if (recovered < 0) abort();
  if (recovered) product_vpn_flow_stack_driver_return_recovered(owner, generation);
}

unsigned product_vpn_tun_acquire_return_bufs(
  vlib_main_t *vm, unsigned want, product_vpn_tun_return_buf_t *out)
{
  if (!vm || !vm->thread_index || !want || !out ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count() ||
      tun.graph_quiesced || tun.lanes[0].tun_fd < 0)
    return 0;
  u32 default_size = vlib_buffer_get_default_data_size(vm);
  if (default_size <= 64U) return 0;
  u32 owner_index = vlib_get_worker_index(vm->thread_index);
  tun_return_owner_t *owner = &returns[owner_index];
  u32 avail = product_vpn_return_credit_available(&owner->credit, tun.generation);
  if (!avail) return 0;
  if (want > 16U) want = 16U;
  if (want > avail) want = avail;
  u32 bis[16];
  unsigned got = 0;
  while (got < want && owner->cached_count)
    bis[got++] = owner->cached_buffers[--owner->cached_count];
  if (got < want) {
    u32 need = want - got;
    u32 cap = (u32)(sizeof(owner->cached_buffers) / sizeof(owner->cached_buffers[0]));
    u32 req = need;
    if (tun.return_buf_cache) {
      u32 target = avail < cap ? avail : cap;
      if (target > got) {
        u32 refill = target - got;
        if (refill > cap) refill = cap;
        if (refill > req) req = refill;
      }
    }
    u32 tmp[16];
    if (req > 16U) req = 16U;
    u32 alloced = vlib_buffer_alloc(vm, tmp, req);
    ++owner->return_alloc_calls;
    owner->return_alloc_buffers += alloced;
    u32 take = alloced < need ? alloced : need;
    for (u32 i = 0; i < take; ++i) bis[got++] = tmp[i];
    u32 extra = alloced - take;
    if (extra) {
      u32 room = cap - owner->cached_count;
      u32 keep = extra < room ? extra : room;
      for (u32 i = 0; i < keep; ++i)
        owner->cached_buffers[owner->cached_count++] = tmp[take + i];
      if (extra > keep)
        vlib_buffer_free(vm, tmp + take + keep, extra - keep);
    }
  }
  for (unsigned i = 0; i < got; ++i) {
    vlib_buffer_t *b = vlib_get_buffer(vm, bis[i]);
    vlib_buffer_reset(b);
    out[i] = (product_vpn_tun_return_buf_t){
      .bi = bis[i],
      .base = b->data,
      .headroom = 64U,
      .max_payload = (u16)(default_size - 64U),
    };
  }
  return got;
}

void product_vpn_tun_trim_owner_buffer_cache(vlib_main_t *vm)
{
#ifdef VLIB_BUFFER_POOL_PER_THREAD_CACHE_SZ
  if (!vm || !vm->thread_index || !vm->buffer_main) return;
  u8 bpi = vlib_buffer_pool_get_default_for_numa(vm, vm->numa_node);
  vlib_buffer_pool_t *bp = vlib_get_buffer_pool(vm, bpi);
  if (!bp || !bp->buffers || !bp->threads || vm->thread_index >= vec_len(bp->threads)) return;
  vlib_buffer_pool_thread_t *bpt = vec_elt_at_index(bp->threads, vm->thread_index);
  if (PREDICT_FALSE(!bpt->n_cached)) return;
  u32 keep, hi;
  if (PREDICT_TRUE(bp->n_buffers >= 2048U && vec_len(bp->threads) <= 8U)) {
    keep = 64U;
    hi = 192U;
  } else {
    u32 n_threads = vec_len(bp->threads);
    keep = bp->n_buffers / (n_threads ? 4U * n_threads : 4U);
    if (keep > 64U) keep = 64U;
    if (keep < 16U && bp->n_buffers >= 64U * (n_threads ? n_threads : 1U)) keep = 16U;
    u32 headroom = keep < 32U ? keep : 32U;
    if (!headroom) headroom = 1U;
    hi = keep + headroom;
  }
  if (hi > VLIB_BUFFER_POOL_PER_THREAD_CACHE_SZ) hi = VLIB_BUFFER_POOL_PER_THREAD_CACHE_SZ;
  if (PREDICT_TRUE(bpt->n_cached < hi)) {
    if (PREDICT_TRUE(tun.mq || tun.lanes[0].tun_fd < 0 ||
                     __atomic_load_n(&tun.lanes[0].read_paused_atomic, __ATOMIC_RELAXED) !=
                       TUN_PAUSE_NATIVE_BUFFER))
      return;
    keep = 0U;
  }
  u32 n_flush = bpt->n_cached - keep;
  int flushed = 0;
  clib_spinlock_lock(&bp->lock);
  if (bp->n_avail + n_flush <= bp->n_buffers) {
    vlib_buffer_copy_indices(bp->buffers + bp->n_avail,
                             bpt->cached_buffers + keep, n_flush);
    bp->n_avail += n_flush;
    bpt->n_cached = keep;
    flushed = 1;
  }
  clib_spinlock_unlock(&bp->lock);
  if (flushed && !tun.mq && tun.lanes[0].tun_fd >= 0) {
    tun_lane_t *lane = &tun.lanes[0];
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__atomic_load_n(&lane->read_paused_atomic, __ATOMIC_ACQUIRE) == TUN_PAUSE_NATIVE_BUFFER &&
        !__atomic_exchange_n(&lane->local_release_wake, 1U, __ATOMIC_ACQ_REL))
      tun_credit_interrupt(lane);
  }
#else
  (void)vm;
#endif
}

void product_vpn_tun_release_return_bufs(
  vlib_main_t *vm, const u32 *bis, unsigned count)
{
  if (!vm || !bis || !count) return;
  int can_cache = vm->thread_index &&
                  vlib_get_worker_index(vm->thread_index) < active_owner_count() &&
                  tun.return_buf_cache && !tun.graph_quiesced;
  tun_return_owner_t *owner = can_cache ? &returns[vlib_get_worker_index(vm->thread_index)] : NULL;
  u32 cap = owner ? (u32)(sizeof(owner->cached_buffers) / sizeof(owner->cached_buffers[0])) : 0U;
  u32 exclusive[16];
  u32 n_exclusive = 0;
  int freed_any = 0;
  for (unsigned i = 0; i < count; ++i) {
    u32 bi = bis[i];
    vlib_buffer_t *b = vlib_get_buffer(vm, bi);
    /* Acquire-synchronize with any cross-thread ref_count decrement before
     * reusing or bulk-freeing. Shared buffers (ref_count > 1) must be freed
     * one-by-one so vlib_buffer_free_inline takes the atomic decrement path. */
    if (__atomic_load_n(&b->ref_count, __ATOMIC_ACQUIRE) == 1U) {
      if (owner && owner->cached_count < cap) {
        owner->cached_buffers[owner->cached_count++] = bi;
      } else {
        exclusive[n_exclusive++] = bi;
        if (n_exclusive == 16U) {
          vlib_buffer_free(vm, exclusive, n_exclusive);
          n_exclusive = 0;
          freed_any = 1;
        }
      }
    } else {
      vlib_buffer_free(vm, &bi, 1U);
      freed_any = 1;
    }
  }
  if (n_exclusive) {
    vlib_buffer_free(vm, exclusive, n_exclusive);
    freed_any = 1;
  }
  if (freed_any)
    product_vpn_tun_trim_owner_buffer_cache(vm);
}

static inline int tun_owner_local_allowed(u32 worker)
{
  if (tun.mq || tun.framing == LINUX_VNET_HDR || !tun.owner_local_return || worker >= 64) return 0;
  return !tun.owner_local_return_mask ||
         ((tun.owner_local_return_mask & (1ULL << worker)) != 0);
}

static inline int tun_owner_local_return_capable(u32 worker)
{
  if (tun_owner_local_allowed(worker)) return 1;
  return !tun.mq && tun.framing != LINUX_VNET_HDR &&
         tun.owner_local_spillover && worker < PRODUCT_VPN_RETURN_WORKERS;
}

static inline int tun_owner_local_return_permitted(u32 worker)
{
  if (tun_owner_local_allowed(worker)) return 1;
  return tun_owner_local_return_capable(worker) && returns[worker].spillover_active;
}

static inline void tun_update_spillover(u32 worker, tun_return_owner_t *owner)
{
  if (!tun.owner_local_spillover || tun_owner_local_allowed(worker)) return;
  u32 used = product_vpn_return_credit_used(&owner->credit);
  if (used >= 64U) {
    if (!owner->spillover_active) {
      owner->spillover_active = 1;
      ++owner->spillover_entries;
    }
  } else if (used <= 4U) {
    owner->spillover_active = 0;
  }
}

product_vpn_flow_stack_output_result_t product_vpn_tun_submit_return_zerocopy(
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch,
  u32 bi, u16 data_offset, u16 total,
  const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t epoch,
  uint64_t flow_incarnation, uint64_t transport_session)
{
  if (!vm || !vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count()) {
    if (vm) vlib_buffer_free(vm, &bi, 1);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  }
  u32 owner_index = vlib_get_worker_index(vm->thread_index);
  tun_return_owner_t *owner = &returns[owner_index];
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (++owner->output_calls == owner->fault_stale_at) {
    owner->fault_stale_at = 0;
    fprintf(stderr, "s237 event=fault_stale_output current_generation=%llu supplied_generation=%llu serial=%llu\n",
      (unsigned long long)generation, (unsigned long long)(generation - 1), (unsigned long long)serial);
    --generation;
  }
#endif
  u32 default_size = vlib_buffer_get_default_data_size(vm);
  if (tun.graph_quiesced || tun.lanes[0].tun_fd < 0 || generation != tun.generation || !platform ||
      platform->provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN ||
      platform->direction != PRODUCT_PACKET_DIRECTION_INPUT || !total ||
      (u32)data_offset + (u32)total > default_size) {
    product_vpn_tun_release_return_bufs(vm, &bi, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  }
  ++owner->packets;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (owner->packets == owner->fault_allocate_at) {
    owner->fault_allocate_at = 0;
    fprintf(stderr, "s237 event=fault_output_allocation generation=%llu serial=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial);
    product_vpn_tun_release_return_bufs(vm, &bi, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
#endif
  u64 sequence = __atomic_load_n(&owner->next_token, __ATOMIC_RELAXED);
  if (sequence == return_sequence_limit()) {
    ++owner->sequence_exhausted;
    product_vpn_tun_release_return_bufs(vm, &bi, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  if (!product_vpn_return_credit_take(&owner->credit, generation)) {
    ++owner->no_credit;
    product_vpn_tun_release_return_bufs(vm, &bi, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  tun_update_spillover(owner_index, owner);
  int stamp_index = product_vpn_return_stamp_find_free(&owner->stamps,
    owner->next_stamp_slot);
  if (stamp_index < 0) {
    ++owner->no_stamp;
    tun_release_credit(owner_index, generation);
    product_vpn_tun_release_return_bufs(vm, &bi, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  owner->next_stamp_slot = (stamp_index + 1) & (PRODUCT_VPN_RETURN_STAMP_SLOTS - 1);
  __atomic_store_n(&owner->next_token, sequence + 1, __ATOMIC_RELAXED);
  u64 token = return_token_make(owner_index, sequence + 1, (u32)stamp_index);
  vlib_buffer_t *buffer = vlib_get_buffer(vm, bi);
  vlib_buffer_reset(buffer);
#ifdef VLIB_BUFFER_NEXT_PRESENT
  buffer->flags &= ~(VLIB_BUFFER_NEXT_PRESENT | VLIB_BUFFER_TOTAL_LENGTH_VALID |
                     VLIB_BUFFER_IS_TRACED);
#endif
#ifndef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  clib_memset(buffer->opaque, 0, sizeof(buffer->opaque));
  clib_memset(buffer->opaque2, 0, sizeof(buffer->opaque2));
#endif
  buffer->current_data = (i16)data_offset;
  buffer->current_length = total;
  u8 *bytes = vlib_buffer_get_current(buffer);
  ++owner->zerocopy_returns;
  owner->zerocopy_return_bytes += total;
  product_adapter_obligation_t obligation = {.token = token,
    .queue_generation = generation, .kind = PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,
    .origin_worker = tun.mq ? owner_index : tun.lanes[0].origin_worker, .origin_lane = 0, .packet_id = owner_index + 1};
  owner->buffers[token % PRODUCT_VPN_RETURN_CAPACITY] = bi;
  owner->revision[stamp_index] = 0;
  if (!product_vpn_return_stamp_publish_context(&owner->stamps, generation, token,
      flow_incarnation, transport_session, epoch)) abort();
  product_dns_bridge_vpn_return_admit(vm, bi, &obligation, platform);
  if (serial <= product_packet_graph_trace_limit()) {
    fprintf(stderr, "s237 event=return_copy thread=%u tls=%u generation=%llu serial=%llu buffer=%u token=%llu spans=1 bytes=%u uid=%u availability=%u context=%u epoch=%llu zc=1\n",
      vm->thread_index, vlib_get_thread_index(), (unsigned long long)generation,
      (unsigned long long)serial, bi, (unsigned long long)token, total,
      platform->uid, platform->availability, platform->network_context_id, (unsigned long long)epoch);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
    flockfile(stderr);
    fprintf(stderr, "s240 event=return_wire thread=%u tls=%u owner=%u generation=%llu serial=%llu buffer=%u token=%llu bytes=%u mono_ns=%llu raw=",
      vm->thread_index, vlib_get_thread_index(), owner_index, (unsigned long long)generation,
      (unsigned long long)serial, bi, (unsigned long long)token, total,
      (unsigned long long)trace_monotonic_ns());
    for (u16 i = 0; i < total; ++i) fprintf(stderr, "%02x", bytes[i]);
    fprintf(stderr, "\n"); funlockfile(stderr);
#endif
  }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  int rejected = owner->packets == owner->fault_reject_at;
  if (rejected) {
    owner->fault_reject_at = 0;
    fprintf(stderr, "s237 event=fault_pre_accept generation=%llu serial=%llu buffer=%u token=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial, bi, (unsigned long long)token);
  }
#else
  const int rejected = 0;
#endif
  int starts_batch = batch && !batch->count;
  int accepted = 0;
  if (!rejected) {
    if (batch)
      accepted = product_packet_graph_stage_vpn_return(vm, batch, bi, platform, &obligation);
    else
      accepted = product_packet_graph_submit_external(vm, bi, platform, &obligation);
  }
  if (!accepted) {
    vlib_buffer_free(vm, &bi, 1);
    product_vpn_tun_trim_owner_buffer_cache(vm);
    if (!product_vpn_return_stamp_release(&owner->stamps, generation, token)) abort();
    tun_release_credit(owner_index, generation);
    fprintf(stderr, "s237 event=return_rejected_free generation=%llu serial=%llu buffer=%u token=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial, bi, (unsigned long long)token);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  }
  if (batch) {
    ++owner->native_packets;
    if (starts_batch) ++owner->native_batches;
  }
  ++owner->submitted;
  owner->submitted_bytes += total;
  if (total > 1500) ++owner->large_packets;
  if (total > owner->packet_max) owner->packet_max = total;
  return PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED;
}

product_vpn_flow_stack_output_result_t product_vpn_tun_submit_return(
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch,
  const product_vpn_flow_stack_span_t *spans, unsigned count,
  size_t total, const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t epoch,
  uint64_t flow_incarnation, uint64_t transport_session)
{
  if (!vm || !vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  u32 owner_index = vlib_get_worker_index(vm->thread_index);
  tun_return_owner_t *owner = &returns[owner_index];
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (++owner->output_calls == owner->fault_stale_at) {
    owner->fault_stale_at = 0;
    fprintf(stderr, "s237 event=fault_stale_output current_generation=%llu supplied_generation=%llu serial=%llu\n",
      (unsigned long long)generation, (unsigned long long)(generation - 1), (unsigned long long)serial);
    --generation;
  }
#endif
  /* Quiesce withdraws new TUN reads first. Already accepted originals may
   * still reach their owner and generate returns until the graph is drained. */
  if (tun.graph_quiesced || tun.lanes[0].tun_fd < 0 || generation != tun.generation || !platform ||
      platform->provenance != PRODUCT_PACKET_PROVENANCE_FLOW_STACK_RETURN ||
      platform->direction != PRODUCT_PACKET_DIRECTION_INPUT || !spans ||
      !count || count > 64 || !total || total > vlib_buffer_get_default_data_size(vm))
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  size_t length = 0;
  for (unsigned i = 0; i < count; ++i) {
    if (spans[i].length > total - length || (!spans[i].data && spans[i].length))
      return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
    length += spans[i].length;
  }
  if (length != total) return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  ++owner->packets;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (owner->packets == owner->fault_allocate_at) {
    owner->fault_allocate_at = 0;
    fprintf(stderr, "s237 event=fault_output_allocation generation=%llu serial=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
#endif
  /* Disjoint token ranges make traces unambiguous without a global allocator.
   * packet_id is VPN-private credit-owner identity, not an NFQUEUE packet ID.
   * Linux MQ returns originate on the generating owner for kernel steering. */
  u64 sequence = __atomic_load_n(&owner->next_token, __ATOMIC_RELAXED);
  if (sequence == return_sequence_limit()) {
    ++owner->sequence_exhausted;
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  if (!product_vpn_return_credit_take(&owner->credit, generation)) {
    ++owner->no_credit;
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  tun_update_spillover(owner_index, owner);
  int stamp_index = product_vpn_return_stamp_find_free(&owner->stamps,
    owner->next_stamp_slot);
  if (stamp_index < 0) {
    ++owner->no_stamp;
    tun_release_credit(owner_index, generation);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
  }
  owner->next_stamp_slot = (stamp_index + 1) & (PRODUCT_VPN_RETURN_STAMP_SLOTS - 1);
  /* The generating owner is the sole writer; origin may sample pressure. */
  __atomic_store_n(&owner->next_token, sequence + 1, __ATOMIC_RELAXED);
  u64 token = return_token_make(owner_index, sequence + 1, (u32)stamp_index);
  u32 bi;
  if (owner->cached_count) {
    bi = owner->cached_buffers[--owner->cached_count];
  } else if (tun.return_buf_cache) {
    u32 want = (u32)(sizeof(owner->cached_buffers) / sizeof(owner->cached_buffers[0]));
    u32 rem = product_vpn_return_credit_available(&owner->credit, generation) + 1U;
    if (rem < want) want = rem;
    u32 got = vlib_buffer_alloc(vm, owner->cached_buffers, want);
    ++owner->return_alloc_calls;
    owner->return_alloc_buffers += got;
    if (!got) {
      ++owner->no_buffer;
      tun_release_credit(owner_index, generation);
      return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
    }
    owner->cached_count = got - 1U;
    bi = owner->cached_buffers[owner->cached_count];
  } else {
    u32 got = vlib_buffer_alloc(vm, &bi, 1);
    ++owner->return_alloc_calls;
    owner->return_alloc_buffers += got;
    if (got != 1) {
      ++owner->no_buffer;
      tun_release_credit(owner_index, generation);
      return PRODUCT_VPN_FLOW_STACK_OUTPUT_NO_MEMORY;
    }
  }
  vlib_buffer_t *buffer = vlib_get_buffer(vm, bi);
  vlib_buffer_reset(buffer);
#ifdef VLIB_BUFFER_NEXT_PRESENT
  buffer->flags &= ~(VLIB_BUFFER_NEXT_PRESENT | VLIB_BUFFER_TOTAL_LENGTH_VALID |
                     VLIB_BUFFER_IS_TRACED);
#endif
#ifndef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  clib_memset(buffer->opaque, 0, sizeof(buffer->opaque));
  clib_memset(buffer->opaque2, 0, sizeof(buffer->opaque2));
#endif
  u8 *bytes = vlib_buffer_get_current(buffer);
  size_t offset = 0;
  for (unsigned i = 0; i < count; ++i) {
    if (spans[i].length) clib_memcpy_fast(bytes + offset, spans[i].data, spans[i].length);
    offset += spans[i].length;
  }
  buffer->current_length = total;
  ++owner->copy_calls;
  owner->copy_bytes += total;
  product_adapter_obligation_t obligation = {.token = token,
    .queue_generation = generation, .kind = PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,
    .origin_worker = tun.mq ? owner_index : tun.lanes[0].origin_worker, .origin_lane = 0, .packet_id = owner_index + 1};
  owner->buffers[token % PRODUCT_VPN_RETURN_CAPACITY] = bi;
  owner->revision[stamp_index] = 0;
  if (!product_vpn_return_stamp_publish_context(&owner->stamps, generation, token,
      flow_incarnation, transport_session, epoch)) abort();
  product_dns_bridge_vpn_return_admit(vm, bi, &obligation, platform);
  if (serial <= product_packet_graph_trace_limit()) {
    fprintf(stderr, "s237 event=return_copy thread=%u tls=%u generation=%llu serial=%llu buffer=%u token=%llu spans=%u bytes=%zu uid=%u availability=%u context=%u epoch=%llu\n",
      vm->thread_index, vlib_get_thread_index(), (unsigned long long)generation,
      (unsigned long long)serial, bi, (unsigned long long)token, count, total,
      platform->uid, platform->availability, platform->network_context_id, (unsigned long long)epoch);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
    /* Bounded validation witness, before native graph ownership transfers.
     * This reads the already-copied buffer; it adds no payload storage. */
    flockfile(stderr);
    fprintf(stderr, "s240 event=return_wire thread=%u tls=%u owner=%u generation=%llu serial=%llu buffer=%u token=%llu bytes=%zu mono_ns=%llu raw=",
      vm->thread_index, vlib_get_thread_index(), owner_index, (unsigned long long)generation,
      (unsigned long long)serial, bi, (unsigned long long)token, total,
      (unsigned long long)trace_monotonic_ns());
    for (size_t i = 0; i < total; ++i) fprintf(stderr, "%02x", bytes[i]);
    fprintf(stderr, "\n"); funlockfile(stderr);
#endif
  }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  int rejected = owner->packets == owner->fault_reject_at;
  if (rejected) {
    owner->fault_reject_at = 0;
    fprintf(stderr, "s237 event=fault_pre_accept generation=%llu serial=%llu buffer=%u token=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial, bi, (unsigned long long)token);
  }
#else
  const int rejected = 0;
#endif
  int starts_batch = batch && !batch->count;
  int accepted = 0;
  if (!rejected) {
    if (batch)
      accepted = product_packet_graph_stage_vpn_return(vm, batch, bi, platform, &obligation);
    else
      accepted = product_packet_graph_submit_external(vm, bi, platform, &obligation);
  }
  if (!accepted) {
    vlib_buffer_free(vm, &bi, 1);
    product_vpn_tun_trim_owner_buffer_cache(vm);
    if (!product_vpn_return_stamp_release(&owner->stamps, generation, token)) abort();
    tun_release_credit(owner_index, generation);
    fprintf(stderr, "s237 event=return_rejected_free generation=%llu serial=%llu buffer=%u token=%llu\n",
      (unsigned long long)generation, (unsigned long long)serial, bi, (unsigned long long)token);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  }
  /* Graph debt now covers this independent buffer, even before batch flush. */
  if (batch) {
    ++owner->native_packets;
    if (starts_batch) ++owner->native_batches;
  }
  ++owner->submitted;
  owner->submitted_bytes += total;
  if (total > 1500) ++owner->large_packets;
  if (total > owner->packet_max) owner->packet_max = total;
  return PRODUCT_VPN_FLOW_STACK_OUTPUT_ACCEPTED;
}

int product_vpn_tun_return_incarnation (u64 generation, u64 token,
  u64 *incarnation)
{
  if (!(token & (1ULL << 63))) return 0;
  u32 owner_index = return_token_owner(token);
  if (owner_index >= active_owner_count()) return 0;
  return product_vpn_return_stamp_lookup(&returns[owner_index].stamps,
    generation, token, incarnation);
}

int product_vpn_tun_return_context (u64 generation, u64 token,
  u64 *incarnation, u64 *session, u64 *epoch)
{
  if (!(token & (1ULL << 63))) return 0;
  u32 owner_index = return_token_owner(token);
  if (owner_index >= active_owner_count()) return 0;
  return product_vpn_return_stamp_context(&returns[owner_index].stamps,
    generation, token, incarnation, session, epoch);
}

static int tun_return_valid(u32 bi, const product_packet_completion_frame_t *frame)
{
  const product_adapter_obligation_t *o = &frame->obligation;
  uint64_t incarnation;
  return o->packet_id && o->packet_id <= active_owner_count() &&
    (frame->flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) &&
    (o->token & (UINT64_C(1) << 63)) &&
    return_token_owner(o->token) == o->packet_id - 1 &&
    product_vpn_return_stamp_lookup(&returns[o->packet_id - 1].stamps,
                                    o->queue_generation, o->token, &incarnation) &&
    returns[o->packet_id - 1].buffers[o->token % PRODUCT_VPN_RETURN_CAPACITY] == bi;
}

static inline int tun_local_return_valid(vlib_main_t *vm, u32 bi,
  const product_packet_completion_frame_t *frame, int require_active)
{
  const product_adapter_obligation_t *o = &frame->obligation;
  u32 worker = vm->thread_index ? vlib_get_worker_index(vm->thread_index) : ~0U;
  int permitted = require_active ? tun_owner_local_return_permitted(worker)
                                 : tun_owner_local_return_capable(worker);
  return permitted && vm->thread_index && tun.lanes[0].tun_fd >= 0 &&
    o->kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN &&
    o->queue_generation == tun.generation && !o->origin_lane &&
    o->origin_worker == tun.lanes[0].origin_worker &&
    !(frame->flags & PRODUCT_COMPLETION_REPLAY_PROBE) &&
    frame->producer_thread == vm->thread_index &&
    o->packet_id == worker + 1 &&
    tun_return_valid(bi, frame);
}

int product_vpn_tun_local_return(vlib_main_t *vm, u32 bi,
  const product_packet_completion_frame_t *frame)
{
  return tun_local_return_valid(vm, bi, frame, 1);
}

int product_vpn_tun_local_ingress(vlib_main_t *vm, u32 bi,
  const product_packet_completion_frame_t *frame)
{
  if (tun.mq || !tun.local_ingress_complete || !vm || !vm->thread_index) return 0;
  const tun_lane_t *lane = &tun.lanes[0];
  if (lane->tun_fd < 0) return 0;
  u32 worker = vlib_get_worker_index(vm->thread_index);
  if (worker >= active_owner_count() || worker >= PRODUCT_VPN_RETURN_WORKERS ||
      worker == lane->origin_worker)
    return 0;
  const product_adapter_obligation_t *o = &frame->obligation;
  if (o->kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN ||
      o->queue_generation != tun.generation || o->origin_lane ||
      o->origin_worker != lane->origin_worker || o->packet_id || !o->token ||
      (frame->flags & (PRODUCT_COMPLETION_FLOW_STACK_RETURN |
                       PRODUCT_COMPLETION_REPLAY_PROBE |
                       PRODUCT_COMPLETION_TRACE |
                       PRODUCT_COMPLETION_FRAGMENT_MEMBER)) ||
      frame->producer_thread != vm->thread_index)
    return 0;
  const product_vpn_pending_slot_t *slot = &lane->capture.slots[o->token % TUN_PENDING];
  if (slot->token != o->token || slot->buffer != bi) return 0;
  const tun_local_release_q_t *q = &local_releases[worker];
  u32 head = __atomic_load_n(&q->head, __ATOMIC_ACQUIRE);
  return (q->tail - head) < TUN_LOCAL_RELEASE_RING;
}

void product_vpn_tun_policy_revision(u64 token, u64 revision)
{
  if (tun.framing != LINUX_VNET_HDR || !(token >> 63)) return;
  u32 owner = return_token_owner(token);
  if (owner >= active_owner_count()) return;
  /* Written only by the policy node while the exact token is live.
   * The completion handoff publishes it before any origin can reclaim. */
  returns[owner].revision[token & (PRODUCT_VPN_RETURN_STAMP_SLOTS - 1)] = revision;
}

void product_vpn_tun_flush_approved(vlib_main_t *vm, const u32 *indices,
  const product_packet_completion_frame_t *frames, const u8 *valid, u32 count)
{
  if (tun.framing != LINUX_VNET_HDR) return;
  tun_lane_t *lane = tun_origin(vm);
  tun_result_t *stats = &results[lane->origin_worker];
  for (u32 i = 0; i < count;) {
    if (valid[i] != PRODUCT_TUN_DEFERRED_WRITE) { ++i; continue; }
    product_vnet_tx_t run;
    run.count = 0;
    for (u32 j = i; j < count && valid[j] == PRODUCT_TUN_DEFERRED_WRITE; ++j) {
      const product_adapter_obligation_t *o = &frames[j].obligation;
      tun_return_owner_t *owner = &returns[o->packet_id - 1];
      unsigned slot = o->token & (PRODUCT_VPN_RETURN_STAMP_SLOTS - 1);
      product_vnet_lineage_t id = {.generation = o->queue_generation,
        .owner = o->packet_id - 1, .revision = owner->revision[slot]};
      if (!product_vpn_return_stamp_context(&owner->stamps, id.generation, o->token,
          &id.incarnation, &id.session, &id.epoch)) abort();
      vlib_buffer_t *b = vlib_get_buffer(vm, indices[j]);
      if (!product_vnet_append_caps(&run, vlib_buffer_get_current(b), b->current_length, id,
                                    tun.vnet_offload_caps))
        break;
    }
    if (!run.count) abort();
    unsigned spans = product_vnet_iov(&run);
    __atomic_store_n(&stats->active_writers, 1, __ATOMIC_RELEASE);
    ssize_t written = writev(lane->tun_fd, run.iov, spans);
    __atomic_store_n(&stats->active_writers, 0, __ATOMIC_RELEASE);
    int error = written < 0 ? errno : 0;
    int success = written == (ssize_t)(PRODUCT_VNET_HEADER + run.length);
    if (run.count > 1) {
      ++lane->tx_gso_calls;
      lane->tx_gso_segments += run.count;
      lane->tx_gso_bytes += run.length;
    } else ++lane->tx_single_writes;
    /* One syscall, no retry. Every logical datagram shares its outcome.
     * Only the graph releases storage, and only after this window returns. */
    stats->tun_write_attempts += run.count;
    for (u32 j = 0; j < run.count; ++j, ++i) {
      u32 bytes = vlib_get_buffer(vm, indices[i])->current_length;
      if (success) {
        ++stats->tun_writes;
        stats->tun_write_bytes += bytes;
        if (bytes > 1500) ++stats->tun_write_large;
        if (bytes > stats->tun_write_max) stats->tun_write_max = bytes;
      } else {
        ++stats->tun_write_failed;
        ++stats->errors;
        if (written >= 0) ++stats->tun_write_short;
        else if (error == EAGAIN || error == EWOULDBLOCK) ++stats->tun_write_eagain;
        else ++stats->tun_write_error;
      }
      product_dns_bridge_vpn_reply_complete(vm, indices[i], &frames[i],
        success ? PRODUCT_DNS_DELIVERY_KERNEL_ACCEPTED : PRODUCT_DNS_DELIVERY_WRITE_FAILED);
    }
  }
}

static void tun_emit_local_reject_reply(tun_lane_t *lane, tun_result_t *stats,
                                        vlib_main_t *vm, u32 bi)
{
  if (!lane || lane->tun_fd < 0 || !vm) return;
  vlib_buffer_t *buffer = vlib_get_buffer(vm, bi);
  const u8 *orig_ip = vlib_buffer_get_current(buffer);
  size_t orig_len = buffer->current_length;
  u8 frame_buf[PRODUCT_VNET_HEADER + PRODUCT_REJECT_MAX_PACKET_BYTES];
  size_t prefix = (tun.framing == LINUX_VNET_HDR) ? PRODUCT_VNET_HEADER : 0U;
  if (prefix) memset(frame_buf, 0, prefix);
  size_t synth_len = product_reject_synthesize_ip_packet(
    orig_ip, orig_len, frame_buf + prefix, PRODUCT_REJECT_MAX_PACKET_BYTES);
  if (synth_len == 0U) return;
  size_t total_len = prefix + synth_len;
  __atomic_fetch_add(&stats->active_writers, 1U, __ATOMIC_ACQ_REL);
  stats->tun_write_attempts++;
  ssize_t written;
  do {
    written = write(lane->tun_fd, frame_buf, total_len);
  } while (written < 0 && errno == EINTR);
  __atomic_fetch_sub(&stats->active_writers, 1U, __ATOMIC_ACQ_REL);
  if (written == (ssize_t)total_len) {
    stats->reject_replies_sent++;
    stats->tun_writes++;
    stats->tun_write_bytes += (u64)synth_len;
    if ((u64)synth_len > stats->tun_write_max) stats->tun_write_max = (u64)synth_len;
  } else {
    stats->errors++;
    stats->tun_write_failed++;
    if (written >= 0) stats->tun_write_short++;
    else if (errno == EAGAIN || errno == EWOULDBLOCK) stats->tun_write_eagain++;
    else stats->tun_write_error++;
  }
}

int product_vpn_tun_complete_from_graph (vlib_main_t *vm, u32 bi,
                          const product_packet_completion_frame_t *frame) {
  if (!vm->thread_index) return 0;
  u32 worker = vlib_get_worker_index(vm->thread_index);
  u32 max_worker = tun.mq ? tun.queues : (u32)tun.lanes[0].origin_worker + 1;
  if (worker >= max_worker || worker >= PRODUCT_VPP_MAX_FLOW_OWNERS) return 0;
  tun_lane_t *lane = tun_origin(vm);
  const product_adapter_obligation_t *o = &frame->obligation;
  tun_result_t *stats = &results[worker];
  int returned = o->packet_id != 0;
  int local_ingress = 0;
  if (worker != lane->origin_worker) {
    if (returned) {
      if (!tun_local_return_valid(vm, bi, frame, 0)) {
        ++stats->rejected;
        return 0;
      }
    } else if (product_vpn_tun_local_ingress(vm, bi, frame)) {
      local_ingress = 1;
    } else {
      ++stats->rejected;
      return 0;
    }
  } else if (o->kind != PRODUCT_ADAPTER_OBLIGATION_VPN_TUN ||
             o->queue_generation != tun.generation || o->origin_lane ||
             o->origin_worker != lane->origin_worker ||
             (frame->flags & PRODUCT_COMPLETION_REPLAY_PROBE) ||
             (returned && ((tun.mq && o->packet_id != (u32)lane->origin_worker + 1) ||
                           !tun_return_valid(bi, frame)))) {
    ++stats->rejected;
    return 0;
  } else if (!returned) {
    if ((frame->flags & PRODUCT_COMPLETION_FLOW_STACK_RETURN) ||
        !product_vpn_pending_release(&lane->capture, o->queue_generation, o->token, bi)) {
      ++stats->rejected;
      return 0;
    }
  }
  if (local_ingress) {
    int policy_reject = frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
      && frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT;
    int policy_drop = frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
      && (frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_GATE
          || frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
          || frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT);
    int unsupported = frame->terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
      && (frame->flags & PRODUCT_COMPLETION_TRANSPORT_UNSUPPORTED);
    int admitted = frame->flow_stack_result == PRODUCT_VPN_FLOW_STACK_ACCEPTED + 1;
    u32 rel_flags = 0;
    stats->completed++;
    ++stats->local;
    ++stats->local_captures;
    if (policy_drop) {
      stats->policy_drops++;
      if (policy_reject && !(frame->flags & PRODUCT_COMPLETION_FRAGMENT_MEMBER))
        tun_emit_local_reject_reply(lane, stats, vm, bi);
    }
    else if (frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME) stats->runtime_drops++;
    else if (admitted) rel_flags = TUN_LOCAL_REL_ADMITTED;
    else if (frame->flow_stack_result) {
      rel_flags = TUN_LOCAL_REL_REJECTED;
      if (frame->flow_stack_result == PRODUCT_VPN_FLOW_STACK_NO_CAPACITY + 1)
        rel_flags |= TUN_LOCAL_REL_NO_CAPACITY;
    }
    else if (unsupported) rel_flags = TUN_LOCAL_REL_UNSUPPORTED;
    else rel_flags = TUN_LOCAL_REL_UNAVAILABLE;
    tun_local_release_q_t *q = &local_releases[worker];
    u32 tail = q->tail;
    if (tail - __atomic_load_n(&q->head, __ATOMIC_ACQUIRE) >= TUN_LOCAL_RELEASE_RING)
      abort();
    q->ring[tail & (TUN_LOCAL_RELEASE_RING - 1U)] = (tun_local_release_entry_t){
      .token = o->token, .buffer = bi, .flags = rel_flags,
    };
    __atomic_store_n(&q->tail, tail + 1U, __ATOMIC_RELEASE);
    return 1;
  }
  stats->completed++;
  if (frame->producer_thread == vm->thread_index) {
    ++stats->local;
    if (returned) ++stats->local_returns;
    else ++stats->local_captures;
  } else {
    ++stats->remote;
    if (!returned) ++stats->remote_handoffs;
  }
  int policy_reject = frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
    && frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT;
  int policy_drop = frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
    && (frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_GATE
        || frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4
        || frame->runtime_drop_reason == PRODUCT_PACKET_DROP_POLICY_L4_REJECT);
  int unsupported = frame->terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER
    && (frame->flags & PRODUCT_COMPLETION_TRANSPORT_UNSUPPORTED);
  int admitted = frame->flow_stack_result == PRODUCT_VPN_FLOW_STACK_ACCEPTED + 1;
  const char *outcome = "NOT_ATTEMPTED";
  ssize_t write_result = -2;
  int write_error = 0;
  if (policy_drop) {
    stats->policy_drops++;
    if (policy_reject && !returned && !(frame->flags & PRODUCT_COMPLETION_FRAGMENT_MEMBER))
      tun_emit_local_reject_reply(lane, stats, vm, bi);
  }
  else if (frame->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME) stats->runtime_drops++;
  else if (returned) {
    if (tun.framing == LINUX_VNET_HDR) {
      if (frame->terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER &&
          (frame->processing_bypass_reason == PRODUCT_PACKET_BYPASS_NONE ||
           frame->processing_bypass_reason == PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED ||
           frame->processing_bypass_reason == PRODUCT_PACKET_BYPASS_PRIMARY_ENQUEUE_REJECTED ||
           frame->processing_bypass_reason == PRODUCT_PACKET_BYPASS_REASSEMBLY_RESOURCE ||
           frame->processing_bypass_reason == PRODUCT_PACKET_BYPASS_FLOW_CAPACITY))
        return PRODUCT_TUN_DEFERRED_WRITE;
      ++stats->runtime_drops;
      product_dns_bridge_vpn_reply_complete(vm, bi, frame, PRODUCT_DNS_DELIVERY_ADMISSION_FAILED);
      return 1;
    }
    __atomic_store_n(&stats->active_writers, 1, __ATOMIC_RELEASE);
    ++stats->tun_write_attempts;
    vlib_buffer_t *buffer = vlib_get_buffer(vm, bi);
    size_t write_length = buffer->current_length;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
    if (stats->tun_write_attempts == stats->fault_write_at) {
      stats->fault_write_at = 0;
      write_length = 0; /* Real TUN syscall with deliberately invalid packet length. */
      fprintf(stderr, "s237 event=fault_tun_write generation=%llu token=%llu fd=%d\n",
        (unsigned long long)tun.generation, (unsigned long long)o->token, lane->tun_fd);
    }
    if ((frame->flags & PRODUCT_COMPLETION_TRACE) && buffer->current_length <= 256) {
      const u8 *bytes = vlib_buffer_get_current(buffer);
      flockfile(stderr);
      fprintf(stderr, "s298 event=write_wire thread=%u generation=%llu token=%llu buffer=%u bytes=%u requested=%zu mono_ns=%llu raw=",
        vm->thread_index, (unsigned long long)tun.generation,
        (unsigned long long)o->token, bi, buffer->current_length, write_length,
        (unsigned long long)trace_monotonic_ns());
      for (u32 i = 0; i < buffer->current_length; ++i)
        fprintf(stderr, "%02x", bytes[i]);
      fprintf(stderr, "\n"); funlockfile(stderr);
    }
#endif
    product_vpn_tun_write_result_t result;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
    if (stats->tun_write_attempts == stats->fault_write_short_at) {
      /* Validation-only result at the syscall seam. The host helper also
       * exercises a real short nonblocking write. */
      stats->fault_write_short_at = 0;
      result = (product_vpn_tun_write_result_t){
        .kind = PRODUCT_VPN_TUN_WRITE_SHORT,
        .written = write_length ? (ssize_t)write_length - 1 : 0, .error = 0};
      fprintf(stderr, "s302 event=fault_write_short generation=%llu token=%llu\n",
        (unsigned long long)tun.generation, (unsigned long long)o->token);
    } else if (stats->tun_write_attempts == stats->fault_write_eagain_at) {
      /* The host helper separately exercises an actual EAGAIN. */
      stats->fault_write_eagain_at = 0;
      result = (product_vpn_tun_write_result_t){
        .kind = PRODUCT_VPN_TUN_WRITE_EAGAIN, .written = -1, .error = EAGAIN};
      fprintf(stderr, "s302 event=fault_write_eagain generation=%llu token=%llu\n",
        (unsigned long long)tun.generation, (unsigned long long)o->token);
    } else
#endif
{
      result = product_vpn_tun_write_once(
        lane->tun_fd, vlib_buffer_get_current(buffer), write_length);
    }
    __atomic_store_n(&stats->active_writers, 0, __ATOMIC_RELEASE);
    write_result = result.written;
    write_error = result.error;
    if (result.kind == PRODUCT_VPN_TUN_WRITE_SUCCEEDED &&
        result.written == buffer->current_length) {
      ++stats->tun_writes;
      stats->tun_write_bytes += result.written;
      if (result.written > 1500) ++stats->tun_write_large;
      if ((u64)result.written > stats->tun_write_max) stats->tun_write_max = result.written;
      outcome = "TUN_WRITE_SUCCEEDED";
    }
    else {
      ++stats->tun_write_failed; ++stats->errors;
      if (result.kind == PRODUCT_VPN_TUN_WRITE_SHORT) {
        ++stats->tun_write_short; outcome = "TUN_WRITE_SHORT";
      } else if (result.kind == PRODUCT_VPN_TUN_WRITE_EAGAIN) {
        ++stats->tun_write_eagain; outcome = "TUN_WRITE_EAGAIN";
      } else {
        ++stats->tun_write_error; outcome = "TUN_WRITE_FAILED";
      }
    }
  } else if (admitted) { ++lane->stack_accepted_originals; outcome = "ADMITTED"; }
  else if (frame->flow_stack_result) {
    ++lane->stack_rejected_originals;
    outcome = "INPUT_REJECTED";
    if (frame->flow_stack_result == PRODUCT_VPN_FLOW_STACK_NO_CAPACITY + 1 &&
        frame->producer_thread && frame->producer_thread <= active_owner_count()) {
      u32 owner = vlib_get_worker_index(frame->producer_thread);
      if (owner < active_owner_count()) lane->stack_pressure_owners |= UINT64_C(1) << owner;
    }
  }
  else if (unsupported) { lane->transport_unsupported++; outcome = "UNSUPPORTED"; }
  else { lane->transport_unavailable++; outcome = "UNAVAILABLE"; }
  if (returned) product_dns_bridge_vpn_reply_complete(vm, bi, frame,
    policy_drop ? PRODUCT_DNS_DELIVERY_POLICY_DROP :
    !strcmp(outcome, "TUN_WRITE_SUCCEEDED") ? PRODUCT_DNS_DELIVERY_KERNEL_ACCEPTED :
    write_result != -2 ? PRODUCT_DNS_DELIVERY_WRITE_FAILED : PRODUCT_DNS_DELIVERY_ADMISSION_FAILED);
  /* The shared origin consumer frees the VPP buffer after this callback. No
   * TUN write is a valid completion for an outbound TUN-origin packet. */
  if (frame->flags & PRODUCT_COMPLETION_TRACE)
    fprintf (stderr, "s213 event=completion source=%s generation=%llu token=%llu buffer=%u thread=%u producer=%u intent=%u drop_reason=%u policy_drop=%u transport_unavailable=%u pending=%u flow_stack_result=%u transport_outcome=%s write_result=%zd write_errno=%d processing_bypass_reason=%u policy_verdict=%s\n",
      returned ? "FLOW_STACK_RETURN" : "TUN_CAPTURED",
      (unsigned long long) tun.generation, (unsigned long long) o->token, bi,
      vm->thread_index, frame->producer_thread, frame->terminal_intent,
      frame->runtime_drop_reason, policy_drop,
      !strcmp(outcome, "UNAVAILABLE"), worker == lane->origin_worker ? lane->capture.count : 0, frame->flow_stack_result, outcome,
      write_result, write_error,
      frame->processing_bypass_reason, policy_drop ? "DROP"
        : frame->terminal_intent == PRODUCT_PACKET_INTENT_PASS_ADAPTER ? "ALLOW" : "NOT_EVALUATED");
  return 1;
}

void product_vpn_tun_return_freed(vlib_main_t *vm, u32 bi,
                                  const product_packet_completion_frame_t *frame)
{
  tun_lane_t *lane = tun_origin(vm);
  const product_adapter_obligation_t *o = &frame->obligation;
  if (!o->packet_id) {
    u32 worker = vlib_get_worker_index(vm->thread_index);
    if (worker != lane->origin_worker) {
      product_vpn_tun_trim_owner_buffer_cache(vm);
      __atomic_thread_fence(__ATOMIC_SEQ_CST);
      u32 paused = __atomic_load_n(&lane->read_paused_atomic, __ATOMIC_ACQUIRE);
      if (paused == TUN_PAUSE_PENDING_FULL || paused == TUN_PAUSE_NATIVE_BUFFER) {
        if (!__atomic_exchange_n(&lane->local_release_wake, 1U, __ATOMIC_ACQ_REL))
          tun_credit_interrupt(lane);
      }
      return;
    }
    if (lane->read_paused) tun_resume_reads(vm, TUN_RESUME_ORIGINAL);
    return;
  }
  product_dns_bridge_vpn_reply_freed(vm, bi, frame);
  u32 worker = vlib_get_worker_index(vm->thread_index);
  if ((worker != lane->origin_worker && (!tun_owner_local_return_capable(worker) || worker != o->packet_id - 1)) ||
      o->packet_id > active_owner_count() ||
      (frame->flags & PRODUCT_COMPLETION_REPLAY_PROBE) ||
      !product_vpn_return_stamp_release(&returns[o->packet_id - 1].stamps,
                                         o->queue_generation, o->token)) abort();
  tun_release_credit(o->packet_id - 1, o->queue_generation);
  if (worker != lane->origin_worker)
    product_vpn_tun_trim_owner_buffer_cache(vm);
  else if (lane->read_paused == TUN_PAUSE_NATIVE_BUFFER)
    tun_resume_reads(vm, TUN_RESUME_RETURN);
  if (frame->flags & PRODUCT_COMPLETION_TRACE)
    fprintf(stderr, "s239 event=return_credit_released owner=%u thread=%u generation=%llu token=%llu buffer=%u in_use=%u capacity=%u after_native_free=1\n",
      o->packet_id - 1, vm->thread_index, (unsigned long long)o->queue_generation,
      (unsigned long long)o->token, bi,
      product_vpn_return_credit_used(&returns[o->packet_id - 1].credit),
      PRODUCT_VPN_RETURN_CAPACITY);
}

void product_vpn_tun_return_freed_batch(vlib_main_t *vm, const u32 *indices,
                                        const product_packet_completion_frame_t *frames,
                                        const u8 *valid, u32 count)
{
  if (!count) return;
  tun_lane_t *lane = tun_origin(vm);
  u32 worker = vlib_get_worker_index(vm->thread_index);
  int is_origin = (worker == lane->origin_worker);
  u8 need_trim = 0, need_local_wake = 0, need_resume_orig = 0, need_resume_ret = 0;
  for (u32 i = 0; i < count; ++i) {
    if (!valid[i]) continue;
    const product_packet_completion_frame_t *frame = &frames[i];
    const product_adapter_obligation_t *o = &frame->obligation;
    if (!o->packet_id) {
      if (!is_origin) {
        need_trim = 1;
        need_local_wake = 1;
      } else if (lane->read_paused) {
        need_resume_orig = 1;
      }
      continue;
    }
    product_dns_bridge_vpn_reply_freed(vm, indices[i], frame);
    if ((!is_origin && (!tun_owner_local_return_capable(worker) || worker != o->packet_id - 1)) ||
        o->packet_id > active_owner_count() ||
        (frame->flags & PRODUCT_COMPLETION_REPLAY_PROBE) ||
        !product_vpn_return_stamp_release(&returns[o->packet_id - 1].stamps,
                                           o->queue_generation, o->token)) abort();
    tun_release_credit(o->packet_id - 1, o->queue_generation);
    if (!is_origin)
      need_trim = 1;
    else if (lane->read_paused == TUN_PAUSE_NATIVE_BUFFER)
      need_resume_ret = 1;
    if (frame->flags & PRODUCT_COMPLETION_TRACE)
      fprintf(stderr, "s239 event=return_credit_released owner=%u thread=%u generation=%llu token=%llu buffer=%u in_use=%u capacity=%u after_native_free=1\n",
        o->packet_id - 1, vm->thread_index, (unsigned long long)o->queue_generation,
        (unsigned long long)o->token, indices[i],
        product_vpn_return_credit_used(&returns[o->packet_id - 1].credit),
        PRODUCT_VPN_RETURN_CAPACITY);
  }
  if (need_trim)
    product_vpn_tun_trim_owner_buffer_cache(vm);
  if (need_local_wake) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    u32 paused = __atomic_load_n(&lane->read_paused_atomic, __ATOMIC_ACQUIRE);
    if (paused == TUN_PAUSE_PENDING_FULL || paused == TUN_PAUSE_NATIVE_BUFFER) {
      if (!__atomic_exchange_n(&lane->local_release_wake, 1U, __ATOMIC_ACQ_REL))
        tun_credit_interrupt(lane);
    }
  }
  if (need_resume_orig && lane->read_paused)
    tun_resume_reads(vm, TUN_RESUME_ORIGINAL);
  else if (need_resume_ret && lane->read_paused == TUN_PAUSE_NATIVE_BUFFER)
    tun_resume_reads(vm, TUN_RESUME_RETURN);
}

static void tun_submit_captured(vlib_main_t *vm,
  product_packet_graph_external_item_t *items, u32 count)
{
  tun_lane_t *lane = tun_origin(vm);
  if (!count) return;
  u8 accepted[TUN_CAPTURE_BATCH_CAPACITY];
  product_packet_graph_submit_external_batch(vm, items, count, accepted);
  ++lane->capture_batch_calls;
  lane->capture_batch_packets += count;
  if (count > lane->capture_batch_max) lane->capture_batch_max = count;
  for (u32 i = 0; i < count; ++i) {
    if (accepted[i]) { ++lane->submitted; continue; }
    if (!product_vpn_pending_release(&lane->capture, items[i].obligation.queue_generation,
                                     items[i].obligation.token, items[i].buffer_index)) abort();
    ++lane->pregraph_returns;
    ++lane->transport_unavailable;
    vlib_buffer_free(vm, &items[i].buffer_index, 1);
  }
}

static clib_error_t *tun_read_ready (clib_file_t *file) {
  vlib_main_t *vm = vlib_get_main ();
  tun_lane_t *lane = tun_origin(vm);
  if (vm->thread_index != vlib_get_worker_thread_index (lane->origin_worker)
      || file->file_descriptor != (u32) lane->tun_fd) return clib_error_return (0, "TUN lane mismatch");
  if (__atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE) || lane->read_paused) return 0;
  u64 started_ticks = tun_capture_ticks();
  u32 captured = 0;
  u8 resumed = lane->resume_pending;
  lane->resume_pending = 0;
  ++lane->capture_callbacks;
  product_packet_graph_external_item_t batch[TUN_CAPTURE_BATCH_CAPACITY];
  u32 count = 0;
  u32 buffers[TUN_CAPTURE_ALLOC_BATCH], used = 0, allocated = 0;
  u32 quantum = lane->start_quantum ? lane->start_quantum : 1;
  int transient = 0;
  /* Bound the whole callback, not just each submission. Only N1 has a
   * known target before parsing. Never reserve or classify on this lane. */
  (void)tun_drain_local_releases(lane);
  u32 slots = TUN_PENDING - lane->capture.count;
  if (lane->last_submit_loop != vm->main_loop_count) {
    lane->last_submit_loop = vm->main_loop_count;
    lane->submitted_this_loop = 0;
  }
  u32 credit = tun_primary_hint(lane, 1);
  u32 in_loop_submitted = active_owner_count() == 1 ? lane->submitted_this_loop : 0;
  if (in_loop_submitted)
    credit = credit > in_loop_submitted ? credit - in_loop_submitted : 0;
  /* Preserve the first-credit edge even if it races the DEL before arm. */
  lane->primary_probe = !credit && !lane->partial_wait;
  u32 read_budget = slots < TUN_CAPTURE_BUDGET ? slots : TUN_CAPTURE_BUDGET;
  if (credit < read_budget) read_budget = credit;
  if (!credit && slots && !in_loop_submitted)
    tun_pause_reads(vm, lane, TUN_PAUSE_PRIMARY_PRESSURE);
  for (u32 budget = 0; budget < read_budget && lane->capture.count < TUN_PENDING; ++budget) {
    u64 token = product_vpn_pending_next(&lane->capture);
    if (!token || (tun.mq && token >> 61 != (u64)(lane - tun.lanes))) {
      __atomic_store_n(&tun.draining, 1, __ATOMIC_RELEASE);
      ++lane->errors;
      tun_pause_reads(vm, lane, TUN_PAUSE_STOP);
      break;
    }
    /* Keep fault ordinals and alloc_attempts per read opportunity. A short
     * native allocation is a usable prefix, not an all-or-nothing failure. */
    ++lane->capture_alloc_attempts;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
    int injected = lane->capture_alloc_attempts == lane->fault_capture_alloc_at;
    if (injected) lane->fault_capture_alloc_at = 0;
#else
    const int injected = 0;
#endif
    if (!injected && used == allocated) {
      u32 request = read_budget - budget;
      if (request > TUN_PENDING - lane->capture.count) request = TUN_PENDING - lane->capture.count;
      if (tun.adaptive_alloc) {
        if (allocated == quantum && quantum < TUN_CAPTURE_ALLOC_BATCH) quantum *= 2;
        if (request > quantum) request = quantum;
        /* Leave just one EAGAIN probe at a recent sparse boundary. A
         * full 1+2 prefix alone does not predict four more packets. */
        u32 predicted = lane->last_read_count ? lane->last_read_count : 4;
        if (predicted <= 4 && captured <= predicted && request > predicted + 1 - captured)
          request = predicted + 1 - captured;
      } else {
        u32 depth = captured > lane->last_read_count ? captured : lane->last_read_count;
        u32 chunk = depth <= 1 ? 1 : depth <= 4 ? 4 : depth <= 8 ? 8 : TUN_CAPTURE_ALLOC_BATCH;
        if (request > chunk) request = chunk;
      }
      used = 0;
      /* A cached prefix alone satisfies this probe. Don't top it up:
       * another EAGAIN must not cause another native allocation. */
      if (lane->cached_count) {
        allocated = request < lane->cached_count ? request : lane->cached_count;
        lane->cached_count -= allocated;
        memcpy(buffers, lane->cached_buffers + lane->cached_count, allocated * sizeof(u32));
      } else {
        allocated = vlib_buffer_alloc(vm, buffers, request);
        ++lane->capture_alloc_calls;
        lane->capture_alloc_buffers += allocated;
      }
    }
    if (injected || !allocated) {
      ++lane->capture_alloc_failures;
      if (lane->capture_alloc_failures <= 4 || !(lane->capture_alloc_failures & 63))
        fprintf(stderr, "s301 event=tun_buffer_unavailable generation=%llu thread=%u attempt=%llu injected=%u captured=%llu\n",
          (unsigned long long)tun.generation, vm->thread_index,
          (unsigned long long)lane->capture_alloc_attempts, injected,
          (unsigned long long)lane->captured);
      tun_pause_reads(vm, lane, TUN_PAUSE_NATIVE_BUFFER);
      break;
    }
    u32 bi = buffers[used];
    vlib_buffer_t *buffer = vlib_get_buffer (vm, bi);
    vlib_buffer_reset (buffer);
#ifndef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
    clib_memset (buffer->opaque, 0, sizeof (buffer->opaque));
    clib_memset (buffer->opaque2, 0, sizeof (buffer->opaque2));
#endif
    u32 capacity = vlib_buffer_get_default_data_size (vm);
    u8 *data = vlib_buffer_get_current (buffer);
    ssize_t length;
    if (tun.framing == LINUX_VNET_HDR) {
      if (!lane->rx.remaining) {
        length = product_vnet_receive(&lane->rx, lane->tun_fd, lane->wire, data,
                                      capacity, SAKAMOTO_PRODUCT_VPN_TUN_MTU, TUN_TCP_MSS);
        if (length == PRODUCT_VNET_MALFORMED) {
          ++lane->rx_envelopes;
          ++lane->rx_malformed;
          continue;
        }
        if (length <= 0) goto read_failed;
        ++lane->rx_envelopes;
        if (lane->rx.type == PRODUCT_VNET_UDP) ++lane->rx_gso_udp;
        else if (lane->rx.type) ++lane->rx_gso_tcp;
        if (lane->rx.partial) ++lane->rx_csum_normalized;
      } else length = product_vnet_next(&lane->rx, data, capacity);
      if (length) ++lane->rx_segments_out;
    } else length = read (lane->tun_fd, data, capacity);
read_failed:
    if (length <= 0) {
      int error = errno;
      if (length < 0 && (error == EAGAIN || error == EWOULDBLOCK || error == EINTR)) {
        transient = 1;
        break;
      }
      ++lane->errors;
      __atomic_store_n(&tun.draining, 1, __ATOMIC_RELEASE);
      tun_pause_reads(vm, lane, TUN_PAUSE_STOP);
      break;
    }
    ++used;
    lane->captured++;
    ++captured;
    if ((u32) length >= capacity) {
      /* A full read buffer cannot establish absence of TUN truncation. */
      lane->pregraph_returns++; lane->transport_unavailable++;
      vlib_buffer_free (vm, &bi, 1); continue;
    }
    buffer->current_length = (u16) length;
    product_vpn_pending_commit(&lane->capture, token, bi);
    product_platform_packet_facts_t platform = {
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      .uid = tun.test_uid,
      .availability = tun.test_uid_known ? PRODUCT_PLATFORM_UID_KNOWN : 0,
#endif
      .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN,
    };
    /* The fd attachment identifies our interface outside the packet path.
     * Its event classification is independent of packet Linux ifindex, which
     * remains explicitly unavailable for VPN v1. No profile/TUN guess. */
    platform.network_context_id = product_network_snapshot_context (tun.snapshot_interface);
    if (platform.network_context_id) platform.availability |= PRODUCT_PLATFORM_CONTEXT_KNOWN;
    product_adapter_obligation_t obligation = {
      .token = token, .queue_generation = tun.generation,
      .kind = PRODUCT_ADAPTER_OBLIGATION_VPN_TUN,
      .origin_worker = lane->origin_worker, .origin_lane = 0,
    };
    if (lane->captured <= product_packet_graph_trace_limit ()) {
      const sakamoto_product_network_snapshot_t *snapshot = product_network_snapshot_current ();
      fprintf (stderr, "s218 event=packet_snapshot generation=%llu token=%llu revision=%llu event_elapsed_ns=%llu attachment_interface=%u ifindex=0 context=%u availability=%u\n",
        (unsigned long long) tun.generation, (unsigned long long) token,
        (unsigned long long) snapshot->revision, (unsigned long long) snapshot->event_elapsed_ns,
        tun.snapshot_interface, platform.network_context_id, platform.availability);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      flockfile (stderr);
      fprintf (stderr, "s213 event=capture source=TUN_CAPTURED generation=%llu token=%llu buffer=%u thread=%u tls=%u lane=0 bytes=%zd uid_source=CONTROLLED_TEST_PROVIDER uid=%u mono_ns=%llu raw=",
        (unsigned long long) tun.generation, (unsigned long long) token, bi,
        vm->thread_index, vlib_get_thread_index (), length, tun.test_uid,
        (unsigned long long)trace_monotonic_ns());
      for (ssize_t i = 0; i < length; ++i) fprintf (stderr, "%02x", data[i]);
      fprintf (stderr, "\n"); funlockfile (stderr);
#endif
    }
    if (tun.capture_batch_limit > 1) {
      batch[count++] = (product_packet_graph_external_item_t){
        .buffer_index = bi, .platform = platform, .obligation = obligation,
      };
      if (count == tun.capture_batch_limit) {
        tun_submit_captured(vm, batch, count);
        count = 0;
      }
    } else {
      ++lane->capture_batch_calls; ++lane->capture_batch_packets; lane->capture_batch_max = 1;
      if (!product_packet_graph_submit_external (vm, bi, &platform, &obligation)) {
        if (!product_vpn_pending_release(&lane->capture, tun.generation, token, bi)) abort();
        lane->pregraph_returns++;
        lane->transport_unavailable++;
        vlib_buffer_free (vm, &bi, 1);
      } else lane->submitted++;
    }
  }
  if (transient && tun.capture_buf_cache) {
    u32 room = sizeof(lane->cached_buffers) / sizeof(lane->cached_buffers[0]) - lane->cached_count;
    u32 keep = allocated - used < room ? allocated - used : room;
    memcpy(lane->cached_buffers + lane->cached_count, buffers + used, keep * sizeof(u32));
    lane->cached_count += keep;
    used += keep;
  }
  /* Unused counts native indices actually returned without a packet, not
   * repeated probes of the same cached index. */
  if (__atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE)) tun_capture_cache_drain(vm, lane);
  if (used < allocated) {
    vlib_buffer_free(vm, buffers + used, allocated - used);
    lane->capture_alloc_unused += allocated - used;
  }
  /* Publish all ready captures even when the final read/allocation failed. */
  tun_submit_captured(vm, batch, count);
  lane->submitted_this_loop += captured;
  if (lane->capture.count == TUN_PENDING) {
    (void)tun_drain_local_releases(lane);
    if (lane->capture.count == TUN_PENDING)
      tun_pause_reads(vm, lane, TUN_PAUSE_PENDING_FULL);
  }
  if (lane->rx.remaining && !lane->read_paused)
    vlib_node_set_interrupt_pending(vm, product_vpn_tun_tail_node.index);
  if (resumed && !captured) ++lane->resume_without_progress;
  if (tun.adaptive_alloc) {
    if (captured < read_budget || !captured)
      lane->start_quantum = 1;
    else if (captured >= TUN_CAPTURE_ALLOC_BATCH && lane->start_quantum < 4)
      lane->start_quantum *= 2;
  }
  lane->last_read_count = captured;
  if (captured == TUN_CAPTURE_BUDGET) ++lane->capture_budget_exits;
  u64 ended_ticks = tun_capture_ticks();
  u64 elapsed_ticks = ended_ticks >= started_ticks ? ended_ticks - started_ticks : 0;
  lane->capture_callback_ticks += elapsed_ticks;
  if (elapsed_ticks > lane->capture_callback_max_ticks)
    lane->capture_callback_max_ticks = elapsed_ticks;
  return 0;
}

/* A budget or credit edge may split one envelope. Do not rely on another
 * kernel read edge to finish its tail. */
VLIB_NODE_FN(product_vpn_tun_tail_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void)node; (void)frame;
  tun_lane_t *lane = tun_origin(vm);
  if (lane->rx.remaining && lane->tun_file != ~0U) {
    clib_file_t *file = tun_lane_file(lane);
    if (file) {
      clib_error_t *error = tun_read_ready(file);
      if (error) clib_error_report(error);
    }
  }
  return 0;
}
VLIB_REGISTER_NODE(product_vpn_tun_tail_node) = {
  .name = "product-vpn-tun-tail", .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_INTERRUPT,
};

static int tun_validate_fds(int *fds, tun_framing_t framing,
                            char name[IFNAMSIZ], u32 *offload_caps_out)
{
  unsigned expected = IFF_TUN | IFF_NO_PI | (tun.mq ? IFF_MULTI_QUEUE : 0)
                    | (framing == LINUX_VNET_HDR ? IFF_VNET_HDR : 0);
  u32 negotiated_offload_caps = framing == LINUX_VNET_HDR ? PRODUCT_VNET_CAP_ALL : 0U;
  for (u32 i = 0; i < tun.queues; ++i) {
    struct ifreq interface = {0};
    int fd = fds[i];
    if (ioctl(fd, TUNGETIFF, &interface) < 0 ||
        (interface.ifr_flags & (IFF_TUN | IFF_TAP | IFF_NO_PI | IFF_VNET_HDR |
                                IFF_MULTI_QUEUE | IFF_DETACH_QUEUE)) != expected)
      return 0;
    if (!i) memcpy(name, interface.ifr_name, IFNAMSIZ);
    else if (strncmp(name, interface.ifr_name, IFNAMSIZ)) return 0;
    if (framing == LINUX_VNET_HDR) {
#if defined(__linux__) && !defined(__ANDROID__)
      int size = 0, little = 1;
      if (ioctl(fd, TUNGETVNETHDRSZ, &size) || size != PRODUCT_VNET_HEADER ||
          ioctl(fd, TUNSETVNETLE, &little))
        return 0;
      const struct {
        unsigned long flags;
        u32 caps;
        const char *name;
      } offload_tiers[] = {
        { TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6,
          PRODUCT_VNET_CAP_ALL, "csum+tso+uso" },
        { TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6,
          PRODUCT_VNET_CAP_CSUM | PRODUCT_VNET_CAP_TSO4 | PRODUCT_VNET_CAP_TSO6,
          "csum+tso" },
        { TUN_F_CSUM, PRODUCT_VNET_CAP_CSUM, "csum" },
        { 0UL, 0U, "none" }
      };
      int offload_ok = 0;
      u32 queue_caps = 0U;
      for (size_t tier = 0; tier < sizeof(offload_tiers) / sizeof(offload_tiers[0]); ++tier) {
        if (ioctl(fd, TUNSETOFFLOAD, offload_tiers[tier].flags) == 0) {
          offload_ok = 1;
          queue_caps = offload_tiers[tier].caps;
          if (tier > 0)
            clib_warning("TUN queue %u (%s): TUNSETOFFLOAD degraded to %s (caps=0x%x)",
                         i, name, offload_tiers[tier].name, queue_caps);
          break;
        }
        if (errno != EINVAL && errno != EOPNOTSUPP)
          return 0;
      }
      if (!offload_ok)
        return 0;
      negotiated_offload_caps &= queue_caps;
#else
      return 0;
#endif
    }
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return 0;
    /* O_NONBLOCK belongs to the open file description, not the descriptor.
     * With reads stopped, reject dup/SCM_RIGHTS aliases of earlier queues. */
    if (i) {
      if (fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)) return 0;
      int distinct = 1;
      for (u32 j = 0; j < i; ++j) {
        int prior = fcntl(fds[j], F_GETFL);
        if (prior < 0 || !(prior & O_NONBLOCK)) distinct = 0;
      }
      if (!distinct) {
        (void)fcntl(fd, F_SETFL, flags);
        return 0;
      }
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC)) return 0;
  }
  if (offload_caps_out) *offload_caps_out = negotiated_offload_caps;
  return 1;
}

static int tun_attach(int *fds, tun_framing_t framing
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
                      , u32 uid, int uid_known
#endif
                      )
{
  if (tun.lanes[0].tun_fd >= 0 || __atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE)
      || (product_vpn_flow_stack_driver_enabled() && !product_vpn_flow_stack_driver_ready()))
    return 0;
  char name[IFNAMSIZ];
  u32 negotiated_offload_caps = 0U;
  if (!tun_validate_fds(fds, framing, name, &negotiated_offload_caps))
    return 0;
  tun.snapshot_interface = if_nametoindex(name);
  tun.framing = framing;
  tun.vnet_offload_caps = negotiated_offload_caps;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  tun.test_uid = uid_known ? uid : 0;
  tun.test_uid_known = uid_known;
#endif
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_lane_t *lane = &tun.lanes[i];
    lane->tun_fd = fds[i];
    clib_file_t file = {0};
    file.read_function = tun_read_ready;
    file.polling_thread_index = vlib_get_worker_thread_index(lane->origin_worker);
    file.file_descriptor = lane->tun_fd;
    file.description = format(0, "sakamoto-product-tun-%u%c", i, 0);
    lane->tun_file = clib_file_add(&file_main, &file);
    lane->tun_clib_file = clib_file_get(&file_main, lane->tun_file);
    lane->read_paused = TUN_READ_ACTIVE;
    fprintf(stderr, "s213 event=attach generation=%llu fd=%d interface=%s origin_thread=%u "
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      "uid_source=%s uid=%u "
#else
      "uid_source=UNAVAILABLE "
#endif
      "direct_egress_ready=0 framing=%u queue=%u\n",
      (unsigned long long)tun.generation, lane->tun_fd, name, file.polling_thread_index,
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
      uid_known ? "CONTROLLED_TEST_PROVIDER" : "UNAVAILABLE", uid,
#endif
      framing, i);
  }
  return 1;
}

static tun_result_t tun_totals(void)
{
  tun_result_t total = {0};
  for (u32 i = 0; i < tun.queues; ++i) total.errors += tun.lanes[i].errors;
  u32 limit = tun.mq ? tun.queues : (u32)tun.lanes[0].origin_worker + 1;
  if (limit > PRODUCT_VPP_MAX_FLOW_OWNERS) limit = PRODUCT_VPP_MAX_FLOW_OWNERS;
  for (u32 worker = 0; worker < limit; ++worker) {
    const tun_result_t *r = &results[worker];
    total.active_writers += __atomic_load_n(&r->active_writers, __ATOMIC_ACQUIRE);
    total.completed += r->completed;
    total.policy_drops += r->policy_drops;
    total.runtime_drops += r->runtime_drops;
    total.errors += r->errors;
    total.rejected += r->rejected;
    total.local += r->local;
    total.remote += r->remote;
    total.local_captures += r->local_captures;
    total.remote_handoffs += r->remote_handoffs;
    total.local_returns += r->local_returns;
    total.tun_write_attempts += r->tun_write_attempts;
    total.tun_writes += r->tun_writes;
    total.tun_write_failed += r->tun_write_failed;
    total.tun_write_short += r->tun_write_short;
    total.tun_write_eagain += r->tun_write_eagain;
    total.tun_write_error += r->tun_write_error;
    total.tun_write_bytes += r->tun_write_bytes;
    total.tun_write_large += r->tun_write_large;
    total.reject_replies_sent += r->reject_replies_sent;
    if (r->tun_write_max > total.tun_write_max) total.tun_write_max = r->tun_write_max;
  }
  return total;
}

/* Hot-swap the live RAW_IP TUN descriptor(s) under VPP worker barrier (e.g.
 * Android underlay/DNS switch re-establishing VpnService TUN) without tearing
 * down the VPP process, brokers, or active control IPC session. */
static int tun_reattach(int *fds)
{
  if (tun.stop_started || tun.graph_quiesced || tun.lanes[0].tun_fd < 0
      || tun.framing != RAW_IP || tun_totals().active_writers != 0)
    return 0;
  char name[IFNAMSIZ];
  u32 negotiated_offload_caps = 0U;
  if (!tun_validate_fds(fds, RAW_IP, name, &negotiated_offload_caps))
    return 0;
  __atomic_store_n(&tun.draining, 0, __ATOMIC_RELEASE);
  tun.snapshot_interface = if_nametoindex(name);
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_lane_t *lane = &tun.lanes[i];
    int old_fd = lane->tun_fd;
    u32 old_file = lane->tun_file;
    tun_pause_t prior_pause = lane->read_paused;
    /* clib_file_del_by_index unregisters epoll and closes old_fd. */
    tun_delete_read_file(lane);
    if (old_file == ~0U && old_fd >= 0) close(old_fd);
    lane->tun_fd = fds[i];
    clib_file_t file = {0};
    file.read_function = tun_read_ready;
    file.polling_thread_index = vlib_get_worker_thread_index(lane->origin_worker);
    file.file_descriptor = lane->tun_fd;
    file.description = format(0, "sakamoto-product-tun-%u%c", i, 0);
    lane->tun_file = clib_file_add(&file_main, &file);
    lane->tun_clib_file = clib_file_get(&file_main, lane->tun_file);
    lane->rx.remaining = 0;
    if (lane->capture.count >= TUN_PENDING) {
      if (lane->tun_clib_file)
        file_main.file_update(lane->tun_clib_file, UNIX_FILE_UPDATE_DELETE);
      lane->read_paused = TUN_PAUSE_PENDING_FULL;
      __atomic_store_n(&lane->read_paused_atomic, (u32)TUN_PAUSE_PENDING_FULL, __ATOMIC_RELEASE);
    } else if (prior_pause == TUN_PAUSE_NATIVE_BUFFER
               || prior_pause == TUN_PAUSE_PRIMARY_PRESSURE) {
      if (lane->tun_clib_file)
        file_main.file_update(lane->tun_clib_file, UNIX_FILE_UPDATE_DELETE);
      lane->read_paused = prior_pause;
      __atomic_store_n(&lane->read_paused_atomic, (u32)prior_pause, __ATOMIC_RELEASE);
    } else {
      lane->read_paused = TUN_READ_ACTIVE;
      __atomic_store_n(&lane->read_paused_atomic, (u32)TUN_READ_ACTIVE, __ATOMIC_RELEASE);
    }
    fprintf(stderr,
            "s213 event=reattach generation=%llu old_fd=%d new_fd=%d interface=%s origin_thread=%u queue=%u\n",
            (unsigned long long)tun.generation, old_fd, lane->tun_fd, name,
            file.polling_thread_index, i);
  }
  return 1;
}

static int tun_stop (void) {
  if (!tun.stop_started) {
    tun.stop_started = 1;
    __atomic_store_n(&tun.draining, 1, __ATOMIC_RELEASE);
    /* The barrier excludes active reads. A staged tail has no graph debt. */
    for (u32 i = 0; i < tun.queues; ++i) {
      tun_lane_t *lane = &tun.lanes[i];
      __atomic_store_n(&lane->primary_waiting, 0, __ATOMIC_RELEASE);
      lane->resume_pending = 0;
      lane->rx.remaining = 0;
      if (lane->tun_file != ~0U && !lane->read_paused)
        tun_pause_reads(tun.vm, lane, TUN_PAUSE_STOP);
      tun_capture_cache_drain(tun.vm, lane);
      if (lane->hold.pending) tun_credit_interrupt(lane);
    }
    tun.original_hold_until = 0; /* Release bounded validation backlog. */
    fprintf(stderr, "s302 event=tun_read_quiesced generation=%llu pending=%u buffers=%llu obligations=%llu\n",
      (unsigned long long)tun.generation, tun_pending_count(),
      (unsigned long long)product_packet_graph_buffer_debt(),
      (unsigned long long)product_packet_graph_obligation_debt());
  }
  if (!tun.graph_quiesced) {
    /* The original completion is the boundary at which owner-local HEV has
     * consumed or rejected every admitted TUN packet. Keep its transport
     * turns and native return admission live until that boundary. */
    (void)tun_drain_local_releases(&tun.lanes[0]);
    for (u32 i = 0; i < tun.queues; ++i)
      if (tun.lanes[i].hold.pending) return 1;
    if (tun_pending_count()) return 1;
    for (u32 i = 0; i < tun.queues; ++i)
      for (u32 word = 0; word < PRODUCT_VPN_PENDING_WORDS; ++word)
        if (tun.lanes[i].capture.occupied[word]) abort();
    tun.graph_quiesced = 1;
    clib_memset(return_hold_until, 0, sizeof(return_hold_until));
    product_vpn_flow_stack_driver_quiesce();
    for (u32 i = 0; i < active_owner_count(); ++i)
      tun_return_cache_drain(tun.vm, &returns[i]);
    product_packet_graph_quiesce(tun.vm);
    fprintf(stderr, "s302 event=graph_quiesced generation=%llu pending=0 buffers=%llu obligations=%llu\n",
      (unsigned long long)tun.generation,
      (unsigned long long)product_packet_graph_buffer_debt(),
      (unsigned long long)product_packet_graph_obligation_debt());
  }
  (void)tun_drain_local_releases(&tun.lanes[0]);
  for (u32 i = 0; i < active_owner_count(); ++i)
    if (product_vpn_return_credit_used(&returns[i].credit) ||
        !product_vpn_return_stamp_empty(&returns[i].stamps)) return 1;
  tun_result_t total = tun_totals();
  if (total.active_writers || tun_pending_count() || product_packet_graph_handoff_debt ()
      || product_packet_graph_buffer_debt ()
      || product_packet_graph_obligation_debt ()
      || product_packet_graph_completion_frame_debt ()
      || !product_vpn_flow_stack_driver_stopped()) return 1;
  u64 captured = 0, pregraph = 0;
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_lane_t *lane = &tun.lanes[i];
    tun_delete_read_file(lane);
    lane->tun_fd = -1;
    captured += lane->captured;
    pregraph += lane->pregraph_returns;
  }
  product_vpn_uid_resolver_stop ();
  product_network_snapshot_stop ();
  tun.snapshot_interface = 0;
  product_packet_graph_stop_external (tun.vm);
  fprintf (stderr, "s213 event=stop generation=%llu pending=0 buffers=0 frames=0 obligations=0 tun_fd=-1 captured=%llu completed=%llu pregraph_returns=%llu\n",
    (unsigned long long) tun.generation, (unsigned long long) captured,
    (unsigned long long) total.completed, (unsigned long long) pregraph);
  return 0;
}

static clib_error_t *tun_control_read (clib_file_t *file) {
  tun_control_t *client = uword_to_pointer (file->private_data, tun_control_t *);
  u8 payload[20];
  union { struct cmsghdr align; u8 bytes[CMSG_SPACE (4 * sizeof (int))]; } control = {0};
  struct iovec iov = { .iov_base = payload, .iov_len = sizeof (payload) };
  struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
    .msg_control = control.bytes, .msg_controllen = sizeof (control.bytes) };
  ssize_t length = recvmsg (client->fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
  if (length < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return 0;
  int fds[4], n_fds = 0;
  if (length >= 0) for (struct cmsghdr *c = CMSG_FIRSTHDR (&msg); c; c = CMSG_NXTHDR (&msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS || c->cmsg_len < CMSG_LEN (0)) continue;
    size_t count = (c->cmsg_len - CMSG_LEN (0)) / sizeof (int);
    for (size_t i = 0; i < count; ++i) {
      int fd; memcpy (&fd, (u8 *) CMSG_DATA (c) + i * sizeof (fd), sizeof (fd));
      if (n_fds < 4) fds[n_fds++] = fd; else close (fd);
    }
  }
  u32 magic = 0, command = 0, uid = 0; u64 generation = 0;
  if (length == sizeof (payload)) {
    memcpy (&magic, payload, 4); memcpy (&command, payload + 4, 4);
    memcpy (&generation, payload + 8, 8); memcpy (&uid, payload + 16, 4);
    magic = ntohl (magic); command = ntohl (command); uid = ntohl (uid);
    generation = clib_net_to_host_u64 (generation);
  }
  u32 result = 2;
  int reply_sent = 0;
  if (length == sizeof (payload) && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))
      && magic == TUN_CONTROL_MAGIC && generation == tun.generation) {
    vlib_worker_thread_barrier_sync (tun.vm);
    if ((command == TUN_CONTROL_ATTACH_UNKNOWN
#if defined(__linux__) && !defined(__ANDROID__)
         || command == TUN_CONTROL_ATTACH_LINUX_VNET
#endif
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
         || command == TUN_CONTROL_ATTACH
#endif
         ) && n_fds == tun.queues && uid != UINT32_MAX &&
          tun_attach(fds, command == TUN_CONTROL_ATTACH_LINUX_VNET ? LINUX_VNET_HDR : RAW_IP
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
           , uid, command == TUN_CONTROL_ATTACH
#endif
           )) {
      n_fds = 0; result = 0;
    } else if (command == TUN_CONTROL_REATTACH_UNKNOWN && n_fds == tun.queues
               && uid != UINT32_MAX && tun_reattach(fds)) {
      n_fds = 0; result = 0;
    } else if (command == TUN_CONTROL_STOP && n_fds == 0) result = tun_stop ();
    else if (command == TUN_CONTROL_BROKER && n_fds == 0) {
      int duplicate = fcntl(client->fd, F_DUPFD_CLOEXEC, 0);
      if (duplicate >= 0 && !product_vpn_flow_stack_driver_attach(duplicate, uid)) result = 0;
      /* The retained channel cannot emit broker requests before this ACK. */
      u32 reply = htonl(result);
      (void)send(client->fd, &reply, sizeof(reply), MSG_DONTWAIT | MSG_NOSIGNAL);
      reply_sent = 1;
    }
    else if (command == TUN_CONTROL_UID_BROKER && n_fds == 0) {
      int duplicate = fcntl(client->fd, F_DUPFD_CLOEXEC, 0);
      if (duplicate >= 0 && !product_vpn_uid_resolver_attach(duplicate, uid)) result = 0;
      u32 reply = htonl(result);
      (void)send(client->fd, &reply, sizeof(reply), MSG_DONTWAIT | MSG_NOSIGNAL);
      reply_sent = 1;
    }
    vlib_worker_thread_barrier_release (tun.vm);
  }
  for (int i = 0; i < n_fds; ++i) if (fds[i] >= 0) close (fds[i]);
  u32 reply = htonl (result);
  if (!reply_sent) (void) send (client->fd, &reply, sizeof (reply), MSG_DONTWAIT | MSG_NOSIGNAL);
  clib_file_del_by_index (&file_main, client->file);
  client->file = ~0U; client->fd = -1;
  return 0;
}

static clib_error_t *tun_control_accept (clib_file_t *file) {
  for (u32 budget = 0; budget < TUN_CONTROL_SLOTS; ++budget) {
    int fd = accept4 (file->file_descriptor, 0, 0, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) return 0;
    struct ucred peer; socklen_t size = sizeof (peer);
    if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) < 0 || peer.uid != geteuid ()) {
      close (fd); continue;
    }
    tun_control_t *client = 0;
    for (u32 i = 0; i < TUN_CONTROL_SLOTS; ++i) if (tun.controls[i].fd < 0) { client = &tun.controls[i]; break; }
    if (!client) { close (fd); continue; }
    client->fd = fd;
    clib_file_t entry = {0};
    entry.read_function = tun_control_read;
    entry.polling_thread_index = 0;
    entry.file_descriptor = fd;
    entry.private_data = pointer_to_uword (client);
    entry.description = format (0, "sakamoto-tun-control-client%c", 0);
    client->file = clib_file_add (&file_main, &entry);
  }
  return 0;
}

static int tun_option(const char *name)
{
  const char *value = getenv(name);
  return !value || strcmp(value, "0") != 0;
}

int product_vpn_tun_start (vlib_main_t *vm, u64 generation) {
  const char *runtime = getenv ("SAKAMOTO_VPP_RUNTIME_DIR");
  if (!product_vpn_tun_enabled () || !runtime || tun.enabled || !generation) return 0;
  if (!vm || !product_runtime_topology_valid (
        PRODUCT_TOPOLOGY_VPN,
        product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN),
        vlib_num_workers ())) return 0;
  product_runtime_topology_t topology = product_runtime_topology_current(PRODUCT_TOPOLOGY_VPN);
  u32 owners = active_owner_count();
  if (!owners || owners > PRODUCT_VPN_RETURN_WORKERS || tun_pending_count()) return 0;
  tun.mq = topology.tun_io_worker == UINT32_MAX;
  tun.queues = tun.mq ? topology.owner_count : 1;
  clib_memset(results, 0, sizeof(results));
  clib_memset(local_releases, 0, sizeof(local_releases));
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_lane_t *lane = &tun.lanes[i];
    clib_memset(lane, 0, sizeof(*lane));
    lane->origin_worker = tun.mq ? i : topology.tun_io_worker;
    /* Disjoint low-half token domains; the high bit belongs to returns.
     * Reserve the low eight bits for the unchanged rotating slot ledger. */
    lane->capture = (product_vpn_pending_slots_t){
      .generation = generation, .last_token = (u64)i << 61};
    lane->tun_file = ~0U;
    lane->tun_fd = -1;
    lane->start_quantum = 1;
    __atomic_store_n(&lane->primary_waiting, 0, __ATOMIC_RELEASE);
  }
  const char *local_opt = getenv("SAKAMOTO_PRODUCT_VPN_OWNER_LOCAL_RETURN");
  u64 all_mask = owners == 64 ? ~0ULL : ((1ULL << owners) - 1ULL);
  if (tun.mq || (local_opt && strcmp(local_opt, "0") == 0)) {
    tun.owner_local_return_mask = 0;
  } else if (local_opt && strcmp(local_opt, "all") == 0) {
    tun.owner_local_return_mask = all_mask;
  } else {
    int32_t owner_tids[PRODUCT_VPP_MAX_FLOW_OWNERS];
    int32_t io_tid = 0;
    for (u32 i = 0; i < owners; ++i) {
      u32 thread = vlib_get_worker_thread_index(i);
      owner_tids[i] = thread < vec_len(vlib_worker_threads) ? vlib_worker_threads[thread].lwp : 0;
    }
    u32 io_thread = vlib_get_worker_thread_index(tun.lanes[0].origin_worker);
    if (io_thread < vec_len(vlib_worker_threads))
      io_tid = vlib_worker_threads[io_thread].lwp;
    tun.owner_local_return_mask =
      product_runtime_topology_owner_local_return_mask(owners, owner_tids, io_tid);
  }
  tun.owner_local_return = tun.owner_local_return_mask != 0;
  tun.owner_local_spillover = !tun.mq && !(local_opt && strcmp(local_opt, "0") == 0) &&
                              tun_option("SAKAMOTO_PRODUCT_VPN_OWNER_LOCAL_SPILLOVER");
  tun.local_ingress_complete = !tun.mq && tun_option("SAKAMOTO_PRODUCT_VPN_LOCAL_INGRESS_COMPLETE");
  tun.admit_hold = !tun.mq && tun_option("SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD");
  tun.admit_hold_limit = PRODUCT_VPN_ADMIT_HOLD_LIMIT;
  const char *hold_limit = getenv("SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD_LIMIT");
  if (hold_limit && *hold_limit) {
    char *end = NULL;
    errno = 0;
    unsigned long parsed = strtoul(hold_limit, &end, 10);
    if (!errno && end && !*end && parsed >= 1 && parsed <= PRODUCT_VPN_ADMIT_HOLD_LIMIT)
      tun.admit_hold_limit = (u32)parsed;
  }
  tun.adaptive_alloc = tun_option("SAKAMOTO_PRODUCT_VPN_ADAPTIVE_ALLOC");
  tun.capture_buf_cache = tun_option("SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE");
  tun.return_buf_cache = tun_option("SAKAMOTO_PRODUCT_VPN_RETURN_BUF_CACHE");
  tun.capture_batch_limit = TUN_CAPTURE_BATCH_CAPACITY;
  for (u32 i = 0; i < active_owner_count(); ++i)
    {
      if (product_vpn_return_credit_init(&returns[i].credit, generation,
                                         PRODUCT_VPN_RETURN_CAPACITY)) return 0;
      clib_memset(&returns[i].stamps, 0, sizeof(returns[i].stamps));
      returns[i].stamps.generation = generation;
      returns[i].next_stamp_slot = 0;
      returns[i].next_token = 0;
      returns[i].spillover_active = 0;
      returns[i].spillover_entries = 0;
      returns[i].sequence_exhausted = 0;
      returns[i].cached_count = 0;
      returns[i].return_alloc_calls = 0;
      returns[i].return_alloc_buffers = 0;
      returns[i].zerocopy_returns = 0;
      returns[i].zerocopy_return_bytes = 0;
    }
  int n = snprintf (tun.path, sizeof (tun.path), "%s/tun-control.sock", runtime);
  if (n <= 0 || (size_t) n >= sizeof (tun.path)) return 0;
  int fd = socket (AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  struct sockaddr_un address = { .sun_family = AF_UNIX };
  memcpy (address.sun_path, tun.path, n + 1);
  if (bind (fd, (struct sockaddr *) &address, sizeof (address)) < 0 || listen (fd, 4) < 0) {
    close (fd); return 0;
  }
  if (!product_packet_graph_start_external (vm, generation,
        PRODUCT_ADAPTER_OBLIGATION_VPN_TUN)) {
    clib_warning ("VPN graph startup rejected before TUN capture");
    close (fd); unlink (tun.path); return 0;
  }
  if (!product_vpn_flow_stack_driver_start(vm, generation)) {
    product_packet_graph_stop_external(vm);
    close(fd); unlink(tun.path); return 0;
  }
  if (product_vpn_tun_product_mode()) product_vpn_uid_resolver_start(generation);
  product_network_snapshot_start (generation);
  tun.vm = vm; tun.generation = generation; tun.enabled = 1; tun.listener_fd = fd;
  for (u32 i = 0; i < TUN_CONTROL_SLOTS; ++i) tun.controls[i] = (tun_control_t){ .file = ~0U, .fd = -1 };
  clib_file_t entry = {0};
  entry.read_function = tun_control_accept;
  entry.polling_thread_index = 0; entry.file_descriptor = fd;
  entry.description = format (0, "sakamoto-tun-control%c", 0);
  tun.listener_file = clib_file_add (&file_main, &entry);
  return 1;
}

static clib_error_t *tun_capture_batch_cli(vlib_main_t *vm,
  unformat_input_t *input, vlib_cli_command_t *command) {
  u64 limit = 0;
  (void)command;
  if (!unformat(input, "%llu", &limit) || !limit ||
      limit > TUN_CAPTURE_BATCH_CAPACITY ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "expected capture submission limit 1..64");
  if (!tun.enabled || tun.lanes[0].tun_fd < 0 || tun.draining || tun.stop_started ||
      tun.graph_quiesced || tun_pending_count() || !product_packet_graph_enabled() ||
      product_packet_graph_obligation_debt() || product_packet_graph_buffer_debt() ||
      product_packet_graph_handoff_debt() || product_packet_graph_completion_frame_debt())
    return clib_error_return(0, "capture batch change requires an active empty VPN graph");
  /* The CLI worker barrier excludes an active callback and its stack batch.
   * Only indexes and bounded metadata remain here until this callback ends. */
  tun.capture_batch_limit = (u32)limit;
  vlib_cli_output(vm, "tun.capture_batch_configured generation=%llu limit=%u",
    (unsigned long long)tun.generation, tun.capture_batch_limit);
  return 0;
}
VLIB_CLI_COMMAND(product_tun_capture_batch_command, static) = {
  .path = "product tun capture-batch", .function = tun_capture_batch_cli,
};

static clib_error_t *tun_status (vlib_main_t *vm, unformat_input_t *input, vlib_cli_command_t *command) {
  (void) input; (void) command;
  if (tun_drain_local_releases(&tun.lanes[0]) &&
      tun.lanes[0].read_paused == TUN_PAUSE_PENDING_FULL)
    tun_credit_interrupt(&tun.lanes[0]);
  tun_result_t total = tun_totals();
  const tun_lane_t *lane = &tun.lanes[0];
  vlib_cli_output(vm, "tun.options owner_local_return=%u owner_local_mask=0x%llx owner_local_spillover=%u local_ingress_complete=%u admit_hold=%u adaptive_alloc=%u return_buf_cache=%u active_writers=%u",
    tun.owner_local_return, (unsigned long long)tun.owner_local_return_mask,
    tun.owner_local_spillover, tun.local_ingress_complete,
    tun.admit_hold, tun.adaptive_alloc, tun.return_buf_cache, total.active_writers);
  vlib_cli_output(vm, "tun.admit_hold retained=%llu retried=%llu overflowed=%llu drained_on_stop=%llu pending=%llu",
    (unsigned long long)lane->hold.retained, (unsigned long long)lane->hold.retried,
    (unsigned long long)lane->hold.overflowed, (unsigned long long)lane->hold.drained_on_stop,
    (unsigned long long)(lane->hold.retained - lane->hold.retried - lane->hold.drained_on_stop));
  u64 capture_batch_max = 0, capture_callback_max_ticks = 0;
  u32 pressure = 0, last_reads = 0, paused = 0;
  for (u32 i = 0; i < tun.queues; ++i) {
    const tun_lane_t *q = &tun.lanes[i];
    const tun_result_t *qr = &results[q->origin_worker];
    capture_batch_max = clib_max(capture_batch_max, q->capture_batch_max);
    capture_callback_max_ticks = clib_max(capture_callback_max_ticks, q->capture_callback_max_ticks);
    pressure |= q->admission_pressure;
    last_reads += q->last_read_count;
    paused |= !!q->read_paused;
    vlib_cli_output(vm, "tun.queue index=%u worker=%u captured=%llu local_captures=%llu remote_handoffs=%llu local_returns=%llu pending=%u staged=%u",
      i, q->origin_worker, (unsigned long long)q->captured,
      (unsigned long long)qr->local_captures, (unsigned long long)qr->remote_handoffs,
      (unsigned long long)qr->local_returns, q->capture.count, q->rx.remaining);
  }
  /* Workers are at the CLI barrier. Sum only configured queues. */
#define TOTAL(field) ({ unsigned long long sum = 0; \
  for (u32 q = 0; q < tun.queues; ++q) sum += tun.lanes[q].field; \
  sum; })
  vlib_cli_output(vm, "tun.vnet enabled=%u offload_caps=0x%x rx_envelopes=%llu rx_gso_tcp=%llu rx_gso_udp=%llu rx_segments_out=%llu rx_csum_normalized=%llu rx_malformed=%llu tx_gso_calls=%llu tx_gso_segments=%llu tx_gso_bytes=%llu tx_single_writes=%llu",
    tun.framing == LINUX_VNET_HDR, tun.vnet_offload_caps,
    TOTAL(rx_envelopes), TOTAL(rx_gso_tcp), TOTAL(rx_gso_udp),
    TOTAL(rx_segments_out), TOTAL(rx_csum_normalized), TOTAL(rx_malformed),
    TOTAL(tx_gso_calls), TOTAL(tx_gso_segments), TOTAL(tx_gso_bytes), TOTAL(tx_single_writes));
  vlib_cli_output(vm, "tun.mq queues=%u local_captures=%llu remote_handoffs=%llu local_returns=%llu",
    tun.queues, (unsigned long long)total.local_captures,
    (unsigned long long)total.remote_handoffs, (unsigned long long)total.local_returns);
  u64 packets = 0, submitted = 0, copy_calls = 0, copy_bytes = 0;
  u64 zerocopy_returns = 0, zerocopy_return_bytes = 0;
  for (u32 i = 0; i < active_owner_count(); ++i) {
    tun_return_owner_t *owner = &returns[i];
    vlib_cli_output(vm, "tun.owner_write owner=%u attempts=%llu succeeded=%llu failed=%llu bytes=%llu",
      i, (unsigned long long)results[i].tun_write_attempts, (unsigned long long)results[i].tun_writes,
      (unsigned long long)results[i].tun_write_failed, (unsigned long long)results[i].tun_write_bytes);
    packets += owner->packets; submitted += owner->submitted;
    copy_calls += owner->copy_calls; copy_bytes += owner->copy_bytes;
    zerocopy_returns += owner->zerocopy_returns;
    zerocopy_return_bytes += owner->zerocopy_return_bytes;
    vlib_cli_output(vm, "tun.return owner=%u generation=%llu capacity=%u in_use=%u packets=%llu submitted=%llu",
      i, (unsigned long long)owner->credit.generation, owner->credit.capacity,
      product_vpn_return_credit_used(&owner->credit),
      (unsigned long long)owner->packets, (unsigned long long)owner->submitted);
    vlib_cli_output(vm, "tun.return_batch owner=%u batches=%llu packets=%llu available=%u",
      i, (unsigned long long)owner->native_batches, (unsigned long long)owner->native_packets,
      product_vpn_tun_return_peek(i, tun.generation));
    vlib_cli_output(vm, "tun.return_watermarks owner=%u low=%u recovery=%u wake_armed=%u",
      i, PRODUCT_VPN_RETURN_LOW_WATERMARK, product_vpn_return_recovery_watermark(&owner->credit),
      __atomic_load_n(&owner->credit.wake_armed, __ATOMIC_ACQUIRE));
    vlib_cli_output(vm, "tun.return_detail owner=%u no_credit=%llu no_stamp=%llu no_buffer=%llu bytes=%llu large_packets=%llu max_bytes=%llu",
      i, (unsigned long long)owner->no_credit, (unsigned long long)owner->no_stamp,
      (unsigned long long)owner->no_buffer, (unsigned long long)owner->submitted_bytes,
      (unsigned long long)owner->large_packets, (unsigned long long)owner->packet_max);
    vlib_cli_output(vm, "tun.return_pressure owner=%u return_credit_peak=%u return_credit_empty_transitions=%llu return_credit_recoveries=%llu return_credit_sequence_exhausted=%llu spillover_entries=%llu spillover_active=%u",
      i, owner->credit.peak, (unsigned long long)owner->credit.empty_transitions,
      (unsigned long long)__atomic_load_n(&owner->credit.recoveries, __ATOMIC_RELAXED),
      (unsigned long long)owner->sequence_exhausted,
      (unsigned long long)owner->spillover_entries, owner->spillover_active);
    vlib_cli_output(vm, "tun.return_alloc owner=%u calls=%llu buffers=%llu cached=%u",
      i, (unsigned long long)owner->return_alloc_calls,
      (unsigned long long)owner->return_alloc_buffers, owner->cached_count);
  }
  vlib_cli_output(vm, "tun.write_size bytes=%llu large_packets=%llu max_bytes=%llu buffer_data_bytes=%u",
    (unsigned long long)total.tun_write_bytes, (unsigned long long)total.tun_write_large,
    (unsigned long long)total.tun_write_max, vlib_buffer_get_default_data_size(vm));
  vlib_cli_output (vm, "tun.transport unsupported=%llu unavailable=%llu",
    TOTAL(transport_unsupported), TOTAL(transport_unavailable));
  vlib_cli_output(vm, "tun.flow_stack enabled=%u ready=%u return_packets=%llu return_submitted=%llu write_attempts=%llu write_succeeded=%llu write_failed=%llu accepted_originals=%llu rejected_originals=%llu",
    product_vpn_flow_stack_driver_enabled(), product_vpn_flow_stack_driver_ready(),
    (unsigned long long)packets, (unsigned long long)submitted,
    (unsigned long long)total.tun_write_attempts, (unsigned long long)total.tun_writes,
    (unsigned long long)total.tun_write_failed, TOTAL(stack_accepted_originals),
    TOTAL(stack_rejected_originals));
  vlib_cli_output(vm, "tun.write_result short=%llu eagain=%llu error=%llu",
    (unsigned long long)total.tun_write_short,
    (unsigned long long)total.tun_write_eagain,
    (unsigned long long)total.tun_write_error);
  vlib_cli_output(vm, "tun.copies calls=%llu bytes=%llu zerocopy_returns=%llu zerocopy_bytes=%llu",
    (unsigned long long)copy_calls, (unsigned long long)copy_bytes,
    (unsigned long long)zerocopy_returns, (unsigned long long)zerocopy_return_bytes);
  vlib_cli_output(vm, "tun.capture_batch calls=%llu packets=%llu max=%llu limit=%u",
    TOTAL(capture_batch_calls),
    TOTAL(capture_batch_packets),
    (unsigned long long)capture_batch_max, tun.capture_batch_limit);
  f64 tick_to_ns = (vm && vm->clib_time.seconds_per_clock > 0.0)
    ? (vm->clib_time.seconds_per_clock * 1e9) : 1.0;
  u64 capture_callback_ns = (u64)((f64)TOTAL(capture_callback_ticks) * tick_to_ns);
  u64 capture_callback_max_ns = (u64)((f64)capture_callback_max_ticks * tick_to_ns);
  vlib_cli_output(vm, "tun.capture_io budget=%u callbacks=%llu budget_exits=%llu callback_ns=%llu callback_max_ns=%llu",
    TUN_CAPTURE_BUDGET, TOTAL(capture_callbacks),
    TOTAL(capture_budget_exits),
    (unsigned long long)capture_callback_ns,
    (unsigned long long)capture_callback_max_ns);
  vlib_cli_output(vm, "tun.capture_feedback admission_pressure=%u last_read_count=%u",
    pressure, last_reads);
  vlib_cli_output(vm, "tun.capture_capacity alloc_attempts=%llu alloc_failures=%llu read_pauses=%llu read_resumes=%llu read_paused=%u",
    TOTAL(capture_alloc_attempts),
    TOTAL(capture_alloc_failures),
    TOTAL(capture_read_pauses),
    TOTAL(capture_read_resumes), paused);
  vlib_cli_output(vm, "tun.capture_alloc calls=%llu buffers=%llu unused=%llu batch_limit=%u",
    TOTAL(capture_alloc_calls), TOTAL(capture_alloc_buffers),
    TOTAL(capture_alloc_unused), TUN_CAPTURE_ALLOC_BATCH);
  vlib_cli_output(vm, "tun.capture_pause pause_pending_full=%llu pause_next_slot_busy=%llu pause_native_buffer=%llu pause_primary_pressure=%llu",
    TOTAL(pause_pending_full), TOTAL(pause_next_slot_busy),
    TOTAL(pause_native_buffer), TOTAL(pause_primary_pressure));
  vlib_cli_output(vm, "tun.capture_resume resume_original_freed=%llu resume_return_freed=%llu resume_buffer_retry=%llu resume_credit_available=%llu resume_without_progress=%llu",
    TOTAL(resume_original_freed), TOTAL(resume_return_freed),
    TOTAL(resume_buffer_retry), TOTAL(resume_credit_available),
    TOTAL(resume_without_progress));
  vlib_cli_output (vm, "tun.status generation=%llu enabled=%u attached=%u fd=%d origin_worker=%u origin_thread=%u draining=%u captured=%llu submitted=%llu completed=%llu pending=%u policy_drops=%llu runtime_drops=%llu transport_unavailable=%llu pregraph_returns=%llu errors=%llu rejected=%llu local=%llu remote=%llu frames=%llu buffers=%llu obligations=%llu tun_writes=%llu reject_replies_sent=%llu nfq_verdicts=0 direct_egress_ready=0",
    (unsigned long long) tun.generation, tun.enabled, lane->tun_fd >= 0, lane->tun_fd,
    lane->origin_worker, vlib_get_worker_thread_index (lane->origin_worker),
    __atomic_load_n(&tun.draining, __ATOMIC_ACQUIRE),
    TOTAL(captured), TOTAL(submitted),
    (unsigned long long) total.completed, tun_pending_count(),
    (unsigned long long) total.policy_drops, (unsigned long long) total.runtime_drops,
    TOTAL(transport_unavailable), TOTAL(pregraph_returns),
    (unsigned long long) total.errors, (unsigned long long) total.rejected,
    (unsigned long long) total.local, (unsigned long long) total.remote,
    (unsigned long long) product_packet_graph_completion_frame_debt (),
    (unsigned long long) product_packet_graph_buffer_debt (),
    (unsigned long long) product_packet_graph_obligation_debt (),
    (unsigned long long) total.tun_writes,
    (unsigned long long) total.reject_replies_sent);
#undef TOTAL
  return 0;
}
VLIB_CLI_COMMAND (product_tun_status_command, static) = {
  .path = "show product tun", .function = tun_status,
};

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
static clib_error_t *tun_fault(vlib_main_t *vm, unformat_input_t *input,
                               vlib_cli_command_t *command)
{
  (void)command;
  tun_lane_t *lane = &tun.lanes[0];
  u32 after = 0;
  u32 owner_index = 0;
  (void)unformat(input, "owner %u", &owner_index);
  if (unformat(input, "capture-alloc %u", &after)) {
    if (!product_vpn_tun_enabled() || lane->tun_fd < 0 || tun.draining ||
        !after || after > 64 || lane->fault_capture_alloc_at ||
        unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
      return clib_error_return(0, "expected attached validation: capture-alloc <1..64>");
    lane->fault_capture_alloc_at = lane->capture_alloc_attempts + after;
    vlib_cli_output(vm, "tun.fault armed=capture-alloc after=%u at=%llu", after,
      (unsigned long long)lane->fault_capture_alloc_at);
    return NULL;
  }
  if (unformat(input, "pre-stop-draining")) {
    if (product_vpn_tun_product_mode() || !tun.enabled || lane->tun_fd < 0 ||
        tun.draining || tun.stop_started || lane->read_paused ||
        unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
      return clib_error_return(0, "expected attached validation before stop");
    /* Exercise the same state left by a fatal read or token exhaustion:
     * draining is set, while the read fd is still epoll-subscribed. */
    __atomic_store_n(&tun.draining, 1, __ATOMIC_RELEASE);
    for (u32 i = 0; i < tun.queues; ++i) tun_capture_cache_drain(vm, &tun.lanes[i]);
    vlib_cli_output(vm, "tun.fault armed=pre-stop-draining generation=%llu",
      (unsigned long long)tun.generation);
    return NULL;
  }
  if (product_vpn_tun_product_mode())
    return clib_error_return(0, "Flow Stack and write faults are unavailable in Product VPN mode");
  if (owner_index >= active_owner_count())
    return clib_error_return(0, "invalid return owner");
  tun_return_owner_t *owner = &returns[owner_index];
  u32 writer_worker = (tun.mq || tun_owner_local_allowed(owner_index))
    ? owner_index : (u32)tun.lanes[0].origin_worker;
  tun_result_t *writer = &results[writer_worker];
  int arm_write_fault = 0;
  u64 *target = NULL, current = 0;
  if (!product_vpn_tun_enabled() || !product_vpn_flow_stack_driver_ready())
    return clib_error_return(0, "HEV validation must be active");
  if (unformat(input, "output-alloc %u", &after)) {
    target = &owner->fault_allocate_at; current = owner->packets;
  } else if (unformat(input, "pre-accept %u", &after)) {
    target = &owner->fault_reject_at; current = owner->packets;
  } else if (unformat(input, "write-short %u", &after)) {
    target = &writer->fault_write_short_at; current = writer->tun_write_attempts; arm_write_fault = 1;
  } else if (unformat(input, "write-eagain %u", &after)) {
    target = &writer->fault_write_eagain_at; current = writer->tun_write_attempts; arm_write_fault = 1;
  } else if (unformat(input, "write %u", &after)) {
    target = &writer->fault_write_at; current = writer->tun_write_attempts; arm_write_fault = 1;
  } else if (unformat(input, "stale-output %u", &after)) {
    target = &owner->fault_stale_at; current = owner->output_calls;
  } else if (unformat(input, "input-reject %u", &after)) {
    if (unformat_check_input(input) != UNFORMAT_END_OF_INPUT ||
        product_vpn_flow_stack_driver_reject_after(owner_index, after))
      return clib_error_return(0, "invalid or already armed input fault");
    vlib_cli_output(vm, "tun.fault armed=input-reject after=%u", after);
    return NULL;
  }
  if (!target || !after || after > 64 || *target ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "expected output-alloc|pre-accept|write|write-short|write-eagain|input-reject|stale-output <1..64>");
  if (arm_write_fault && writer_worker != owner_index) {
    tun.owner_local_spillover = 0;
    owner->spillover_active = 0;
  }
  *target = current + after;
  vlib_cli_output(vm, "tun.fault armed=1 after=%u at=%llu", after, (unsigned long long)*target);
  return NULL;
}
VLIB_CLI_COMMAND(product_tun_fault_command, static) = {
  .path = "product tun fault", .function = tun_fault,
};

static clib_error_t *tun_return_hold(vlib_main_t *vm, unformat_input_t *input,
                                    vlib_cli_command_t *command)
{
  (void)command;
  if (product_vpn_tun_product_mode())
    return clib_error_return(0, "return hold is unavailable in Product VPN mode");
  u32 owner = ~0U, milliseconds = 0;
  if (!product_vpn_tun_enabled() || !product_vpn_flow_stack_driver_ready() ||
      tun.draining || !unformat(input, "%u %u", &owner, &milliseconds) ||
      owner >= active_owner_count() || milliseconds > 10000 ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "expected active validation: <owner> <0..10000 ms>");
  return_hold_until[owner] = milliseconds ? vlib_time_now(vm) + milliseconds * .001 : 0;
  vlib_cli_output(vm, "tun.return_hold owner=%u milliseconds=%u generation=%llu",
    owner, milliseconds, (unsigned long long)tun.generation);
  return 0;
}
VLIB_CLI_COMMAND(product_tun_return_hold_command, static) = {
  .path = "product tun return-hold", .function = tun_return_hold,
};

static clib_error_t *tun_original_hold(vlib_main_t *vm, unformat_input_t *input,
                                      vlib_cli_command_t *command)
{
  (void)command;
  u32 milliseconds = 0;
  if (product_vpn_tun_product_mode() || !product_vpn_tun_enabled() ||
      tun.lanes[0].tun_fd < 0 || tun.draining ||
      !unformat(input, "%u", &milliseconds) || milliseconds > 5000 ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "expected attached validation: <0..5000 ms>");
  tun.original_hold_until = milliseconds ? vlib_time_now(vm) + milliseconds * .001 : 0;
  vlib_cli_output(vm, "tun.original_hold milliseconds=%u generation=%llu",
    milliseconds, (unsigned long long)tun.generation);
  return 0;
}
VLIB_CLI_COMMAND(product_tun_original_hold_command, static) = {
  .path = "product tun original-hold", .function = tun_original_hold,
};

static clib_error_t *tun_stop_cli (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *command) {
  (void) input; (void) command;
  if (product_vpn_tun_product_mode())
    return clib_error_return (0, "TUN stop is unavailable in Product VPN mode");
  if (!tun.enabled) return clib_error_return (0, "TUN validation is inactive");
  int result = tun_stop ();
  vlib_cli_output (vm, "tun.stop result=%d pending=%u fd=%d", result, tun_pending_count(), tun.lanes[0].tun_fd);
  return 0;
}
VLIB_CLI_COMMAND (product_tun_stop_command, static) = {
  .path = "product tun stop", .function = tun_stop_cli,
};

#endif
static clib_error_t *tun_exit (vlib_main_t *vm) {
  if (!tun.enabled) return 0;
  /* VPP takes a permanent worker barrier before exit hooks. Normal STOP
   * already closed the drained TUN. On abrupt exit there can be no more
   * graph turns: leave the descriptor to process teardown, never recycle
   * its number while the generation still has live obligations. */
  for (u32 i = 0; i < tun.queues; ++i) {
    tun_capture_cache_drain(vm, &tun.lanes[i]);
    tun_delete_read_file(&tun.lanes[i]);
  }
  for (u32 i = 0; i < active_owner_count(); ++i)
    tun_return_cache_drain(vm, &returns[i]);
  if (tun.listener_file != ~0U) clib_file_del_by_index (&file_main, tun.listener_file);
  for (u32 i = 0; i < TUN_CONTROL_SLOTS; ++i)
    if (tun.controls[i].file != ~0U) clib_file_del_by_index (&file_main, tun.controls[i].file);
  unlink (tun.path);
  return 0;
}
VLIB_MAIN_LOOP_EXIT_FUNCTION (tun_exit);
