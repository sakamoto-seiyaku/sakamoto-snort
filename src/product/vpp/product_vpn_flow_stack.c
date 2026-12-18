/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_vpn_flow_stack_driver.h"
#include "product_flow_timeout.h"
#include "product_vpn_flow_stack_private.h"
#include "product_vpn_socket_broker.h"
#include "product_vpn_tun_adapter.h"
#include "product_packet_graph.h"
#include "product_root_dns_adapter.h"
#include <vlib/threads.h>
#include <vlib/file.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/resource.h>
#include <sys/timerfd.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#if (defined(__ANDROID__) && defined(__ANDROID_API__) && (__ANDROID_API__ >= 26)) || defined(__GLIBC__)
#include <malloc.h>
#endif
#ifdef SAKAMOTO_PRODUCT_ANDROID_PGO_GENERATE
extern int __llvm_profile_write_file(void) __attribute__((weak));
extern void __llvm_profile_reset_counters(void) __attribute__((weak));
static u32 pgo_stops_remaining;
#endif

typedef struct {
  product_vpn_flow_stack_t *stack;
  product_vpn_socket_broker_t broker;
  product_vpn_flow_stack_snapshot_t snapshot;
  uint64_t generation;
  uint64_t input_calls, reject_input_at;
  uint64_t hold_until_ms;
  uint64_t pending_since_ns, schedule_calls, ready_wakes, timer_wakes;
  uint64_t node_calls, empty_steps, timer_arms, ready_samples;
  uint64_t ready_delay_ns, ready_delay_max_ns, ready_delay_over_1ms;
  uint64_t step_ns, step_max_ns, step_over_1ms;
  uint64_t armed_deadline_ns, broker_drains, credit_wakes;
  uint64_t broker_ns, local_tcp_ns, return_flush_ns, hev_step_ns;
  uint64_t udp_drain_step_ns, tcp_progress_step_ns, mixed_step_ns, other_step_ns;
  uint64_t last_turn_ns, sparse_turns, broker_budget_hits, notified_tasks;
  uint64_t idle_since_ns, heap_purges;
  uint32_t index, credit_recovered, broker_budget, fixed_broker_budget;
  unsigned sparse;
  uint32_t pressure_active;
  unsigned high_input, busy_turns, broker_ready, had_sessions_since_purge;
  uint8_t *local_message;
  size_t local_capacity, local_length;
  uint64_t local_session;
  uint8_t *local_tcp_scratch;
  unsigned enabled, stop_requested, stopped, ready;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  unsigned trace;
#endif
  int timer_fd;
  u32 reactor_file, timer_file, broker_file;
  /* Valid only during this owner's synchronous native node invocation. */
  product_packet_graph_vpn_batch_t *output_batch;
  product_vpn_flow_stack_input_scope_t input_scope;
  uint8_t input_scope_active;
} product_vpn_stack_owner_t;

/* Fixed shard registry, not shared PCB/task state. The control plane creates
 * it before traffic; each worker subsequently drives only its own element. */
static product_vpn_stack_owner_t owners[PRODUCT_VPN_RETURN_WORKERS];
static u32 active_owner_count(void) { return product_packet_graph_worker_count(); }
static product_vpn_flow_stack_config_t limits = {
  .max_sessions = 256, .max_input_packets = 1024, .max_pbufs = 8192,
  .max_pcbs = 258, .max_sockets = 512,
  /* 200 passive closes/s for two MSLs plus the active population.
   * Tickets are not preallocated PCBs, task stacks or payload buffers. */
  .max_closing_pcbs = 24576,
  .max_packet_bytes = SAKAMOTO_PRODUCT_VPN_TUN_MTU,
  .task_stack_bytes = 32768,
  .broker_timeout_ms = 2500, .idle_timeout_ms = 60000,
};
static const product_vpn_flow_stack_return_available_fn return_available =
  product_vpn_tun_return_available;
extern vlib_node_registration_t product_vpn_flow_stack_input_node;

static u64 clock_ns(void)
{
  struct timespec time;
  if (clock_gettime(CLOCK_MONOTONIC, &time)) abort();
  return (u64)time.tv_sec * 1000000000 + time.tv_nsec;
}

static void schedule(vlib_main_t *vm)
{
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  /* Keep the release RMW even on coalesced publishes, but skip clock_ns()
   * whenever a pending timestamp is already published. */
  u64 first = __atomic_load_n(&owner->pending_since_ns, __ATOMIC_RELAXED);
  u64 now = first ? 0 : clock_ns();
  while (!__atomic_compare_exchange_n(&owner->pending_since_ns, &first,
                                      first ? first : (now ? now : (now = clock_ns())),
                                      0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    ;
  if (first) return;
  __atomic_fetch_add(&owner->schedule_calls, 1, __ATOMIC_RELAXED);
  vlib_node_set_interrupt_pending(vm, product_vpn_flow_stack_input_node.index);
}

uint32_t product_vpn_flow_stack_pressure_active(uint32_t index, uint64_t generation)
{
  if (index >= active_owner_count()) return 0;
  product_vpn_stack_owner_t *owner = &owners[index];
  if (!__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE) ||
      owner->generation != generation ||
      __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return 0;
  return __atomic_load_n(&owner->pressure_active, __ATOMIC_ACQUIRE);
}

void product_vpn_flow_stack_driver_return_recovered(uint32_t index, uint64_t generation)
{
  if (index >= active_owner_count()) return;
  product_vpn_stack_owner_t *owner = &owners[index];
  if (!__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE) ||
      owner->generation != generation ||
      __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return;
  __atomic_store_n(&owner->credit_recovered, 1, __ATOMIC_RELEASE);
  __atomic_fetch_add(&owner->credit_wakes, 1, __ATOMIC_RELAXED);
  schedule(vlib_get_main_by_index(vlib_get_worker_thread_index(index)));
}

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
static u64 clock_ms(void)
{
  struct timespec time;
  if (clock_gettime(CLOCK_MONOTONIC, &time)) abort();
  return (u64)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}
#endif

static void arm_timer(product_vpn_stack_owner_t *owner, int timeout_ms, u64 now_ns)
{
  /* HEV reports remaining whole monotonic milliseconds, not a duration
   * to restart at every turn. Zero means due now; an all-zero arm disarms. */
  u64 deadline = 0;
  if (timeout_ms > 0) deadline = (now_ns / 1000000 + (u64)timeout_ms) * 1000000;
  else if (!timeout_ms) deadline = now_ns ? now_ns : 1;
  if (deadline == owner->armed_deadline_ns) return;
  /* Coalesce sliding long-horizon idle timers (e.g. 60s UDP idle advancing
   * 1 ms per packet) while keeping tighter deadlines and disarms immediate. */
  if (deadline && owner->armed_deadline_ns &&
      deadline > owner->armed_deadline_ns &&
      owner->armed_deadline_ns > now_ns &&
      owner->armed_deadline_ns - now_ns > UINT64_C(50000000) &&
      deadline - owner->armed_deadline_ns <= UINT64_C(1000000000))
    return;
  struct itimerspec timer = {0};
  timer.it_value.tv_sec = deadline / 1000000000;
  timer.it_value.tv_nsec = deadline % 1000000000;
  if (timerfd_settime(owner->timer_fd, TFD_TIMER_ABSTIME, &timer, NULL)) abort();
  owner->armed_deadline_ns = deadline;
  ++owner->timer_arms;
}

enum { STACK_REACTOR, STACK_TIMER, STACK_BROKER };

static clib_error_t *read_ready(clib_file_t *file)
{
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vlib_get_thread_index())];
  if (file->private_data == STACK_TIMER) {
    u64 expirations;
    if (read(file->file_descriptor, &expirations, sizeof(expirations)) == sizeof(expirations)) {
      owner->armed_deadline_ns = 0;
      ++owner->timer_wakes;
    }
  } else {
    if (file->private_data == STACK_BROKER) owner->broker_ready = 1;
    else if (owner->stack) product_vpn_flow_stack_mark_reactor_ready(owner->stack);
    ++owner->ready_wakes;
  }
  schedule(vlib_get_main());
  return NULL;
}

static u32 subscribe(int original, int source, u32 owner_index)
{
  /* VPP owns this subscription reference. The HEV/broker/driver retains its
   * own original, so an error-close cannot invalidate VPP's file registry. */
  int fd = fcntl(original, F_DUPFD_CLOEXEC, 0);
  if (fd < 0) return ~0U;
  clib_file_t file = {.file_descriptor = fd,
    .polling_thread_index = vlib_get_worker_thread_index(owner_index),
    .private_data = source, .read_function = read_ready, .error_function = read_ready,
    .description = format(0, "product-flow-stack-%s%c",
      source == STACK_TIMER ? "timer" : source == STACK_BROKER ? "broker" : "ready", 0)};
  return clib_file_add(&file_main, &file);
}

static void unsubscribe(u32 *file)
{
  if (*file != ~0U) clib_file_del_by_index(&file_main, *file);
  *file = ~0U;
}

static product_vpn_flow_stack_output_result_t output(void *opaque,
  const product_vpn_flow_stack_span_t *spans, unsigned count, size_t total,
  const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t epoch,
  uint64_t flow_incarnation, uint64_t transport_session)
{
  product_vpn_stack_owner_t *owner = opaque;
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE))
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  return product_vpn_tun_submit_return(vlib_get_main(), owner->output_batch,
                                       spans, count, total,
                                       platform, generation, serial, epoch,
                                       flow_incarnation, transport_session);
}

static unsigned acquire_return_bufs(void *opaque, unsigned want,
                                    product_vpn_flow_stack_return_buf_t *out)
{
  product_vpn_stack_owner_t *owner = opaque;
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return 0;
  product_vpn_tun_return_buf_t tmp[16];
  if (want > 16U) want = 16U;
  unsigned got = product_vpn_tun_acquire_return_bufs(vlib_get_main(), want, tmp);
  for (unsigned i = 0; i < got; ++i)
    out[i] = (product_vpn_flow_stack_return_buf_t){
      tmp[i].bi, tmp[i].base, tmp[i].headroom, tmp[i].max_payload};
  return got;
}

static void release_return_bufs(void *opaque, const uint32_t *handles, unsigned count)
{
  (void)opaque;
  product_vpn_tun_release_return_bufs(vlib_get_main(), handles, count);
}

static product_vpn_flow_stack_output_result_t output_zerocopy(void *opaque,
  uint32_t handle, uint16_t data_offset, uint16_t total,
  const product_platform_packet_facts_t *platform,
  uint64_t generation, uint64_t serial, uint64_t epoch,
  uint64_t flow_incarnation, uint64_t transport_session)
{
  product_vpn_stack_owner_t *owner = opaque;
  vlib_main_t *vm = vlib_get_main();
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) {
    product_vpn_tun_release_return_bufs(vm, &handle, 1U);
    return PRODUCT_VPN_FLOW_STACK_OUTPUT_REJECTED;
  }
  return product_vpn_tun_submit_return_zerocopy(vm, owner->output_batch,
                                                handle, data_offset, total,
                                                platform, generation, serial, epoch,
                                                flow_incarnation, transport_session);
}

static int retain_input_buf(void *opaque, uint32_t handle)
{
  (void)opaque;
  vlib_main_t *vm = vlib_get_main();
  vlib_buffer_t *b = vlib_get_buffer(vm, handle);
  if (PREDICT_FALSE(clib_atomic_load_acq_n(&b->ref_count) >= 250)) return 0;
  clib_atomic_add_fetch(&b->ref_count, 1);
  return 1;
}

static void release_input_bufs(void *opaque, const uint32_t *handles, unsigned count)
{
  (void)opaque;
  if (!count) return;
  vlib_main_t *vm = vlib_get_main();
  /* Acquire-synchronize with any cross-thread ref_count decrement (when
   * local_ingress_complete==0 or on trace/fragment packets freed by tun_io).
   * Bulk-free only when all buffers are exclusively owned (ref_count==1);
   * fall back to one-by-one atomic decrement for any still-shared buffer. */
  int all_exclusive = 1;
  for (unsigned i = 0; i < count; ++i) {
    if (clib_atomic_load_acq_n(&vlib_get_buffer(vm, handles[i])->ref_count) != 1U)
      all_exclusive = 0;
  }
  if (all_exclusive) {
    vlib_buffer_free(vm, (u32 *)handles, count);
  } else {
    for (unsigned i = 0; i < count; ++i) {
      u32 bi = handles[i];
      vlib_buffer_free(vm, &bi, 1U);
    }
  }
  product_vpn_tun_trim_owner_buffer_cache(vm);
}

static int return_buf_busy(void *opaque, uint32_t handle)
{
  (void)opaque;
  vlib_main_t *vm = vlib_get_main();
  vlib_buffer_t *b = vlib_get_buffer(vm, handle);
  return clib_atomic_load_acq_n(&b->ref_count) > 1U;
}

static u8 direct_auth_enabled = 1;
static u8 udp_zerocopy_enabled = 1;
static u8 tcp_zerocopy_enabled = 1;
static u32 rx_zc_owner_cap = 0;
static u32 tcp_zc_owner_cap = 0;

static int request(void *opaque, uint64_t generation, uint64_t session, int fd)
{
  product_vpn_stack_owner_t *owner = opaque;
  return product_vpn_socket_broker_request(&owner->broker, generation, session, fd);
}

static int request_batch(void *opaque, uint64_t generation,
                         const uint64_t *sessions, const int *fds, unsigned count)
{
  product_vpn_stack_owner_t *owner = opaque;
  return product_vpn_socket_broker_request_batch(&owner->broker, generation, sessions, fds, count);
}

static void direct_bound(void *opaque, uint64_t generation, uint64_t session,
                         uint64_t epoch, uint32_t context, int known)
{
  (void)opaque;
  if (!(session & (UINT64_C(1) << 62)))
    product_packet_graph_dns_transport_bound(vlib_get_main(), generation, session, epoch, context, known);
}

static int reply(void *opaque, uint64_t generation, uint64_t session, unsigned error,
                 uint64_t epoch, uint32_t context, int known)
{
  product_vpn_stack_owner_t *owner = opaque;
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return -1;
  if (session & (UINT64_C(1) << 63))
    return product_root_dns_vpn_authorized(vlib_get_main(), generation,
      session & ~(UINT64_C(1) << 63), error, epoch, context, known);
  int result = product_vpn_flow_stack_broker_complete(owner->stack,
      generation, session, error, epoch, context, known);
  if (!result && !error && !(session & (UINT64_C(1) << 62)))
    product_packet_graph_dns_transport_bound(vlib_get_main(), generation, session, epoch, context, known);
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (owner->trace)
    fprintf(stderr, "s237 event=broker_reply thread=%u tls=%u generation=%llu session=%llu success=%d epoch=%llu context=%u known=%d result=%d error=%u\n",
      vlib_get_main()->thread_index, vlib_get_thread_index(),
      (unsigned long long)generation, (unsigned long long)session, error == 0,
      (unsigned long long)epoch, context, known, result, error);
#endif
  return result;
}

static int invalidate(void *opaque, uint64_t generation, uint64_t epoch)
{
  product_vpn_stack_owner_t *owner = opaque;
  product_root_dns_vpn_invalidate(vlib_get_main(), generation, epoch);
  int result = product_vpn_flow_stack_invalidate_underlay(owner->stack, generation, epoch);
  fprintf(stderr, "s243 event=underlay_invalidation thread=%u tls=%u owner=%u generation=%llu epoch=%llu result=%d\n",
    vlib_get_main()->thread_index, vlib_get_thread_index(), owner->index,
    (unsigned long long)generation, (unsigned long long)epoch, result);
  return result;
}

static int underlay_config(void *opaque, uint64_t generation, uint32_t mode,
                           uint64_t epoch, uint64_t net_handle,
                           uint32_t context, int known)
{
  product_vpn_stack_owner_t *owner = opaque;
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return -1;
  uint32_t effective_mode = direct_auth_enabled ? mode : PRODUCT_VPN_BROKER_DIRECT_BROKER_ONLY;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (owner->broker.fault_request_at) effective_mode = PRODUCT_VPN_BROKER_DIRECT_BROKER_ONLY;
#endif
  return product_vpn_flow_stack_set_direct_underlay(
    owner->stack, generation, effective_mode,
    effective_mode ? epoch : 0, effective_mode == 2U ? net_handle : 0,
    context, known);
}

static void local_udp(void *opaque, uint64_t generation, uint64_t session,
  const uint8_t *message, size_t length)
{
  product_vpn_stack_owner_t *owner = opaque;
  if (generation != owner->generation || !owner->local_message || length > owner->local_capacity) return;
  memcpy(owner->local_message, message, length);
  owner->local_length = length; owner->local_session = session;
}
static void local_tcp_done(void *opaque,uint64_t generation,uint64_t session,uint64_t token,int success)
{ (void)opaque;product_root_dns_vpn_tcp_done(vlib_get_main(),generation,session,token,success); }
static int local_tcp_output(void *opaque,uint64_t generation,uint64_t session,uint64_t token,int begin)
{ (void)opaque;return product_root_dns_vpn_tcp_output(vlib_get_main(),generation,session,token,begin); }
static int local_tcp_drain(product_vpn_stack_owner_t *owner, u64 deadline_ns)
{
  if (!owner->local_tcp_scratch) {
    owner->local_tcp_scratch = malloc(65535);
    if (!owner->local_tcp_scratch) return 1;
  }
  uint8_t *message = owner->local_tcp_scratch;
  for(unsigned budget=0;budget<129;++budget) {
    uint64_t session=0,token=0;size_t length=0;
    int result=product_vpn_flow_stack_local_tcp_next(owner->stack,owner->generation,&session,&token,message,65535,&length);
    if(result<=0)return 0;
    product_root_dns_vpn_tcp_query(vlib_get_main(),owner->generation,session,token,message,length);
    if (deadline_ns && clock_ns() >= deadline_ns) return 1;
  }
  return 1;
}
static void local_close(void *opaque, uint64_t generation, uint64_t session)
{
  (void)opaque;
  product_root_dns_vpn_session_end(vlib_get_main(), generation, session);
}

static void trace(void *opaque, const char *event, uint64_t serial,
                  uint64_t session, uintptr_t object, size_t bytes,
                  int result, unsigned kind)
{
  product_vpn_stack_owner_t *owner = opaque;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (!owner->trace && strcmp(event, "uid_conflict")) return;
#else
  if (strcmp(event, "uid_conflict")) return;
#endif
  fprintf(stderr, "s237 event=%s thread=%u tls=%u owner=%u generation=%llu serial=%llu session=%llu object=%llx bytes=%zu result=%d kind=%u\n",
    event, vlib_get_main()->thread_index, vlib_get_thread_index(),
    owner->index,
    (unsigned long long)owner->generation, (unsigned long long)serial,
    (unsigned long long)session, (unsigned long long)object, bytes, result, kind);
}

/* Unset retains the latency-aware 8/16/32 ramp. A fixed arm also pins the
 * first drain of each burst, before there is evidence of a full batch. */
static int configure_broker_budget(product_vpn_stack_owner_t *owner)
{
  const char *value = getenv("SAKAMOTO_PRODUCT_VPN_BROKER_DRAIN_BUDGET");
  if (!value) owner->fixed_broker_budget = 0;
  else if (!strcmp(value, "8")) owner->fixed_broker_budget = 8;
  else if (!strcmp(value, "16")) owner->fixed_broker_budget = 16;
  else if (!strcmp(value, "32")) owner->fixed_broker_budget = 32;
  else return 0;
  owner->broker_budget = owner->fixed_broker_budget ? owner->fixed_broker_budget : 8;
  return 1;
}

static int start_owner(uint64_t generation, u32 index)
{
  product_vpn_stack_owner_t *owner = &owners[index];
  product_vpn_flow_stack_config_t config = limits;
  if (product_vpn_tun_product_mode()) {
    /* A bidirectional UDP FlowEntry expires after 30 s. Retire its HEV
     * socket before that deadline so the next packet cannot encounter an
     * old session carrying the previous FlowEntry incarnation. The guard
     * allows the owner timer turn to run before the FlowEntry deadline. */
    u64 minimum_flow_ms =
      product_flow_timeout_us(PRODUCT_CT_TIMEOUT_OTHER_BIDIR) / 1000;
    if (minimum_flow_ms <= 5000 || minimum_flow_ms > UINT32_MAX) return 0;
    config.idle_timeout_ms = (u32)(minimum_flow_ms - 5000);
  }
  owner->index = index;
  owner->generation = generation;
  owner->high_input = owner->busy_turns = owner->broker_ready = 0;
  config.pressure_active = &owner->pressure_active;
  owner->credit_recovered = 0;
  if (!configure_broker_budget(owner)) return 0;
  owner->last_turn_ns = 0;
  owner->armed_deadline_ns = UINT64_MAX;
  owner->idle_since_ns = 0;
  owner->had_sessions_since_purge = 0;
  owner->heap_purges = 0;
  owner->broker.fd = -1;
  owner->timer_fd = -1;
  owner->reactor_file = owner->timer_file = owner->broker_file = ~0U;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  const char *tracing = getenv("SAKAMOTO_PRODUCT_VPN_HEV_TRACE");
  owner->trace = tracing && !strcmp(tracing, "1");
#endif
  config.generation = generation;
  config.owner_index = index;
  config.return_available = return_available;
  config.tcp_push_per_round = product_vpn_tun_vnet_enabled;
  config.output = output; config.broker = request;
  if (udp_zerocopy_enabled) {
    config.acquire_return_bufs = acquire_return_bufs;
    config.release_return_bufs = release_return_bufs;
    config.output_zerocopy = output_zerocopy;
    config.retain_input_buf = retain_input_buf;
    config.release_input_bufs = release_input_bufs;
    config.rx_zc_borrow_cap = rx_zc_owner_cap;
    if (tcp_zerocopy_enabled && tcp_zc_owner_cap) {
      config.retain_return_buf = retain_input_buf;
      config.return_buf_busy = return_buf_busy;
      config.tx_zc_borrow_cap = tcp_zc_owner_cap;
      config.tcp_zc_enabled = 1U;
    }
  }
  config.broker_batch = request_batch; config.direct_bound = direct_bound;
  config.trace = trace; config.opaque = owner;
  config.local_udp = local_udp; config.local_close = local_close;
  config.local_tcp_done=local_tcp_done;config.local_tcp_output=local_tcp_output;
  owner->stack = product_vpn_flow_stack_create(&config);
  if (!owner->stack) return 0;
  owner->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
  if (owner->timer_fd >= 0) {
    owner->timer_file = subscribe(owner->timer_fd, STACK_TIMER, index);
    owner->reactor_file = subscribe(product_vpn_flow_stack_poll_fd(owner->stack), STACK_REACTOR, index);
  }
  if (owner->timer_fd < 0 || owner->timer_file == ~0U || owner->reactor_file == ~0U) {
    unsubscribe(&owner->timer_file); unsubscribe(&owner->reactor_file);
    if (owner->timer_fd >= 0) close(owner->timer_fd);
    product_vpn_flow_stack_quiesce(owner->stack);
    product_vpn_flow_stack_step(owner->stack, 8, 200);
    if (product_vpn_flow_stack_close(owner->stack)) abort();
    owner->stack = NULL;
    return 0;
  }
  owner->enabled = 1;
  return 1;
}

int product_vpn_flow_stack_driver_start(vlib_main_t *vm, uint64_t generation)
{
  const char *enabled = getenv("SAKAMOTO_PRODUCT_VPN_HEV");
  if (!enabled || strcmp(enabled, "1")) return 1;
  if (!vm || vm->thread_index || !generation ||
      !active_owner_count() || active_owner_count() > PRODUCT_VPN_RETURN_WORKERS) return 0;
  /* Capture reads need spare space to detect a potentially truncated packet. */
  if (vlib_buffer_get_default_data_size(vm) <= limits.max_packet_bytes) return 0;
  for (u32 i = 0; i < active_owner_count(); ++i)
    if (owners[i].enabled) return 0;
  const char *tiered = getenv("SAKAMOTO_PRODUCT_VPN_TCP_TIERED_RING");
  const char *direct = getenv("SAKAMOTO_PRODUCT_VPN_DIRECT_CONNECT");
  const char *direct_auth = getenv("SAKAMOTO_PRODUCT_VPN_DIRECT_AUTH");
  const char *segment = getenv("SAKAMOTO_PRODUCT_VPN_UDP_SEGMENT");
  const char *reactor_hint = getenv("SAKAMOTO_PRODUCT_VPN_REACTOR_HINT");
  const char *tcp_pool = getenv("SAKAMOTO_PRODUCT_VPN_TCP_SOCKET_POOL");
  const char *tcp_rcvbuf = getenv("SAKAMOTO_PRODUCT_VPN_TCP_RCVBUF_BYTES");
  const char *udp_zc = getenv("SAKAMOTO_PRODUCT_VPN_UDP_ZEROCOPY");
  const char *tcp_zc = getenv("SAKAMOTO_PRODUCT_VPN_TCP_ZEROCOPY");
  const char *trusted_rx_csum = getenv("SAKAMOTO_PRODUCT_VPN_TRUSTED_RX_CSUM");
  if (tiered && strcmp(tiered, "0") && strcmp(tiered, "1")) return 0;
  if (direct && strcmp(direct, "0") && strcmp(direct, "1")) return 0;
  if (direct_auth && strcmp(direct_auth, "0") && strcmp(direct_auth, "1")) return 0;
  if (segment && strcmp(segment, "0") && strcmp(segment, "1")) return 0;
  if (reactor_hint && strcmp(reactor_hint, "0") && strcmp(reactor_hint, "1")) return 0;
  if (udp_zc && strcmp(udp_zc, "0") && strcmp(udp_zc, "1")) return 0;
  if (tcp_zc && strcmp(tcp_zc, "0") && strcmp(tcp_zc, "1")) return 0;
  if (trusted_rx_csum && strcmp(trusted_rx_csum, "0") && strcmp(trusted_rx_csum, "1")) return 0;
  direct_auth_enabled = !direct_auth || *direct_auth == '1';
  udp_zerocopy_enabled = !udp_zc || *udp_zc == '1';
  tcp_zerocopy_enabled = !tcp_zc || *tcp_zc == '1';
  rx_zc_owner_cap = 0U;
  tcp_zc_owner_cap = 0U;
  if (udp_zerocopy_enabled && vm->buffer_main) {
    u8 bpi = vlib_buffer_pool_get_default_for_numa(vm, vm->numa_node);
    vlib_buffer_pool_t *bp = vlib_get_buffer_pool(vm, bpi);
    u32 total_bufs = bp ? bp->n_buffers : 0U;
    u32 owners_n = active_owner_count();
    if (total_bufs >= 512U && owners_n) {
      u32 rcap = total_bufs / (4U * owners_n);
      if (rcap > 128U) rcap = 128U;
      rx_zc_owner_cap = rcap;
    }
    if (tcp_zerocopy_enabled && total_bufs >= 1024U && owners_n) {
      u32 cap = total_bufs / (2U * owners_n);
      if (cap > 256U) cap = 256U;
      tcp_zc_owner_cap = cap;
    }
  }
  u32 pool_cap = 16;
  if (tcp_pool) {
    char *end = NULL;
    if (*tcp_pool < '0' || *tcp_pool > '9') return 0;
    errno = 0;
    unsigned long parsed = strtoul(tcp_pool, &end, 10);
    if (errno || !end || *end != '\0' || parsed > 32UL) return 0;
    pool_cap = (u32)parsed;
  }
  if (pool_cap) {
    u32 owners_n = active_owner_count();
    u32 max_total = 128U / (owners_n ? owners_n : 1U);
    if (pool_cap > max_total) pool_cap = max_total;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
      rlim_t budget = rl.rlim_cur / (rlim_t)(16U * (owners_n ? owners_n : 1U));
      if (pool_cap > budget) pool_cap = (u32)budget;
    }
  }
  /* Cap upstream Direct TCP SO_RCVBUF at 256 KiB (Linux doubles to 512 KiB
   * sk_rcvbuf = 2x the 256 KiB Direct TCP ring). Prevents 64+ concurrent
   * upstream sockets from autotuning to 2-8 MiB each and triggering Android
   * tcp_mem pruning/SACK reneging storms, while keeping 3.5+ Gbps single-flow
   * loopback & >100 Mbps 40 ms WAN headroom. 0 disables; valid [16384..4194304]. */
  u32 rcvbuf_bytes = 262144U;
  if (tcp_rcvbuf) {
    char *end = NULL;
    if (*tcp_rcvbuf < '0' || *tcp_rcvbuf > '9') return 0;
    errno = 0;
    unsigned long parsed = strtoul(tcp_rcvbuf, &end, 10);
    if (errno || !end || *end != '\0' || parsed > 4194304UL ||
        (parsed != 0UL && parsed < 16384UL))
      return 0;
    rcvbuf_bytes = (u32)parsed;
  }
  limits.tcp_tiered_ring = !tiered || *tiered == '1';
  limits.direct_connect = !direct || *direct == '1';
  limits.udp_segment = !segment || *segment == '1';
  limits.reactor_hint = !reactor_hint || *reactor_hint == '1';
  limits.tcp_socket_pool_size = pool_cap;
  limits.tcp_rcvbuf_bytes = rcvbuf_bytes;
  limits.trusted_rx_checksum = (!trusted_rx_csum || *trusted_rx_csum == '1') ? 1U : 0U;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  /* Validation may reduce real startup limits, never resize live storage or
   * enlarge the development baseline. Owners retain independent quotas. */
  const char *configured = getenv("SAKAMOTO_PRODUCT_VPN_HEV_LIMITS");
  if (configured && *configured) {
    u32 values[5], maximum[] = {256, 258, 256, 1024, 8192};
    const char *cursor = configured;
    if (!product_vpn_tun_enabled()) return 0;
    for (unsigned i = 0; i < 5; ++i) {
      char *end;
      if (*cursor < '0' || *cursor > '9') return 0;
      errno = 0;
      unsigned long value = strtoul(cursor, &end, 10);
      if (errno || !value || value > maximum[i] || (i == 1 && value < 3) ||
          (i < 4 ? *end != ',' : *end != '\0')) return 0;
      values[i] = (u32)value;
      cursor = end + (i < 4);
    }
    limits.max_sessions = values[0]; limits.max_pcbs = values[1];
    limits.max_sockets = values[2]; limits.max_input_packets = values[3];
    limits.max_pbufs = values[4];
    if (limits.max_sockets < 32) limits.tcp_socket_pool_size = 0;
  }
#endif
  for (u32 i = 0; i < active_owner_count(); ++i) {
    if (start_owner(generation, i)) continue;
    /* No worker has adopted a shard yet: roll back the whole startup under
     * the barrier, rather than silently running a smaller worker layout. */
    for (u32 j = 0; j < i; ++j) {
      product_vpn_stack_owner_t *owner = &owners[j];
      unsubscribe(&owner->reactor_file); unsubscribe(&owner->timer_file);
      close(owner->timer_fd); owner->timer_fd = -1;
      product_vpn_flow_stack_quiesce(owner->stack);
      product_vpn_flow_stack_step(owner->stack, 8, 200);
      if (product_vpn_flow_stack_close(owner->stack)) abort();
      free(owner->local_tcp_scratch);
      owner->local_tcp_scratch = NULL;
      owner->stack = NULL; owner->enabled = 0;
    }
    return 0;
  }
#ifdef SAKAMOTO_PRODUCT_ANDROID_PGO_GENERATE
  __atomic_store_n(&pgo_stops_remaining, active_owner_count(), __ATOMIC_RELEASE);
#endif
  for (u32 i = 0; i < active_owner_count(); ++i) {
    vlib_main_t *worker = vlib_get_main_by_index(vlib_get_worker_thread_index(i));
    vlib_node_set_state(worker, product_vpn_flow_stack_input_node.index, VLIB_NODE_STATE_INTERRUPT);
    schedule(worker);
  }
  return 1;
}

int product_vpn_flow_stack_driver_attach(int fd, uint32_t index)
{
  if (index >= active_owner_count()) { if (fd >= 0) close(fd); return -1; }
  product_vpn_stack_owner_t *owner = &owners[index];
  if (!owner->enabled || owner->broker.fd >= 0 || owner->stop_requested) {
    if (fd >= 0) close(fd);
    return -1;
  }
  int result = product_vpn_socket_broker_open(&owner->broker, fd, owner->generation, index);
  if (!result) {
    owner->broker_file = subscribe(owner->broker.fd, STACK_BROKER, index);
    if (owner->broker_file == ~0U) { product_vpn_socket_broker_close(&owner->broker); return -1; }
    __atomic_store_n(&owner->ready, 1, __ATOMIC_RELEASE);
    product_root_dns_adapter_changed();
  }
  return result;
}

void product_vpn_flow_stack_driver_quiesce(void)
{
  for (u32 i = 0; i < active_owner_count(); ++i) {
    __atomic_store_n(&owners[i].stop_requested, 1, __ATOMIC_RELEASE);
    if (owners[i].enabled && !__atomic_load_n(&owners[i].stopped, __ATOMIC_ACQUIRE))
      schedule(vlib_get_main_by_index(vlib_get_worker_thread_index(i)));
  }
}
int product_vpn_flow_stack_driver_stopped(void)
{
  for (u32 i = 0; i < active_owner_count(); ++i)
    if (owners[i].enabled && !__atomic_load_n(&owners[i].stopped, __ATOMIC_ACQUIRE)) return 0;
  return 1;
}
int product_vpn_flow_stack_driver_enabled(void) { return owners[0].enabled; }
int product_vpn_flow_stack_driver_ready(void)
{
  if (!active_owner_count() || active_owner_count() > PRODUCT_VPN_RETURN_WORKERS)
    return 0;
  for (u32 i = 0; i < active_owner_count(); ++i)
    if (!__atomic_load_n(&owners[i].ready, __ATOMIC_ACQUIRE)) return 0;
  return 1;
}

int product_vpn_flow_stack_driver_reject_after(uint32_t index, uint32_t packets)
{
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (index >= active_owner_count() || !owners[index].enabled ||
      !packets || packets > 64 || owners[index].reject_input_at)
    return -1;
  owners[index].reject_input_at = owners[index].input_calls + packets;
  return 0;
#else
  (void)index; (void)packets;
  return -1;
#endif
}

void product_vpn_flow_stack_driver_input_begin(
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch)
{
  if (!vm || !vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->stack || !__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE) ||
      __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE) ||
      owner->input_scope_active)
    return;
  if (!product_vpn_flow_stack_input_scope_begin(owner->stack, &owner->input_scope)) {
    owner->input_scope_active = 1;
    owner->output_batch = batch;
  }
}

void product_vpn_flow_stack_driver_input_end(vlib_main_t *vm)
{
  if (!vm || !vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->input_scope_active)
    return;
  owner->output_batch = NULL;
  owner->input_scope_active = 0;
  product_vpn_flow_stack_input_scope_end(owner->stack, &owner->input_scope);
}

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_driver_input(
  vlib_main_t *vm, product_packet_graph_vpn_batch_t *batch,
  uint32_t buffer_index, const uint8_t *l3, size_t length,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t flow_incarnation, uint64_t request_token)
{
  if (!vm || !vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->input_scope_active &&
      (!owner->stack || !__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE) ||
       __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)))
    return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (++owner->input_calls == owner->reject_input_at) {
    owner->reject_input_at = 0;
    fprintf(stderr, "s237 event=fault_input_capacity thread=%u generation=%llu call=%llu\n",
      vm->thread_index, (unsigned long long)generation, (unsigned long long)owner->input_calls);
    return PRODUCT_VPN_FLOW_STACK_NO_CAPACITY;
  }
#endif
  if (!owner->input_scope_active)
    owner->output_batch = batch;
  product_vpn_flow_stack_transport_t transport = {0};
  product_vpn_flow_stack_input_result_t result = udp_zerocopy_enabled
    ? product_vpn_flow_stack_input_zerocopy_context(owner->stack, l3, length,
        buffer_index, 1, platform, generation, flow_incarnation, &transport)
    : product_vpn_flow_stack_input_copy_context(owner->stack, l3, length, platform,
        generation, flow_incarnation, &transport);
  if (result == PRODUCT_VPN_FLOW_STACK_ACCEPTED && transport.session)
    product_packet_graph_dns_request_transport(vm, generation, request_token,
      flow_incarnation, transport.session, transport.underlay_epoch,
      transport.network_context, transport.context_known);
  if (!owner->input_scope_active)
    owner->output_batch = NULL;
  return result;
}

void product_vpn_flow_stack_driver_input_done(vlib_main_t *vm, uint64_t flush_ns)
{
  if (!vm->thread_index || vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  owner->return_flush_ns += flush_ns;
  if (owner->stack) schedule(vm);
}

product_vpn_flow_stack_input_result_t product_vpn_flow_stack_driver_local_udp(
  vlib_main_t *vm, const uint8_t *l3, size_t bytes,
  const product_platform_packet_facts_t *platform, uint64_t generation,
  uint64_t incarnation, uint64_t *session, uint8_t *message, size_t capacity, size_t *length)
{
  *length = 0; *session = 0;
  if (!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index) >= active_owner_count())
    return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->stack || __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE) ||
      !__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE)) return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  owner->local_message = message; owner->local_capacity = capacity;
  owner->local_length = 0; owner->local_session = 0;
  product_vpn_flow_stack_transport_t selected = {0};
  product_vpn_flow_stack_input_result_t result = product_vpn_flow_stack_input_local_udp(
    owner->stack, l3, bytes, platform, generation, incarnation, 1, &selected);
  owner->local_message = NULL; owner->local_capacity = 0;
  if (result == PRODUCT_VPN_FLOW_STACK_ACCEPTED && selected.session == owner->local_session) {
    *length = owner->local_length; *session = selected.session;
  } else if (result == PRODUCT_VPN_FLOW_STACK_ACCEPTED) result = PRODUCT_VPN_FLOW_STACK_FAILED;
  schedule(vm); return result;
}
product_vpn_flow_stack_input_result_t product_vpn_flow_stack_driver_local_tcp(vlib_main_t *vm,
  const uint8_t *l3,size_t length,const product_platform_packet_facts_t *platform,
  uint64_t generation,uint64_t incarnation,uint64_t *session)
{
  *session=0;
  if(!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index)>=active_owner_count())return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  product_vpn_stack_owner_t *owner=&owners[vlib_get_worker_index(vm->thread_index)];
  if(!owner->stack || __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE) ||
     !__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE))return PRODUCT_VPN_FLOW_STACK_NOT_RUNNING;
  product_vpn_flow_stack_transport_t selected={0};
  product_vpn_flow_stack_input_result_t result=product_vpn_flow_stack_input_local_udp(owner->stack,
    l3,length,platform,generation,incarnation,2,&selected);
  if(result==PRODUCT_VPN_FLOW_STACK_ACCEPTED)*session=selected.session;
  schedule(vm);return result;
}
product_vpn_flow_stack_snapshot_t product_vpn_flow_stack_driver_tcp_status(unsigned index)
{
  if (index >= active_owner_count()) return (product_vpn_flow_stack_snapshot_t){0};
  product_vpn_stack_owner_t *owner = &owners[index];
  return owner->stack
    ? product_vpn_flow_stack_snapshot_barrier(owner->stack) : owner->snapshot;
}
void product_vpn_flow_stack_driver_tcp_drain(vlib_main_t *vm)
{
  if(vm && vm->thread_index && vlib_get_worker_index(vm->thread_index)<active_owner_count())
    (void)local_tcp_drain(&owners[vlib_get_worker_index(vm->thread_index)], 0);
}
int product_vpn_flow_stack_driver_tcp_reply(vlib_main_t *vm,uint64_t generation,uint64_t session,
  uint64_t token,const uint8_t *message,size_t length,const product_vpn_flow_stack_transport_t *binding)
{
  if(!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index)>=active_owner_count())return -1;
  product_vpn_stack_owner_t *owner=&owners[vlib_get_worker_index(vm->thread_index)];
  if(!owner->stack || __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE))return -1;
  int result=product_vpn_flow_stack_local_tcp_reply(owner->stack,generation,session,token,message,length,binding);
  schedule(vm);return result;
}
int product_vpn_flow_stack_driver_tcp_abandon(vlib_main_t *vm,uint64_t generation,uint64_t session,uint64_t token)
{
  if(!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index)>=active_owner_count())return -1;
  product_vpn_stack_owner_t *owner=&owners[vlib_get_worker_index(vm->thread_index)];
  if(!owner->stack)return -1;
  int result=product_vpn_flow_stack_local_tcp_abandon(owner->stack,generation,session,token);
  schedule(vm);return result;
}
int product_vpn_flow_stack_driver_local_reply_context(vlib_main_t *vm, uint64_t generation,
  uint64_t session, const uint8_t *message, size_t length, const product_vpn_flow_stack_transport_t *binding)
{
  if (!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index) >= active_owner_count()) return -1;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->stack || __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return -1;
  return product_vpn_flow_stack_local_udp_reply_context(owner->stack, generation, session, message, length, binding);
}
uint64_t product_vpn_flow_stack_driver_dns_reservation(unsigned index)
{ return index < active_owner_count() ? product_vpn_flow_stack_local_udp_reservation(owners[index].stack)+product_vpn_flow_stack_local_tcp_reservation(owners[index].stack) : 0; }
int product_vpn_flow_stack_driver_dns_authorize(vlib_main_t *vm, uint64_t generation,
  uint64_t cookie, int fd)
{
  if (!vm || !vm->thread_index || vlib_get_worker_index(vm->thread_index) >= active_owner_count() ||
      !cookie || cookie >= (UINT64_C(1) << 42)) return -1;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!__atomic_load_n(&owner->ready, __ATOMIC_ACQUIRE) ||
      __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE) ||
      generation != owner->generation) return -1;
  return product_vpn_socket_broker_request(&owner->broker, generation, cookie | (UINT64_C(1) << 63), fd);
}

static u32 driver_quanta(product_vpn_stack_owner_t *owner)
{
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return 8;
  /* Depth alone never schedules a turn: all sockets may be blocked.
   * Keep the original packet-count ramp for pressure-drain comparisons. */
  uint32_t depth = owner->snapshot.input_packets;
  if (owner->snapshot.pressure_drain) {
    owner->high_input = __atomic_load_n(&owner->pressure_active, __ATOMIC_RELAXED);
    depth = owner->snapshot.input_occupancy;
  } else if (depth >= 768) owner->high_input = 1;
  else if (depth < 512) owner->high_input = 0;
  if (depth >= 960 || owner->busy_turns >= 4) return 32;
  /* Serve the first fan-out after idle without waiting for busy hysteresis. */
  return owner->sparse || owner->high_input || owner->busy_turns >= 2 ? 16 : 8;
}

static unsigned drain_broker(product_vpn_stack_owner_t *owner, u64 turn_started)
{
  if (!owner->broker_ready) return 0;
  u64 started = clock_ns();
  unsigned budget = owner->broker_budget;
  ++owner->broker_drains;
  /* Only a full receive is backlog evidence. Grow a single ordered vector
   * if doubling its observed cost still leaves half the turn for HEV. */
  unsigned received = product_vpn_socket_broker_receive_ex(&owner->broker, budget,
    reply, invalidate, underlay_config, owner);
  u64 finished = clock_ns();
  owner->broker_ns += finished - started;
  owner->broker_ready = received == budget && !owner->broker.disconnected;
  owner->broker_budget = owner->fixed_broker_budget ? owner->fixed_broker_budget : 8;
  if (owner->broker_ready) {
    ++owner->broker_budget_hits;
    if (!owner->fixed_broker_budget && finished - turn_started < 50000)
      owner->broker_budget = budget < PRODUCT_VPN_BROKER_BATCH ? 2 * budget : budget;
  }
  return received;
}

static void consume_return_credit(product_vpn_stack_owner_t *owner)
{
  if (__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) return;
  unsigned recovered = __atomic_exchange_n(&owner->credit_recovered, 0, __ATOMIC_ACQ_REL);
  if (!recovered && !owner->snapshot.tcp_credit_waiters_live) return;
  /* A different output may already have spent the edge. Re-arm on the
   * actual owner before entering HEV, never from the origin worker. */
  u32 available = product_vpn_tun_return_available(owner->index, owner->generation);
  /* HEV wakes a bounded FIFO prefix. A partial wake can leave room
   * without another crossing, so check live waiters on subsequent turns. */
  owner->notified_tasks += product_vpn_flow_stack_notify_return_credit(
    owner->stack, owner->generation, available);
}

/* HEV executes both transports inside a single opaque step. Classify its
 * wall interval once, by actual progress; mixed work is never double billed. */
static void record_step(product_vpn_stack_owner_t *owner,
  const product_vpn_flow_stack_turn_summary_t *after, u64 elapsed)
{
  const product_vpn_flow_stack_snapshot_t *before = &owner->snapshot;
  int udp = after->udp_fast_sparse_drains != before->udp_fast_sparse_drains ||
            after->udp_fast_bulk_drains != before->udp_fast_bulk_drains ||
            after->udp_send_calls != before->udp_send_calls;
  int tcp = after->tcp_rx_rounds != before->tcp_rx_rounds ||
            after->tcp_commits != before->tcp_commits ||
            after->tcp_output_calls != before->tcp_output_calls;
  owner->hev_step_ns += elapsed;
  if (udp && tcp) owner->mixed_step_ns += elapsed;
  else if (udp) owner->udp_drain_step_ns += elapsed;
  else if (tcp) owner->tcp_progress_step_ns += elapsed;
  else owner->other_step_ns += elapsed;
}

static u64 heap_purge_last_ns;
#define PRODUCT_VPN_HEAP_PURGE_IDLE_NS 2000000000ULL
#define PRODUCT_VPN_HEAP_PURGE_COOLDOWN_NS 5000000000ULL

static int product_vpn_heap_purge_platform(void)
{
#if defined(__ANDROID__) && defined(__ANDROID_API__) && (__ANDROID_API__ >= 26) && defined(M_PURGE)
  return mallopt(M_PURGE, 0) == 1;
#elif defined(__GLIBC__)
  return malloc_trim(0) == 1;
#else
  return 0;
#endif
}

static int product_vpn_heap_purge_try(product_vpn_stack_owner_t *owner, u64 now_ns, int stopping)
{
  u64 prev = __atomic_load_n(&heap_purge_last_ns, __ATOMIC_RELAXED);
  for (;;) {
    if (prev && (now_ns < prev || now_ns - prev < PRODUCT_VPN_HEAP_PURGE_COOLDOWN_NS)) {
      if (stopping || (owner->idle_since_ns && owner->idle_since_ns <= prev)) {
        owner->had_sessions_since_purge = 0;
        owner->idle_since_ns = 0;
      }
      return 0;
    }
    if (__atomic_compare_exchange_n(&heap_purge_last_ns, &prev, now_ns ? now_ns : 1ULL,
                                    0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
      break;
  }
  owner->had_sessions_since_purge = 0;
  owner->idle_since_ns = 0;
  (void)product_vpn_heap_purge_platform();
  ++owner->heap_purges;
  return 1;
}

static void product_vpn_heap_purge_observe(product_vpn_stack_owner_t *owner,
  const product_vpn_flow_stack_turn_summary_t *after, u64 now_ns)
{
  if (after->sessions_live || after->input_occupancy || after->local_tcp_active) {
    owner->had_sessions_since_purge = 1;
    owner->idle_since_ns = 0;
    return;
  }
  if (!owner->had_sessions_since_purge) return;
  if (!owner->idle_since_ns) {
    owner->idle_since_ns = now_ns ? now_ns : 1ULL;
    return;
  }
  if (now_ns >= owner->idle_since_ns &&
      now_ns - owner->idle_since_ns >= PRODUCT_VPN_HEAP_PURGE_IDLE_NS) {
    product_vpn_flow_stack_reclaim_idle(owner->stack);
    product_packet_graph_reclaim_idle_owner(vlib_get_main());
    (void)product_vpn_heap_purge_try(owner, now_ns, 0);
  }
}

static void apply_turn_summary(product_vpn_flow_stack_snapshot_t *dst,
  const product_vpn_flow_stack_turn_summary_t *src)
{
  dst->udp_fast_sparse_drains = src->udp_fast_sparse_drains;
  dst->udp_fast_bulk_drains = src->udp_fast_bulk_drains;
  dst->udp_send_calls = src->udp_send_calls;
  dst->tcp_rx_rounds = src->tcp_rx_rounds;
  dst->tcp_commits = src->tcp_commits;
  dst->tcp_output_calls = src->tcp_output_calls;
  dst->input_packets = src->input_packets;
  dst->input_occupancy = src->input_occupancy;
  dst->pressure_drain = src->pressure_drain;
  dst->tcp_credit_waiters_live = src->tcp_credit_waiters_live;
}

VLIB_NODE_FN(product_vpn_flow_stack_input_node)
(vlib_main_t *vm, vlib_node_runtime_t *node, vlib_frame_t *frame)
{
  (void)frame;
  if (!vm->thread_index ||
      vlib_get_worker_index(vm->thread_index) >= active_owner_count()) return 0;
  product_vpn_stack_owner_t *owner = &owners[vlib_get_worker_index(vm->thread_index)];
  if (!owner->stack) return 0;
  ++owner->node_calls;
  u64 pending_since = product_vpn_stack_take_pending(&owner->pending_since_ns);
  u64 turn_started = clock_ns();
  if (pending_since) {
    u64 delay = turn_started - pending_since;
    ++owner->ready_samples;
    owner->ready_delay_ns += delay;
    if (delay > owner->ready_delay_max_ns) owner->ready_delay_max_ns = delay;
    if (delay > 1000000) ++owner->ready_delay_over_1ms;
  }
#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (owner->hold_until_ms && !__atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE)) {
    u64 now = turn_started / 1000000;
    if (now < owner->hold_until_ms) {
      owner->snapshot = product_vpn_flow_stack_snapshot(owner->stack);
      arm_timer(owner, (int)(owner->hold_until_ms - now), turn_started);
      return 0; /* Diagnostic gate, not an OS sleep or a substitute queue. */
    }
    owner->hold_until_ms = 0;
  }
#endif
  owner->sparse = !owner->last_turn_ns || turn_started - owner->last_turn_ns >= 1000000;
  if (owner->sparse) {
    ++owner->sparse_turns;
    owner->busy_turns = 0;
  }
  product_packet_graph_vpn_batch_t returns = {
    .node = node, .next = 0, .flush_first = owner->sparse,
  };
  owner->output_batch = &returns;
  unsigned received = drain_broker(owner, turn_started);
  if (owner->broker.disconnected) {
    __atomic_store_n(&owner->ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&owner->stop_requested, 1, __ATOMIC_RELEASE);
  }
  int stop_req = __atomic_load_n(&owner->stop_requested, __ATOMIC_ACQUIRE);
  if (stop_req) {
    owner->snapshot = product_vpn_flow_stack_snapshot(owner->stack);
    if (owner->snapshot.running)
      fprintf(stderr, "s237 event=quiesce_begin generation=%llu owner=%u thread=%u sessions=%u inputs=%u pbufs=%u sent=%llu outputs=%llu\n",
        (unsigned long long)owner->generation, owner->index, vm->thread_index, owner->snapshot.sessions,
        owner->snapshot.input_packets, owner->snapshot.pbufs,
        (unsigned long long)owner->snapshot.direct_sent,
        (unsigned long long)owner->snapshot.output_accepted);
    product_vpn_flow_stack_quiesce(owner->stack);
  }
  /* One cooperative 200 us turn, not 200 us per quantum. A slow broker
   * still leaves HEV a progress opportunity; zero would disable its cap. */
  consume_return_credit(owner);
  u32 quanta = driver_quanta(owner);
  u64 step_started = (received || owner->broker_ready || stop_req) ? clock_ns() : turn_started;
  u64 spent_us = (step_started - turn_started) / 1000;
  u32 budget_us = spent_us < 200 ? 200 - (u32)spent_us : 1;
  product_vpn_flow_stack_step_result_t result =
    product_vpn_flow_stack_step(owner->stack, quanta, budget_us);
  u64 timer_base = clock_ns();
  product_vpn_flow_stack_turn_summary_t after = product_vpn_flow_stack_turn_summary(owner->stack);
  u64 flush_ticks_before = returns.flush_ticks;
  /* Publish sparse returns before local DNS work, including a partial tail.
   * Keep the original inclusive step_timing series for AB comparisons. */
  if (owner->sparse) product_packet_graph_flush_vpn_returns(vm, &returns);
  int more_local = 0;
  u64 local_elapsed = 0;
  if (!stop_req && after.local_tcp_active) {
    u64 local_started = clock_ns();
    more_local = local_tcp_drain(owner, turn_started + 200000);
    local_elapsed = clock_ns() - local_started;
    owner->local_tcp_ns += local_elapsed;
  }
  owner->output_batch = NULL;
  product_packet_graph_flush_vpn_returns(vm, &returns);
  u64 flush_total_ns = returns.flush_ticks
    ? (u64)((f64)returns.flush_ticks * vm->clib_time.seconds_per_clock * 1e9) : 0;
  u64 tail_flush_ticks = returns.flush_ticks >= flush_ticks_before
    ? returns.flush_ticks - flush_ticks_before : 0;
  u64 tail_flush_ns = tail_flush_ticks
    ? (u64)((f64)tail_flush_ticks * vm->clib_time.seconds_per_clock * 1e9) : 0;
  owner->return_flush_ns += flush_total_ns;
  owner->last_turn_ns = timer_base + local_elapsed + tail_flush_ns;
  u64 step_elapsed = owner->last_turn_ns - step_started;
  if (!result.runnable || result.quanta < quanta || step_elapsed >= 200000)
    owner->busy_turns = 0;
  else if (owner->busy_turns < 4)
    ++owner->busy_turns;
  owner->step_ns += step_elapsed;
  if (step_elapsed > owner->step_max_ns) owner->step_max_ns = step_elapsed;
  if (step_elapsed > 1000000) ++owner->step_over_1ms;
  if (!received && !result.quanta && !result.runnable) ++owner->empty_steps;
  record_step(owner, &after, timer_base - step_started);
  apply_turn_summary(&owner->snapshot, &after);
  if (!result.stopped)
    product_vpn_heap_purge_observe(owner, &after, timer_base);
  if (result.stopped && !product_root_dns_adapter_pending(owner->index) && !product_packet_graph_buffer_debt() &&
      !product_packet_graph_obligation_debt() && !product_packet_graph_completion_frame_debt()) {
    owner->snapshot = product_vpn_flow_stack_snapshot(owner->stack);
    unsubscribe(&owner->reactor_file); unsubscribe(&owner->broker_file);
    unsubscribe(&owner->timer_file);
    close(owner->timer_fd); owner->timer_fd = -1;
    if (product_vpn_flow_stack_close(owner->stack)) abort();
    free(owner->local_tcp_scratch);
    owner->local_tcp_scratch = NULL;
    owner->stack = NULL;
    product_vpn_socket_broker_close(&owner->broker);
    if (owner->had_sessions_since_purge)
      (void)product_vpn_heap_purge_try(owner, timer_base, 1);
#ifdef SAKAMOTO_PRODUCT_ANDROID_PGO_GENERATE
    if (__llvm_profile_write_file &&
        __atomic_sub_fetch(&pgo_stops_remaining, 1, __ATOMIC_ACQ_REL) == 0) {
      (void)__llvm_profile_write_file();
      if (__llvm_profile_reset_counters)
        __llvm_profile_reset_counters();
    }
#endif
    __atomic_store_n(&owner->ready, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&owner->stopped, 1, __ATOMIC_RELEASE);
    fprintf(stderr,"dns.vpn_tcp event=stop generation=%llu owner=%u clients=%u pending=%u outputs=%u bytes=%llu frames=%llu acknowledged=%llu failed=%llu\n",
      (unsigned long long)owner->generation,owner->index,owner->snapshot.local_tcp_sessions,
      owner->snapshot.local_tcp_pending,owner->snapshot.local_tcp_outputs,
      (unsigned long long)owner->snapshot.local_tcp_bytes,(unsigned long long)owner->snapshot.local_tcp_frames,
      (unsigned long long)owner->snapshot.local_tcp_delivered,(unsigned long long)owner->snapshot.local_tcp_failed);
    fprintf(stderr, "s237 event=owner_stopped generation=%llu owner=%u thread=%u sessions=%u inputs=%u pbufs=%u sockets_created=%llu sockets_closed=%llu timer_fd=%d broker_fd=%d buffers=%llu obligations=%llu frames=%llu local_dns_sessions=%u\n",
      (unsigned long long)owner->generation, owner->index, vm->thread_index, owner->snapshot.sessions,
      owner->snapshot.input_packets, owner->snapshot.pbufs,
      (unsigned long long)owner->snapshot.sockets_created,
      (unsigned long long)owner->snapshot.sockets_closed, owner->timer_fd, owner->broker.fd,
      (unsigned long long)product_packet_graph_buffer_debt(),
      (unsigned long long)product_packet_graph_obligation_debt(),
      (unsigned long long)product_packet_graph_completion_frame_debt(), owner->snapshot.local_udp_sessions);
    vlib_node_set_state(vm, node->node_index, VLIB_NODE_STATE_DISABLED);
  } else {
    /* A stopped shard cannot retire another worker's graph debt. Use a
     * shutdown-only one-shot rather than spinning the input node. */
    arm_timer(owner, result.stopped ? 1 : result.timeout_ms, timer_base);
    if (!result.stopped) {
      unsigned runnable = result.runnable || owner->broker_ready || more_local;
      if (!runnable && after.tcp_credit_waiters_live) {
        /* Do not post a speculative turn for blocked waiters. If all the
         * previously woken tasks went idle, post only for a real new wake. */
        u64 previous = owner->notified_tasks;
        consume_return_credit(owner);
        runnable = owner->notified_tasks != previous;
      }
      if (runnable) schedule(vm);
    }
  }
  return received + result.quanta;
}
VLIB_REGISTER_NODE(product_vpn_flow_stack_input_node) = {
  .name = "product-vpn-flow-stack-input", .type = VLIB_NODE_TYPE_INPUT,
  .state = VLIB_NODE_STATE_DISABLED,
  .n_next_nodes = 1, .next_nodes = {[0] = "product-packet-admit"},
};

static void broker_status(vlib_main_t *vm, const product_vpn_stack_owner_t *owner)
{
  product_vpn_broker_stats_t stats;
  product_vpn_socket_broker_snapshot(&owner->broker, &stats);
  vlib_cli_output(vm, "flow_stack.broker_receive owner=%u receive_calls=%llu datagrams=%llu full_batches=%llu would_block=%llu interrupted=%llu batch_high_watermark=%u timing_evictions=%llu unmatched_replies=%llu",
    owner->index, (unsigned long long)stats.receive_calls, (unsigned long long)stats.datagrams,
    (unsigned long long)stats.full_batches, (unsigned long long)stats.would_block,
    (unsigned long long)stats.interrupted, stats.batch_high_watermark,
    (unsigned long long)stats.timing_evictions, (unsigned long long)stats.unmatched_replies);
  if (!stats.timing) return;
  const product_vpn_broker_time_t *times[] = {
    &stats.enqueue_ns, &stats.receive_batch_ns, &stats.round_trip_ns,
  };
  static const char *names[] = {"enqueue", "receive_batch", "round_trip"};
  for (unsigned i = 0; i < sizeof(times) / sizeof(times[0]); ++i) {
    const product_vpn_broker_time_t *t = times[i];
    vlib_cli_output(vm, "flow_stack.broker_timing owner=%u phase=%s count=%llu total_ns=%llu p50_ns=%llu p95_ns=%llu p99_ns=%llu max_ns=%llu max_session=%llu",
      owner->index, names[i], (unsigned long long)t->count, (unsigned long long)t->total,
      (unsigned long long)product_vpn_broker_percentile_ns(t, 50),
      (unsigned long long)product_vpn_broker_percentile_ns(t, 95),
      (unsigned long long)product_vpn_broker_percentile_ns(t, 99),
      (unsigned long long)t->max, (unsigned long long)t->max_session);
  }
}

static clib_error_t *status(vlib_main_t *vm, unformat_input_t *input,
                            vlib_cli_command_t *command)
{
  (void)input; (void)command;
  /* Normal CLI worker barrier makes this owner-published snapshot stable. */
  for (u32 index = 0; index < active_owner_count(); ++index) {
  product_vpn_stack_owner_t *owner = &owners[index];
  product_vpn_flow_stack_snapshot_t live;
  const product_vpn_flow_stack_snapshot_t *s = &owner->snapshot;
  if (owner->stack) {
    live = product_vpn_flow_stack_snapshot_barrier(owner->stack);
    s = &live;
  }
  vlib_cli_output(vm, "flow_stack.broker_connect owner=%u direct_connect=%u tcp_connect_calls=%llu tcp_connect_total_us=%llu tcp_connect_max_us=%llu",
    index, limits.direct_connect, (unsigned long long)s->tcp_connect_calls,
    (unsigned long long)s->tcp_connect_total_us, (unsigned long long)s->tcp_connect_max_us);
  vlib_cli_output(vm, "flow_stack.rings owner=%u tiered=%u tcp_ring_bytes=%llu tcp_ring_peak_bytes=%llu tcp_tiered_allocations=%llu ring_pool_hits=%llu ring_pool_misses=%llu",
    index, limits.tcp_tiered_ring, (unsigned long long)s->tcp_ring_bytes,
    (unsigned long long)s->tcp_ring_peak_bytes, (unsigned long long)s->tcp_tiered_allocations,
    (unsigned long long)s->ring_pool_hits, (unsigned long long)s->ring_pool_misses);
  vlib_cli_output(vm, "flow_stack.direct_auth owner=%u enabled=%u mode=%u epoch=%llu hits=%llu fallbacks=%llu latched=%u",
    index, direct_auth_enabled, s->direct_auth_mode,
    (unsigned long long)s->direct_underlay_epoch,
    (unsigned long long)s->direct_auth_hits,
    (unsigned long long)s->direct_auth_fallbacks,
    s->direct_auth_latched_fallback);
  vlib_cli_output(vm, "flow_stack.feedback owner=%u broker_drains=%llu credit_wakes=%llu",
    index, (unsigned long long)owner->broker_drains,
    (unsigned long long)__atomic_load_n(&owner->credit_wakes, __ATOMIC_RELAXED));
  vlib_cli_output(vm, "flow_stack.driver owner=%u schedules=%llu ready_wakes=%llu timer_wakes=%llu nodes=%llu empty_steps=%llu timer_arms=%llu ready_samples=%llu ready_delay_ns=%llu ready_max_ns=%llu ready_over_1ms=%llu",
    index, (unsigned long long)owner->schedule_calls,
    (unsigned long long)owner->ready_wakes, (unsigned long long)owner->timer_wakes,
    (unsigned long long)owner->node_calls, (unsigned long long)owner->empty_steps,
    (unsigned long long)owner->timer_arms, (unsigned long long)owner->ready_samples,
    (unsigned long long)owner->ready_delay_ns, (unsigned long long)owner->ready_delay_max_ns,
    (unsigned long long)owner->ready_delay_over_1ms);
  vlib_cli_output(vm, "flow_stack.step_timing owner=%u ns=%llu max_ns=%llu over_1ms=%llu wall_clock=1",
    index, (unsigned long long)owner->step_ns,
    (unsigned long long)owner->step_max_ns,
    (unsigned long long)owner->step_over_1ms);
  vlib_cli_output(vm, "flow_stack.tcp_progress owner=%u idle_rounds=%llu ring_full=%llu sndbuf_full=%llu window_full=%llu cwnd_full=%llu pending_rounds=%llu ring_peak=%llu pending_peak=%llu flight_peak=%llu mss_min=%u mss_max=%u buffer_bytes=%u interest_changes=%llu read_pauses=%llu read_resumes=%llu entry_observations=1",
    index, (unsigned long long)s->tcp_idle_rounds,
    (unsigned long long)s->tcp_ring_full, (unsigned long long)s->tcp_sndbuf_full,
    (unsigned long long)s->tcp_window_full, (unsigned long long)s->tcp_cwnd_full,
    (unsigned long long)s->tcp_pending_rounds, (unsigned long long)s->tcp_ring_peak,
    (unsigned long long)s->tcp_pending_peak, (unsigned long long)s->tcp_flight_peak,
    s->tcp_mss_min, s->tcp_mss_max, s->tcp_buffer_bytes, (unsigned long long)s->tcp_interest_changes,
    (unsigned long long)s->tcp_read_pauses, (unsigned long long)s->tcp_read_resumes);
  static const char *wait_names[] = {
    "runnable", "upstream", "inner_ack", "memory", "upload", "eof", "other"};
  static const char *wake_names[] = {
    "continue", "io", "ack", "recv", "poll", "timer", "other", "start"};
  for (unsigned i = 0; i < 7; ++i)
    vlib_cli_output(vm, "flow_stack.tcp_wait owner=%u reason=%s yields=%llu wait_ns=%llu ready_ns=%llu session_wall=1",
      index, wait_names[i], (unsigned long long)s->tcp_yields[i],
      (unsigned long long)s->tcp_wait_ns[i], (unsigned long long)s->tcp_ready_ns[i]);
  for (unsigned i = 0; i < 8; ++i)
    vlib_cli_output(vm, "flow_stack.tcp_wake owner=%u origin=%s rounds=%llu idle=%llu first_wake=1",
      index, wake_names[i], (unsigned long long)s->tcp_resume_rounds[i],
      (unsigned long long)s->tcp_resume_idle[i]);
  vlib_cli_output(vm, "flow_stack.scheduler_io owner=%u polls=%llu events=%llu",
    index, (unsigned long long)s->scheduler_io_polls,
    (unsigned long long)s->scheduler_io_events);
  vlib_cli_output(vm, "flow_stack.tcp_receive owner=%u rounds=%llu read_calls=%llu read_blocked=%llu commits=%llu bytes=%llu write_blocked=%llu output_calls=%llu max_commits=%llu eagain=%llu eintr=%llu eof=%llu",
    index, (unsigned long long)s->tcp_rx_rounds,
    (unsigned long long)s->tcp_read_calls, (unsigned long long)s->tcp_read_blocked,
    (unsigned long long)s->tcp_commits, (unsigned long long)s->tcp_commit_bytes,
    (unsigned long long)s->tcp_write_blocked, (unsigned long long)s->tcp_output_calls,
    (unsigned long long)s->tcp_commit_max, (unsigned long long)s->tcp_read_eagain,
    (unsigned long long)s->tcp_read_eintr, (unsigned long long)s->tcp_read_eof);
  vlib_cli_output(vm, "flow_stack.local_dns owner=%u sessions=%u high_water=%u session_limit=%u owned_byte_bound=%llu",
    index, s->local_udp_sessions, s->local_udp_peak, limits.max_sessions,
    (unsigned long long)product_vpn_flow_stack_driver_dns_reservation(index));
  vlib_cli_output(vm, "flow_stack.udp_send owner=%u calls=%llu requested=%llu datagrams=%llu partial=%llu blocked=%llu max=%llu",
    index, (unsigned long long)s->udp_send_calls,
    (unsigned long long)s->udp_send_requested, (unsigned long long)s->udp_send_datagrams,
    (unsigned long long)s->udp_send_partial, (unsigned long long)s->udp_send_blocked,
    (unsigned long long)s->udp_send_max);
  vlib_cli_output(vm, "flow_stack.pressure owner=%u enabled=%u pressure_active=%u pressure_enters=%llu pressure_drains=%llu input_occupancy=%u input_highwater=%u fast_chksum=%u",
    index, s->pressure_drain, s->pressure_active, (unsigned long long)s->pressure_enters,
    (unsigned long long)s->pressure_drains, s->input_occupancy, s->input_highwater, s->fast_chksum);
  vlib_cli_output(vm, "flow_stack.udp_gro owner=%u enabled=%u calls=%llu segments=%llu bytes=%llu unsupported=%llu max_segs=%llu",
    index, s->udp_gro_enabled, (unsigned long long)s->udp_gro_calls,
    (unsigned long long)s->udp_gro_segments, (unsigned long long)s->udp_gro_bytes,
    (unsigned long long)s->udp_gro_unsupported, (unsigned long long)s->udp_gro_max_segments);
  vlib_cli_output(vm, "flow_stack.udp_gso owner=%u enabled=%u calls=%llu segments=%llu bytes=%llu fallback=%llu unsupported=%llu max_segs=%llu",
    index, limits.udp_segment, (unsigned long long)s->udp_gso_calls,
    (unsigned long long)s->udp_gso_segments, (unsigned long long)s->udp_gso_bytes,
    (unsigned long long)s->udp_gso_fallback, (unsigned long long)s->udp_gso_unsupported,
    (unsigned long long)s->udp_gso_max_segments);
  vlib_cli_output(vm, "flow_stack.limits owner=%u sessions=%u pcbs=%u sockets=%u packets=%u pbufs=%u live_resize=0",
    index, limits.max_sessions, limits.max_pcbs, limits.max_sockets,
    limits.max_input_packets, limits.max_pbufs);
  vlib_cli_output(vm, "flow_stack.lifecycle owner=%u sessions_live=%u sessions_created=%llu sessions_closed=%llu sessions_peak=%u udp_live=%u broker_pending=%u broker_peak=%u",
    index, s->sessions_live, (unsigned long long)s->sessions_created,
    (unsigned long long)s->sessions_closed, s->sessions_peak, s->udp_live, s->broker_pending, s->broker_peak);
  vlib_cli_output(vm, "flow_stack.broker_wait_histogram owner=%u lt1_ms=%llu lt5_ms=%llu lt20_ms=%llu lt100_ms=%llu lt500_ms=%llu ge500_ms=%llu",
    index, (unsigned long long)s->broker_wait_ms[0], (unsigned long long)s->broker_wait_ms[1],
    (unsigned long long)s->broker_wait_ms[2], (unsigned long long)s->broker_wait_ms[3],
    (unsigned long long)s->broker_wait_ms[4], (unsigned long long)s->broker_wait_ms[5]);
  vlib_cli_output(vm, "flow_stack.tcp_state owner=%u tcp_connecting=%u tcp_established=%u tcp_half_closed=%u tcp_detached=%u tcp_last_ack=%u tcp_time_wait=%u tcp_closing=%u tcp_fin_unsent=%u tcp_fin_unacked=%u",
    index, s->tcp_connecting, s->tcp_established, s->tcp_half_closed, s->tcp_detached,
    s->tcp_last_ack, s->tcp_time_wait, s->tcp_closing, s->tcp_fin_unsent, s->tcp_fin_unacked);
  vlib_cli_output(vm, "flow_stack.memory owner=%u pool_live=%u ram_live=%u ref_live=%u lwip_heap_live=%llu lwip_heap_bytes=%llu lwip_heap_peak_bytes=%llu",
    index, s->pool_live, s->ram_live, s->ref_live, (unsigned long long)s->lwip_heap_live,
    (unsigned long long)s->lwip_heap_bytes, (unsigned long long)s->lwip_heap_peak_bytes);
  vlib_cli_output(vm, "flow_stack.pcb owner=%u tcp_pcb_live=%u udp_pcb_live=%u listener_pcb_live=%u max_closing_pcbs=%u total_pcb_limit=%u total_pbuf_limit=%u",
    index, s->tcp_pcb_live, s->udp_pcb_live, s->listener_pcb_live, limits.max_closing_pcbs,
    limits.max_pcbs + limits.max_closing_pcbs, limits.max_pbufs + limits.max_closing_pcbs);
  vlib_cli_output(vm, "flow_stack.admission owner=%u session_reject_tcp=%llu session_reject_udp=%llu pcb_reject_tcp=%llu pcb_reject_udp=%llu",
    index, (unsigned long long)s->session_reject_tcp, (unsigned long long)s->session_reject_udp,
    (unsigned long long)s->pcb_reject_tcp, (unsigned long long)s->pcb_reject_udp);
  vlib_cli_output(vm, "flow_stack.work owner=%u step_session_visits=%llu step_local_visits=%llu step_closing_visits=%llu closing_sessions=%u tcp_return_deferrals=%llu",
    index, (unsigned long long)s->step_session_visits, (unsigned long long)s->step_local_visits,
    (unsigned long long)s->step_closing_visits, s->closing_sessions, (unsigned long long)s->tcp_return_deferrals);
  vlib_cli_output(vm, "flow_stack.resources owner=%u pcbs=%u pcb_peak=%u pcb_allocations=%llu pcb_frees=%llu sockets=%u socket_peak=%u input_pbufs=%u pbuf_peak=%u",
    index, s->pcbs, s->pcb_peak, (unsigned long long)s->pcb_allocations,
    (unsigned long long)s->pcb_frees, s->sockets, s->socket_peak, s->input_pbufs, s->pbuf_peak);
  vlib_cli_output(vm, "flow_stack.health owner=%u generation=%llu state=%s reason=%s failures=%llu first_ms=%llu last_ms=%llu last_session=%llu last_error=%d retained_for_generation=1",
    index, (unsigned long long)owner->generation, s->fault_count ? "error" : "ok",
    product_vpn_flow_stack_fault_name(s->last_fault), (unsigned long long)s->fault_count,
    (unsigned long long)s->first_fault_ms, (unsigned long long)s->last_fault_ms,
    (unsigned long long)s->last_fault_session, s->last_fault_error);
  for (unsigned i = 1; i < PRODUCT_VPN_FLOW_STACK_FAULT_COUNT; ++i)
    vlib_cli_output(vm, "flow_stack.failure owner=%u reason=%s count=%llu",
      index, product_vpn_flow_stack_fault_name(i), (unsigned long long)s->faults[i]);
  vlib_cli_output(vm, "flow_stack.copies owner=%u calls=%llu bytes=%llu",
    index, (unsigned long long)s->input_copy_calls, (unsigned long long)s->input_copy_bytes);
  vlib_cli_output(vm, "flow_stack.status generation=%llu enabled=%u owner=%u ready=%u stopped=%u sessions=%u inputs=%u pbufs=%u admissions=%llu rejected=%llu sent=%llu received=%llu outputs=%llu output_rejected=%llu sockets_created=%llu sockets_closed=%llu broker_requests=%llu broker_replies=%llu broker_stale=%llu broker_rejected=%llu",
    (unsigned long long)owner->generation, owner->enabled, index, owner->ready, owner->stopped,
    s->sessions, s->input_packets, s->pbufs, (unsigned long long)s->input_accepted,
    (unsigned long long)s->input_rejected, (unsigned long long)s->direct_sent,
    (unsigned long long)s->direct_received, (unsigned long long)s->output_accepted,
    (unsigned long long)s->output_rejected, (unsigned long long)s->sockets_created,
    (unsigned long long)s->sockets_closed, (unsigned long long)owner->broker.requests,
    (unsigned long long)owner->broker.replies, (unsigned long long)owner->broker.stale,
    (unsigned long long)owner->broker.rejected);
  broker_status(vm, owner);
  vlib_cli_output(vm, "flow_stack.turn_timing owner=%u queue_ns=%llu broker_ns=%llu hev_step_ns=%llu local_tcp_ns=%llu return_flush_ns=%llu sparse_turns=%llu broker_budget=%u broker_budget_hits=%llu fixed_broker_budget=%u",
    index, (unsigned long long)owner->ready_delay_ns, (unsigned long long)owner->broker_ns,
    (unsigned long long)owner->hev_step_ns, (unsigned long long)owner->local_tcp_ns,
    (unsigned long long)owner->return_flush_ns, (unsigned long long)owner->sparse_turns,
    owner->broker_budget, (unsigned long long)owner->broker_budget_hits, owner->fixed_broker_budget);
  vlib_cli_output(vm, "flow_stack.step_activity owner=%u udp_drain_step_ns=%llu tcp_progress_step_ns=%llu mixed_step_ns=%llu other_step_ns=%llu",
    index, (unsigned long long)owner->udp_drain_step_ns, (unsigned long long)owner->tcp_progress_step_ns,
    (unsigned long long)owner->mixed_step_ns, (unsigned long long)owner->other_step_ns);
  vlib_cli_output(vm, "flow_stack.tcp_credit owner=%u tcp_credit_waits=%llu tcp_credit_wakes=%llu tcp_credit_wake_timeouts=%llu tcp_credit_waiters_live=%u tcp_credit_waiters_peak=%u notified_tasks=%llu",
    index, (unsigned long long)s->tcp_credit_waits, (unsigned long long)s->tcp_credit_wakes,
    (unsigned long long)s->tcp_credit_wake_timeouts, s->tcp_credit_waiters_live,
    s->tcp_credit_waiters_peak, (unsigned long long)owner->notified_tasks);
  vlib_cli_output(vm, "flow_stack.tcp_wait_buffer owner=%u tcp_wait_sndbuf_zero_ns=%llu tcp_wait_ring_full_ns=%llu",
    index, (unsigned long long)s->tcp_wait_sndbuf_zero_ns, (unsigned long long)s->tcp_wait_ring_full_ns);
  vlib_cli_output(vm, "flow_stack.udp_fast owner=%u udp_fast_enqueued=%llu udp_fast_discarded=%llu udp_bad_length=%llu udp_bad_checksum=%llu udp_fast_pending=%u udp_fast_ready=%u udp_fast_sparse_drains=%llu udp_fast_bulk_drains=%llu",
    index, (unsigned long long)s->udp_fast_enqueued, (unsigned long long)s->udp_fast_discarded,
    (unsigned long long)s->udp_bad_length, (unsigned long long)s->udp_bad_checksum,
    s->udp_fast_pending, s->udp_fast_ready, (unsigned long long)s->udp_fast_sparse_drains,
    (unsigned long long)s->udp_fast_bulk_drains);
  vlib_cli_output(vm, "flow_stack.tcp_close owner=%u tcp_fin_wait_1=%u tcp_fin_wait_2=%u tcp_close_wait=%u",
    index, s->tcp_fin_wait_1, s->tcp_fin_wait_2, s->tcp_close_wait);
  vlib_cli_output(vm, "flow_stack.tcp_pool owner=%u cap=%u ready=%u pending=%u hits=%llu misses=%llu refills=%llu expired=%llu invalidated=%llu tcp_rcvbuf=%u",
    index, s->tcp_pool_cap, s->tcp_pool_ready, s->tcp_pool_pending,
    (unsigned long long)s->tcp_pool_hits, (unsigned long long)s->tcp_pool_misses,
    (unsigned long long)s->tcp_pool_refills, (unsigned long long)s->tcp_pool_expired,
    (unsigned long long)s->tcp_pool_invalidated, s->tcp_rcvbuf_bytes);
  vlib_cli_output(vm, "flow_stack.heap_purge owner=%u purges=%llu",
    index, (unsigned long long)owner->heap_purges);
  vlib_cli_output(vm, "flow_stack.zerocopy owner=%u enabled=%u tcp_enabled=%u rx_cap=%u rx_borrowed=%u rx_borrowed_peak=%u tx_cap=%u tx_borrowed=%u tx_borrowed_peak=%u udp_in_zc_pkts=%llu udp_in_zc_bytes=%llu udp_in_zc_fb=%llu udp_ret_zc_pkts=%llu udp_ret_zc_bytes=%llu udp_ret_zc_fb=%llu tcp_in_zc_pkts=%llu tcp_in_zc_bytes=%llu tcp_in_zc_fb=%llu tcp_ret_zc_pkts=%llu tcp_ret_zc_bytes=%llu tcp_ret_zc_fb=%llu",
    index, udp_zerocopy_enabled, (udp_zerocopy_enabled && tcp_zerocopy_enabled && tcp_zc_owner_cap) ? 1U : 0U,
    udp_zerocopy_enabled ? rx_zc_owner_cap : 0U,
    s->vpp_rx_borrowed, s->vpp_rx_borrowed_peak,
    udp_zerocopy_enabled ? tcp_zc_owner_cap : 0U, s->vpp_tx_borrowed, s->vpp_tx_borrowed_peak,
    (unsigned long long)s->udp_ingress_zc_packets,
    (unsigned long long)s->udp_ingress_zc_bytes,
    (unsigned long long)s->udp_ingress_zc_fallbacks,
    (unsigned long long)s->udp_return_zc_packets,
    (unsigned long long)s->udp_return_zc_bytes,
    (unsigned long long)s->udp_return_zc_fallbacks,
    (unsigned long long)s->tcp_ingress_zc_packets,
    (unsigned long long)s->tcp_ingress_zc_bytes,
    (unsigned long long)s->tcp_ingress_zc_fallbacks,
    (unsigned long long)s->tcp_return_zc_packets,
    (unsigned long long)s->tcp_return_zc_bytes,
    (unsigned long long)s->tcp_return_zc_fallbacks);
  for (unsigned i = 0; i < 9; ++i)
    vlib_cli_output(vm, "flow_stack.session_stage owner=%u stage=%u session_stage_live=%u session_stage_highwater=%u",
      index, i, s->session_stage_live[i], s->session_stage_highwater[i]);
  }
  return NULL;
}
VLIB_CLI_COMMAND(product_vpn_flow_stack_status_command, static) = {
  .path = "show product flow-stack", .function = status,
};

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
static clib_error_t *hold(vlib_main_t *vm, unformat_input_t *input,
                          vlib_cli_command_t *command)
{
  (void)command;
  if (product_vpn_tun_product_mode())
    return clib_error_return(0, "flow-stack hold is unavailable in Product VPN mode");
  u32 ms;
  u32 index = 0;
  (void)unformat(input, "owner %u", &index);
  if (!product_vpn_tun_enabled() || !product_vpn_flow_stack_driver_ready() ||
      index >= active_owner_count() ||
      !unformat(input, "%u", &ms) || ms > 5000 ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "active HEV validation and hold <0..5000 ms> required");
  owners[index].hold_until_ms = ms ? clock_ms() + ms : 0;
  schedule(vlib_get_main_by_index(vlib_get_worker_thread_index(index)));
  vlib_cli_output(vm, "flow_stack.hold owner=%u ms=%u", index, ms);
  return NULL;
}
VLIB_CLI_COMMAND(product_vpn_flow_stack_hold_command, static) = {
  .path = "product flow-stack hold", .function = hold,
};

static clib_error_t *broker_fault(vlib_main_t *vm, unformat_input_t *input,
                                 vlib_cli_command_t *command)
{
  (void)command;
  if (product_vpn_tun_product_mode())
    return clib_error_return(0, "broker faults are unavailable in Product VPN mode");
  u32 index, after, operation;
  if (!product_vpn_tun_enabled() || !product_vpn_flow_stack_driver_ready() ||
      !unformat(input, "owner %u", &index) || index >= active_owner_count())
    return clib_error_return(0, "active HEV validation owner required");
  if (unformat(input, "protect after %u", &after)) operation = PRODUCT_VPN_BROKER_ERROR_PROTECT;
  else if (unformat(input, "bind after %u", &after)) operation = PRODUCT_VPN_BROKER_ERROR_BIND;
  else return clib_error_return(0, "expected protect|bind after <1..64>");
  product_vpn_socket_broker_t *broker = &owners[index].broker;
  if (!after || after > 64 || broker->fault_request_at ||
      unformat_check_input(input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return(0, "one bounded broker fault at a time");
  broker->fault_request_at = broker->non_pool_requests + after;
  broker->fault_operation = operation;
  vlib_cli_output(vm, "flow_stack.broker_fault owner=%u operation=%u request=%llu generation=%llu",
    index, operation, (unsigned long long)broker->fault_request_at,
    (unsigned long long)broker->generation);
  return NULL;
}
VLIB_CLI_COMMAND(product_vpn_flow_stack_broker_fault_command, static) = {
  .path = "product flow-stack broker-fault", .function = broker_fault,
};
#endif
