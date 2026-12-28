"""Execute actual TUN startup/callback with bounded native/read dependencies."""
from pathlib import Path
import sys
import re

from batch_common import ROOT, read_packet_graph_sources, write_fixture

PRODUCT = ROOT / "src/product"
source = (PRODUCT / "adapters/vpn/product_vpn_tun_adapter.c").read_text()
tun_header = (PRODUCT / "adapters/vpn/product_vpn_tun_adapter.h").read_text()
driver = (PRODUCT / "adapters/vpn/product_vpn_flow_stack.c").read_text()
header = (PRODUCT / "vpp/product_packet_graph.h").read_text()
graph = read_packet_graph_sources(ROOT)


def function(name, source=source):
    match = re.search(r"(?:static )?(?:inline )?(?:void|int|unsigned|u32|uint32_t|uint64_t|tun_result_t|tun_lane_t \*|clib_file_t \*|clib_error_t \*)\s*" + name + r"\s*\(", source)
    assert match, name
    opening = source.index("{", match.end())
    depth, end = 1, opening + 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[match.start():end] + "\n"


item_end = header.index("} product_packet_graph_external_item_t;") + len("} product_packet_graph_external_item_t;")
item_begin = header.rfind("typedef struct", 0, item_end)
prefix = r'''
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/if_tun.h>
#ifndef TUN_F_USO4
#define TUN_F_USO4 0x20
#endif
#ifndef TUN_F_USO6
#define TUN_F_USO6 0x40
#endif
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/un.h>
#include "runtime/topology/product_runtime_topology.h"
#include "vpp/product_linux_tun_vnet.h"
#include "core/packet/product_packet.h"
#include "bridge/product_packet_completion.h"
#include "bridge/product_packet_batch.h"
#include "adapters/vpn/product_vpn_return_credit.h"
#include "adapters/vpn/product_vpn_return_stamp.h"
#include "adapters/vpn/product_vpn_flow_stack_private.h"
#include "adapters/vpn/product_vpn_socket_broker.h"
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef double f64;
typedef struct { u32 thread_index, main_loop_count; } vlib_main_t;
typedef struct clib_file_s clib_file_t;
struct clib_file_s { u32 file_descriptor, polling_thread_index, private_data; const char *(*read_function)(clib_file_t *); char *description; };
typedef struct { u8 opaque[40], opaque2[56], data[256]; u16 current_length; } vlib_buffer_t;
typedef struct { u64 revision, event_elapsed_ns; } sakamoto_product_network_snapshot_t;
typedef const char clib_error_t;
typedef struct { u64 value; int valid, trailing; } unformat_input_t;
typedef struct { int unused; } vlib_cli_command_t;
#include "vpp/product_vpn_pending_slots.h"
#define clib_error_return(unused,message) (message)
#define UNFORMAT_END_OF_INPUT 0
#define TUN_CONTROL_SLOTS 2
#define CLIB_CACHE_LINE_BYTES 64
#define clib_warning(...) ((void)0)
#define format(...) ((char *)"tun-control")
#if TEST_TCP_BATCH
#define SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT 1
#endif
typedef struct {u32 file; int fd;} tun_control_t;
#define clib_memset memset
'''
prefix += tun_header[tun_header.index("enum {"):tun_header.index("/* The native packet graph")]
prefix += source[source.index("#define TUN_PENDING"):source.index("_Static_assert(TUN_CAPTURE_BATCH_CAPACITY")]
prefix += '_Static_assert(TUN_PENDING == 256 && PRODUCT_VPN_RETURN_CAPACITY == 128, "ledger sizes");\n'
owner_begin = source.rfind("typedef struct", 0, source.index("product_vpn_return_credit_t credit;"))
prefix += source[owner_begin:source.index("static u32 active_owner_count")]
prefix += source[source.index("typedef enum {\n  TUN_READ_ACTIVE"):source.index("extern vlib_node_registration_t")]
prefix += r'''
static vlib_main_t vm = {.thread_index = 3};
typedef struct {
  u64 generation;
  u32 accepting, enabled, owner_count, primary_credit_limit;
  struct { u32 value; } handoff_credits[PRODUCT_VPN_RETURN_WORKERS];
  u32 lifecycle_handoffs;
  u64 credit_reject_by_owner[PRODUCT_VPN_RETURN_WORKERS];
  u64 enqueue_reject_by_owner[PRODUCT_VPN_RETURN_WORKERS];
  u64 primary_published, primary_rejected;
  product_adapter_obligation_kind_t adapter_kind;
} product_packet_graph_main_t;
static product_packet_graph_main_t product_packet_graph_main;
static u32 active_owner_count(void) { return product_packet_graph_main.owner_count; }
typedef struct { int32_t lwp; } vlib_worker_thread_t;
static vlib_worker_thread_t vlib_worker_threads[1];
#define vec_len(v) ((void)(v), 0U)
typedef struct product_packet_graph_vpn_batch product_packet_graph_vpn_batch_t;
typedef enum { PRODUCT_HANDOFF_PRIMARY, PRODUCT_HANDOFF_CORRECTIVE } product_handoff_stage_t;
#define clib_atomic_cmp_and_swap_acq_relax_n(p,e,v,w) __atomic_compare_exchange_n((p),(e),(v),(w),__ATOMIC_ACQ_REL,__ATOMIC_RELAXED)
#define clib_atomic_load_acq_n(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define clib_atomic_fetch_add_relax(p,n) __atomic_fetch_add((p),(n),__ATOMIC_RELAXED)
#define clib_atomic_fetch_sub_relax(p,n) __atomic_fetch_sub((p),(n),__ATOMIC_RELAXED)
#define PRODUCT_EVIDENCE_SUB(field,n) ((void)0)
#define PRODUCT_EVIDENCE_ADD(field,n) ((void)0)
void product_vpn_tun_primary_recovered(uint64_t generation, uint32_t owner, int capture);
'''
prefix += driver[driver.index("typedef struct {"):driver.index("static u32 active_owner_count")]
pressure_end = header.index("} product_primary_pressure_t;") + len("} product_primary_pressure_t;")
prefix += header[header.rfind("typedef struct", 0, pressure_end):pressure_end] + "\n"
prefix += function("driver_quanta", driver)
prefix += function("product_vpn_tun_primary_watermark", tun_header)
prefix += re.search(r"^#define PRODUCT_GRAPH_HANDOFF_CREDITS \d+$", graph, re.M).group(0) + "\n"
prefix += "".join(function(name, graph) for name in (
    "product_packet_graph_handoff_credits", "product_packet_graph_primary_pressure",
    "product_packet_graph_primary_reject_mask",
    "product_packet_graph_primary_credit_available", "product_packet_graph_primary_zero_configured",
    "product_handoff_credit_take_up_to", "product_handoff_credit_reserve", "product_handoff_credit_release",
    "product_primary_credit_notify", "product_primary_credit_returned"))
prefix += r'''
enum { TEST_BUFFERS = TUN_PENDING + TUN_CAPTURE_BUDGET };
static vlib_buffer_t buffers[TEST_BUFFERS];
static unsigned allocated, freed[TEST_BUFFERS], accepted[TEST_BUFFERS], attempts[TEST_BUFFERS], successful_read[TEST_BUFFERS], pauses;
static unsigned input_count, reads, fail_read_at, reject_odd;
static int read_error, read_eof;
static unsigned chunks[TEST_BUFFERS], native_alloc_fail_at, alloc_calls, free_calls, free_last, read_index;
static unsigned submit_calls, submit_sizes[TEST_BUFFERS], submit_buffers[TEST_BUFFERS], submit_count;
static u64 debts[4];
static unsigned configured;
static int unformat(unformat_input_t *input, const char *format, u64 *value) {
  assert(!strcmp(format, "%llu")); *value = input->value; return input->valid;
}
static int unformat_check_input(unformat_input_t *input) { return input->trailing; }
static u32 product_packet_graph_enabled(void) { return 1; }
static u64 product_packet_graph_obligation_debt(void) { return debts[0]; }
static u64 product_packet_graph_buffer_debt(void) { return debts[1]; }
static u64 product_packet_graph_handoff_debt(void) { return debts[2]; }
static u64 product_packet_graph_completion_frame_debt(void) { return debts[3]; }
static void vlib_cli_output(vlib_main_t *main, const char *format, ...) {
  assert(main->thread_index == 3 && format); ++configured;
}
static vlib_main_t *vlib_get_main(void) { return &vm; }
static u32 vlib_get_thread_index(void) { return vm.thread_index; }
static u32 vlib_get_worker_index(u32 thread) { assert(thread); return thread - 1; }
static u32 vlib_get_worker_thread_index(u32 worker) { return worker + 1; }
static u64 trace_monotonic_ns(void) { static u64 now; return ++now; }
static u64 tun_capture_ticks(void) { return trace_monotonic_ns(); }
static unsigned adds, scheduled, primary_scheduled, interrupts, release_on_delete;
typedef int vlib_node_runtime_t;
typedef int vlib_frame_t;
#define VLIB_NODE_FN(name) static unsigned name##_fn
static struct { u32 index; } product_vpn_tun_buffer_retry_node = {31}, product_vpn_tun_credit_node = {32};
static struct { u32 index; } product_vpn_tun_tail_node = {35};
static struct { u32 index; } product_vpn_tun_primary_retry_node = {34};
static struct { u32 index; } product_vpn_flow_stack_input_node = {33};
static vlib_main_t *vlib_get_main_by_index(u32 thread) {
  assert(thread == vm.thread_index); return &vm;
}
static void vlib_node_set_interrupt_pending(vlib_main_t *main, u32 node) {
  assert(main == &vm && node == (vm.thread_index<=active_owner_count()?33U:32U)); ++interrupts;
}
static int vlib_node_is_scheduled(vlib_main_t *main, u32 node) {
  assert(main == &vm && (node == 31 || node == 34));
  return node == 31 ? scheduled : primary_scheduled;
}
static void vlib_node_schedule(vlib_main_t *main, u32 node, f64 delay) {
  assert(main == &vm);
  if (node == 34) {
    assert(delay == .00025 && !primary_scheduled); ++primary_scheduled;
  } else {
    assert(node == 31 && delay == .05 && !scheduled); ++scheduled;
  }
}
enum { UNIX_FILE_UPDATE_DELETE, UNIX_FILE_UPDATE_ADD };
static clib_file_t subscription = {.file_descriptor = 19};
static void product_packet_graph_retry_admit(vlib_main_t *main, vlib_node_runtime_t *node,
  product_vpn_admit_hold_t *hold, int stopping) {
  (void)main; (void)node; (void)hold; (void)stopping;
  assert(!"unexpected backlog");
}
static void dequeue(unsigned count) {
  for (unsigned i=0; i<count; ++i) product_primary_credit_returned(&product_packet_graph_main, 0,1);
}
static void file_update(clib_file_t *file, int action) {
  assert(file == &subscription);
  assert(vm.thread_index == vlib_get_worker_thread_index(tun.lanes[0].origin_worker));
  if (action == UNIX_FILE_UPDATE_DELETE) {
    assert(pauses == adds); ++pauses;
    dequeue(release_on_delete);
    release_on_delete = 0;
  } else {
    assert(action == UNIX_FILE_UPDATE_ADD && pauses == adds + 1); ++adds;
  }
}
static unsigned clib_file_get_calls;
static struct { void (*file_update)(clib_file_t *, int); } file_main = {file_update};
static clib_file_t *clib_file_get(void *main, u32 index) {
  ++clib_file_get_calls;
  assert(main == &file_main && index == tun.lanes[0].tun_file); return &subscription;
}
static void product_dns_bridge_vpn_reply_freed(vlib_main_t *main, u32 bi,
                                             const product_packet_completion_frame_t *frame) {
  assert(main == &vm && bi == 99 && frame->obligation.packet_id == 1);
}
static int vlib_buffer_alloc(vlib_main_t *main, u32 *index, unsigned count) {
  assert(main == &vm && count && count<=16 && allocated+count<=TEST_BUFFERS);
  assert(count<=TUN_PENDING-tun.lanes[0].capture.count);
  chunks[alloc_calls++] = count;
  if(count>native_alloc_fail_at-allocated)count=native_alloc_fail_at-allocated;
  for(unsigned i=0;i<count;i++)index[i]=allocated++;
  return (int)count;
}
static vlib_buffer_t *vlib_get_buffer(vlib_main_t *main, u32 index) {
  assert(main == &vm && index < allocated && !freed[index]);
  read_index=index;return &buffers[index];
}
static void vlib_buffer_reset(vlib_buffer_t *buffer) { buffer->current_length = 0; }
static void *vlib_buffer_get_current(vlib_buffer_t *buffer) { return buffer->data; }
static u32 vlib_buffer_get_default_data_size(vlib_main_t *main) { assert(main == &vm); return 256; }
static void vlib_buffer_free(vlib_main_t *main, u32 *index, unsigned count) {
  assert(main == &vm && count && count<=16);
  ++free_calls;free_last=count;
  for(unsigned i=0;i<count;i++){
    assert(index[i]<allocated && !accepted[index[i]] && !freed[index[i]]);
    ++freed[index[i]];
  }
}
static ssize_t fake_read(int fd, void *data, size_t capacity) {
  if(fd==20){assert(capacity==sizeof(u64));*(u64 *)data=1;return sizeof(u64);}
  assert((fd == 19 || fd == 29) && capacity == 256);
  if (reads == fail_read_at) { errno = read_error; return read_eof ? 0 : -1; }
  if (reads == input_count) { errno = EAGAIN; return -1; }
  assert(allocated && data==buffers[read_index].data && !successful_read[read_index]);
  successful_read[read_index]=reads+1;
  memset(data, (int)(++reads), 32); return 32;
}
#define read fake_read
static u32 expected_snapshot_ifindex = 9;
static u32 product_network_snapshot_context(u32 interface) { assert(interface == expected_snapshot_ifindex); return 4; }
static const sakamoto_product_network_snapshot_t *product_network_snapshot_current(void) {
  static const sakamoto_product_network_snapshot_t snapshot = {0}; return &snapshot;
}
static u64 product_packet_graph_trace_limit(void) { return 0; }
static unsigned clib_file_del_calls;
static u32 clib_file_del_last_index;
static void clib_file_del_by_index(void *main, u32 index) {
  assert(main == &file_main && index != ~0U);
  ++clib_file_del_calls;
  clib_file_del_last_index = index;
}
static unsigned graph_starts, return_inits, listener_adds, snapshot_starts, driver_starts, tun_file_adds;
static int fake_ioctl_reject_fd = -1;
static const char *fake_tun_ifname = "tun1";
static unsigned fake_if_nametoindex(const char *name) {
  if (!strcmp(name, "tun1")) return 11U;
  return 9U;
}
#define if_nametoindex fake_if_nametoindex
static int fake_ioctl(int fd, unsigned long req, ...) {
  if (req == TUNGETIFF) {
    if (fd < 0 || fd == fake_ioctl_reject_fd) { errno = EBADF; return -1; }
    __builtin_va_list ap;
    __builtin_va_start(ap, req);
    struct ifreq *ifr = __builtin_va_arg(ap, struct ifreq *);
    __builtin_va_end(ap);
    memset(ifr, 0, sizeof(*ifr));
    strncpy(ifr->ifr_name, fake_tun_ifname, IFNAMSIZ - 1);
    ifr->ifr_flags = IFF_TUN | IFF_NO_PI;
    return 0;
  }
  errno = ENOTTY;
  return -1;
}
#define ioctl fake_ioctl
static int fake_fcntl(int fd, int cmd, ...) {
  if (fd < 0 || fd == fake_ioctl_reject_fd) { errno = EBADF; return -1; }
  if (cmd == F_GETFL) return O_RDWR;
  if (cmd == F_SETFL || cmd == F_SETFD) return 0;
  errno = EINVAL;
  return -1;
}
#define fcntl fake_fcntl
static int product_vpn_tun_enabled(void) { return 1; }
static u32 vlib_num_workers(void) { return 3; }
static int product_vpn_tun_product_mode(void) { return 0; }
static int init_credit(product_vpn_return_credit_t *credit,u64 generation,u32 capacity) {
  assert(generation && capacity==PRODUCT_VPN_RETURN_CAPACITY);++return_inits;
  return product_vpn_return_credit_init(credit,generation,capacity);
}
#define product_vpn_return_credit_init init_credit
static int fake_socket(int domain,int type,int protocol) {
  assert(domain==AF_UNIX && type==(SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC) && !protocol);return 27;
}
static int fake_bind(int fd,const struct sockaddr *address,socklen_t length) {
  assert(fd==27 && address->sa_family==AF_UNIX && length==sizeof(struct sockaddr_un));return 0;
}
static int fake_listen(int fd,int backlog) { assert(fd==27 && backlog==4);return 0; }
static int fake_close(int fd) { assert(fd==27);return 0; }
static int fake_unlink(const char *path) { assert(path && *path);return 0; }
#define socket fake_socket
#define bind fake_bind
#define listen fake_listen
#define close fake_close
#define unlink fake_unlink
static int product_packet_graph_start_external(vlib_main_t *main,u64 generation,product_adapter_obligation_kind_t kind) {
  assert(main==&vm && generation && kind==PRODUCT_ADAPTER_OBLIGATION_VPN_TUN);
  product_packet_graph_main.generation=generation;
  ++graph_starts;return 1;
}
static void product_packet_graph_stop_external(vlib_main_t *main) { assert(main==&vm); }
static int product_vpn_flow_stack_driver_start(vlib_main_t *main,u64 generation) {
  assert(main==&vm && generation);++driver_starts;return 1;
}
static void product_vpn_uid_resolver_start(u64 generation) { assert(generation); }
static void product_network_snapshot_start(u64 generation) { assert(generation);++snapshot_starts; }
static clib_error_t *tun_control_accept(clib_file_t *file) { (void)file;return 0; }
static clib_error_t *tun_read_ready(clib_file_t *file);
static u32 clib_file_add(void *main,clib_file_t *file) {
  assert(main==&file_main && file->description);
  if (file->read_function == tun_control_accept) {
    assert(file->file_descriptor==27 && !file->polling_thread_index);
    return ++listener_adds;
  }
  assert(file->read_function == tun_read_ready);
  subscription.file_descriptor = file->file_descriptor;
  subscription.polling_thread_index = file->polling_thread_index;
  return 100U + (++tun_file_adds);
}
'''

dependencies = r'''
static u64 ticks, timer_deadline;
static unsigned timer_calls, broker_messages, broker_cost, notifications, reactor_marks, heap_purge_calls, stack_reclaim_calls;
static int product_vpn_heap_purge_platform(void) { ++heap_purge_calls; return 1; }
void product_vpn_flow_stack_reclaim_idle(product_vpn_flow_stack_t *stack) { (void)stack; ++stack_reclaim_calls; }
static u64 heap_purge_last_ns;
#define PRODUCT_VPN_HEAP_PURGE_IDLE_NS 2000000000ULL
#define PRODUCT_VPN_HEAP_PURGE_COOLDOWN_NS 5000000000ULL
void product_vpn_flow_stack_mark_reactor_ready(product_vpn_flow_stack_t *stack) {
  assert(stack == owners[1].stack);
  ++reactor_marks;
}
static uint32_t product_vpn_tun_return_available(uint32_t owner, uint64_t generation) {
  assert(owner==1 && vm.thread_index==2 && generation==tun.generation);
  return 16;
}
uint32_t product_vpn_flow_stack_notify_return_credit(product_vpn_flow_stack_t *stack,
    uint64_t generation, uint32_t available) {
  assert(stack==owners[1].stack && generation==tun.generation && available==16);
  assert(vm.thread_index==2);
  ++notifications;
  return 3;
}
static u64 clock_ns(void) { return ++ticks; }
static int set_timer(int fd, int flags, const struct itimerspec *timer, struct itimerspec *old) {
  assert(fd==20 && flags==TFD_TIMER_ABSTIME && !old);
  assert(!timer->it_interval.tv_sec && !timer->it_interval.tv_nsec);
  timer_deadline=(u64)timer->it_value.tv_sec*1000000000+timer->it_value.tv_nsec;
  ++timer_calls;return 0;
}
#define timerfd_settime set_timer
static product_vpn_socket_broker_reply_fn reply;
static product_vpn_socket_broker_invalidate_fn invalidate;
static product_vpn_socket_broker_underlay_fn underlay_config;
unsigned product_vpn_socket_broker_receive_ex(product_vpn_socket_broker_t *broker, unsigned budget,
    product_vpn_socket_broker_reply_fn response, product_vpn_socket_broker_invalidate_fn event,
    product_vpn_socket_broker_underlay_fn underlay, void *opaque) {
  assert(opaque==&owners[1] && broker==&owners[1].broker && budget==owners[1].broker_budget);
  assert(budget==8 || budget==16 || budget==32);
  assert(response==reply && event==invalidate && underlay==underlay_config);
  unsigned n=broker_messages<budget?broker_messages:budget;
  broker_messages-=n;ticks+=broker_cost;return n;
}
static unsigned submit_item(const product_packet_graph_external_item_t *item) {
  u32 index = item->buffer_index;
  assert(index < allocated && !freed[index] && !attempts[index]++);
  assert(item->obligation.kind == PRODUCT_ADAPTER_OBLIGATION_VPN_TUN);
  assert(item->obligation.queue_generation == tun.generation);
  assert(item->obligation.origin_worker == active_owner_count() && item->obligation.origin_lane == 0);
  assert(item->platform.provenance == PRODUCT_PACKET_PROVENANCE_VPN_TUN);
  assert(item->platform.uid == 10456 && item->platform.network_context_id == 4);
  unsigned token = (unsigned)item->obligation.token;
  assert(tun.lanes[0].capture.slots[token % TUN_PENDING].token == token);
  assert(tun.lanes[0].capture.slots[token % TUN_PENDING].buffer == index);
  for (unsigned byte = 0; byte < 32; ++byte) assert(buffers[index].data[byte] == (u8)successful_read[index]);
  if (reject_odd && (token & 1)) return 0;
  accepted[index] = 1;
  submit_buffers[submit_count++] = index;
  return 1;
}
static u32 product_packet_graph_submit_external_batch(vlib_main_t *main,
  const product_packet_graph_external_item_t *items, u32 count, u8 *mask) {
  assert(main == &vm && count && count <= TUN_CAPTURE_BATCH_CAPACITY);
  submit_sizes[submit_calls++] = count;
  unsigned total = 0;
  for (u32 i = 0; i < count; ++i) total += mask[i] = submit_item(&items[i]);
  return total;
}
static int product_packet_graph_submit_external(vlib_main_t *main, u32 index,
  const product_platform_packet_facts_t *platform, const product_adapter_obligation_t *obligation) {
  assert(main == &vm);
  submit_sizes[submit_calls++] = 1;
  product_packet_graph_external_item_t item = {.buffer_index = index, .platform = *platform, .obligation = *obligation};
  return submit_item(&item);
}
static unsigned idle_reclaim_calls;
static void product_packet_graph_reclaim_idle_owner(vlib_main_t *main) {
  (void)main;
  ++idle_reclaim_calls;
}
'''
dependencies += driver[driver.index("enum { STACK_REACTOR"):driver.index("static clib_error_t *read_ready")]
dependencies += "".join(function(name, driver) for name in (
    "schedule", "configure_broker_budget", "product_vpn_flow_stack_driver_input_done",
    "product_vpn_flow_stack_driver_return_recovered", "arm_timer", "read_ready", "drain_broker",
    "consume_return_credit", "record_step",
    "product_vpn_heap_purge_try", "product_vpn_heap_purge_observe"))

suffix = r'''
static void reset(unsigned limit, unsigned count) {
  memset(&tun, 0, sizeof(tun)); tun.queues=1; memset(buffers, 0, sizeof(buffers));
  memset(freed, 0, sizeof(freed)); memset(accepted, 0, sizeof(accepted));
  memset(attempts, 0, sizeof(attempts)); memset(successful_read, 0, sizeof(successful_read)); memset(submit_sizes, 0, sizeof(submit_sizes));
  tun.generation = 8041; tun.lanes[0].origin_worker = 2; tun.lanes[0].tun_fd = 19;
  tun.lanes[0].capture.generation = tun.generation;
  vm.thread_index = 3;
  product_packet_graph_main = (product_packet_graph_main_t){
    .generation=tun.generation, .accepting=1, .enabled=1, .owner_count=2,
    .primary_credit_limit=48, .handoff_credits={{48},{48}}, .adapter_kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN};
  adds = scheduled = primary_scheduled = interrupts = release_on_delete = 0;
  alloc_calls=free_calls=free_last=0;
  memset(returns, 0, sizeof(returns));
  tun.capture_batch_limit = limit; tun.test_uid = 10456; tun.test_uid_known = 1;
  tun.snapshot_interface = 9; allocated = reads = submit_calls = submit_count = pauses = 0;
  input_count = count; fail_read_at = UINT32_MAX; reject_odd = 0; read_error = EAGAIN; read_eof = 0; native_alloc_fail_at = UINT32_MAX;
  tun.enabled = 1; memset(debts, 0, sizeof(debts)); configured = 0;
}
static void callback(void) { vm.main_loop_count++; clib_file_t file = {.file_descriptor = 19}; assert(!tun_read_ready(&file)); }
static void audit(unsigned captured, unsigned delivered) {
  assert(tun.lanes[0].captured == captured && reads == captured && tun.lanes[0].submitted == delivered);
  assert(tun.lanes[0].capture.count == delivered && submit_count == delivered);
  assert(tun.lanes[0].capture_alloc_calls==alloc_calls && tun.lanes[0].capture_alloc_buffers==allocated);
  assert(tun.lanes[0].capture_alloc_unused + tun.lanes[0].cached_count == allocated - captured);
  assert(tun.lanes[0].cached_count <= sizeof(tun.lanes[0].cached_buffers) / sizeof(tun.lanes[0].cached_buffers[0]));
  for (unsigned i=0; i<tun.lanes[0].cached_count; ++i) {
    unsigned bi = tun.lanes[0].cached_buffers[i];
    assert(bi<allocated && !freed[bi] && !accepted[bi] && !successful_read[bi]);
    for (unsigned j=0; j<i; ++j) assert(tun.lanes[0].cached_buffers[j]!=bi);
  }
  unsigned ledger = 0, released = 0;
  for (unsigned i = 0; i < allocated; ++i) {
    assert(!(accepted[i] && freed[i])); released += freed[i];
    assert(attempts[i] == !!successful_read[i]);
  }
  for (unsigned i = 0; i < TUN_PENDING; ++i) ledger += tun.lanes[0].capture.slots[i].token != 0;
  assert(ledger == delivered && released + tun.lanes[0].cached_count == allocated - delivered);
}
static void generation_defaults(void) {
  reset(1,0); tun.enabled=0;
  assert(setenv("SAKAMOTO_VPP_RUNTIME_DIR","/tmp/capture-start-seam",1)==0);
  assert(setenv("SAKAMOTO_PRODUCT_OWNER_COUNT","2",1)==0);
  assert(setenv("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID","3",1)==0);
  const char *arms[] = {"SAKAMOTO_PRODUCT_VPN_OWNER_LOCAL_RETURN",
    "SAKAMOTO_PRODUCT_VPN_ADMIT_HOLD", "SAKAMOTO_PRODUCT_VPN_ADAPTIVE_ALLOC",
    "SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE"};
  for(unsigned i=0;i<4;i++) assert(!unsetenv(arms[i]));
  assert(product_vpn_tun_start(&vm,9001));
  assert(tun.capture_buf_cache && tun.adaptive_alloc && tun.admit_hold && tun.owner_local_return && tun.lanes[0].start_quantum==1);
  for(unsigned i=0;i<4;i++) {
    assert(!setenv(arms[i],"0",1));
    for(unsigned j=0;j<4;j++) assert(tun_option(arms[j])==(j>i));
  }
  assert(tun.capture_buf_cache && tun.adaptive_alloc && tun.admit_hold && tun.owner_local_return);
  tun.lanes[0].tun_fd=19; /* attach after startup */
  assert(tun.capture_batch_limit==64 && tun.generation==9001 && tun.enabled);
  assert(graph_starts==1 && driver_starts==1 && snapshot_starts==1 && listener_adds==1 && return_inits==2);
  unformat_input_t scalar={.value=1,.valid=1};
  assert(!tun_capture_batch_cli(&vm,&scalar,0) && tun.capture_batch_limit==1);
  assert(!product_vpn_tun_start(&vm,9002) && tun.capture_batch_limit==1);
  /* The lifecycle dependency has completed an empty generation: startup itself
   * must overwrite the old scalar diagnostic override for the next one. */
  tun.enabled=0;
  returns[0].next_token=17; returns[0].sequence_exhausted=1;
  assert(product_vpn_tun_start(&vm,9002));
  assert(!tun.capture_buf_cache && !tun.adaptive_alloc && !tun.admit_hold && !tun.owner_local_return);
  assert(tun.capture_batch_limit==64 && tun.generation==9002);
  assert(graph_starts==2 && driver_starts==2 && snapshot_starts==2 && listener_adds==2 && return_inits==4);
  for(unsigned i=0;i<2;i++)assert(returns[i].stamps.generation==9002 && returns[i].credit.generation==9002);
  assert(!returns[0].next_token && !returns[0].sequence_exhausted);
  tun.lanes[0].tun_fd=19;
  callback(); callback(); audit(0,0);
  assert(alloc_calls==2 && free_calls==2 && !tun.lanes[0].cached_count);
  assert(!unsetenv("SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE"));
}
static void n1(unsigned limit, unsigned count, u32 available) {
  reset(limit, count);
  tun.lanes[0].origin_worker = product_packet_graph_main.owner_count = 1;
  vm.thread_index = 2;
  product_packet_graph_main.handoff_credits[0].value = available;
  product_packet_graph_main.lifecycle_handoffs = 48 - available;
}
static void free_return(void) {
  tun_return_owner_t *owner = &returns[0];
  u64 token = (UINT64_C(1) << 63) | 128;
  owner->stamps.generation = tun.generation;
  assert(!product_vpn_return_credit_init(&owner->credit, tun.generation, 128));
  assert(product_vpn_return_credit_take(&owner->credit, tun.generation));
  assert(product_vpn_return_stamp_publish(&owner->stamps, tun.generation, token, 7));
  product_packet_completion_frame_t frame = {
    .obligation = {.packet_id=1, .token=token, .queue_generation=tun.generation,
                   .kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN, .origin_worker=tun.lanes[0].origin_worker},
    .flags=PRODUCT_COMPLETION_FLOW_STACK_RETURN};
  product_vpn_tun_return_freed(&vm, 99, &frame);
  assert(!product_vpn_return_credit_used(&owner->credit) && product_vpn_return_stamp_empty(&owner->stamps));
}
static void free_original(u64 token) {
  product_vpn_pending_slot_t *slot = &tun.lanes[0].capture.slots[token % TUN_PENDING];
  assert(slot->token == token && tun.lanes[0].capture.count);
  assert(product_vpn_pending_release(&tun.lanes[0].capture, tun.generation, token, slot->buffer));
  product_packet_completion_frame_t frame = {
    .obligation = {.token=token, .queue_generation=tun.generation,
                   .kind=PRODUCT_ADAPTER_OBLIGATION_VPN_TUN, .origin_worker=tun.lanes[0].origin_worker}};
  product_vpn_tun_return_freed(&vm, slot->buffer, &frame);
}
static void recovery_watermark(void) {
  product_packet_graph_main_t *g = &product_packet_graph_main;
  assert(product_vpn_tun_primary_watermark(0)==0);
  const u32 capacities[] = {1, 7, 31, 32, 33, 48};
  for (unsigned i=0; i<sizeof(capacities)/sizeof(capacities[0]); ++i) {
    u32 capacity = capacities[i], expected = capacity < 32 ? capacity : 32;
    assert(product_vpn_tun_primary_watermark(capacity)==expected);
    /* A crossing just before the arm must be visible without another edge.
     * One credit short, neither a stale IRQ nor a callback may resume. */
    for (unsigned before=expected-1; before<=expected; ++before) {
      n1(64,64,0);
      g->primary_credit_limit = g->lifecycle_handoffs = capacity;
      release_on_delete = before;
      callback();
      assert(!interrupts && !allocated);
      if (before < expected) {
        product_vpn_tun_credit_node_fn(&vm,0,0);
        callback();
        assert(!adds && !allocated && tun.lanes[0].primary_waiting);
        dequeue(1);
        assert(interrupts==1 && !adds && !tun.lanes[0].primary_waiting);
        vlib_main_t wrong_lane = {.thread_index=1};
        product_vpn_tun_credit_node_fn(&wrong_lane,0,0);
        assert(!adds);
        product_vpn_tun_credit_node_fn(&vm,0,0);
      }
      assert(adds==1 && !tun.lanes[0].read_paused && !tun.lanes[0].primary_waiting);
      callback(); audit(expected,expected);
    }
  }
  /* FIFO recovers below the capture threshold. Jump past 32, then to
   * full after a new arm. Neither edge may require an exact +1. */
  n1(64,0,0); tun.lanes[0].primary_waiting=1|TUN_WAIT_CAPTURE;
  product_primary_credit_returned(g,0,5);
  assert(interrupts==1 && tun.lanes[0].primary_waiting==TUN_WAIT_CAPTURE);
  product_primary_credit_returned(g,0,30);
  assert(interrupts==2 && !tun.lanes[0].primary_waiting && g->handoff_credits[0].value==35);
  tun.lanes[0].primary_waiting=TUN_WAIT_CAPTURE;
  product_primary_credit_returned(g,0,13);
  assert(interrupts==3 && !tun.lanes[0].primary_waiting && !g->lifecycle_handoffs);
  n1(64,0,0); tun.lanes[0].primary_waiting=1|TUN_WAIT_CAPTURE;
  product_primary_credit_returned(g,0,48);
  assert(interrupts==1 && !tun.lanes[0].primary_waiting && !g->lifecycle_handoffs);
  /* Multi-owner reopens on the first credit of ANY shard. */
  reset(64,4); g->handoff_credits[0].value=g->handoff_credits[1].value=0;
  g->lifecycle_handoffs=96; callback();
  assert(tun.lanes[0].primary_waiting && !allocated && pauses==1);
  product_primary_credit_returned(g,1,1);
  assert(interrupts==1 && !tun.lanes[0].primary_waiting);
  product_vpn_tun_credit_node_fn(&vm,0,0);
  callback(); audit(1,1);
  assert(adds==1 && !g->handoff_credits[0].value && g->handoff_credits[1].value==1);
  /* Root never consumes a TUN wait. */
  n1(64,0,0); tun.lanes[0].primary_waiting=1; g->adapter_kind=PRODUCT_ADAPTER_OBLIGATION_ROOT_NFQUEUE;
  dequeue(48); assert(!interrupts && tun.lanes[0].primary_waiting);
}
static void multi_pressure(void) {
  reset(64,256);
  product_packet_graph_main_t *g=&product_packet_graph_main;
  tun.lanes[0].origin_worker=g->owner_count=4;
  vm.thread_index=5;
  g->handoff_credits[2].value=3; g->handoff_credits[3].value=48;
  product_primary_pressure_t pressure;
  product_packet_graph_primary_pressure(tun.generation-1,&pressure);
  assert(!pressure.remaining && !pressure.congested_owner_mask);
  product_packet_graph_primary_pressure(tun.generation,&pressure);
  assert(pressure.remaining==147 && pressure.min_owner_remaining==3);
  assert(pressure.congested_owner_mask==4 && !pressure.saturated_owner_mask);
  /* Brief single-owner credit dip with zero rejections must not stall peers. */
  callback(); audit(64,64);
  assert(!tun.lanes[0].admission_pressure && !pauses);
  reset(64,256);
  tun.lanes[0].origin_worker=g->owner_count=4;
  vm.thread_index=5;
  g->handoff_credits[2].value=3; g->handoff_credits[3].value=48;
  g->primary_rejected=1; g->credit_reject_by_owner[2]=1;
  callback(); audit(3,3);
  assert(tun.lanes[0].admission_pressure && !pauses);
  g->handoff_credits[2].value=0; g->lifecycle_handoffs=48;
  /* Single saturated owner with healthy siblings stays paced (window=32), no global TUN freeze. */
  callback(); audit(35,35);
  assert(tun.lanes[0].admission_pressure && !tun.lanes[0].primary_waiting && !pauses);
  /* Pause TUN only when all owners have zero primary credits remaining. */
  g->handoff_credits[0].value=g->handoff_credits[1].value=g->handoff_credits[2].value=g->handoff_credits[3].value=0;
  g->lifecycle_handoffs=192;
  callback(); audit(35,35);
  assert(tun.lanes[0].primary_waiting && !primary_scheduled && !scheduled && pauses==1);
  product_primary_credit_returned(g,2,1);
  assert(interrupts==1 && !tun.lanes[0].primary_waiting);
  product_vpn_tun_credit_node_fn(&vm,0,0);
  callback(); audit(36,36);
  primary_scheduled=0; product_vpn_tun_primary_retry_node_fn(&vm,0,0);
  assert(adds==1 && !tun.lanes[0].primary_probe); /* late timer no-op */

  reset(64,256);
  g->handoff_credits[0].value=0;
  g->lifecycle_handoffs=48;
  g->primary_rejected=1; g->credit_reject_by_owner[0]=1;
  product_packet_graph_primary_pressure(tun.generation,&pressure);
  assert(pressure.remaining==48 && pressure.min_backlog==0 && pressure.max_backlog==48);
  assert(pressure.saturated_owner_mask==1 && pressure.congested_owner_mask==1);
  /* Healthy sibling (48 credits) still progresses under paced window (32). */
  callback(); audit(32,32);
  assert(tun.lanes[0].admission_pressure && !primary_scheduled && !tun.lanes[0].primary_waiting);

  reset(64,256);
  g->primary_rejected=1; g->credit_reject_by_owner[1]=1;
  callback(); audit(32,32);
  assert(tun.lanes[0].admission_pressure && tun.lanes[0].pressure_owners==2 && !pauses);
  g->primary_rejected++; g->enqueue_reject_by_owner[1]++;
  callback(); audit(48,48);
  tun.lanes[0].stack_pressure_owners=2; callback(); audit(56,56);
  tun.lanes[0].stack_pressure_owners=2; callback(); audit(64,64);
  assert(tun.lanes[0].pressure_shift==3);
  g->primary_rejected++; g->credit_reject_by_owner[0]++;
  callback(); audit(96,96);
  assert(tun.lanes[0].pressure_owners==1 && tun.lanes[0].pressure_shift==1);
  g->primary_published+=63; callback(); audit(128,128);
  assert(tun.lanes[0].admission_pressure && !pauses);
  g->primary_published++; callback(); audit(192,192);
  assert(!tun.lanes[0].admission_pressure && !pauses);

  reset(64,0);
  g->owner_count=PRODUCT_VPN_RETURN_WORKERS;
  for(u32 i=0;i<g->owner_count;i++) g->handoff_credits[i].value=48;
  g->handoff_credits[60].value=0;
  product_packet_graph_primary_pressure(tun.generation,&pressure);
  assert(pressure.saturated_owner_mask==(UINT64_C(1)<<60));
  assert(pressure.congested_owner_mask==pressure.saturated_owner_mask);
  reset(64,5);
  g->handoff_credits[0].value=g->handoff_credits[1].value=0;
  g->lifecycle_handoffs=96; release_on_delete=1;
  callback(); assert(!interrupts && adds==1 && !tun.lanes[0].primary_waiting);
  callback(); audit(1,1);
}
static void input_pressure(void) {
  product_vpn_stack_owner_t owner = {0};
  const u32 depth[] = {0, 512, 767, 768, 1024, 767, 512, 511, 767, 768};
  const u32 turns[] = {8,   8,   8,  16,   32,  16,  16,   8,   8,  16};
  n1(64,0,48);
  for (unsigned i=0; i<sizeof(depth)/sizeof(depth[0]); ++i) {
    owner.snapshot.input_packets = depth[i];
    assert(driver_quanta(&owner)==turns[i]);
  }
  owner.stop_requested=1; assert(driver_quanta(&owner)==8);
  owner.stop_requested=0; reset(64,0); assert(driver_quanta(&owner)==16);
  owner.snapshot.input_packets=960; assert(driver_quanta(&owner)==32);
  owner.snapshot.input_packets=0; assert(driver_quanta(&owner)==8);
  owner.sparse=1; assert(driver_quanta(&owner)==16);
  owner.sparse=0;
  owner.busy_turns=2; assert(driver_quanta(&owner)==16);
  owner.busy_turns=4; assert(driver_quanta(&owner)==32);
}
static void owner_events(void) {
  reset(64,0);vm.thread_index=2;
  product_vpn_stack_owner_t *owner=&owners[1];
  owner->index=1;
  owner->stack=(product_vpn_flow_stack_t *)(void *)owner;
  owner->generation=tun.generation;owner->ready=1;owner->timer_fd=20;
  const char *budget_key="SAKAMOTO_PRODUCT_VPN_BROKER_DRAIN_BUDGET";
  assert(!unsetenv(budget_key) && configure_broker_budget(owner) && owner->broker_budget==8);
  owner->armed_deadline_ns=UINT64_MAX;
  clib_file_t event={.file_descriptor=20,.private_data=STACK_REACTOR};
  product_vpn_flow_stack_driver_input_done(&vm,0);
  u64 first=owner->pending_since_ns;
  for(unsigned i=0;i<64;i++)product_vpn_flow_stack_driver_input_done(&vm,0);
  assert(ticks==first);
  assert(!read_ready(&event) && !drain_broker(owner,ticks) && !owner->broker_drains && reactor_marks==1);
  assert(interrupts==1 && owner->schedule_calls==1 && first);
  assert(product_vpn_stack_take_pending(&owner->pending_since_ns)==first);
  product_vpn_flow_stack_driver_return_recovered(1,tun.generation-1);
  assert(interrupts==1);
  product_vpn_flow_stack_driver_return_recovered(1,tun.generation);
  assert(interrupts==2 && owner->credit_wakes==1 && !owners[0].pending_since_ns);
  assert(owner->credit_recovered && !notifications);
  consume_return_credit(owner); consume_return_credit(owner);
  assert(notifications==1 && !owner->credit_recovered && owner->notified_tasks==3);
  owner->snapshot.tcp_credit_waiters_live=5;
  consume_return_credit(owner);
  assert(notifications==2 && owner->notified_tasks==6);
  owner->snapshot.tcp_credit_waiters_live=0;
  product_vpn_flow_stack_turn_summary_t after={.udp_fast_sparse_drains=1};
  record_step(owner,&after,10);
  after.tcp_commits=1; record_step(owner,&after,20);
  after.udp_fast_sparse_drains=0; record_step(owner,&after,30);
  after.tcp_commits=0; record_step(owner,&after,40);
  assert(owner->hev_step_ns==100 && owner->udp_drain_step_ns==10 && owner->mixed_step_ns==20);
  assert(owner->tcp_progress_step_ns==30 && owner->other_step_ns==40);
  /* Idle heap purge state machine: pure idle never purges; active->idle>=2s purges once;
   * sibling owner within 5s process-wide cooldown clears dirty flag without re-purging;
   * next burst after >=5s cooldown purges again. */
  heap_purge_calls=0; heap_purge_last_ns=0; idle_reclaim_calls=0;
  owners[0].had_sessions_since_purge=0; owners[0].idle_since_ns=0; owners[0].heap_purges=0;
  owner->had_sessions_since_purge=0; owner->idle_since_ns=0; owner->heap_purges=0;
  product_vpn_flow_stack_turn_summary_t idle_s={0}, active_s={.sessions_live=1};
  product_vpn_heap_purge_observe(owner,&idle_s,1000000000ULL);
  product_vpn_heap_purge_observe(owner,&idle_s,9000000000ULL);
  assert(!heap_purge_calls && !idle_reclaim_calls && !owner->heap_purges && !owner->had_sessions_since_purge);
  product_vpn_heap_purge_observe(owner,&active_s,10000000000ULL);
  assert(owner->had_sessions_since_purge && !owner->idle_since_ns);
  product_vpn_heap_purge_observe(owner,&idle_s,11000000000ULL);
  product_vpn_heap_purge_observe(owner,&idle_s,12999999999ULL);
  assert(!heap_purge_calls && !idle_reclaim_calls && owner->idle_since_ns==11000000000ULL);
  product_vpn_heap_purge_observe(owner,&idle_s,13000000000ULL);
  assert(heap_purge_calls==1 && idle_reclaim_calls==1 && owner->heap_purges==1 && !owner->had_sessions_since_purge);
  /* Sibling owner that went idle BEFORE the 13s purge still reclaims its own flow arenas
   * while clearing dirty bit without triggering a 2nd global heap purge. */
  product_vpn_heap_purge_observe(&owners[0],&active_s,10500000000ULL);
  product_vpn_heap_purge_observe(&owners[0],&idle_s,12000000000ULL);
  product_vpn_heap_purge_observe(&owners[0],&idle_s,14500000000ULL);
  assert(heap_purge_calls==1 && idle_reclaim_calls==2 && !owners[0].heap_purges && !owners[0].had_sessions_since_purge);
  /* Sibling owner active AFTER 13s stays dirty during cooldown, then purges once >=18s. */
  product_vpn_heap_purge_observe(&owners[0],&active_s,13500000000ULL);
  product_vpn_heap_purge_observe(&owners[0],&idle_s,14000000000ULL);
  product_vpn_heap_purge_observe(&owners[0],&idle_s,16500000000ULL);
  assert(heap_purge_calls==1 && owners[0].had_sessions_since_purge);
  product_vpn_heap_purge_observe(&owners[0],&idle_s,18000000000ULL);
  assert(heap_purge_calls==2 && owners[0].heap_purges==1 && !owners[0].had_sessions_since_purge);
  event.private_data=STACK_BROKER;broker_messages=10;
  assert(!read_ready(&event) && interrupts==2 && owner->broker_ready && reactor_marks==1);
  assert(product_vpn_stack_take_pending(&owner->pending_since_ns)>first);
  assert(drain_broker(owner,ticks)==8 && owner->broker_ready);
  assert(drain_broker(owner,ticks)==2 && !owner->broker_ready);
  assert(!drain_broker(owner,ticks) && owner->broker_drains==2);
  owner->broker_ready=1; broker_messages=100;
  assert(drain_broker(owner,ticks)==8 && owner->broker_budget==16);
  assert(drain_broker(owner,ticks)==16 && owner->broker_budget==32);
  assert(drain_broker(owner,ticks)==32 && owner->broker_budget==32);
  broker_cost=110000;
  assert(drain_broker(owner,ticks)==32 && owner->broker_ready && owner->broker_budget==8);
  broker_cost=0;
  assert(drain_broker(owner,ticks)==8 && owner->broker_ready);
  assert(drain_broker(owner,ticks)==4 && !owner->broker_ready && !broker_messages);
  for (unsigned budget=8;budget<=32;budget*=2) {
    char value[8]; snprintf(value,sizeof(value),"%u",budget);
    assert(!setenv(budget_key,value,1) && configure_broker_budget(owner));
    owner->broker_ready=1;broker_messages=2*budget+1;
    assert(drain_broker(owner,ticks)==budget && owner->broker_budget==budget);
    broker_cost=110000;
    assert(drain_broker(owner,ticks)==budget && owner->broker_ready);
    assert(drain_broker(owner,ticks)==1 && !owner->broker_ready && owner->broker_budget==budget);
    broker_cost=0;
  }
  assert(!setenv(budget_key,"33",1) && !configure_broker_budget(owner));
  assert(!unsetenv(budget_key) && configure_broker_budget(owner));
  arm_timer(owner,10,999000000);arm_timer(owner,9,1000500000);
  assert(timer_calls==1 && timer_deadline==1009000000);
  arm_timer(owner,3,1000500000);
  assert(timer_calls==2 && timer_deadline==1003000000);
  event.private_data=STACK_TIMER;
  assert(!read_ready(&event) && owner->timer_wakes==1 && interrupts==3);
  arm_timer(owner,0,1003000000);
  assert(timer_calls==3 && timer_deadline==1003000000);
  arm_timer(owner,-1,1003000001);arm_timer(owner,-1,1003000002);
  assert(timer_calls==4 && !timer_deadline && owner->timer_arms==4);
  /* Cut 11b: sliding long-horizon idle timers coalesce within 1s, while
   * exceeding 1s, tightening deadlines, and disarms arm immediately. */
  arm_timer(owner,60000,2000000000ULL);
  assert(timer_calls==5 && timer_deadline==62000000000ULL);
  arm_timer(owner,60000,2001000000ULL);
  arm_timer(owner,60000,2999000000ULL);
  assert(timer_calls==5 && timer_deadline==62000000000ULL);
  arm_timer(owner,60000,3001000000ULL);
  assert(timer_calls==6 && timer_deadline==63001000000ULL);
  arm_timer(owner,10,3001000000ULL);
  assert(timer_calls==7 && timer_deadline==3011000000ULL);
  arm_timer(owner,-1,3001000000ULL);
  assert(timer_calls==8 && !timer_deadline && owner->timer_arms==8);
  owner->stop_requested=1;
  product_vpn_flow_stack_driver_return_recovered(1,tun.generation);
  assert(owner->credit_wakes==1);
}
static void credit_pressure(void) {
  product_packet_graph_main_t *g = &product_packet_graph_main;
  const unsigned sizes[] = {48,49,64};
  for (unsigned i=0; i<3; ++i) for (unsigned limit=1; limit<=64; limit*=4) {
    n1(limit, sizes[i], 48);
    assert(!product_packet_graph_primary_credit_available(1,tun.generation));
    assert(!product_packet_graph_primary_credit_available(0,tun.generation-1));
    g->accepting=0; assert(!product_packet_graph_primary_credit_available(0,tun.generation));
    g->accepting=1; callback(); audit(48,48);
    assert(submit_calls==(48+limit-1)/limit && !pauses && !g->lifecycle_handoffs);
    assert(product_packet_graph_primary_credit_available(0,tun.generation)==48);
    for (unsigned j=0; j<48; ++j)
      assert(product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,j+1));
    callback(); audit(48,48);
    assert(tun.lanes[0].pause_primary_pressure==1 && tun.lanes[0].primary_waiting && allocated==48 && !adds);
    product_vpn_tun_primary_recovered(tun.generation-1, 0, 1);
    free_return(); assert(!adds && !interrupts && tun.lanes[0].primary_waiting);
    dequeue(31);
    assert(!interrupts && !adds && tun.lanes[0].primary_waiting);
    dequeue(1);
    assert(interrupts==1 && !adds && !tun.lanes[0].primary_waiting);
    dequeue(16);
    assert(interrupts==1 && !adds && !g->lifecycle_handoffs);
    product_vpn_tun_credit_node_fn(&vm,0,0);
    assert(tun.lanes[0].resume_credit_available==1 && adds==1 && !tun.lanes[0].read_paused && !tun.lanes[0].primary_waiting);
    callback(); audit(sizes[i],sizes[i]);
    assert(tun.lanes[0].resume_without_progress==(sizes[i]==48));
  }
  /* Active capture uses even a single credit. */
  n1(64,64,1); callback(); audit(1,1); assert(!pauses);
  /* A completion may beat the interrupt, but cannot bypass the watermark. */
  n1(64,64,2); callback(); audit(2,2);
  assert(product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,1));
  assert(product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,2));
  callback(); dequeue(31); free_original(1);
  assert(!adds && !interrupts && tun.lanes[0].primary_waiting);
  dequeue(1); free_original(2);
  assert(tun.lanes[0].resume_original_freed==1 && interrupts==1 && adds==1);
  product_vpn_tun_credit_node_fn(&vm,0,0); assert(adds==1);
  /* A queued admission can spend a credit while the IRQ is in flight. */
  n1(64,64,0); callback(); dequeue(32);
  assert(interrupts==1 && product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,1));
  product_vpn_tun_credit_node_fn(&vm,0,0);
  assert(!adds && tun.lanes[0].primary_waiting);
  dequeue(1); assert(interrupts==2);
  product_vpn_tun_credit_node_fn(&vm,0,0); assert(adds==1 && !tun.lanes[0].primary_waiting);
  n1(64,64,0); callback(); dequeue(32); assert(interrupts==1); tun.draining=1;
  product_vpn_tun_credit_node_fn(&vm,0,0); assert(!adds && !allocated);
  n1(64,64,0); g->primary_credit_limit=0; g->lifecycle_handoffs=0;
  callback(); audit(1,1); assert(!pauses); /* explicit rejection probe only */
  tun.lanes[0].fault_capture_alloc_at=2; callback(); assert(scheduled && !adds);
  scheduled=0; product_vpn_tun_buffer_retry_node_fn(&vm,0,0);
  assert(adds==1 && !tun.lanes[0].primary_waiting);
  callback(); audit(2,2);
  /* A local/control batch need not spend the hint. At the capture limit,
   * the next free slot still can't resume reads until credit also recovers. */
  n1(64,258,48);
  for (unsigned i=0; i<6; ++i) callback();
  audit(256,256);
  assert(submit_calls==6 && submit_sizes[5]==16 && tun.lanes[0].pause_pending_full==1);
  for (unsigned j=0; j<48; ++j)
    assert(product_handoff_credit_reserve(g,0,PRODUCT_HANDOFF_PRIMARY,j+81));
  dequeue(31);
  free_original(1); assert(!adds && tun.lanes[0].primary_waiting);
  free_return(); assert(!adds);
  dequeue(1); assert(interrupts==1);
  product_vpn_tun_credit_node_fn(&vm,0,0);
  callback(); assert(reads==257 && tun.lanes[0].capture.count==256 && adds==1);
}
static void blocked_reads(void) {
  reset(64,256); callback(); callback(); callback(); callback(); audit(256,256);
  assert(tun.lanes[0].pause_pending_full==1);
  free_original(2); free_return();
  assert(adds==1 && tun.lanes[0].capture.count==255 && tun.lanes[0].resume_original_freed==1);
  reset(64,258); callback(); free_original(2); callback(); callback(); callback();
  assert(tun.lanes[0].capture.count==255 && !pauses);
  callback(); assert(!tun.lanes[0].pause_next_slot_busy && reads==257);
  assert(tun.lanes[0].pause_pending_full==1 && tun.lanes[0].capture.slots[2].token==258);
  free_return(); assert(!adds && !tun.lanes[0].resume_return_freed);
  free_original(3); assert(adds==1 && tun.lanes[0].resume_original_freed==1);
  callback(); assert(reads==258 && tun.lanes[0].capture.count==256 && !tun.lanes[0].resume_without_progress);
  assert(tun.lanes[0].capture.slots[3].token==259 && tun.lanes[0].capture.slots[1].token==1);
  n1(64,3,48); tun.lanes[0].fault_capture_alloc_at=1; callback();
  assert(tun.lanes[0].pause_native_buffer==1 && scheduled && !tun.lanes[0].capture.count);
  scheduled=0; product_vpn_tun_buffer_retry_node_fn(&vm,0,0);
  assert(tun.lanes[0].resume_buffer_retry==1 && adds==1);
  callback(); audit(3,3);
  n1(64,3,48); tun.lanes[0].fault_capture_alloc_at=1; callback(); free_return();
  assert(tun.lanes[0].resume_return_freed==1 && adds==1 && scheduled);
  tun.lanes[0].fault_capture_alloc_at=2; callback(); assert(tun.lanes[0].pause_native_buffer==2 && scheduled);
  scheduled=0; product_vpn_tun_buffer_retry_node_fn(&vm,0,0);
  assert(adds==2 && tun.lanes[0].resume_without_progress==1); callback(); audit(3,3);
  /* P1-1 regression: external drain (e.g. tun_status() under CLI barrier)
   * releases pending slots while paused in TUN_PAUSE_PENDING_FULL; credit_node
   * running next with drained==0 must still resume TUN reads. */
  reset(64,256); callback(); callback(); callback(); callback(); audit(256,256);
  assert(tun.lanes[0].read_paused==TUN_PAUSE_PENDING_FULL && tun.lanes[0].capture.count==256);
  local_releases[0].ring[0]=(tun_local_release_entry_t){
    .token=1,.buffer=tun.lanes[0].capture.slots[1].buffer,.flags=TUN_LOCAL_REL_ADMITTED};
  __atomic_store_n(&local_releases[0].tail,1,__ATOMIC_RELEASE);
  assert(tun_drain_local_releases(&tun.lanes[0])==1 && tun.lanes[0].capture.count==255);
  assert(tun.lanes[0].read_paused==TUN_PAUSE_PENDING_FULL && adds==0);
  product_vpn_tun_credit_node_fn(&vm,0,0);
  assert(tun.lanes[0].read_paused==TUN_READ_ACTIVE && adds==1 && tun.lanes[0].resume_original_freed==1);
  /* P1-1 regression: cached lane->tun_clib_file must bypass clib_file_get()
   * across tun_pause_reads(), tun_resume_reads(), and tun_delete_read_file(). */
  reset(64,256);
  tun.lanes[0].tun_clib_file = &subscription;
  clib_file_get_calls = 0;
  callback(); callback(); callback(); callback(); audit(256,256);
  assert(tun.lanes[0].read_paused==TUN_PAUSE_PENDING_FULL && pauses==1 && clib_file_get_calls==0);
  free_original(1);
  assert(tun.lanes[0].read_paused==TUN_READ_ACTIVE && adds==1 && clib_file_get_calls==0);
  tun_pause_reads(&vm, &tun.lanes[0], TUN_PAUSE_STOP);
  assert(tun.lanes[0].read_paused==TUN_PAUSE_STOP && pauses==2 && clib_file_get_calls==0);
  tun_delete_read_file(&tun.lanes[0]);
  assert(tun.lanes[0].tun_clib_file==0 && tun.lanes[0].tun_file==~0U && adds==2 && clib_file_get_calls==0);
}
static void cached_probes(void) {
  reset(64,0);
  tun.capture_buf_cache=tun_option("SAKAMOTO_PRODUCT_VPN_CAPTURE_BUF_CACHE");
  tun.adaptive_alloc=1; tun.lanes[0].start_quantum=4; tun.lanes[0].last_read_count=8;
  callback(); audit(0,0);
  assert(tun.lanes[0].cached_count==4 && allocated==4);
  for(unsigned i=0;i<32;++i) callback();
  assert(tun.lanes[0].capture_alloc_attempts==33 && alloc_calls==1 && !free_calls);
  assert(!tun.lanes[0].capture_alloc_unused && tun.lanes[0].cached_count==4);
  fail_read_at=0; read_error=EINTR;
  callback(); audit(0,0);
  assert(!tun.lanes[0].errors && tun.lanes[0].cached_count==4 && alloc_calls==1);
  fail_read_at=UINT32_MAX; input_count=2;
  tun.lanes[0].fault_capture_alloc_at=tun.lanes[0].capture_alloc_attempts+2;
  callback(); audit(1,1);
  assert(!tun.lanes[0].fault_capture_alloc_at && tun.lanes[0].capture_alloc_attempts==36);
  assert(scheduled && tun.lanes[0].capture_alloc_failures==1 && tun.lanes[0].cached_count==3);
  scheduled=0; product_vpn_tun_buffer_retry_node_fn(&vm,0,0);
  callback(); audit(2,2);
  assert(tun.lanes[0].cached_count==2 && alloc_calls==1 && !free_calls);
  tun_capture_cache_drain(&vm, &tun.lanes[0]); audit(2,2);
  assert(!tun.lanes[0].cached_count && free_last==2 && tun.lanes[0].capture_alloc_unused==2);

  /* One index is in the current probe; the rest still reside in the cache. */
  for(unsigned mode=0;mode<4;++mode) {
    reset(64,0); tun.capture_buf_cache=1; tun.lanes[0].last_read_count=16;
    callback(); audit(0,0);
    assert(tun.lanes[0].cached_count==16 && !free_calls);
    if(mode==3) {
      strcpy(tun.path,"/tmp/capture-test");
      assert(!tun_exit(&vm));
    } else {
      fail_read_at=0; read_eof=mode==0; read_error=EIO;
      if(mode==2) tun.lanes[0].capture.last_token=INT64_MAX;
      callback(); assert(tun.draining && tun.lanes[0].errors==1);
    }
    audit(0,0);
    assert(!tun.lanes[0].cached_count && tun.lanes[0].capture_alloc_unused==16 && alloc_calls==1);
    for(unsigned i=0;i<allocated;++i) assert(freed[i]==1);
  }
  puts("PASS EAGAIN/EINTR reuse, cached allocation fault ordinals, EOF/EIO/token exhaustion and exit drain");
}

static void adaptive_chunks(void) {
  reset(64,64); tun.adaptive_alloc=1; tun.lanes[0].start_quantum=1;
  tun.lanes[0].last_read_count=8; /* Prior non-sparse burst ended on EAGAIN. */
  callback(); audit(64,64);
  const unsigned expected[]={1,2,4,8,16,16,16,1};
  assert(alloc_calls==8 && !memcmp(chunks,expected,sizeof(expected)));
  assert(tun.lanes[0].start_quantum==2);
  input_count=128; callback(); audit(128,128);
  assert(chunks[8]==2 && tun.lanes[0].start_quantum==4);
  unsigned at=alloc_calls;
  input_count=131; callback(); audit(131,131);
  assert(chunks[at]==4 && tun.lanes[0].start_quantum==1);
  at=alloc_calls; callback(); audit(131,131);
  assert(chunks[at]==1 && tun.lanes[0].capture_alloc_unused==2);
  for(unsigned n=3;n<=4;n++) {
    unsigned waste[2];
    for(unsigned adaptive=0;adaptive<=1;adaptive++) {
      reset(64,0); tun.adaptive_alloc=adaptive; tun.lanes[0].start_quantum=1;
      for(unsigned i=1;i<=16;i++) {
        input_count+=n; callback(); audit(n*i,n*i);
        if(adaptive && i>1) assert(free_last==1);
      }
      waste[adaptive]=tun.lanes[0].capture_alloc_unused;
    }
    assert(waste[1]<waste[0]);
    printf("PASS %u-packet bursts: unused legacy=%u adaptive=%u\n",n,waste[0],waste[1]);
  }
}
static void reattach_unknown(void) {
  /* C-P0-3: hot TUN reattach swaps fd/epoll under barrier without tearing down VPP,
   * clears draining from old-fd EOF, updates snapshot_interface, rejects invalid states,
   * and continues reading packets on the new fd with zero leaks. */
  reset(64, 2);
  tun.framing = RAW_IP;
  tun.snapshot_interface = 9;
  expected_snapshot_ifindex = 9;
  subscription.file_descriptor = 19;
  callback();
  audit(2, 2);
  /* Simulate Android VpnService.Builder.establish() tearing down old tun0 -> EOF sets draining + TUN_PAUSE_STOP. */
  fail_read_at = 2; read_eof = 1; read_error = EIO;
  callback();
  assert(tun.draining == 1 && tun.lanes[0].read_paused == TUN_PAUSE_STOP);
  /* Reject negative/invalid fd without mutating existing lane. */
  int bad_fd = 99;
  fake_ioctl_reject_fd = bad_fd;
  assert(!tun_reattach(&bad_fd));
  assert(tun.lanes[0].tun_fd == 19 && tun.draining == 1);
  fake_ioctl_reject_fd = -1;
  /* Reject active writers, stop_started, graph_quiesced, non-RAW_IP. */
  int new_fd = 29;
  results[0].active_writers = 1;
  assert(!tun_reattach(&new_fd));
  results[0].active_writers = 0;
  tun.stop_started = 1;
  assert(!tun_reattach(&new_fd));
  tun.stop_started = 0;
  tun.graph_quiesced = 1;
  assert(!tun_reattach(&new_fd));
  tun.graph_quiesced = 0;
  tun.framing = LINUX_VNET_HDR;
  assert(!tun_reattach(&new_fd));
  tun.framing = RAW_IP;
  /* Happy path: swap fd 19 -> fd 29 on tun1 (ifindex 11), restore active reads, clear draining. */
  clib_file_del_calls = 0;
  tun_file_adds = 0;
  u32 old_file_index = tun.lanes[0].tun_file;
  assert(tun_reattach(&new_fd));
  assert(clib_file_del_calls == 1 && clib_file_del_last_index == old_file_index);
  assert(tun_file_adds == 1 && tun.lanes[0].tun_fd == 29 && tun.lanes[0].tun_file == 101U);
  assert(!tun.draining && tun.lanes[0].read_paused == TUN_READ_ACTIVE);
  assert(tun.snapshot_interface == 11U && subscription.file_descriptor == 29);
  /* Old fd is rejected by tun_read_ready; new fd (subscription) delivers packets cleanly. */
  clib_file_t stale_file = {.file_descriptor = 19};
  assert(tun_read_ready(&stale_file) != 0);
  expected_snapshot_ifindex = 11U;
  fail_read_at = UINT32_MAX; read_eof = 0; input_count = 5;
  assert(!tun_read_ready(&subscription));
  audit(5, 5);
  /* Reattach while paused in TUN_PAUSE_PRIMARY_PRESSURE (credits exhausted) preserves pause state cleanly. */
  product_packet_graph_main.handoff_credits[0].value = 0;
  product_packet_graph_main.handoff_credits[1].value = 0;
  tun_pause_reads(&vm, &tun.lanes[0], TUN_PAUSE_PRIMARY_PRESSURE);
  assert(tun.lanes[0].read_paused == TUN_PAUSE_PRIMARY_PRESSURE);
  int third_fd = 19;
  assert(tun_reattach(&third_fd));
  assert(tun.lanes[0].tun_fd == 19 && tun.lanes[0].read_paused == TUN_PAUSE_PRIMARY_PRESSURE);
  /* Balance pauses/adds counter cleanly by deleting the paused file before returning. */
  tun_delete_read_file(&tun.lanes[0]);
  expected_snapshot_ifindex = 9;
  subscription.file_descriptor = 19;
  puts("PASS TUN hot reattach (command 7): EOF recovery, invalid/state guards, pause preservation, new-fd capture");
}
int main(void) {
  generation_defaults();
  reattach_unknown();
  cached_probes();
  adaptive_chunks();
  reset(64,128); tun.admit_hold=1; tun.admit_hold_limit=64;
  product_packet_graph_main.handoff_credits[0].value=0;
  callback(); audit(48,48);
  tun.lanes[0].hold.pending=1; callback(); audit(56,56);
  reset(64,64); tun.admit_hold=1; tun.admit_hold_limit=16;
  product_packet_graph_main.handoff_credits[0].value=0;
  callback(); audit(16,16);
  tun.lanes[0].hold.pending=1; callback(); audit(24,24);
  /* Cut 11a-A2: near-limit stays at 8; at-limit throttles softly to 4 (not 2). */
  tun.lanes[0].hold.queues[0].count=15; callback(); audit(32,32);
  tun.lanes[0].hold.queues[0].count=16; callback(); audit(36,36);
  /* Cut 12b: with 4 owners and 1 skewed held owner (3 free siblings), bound scales 3x to 12/24. */
  reset(64,64); product_packet_graph_main.owner_count=4;
  tun.lanes[0].origin_worker=4; vm.thread_index=5;
  tun.admit_hold=1; tun.admit_hold_limit=16;
  product_packet_graph_main.handoff_credits[0].value=0;
  for(u32 w=1;w<4;++w) product_packet_graph_main.handoff_credits[w].value=48;
  tun.lanes[0].hold.pending=1; tun.lanes[0].hold.queues[0].count=15;
  callback(); audit(24,24);
  tun.lanes[0].hold.queues[0].count=16;
  callback(); audit(36,36);
  /* When all 4 owners are held, bound returns to strict 4. */
  tun.lanes[0].hold.pending=0xf;
  callback(); audit(40,40);
  product_packet_graph_main.owner_count=2;
  tun.lanes[0].origin_worker=2; vm.thread_index=3;
  assert(!pauses);
  recovery_watermark();
  multi_pressure();
  input_pressure();
  owner_events();
  credit_pressure();
  blocked_reads();
  for (unsigned limit = 1; limit <= 64; ++limit) {
    reset(1, 0); unformat_input_t input = {.value = limit, .valid = 1};
    assert(!tun_capture_batch_cli(&vm, &input, 0));
    assert(tun.capture_batch_limit == limit && configured == 1);
  }
  const u64 invalid[] = {0, 65, UINT64_C(4294967297), UINT64_MAX};
  for (unsigned i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) {
    reset(16, 0); unformat_input_t input = {.value = invalid[i], .valid = 1};
    assert(tun_capture_batch_cli(&vm, &input, 0));
    assert(tun.capture_batch_limit == 16 && !configured);
  }
  for (unsigned mode = 0; mode < 11; ++mode) {
    reset(16, 0); unformat_input_t input = {.value = 64, .valid = 1};
    if (mode < 4) debts[mode] = 1;
    else if (mode == 4) tun.lanes[0].capture.count = 1;
    else if (mode == 5) tun.draining = 1;
    else if (mode == 6) tun.stop_started = 1;
    else if (mode == 7) tun.graph_quiesced = 1;
    else if (mode == 8) tun.enabled = 0;
    else if (mode == 9) input.valid = 0;
    else input.trailing = 1;
    assert(tun_capture_batch_cli(&vm, &input, 0));
    assert(tun.capture_batch_limit == 16 && !configured);
  }
  for (unsigned limit = 1; limit <= 64; ++limit) {
    reset(limit, 64); callback(); audit(64, 64);
    assert(alloc_calls==8 && !free_calls);
    assert(tun.lanes[0].capture_budget_exits == 1);
    assert(submit_calls == (64 + limit - 1) / limit);
    for (unsigned i = 0; i < submit_calls; ++i) assert(submit_sizes[i] <= limit);
  }
  reset(64, 3); callback(); audit(3, 3); assert(submit_calls == 1 && submit_sizes[0] == 3);
  assert(alloc_calls==3 && free_calls==1 && free_last==3);
  input_count=4; callback(); audit(4,4);
  assert(alloc_calls==4 && free_last==3 && tun.lanes[0].last_read_count==1);
  input_count=5; callback(); audit(5,5);
  assert(alloc_calls==6 && free_last==1 && tun.lanes[0].last_read_count==1);
  reset(64,64); callback(); input_count=128; callback(); audit(128,128);
  assert(alloc_calls==12 && !free_calls);
  reset(64,0);callback();audit(0,0);
  assert(alloc_calls==1 && free_calls==1 && free_last==1);
  reset(64,2);native_alloc_fail_at=5;callback();audit(2,2);
  assert(alloc_calls==3 && free_calls==1 && free_last==3 && !pauses);
  for(unsigned mode=0;mode<3;mode++) {
    reset(64,10); fail_read_at=3;
    read_eof=mode==0; read_error=mode==2 ? EINTR : EIO;
    callback(); audit(3,3);
    assert(submit_calls==1 && submit_sizes[0]==3);
    assert(tun.draining==(mode!=2) && tun.lanes[0].errors==(mode!=2));
    assert(pauses==(mode!=2) && !scheduled);
    unsigned before=allocated;
    if(mode!=2) { callback(); audit(3,3); assert(allocated==before); }
    else {
      fail_read_at=UINT32_MAX; callback(); audit(10,10);
      assert(submit_calls==2 && submit_sizes[1]==7 && !tun.draining && !tun.lanes[0].errors);
    }
  }
  reset(64,253); callback(); callback(); callback(); callback(); audit(253,253);
  assert(submit_calls==4 && submit_sizes[0]==64 && submit_sizes[3]==61);
  input_count=256; callback(); audit(256,256);
  assert(submit_calls==5 && submit_sizes[4]==3 && pauses==1);
  unsigned full_allocated=allocated; callback(); audit(256,256); assert(allocated==full_allocated);
  reset(64, 64); tun.lanes[0].fault_capture_alloc_at = 4; callback(); audit(3, 3);
  assert(tun.lanes[0].capture_alloc_failures == 1 && pauses == 1 && submit_sizes[0] == 3);
  reset(64,64); native_alloc_fail_at=3; callback(); audit(3,3);
  assert(tun.lanes[0].capture_alloc_failures==1 && pauses==1 && submit_calls==1 && submit_sizes[0]==3);
  reset(64, 64); reject_odd = 1; callback(); audit(64, 32);
  assert(tun.lanes[0].pregraph_returns == 32 && tun.lanes[0].transport_unavailable == 32);
  reset(16, 256); callback(); callback(); audit(128, 128); assert(!pauses && submit_calls == 8);
  callback(); callback(); audit(256, 256); assert(pauses == 1 && submit_calls == 16);
  callback(); audit(256, 256); assert(reads == 256);
  reset(64, 3); tun.draining = 1; callback(); audit(0, 0); assert(!allocated && !submit_calls);
  reset(64, 3); tun.lanes[0].capture.last_token=INT64_MAX; callback(); audit(0,0);
  assert(tun.draining && tun.lanes[0].errors==1 && pauses==1 && !allocated && !tun.lanes[0].pause_pending_full);
  puts("PASS TUN N1 credit 48/49/64, min(capacity,32) recovery races, HEV 8/16/32, timer and broker readiness, slot/return isolation, buffer retry, N2/N4 owner pressure, all1..64 overrides, partial read/allocation, rejection settlement, capture256 bounds, drain");
  return 0;
}
'''

pressure = "".join(function(name) for name in (
    "tun_origin", "tun_option", "tun_lane_file", "tun_delete_read_file", "tun_primary_hint", "tun_credit_interrupt", "product_vpn_tun_primary_recovered",
    "tun_arm_admit", "tun_resume_reads",
    "tun_pause_reads", "tun_release_credit", "tun_owner_local_allowed", "tun_owner_local_return_capable", "tun_owner_local_return_permitted", "product_vpn_tun_trim_owner_buffer_cache", "product_vpn_tun_return_freed"))
for node in ("product_vpn_tun_buffer_retry_node", "product_vpn_tun_credit_node",
             "product_vpn_tun_primary_retry_node"):
    pressure += source[source.index(f"VLIB_NODE_FN({node})"):source.index(f"VLIB_REGISTER_NODE({node})")]
assert "product_primary_received (graph, mp->expected_owner, 1)" in graph
assert "if (received) product_primary_received (graph, worker, received);" in graph
owner_release = function("product_primary_credit_notify", graph)
assert "product_vpn_tun_primary_watermark (capacity)" in owner_release
assert "previous < watermark && updated >= watermark" in owner_release
assert "updated && updated == capacity" in owner_release
notify = function("product_vpn_tun_primary_recovered")
assert "__atomic_fetch_and(&lane->primary_waiting, ~mask, __ATOMIC_SEQ_CST)" in notify
resume = function("tun_resume_reads")
assert "product_vpn_tun_primary_watermark(product_packet_graph_handoff_credits())" in resume
arm = resume.index("__atomic_fetch_or(&lane->primary_waiting, TUN_WAIT_CAPTURE, __ATOMIC_SEQ_CST)")
assert arm < resume.index("tun_primary_hint(lane, watermark)") < resume.index("UNIX_FILE_UPDATE_ADD")
turn = driver[driver.index("VLIB_NODE_FN(product_vpn_flow_stack_input_node)"):
              driver.index("VLIB_REGISTER_NODE(product_vpn_flow_stack_input_node)")]
assert "product_vpn_flow_stack_step(owner->stack, quanta, budget_us)" in turn
assert "spent_us < 200 ? 200 - (u32)spent_us : 1" in turn
assert turn.index("product_vpn_stack_take_pending") < turn.index("drain_broker(owner, turn_started)")
assert "result.runnable || owner->broker_ready || more_local" in turn
assert "product_vpn_flow_stack_turn_summary(owner->stack)" in turn
assert "if (!stop_req && after.local_tcp_active)" in turn
assert "uint8_t message[65535]" not in driver
assert "result.stopped ? 1 : result.timeout_ms" in turn
assert turn.index("consume_return_credit(owner)") < turn.index("product_vpn_flow_stack_step(")
assert "TUN_PAUSE_NEXT_SLOT_BUSY" not in source
assert turn.index("product_packet_graph_flush_vpn_returns") < turn.index("if (result.stopped")
egress = graph[graph.index("VLIB_NODE_FN(product_vpn_egress_node)"):
               graph.index("VLIB_REGISTER_NODE(product_vpn_egress_node)")]
assert egress.count("product_vpn_flow_stack_driver_input_done(") == 1
assert egress.index("attempted = 1") < egress.index("product_vpn_flow_stack_driver_input(")
assert egress.index("product_packet_graph_flush_vpn_returns") < egress.index("if (attempted)")
packet_input = driver[driver.index("product_vpn_flow_stack_driver_input("):
                      driver.index("void product_vpn_flow_stack_driver_input_done")]
assert "schedule(" not in packet_input
for field in ("pause_pending_full", "pause_next_slot_busy", "pause_native_buffer",
              "pause_primary_pressure", "resume_original_freed", "resume_return_freed",
              "resume_buffer_retry", "resume_credit_available", "resume_without_progress"):
    assert f"{field}=%llu" in function("tun_status")
assert "TUN_CONTROL_REATTACH_UNKNOWN 7U" in source
assert "command == TUN_CONTROL_REATTACH_UNKNOWN" in source


if __name__ == "__main__":
    write_fixture(Path(sys.argv[1]),
                  prefix + header[item_begin:item_end] + dependencies
                  + function("tun_drain_local_releases") + pressure
                  + function("tun_capture_cache_drain") + function("tun_return_cache_drain")
                  + function("tun_exit")
                  + function("tun_submit_captured") + function("tun_read_ready")
                  + function("tun_validate_fds") + function("tun_totals") + function("tun_reattach")
                  + function("tun_capture_batch_cli") + function("product_vpn_tun_start") + suffix,
                  sources={"tun_source": source, "tun_header": tun_header,
                           "driver_source": driver, "graph_source": graph})
