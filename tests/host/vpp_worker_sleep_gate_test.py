#!/usr/bin/env python3
"""Exercise the Android 26.10 dequeue, notification and pre-epoll decisions.

Use --source <composed-tree>/src/vlib/file.c. Substitute queue payloads and
the timer wheel, not the two dequeue paths or the eventfd latch. Readiness
at the wait boundary is deterministic; scheduler latency needs a device.
"""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=Path, required=True)
args = parser.parse_args()
source_text = args.source.read_text()
start = source_text.index('void\nvlib_thread_wakeup (')
notifier = source_text[start:source_text.index('void\nvlib_file_poll_init (', start)]
start = source_text.index('void\nvlib_file_poll (vlib_main_t *vm)')
decision = source_text[start:source_text.index('  n_fds_ready = epoll_wait', start)]
arm_marker = '  if (!is_main && vm->thread_index < ARRAY_LEN (vlib_busy_epoll_skip))\n    {\n      if (!slept'
arm_start = source_text.index(arm_marker, start)
post_arm = source_text[arm_start:source_text.index('  /* removing fd from epoll instance', arm_start)]
handoff = args.source.with_name('handoff.c').read_text()
start = handoff.index('CLIB_MULTIARCH_FN (vlib_handoff_queues_dequeue_fn)')
dequeue = handoff[start:handoff.index('\n}', start) + 2]

prefix = r'''
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
typedef unsigned clib_thread_index_t;
#define VLIB_NODE_STATE_POLLING 0
#define VLIB_N_NODE_TYPE 5
#define VLIB_TW_TICKS_PER_SECOND 1000
#define TW_SLOTS_PER_RING 1024
typedef struct { unsigned pending; } interrupt_t;
typedef struct {
  unsigned input_node_counts_by_state[3];
  interrupt_t *node_interrupts[VLIB_N_NODE_TYPE];
  struct { unsigned length; } pending_frames, sched_node_pending;
} vlib_node_main_t;
typedef struct { u8 with_aux; } vlib_handoff_queue_main_t;
typedef struct {
  vlib_node_main_t node_main;
  unsigned thread_index, api_queue_nonempty;
  u8 thread_sleeps, wakeup_pending;
  int wakeup_fd;
  u64 sleep_count, wakeup_count, wakeup_request_count, handoff_queue_pending_bmp;
  unsigned file_poll_skip_loops, file_poll_no_sleep_epolls;
  struct { unsigned length; vlib_handoff_queue_main_t data[2]; } handoff_queue_mains;
} vlib_main_t;
typedef struct { unsigned poll_sleep_usec; } unix_main_t;
static unix_main_t unix_main;
static vlib_main_t mains[3];
static unsigned barrier, timer_ticks = TW_SLOTS_PER_RING;
static struct { unsigned *wait_at_barrier; } workers = {&barrier};
#define vlib_worker_threads (&workers)
static int selected_timeout;
static int mock_had_business_fd;
#define SAKAMOTO_VPP_ANDROID_IDLE_PROFILE 1
#define SAKAMOTO_ANDROID_WORKER_IDLE_IGNORES_RECENT_BARRIER_HOLDOFF 1
#define PREDICT_FALSE(x) (x)
#define PREDICT_TRUE(x) (x)
#define CLIB_CACHE_LINE_BYTES 64
#define ARRAY_LEN(x) (sizeof(x) / sizeof((x)[0]))
#define clib_min(a,b) ((a)<(b)?(a):(b))
#define clib_panic(...) abort()
#define vec_len(v) ((v).length)
#define vec_foreach(p,v) for ((p) = (v).data; (p) < (v).data + vec_len(v); ++(p))
#define vec_elt_at_index(v,i) (&(v).data[i])
#define CLIB_U64_MAX UINT64_MAX
#define CLIB_MULTIARCH_FN(name) static void name
#define ASSERT assert
#define count_trailing_zeros __builtin_ctzll
#define clear_lowest_set_bit(x) ((x) & ((x) - 1))
static vlib_main_t *vlib_get_main_by_index(unsigned i) { return &mains[i]; }
static unsigned vlib_last_vectors_per_main_loop(vlib_main_t *vm) { (void)vm; return 0; }
static unsigned clib_interrupt_is_any_pending(interrupt_t *i) { return i->pending; }
static unsigned vlib_tw_timer_first_expires_in_ticks(vlib_main_t *vm) { (void)vm; return timer_ticks; }
static u32 vlib_handoff_queue_dequeue_inline(vlib_main_t *vm,
                                            vlib_handoff_queue_main_t *q, u8 aux) {
  assert(q->with_aux == aux);
  vm->node_main.pending_frames.length++;
  return 1; /* A successful dequeue also exercises the pre-0008 regression. */
}
'''
suffix = r'''
  /* Stop at epoll entry, retaining the actual sleep announcement and real
   * post-epoll busy-coalesce arming logic. Simulate multi-round epoll drain
   * (goto epoll when 16 events ready) verifying hoisted had_business_fd stays
   * sticky across rounds without resetting to 0. */
  (void)e; (void)epoll_events; (void)n_fds_ready;
  assert(slept == vm->thread_sleeps);
  selected_timeout = timeout_ms;
  if (mock_had_business_fd)
    had_business_fd = 1;
  if (mock_had_business_fd == 2) {
    /* Round 1 saw business FD; Round 2 jumps back to epoll with 0 events. */
    mock_had_business_fd = 0;
    goto epoll;
  }
''' + post_arm + r'''
}

static void check_gate(vlib_main_t *vm, int expected_ms) {
  assert(!vm->file_poll_skip_loops);
  vlib_file_poll(vm);
  assert(selected_timeout == expected_ms);
  assert(!vm->wakeup_pending && !vm->file_poll_no_sleep_epolls);
  assert(!vm->file_poll_skip_loops);
  vm->thread_sleeps = 0; /* epoll return */
}

static void check_worker(unsigned index) {
  vlib_main_t *vm = &mains[index];
  vm->thread_index = index;
  vm->handoff_queue_mains.length = 2;
  vm->handoff_queue_mains.data[1].with_aux = 1;
  vm->wakeup_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  int ep = epoll_create1(EPOLL_CLOEXEC);
  assert(vm->wakeup_fd >= 0 && ep >= 0);
  struct epoll_event event = {.events = EPOLLIN};
  assert(!epoll_ctl(ep, EPOLL_CTL_ADD, vm->wakeup_fd, &event));

  /* Local ingress needs no handoff publication or timer tick. */
  int input = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  event.data.fd = input;
  assert(input >= 0 && !epoll_ctl(ep, EPOLL_CTL_ADD, input, &event));
  vlib_file_poll(vm);
  assert(selected_timeout == 1000 && vm->thread_sleeps);
  assert(!eventfd_write(input, 1));
  assert(epoll_wait(ep, &event, 1, 0) == 1 && event.data.fd == input);
  vm->thread_sleeps = 0;
  close(input);
  interrupt_t interrupt = {.pending = 1};
  vm->node_main.node_interrupts[1] = &interrupt;
  check_gate(vm, 0);
  interrupt.pending = 0;
  check_gate(vm, 1000);
  vm->node_main.sched_node_pending.length = 1;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps && !vm->file_poll_no_sleep_epolls);
  vm->node_main.sched_node_pending.length = 0;
  barrier = 1;
  check_gate(vm, 0);
  barrier = 0;
  timer_ticks = 3;
  check_gate(vm, 3);
  timer_ticks = TW_SLOTS_PER_RING;
  vm->handoff_queue_pending_bmp = UINT64_C(1) << 63;
  vlib_thread_wakeup(index); /* publication while the consumer is still active */
  assert(vm->wakeup_pending && epoll_wait(ep, &event, 1, 0) == 1);
  /* Busy path leaves wakeup_pending latched (coalescing further writes) with zero spin. */
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && vm->wakeup_pending == 1 && !vm->file_poll_no_sleep_epolls);
  vm->handoff_queue_pending_bmp = 0;
  check_gate(vm, 1000);
  assert(epoll_wait(ep, &event, 1, 0) == 0);

  /* Publish after the last readiness check. The fd must be ready without
   * waiting for the idle timeout, and the next burst must rearm it. */
  const u64 masks[] = {1, 2, UINT64_MAX};
  for (unsigned i = 0; i < 3; ++i) {
    vlib_file_poll(vm);
    assert(selected_timeout == 1000 && vm->thread_sleeps);
    assert(epoll_wait(ep, &event, 1, 0) == 0);
    for (unsigned j = 0; j < 2; ++j) {
      __atomic_fetch_or(&vm->handoff_queue_pending_bmp, masks[i], __ATOMIC_SEQ_CST);
      vlib_thread_wakeup(index);
    }
    assert(vm->wakeup_pending && vm->wakeup_count == 1 + (i + 1));
    assert(vm->wakeup_request_count == 1 + 2 * (i + 1));
    assert(epoll_wait(ep, &event, 1, 0) == 1);
    vm->thread_sleeps = 0;
    vlib_handoff_queues_dequeue_fn(vm);
    assert(!vm->handoff_queue_pending_bmp);
    assert(vm->node_main.pending_frames.length == (masks[i] == UINT64_MAX ? 2u : 1u));
    vlib_file_poll(vm);
    assert(selected_timeout == 0 && !vm->thread_sleeps && vm->wakeup_pending == 1);
    vm->node_main.pending_frames.length = 0;
    /* Work drained: immediate wake_ack + sleep with zero spin. */
    check_gate(vm, 1000);
    assert(epoll_wait(ep, &event, 1, 0) == 0);
  }

  /* Busy epoll coalescing: a worker whose previous non-sleeping epoll_wait(0)
   * saw zero business-FD events skips up to 3 consecutive busy epoll_wait(0)
   * calls, then polls again on the 4th; barrier or work-drain clears budget
   * immediately so idle sleep and barrier sync are never delayed. */
  vm->node_main.pending_frames.length = 1;
  selected_timeout = -2;
  vlib_file_poll(vm); /* 1st busy poll: runs epoll_wait(0), arms budget = 3 */
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  for (int skip = 0; skip < 3; ++skip) {
    selected_timeout = -2;
    vlib_file_poll(vm); /* coalesced: epoll_wait not invoked */
    assert(selected_timeout == -2 && !vm->thread_sleeps);
  }
  selected_timeout = -2;
  vlib_file_poll(vm); /* 4th busy poll: budget exhausted -> runs epoll_wait(0) & re-arms */
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  /* Barrier immediately bypasses coalescing. */
  barrier = 1;
  selected_timeout = -2;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  barrier = 0;
  /* Work drained clears budget and sleeps immediately. */
  vm->node_main.pending_frames.length = 0;
  check_gate(vm, 1000);
  /* Business FD activity (e.g. tun_io) never arms busy epoll skipping. */
  vm->node_main.pending_frames.length = 1;
  mock_had_business_fd = 1;
  selected_timeout = -2;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  selected_timeout = -2;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  /* Multi-round burst drain (16 events -> goto epoll -> 0 events): hoisted
   * had_business_fd must remain sticky so tun_io never arms skip budget. */
  mock_had_business_fd = 2;
  selected_timeout = -2;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  selected_timeout = -2;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  mock_had_business_fd = 0;
  vm->node_main.pending_frames.length = 0;
  check_gate(vm, 1000);

  /* A genuinely polling node still vetoes sleep. */
  vm->node_main.input_node_counts_by_state[VLIB_NODE_STATE_POLLING] = 1;
  vlib_file_poll(vm);
  assert(selected_timeout == 0 && !vm->thread_sleeps);
  close(ep);
  close(vm->wakeup_fd);
  printf("PASS worker %u: readiness, latch, both dequeue paths, immediate idle\n", index);
}

int main(void) {
  check_worker(1);
  check_worker(2);
}
'''
with tempfile.TemporaryDirectory(prefix='s239-vpp-sleep-gate-') as temporary:
    source = Path(temporary) / 'test.c'
    binary = Path(temporary) / 'test'
    source.write_text('\n'.join((prefix, notifier, dequeue, decision, suffix)))
    subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                    str(source), '-o', str(binary)], check=True)
    result = subprocess.run([str(binary)], timeout=3)
    raise SystemExit(result.returncode)
