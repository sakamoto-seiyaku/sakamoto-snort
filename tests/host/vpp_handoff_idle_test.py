#!/usr/bin/env python3
"""Build-free checks on a core or composed Android VPP 26.10 source tree."""
import argparse
from pathlib import Path
import re
import subprocess

CORE = Path(__file__).resolve().parents[2] / 'src/product/vpp/patches/core'
PATCH = CORE / '0008-vlib-bounded-handoff-idle.patch'


def require(condition, message):
    if not condition:
        raise SystemExit(f'VPP handoff idle: {message}')


def ordered(source, *tokens):
    offset = 0
    for token in tokens:
        pos = source.find(token, offset)
        require(pos >= 0, f'missing or out of order: {token}')
        offset = pos + len(token)


def check_patch(root):
    series = (CORE / 'series').read_text().splitlines()
    previous = '0007-vlib-virtual-buffer-pool.patch'
    require(series.count(PATCH.name) == 1 and previous in series and
            series.index(PATCH.name) == series.index(previous) + 1,
            '0008 must follow 0007 exactly once')
    patch = PATCH.read_text()
    require(re.findall(r'^\+\+\+ b/(.*)$', patch, re.M) ==
            ['src/vlib/file.c', 'src/vlib/handoff.c'], 'unexpected patch scope')
    require(len(re.findall(r'^-\s*vm->file_poll_no_sleep_epolls = 512;', patch, re.M)) == 2,
            'both successful-dequeue holdoffs must be removed')
    # Also catches missing hunks or a source tree without 0008. Never write it.
    subprocess.run(['git', 'apply', '--check', '--reverse', '--whitespace=error', PATCH],
                   cwd=root, check=True)


def check_core(vlib, android=False):
    handoff = (vlib / 'handoff.c').read_text()
    main = (vlib / 'main.c').read_text()
    poll = (vlib / 'file.c').read_text()
    require('file_poll_no_sleep_epolls' not in handoff and 'file_poll_skip_loops' not in handoff,
            'dequeue must not arm a poll holdoff')
    require('file_poll_no_sleep_epolls' not in main and main.count('file_poll_skip_loops') == 2 and
            re.search(r'if\s*\(vm->file_poll_skip_loops\)\s*vm->file_poll_skip_loops--;\s*'
                      r'else\s*vlib_file_poll \(vm\);', main),
            'main loop must only consume skip credit')
    if not android:
        require(not re.search(r'file_poll_no_sleep_epolls\s*=(?!=)', poll),
                'core file poll must not arm file_poll_no_sleep_epolls')
    require(poll.count('file_poll_skip_loops') == 1 and
            re.search(r'skip_loops:\s*(?:/\*.*?\*/\s*)?vm->file_poll_skip_loops\s*=', poll, re.S),
            'file poll may only arm skip credit at the explicit busy path')
    ordered(main, 'vlib_worker_thread_barrier_check ();', '&vm->handoff_queue_pending_bmp',
            'handoff_queues_dequeue (vm);', 'vlib_file_poll (vm);',
            'dispatch_pending_node (vm, i, cpu_time_now)', 'vlib_increment_main_loop_counter (vm);')
    ordered((vlib / 'main.h').read_text(), 'vlib_increment_main_loop_counter (',
            'vm->internal_node_last_vectors_per_main_loop = 0;')
    ordered(handoff, 'if (n_deq >= dequeue_vector_limit)',
            '__atomic_fetch_or (&vm->handoff_queue_pending_bmp, hqm->queue_bit',
            '__atomic_exchange_n (&vm->handoff_queue_pending_bmp, 0',
            'queues_bitmap == CLIB_U64_MAX', 'while (queues_bitmap)',
            'vlib_handoff_queue_copy_and_publish_indices_to_slots (bi_slots',
            'if (PREDICT_TRUE (n_slots))')
    publication = handoff.split('if (PREDICT_TRUE (n_slots))', 1)[1].split('return n_enq;', 1)[0]
    publication = re.sub(r'/\*.*?\*/', '', publication, flags=re.S)
    require(re.search(r'__atomic_fetch_or \(&target_vm->handoff_queue_pending_bmp, '
                      r'hqm->queue_bit, __ATOMIC_SEQ_CST\);\s*vlib_thread_wakeup \(thread_index\);',
                      publication), 'every publication must notify after setting the queue bit')
    ordered(poll, '#ifndef SAKAMOTO_VPP_ANDROID_IDLE_PROFILE',
            'if (vec_len (nm->pending_frames) || vec_len (nm->sched_node_pending))',
            'goto epoll;', 'vlib_last_vectors_per_main_loop (vm)',
            'clib_interrupt_is_any_pending', '__atomic_store_n (&vm->thread_sleeps, 1',
            '__atomic_load_n (&vm->handoff_queue_pending_bmp, __ATOMIC_SEQ_CST)',
            'goto epoll;', 'vlib_tw_timer_first_expires_in_ticks (vm)',
            'timeout_ms = clib_min (timeout_ms, max_timeout_ms)', 'goto epoll;',
            'skip_loops:', 'epoll:', 'n_fds_ready = epoll_wait', 'e->events & EPOLLIN',
            'f->read_function (f)')
    return poll


def check_android(vlib, poll):
    ordered(poll, 'vlib_thread_wakeup (clib_thread_index_t thread_index)',
            '__atomic_exchange_n (&vm->wakeup_pending, 1, __ATOMIC_SEQ_CST)',
            'write (vm->wakeup_fd', 'vlib_worker_wake_ack (vlib_main_t *vm)',
            'read (vm->wakeup_fd', '__atomic_exchange_n (&vm->wakeup_pending, 0, __ATOMIC_SEQ_CST)',
            'eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC)', 'max_timeout_ms = 1000',
            'vm->file_poll_no_sleep_epolls = 64;',
            'if (!is_main && vm->file_poll_no_sleep_epolls)',
            '__atomic_load_n (vlib_worker_threads->wait_at_barrier, __ATOMIC_ACQUIRE)',
            'vm->file_poll_no_sleep_epolls = 0;',
            'vlib_worker_wake_ack (vm);', 'vec_len (nm->pending_frames)',
            'vec_len (nm->sched_node_pending)', '&vm->handoff_queue_pending_bmp',
            'goto epoll;', '__atomic_load_n (vlib_worker_threads->wait_at_barrier',
            'goto epoll;', '#ifndef SAKAMOTO_ANDROID_WORKER_IDLE_IGNORES_RECENT_BARRIER_HOLDOFF')
    wake = poll.split('void\nvlib_thread_wakeup (', 1)[1].split('\n}', 1)[0]
    require('thread_sleeps' not in wake, 'publisher must notify even before sleep is announced')
    require('wakeup_pending' not in poll.split('n_fds_ready = epoll_wait', 1)[1],
            'post-wait latch clear can lose a concurrent wake')
    ordered((vlib / 'threads.c').read_text(), 'vlib_worker_thread_initial_barrier_sync_and_release (',
            'wait_at_barrier, 1, __ATOMIC_RELEASE', 'vlib_thread_wakeup (ti);',
            'wait_at_barrier, 0, __ATOMIC_RELEASE')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', required=True, type=Path, help='patched src/vlib/handoff.c')
    parser.add_argument('--android', action='store_true', help='also require A17/A18/A19')
    args = parser.parse_args()
    require(args.source.name == 'handoff.c', 'expected patched src/vlib/handoff.c')
    vlib = args.source.resolve().parent
    check_patch(vlib.parent.parent)
    poll = check_core(vlib, android=args.android)
    if args.android:
        check_android(vlib, poll)
    print('VPP handoff idle: PASS (' + ('core + Android' if args.android else 'core') + ')')
