#!/usr/bin/env python3
"""Host unit test for real product_flow_expiry.c frame coalescing & steady-state refresh coalescing."""
from __future__ import annotations

import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXPIRY_C = ROOT / "src/product/vpp/product_flow_expiry.c"


def extract_function(path: pathlib.Path, name: str, prefix: str) -> str:
    text = path.read_text()
    marker = f"{prefix}\n{name} ("
    start = text.find(marker)
    if start < 0:
        raise RuntimeError(f"missing {marker!r} in {path}")
    brace = text.find("{", start)
    depth = 0
    for idx in range(brace, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : idx + 1]
    raise RuntimeError(f"unterminated {name}")


HARNESS = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;

#define ASSERT(x) assert(x)
#define CLIB_CACHE_LINE_ALIGN_MARK(name) uint8_t name[0]
#define clib_panic(msg) do { fprintf(stderr, "panic: %s\n", (msg)); abort(); } while (0)

#include "product_flow_entry.h"
#include "product_flow_timeout.h"

typedef struct { u32 thread_index; double now; } vlib_main_t;
static u32 current_thread_index = 1;
static u32 vlib_get_thread_index(void) { return current_thread_index; }
static u32 vlib_get_worker_index(u32 ti) { return ti - 1; }

enum { EXPIRY_WORKERS = 4, EXPIRY_OFF = 0, EXPIRY_POLL = 1, EXPIRY_DEADLINE = 2 };
typedef struct {
  CLIB_CACHE_LINE_ALIGN_MARK (cacheline0);
  product_flow_runtime_t *runtime;
  u64 generation, eligible_us, scheduled_us;
  u64 calls, checks, wakes, batches, closed, released;
  u64 budget_exhausted, oldest_overdue_us, stale_wakes, pending_stale;
  u64 logical_expired;
  u32 due_backlog;
  u32 mode, initialize, timer_file;
  int timer_fd;
  u16 port;
  u8 in_frame, schedule_dirty;
} expiry_owner_t;

static expiry_owner_t owners[EXPIRY_WORKERS];
static u32 active_owner_count = 1;
static u8 experimental_startup = 0, trace_all = 0;

static u64 test_fast_idle_us = 0;
static u64 product_flow_debug_fast_idle_override_us(product_ct_timeout_t timeout) {
  (void)timeout;
  return test_fast_idle_us;
}

static unsigned set_deadline_calls = 0;
static unsigned schedule_calls = 0;
static u64 last_set_deadline = 0;
static product_ct_timeout_t last_set_timeout = PRODUCT_CT_TIMEOUT_NONE;
static product_flow_entry_t *mutable_entry_for_test = NULL;

product_flow_entry_status_t
product_flow_runtime_set_deadline(product_flow_runtime_t *runtime, u32 slot, u64 generation,
                                  u64 incarnation, u64 deadline_us, product_ct_timeout_t timeout) {
  (void)runtime; (void)slot; (void)generation; (void)incarnation;
  set_deadline_calls++;
  last_set_deadline = deadline_us;
  last_set_timeout = timeout;
  if (mutable_entry_for_test) {
    mutable_entry_for_test->deadline_us = deadline_us;
    mutable_entry_for_test->timeout_class = (u8)timeout;
    mutable_entry_for_test->heap_position = 0;
  }
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

static void schedule(vlib_main_t *vm, expiry_owner_t *owner) {
  (void)vm; (void)owner;
  schedule_calls++;
}

static expiry_owner_t *current_owner(vlib_main_t *vm) {
  assert(vm && vm->thread_index > 0 && vm->thread_index <= active_owner_count);
  assert(vm->thread_index == vlib_get_thread_index());
  return &owners[vlib_get_worker_index(vm->thread_index)];
}

__EXTRACTED__

int main(void) {
  vlib_main_t vm = { .thread_index = 1, .now = 1.0 };
  current_thread_index = 1;
  expiry_owner_t *owner = &owners[0];
  memset(owner, 0, sizeof(*owner));
  owner->mode = EXPIRY_DEADLINE;
  owner->generation = 77;

  product_flow_entry_t entry;
  memset(&entry, 0, sizeof(entry));
  entry.linked = 1;
  entry.incarnation = 1;
  entry.heap_position = UINT32_MAX;
  entry.key.kind = PRODUCT_OWNER_KEY_L4_PORTS;
  entry.key.protocol = PRODUCT_FLOW_ENTRY_PROTOCOL_UDP;
  mutable_entry_for_test = &entry;

  product_flow_entry_observation_t obs;
  memset(&obs, 0, sizeof(obs));
  obs.entry = &entry;
  obs.slot = 0;
  obs.tracker.refresh_deadline = 1;
  obs.tracker.timeout = PRODUCT_CT_TIMEOUT_OTHER_FIRST; /* 30s */

  /* 1. Initial observe outside frame sets deadline and schedules immediately. */
  u64 t0 = 1000000ULL;
  u64 other_first_us = product_flow_timeout_us(PRODUCT_CT_TIMEOUT_OTHER_FIRST);
  product_flow_expiry_observed(&vm, &obs, t0);
  assert(set_deadline_calls == 1);
  assert(schedule_calls == 1);
  assert(entry.deadline_us == t0 + other_first_us);
  assert(entry.timeout_class == PRODUCT_CT_TIMEOUT_OTHER_FIRST);

  /* 2. Steady-state same-class packets (including same-timestamp intra-frame bursts
   *    where deadline == entry.deadline_us, and advances < 1s) coalesce with 0 heap moves. */
  product_flow_expiry_observed(&vm, &obs, t0);
  product_flow_expiry_observed(&vm, &obs, t0 + 500ULL);
  product_flow_expiry_observed(&vm, &obs, t0 + 999999ULL);
  assert(set_deadline_calls == 1);
  assert(schedule_calls == 1);
  assert(entry.deadline_us == t0 + other_first_us);

  /* 3. Packet at >= 1s (min(1s, T/8)) refreshes immediately. */
  product_flow_expiry_observed(&vm, &obs, t0 + 1000000ULL);
  assert(set_deadline_calls == 2);
  assert(schedule_calls == 2);
  assert(entry.deadline_us == t0 + 1000000ULL + other_first_us);

  /* 3b. UINT64_MAX saturation safety: timestamp == UINT64_MAX never underflows or coalesces. */
  product_flow_entry_t sat_entry = entry;
  sat_entry.deadline_us = UINT64_MAX;
  sat_entry.heap_position = 0;
  sat_entry.timeout_class = PRODUCT_CT_TIMEOUT_OTHER_FIRST;
  product_flow_entry_observation_t sat_obs = obs;
  sat_obs.entry = &sat_entry;
  mutable_entry_for_test = &sat_entry;
  unsigned before_sat = set_deadline_calls;
  product_flow_expiry_observed(&vm, &sat_obs, UINT64_MAX);
  assert(set_deadline_calls == before_sat + 1 && sat_entry.deadline_us == UINT64_MAX);
  /* Near-saturation timestamp where deadline == UINT64_MAX > timestamp coalesces cleanly. */
  product_flow_expiry_observed(&vm, &sat_obs, UINT64_MAX - 10ULL);
  assert(set_deadline_calls == before_sat + 1);
  mutable_entry_for_test = &entry;
  set_deadline_calls = 2;
  schedule_calls = 2;

  /* 4. Frame coalescing + nested frame depth + mixed observed/changed. */
  product_flow_expiry_frame_begin(&vm);
  product_flow_expiry_frame_begin(&vm);
  assert(owner->in_frame == 2);
  /* Coalesced steady-state packet does not even dirty schedule_dirty. */
  product_flow_expiry_observed(&vm, &obs, t0 + 1000500ULL);
  assert(set_deadline_calls == 2 && owner->schedule_dirty == 0);
  /* Timeout class change (OTHER_FIRST -> OTHER_BIDIR) ALWAYS refreshes immediately,
   * even at +1 us, and defers schedule() until outermost frame_end. */
  obs.tracker.timeout = PRODUCT_CT_TIMEOUT_OTHER_BIDIR;
  product_flow_expiry_observed(&vm, &obs, t0 + 1000501ULL);
  assert(set_deadline_calls == 3 && schedule_calls == 2 && owner->schedule_dirty == 1);
  product_flow_expiry_changed(&vm);
  product_flow_expiry_frame_end(&vm); /* inner frame_end: still depth 1, no schedule */
  assert(owner->in_frame == 1 && schedule_calls == 2 && owner->schedule_dirty == 1);
  product_flow_expiry_frame_end(&vm); /* outer frame_end: flushes once */
  assert(owner->in_frame == 0 && schedule_calls == 3 && owner->schedule_dirty == 0);

  /* 5. Shortening (TCP ESTABLISHED 300s -> TCP FIN_WAIT 120s) ALWAYS refreshes immediately. */
  entry.key.protocol = PRODUCT_FLOW_ENTRY_PROTOCOL_TCP;
  obs.tracker.timeout = PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED;
  product_flow_expiry_observed(&vm, &obs, t0 + 2000000ULL);
  assert(set_deadline_calls == 4 && schedule_calls == 4);
  obs.tracker.timeout = PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT;
  product_flow_expiry_observed(&vm, &obs, t0 + 2000001ULL);
  assert(set_deadline_calls == 5 && schedule_calls == 5);
  assert(entry.timeout_class == PRODUCT_CT_TIMEOUT_TCP_FIN_WAIT);

  /* 6. Short timeout (TCP CLOSED = 10s -> window = min(1s, 10s/8) = 1s;
   *    verify fast_idle_us override disables coalescing completely). */
  test_fast_idle_us = 2000000ULL;
  product_flow_expiry_observed(&vm, &obs, t0 + 2000002ULL);
  assert(set_deadline_calls == 6 && entry.deadline_us == t0 + 4000002ULL);
  product_flow_expiry_observed(&vm, &obs, t0 + 2000003ULL);
  assert(set_deadline_calls == 7 && entry.deadline_us == t0 + 4000003ULL);
  test_fast_idle_us = 0;

  puts("PASS product_flow_expiry_coalesce_test: frame nesting + steady-state refresh coalescing");
  return 0;
}
"""


def main() -> None:
    extracted = "\n\n".join([
        extract_function(EXPIRY_C, "matches", "static int"),
        extract_function(EXPIRY_C, "refresh", "static int"),
        extract_function(EXPIRY_C, "product_flow_expiry_observed", "void"),
        extract_function(EXPIRY_C, "product_flow_expiry_frame_begin", "void"),
        extract_function(EXPIRY_C, "product_flow_expiry_frame_end", "void"),
        extract_function(EXPIRY_C, "product_flow_expiry_changed", "void"),
    ])
    src = HARNESS.replace("__EXTRACTED__", extracted)
    with tempfile.TemporaryDirectory(prefix="sakamoto-expiry-coalesce-") as tmp:
        c_file = pathlib.Path(tmp) / "test.c"
        bin_file = pathlib.Path(tmp) / "test"
        c_file.write_text(src)
        subprocess.run(
            [
                "cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                "-DSAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1",
                f"-I{ROOT / 'src/product/include'}",
                f"-I{ROOT / 'src/product/vpp'}",
                str(c_file),
                "-o", str(bin_file),
            ],
            check=True,
        )
        subprocess.run([str(bin_file)], check=True)


if __name__ == "__main__":
    main()
