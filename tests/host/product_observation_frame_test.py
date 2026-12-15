#!/usr/bin/env python3
"""Host unit test for real product_observation.c frame-anchored monotonic & UTC clock."""
from __future__ import annotations

import pathlib
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
OBS_C = ROOT / "src/product/vpp/product_observation.c"
TRANSPORT_C = ROOT / "src/product/native/product_observation_transport.c"


def extract_function(path: pathlib.Path, name: str, prefix: str) -> str:
    text = path.read_text()
    start = -1
    for sep in ("\n", " "):
        marker = f"{prefix}{sep}{name} ("
        pos = 0
        while True:
            idx = text.find(marker, pos)
            if idx < 0:
                break
            close_paren = text.find(")", idx)
            next_semi = text.find(";", close_paren)
            next_brace = text.find("{", close_paren)
            if next_brace >= 0 and (next_semi < 0 or next_brace < next_semi):
                start = idx
                break
            pos = idx + len(marker)
        if start >= 0:
            break
    if start < 0:
        raise RuntimeError(f"missing definition {prefix} {name} in {path}")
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
#include <time.h>

#define ASSERT(x) assert(x)
#define PRODUCT_OBSERVATION_OWNERS 4U

typedef struct { uint32_t thread_index; double now; } vlib_main_t;
static uint32_t vlib_get_worker_index(uint32_t ti) { return ti - 1U; }
static double vlib_time_now(vlib_main_t *vm) { return vm ? vm->now : 0.0; }

typedef struct {
  uint64_t frame_mono_us;
  uint64_t frame_utc_us;
  uint8_t frame_depth;
  uint8_t frame_utc_sampled;
  uint8_t frame_utc_valid;
} observation_owner_t;

static observation_owner_t owners[PRODUCT_OBSERVATION_OWNERS];

static unsigned fake_clock_calls = 0;
static int fake_clock_fail = 0;
static struct timespec fake_wall = { .tv_sec = 1700000000, .tv_nsec = 123000 };

static int fake_clock_gettime(clockid_t clk, struct timespec *ts) {
  (void)clk;
  fake_clock_calls++;
  if (fake_clock_fail) return -1;
  *ts = fake_wall;
  return 0;
}
#define clock_gettime fake_clock_gettime

typedef struct {
  uint64_t basic_packets[3];
  uint64_t basic_bytes[3];
} product_observation_channel_status_t;
typedef struct {
  product_observation_channel_status_t channels[8];
} fake_shared_t;
typedef struct {
  unsigned channels;
  fake_shared_t *shared;
} product_observation_transport_t;
#define ADD(p, v) do { *(p) += (v); ++add_ops; } while (0)
static unsigned add_ops = 0;

static product_observation_transport_t *transport = NULL;
static void product_observation_connected(void *t, int c) { (void)t; (void)c; }
static void close_peer(void) {}
static int file_main = 0;
static void clib_file_del_by_index(int *m, uint32_t idx) { (void)m; (void)idx; }
static uint32_t listener_file = ~0U, peer_file = ~0U, negotiation_file = ~0U;
static int negotiation_fd = -1;
static char socket_path[8] = "";
static int unlink(const char *p) { (void)p; return 0; }

__EXTRACTED__

int main(void) {
  vlib_main_t vm = { .thread_index = 1, .now = 12.5 };
  observation_owner_t *o = &owners[0];
  memset(owners, 0, sizeof(owners));

  /* 1. Outside frame: falls back to vlib_time_now and direct clock_gettime. */
  assert(product_observation_frame_mono_us(&vm) == 12500000ULL);
  uint64_t u0 = observation_sample_utc_us(o, 12500000ULL);
  assert(fake_clock_calls == 1 && u0 == 1700000000000123ULL);

  /* 2. Inside frame (with nesting): lazy single clock_gettime + monotonic offset. */
  product_observation_frame_begin(&vm, 50000000ULL);
  assert(o->frame_depth == 1 && o->frame_utc_sampled == 0);
  assert(product_observation_frame_mono_us(&vm) == 50000000ULL);
  /* Nested frame_begin preserves outer anchor and increments depth. */
  product_observation_frame_begin(&vm, 99999999ULL);
  assert(o->frame_depth == 2 && product_observation_frame_mono_us(&vm) == 50000000ULL);

  /* First UTC sample triggers clock_gettime once; subsequent calls reuse anchor. */
  fake_wall.tv_sec = 1700000010; fake_wall.tv_nsec = 500000;
  uint64_t u1 = observation_sample_utc_us(o, 50000000ULL);
  assert(fake_clock_calls == 2 && u1 == 1700000010000500ULL);
  fake_wall.tv_sec = 1700009999; /* must NOT be re-read within same frame */
  uint64_t u2 = observation_sample_utc_us(o, 50000250ULL);
  assert(fake_clock_calls == 2 && u2 == 1700000010000750ULL);
  /* Earlier mono_us clamps offset to 0 (no unsigned underflow). */
  uint64_t u3 = observation_sample_utc_us(o, 49999000ULL);
  assert(fake_clock_calls == 2 && u3 == 1700000010000500ULL);

  /* Inner frame_end keeps anchor alive; outer frame_end closes it. */
  product_observation_frame_end(&vm);
  assert(o->frame_depth == 1 && o->frame_utc_sampled == 1);
  product_observation_frame_end(&vm);
  assert(o->frame_depth == 0 && o->frame_utc_sampled == 0 && o->frame_utc_valid == 0);
  assert(product_observation_frame_mono_us(&vm) == 12500000ULL);

  /* 3. Failed clock_gettime inside frame caches failure once and returns 0. */
  fake_clock_fail = 1;
  product_observation_frame_begin(&vm, 60000000ULL);
  assert(observation_sample_utc_us(o, 60000000ULL) == 0 && fake_clock_calls == 3);
  assert(observation_sample_utc_us(o, 60000100ULL) == 0 && fake_clock_calls == 3);
  fake_clock_fail = 0;

  /* 4. Quiesce resets frame_depth & cached flags cleanly even mid-frame. */
  product_observation_quiesce();
  assert(o->frame_depth == 0 && o->frame_utc_sampled == 0 && o->frame_utc_valid == 0);

  /* 5. product_observation_active & product_observation_basic_batch. */
  transport = NULL;
  assert(product_observation_active() == 0);
  uint64_t pkts[3] = { 10, 0, 2 };
  uint64_t bytes[3] = { 15000, 0, 256 };
  add_ops = 0;
  product_observation_basic_batch(&vm, pkts, bytes);
  assert(add_ops == 0);
  fake_shared_t shared;
  memset(&shared, 0, sizeof(shared));
  product_observation_transport_t dummy_transport = { .channels = 4, .shared = &shared };
  transport = &dummy_transport;
  assert(product_observation_active() == 1);
  vlib_main_t main_vm = { .thread_index = 0, .now = 12.5 };
  product_observation_basic_batch(&main_vm, pkts, bytes);
  assert(add_ops == 0);
  product_observation_basic_batch(&vm, pkts, bytes);
  /* Outcome 1 is zero so only outcomes 0 and 2 execute ADD (4 total ADDs). */
  assert(add_ops == 4);
  assert(shared.channels[0].basic_packets[0] == 10 && shared.channels[0].basic_bytes[0] == 15000);
  assert(shared.channels[0].basic_packets[1] == 0 && shared.channels[0].basic_bytes[1] == 0);
  assert(shared.channels[0].basic_packets[2] == 2 && shared.channels[0].basic_bytes[2] == 256);

  /* Second worker (thread_index == 2 -> owner == 1 -> channels[2]) and negative bounds/NULL checks. */
  vlib_main_t vm2 = { .thread_index = 2, .now = 12.5 };
  uint64_t pkts2[3] = { 0, 5, 1 };
  uint64_t bytes2[3] = { 0, 4096, 0 }; /* outcome 2 has zero-byte packet */
  add_ops = 0;
  product_observation_basic_batch(&vm2, pkts2, bytes2);
  assert(add_ops == 3); /* outcome 1: pkts+bytes (2), outcome 2: pkts only (1) */
  assert(shared.channels[2].basic_packets[0] == 0 && shared.channels[2].basic_bytes[0] == 0);
  assert(shared.channels[2].basic_packets[1] == 5 && shared.channels[2].basic_bytes[1] == 4096);
  assert(shared.channels[2].basic_packets[2] == 1 && shared.channels[2].basic_bytes[2] == 0);
  /* channels[0] untouched by worker 1 */
  assert(shared.channels[0].basic_packets[0] == 10 && shared.channels[0].basic_packets[1] == 0);
  /* Direct account_batch boundary guards: NULL transport, OOB owner, NULL arrays */
  add_ops = 0;
  product_observation_account_batch(NULL, 0, pkts, bytes);
  product_observation_account_batch(&dummy_transport, 2, pkts, bytes); /* owner == channels/2 */
  product_observation_account_batch(&dummy_transport, 99, pkts, bytes);
  product_observation_account_batch(&dummy_transport, 0, NULL, bytes);
  product_observation_account_batch(&dummy_transport, 0, pkts, NULL);
  assert(add_ops == 0);
  transport = NULL;
  assert(product_observation_active() == 0);

  puts("PASS product_observation_frame_test: frame nesting, lazy UTC anchor, underflow clamp, quiesce, active flag, basic_batch");
  return 0;
}
"""


def main() -> None:
    extracted = "\n\n".join([
        extract_function(TRANSPORT_C, "product_observation_account_batch", "void"),
        extract_function(OBS_C, "observation_sample_utc_us", "static inline uint64_t"),
        extract_function(OBS_C, "product_observation_frame_begin", "void"),
        extract_function(OBS_C, "product_observation_frame_end", "void"),
        extract_function(OBS_C, "product_observation_frame_mono_us", "uint64_t"),
        extract_function(OBS_C, "product_observation_active", "int"),
        extract_function(OBS_C, "product_observation_basic_batch", "void"),
        extract_function(OBS_C, "product_observation_quiesce", "void"),
    ])
    src = HARNESS.replace("__EXTRACTED__", extracted)
    with tempfile.TemporaryDirectory(prefix="sakamoto-obs-frame-") as tmp:
        c_file = pathlib.Path(tmp) / "test.c"
        bin_file = pathlib.Path(tmp) / "test"
        c_file.write_text(src)
        subprocess.run(
            ["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", str(c_file), "-o", str(bin_file)],
            check=True,
        )
        subprocess.run([str(bin_file)], check=True)


if __name__ == "__main__":
    main()
