/* SPDX-License-Identifier: AGPL-3.0-only */
/* Phase B C data-plane test:
 * 1. Cross-language 64-bit FNV-1a subject_id golden vectors (matching Rust & Java) + 0->1 fold
 * 2. Strict 256-byte product_flow_entry_t layout with subject_id (CL1 offset 80) & subject_kind (CL0)
 * 3. Wait-free product_subject_map_t O(1) lookup, chunked BEGIN|COMMIT publish, sharedUserId multi-package
 *    resolution + <platform>.uid:<uid> fallback + FORWARD device.ip/subnet resolution
 * 4. Blocked observation v15 subject record wire layout (464B IPv4 / 488B IPv6)
 * 5. Optional --eval-phase-b <skimg_path> mode: evaluates a Rust-compiled sakamoto-config-v2 SKIMG002
 *    covering all 43 SVI protocols + ECH/QUIC_V2/gRPC (46 bits), SniAbsent, ResourceScope,
 *    FORWARD device.ip & subnet, and skipped foreign-platform rules. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "product_blocked_observation.h"
#include "product_flow_entry.h"
#include "product_packet.h"
#include "product_policy_types.h"
#include "product_skimg2.h"
#include "product_subject_map.h"
#include "sakamoto/product/sakamoto_product_observation.h"
#include "sakamoto/product/sakamoto_product_subject.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(product_flow_entry_t) == 256U,
               "product_flow_entry_t must remain strictly 256 bytes");
_Static_assert(offsetof(product_flow_entry_t, subject_id) == 80U,
               "subject_id must be 8-byte aligned in cache line 1");
_Static_assert(sizeof(product_blocked_subject_record_t) == 488U,
               "product_blocked_subject_record_t must be 488 bytes");

static void test_fnv1a_golden_vectors(void) {
  assert(sakamoto_subject_id_str(NULL) == SAKAMOTO_SUBJECT_ID_UNRESOLVED);
  assert(sakamoto_subject_id_str("") == SAKAMOTO_SUBJECT_ID_UNRESOLVED);
  assert(sakamoto_subject_fnv1a64_fold(0ULL) == 1ULL);

  struct {
    const char *canonical;
    uint64_t expected;
  } const vectors[] = {
    { "android.app:com.example.browser", 0xf3c908ae7bdb9b78ULL },
    { "android.uid:10150", 0xa615daebd661bdf3ULL },
    { "linux.app:org.mozilla.firefox", 0x27f94506ad33e711ULL },
    { "linux.svc:systemd-resolved.service", 0xb0a562f42a35e202ULL },
    { "linux.uid:1000", 0x3dc9060a2d083a78ULL },
    { "device.ip:192.168.1.50", 0xae0361e9426fc835ULL },
    { "device.ip:fd00::5", 0x6be10e428cb5d4c5ULL },
    { "subnet:192.168.1.0/24", 0x7461b7defd57e0c1ULL },
    { "win.exe:C:/Windows/System32/svchost.exe", 0x132e20d8caf3c3f8ULL },
    { "win.sys:system", 0x8d411e18e8a5080dULL },
  };
  for (size_t i = 0; i < sizeof(vectors) / sizeof(vectors[0]); ++i) {
    uint64_t got = sakamoto_subject_id_str(vectors[i].canonical);
    assert(got == vectors[i].expected);
  }
  assert(sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_ANDROID, 10150U) ==
         0xa615daebd661bdf3ULL);
  assert(sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_LINUX, 1000U) ==
         0x3dc9060a2d083a78ULL);

  uint8_t ip4[4] = { 192, 168, 1, 50 };
  assert(sakamoto_subject_id_device_ip(4U, ip4) == 0xae0361e9426fc835ULL);
  uint8_t ip6[16] = { 0xfd, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 };
  assert(sakamoto_subject_id_device_ip(6U, ip6) == 0x6be10e428cb5d4c5ULL);
}

static void test_subject_map_and_forward_resolution(void) {
  product_subject_map_t *map = calloc(1, sizeof(*map));
  assert(map != NULL);
  product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_ANDROID);
  assert(product_subject_map_version(map) == 0ULL);

  uint64_t id_browser = sakamoto_subject_id_str("android.app:com.example.browser");
  uint64_t id_helper = sakamoto_subject_id_str("android.app:com.example.browser.helper");
  uint64_t id_uid_fallback = sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_ANDROID, 10150U);

  product_subject_map_entry_t batch[2];
  memset(batch, 0, sizeof(batch));
  batch[0].uid = 10150U;
  batch[0].count = 2U;
  batch[0].subject_ids[0] = id_browser;
  batch[0].subject_ids[1] = id_helper;
  batch[1].uid = 10200U;
  batch[1].count = 1U;
  batch[1].subject_ids[0] = sakamoto_subject_id_str("android.app:com.example.mail");

  /* Two-chunk publish: BEGIN then COMMIT */
  assert(product_subject_map_publish_chunk(
             map, 1ULL, 1ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_BEGIN, &batch[0], 1U) == 0);
  assert(product_subject_map_version(map) == 0ULL);
  assert(product_subject_map_publish_chunk(
             map, 1ULL, 1ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_COMMIT, &batch[1], 1U) == 0);
  assert(product_subject_map_version(map) == 1ULL);

  /* SharedUserId lookup + packet resolution */
  uint64_t found[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
  uint8_t out_platform = 0;
  uint32_t n_found = product_subject_map_lookup(
      map, 10150U, found, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &out_platform);
  assert(n_found == 2U);
  assert(out_platform == SAKAMOTO_SUBJECT_PLATFORM_ANDROID);
  assert(found[0] == id_browser);
  assert(found[1] == id_helper);

  product_resolved_subjects_t res;
  uint8_t src4[4] = { 10, 0, 0, 2 };
  uint8_t dst4[4] = { 1, 1, 1, 1 };
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_OUTPUT, 1U, 10150U, 4U, src4, dst4, 1U, 1U, &res);
  assert(res.subject_count == 4U); /* ANY + browser + helper + android.uid:10150 */
  assert(res.subjects[0].kind == SKIMG2_SUBJECT_ANY && res.subjects[0].id == 0ULL);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_APP && res.subjects[1].id == id_browser);
  assert(res.subjects[2].kind == SKIMG2_SUBJECT_APP && res.subjects[2].id == id_helper);
  assert(res.subjects[3].kind == SKIMG2_SUBJECT_APP && res.subjects[3].id == id_uid_fallback);
  assert(res.primary_kind == SKIMG2_SUBJECT_APP);
  assert(res.primary_id == id_browser);

  /* Unmapped UID falls back to android.uid:<uid> */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_OUTPUT, 1U, 10999U, 4U, src4, dst4, 1U, 1U, &res);
  assert(res.subject_count == 2U);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_APP);
  assert(res.subjects[1].id == sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_ANDROID, 10999U));
  assert(res.primary_id == res.subjects[1].id);

  /* Unknown UID (UINT32_MAX) resolves to SUBJECT_ID_UNRESOLVED (0) */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_INPUT, 0U, UINT32_MAX, 4U, src4, dst4, 1U, 1U, &res);
  assert(res.subject_count == 1U);
  assert(res.subjects[0].kind == SKIMG2_SUBJECT_ANY);
  assert(res.primary_kind == SKIMG2_SUBJECT_ANY);
  assert(res.primary_id == SAKAMOTO_SUBJECT_ID_UNRESOLVED);

  /* FORWARD resolves LAN client IP to SKIMG2_SUBJECT_DEVICE + SKIMG2_SUBJECT_SUBNET(0) */
  uint8_t lan_ip[4] = { 192, 168, 1, 50 };
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U, lan_ip, dst4, 1U, 1U, &res);
  assert(res.subject_count == 3U);
  assert(res.subjects[0].kind == SKIMG2_SUBJECT_ANY);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_DEVICE && res.subjects[1].id == 0xae0361e9426fc835ULL);
  assert(res.subjects[2].kind == SKIMG2_SUBJECT_SUBNET && res.subjects[2].id == 0ULL);
  assert(res.primary_kind == SKIMG2_SUBJECT_DEVICE);
  assert(res.primary_id == 0xae0361e9426fc835ULL);

  /* FORWARD reply resolves dst_addr (client IP) as SKIMG2_SUBJECT_DEVICE */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U, dst4, lan_ip, 1U, 2U, &res);
  assert(res.primary_kind == SKIMG2_SUBJECT_DEVICE);
  assert(res.primary_id == 0xae0361e9426fc835ULL);

  /* Staging validation & error cleanup: active bank must stay intact */
  /* 1. Unknown flag bit rejected */
  assert(product_subject_map_publish_chunk(
             map, 2ULL, 2ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             0x80U | PRODUCT_SUBJECT_MAP_FLAG_BEGIN, &batch[0], 1U) == -EINVAL);
  assert(product_subject_map_version(map) == 1ULL);
  assert(product_subject_map_lookup(map, 10150U, found, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &out_platform) == 2U);

  /* 2. Continuation without active BEGIN rejected */
  assert(product_subject_map_publish_chunk(
             map, 2ULL, 2ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_COMMIT, &batch[0], 1U) == -EINVAL);
  assert(product_subject_map_version(map) == 1ULL);

  /* 3. Platform/generation/revision mismatch mid-batch aborts & clears staging_active */
  assert(product_subject_map_publish_chunk(
             map, 2ULL, 2ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_BEGIN, &batch[0], 1U) == 0);
  /* Active bank still serves old snapshot while staging is in progress */
  assert(product_subject_map_version(map) == 1ULL);
  assert(product_subject_map_lookup(map, 10200U, found, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &out_platform) == 1U);
  /* Mismatched revision must fail and clear staging */
  assert(product_subject_map_publish_chunk(
             map, 2ULL, 999ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_COMMIT, &batch[1], 1U) == -EINVAL);
  /* Subsequent COMMIT without fresh BEGIN must also fail */
  assert(product_subject_map_publish_chunk(
             map, 2ULL, 2ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID,
             PRODUCT_SUBJECT_MAP_FLAG_COMMIT, &batch[1], 1U) == -EINVAL);
  /* Committed bank still untouched */
  assert(product_subject_map_version(map) == 1ULL);
  assert(product_subject_map_entry_count(map) == 2U);

  /* 4. Explicit platform = LINUX (0) is preserved on replace/commit */
  product_subject_map_entry_t linux_entry;
  memset(&linux_entry, 0, sizeof(linux_entry));
  linux_entry.uid = 1000U;
  linux_entry.count = 1U;
  linux_entry.subject_ids[0] = sakamoto_subject_id_str("linux.app:org.mozilla.firefox");
  assert(product_subject_map_replace(
             map, 3ULL, 3ULL, SAKAMOTO_SUBJECT_PLATFORM_LINUX, &linux_entry, 1U) == 0);
  assert(product_subject_map_platform(map) == SAKAMOTO_SUBJECT_PLATFORM_LINUX);
  assert(product_subject_map_lookup(map, 1000U, found, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &out_platform) == 1U);
  assert(out_platform == SAKAMOTO_SUBJECT_PLATFORM_LINUX);
  assert(found[0] == linux_entry.subject_ids[0]);

  free(map);
}

typedef struct {
  product_subject_map_t *map;
  uint64_t id_a;
  uint64_t id_b;
  int done;
  uint64_t reads_ok;
} subject_map_mt_ctx_t;

static void *subject_map_reader_thread(void *arg) {
  subject_map_mt_ctx_t *ctx = (subject_map_mt_ctx_t *)arg;
  uint64_t out[PRODUCT_SUBJECT_MAP_MAX_ALIASES];
  uint8_t plat = 0;
  uint64_t ok = 0;
  while (!__atomic_load_n(&ctx->done, __ATOMIC_ACQUIRE)) {
    uint32_t n = product_subject_map_lookup(
        ctx->map, 10150U, out, PRODUCT_SUBJECT_MAP_MAX_ALIASES, &plat);
    /* Zero fail-open: every concurrent lookup MUST observe either bank A or bank B cleanly */
    assert(n == 1U);
    assert(out[0] == ctx->id_a || out[0] == ctx->id_b);
    assert(plat == SAKAMOTO_SUBJECT_PLATFORM_ANDROID);
    assert(product_subject_map_entry_count(ctx->map) == 1U);
    ok++;
  }
  __atomic_fetch_add(&ctx->reads_ok, ok, __ATOMIC_RELAXED);
  return NULL;
}

static void test_subject_map_concurrent_zero_fail_open(void) {
  product_subject_map_t *map = calloc(1, sizeof(*map));
  assert(map != NULL);
  product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_ANDROID);

  uint64_t id_a = sakamoto_subject_id_str("android.app:com.example.alpha");
  uint64_t id_b = sakamoto_subject_id_str("android.app:com.example.beta");
  product_subject_map_entry_t ea;
  product_subject_map_entry_t eb;
  memset(&ea, 0, sizeof(ea));
  memset(&eb, 0, sizeof(eb));
  ea.uid = 10150U; ea.count = 1U; ea.subject_ids[0] = id_a;
  eb.uid = 10150U; eb.count = 1U; eb.subject_ids[0] = id_b;
  assert(product_subject_map_replace(map, 1ULL, 1ULL, SAKAMOTO_SUBJECT_PLATFORM_ANDROID, &ea, 1U) == 0);

  subject_map_mt_ctx_t ctx = { map, id_a, id_b, 0, 0 };
  pthread_t r1, r2;
  assert(pthread_create(&r1, NULL, subject_map_reader_thread, &ctx) == 0);
  assert(pthread_create(&r2, NULL, subject_map_reader_thread, &ctx) == 0);

  for (uint64_t iter = 2ULL; iter <= 1500ULL; ++iter) {
    const product_subject_map_entry_t *e = (iter & 1ULL) ? &ea : &eb;
    assert(product_subject_map_replace(
               map, 1ULL, iter, SAKAMOTO_SUBJECT_PLATFORM_ANDROID, e, 1U) == 0);
  }
  __atomic_store_n(&ctx.done, 1, __ATOMIC_RELEASE);
  assert(pthread_join(r1, NULL) == 0);
  assert(pthread_join(r2, NULL) == 0);
  assert(ctx.reads_ok > 0ULL);
  free(map);
}

static uint8_t captured_wire[512];
static uint16_t captured_len;
static void capture_blocked(void *unused, const product_observation_record_t *record) {
  (void)unused;
  assert(record->length <= sizeof(captured_wire));
  memcpy(captured_wire, record, record->length);
  captured_len = record->length;
}

static void test_blocked_observation_v15_subject_wire(void) {
  product_blocked_observation_t *o =
      product_blocked_observation_create(4U, 99ULL, 0U, capture_blocked, NULL);
  assert(o != NULL);

  /* IPv4 v15 record: 456 + 8 = 464 bytes */
  product_owner_assignment_t a4;
  memset(&a4, 0, sizeof(a4));
  a4.valid = 1;
  a4.source_is_a = 1;
  a4.canonical_hash = 42;
  a4.key.kind = PRODUCT_OWNER_KEY_L4_PORTS;
  a4.key.ip_family = 4;
  a4.key.protocol = 6;
  a4.key.address_a[12] = 192; a4.key.address_a[13] = 168; a4.key.address_a[14] = 1; a4.key.address_a[15] = 50;
  a4.key.address_b[12] = 1; a4.key.address_b[13] = 1; a4.key.address_b[14] = 1; a4.key.address_b[15] = 1;
  a4.key.transport.ports.a = 50000;
  a4.key.transport.ports.b = 443;

  product_observation_attribution_t attr;
  memset(&attr, 0, sizeof(attr));
  attr.policy_generation = 99ULL;
  attr.policy_revision = 5ULL;
  attr.policy_hash = 0x1234ULL;
  attr.winner = 77ULL;
  attr.uid = UINT32_MAX;
  attr.network = 1U;
  attr.declared_action = 2U;
  attr.actual_action = 2U;
  attr.valid = 1U;
  attr.subject_kind = SKIMG2_SUBJECT_DEVICE;
  memcpy(attr.name, "lan-drop", 9);

  captured_len = 0;
  uint64_t dev_id = 0xae0361e9426fc835ULL;
  product_blocked_observation_observe_subject(
      o, &a4, UINT32_MAX, dev_id, SKIMG2_SUBJECT_DEVICE, 1U,
      PRODUCT_L4_POLICY_DIRECTION_FORWARD, 84U, 1000ULL, 1700000000000000ULL, &attr);
  assert(captured_len == 464U);
  const product_observation_record_t *rec4 = (const product_observation_record_t *)captured_wire;
  assert(rec4->version == PRODUCT_BLOCKED_SUBJECT_VERSION);
  assert(rec4->subject_kind == SKIMG2_SUBJECT_DEVICE);
  uint64_t decoded_id4 = 0ULL;
  memcpy(&decoded_id4, captured_wire + 456U, sizeof(decoded_id4));
  assert(decoded_id4 == dev_id);

  /* IPv6 v15 record: 480 + 8 = 488 bytes */
  product_owner_assignment_t a6;
  memset(&a6, 0, sizeof(a6));
  a6.valid = 1;
  a6.source_is_a = 1;
  a6.canonical_hash = 43;
  a6.key.kind = PRODUCT_OWNER_KEY_L4_PORTS;
  a6.key.ip_family = 6;
  a6.key.protocol = 6;
  a6.key.address_a[0] = 0xfd; a6.key.address_a[15] = 5;
  a6.key.address_b[0] = 0x26; a6.key.address_b[15] = 1;
  a6.key.transport.ports.a = 50001;
  a6.key.transport.ports.b = 443;

  captured_len = 0;
  uint64_t dev_id6 = 0x6be10e428cb5d4c5ULL;
  product_blocked_observation_observe_subject(
      o, &a6, UINT32_MAX, dev_id6, SKIMG2_SUBJECT_DEVICE, 1U,
      PRODUCT_L4_POLICY_DIRECTION_FORWARD, 104U, 2000ULL, 1700000001000000ULL, &attr);
  assert(captured_len == 488U);
  const product_observation_record_t *rec6 = (const product_observation_record_t *)captured_wire;
  assert(rec6->version == PRODUCT_BLOCKED_SUBJECT_VERSION);
  assert(rec6->subject_kind == SKIMG2_SUBJECT_DEVICE);
  uint64_t decoded_id6 = 0ULL;
  memcpy(&decoded_id6, captured_wire + 480U, sizeof(decoded_id6));
  assert(decoded_id6 == dev_id6);

  product_blocked_observation_destroy(o);
}

static void eval_phase_b_skimg(const char *skimg_path) {
  product_skimg2_handle_t *h = NULL;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(skimg_path, 0, &h, &err) == 1 && h != NULL);

  uint64_t firefox_id = 0x27f94506ad33e711ULL; /* linux.app:org.mozilla.firefox */
  uint64_t uid1000_id = 0x3dc9060a2d083a78ULL; /* linux.uid:1000 */
  uint64_t resolved_id = 0xb0a562f42a35e202ULL; /* linux.svc:systemd-resolved.service */
  uint64_t foreign_android = 0xf3c908ae7bdb9b78ULL; /* android.app:com.example.browser */
  uint64_t foreign_win = 0x132e20d8caf3c3f8ULL; /* win.exe:C:/Windows/System32/svchost.exe */

  /* 1. All 46 protocol bits (43 SVI L7 protocols + ECH 43 + QUIC_V2 44 + gRPC 45) */
  for (unsigned bit = 0; bit < 46U; ++bit) {
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, firefox_id };
    pkt.subject_count = 2U;
    pkt.family = 4U;
    pkt.protocol = 6U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    pkt.dst_port = 443U;
    pkt.ports_available = 1U;
    pkt.protocol_set_known = 1U;
    pkt.protocol_set = (1ULL << bit);
    pkt.position = SKIMG2_POS_POST;
    assert(inet_pton(AF_INET, "198.51.100.10", pkt.dst_addr) == 1);

    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    if (!res.matched || res.action.access != SKIMG2_ACCESS_DROP) {
      fprintf(stderr, "46-bit eval failed for bit=%u: matched=%u access=%u\n",
              bit, res.matched, res.action.access);
      abort();
    }
  }
  {
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, firefox_id };
    pkt.subject_count = 2U;
    pkt.family = 4U;
    pkt.protocol = 6U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    pkt.dst_port = 443U;
    pkt.ports_available = 1U;
    pkt.protocol_set_known = 1U;
    pkt.protocol_set = 0ULL;
    pkt.position = SKIMG2_POS_POST;
    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched);
  }

  /* 2. SniAbsent rule on linux.uid:1000 */
  {
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, uid1000_id };
    pkt.subject_count = 2U;
    pkt.family = 4U;
    pkt.protocol = 6U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    pkt.dst_port = 443U;
    pkt.ports_available = 1U;
    pkt.sni_result = 2U; /* SNI absent */
    pkt.domain_available = 0U;
    pkt.position = SKIMG2_POS_POST;
    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_REJECT);

    pkt.sni_result = 1U; /* SNI present */
    pkt.domain = "example.com";
    pkt.domain_len = 11U;
    pkt.domain_available = 1U;
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched);
  }

  /* 3. ResourceScope rule on linux.svc:systemd-resolved.service */
  {
    assert(product_skimg2_scope_count(h) == 1U);
    uint32_t sc_id = product_skimg2_scope_id_at(h, 0U);
    assert(sc_id != 0U);
    assert(product_skimg2_scope_quota_bytes(h, 0U) == 10000000ULL);
    assert(product_skimg2_scope_max_conns(h, 0U) == 16U);

    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, resolved_id };
    pkt.subject_count = 2U;
    pkt.family = 4U;
    pkt.protocol = 17U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    pkt.dst_port = 53U;
    pkt.ports_available = 1U;
    pkt.position = SKIMG2_POS_ALL;
    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_ALLOW && res.action.scope_id == sc_id);

    uint32_t kinds_scoped[2] = { SKIMG2_SUBJECT_ANY, SKIMG2_SUBJECT_APP };
    uint64_t ids_scoped[2] = { 0ULL, resolved_id };
    assert(product_skimg2_subjects_may_touch_scope(h, kinds_scoped, ids_scoped, 2U, 0) == 1);
    uint64_t ids_unscoped[2] = { 0ULL, firefox_id };
    assert(product_skimg2_subjects_may_touch_scope(h, kinds_scoped, ids_unscoped, 2U, 0) == 0);
  }

  /* 4. FORWARD device.ip:192.168.1.50 (must compile to POS_POST; PRE must NOT finalize) */
  assert(product_skimg2_has_forward_subjects(h) == 1);
  {
    product_subject_map_t *map = calloc(1, sizeof(*map));
    assert(map != NULL);
    product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_LINUX);
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    uint8_t client_hit[4] = { 192, 168, 1, 50 };
    uint8_t wan_ip[4] = { 1, 1, 1, 1 };
    product_resolved_subjects_t resolved;
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        client_hit, wan_ip, 1U, 1U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.family = 4U;
    pkt.protocol = 6U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_FORWARD;
    pkt.flow_direction = 1U;
    pkt.flow_direction_known = 1U;
    memcpy(pkt.src_addr, client_hit, 4U);
    memcpy(pkt.dst_addr, wan_ip, 4U);
    pkt.position = SKIMG2_POS_PRE;
    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched); /* Must NOT finalize in PRE before flow_observe */

    pkt.position = SKIMG2_POS_POST;
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_DROP);

    /* Reply packet WAN -> LAN (flow_direction = 2) resolves dst_addr = client_hit and hits DROP */
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        wan_ip, client_hit, 1U, 2U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.flow_direction = 2U;
    memcpy(pkt.src_addr, wan_ip, 4U);
    memcpy(pkt.dst_addr, client_hit, 4U);
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_DROP);

    uint8_t client_miss[4] = { 192, 168, 1, 51 };
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        client_miss, wan_ip, 1U, 1U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.flow_direction = 1U;
    memcpy(pkt.src_addr, client_miss, 4U);
    memcpy(pkt.dst_addr, wan_ip, 4U);
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched);
    free(map);
  }

  /* 5. FORWARD subnet:10.42.0.0/24 (compiled in POS_POST; origin & reply match, outside subnet does not) */
  {
    product_subject_map_t *map = calloc(1, sizeof(*map));
    assert(map != NULL);
    product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_LINUX);
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    uint8_t lan_ip[4] = { 10, 42, 0, 9 };
    uint8_t wan_ip[4] = { 1, 1, 1, 1 };
    product_resolved_subjects_t resolved;
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        lan_ip, wan_ip, 1U, 1U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.family = 4U;
    pkt.protocol = 6U;
    pkt.direction = PRODUCT_L4_POLICY_DIRECTION_FORWARD;
    pkt.flow_direction = 1U;
    pkt.flow_direction_known = 1U;
    memcpy(pkt.src_addr, lan_ip, 4U);
    memcpy(pkt.dst_addr, wan_ip, 4U);
    pkt.position = SKIMG2_POS_PRE;
    product_skimg2_eval_result_t res;
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched);

    pkt.position = SKIMG2_POS_POST;
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_REJECT);

    /* Reply packet WAN -> LAN */
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        wan_ip, lan_ip, 1U, 2U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.flow_direction = 2U;
    memcpy(pkt.src_addr, wan_ip, 4U);
    memcpy(pkt.dst_addr, lan_ip, 4U);
    product_skimg2_eval(h, &pkt, &res);
    assert(res.matched && res.action.access == SKIMG2_ACCESS_REJECT);

    /* Outside subnet 10.99.0.9 -> 1.1.1.1 */
    uint8_t other_ip[4] = { 10, 99, 0, 9 };
    product_subject_resolve_packet(
        map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
        other_ip, wan_ip, 1U, 1U, &resolved);
    memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
    pkt.subject_count = resolved.subject_count;
    pkt.flow_direction = 1U;
    memcpy(pkt.src_addr, other_ip, 4U);
    memcpy(pkt.dst_addr, wan_ip, 4U);
    product_skimg2_eval(h, &pkt, &res);
    assert(!res.matched);
    free(map);
  }

  /* 6. Foreign-platform rules (android.app:* and win.exe:*) were skipped during compile */
  {
    uint64_t foreigns[2] = { foreign_android, foreign_win };
    for (int i = 0; i < 2; ++i) {
      product_skimg2_packet_t pkt;
      memset(&pkt, 0, sizeof(pkt));
      pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
      pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, foreigns[i] };
      pkt.subject_count = 2U;
      pkt.family = 4U;
      pkt.protocol = 6U;
      pkt.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
      pkt.position = SKIMG2_POS_ALL;
      product_skimg2_eval_result_t res;
      product_skimg2_eval(h, &pkt, &res);
      assert(!res.matched);
    }
  }

  product_skimg2_release(h);
}

static void test_subject_map_null_out_and_post_flowless_blocked_contract(void) {
  product_subject_map_t *map = calloc(1, sizeof(*map));
  assert(map != NULL);
  product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_LINUX);

  product_subject_map_entry_t entry;
  memset(&entry, 0, sizeof(entry));
  entry.uid = 1000U;
  entry.count = 1U;
  entry.subject_ids[0] = sakamoto_subject_id_str("linux.app:org.example.nulltest");
  assert(product_subject_map_replace(
             map, 1ULL, 1ULL, SAKAMOTO_SUBJECT_PLATFORM_LINUX, &entry, 1U) == 0);

  /* NULL out_ids with nonzero max_out must never dereference out_ids and must still report platform */
  uint8_t platform = 0U;
  assert(product_subject_map_lookup(map, 1000U, NULL, 6U, &platform) == 0U);
  assert(platform == SAKAMOTO_SUBJECT_PLATFORM_LINUX);

  /* Normal lookup still returns the mapped subject id via atomic loads */
  uint64_t ids[6] = { 0 };
  assert(product_subject_map_lookup(map, 1000U, ids, 6U, &platform) == 1U);
  assert(ids[0] == entry.subject_ids[0]);
  free(map);
}

static void test_forward_wan_to_lan_origin_attribution(void) {
  /* C-P1-05: Unsolicited WAN -> LAN FORWARD ORIG packet must attribute DEVICE
   * subject to the internal LAN destination, not the external WAN source IP. */
  product_subject_map_t *map = calloc(1, sizeof(*map));
  assert(map != NULL);
  product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_LINUX);

  uint8_t wan_ip[4] = { 198, 51, 100, 20 };
  uint8_t lan_ip[4] = { 192, 168, 1, 50 };
  uint64_t expected_lan_dev = sakamoto_subject_id_device_ip(4U, lan_ip);
  uint64_t wrong_wan_dev = sakamoto_subject_id_device_ip(4U, wan_ip);
  assert(expected_lan_dev != wrong_wan_dev);

  product_resolved_subjects_t res;
  /* WAN -> LAN ORIG (flow_direction = 1) */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
      wan_ip, lan_ip, 1U, 1U, &res);
  assert(res.subject_count >= 2U);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_DEVICE);
  assert(res.subjects[1].id == expected_lan_dev);

  /* LAN -> WAN REPLY (flow_direction = 2) for same WAN-initiated flow */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
      lan_ip, wan_ip, 1U, 2U, &res);
  assert(res.subject_count >= 2U);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_DEVICE);
  assert(res.subjects[1].id == expected_lan_dev);

  /* LAN -> WAN ORIG (flow_direction = 1) still attributes to LAN source */
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
      lan_ip, wan_ip, 1U, 1U, &res);
  assert(res.subject_count >= 2U);
  assert(res.subjects[1].kind == SKIMG2_SUBJECT_DEVICE);
  assert(res.subjects[1].id == expected_lan_dev);
  free(map);
}

int main(int argc, char **argv) {
  if (argc == 3 && strcmp(argv[1], "--eval-phase-b") == 0) {
    eval_phase_b_skimg(argv[2]);
    puts("product_subject_datapath_test --eval-phase-b: PASS");
    return 0;
  }
  test_fnv1a_golden_vectors();
  test_subject_map_and_forward_resolution();
  test_forward_wan_to_lan_origin_attribution();
  test_subject_map_concurrent_zero_fail_open();
  test_subject_map_null_out_and_post_flowless_blocked_contract();
  test_blocked_observation_v15_subject_wire();
  puts("product_subject_datapath_test: PASS");
  return 0;
}
