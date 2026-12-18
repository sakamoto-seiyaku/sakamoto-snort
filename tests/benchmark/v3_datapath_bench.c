/* SPDX-License-Identifier: AGPL-3.0-only */
/* Build target sakamoto-v3-datapath-bench in a Release host tree. Flow cases
 * use one owner and preassigned facts; the final case measures ingress itself.
 * No VPP scheduler, sockets or observation export.
 * The steady loop uses the same feature projection as product_observation_observed. */
#define _POSIX_C_SOURCE 200809L
#include "product_dns.h"
#include "product_flow_entry.h"
#include "product_protocol_catalog.h"
#include "product_svi.h"
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { FLOWS = 4096, SEED = 0x26105a17, SAMPLES = 5, WARMUP = 32 * FLOWS };
static uint16_t order[FLOWS];
static product_dns_owner_t dns;
static product_flow_runtime_t *pool;
static product_flow_feature_snapshot_t snapshots[FLOWS];
static uint64_t now_us;

/* Checks remain active under NDEBUG. Never publish timing for a failed setup. */
#define CHECK(expr) do { if (!(expr)) { \
  fprintf (stderr, "v3_datapath_bench:%d: %s\n", __LINE__, #expr); \
  exit (EXIT_FAILURE); \
} } while (0)

static uint64_t
clock_ns (void)
{
  struct timespec ts;
  CHECK (clock_gettime (CLOCK_MONOTONIC, &ts) == 0);
  return (uint64_t) ts.tv_sec * UINT64_C (1000000000) + ts.tv_nsec;
}

static void
shuffle (void)
{
  uint32_t state = SEED;
  for (unsigned i = 0; i < FLOWS; ++i) {
    state = state * UINT32_C (1664525) + UINT32_C (1013904223);
    unsigned j = ((uint64_t) state * (i + 1)) >> 32;
    order[i] = order[j];
    order[j] = i;
  }
}

static void
measure (const char *name, uint64_t (*run) (unsigned), unsigned count,
         const char *unit, const char *rate, double scale)
{
  uint64_t elapsed[SAMPLES], checksum = run (WARMUP);
  for (unsigned i = 0; i < SAMPLES; ++i) {
    uint64_t start = clock_ns ();
    uint64_t value = run (count);
    uint64_t duration = clock_ns () - start;
    CHECK (duration != 0);
    checksum += value;
    unsigned j = i;
    while (j && elapsed[j - 1] > duration) {
      elapsed[j] = elapsed[j - 1];
      --j;
    }
    elapsed[j] = duration;
  }
  double ns = (double) elapsed[SAMPLES / 2] / count;
  printf (",\n  \"%s\": {\"iterations\": %u, \"ns/%s\": %.3f, \"%s\": %.3f, "
          "\"checksum\": \"%016" PRIx64 "\"}", name, count, unit, ns, rate, scale / ns, checksum);
}

static const uint8_t question[] = {
  0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
  7, 'e','x','a','m','p','l','e', 3, 'c','o','m', 0, 0, 1, 0, 1
};

static void
populate_dns (void)
{
  product_dns_context_t context = { .packet = {
    .family = 4, .protocol = 17, .direction = 3, .direction_known = 1,
    .source_port = 42000, .destination_port = 53, .ports_available = 1 } };
  product_dns_policy_identity_t policy = { .generation = 1, .revision = 1, .hash = 7 };
  product_dns_identity_t identity = { .generation = 1, .incarnation = 1, .profile = 1 };
  uint8_t wire[sizeof question];
  memcpy (wire, question, sizeof wire);
  for (unsigned i = 1; i <= 16; ++i) {
    product_dns_query_t query;
    identity.now_us = i;
    wire[1] = i;
    product_dns_inspect_query (wire, sizeof wire, &context, &query);
    CHECK (query.coverage == PRODUCT_DNS_QUERY_COMPLETE);
    CHECK (product_dns_remember (&dns, &query, &identity, i, &policy) == PRODUCT_DNS_CORRELATED);
  }
  now_us = 16;
  CHECK (product_dns_owner_active (&dns, now_us) == 16);
  CHECK (product_dns_owner_deadline (&dns) == PRODUCT_DNS_REQUEST_US + 1);
}

static uint64_t
deadlines (unsigned count)
{
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    atomic_signal_fence (memory_order_acq_rel); /* Do not hoist an invariant lookup. */
    sum += product_dns_owner_deadline (&dns);
  }
  return sum;
}

typedef struct {
  const uint8_t *bytes;
  uint16_t length, proto, port, expected;
} sample_t;

static const uint8_t hello[50] = {
  22, 3, 3, 0, 45, 1, 0, 0, 41, 3, 3, [44] = 0, 2, 0x13, 1, 1, 0
};
static const uint8_t initial[1200] = {
  0xc0, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0x44, 0x9e
};
static const uint8_t request[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
static const uint8_t opaque[32] = { 0xfb, 0xfa, 0xed, 0xff };
static const uint8_t ntp[48] = { 0x23 };
static const uint8_t tftp[] = { 0, 4, 0, 1 };
static const uint8_t tls_data[] = { 23, 3, 3, 0, 4, 1, 2, 3, 4 };
enum { TLS, HTTP, DNS_QUERY, QUIC, UNKNOWN, SSH, REDIS, NTP, TFTP, RTSP, TEXT, ACK, TLS_DATA };
#define TEXT_SAMPLE(s, port, id) { (const uint8_t *) (s), sizeof (s) - 1, 6, port, id }
static const sample_t samples[] = {
  [TLS] = { hello, sizeof hello, 6, 443, 1003 },
  [HTTP] = { request, sizeof request - 1, 6, 80, 1002 },
  [DNS_QUERY] = { question, sizeof question, 17, 53, 1001 },
  [QUIC] = { initial, sizeof initial, 17, 443, 1004 },
  [UNKNOWN] = { opaque, sizeof opaque, 17, 9000, 0 },
  [SSH] = TEXT_SAMPLE ("SSH-2.0-example\r\n", 22, 1005),
  [REDIS] = TEXT_SAMPLE ("*1\r\n$4\r\nPING\r\n", 6379, 2003),
  [NTP] = { ntp, sizeof ntp, 17, 123, 2007 },
  [TFTP] = { tftp, sizeof tftp, 17, 69, 2020 },
  [RTSP] = TEXT_SAMPLE ("OPTIONS rtsp://host/ RTSP/1.0\r\n", 554, 2022),
  [TEXT] = TEXT_SAMPLE ("opaque text\r\n", 9000, 0),
  [ACK] = { NULL, 0, 6, 9000, 0 },
  [TLS_DATA] = { tls_data, sizeof tls_data, 6, 443, 0 }
};

/* Four equal groups: hot slots, middle and late index slots, then misses. */
static const unsigned mix[] = {
  TLS, HTTP, DNS_QUERY, QUIC, SSH,
  REDIS, NTP, REDIS, NTP, REDIS,
  TFTP, RTSP, TFTP, RTSP, TFTP,
  UNKNOWN, TEXT, UNKNOWN, TEXT, UNKNOWN
};

static uint64_t
svi_mix (unsigned count)
{
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    unsigned index = order[i % FLOWS];
    const sample_t *s = &samples[mix[(index % 4) * 5 + (index / 4) % 5]];
    sk_verify_result_t r = product_svi_identify (s->bytes, s->length, 42000,
                                                s->port, s->proto, i & 1, 0);
    sum += r.protocol_id + r.status + r.detail_flags;
  }
  return sum;
}

typedef struct {
  product_packet_facts_t facts;
  product_owner_assignment_t owner;
  const sample_t *sample;
} packet_t;
static packet_t packets[FLOWS];

static void
prepare (packet_t *p, unsigned index, unsigned type, int reply)
{
  const sample_t *s = &samples[type];
  unsigned header = s->proto == 6 ? 20 : 8;
  p->sample = s;
  p->facts = (product_packet_facts_t) {
    .l3_status = PRODUCT_PACKET_L3_COMPLETE, .l4_status = PRODUCT_PACKET_L4_COMPLETE,
    .ip_family = 4, .protocol = s->proto, .l3_header_length = 20,
    .source_address = { [12] = 10, [15] = reply ? 2 : 1 },
    .destination_address = { [12] = 10, [15] = reply ? 1 : 2 },
    .source_port = reply ? s->port : 42000 + index,
    .destination_port = reply ? 42000 + index : s->port,
    .l4_header_length = header, .transport_length = header + s->length,
    .transport_offset = 20, .packet_length = 20 + header + s->length,
    .tcp_flags = 0x10, .tcp_window = 65535,
    .tcp_sequence = reply ? 5000 : 1001, .tcp_acknowledgment = reply ? 1001 : 5001
  };
  const product_worker_layout_t layout = { .worker_count = 1, .hash_seed = SEED };
  CHECK (product_owner_assign (&layout, &p->facts, &p->owner) == PRODUCT_PACKET_OK);
}

static void
observe (const packet_t *p, int reply, product_flow_entry_observation_t *o)
{
  product_flow_entry_packet_t input = {
    .facts = &p->facts, .policy = { 1, 1, 7 }, .uid = 17,
    .device_direction = reply ? PRODUCT_FLOW_ENTRY_DIRECTION_INPUT : PRODUCT_FLOW_ENTRY_DIRECTION_OUTPUT,
    .packet_bytes = p->facts.packet_length, .timestamp = ++now_us
  };
  CHECK (product_flow_entry_observe (pool, &p->owner, &input,
                                    PRODUCT_FLOW_ENTRY_VERDICT_PASS_NEXT, o) == 0);
  CHECK (o->entry && o->tracker.facts.state != PRODUCT_CT_INVALID);
  CHECK (product_flow_entry_identify (pool, o->slot, 1, o->entry->incarnation,
                                     &p->facts, p->sample->bytes, p->sample->length) == 0);
}

static void
establish (void)
{
  const unsigned kinds[] = { ACK, TLS, HTTP, UNKNOWN };
  for (unsigned i = 0; i < FLOWS; ++i) {
    unsigned type = kinds[i % 4];
    packet_t *p = &packets[i], reverse;
    product_flow_entry_observation_t o;
    prepare (p, i, type, 0);
    prepare (&reverse, i, type, 1);
    if (p->facts.protocol == 6) {
      /* Empty SYN and SYN-ACK keep the real ports and preassigned owner. */
      packet_t syn = *p;
      syn.sample = reverse.sample = &samples[ACK];
      syn.facts.transport_length = reverse.facts.transport_length = 20;
      syn.facts.packet_length = reverse.facts.packet_length = 40;
      syn.facts.tcp_flags = 2;
      syn.facts.tcp_sequence = 1000;
      syn.facts.tcp_acknowledgment = 0;
      reverse.facts.tcp_flags = 0x12;
      observe (&syn, 0, &o);
    } else {
      observe (p, 0, &o);
    }
    CHECK (o.created);
    observe (&reverse, 1, &o);
    observe (p, 0, &o);
    CHECK (o.reused && o.tracker.facts.state == PRODUCT_CT_ESTABLISHED);
    CHECK (product_flow_lpi (o.entry)->protocols == product_protocol_bit (p->sample->expected));
    product_flow_sync_features (&snapshots[o.slot], o.entry, 1);
    p->facts.tcp_sequence += p->sample->length;
    if (type == TLS) {
      p->sample = &samples[TLS_DATA];
      p->facts.transport_length = 20 + p->sample->length;
      p->facts.packet_length = 20 + p->facts.transport_length;
    }
  }
  CHECK (product_flow_entry_pool_active_count (pool) == FLOWS);
}

static uint64_t
steady (unsigned count)
{
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    packet_t *p = &packets[order[i % FLOWS]];
    product_flow_entry_observation_t o;
    observe (p, 0, &o);
    CHECK (o.reused && o.tracker.facts.state == PRODUCT_CT_ESTABLISHED);
    product_flow_feature_snapshot_t *features = &snapshots[o.slot];
    product_flow_sync_features (features, o.entry, o.created);
    sum += product_dns_owner_deadline (&dns) + features->recognition.count;
    p->facts.tcp_sequence += p->sample->length;
  }
  return sum;
}

static void
on_end (void *context, const product_flow_entry_t *entry, uint32_t slot,
        product_flow_end_reason_t reason)
{
  CHECK (slot < FLOWS && reason == PRODUCT_FLOW_END_CLOSED);
  *(uint64_t *) context = entry->incarnation;
}

static uint64_t ended;
static uint64_t
churn (unsigned count)
{
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    const packet_t *p = &packets[order[i % FLOWS]];
    product_flow_entry_observation_t o;
    observe (p, 0, &o);
    CHECK (o.created);
    uint64_t incarnation = o.entry->incarnation;
    sum += product_flow_lpi (o.entry)->protocols;
    CHECK (product_flow_runtime_close (pool, o.slot, 1, incarnation, PRODUCT_FLOW_END_CLOSED) == 0);
    CHECK (ended == incarnation);
    CHECK (product_flow_runtime_release_end (pool, o.slot, 1, ended, PRODUCT_FLOW_END_CLOSED) == 0);
  }
  return sum;
}

static product_domains_t *domains;
static product_l4_policy_view_t view;
static product_l4_policy_prepared_query_t query;
static product_policy_cache_t cache;
static product_l4_policy_packet_t policy_packet = {
  .uid = 17, .uid_known = 1, .direction = 3, .direction_known = 1,
  .family = 4, .protocol = 6, .ports_available = 1, .source_port = 42000,
  .destination_port = 443, .sni_result = PRODUCT_SNI_NAME, .protocol_set_known = 1
};

static void
prepare_policy (void)
{
  sakamoto_product_domains_t source = {
    .list_count = 1, .entry_count = 1,
    .entries = {{ .mode = SAKAMOTO_DOMAIN_DESCENDANTS, .length = 11, .name = "example.com" }}
  };
  CHECK (product_domains_normalize (&source) == PRODUCT_DOMAINS_OK);
  CHECK (product_domains_build (&source, &domains) == PRODUCT_DOMAINS_OK);
  product_l4_policy_rule_t rule = {
    .uid = 17, .rule_id = 1, .reason_id = 1, .priority = 1,
    .network_context_id = UINT32_MAX, .ifindex = UINT32_MAX,
    .source_port_last = UINT16_MAX, .destination_port_last = UINT16_MAX,
    .action = PRODUCT_L4_POLICY_ACTION_ALLOW, .expression_length = 2,
    .expression = { PRODUCT_EXPRESSION_DOMAIN_LIST, 0 }
  };
  policy_packet.protocol_set = product_protocol_bit (1003);
  CHECK (product_l4_policy_compile (&view, &rule, 1) == 0);
  CHECK (product_l4_policy_prepare (&view, &policy_packet, &query) == 0);
}

static uint64_t
policy_and_domains (unsigned count)
{
  const product_policy_cache_identity_t identity = { 1, 1, 7, 1 };
  static const uint8_t name[] = "api.example.com";
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    product_l4_policy_match_result_t result;
    policy_packet.domain_lists = product_domains_match (domains, name, sizeof name - 1);
    CHECK (product_l4_policy_match_prepared_cached (&cache, &query, &policy_packet,
             &identity, PRODUCT_L4_POLICY_POSITION_POST, &result) == 0);
    sum += result.rule_id;
  }
  CHECK (sum == count);
  return sum;
}

static _Alignas (64) struct {
  uint8_t wire[60];
  uint32_t length;
} frames[FLOWS];
static const product_worker_layout_t parse_layout = { .worker_count = 4, .hash_seed = SEED };

static void
prepare_frames (void)
{
  /* Equal IPv4/IPv6 x TCP/UDP populations, both endpoint orderings.
   * Build the wire headers once, outside the timed loop. */
  for (unsigned i = 0; i < FLOWS; ++i) {
    unsigned ipv6 = i & 1, tcp = i & 2, reverse = i & 4;
    unsigned l3 = ipv6 ? 40 : 20, l4 = tcp ? 20 : 8;
    uint8_t proto = tcp ? 6 : 17;
    uint8_t *ip = frames[i].wire, *transport = ip + l3;
    frames[i].length = l3 + l4;
    if (ipv6) {
      ip[0] = 0x60;
      ip[5] = l4;
      ip[6] = proto;
      ip[7] = 64;
      ip[8] = ip[24] = 0xfd;
      ip[23] = reverse ? 2 : 1;
      ip[39] = reverse ? 1 : 2;
    } else {
      ip[0] = 0x45;
      ip[3] = l3 + l4;
      ip[8] = 64;
      ip[9] = proto;
      ip[12] = ip[16] = 10;
      ip[15] = reverse ? 2 : 1;
      ip[19] = reverse ? 1 : 2;
    }
    uint16_t client = 42000 + i, server = tcp ? 443 : 53;
    uint16_t source = reverse ? server : client, destination = reverse ? client : server;
    transport[0] = source >> 8;
    transport[1] = (uint8_t) source;
    transport[2] = destination >> 8;
    transport[3] = (uint8_t) destination;
    if (tcp) {
      transport[12] = 0x50;
      transport[13] = 0x10;
      transport[14] = transport[15] = 0xff;
    } else {
      transport[5] = l4;
    }
    product_packet_ingress_t ingress = {
      .data = ip, .length = frames[i].length, .origin_obligation_id = i + 1
    };
    product_packet_lease_t lease;
    CHECK (product_packet_admit (&parse_layout, &ingress, &lease) == PRODUCT_PACKET_OK);
    CHECK (lease.facts.ip_family == (ipv6 ? 6 : 4) && lease.facts.protocol == proto
           && lease.facts.l4_status == PRODUCT_PACKET_L4_COMPLETE
           && lease.facts.source_port == source && lease.facts.destination_port == destination
           && lease.assignment.valid && lease.assignment.key.kind == PRODUCT_OWNER_KEY_L4_PORTS
           && lease.assignment.source_is_a == !reverse
           && lease.assignment.execution_owner < parse_layout.worker_count);
  }
}

static uint64_t
packet_parse_and_owner (unsigned count)
{
  product_packet_ingress_t ingress = {0};
  uint64_t sum = 0;
  for (unsigned i = 0; i < count; ++i) {
    unsigned index = order[i % FLOWS];
    ingress.data = frames[index].wire;
    ingress.length = frames[index].length;
    ingress.origin_obligation_id = index + 1;
    product_packet_lease_t lease;
    CHECK (product_packet_admit (&parse_layout, &ingress, &lease) == PRODUCT_PACKET_OK);
    sum += lease.assignment.canonical_hash + lease.assignment.execution_owner + lease.facts.packet_length;
  }
  return sum;
}

int
main (void)
{
  CHECK (product_lpi_init () == 0);
  shuffle ();
  for (unsigned i = 0; i < sizeof mix / sizeof mix[0]; ++i) {
    const sample_t *s = &samples[mix[i]];
    sk_verify_result_t r = product_svi_identify (s->bytes, s->length, 42000, s->port,
                                                s->proto, i & 1, 0);
    CHECK (r.protocol_id == s->expected && r.status == (s->expected ? SVI_MATCH : SVI_MISS));
  }
  printf ("{\n  \"seed\": %d, \"warmup\": %d, \"median_samples\": %d,"
          " \"observation\": \"product_flow_sync_features\"", SEED, WARMUP, SAMPLES);
  product_dns_owner_start (&dns, 1);
  CHECK (product_dns_owner_deadline (&dns) == UINT64_MAX);
  measure ("dns_deadline_empty", deadlines, 512 * FLOWS, "call", "Mcalls/s", 1e3);
  populate_dns ();
  measure ("dns_deadline_active16", deadlines, 512 * FLOWS, "call", "Mcalls/s", 1e3);

  CHECK (product_flow_runtime_create (&pool, 0, 1, 1, FLOWS) == 0);
  CHECK (product_flow_runtime_set_end_callback (pool, on_end, &ended) == 0);
  establish ();
  measure ("flow_steady_4k", steady, 64 * FLOWS, "pkt", "Mpps", 1e3);
  CHECK (product_flow_entry_pool_active_count (pool) == FLOWS);
  CHECK (product_dns_owner_active (&dns, now_us) == 16);
  product_dns_owner_stop (&dns);
  CHECK (product_flow_runtime_flush (pool) == 0);
  for (unsigned i = 0; i < FLOWS; ++i)
    prepare (&packets[i], i, i % 5, 0); /* TLS / HTTP / DNS / QUIC / UNKNOWN */
  measure ("flow_new_churn", churn, 32 * FLOWS, "flow", "Kflows/s", 1e6);
  CHECK (product_flow_entry_pool_active_count (pool) == 0);
  product_flow_runtime_destroy (pool);

  prepare_policy ();
  measure ("policy_cache_and_domains", policy_and_domains, 128 * FLOWS, "op", "Mops/s", 1e3);
  CHECK (cache.misses == 1 && cache.hits == WARMUP + SAMPLES * 128 * FLOWS - 1);
  product_domains_destroy (domains);
  measure ("svi_mix", svi_mix, 128 * FLOWS, "pkt", "Mpps", 1e3);
  prepare_frames ();
  measure ("packet_parse_and_owner", packet_parse_and_owner, 128 * FLOWS, "pkt", "Mpps", 1e3);
  puts ("\n}");
  return 0;
}
