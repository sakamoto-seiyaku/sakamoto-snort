/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_svi.h"
#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

typedef struct { uint64_t lane[4]; } mask_t;
typedef struct {
  mask_t direction[2], length[16], port[16], nibble[6][2][16];
} index_t;
static _Alignas (32) index_t tables[2];
_Static_assert (sizeof tables == 14464, "S4 dual transport index");

/* A slot is a necessary condition, never a proof. Multiple wire forms may
 * have different slots. Zero masks are wildcards, including missing bytes.
 * Only hard port requirements go in the lossy (port modulo 16) index. */
enum { TCP = 6, UDP = 17, BOTH = 0 };
typedef struct {
  uint16_t id, port;
  uint8_t transport, minimum;
  uint32_t prefix, mask;
  int tail; /* -1 wildcard */
} rule_t;
#define SLOT(id, t, n, v, m) { id, 0, t, n, v, m, -1 }
#define FIRST(id, t, n, b) SLOT(id, t, n, (uint32_t)(b) << 24, 0xff000000)
static const rule_t rules[] = {
  /* TCP STUN may be raw or length-prefixed. */
  SLOT (1016, UDP, 20, 0, 0xc0000003),
  SLOT (1016, TCP, 20, 0, 0xc0000003),
  SLOT (1016, TCP, 22, 0, 0x0003c000),
  SLOT (1020, UDP, 14, 0x14fefd00, 0xfcfffd00),
  SLOT (1019, BOTH, 30, 0x40000000, 0xc0000000),
  SLOT (1017, UDP, 13, 0x80000000, 0xc0000000),
  SLOT (1017, TCP, 15, 0x8000, 0xc000),
  SLOT (1018, UDP, 8, 0x80c80000, 0xe0fe0000),
  SLOT (1018, TCP, 10, 0x80c8, 0xe0fe),
  {1015, 3389, UDP, 16, 0, 0, -1},
  SLOT (1015, TCP, 19, 0x03000000, 0xfffffe00),
  SLOT (1011, UDP, 14, 0, 0x87000000),
  SLOT (1011, TCP, 16, 0, 0xf8008700),
  SLOT (1012, UDP, 32, 0, 0xf8ffffff),
  {1013, 0, TCP, 9, 0x04000000, 0xfffc0000, 0},
  SLOT (1013, TCP, 8, 0x00580000, 0xfff80000),
  FIRST (1014, TCP, 2, 5),
  SLOT (1007, TCP, 6, 0x30000000, 0xf0000000),
  SLOT (1007, TCP, 8, 0x40404040, 0xc0c0c0c0),
  SLOT (1008, TCP, 6, 0x32323000, 0xffffff00),
  SLOT (1008, TCP, 6, 0x40404040, 0xc0c0c0c0),
  /* 2001..2023: extensions, never policy catalog ordinals. */
  SLOT (2001, TCP, 5, 0x10000000, 0xd0000000), /* MQTT */
  SLOT (2002, TCP, 24, 0x50524920, 0xffffffff), /* HTTP/2 */
  SLOT (2002, TCP, 27, 1, 0xff), /* gRPC HEADERS */
  {2003, 0, TCP, 11, 0x2a000000, 0xff000000, '\n'}, /* RESP */
  SLOT (2004, TCP, 22, 0, 0xffff), /* MySQL */
  SLOT (2005, TCP, 8, 0, 0xffff0000), /* PostgreSQL */
  SLOT (2006, TCP, 32, 0xfe534d42, 0xfeffffff), /* SMB */
  SLOT (2006, TCP, 36, 0, 0xffff0000),
  SLOT (2007, UDP, 48, 0, 0x00e00000), /* NTP */
  SLOT (2008, TCP, 19, 0xffffffff, 0xffffffff), /* BGP */
  SLOT (2009, TCP, 8, 0, 0xffff), /* Modbus */
  SLOT (2010, TCP, 68, 0x13426974, 0xffffffff), /* BitTorrent */
  FIRST (2011, TCP, 7, 0x30), /* LDAP */
  FIRST (2012, BOTH, 18, 0x30), /* SNMP */
  FIRST (2013, BOTH, 16, '<'), /* syslog */
  SLOT (2014, TCP, 7, 0x60600000, 0xe0e00000), /* memcached */
  SLOT (2015, TCP, 8, 0x414d5150, 0xffffffff), /* AMQP */
  SLOT (2016, TCP, 8, 0, 0x80808080), /* IRC */
  SLOT (2017, TCP, 6, 0, 0x80808080), /* IMAP */
  SLOT (2018, TCP, 6, 0, 0x80808080), /* POP3 */
  SLOT (2019, UDP, 15, 0x60000000, 0xe0000000), /* Kerberos */
  SLOT (2019, TCP, 19, 0, 0xffff0000),
  SLOT (2020, UDP, 4, 0, 0xfff80000), /* TFTP */
  SLOT (2021, UDP, 243, 0x00010600, 0xfcffff00), /* DHCP */
  SLOT (2022, TCP, 13, 0x40000000, 0xc0000000), /* RTSP */
  {1009, 20, TCP, 1, 0, 0, -1}, /* FTP data is strictly a last-resort hint */
};
#define SLOTS (sizeof rules / sizeof rules[0])
_Static_assert (SLOTS <= 256, "S4 candidate capacity");

static void
include_slot (mask_t *m, unsigned i)
{
  m->lane[i / 64] |= UINT64_C (1) << (i % 64);
}

static unsigned
length_bucket (unsigned length)
{
  unsigned bucket = 0;
  while (length >>= 1) ++bucket;
  return bucket;
}

int
product_svi_init (void)
{
  if (svi_abi_version () != SVI_ABI_VERSION || svi_protocol_count () != SVI_PROTOCOL_COUNT)
    return -1;
  for (unsigned udp = 0; udp < 2; ++udp) {
    unsigned proto = udp ? UDP : TCP;
    index_t *table = &tables[udp];
    for (unsigned i = 0; i < SLOTS; ++i) {
      const rule_t *r = rules + i;
      if (r->transport && r->transport != proto) continue;
      /* Neither ORIG nor REPLY is necessarily the initiator. */
      for (unsigned side = 0; side < 2; ++side)
        include_slot (&table->direction[side], i);
      for (unsigned v = 0; v < 16; ++v) {
        if (v >= length_bucket (r->minimum)) include_slot (&table->length[v], i);
        if (!r->port || v == (r->port & 15)) include_slot (&table->port[v], i);
      }
      for (unsigned key = 0; key < 6; ++key) {
        unsigned shift = key > 0 && key < 5 ? (4 - key) * 8 : 0;
        uint8_t value = key == 0 ? proto << 1 : key == 5 ? (unsigned)r->tail : r->prefix >> shift;
        uint8_t mask = key == 0 ? 0xfe : key == 5 ? (r->tail < 0 ? 0 : 255) : r->mask >> shift;
        for (unsigned h = 0; h < 2; ++h)
          for (unsigned v = 0; v < 16; ++v)
            if ((((value >> (4*h)) ^ v) & (mask >> (4*h)) & 15) == 0)
              include_slot (&table->nibble[key][h][v], i);
      }
    }
  }
  return 0;
}

static mask_t
prune (const index_t *t, const uint8_t keys[6], unsigned side, unsigned length,
       unsigned sport, unsigned dport)
{
  mask_t m;
  for (unsigned i = 0; i < 4; ++i)
    m.lane[i] = t->port[sport & 15].lane[i] | t->port[dport & 15].lane[i];
  const mask_t *rows[14] = { &t->direction[side], &t->length[length_bucket (length)] };
  for (unsigned i = 0; i < 6; ++i) {
    rows[2 + 2*i] = &t->nibble[i][0][keys[i] & 15];
    rows[3 + 2*i] = &t->nibble[i][1][keys[i] >> 4];
  }
#if defined(__AVX2__)
  __m256i bits = _mm256_loadu_si256 ((const __m256i *)&m);
  for (unsigned i = 0; i < 14; ++i)
    bits = _mm256_and_si256 (bits, _mm256_loadu_si256 ((const __m256i *)rows[i]));
  _mm256_storeu_si256 ((__m256i *)&m, bits);
#elif defined(__ARM_NEON)
  uint64x2_t lo = vld1q_u64 (m.lane), hi = vld1q_u64 (m.lane + 2);
  for (unsigned i = 0; i < 14; ++i) {
    lo = vandq_u64 (lo, vld1q_u64 (rows[i]->lane));
    hi = vandq_u64 (hi, vld1q_u64 (rows[i]->lane + 2));
  }
  vst1q_u64 (m.lane, lo);
  vst1q_u64 (m.lane + 2, hi);
#else
  for (unsigned i = 0; i < 14; ++i)
    for (unsigned j = 0; j < 4; ++j) m.lane[j] &= rows[i]->lane[j];
#endif
  return m;
}

static sk_verify_result_t
verify_slots (sk_verify_job_t base, mask_t candidates)
{
  /* A batch contains survivors for this borrow only. No waiting, sorting
   * or advancing flow state speculatively across packets. */
  sk_verify_job_t jobs[SLOTS];
  sk_verify_result_t results[SLOTS];
  unsigned n = 0;
  for (unsigned i = 0; i < 4; ++i) {
    uint64_t bits = candidates.lane[i];
    while (bits) {
#if defined(__GNUC__) || defined(__clang__)
      unsigned bit = __builtin_ctzll (bits);
#else
      unsigned bit = 0;
      for (uint64_t x = bits; !(x & 1); x >>= 1) ++bit;
#endif
      const rule_t *rule = &rules[64*i + bit];
      bits &= bits - 1;
      if (base.payload_len < rule->minimum) continue;
      jobs[n] = base;
      jobs[n++].candidate_id |= rule->id;
    }
  }
  if (n == 1) return svi_verify_one (jobs);
  if (n) svi_verify_batch (jobs, results, n);
  for (unsigned i = 0; i < n; ++i)
    if (results[i].status) return results[i];
  return (sk_verify_result_t){0};
}

sk_verify_result_t
product_svi_identify (const uint8_t *p, uint16_t n, uint16_t sport, uint16_t dport,
                      uint8_t proto, uint8_t side, uint16_t context)
{
  if (!p || !n || side > 1 || (proto != TCP && proto != UDP))
    return (sk_verify_result_t){0};
  uint16_t flags = (proto == UDP ? SVI_UDP : 0) | (context & SVI_FTP_CONTROL);
  sk_verify_job_t job = { p, n, flags, sport, dport };
  /* Hot misses always fall through. DNS IDs are unconstrained wire bytes:
   * never let a port hint hide a QUIC Initial on a DNS port. */
  unsigned id = 0;
  if (proto == TCP && p[0] == 22)
    id = sport == 990 || dport == 990 ? 1010 : 1003;
  else if (proto == TCP && n >= 14 &&
           (p[0]=='G' || p[0]=='P' || p[0]=='D' || p[0]=='H' ||
            p[0]=='C' || p[0]=='O' || p[0]=='T'))
    id = 1002;
  else if (proto == UDP && n >= 1200 && (p[0] & 0xe0) == 0xc0)
    id = 1004;
  else if (proto == TCP && p[0]=='S')
    id = 1005;
  if (id) {
    job.candidate_id = flags | id;
    sk_verify_result_t r = svi_verify_one (&job);
    if (id == 1010 && !r.status) {
      job.candidate_id = flags | 1003;
      r = svi_verify_one (&job);
    }
    if (id == 1002 && r.status && n >= 40 && (p[0]=='G' || p[0]=='H')) {
      job.candidate_id = flags | 2023;
      sk_verify_result_t ws = svi_verify_one (&job);
      if (ws.status) return ws;
    }
    if (r.status) return r;
  }
  if (n >= 12 && (sport == 53 || dport == 53 ||
                  (proto == UDP && (sport == 5353 || dport == 5353)))) {
    job.candidate_id = flags | (proto == UDP && (sport == 5353 || dport == 5353) ? 1006 : 1001);
    sk_verify_result_t r = svi_verify_one (&job);
    if (r.status) return r;
  }
  uint8_t keys[6] = { (uint8_t)((proto << 1) | side), p[0],
    n > 1 ? p[1] : 0, n > 2 ? p[2] : 0, n > 3 ? p[3] : 0, p[n-1] };
  job.candidate_id = flags;
  return verify_slots (job, prune (&tables[proto == UDP], keys, side, n, sport, dport));
}
