/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_svi.h"
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define SVI_DISPATCH_AVX2 1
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
#if defined(__GNUC__) || defined(__clang__)
  /* Both rule minima and admitted payload lengths are nonzero. */
  return __builtin_clz (1U) - __builtin_clz (length);
#else
  unsigned bucket = 0;
  while (length >>= 1) ++bucket;
  return bucket;
#endif
}

static inline uint64_t
prune_lane0 (const index_t *t, const uint8_t *p, unsigned n,
             unsigned sport, unsigned dport)
{
  /* Selecting t already enforces the transport. Every rule admits both
   * directions, so neither the direction row nor key 0 can remove a bit. */
  uint64_t bits = (t->port[sport & 15].lane[0] | t->port[dport & 15].lane[0])
                & t->length[length_bucket (n)].lane[0];
  bits &= t->nibble[1][0][p[0] & 15].lane[0] & t->nibble[1][1][p[0] >> 4].lane[0];
  if (!bits) return 0;
  /* Only SOCKS5 and FTP data can survive buckets 0 and 1. Both have
   * wildcard suffixes and tails; the caller checks their exact minima. */
  if (n < 4) return bits;
  bits &= t->nibble[2][0][p[1] & 15].lane[0] & t->nibble[2][1][p[1] >> 4].lane[0];
  bits &= t->nibble[3][0][p[2] & 15].lane[0] & t->nibble[3][1][p[2] >> 4].lane[0];
  if (!bits) return 0;
  bits &= t->nibble[4][0][p[3] & 15].lane[0] & t->nibble[4][1][p[3] >> 4].lane[0];
  bits &= t->nibble[5][0][p[n-1] & 15].lane[0] & t->nibble[5][1][p[n-1] >> 4].lane[0];
  return bits;
}

static mask_t
prune_baseline (const index_t *t, const uint8_t keys[6], unsigned side,
                unsigned bucket, unsigned sport, unsigned dport)
{
  mask_t m;
#if defined(__ARM_NEON)
  for (unsigned j = 0; j < 4; j += 2) {
    uint64x2_t lo = vorrq_u64 (vld1q_u64 (t->port[sport & 15].lane + j),
                              vld1q_u64 (t->port[dport & 15].lane + j));
    uint64x2_t hi = vandq_u64 (vld1q_u64 (t->direction[side].lane + j),
                              vld1q_u64 (t->length[bucket].lane + j));
    for (unsigned i = 0; i < 6; ++i) {
      lo = vandq_u64 (lo, vld1q_u64 (t->nibble[i][0][keys[i] & 15].lane + j));
      hi = vandq_u64 (hi, vld1q_u64 (t->nibble[i][1][keys[i] >> 4].lane + j));
    }
    vst1q_u64 (m.lane + j, vandq_u64 (lo, hi));
  }
#else
  for (unsigned j = 0; j < 4; ++j) {
    uint64_t bits = (t->port[sport & 15].lane[j] | t->port[dport & 15].lane[j])
                  & t->direction[side].lane[j] & t->length[bucket].lane[j];
    for (unsigned i = 0; i < 6; ++i)
      bits &= t->nibble[i][0][keys[i] & 15].lane[j]
            & t->nibble[i][1][keys[i] >> 4].lane[j];
    m.lane[j] = bits;
  }
#endif
  return m;
}

#ifdef SVI_DISPATCH_AVX2
/* Only table rows are aligned. Keep vector types inside this function so
 * the dispatcher and the rest of the plugin use the baseline calling ABI. */
__attribute__((target("avx2")))
static mask_t
prune_avx2 (const index_t *t, const uint8_t keys[6], unsigned side,
            unsigned bucket, unsigned sport, unsigned dport)
{
#define ROW(row) _mm256_load_si256 ((const __m256i *) &(row))
  __m256i lo = _mm256_or_si256 (ROW (t->port[sport & 15]), ROW (t->port[dport & 15]));
  __m256i hi = _mm256_and_si256 (ROW (t->direction[side]), ROW (t->length[bucket]));
  for (unsigned i = 0; i < 6; ++i) {
    lo = _mm256_and_si256 (lo, ROW (t->nibble[i][0][keys[i] & 15]));
    hi = _mm256_and_si256 (hi, ROW (t->nibble[i][1][keys[i] >> 4]));
  }
#undef ROW
  mask_t m;
  _mm256_storeu_si256 ((__m256i *) &m, _mm256_and_si256 (lo, hi));
  return m;
}

static mask_t (*prune) (const index_t *, const uint8_t *, unsigned, unsigned,
                        unsigned, unsigned) = prune_baseline;
#else
#define prune prune_baseline
#endif

/* Compile necessary command initials into the existing first-byte rows.
 * The nibble cross product is deliberately a superset; only the verifier
 * decides whether a line is a command, reply or pending exchange. */
static const char *
command_initials (unsigned id)
{
  switch (id) {
  case 1007: return "12345EeHh";          /* SMTP replies, EHLO, HELO */
  case 1008: return "2AaEeFfPpRrSsUu";   /* FTP banner or command */
  case 2014: return "adgrsv";             /* memcached */
  case 2016: return ":JjNnPp";            /* IRC prefix or command */
  case 2018: return "+-AaCcSsUu";         /* POP3 */
  default: return NULL;
  }
}

int
product_svi_init (void)
{
  if (svi_abi_version () != SVI_ABI_VERSION || svi_protocol_count () != SVI_PROTOCOL_COUNT)
    return -1;
#ifdef SVI_DISPATCH_AVX2
  /* Serialized startup before workers; no feature probing per packet. */
  prune = __builtin_cpu_supports ("avx2") ? prune_avx2 : prune_baseline;
#endif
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
        const char *initials = key == 1 ? command_initials (r->id) : NULL;
        if (initials) {
          for (; *initials; ++initials) {
            unsigned c = (unsigned char) *initials;
            if ((c ^ value) & mask) continue;
            include_slot (&table->nibble[key][0][c & 15], i);
            include_slot (&table->nibble[key][1][c >> 4], i);
          }
          continue;
        }
        for (unsigned h = 0; h < 2; ++h)
          for (unsigned v = 0; v < 16; ++v)
            if ((((value >> (4*h)) ^ v) & (mask >> (4*h)) & 15) == 0)
              include_slot (&table->nibble[key][h][v], i);
      }
    }
  }
  return 0;
}

static unsigned
first_slot (uint64_t bits)
{
#if defined(__GNUC__) || defined(__clang__)
  return __builtin_ctzll (bits);
#else
  unsigned bit = 0;
  for (; !(bits & 1); bits >>= 1) ++bit;
  return bit;
#endif
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#endif
static sk_verify_result_t
verify_slots (sk_verify_job_t base, mask_t candidates)
{
  /* A batch contains survivors for this borrow only. No waiting, sorting
   * or advancing flow state speculatively across packets. */
  sk_verify_job_t jobs[4];
  sk_verify_result_t results[4];
  unsigned n = 0;
  sk_verify_result_t pending = {0};
  for (unsigned i = 0; i < (SLOTS + 63) / 64; ++i) {
    uint64_t bits = candidates.lane[i];
    while (bits) {
      const rule_t *rule = &rules[64*i + first_slot (bits)];
      bits &= bits - 1;
      if (base.payload_len < rule->minimum) continue;
      jobs[n] = base;
      jobs[n++].candidate_id |= rule->id;
      if (n == 4) {
        svi_verify_batch (jobs, results, n);
        for (unsigned j = 0; j < n; ++j) {
          if (results[j].status == 1) return results[j];
          if (results[j].status == 2 && !pending.status) pending = results[j];
        }
        n = 0;
      }
    }
  }
  if (n == 1) {
    sk_verify_result_t r = svi_verify_one (jobs);
    if (r.status == 1) return r;
    if (r.status == 2 && !pending.status) pending = r;
    return pending;
  }
  if (n) svi_verify_batch (jobs, results, n);
  for (unsigned i = 0; i < n; ++i) {
    if (results[i].status == 1) return results[i];
    if (results[i].status == 2 && !pending.status) pending = results[i];
  }
  return pending;
}

sk_verify_result_t
product_svi_identify (const uint8_t *p, uint16_t n, uint16_t sport, uint16_t dport,
                      uint8_t proto, uint8_t side, uint16_t context)
{
  if (!n || !p) return (sk_verify_result_t){0};
  if (side > 1 || (proto != TCP && proto != UDP))
    return (sk_verify_result_t){0};
  uint16_t flags = (proto == UDP ? SVI_UDP : 0) | (context & SVI_FTP_CONTROL);
  sk_verify_job_t job = { p, n, flags, sport, dport };
  /* Hot misses always fall through. DNS IDs are unconstrained wire bytes:
   * never let a port hint hide a QUIC Initial on a DNS port. */
  unsigned id = 0;
  if (proto == TCP) {
    switch (p[0]) {
    case 22:
      if (n >= 9 && p[1] == 3 && p[2] <= 3) id = sport == 990 || dport == 990 ? 1010 : 1003;
      break;
    case 'S':
      if (n >= 11 && p[1] == 'S' && p[2] == 'H' && p[3] == '-') id = 1005;
      break;
    case 'P':
      if (n >= 14 && (p[1] == 'O' || p[1] == 'U' || p[1] == 'A')) id = 1002;
      break;
    case 'G': case 'D': case 'H': case 'C': case 'O': case 'T':
      if (n >= 14) id = 1002;
      break;
    }
  } else if (n >= 1200 && (p[0] & 0xe0) == 0xc0)
    id = 1004;
  if (id) {
    job.candidate_id = flags | id;
    sk_verify_result_t r = svi_verify_one (&job);
    if (id == 1010 && !r.status) {
      job.candidate_id = flags | 1003;
      r = svi_verify_one (&job);
    }
    /* A verified HTTP line can upgrade only on GET or a 101 response. */
    if (id == 1002 && r.status && n >= 40 &&
        (p[0] == 'G' || (p[0] == 'H' && p[1] == 'T' &&
                         p[9] == '1' && p[10] == '0' && p[11] == '1'))) {
      job.candidate_id = flags | 2023;
      sk_verify_result_t ws = svi_verify_one (&job);
      if (ws.status) return ws;
    }
    if (r.status) return r;
  }
  int mdns = proto == UDP && (sport == 5353 || dport == 5353);
  if (n >= 12 && (sport == 53 || dport == 53 || mdns)) {
    job.candidate_id = flags | (mdns ? 1006 : 1001);
    sk_verify_result_t r = svi_verify_one (&job);
    if (r.status) return r;
  }
  job.candidate_id = flags;
  /* The current catalog fits one lane (SLOTS <= 64). Inline single-lane
   * pruning avoids indirect-call and AVX-256 transition overhead while
   * keeping the 4-lane AVX2/NEON path ready when SLOTS > 64. */
  if (SLOTS <= 64) {
    uint64_t bits = prune_lane0 (&tables[proto == UDP], p, n, sport, dport);
    if (!bits) return (sk_verify_result_t){0};
    if (!(bits & (bits - 1))) {
      const rule_t *rule = &rules[first_slot (bits)];
      if (n < rule->minimum) return (sk_verify_result_t){0};
      job.candidate_id = flags | rule->id;
      return svi_verify_one (&job);
    }
    mask_t candidates = { .lane = { bits, 0, 0, 0 } };
    return verify_slots (job, candidates);
  }
  uint8_t keys[6] = { (uint8_t)((proto << 1) | side), p[0],
    n > 1 ? p[1] : 0, n > 2 ? p[2] : 0, n > 3 ? p[3] : 0, p[n-1] };
  return verify_slots (job, prune (&tables[proto == UDP], keys, side,
                                   length_bucket (n), sport, dport));
}
