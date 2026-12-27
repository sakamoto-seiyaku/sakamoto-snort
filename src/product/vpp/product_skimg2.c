/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#include "product_skimg2.h"
#include "product_isa_crc32c.h"
#if defined(__aarch64__)
#include <arm_neon.h>
#elif defined(__x86_64__)
#include <emmintrin.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#if defined(__linux__)
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
#endif

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Direct SKIMG002 mappings require a little-endian host"
#endif

#define SKIMG2_WINDOW_BYTES (256U * 1024U)
#define SKIMG2_MAX_NAME 253U
#define SKIMG2_DOM_ALPHA 40U
#define SKIMG2_DOM_BUCKETS (SKIMG2_DOM_ALPHA * SKIMG2_DOM_ALPHA)
#define SKIMG2_MAX_FAST_RULES 8192U
#define SKIMG2_DOM_BLOOM_MAX_BYTES (256U * 1024U)
#define SKIMG2_IP4_BLOOM_MAX_BYTES (64U * 1024U)
#define SKIMG2_IP6_BLOOM_MAX_BYTES (32U * 1024U)

enum {
    SKIMG2_RFAST_SRC_PORT    = 1U << 0,
    SKIMG2_RFAST_DST_PORT    = 1U << 1,
    SKIMG2_RFAST_NET_CTX     = 1U << 2,
    SKIMG2_RFAST_USES_DOMAIN = 1U << 3,
    SKIMG2_RFAST_SIMPLE_EXACT = 1U << 4,
    SKIMG2_RFAST_POS_POST    = 1U << 5,
    SKIMG2_RFAST_SHADOW      = 1U << 6
};

typedef struct {
    uint8_t req_family;
    uint8_t req_proto;
    uint8_t req_dir;
    uint8_t flags;
    uint16_t src_port_lo;
    uint16_t src_port_hi;
    uint16_t dst_port_lo;
    uint16_t dst_port_hi;
    uint32_t req_net_ctx;
} skimg2_rule_fast_t;

_Static_assert(sizeof(skimg2_rule_fast_t) == 16, "skimg2 rule_fast size");

typedef struct {
    uint64_t *words;     /* 64-byte aligned cache-line blocks (8 u64s/block) */
    uint32_t block_mask; /* num_blocks - 1 */
    uint32_t bytes;
} skimg2_bloom_t;

typedef struct {
    const uint8_t *base;
    uint32_t count;
    size_t length;
} skimg2_table_t;

typedef struct {
    uint32_t count;
    uint32_t starts[129];
} skimg2_prefix_index_t;

typedef struct {
    skimg2_rule_fast_t *rule_fast;
    uint32_t rule_fast_count;
    skimg2_bloom_t dom_bloom;
    skimg2_bloom_t ip4_bloom;
    skimg2_bloom_t ip6_bloom;
    uint32_t dom_starts[SKIMG2_DOM_BUCKETS + 1];
    uint8_t has_domain_service_id;
    uint8_t has_ip4_geo_tag;
    uint8_t has_ip6_geo_tag;
    uint8_t default_has_scope;
    uint8_t any_subject_has_scope;
    uint8_t any_uid_bind_has_scope;
    uint8_t any_other_subject_has_scope;
    uint8_t has_forward_subjects;
    uint8_t has_domain_or_sni_rules;
    uint8_t has_l4_evasion_rules;
    uint8_t *bind_has_scope;
} skimg2_aux_index_t;

struct product_skimg2_handle {
    const skimg2_header_t *header;
    size_t size;
    uint64_t slot_id;
    uint64_t epoch;
    uint64_t refs;
    skimg2_table_t secs[SKIMG2_MAX_SEC + 1];
    skimg2_prefix_index_t v4, v6;
    skimg2_aux_index_t aux;
    sk_resource_scope_t *scopes;
    sk_resource_local_t *locals;
    uint16_t *scope_lease_slot; /* UINT16_MAX for CAS scopes; compact [0..lease_scope_count) for LEASE */
    uint32_t scope_count;
    uint32_t lease_scope_count;
    uint32_t scope_worker_count;
    uint8_t allow_scope_lease;
    /* Single atomic admission gate: bit 31 = CLOSED (retired), bits 0..30 = in-flight callers.
     * Both enter CAS and retire fetch_or serialize in this single atomic object's modification
     * order under C11 §7.17.3, eliminating any cross-object acquire/SC reordering hazard. */
    _Atomic uint32_t scope_state;
};

#define SKIMG2_SCOPE_STATE_CLOSED (1U << 31)

#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
static _Atomic(product_skimg2_inflight_hook_t) skimg2_test_inflight_hook = NULL;
static _Atomic(void *) skimg2_test_inflight_ctx = NULL;
static _Atomic(product_skimg2_inflight_hook_t) skimg2_test_retire_hook = NULL;
static _Atomic(void *) skimg2_test_retire_ctx = NULL;
static _Atomic int skimg2_test_fail_lease_alloc = 0;

void product_skimg2_set_test_inflight_hook(product_skimg2_inflight_hook_t hook, void *ctx) {
    atomic_store_explicit(&skimg2_test_inflight_ctx, ctx, memory_order_release);
    atomic_store_explicit(&skimg2_test_inflight_hook, hook, memory_order_release);
}

void product_skimg2_set_test_retire_hook(product_skimg2_inflight_hook_t hook, void *ctx) {
    atomic_store_explicit(&skimg2_test_retire_ctx, ctx, memory_order_release);
    atomic_store_explicit(&skimg2_test_retire_hook, hook, memory_order_release);
}

void product_skimg2_set_test_fail_lease_alloc(int fail) {
    atomic_store_explicit(&skimg2_test_fail_lease_alloc, fail ? 1 : 0, memory_order_release);
}
#endif

static inline int skimg2_scope_enter(product_skimg2_handle_t *hm) {
    uint32_t s = atomic_load_explicit(&hm->scope_state, memory_order_acquire);
    for (;;) {
        if ((s & SKIMG2_SCOPE_STATE_CLOSED) != 0U)
            return 0;
        if (s >= (SKIMG2_SCOPE_STATE_CLOSED - 1U))
            return 0;
        if (atomic_compare_exchange_weak_explicit(
                &hm->scope_state, &s, s + 1U,
                memory_order_acq_rel, memory_order_acquire))
            return 1;
    }
}

static inline void skimg2_scope_leave(product_skimg2_handle_t *hm) {
    atomic_fetch_sub_explicit(&hm->scope_state, 1U, memory_order_release);
}

static inline void skimg2_scope_retire_and_drain(product_skimg2_handle_t *hm) {
    atomic_fetch_or_explicit(&hm->scope_state, SKIMG2_SCOPE_STATE_CLOSED, memory_order_acq_rel);
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
    int notified = 0;
#endif
    while ((atomic_load_explicit(&hm->scope_state, memory_order_acquire) &
            ~SKIMG2_SCOPE_STATE_CLOSED) != 0U) {
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
        if (!notified) {
            notified = 1;
            product_skimg2_inflight_hook_t rhk =
                atomic_load_explicit(&skimg2_test_retire_hook, memory_order_acquire);
            if (rhk) rhk(hm, atomic_load_explicit(&skimg2_test_retire_ctx, memory_order_acquire));
        }
#endif
        sched_yield();
    }
}

static _Atomic uint64_t skimg2_next_slot_id = 1;

static inline uint32_t load_be32(const uint8_t p[4]) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline uint32_t mask_be32(uint32_t v, unsigned prefix) {
    if (prefix == 0) return 0;
    if (prefix >= 32) return v;
    return v & (~0U << (32U - prefix));
}

static inline uint64_t mix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint64_t hash_bytes64(const uint8_t *p, size_t n) {
    uint64_t h = 0xcbf29ce484222325ULL ^ ((uint64_t)n * 0x9e3779b97f4a7c15ULL);
    size_t i = 0;
    while (i + 8 <= n) {
        uint64_t w;
        memcpy(&w, p + i, 8);
        h = mix64(h ^ w);
        i += 8;
    }
    uint64_t tail = 0;
    for (size_t k = 0; i + k < n; ++k)
        tail |= (uint64_t)p[i + k] << (k * 8U);
    return mix64(h ^ tail);
}

static inline uint64_t hash_ip4_prefix(uint32_t net_be32, uint8_t prefix) {
    return mix64(((uint64_t)prefix << 32) | (uint64_t)net_be32);
}

static inline uint64_t hash_ip6_prefix(const uint8_t net[16], uint8_t prefix) {
    uint64_t a, b;
    memcpy(&a, net, 8);
    memcpy(&b, net + 8, 8);
    return mix64(mix64(a ^ ((uint64_t)prefix * 0x9e3779b97f4a7c15ULL)) ^ b);
}

static int bloom_alloc(skimg2_bloom_t *b, uint32_t count, uint32_t max_bytes) {
    memset(b, 0, sizeof(*b));
    if (count == 0) return 1;
    uint32_t bytes = 64U;
    while (bytes < max_bytes && bytes < count)
        bytes <<= 1;
    if (bytes > max_bytes) bytes = max_bytes;
    void *ptr = NULL;
    if (posix_memalign(&ptr, 64, bytes) != 0 || !ptr)
        return 0;
    memset(ptr, 0, bytes);
    b->words = (uint64_t *)ptr;
    b->block_mask = (bytes / 64U) - 1U;
    b->bytes = bytes;
    return 1;
}

static void bloom_free(skimg2_bloom_t *b) {
    free(b->words);
    memset(b, 0, sizeof(*b));
}

static inline void bloom_add(skimg2_bloom_t *b, uint64_t hv) {
    if (!b->words) return;
    uint32_t h1 = (uint32_t)hv;
    uint32_t h2 = (uint32_t)(hv >> 32);
    uint64_t *blk = b->words + ((size_t)(h2 & b->block_mask) << 3);
    uint32_t p0 = h1 & 511U;
    uint32_t p1 = (h1 >> 9) & 511U;
    uint32_t p2 = (h1 >> 18) & 511U;
    uint32_t p3 = (((h1 >> 27) & 31U) | (((h2 >> 12) & 15U) << 5)) & 511U;
    blk[p0 >> 6] |= 1ULL << (p0 & 63U);
    blk[p1 >> 6] |= 1ULL << (p1 & 63U);
    blk[p2 >> 6] |= 1ULL << (p2 & 63U);
    blk[p3 >> 6] |= 1ULL << (p3 & 63U);
}

static inline int bloom_maybe_has(const skimg2_bloom_t *b, uint64_t hv) {
    if (!b->words) return 1;
    uint32_t h1 = (uint32_t)hv;
    uint32_t h2 = (uint32_t)(hv >> 32);
    const uint64_t *blk = b->words + ((size_t)(h2 & b->block_mask) << 3);
    uint32_t p0 = h1 & 511U;
    uint32_t p1 = (h1 >> 9) & 511U;
    uint32_t p2 = (h1 >> 18) & 511U;
    uint32_t p3 = (((h1 >> 27) & 31U) | (((h2 >> 12) & 15U) << 5)) & 511U;
    return ((blk[p0 >> 6] >> (p0 & 63U)) &
            (blk[p1 >> 6] >> (p1 & 63U)) &
            (blk[p2 >> 6] >> (p2 & 63U)) &
            (blk[p3 >> 6] >> (p3 & 63U)) & 1ULL) != 0;
}

static inline uint32_t dom_char_rank(uint8_t c) {
    if (c == '-') return 1U;
    if (c == '.') return 2U;
    if (c >= '0' && c <= '9') return 3U + (uint32_t)(c - '0');
    if (c == '_') return 13U;
    if (c >= 'a' && c <= 'z') return 14U + (uint32_t)(c - 'a');
    return 0U;
}

static inline uint32_t dom_bucket_id(const uint8_t *k, size_t len) {
    uint32_t r0 = len ? dom_char_rank(k[0]) : 0U;
    uint32_t r1 = len > 1 ? dom_char_rank(k[1]) : 0U;
    return r0 * SKIMG2_DOM_ALPHA + r1;
}

static void aux_index_free(skimg2_aux_index_t *aux) {
    free(aux->rule_fast);
    free(aux->bind_has_scope);
    bloom_free(&aux->dom_bloom);
    bloom_free(&aux->ip4_bloom);
    bloom_free(&aux->ip6_bloom);
    memset(aux, 0, sizeof(*aux));
}

static const uint32_t skimg2_strides[SKIMG2_MAX_SEC + 1] = {
    0,
    sizeof(skimg2_bind_t),
    sizeof(uint32_t),
    sizeof(skimg2_rule_t),
    sizeof(skimg2_action_t),
    1,
    sizeof(skimg2_domain_t),
    1,
    sizeof(skimg2_ip4_t),
    sizeof(skimg2_ip6_t),
    sizeof(skimg2_set_vec_t),
    sizeof(uint32_t),
    sizeof(skimg_scope_entry_t),
    1
};

static inline uint64_t load_be64(const uint8_t p[8]) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48)
         | ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32)
         | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
         | ((uint64_t)p[6] << 8)  | (uint64_t)p[7];
}

static inline int skimg2_cidr4_match(const uint8_t addr[4],
                                     const uint8_t net[4], uint8_t pfx) {
    return mask_be32(load_be32(addr), pfx) == load_be32(net);
}

static inline void skimg2_cidr6_masks(uint8_t pfx, uint64_t *hi_be, uint64_t *lo_be) {
    if (pfx == 0U) {
        *hi_be = 0ULL;
        *lo_be = 0ULL;
    } else if (pfx < 64U) {
        *hi_be = ~0ULL << (64U - pfx);
        *lo_be = 0ULL;
    } else if (pfx == 64U) {
        *hi_be = ~0ULL;
        *lo_be = 0ULL;
    } else if (pfx < 128U) {
        *hi_be = ~0ULL;
        *lo_be = ~0ULL << (128U - pfx);
    } else {
        *hi_be = ~0ULL;
        *lo_be = ~0ULL;
    }
}

static inline int skimg2_cidr6_match(const uint8_t addr[16],
                                     const uint8_t net[16], uint8_t pfx) {
    uint64_t m_hi_be, m_lo_be;
    skimg2_cidr6_masks(pfx, &m_hi_be, &m_lo_be);
#if defined(__aarch64__)
    uint64_t m_words[2] = { __builtin_bswap64(m_hi_be), __builtin_bswap64(m_lo_be) };
    uint8x16_t a = vld1q_u8(addr);
    uint8x16_t n = vld1q_u8(net);
    uint8x16_t m = vreinterpretq_u8_u64(vld1q_u64(m_words));
    uint8x16_t eq = vceqq_u8(vandq_u8(a, m), n);
    return vminvq_u8(eq) == 0xffU;
#elif defined(__x86_64__)
    uint64_t m_words[2] = { __builtin_bswap64(m_hi_be), __builtin_bswap64(m_lo_be) };
    __m128i a = _mm_loadu_si128((const __m128i *)addr);
    __m128i n = _mm_loadu_si128((const __m128i *)net);
    __m128i m = _mm_loadu_si128((const __m128i *)m_words);
    return _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_and_si128(a, m), n)) == 0xffff;
#else
    return ((load_be64(addr) & m_hi_be) == load_be64(net))
        && ((load_be64(addr + 8) & m_lo_be) == load_be64(net + 8));
#endif
}

static int pread_all(int fd, void *buf, size_t len, uint64_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, p + done, len - done, (off_t)(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (n == 0) return 0;
        done += (size_t)n;
    }
    return 1;
}

/* Sequential buffered reader over one section using a caller-owned 256 KiB buffer. */
typedef struct {
    int fd;
    uint8_t *buf;
    size_t cap;
    uint64_t file_off;
    uint64_t end_off;
    size_t pos;
    size_t filled;
} seq_win_t;

static void seq_win_init(seq_win_t *w, int fd, uint8_t *buf, size_t cap,
                         uint64_t start, uint64_t len) {
    w->fd = fd;
    w->buf = buf;
    w->cap = cap;
    w->file_off = start;
    w->end_off = start + len;
    w->pos = 0;
    w->filled = 0;
}

static int seq_win_read(seq_win_t *w, void *dst, size_t len) {
    uint8_t *out = (uint8_t *)dst;
    size_t rem = len;
    while (rem > 0) {
        size_t avail = w->filled - w->pos;
        if (avail == 0) {
            uint64_t left = w->end_off - w->file_off;
            if (left == 0) return 0;
            size_t chunk = left < w->cap ? (size_t)left : w->cap;
            if (!pread_all(w->fd, w->buf, chunk, w->file_off)) return 0;
            w->file_off += chunk;
            w->pos = 0;
            w->filled = chunk;
            avail = chunk;
        }
        size_t take = rem < avail ? rem : avail;
        memcpy(out, w->buf + w->pos, take);
        w->pos += take;
        out += take;
        rem -= take;
    }
    return 1;
}

static int valid_domain_v2(const uint8_t *key, size_t len) {
    if (!len || len > SKIMG2_MAX_NAME) return 0;
    size_t label = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned c = key[i];
        if (c == '.') {
            if (!label || key[i - 1] == '-') return 0;
            label = 0;
        } else {
            int ok = ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
                     c == '_' || (c == '-' && label > 0);
            if (!ok) return 0;
            if (++label > 63) return 0;
        }
    }
    return label > 0 && key[len - 1] != '-';
}

static int key_cmp(const uint8_t *a, size_t na, const uint8_t *b, size_t nb) {
    size_t m = na < nb ? na : nb;
    int diff = m ? memcmp(a, b, m) : 0;
    return diff ? diff : (na > nb) - (na < nb);
}

static void mask_ip(uint8_t *ip, unsigned width, unsigned prefix) {
    if (prefix >= width * 8) return;
    unsigned pos = prefix / 8;
    ip[pos] &= (uint8_t)(0xffu << (8 - prefix % 8));
    memset(ip + pos + 1, 0, width - pos - 1);
}

static int ip_masked_ok(const uint8_t *ip, unsigned width, unsigned prefix) {
    if (prefix > width * 8) return 0;
    uint8_t tmp[16];
    memcpy(tmp, ip, width);
    mask_ip(tmp, width, prefix);
    return memcmp(tmp, ip, width) == 0;
}

static product_skimg_error_t validate_pred_walk(const uint8_t *b, size_t len,
                                                size_t *pos, unsigned depth) {
    if (depth > SKIMG2_MAX_PRED_DEPTH || *pos >= len) return PRODUCT_SKIMG_STRIDE;
    uint8_t op = b[(*pos)++];
    switch (op) {
    case SKIMG2_OP_TRUE:
    case SKIMG2_OP_SNI_ABSENT:
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_AND:
    case SKIMG2_OP_OR: {
        if (*pos >= len) return PRODUCT_SKIMG_TRUNCATED;
        uint8_t n = b[(*pos)++];
        if (n == 0 || n > 16) return PRODUCT_SKIMG_STRIDE;
        for (uint8_t i = 0; i < n; ++i) {
            product_skimg_error_t e = validate_pred_walk(b, len, pos, depth + 1);
            if (e) return e;
        }
        return PRODUCT_SKIMG_OK;
    }
    case SKIMG2_OP_NOT:
        return validate_pred_walk(b, len, pos, depth + 1);
    case SKIMG2_OP_FAMILY:
        if (*pos >= len || (b[*pos] != 4 && b[*pos] != 6)) return PRODUCT_SKIMG_STRIDE;
        (*pos)++;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_PROTOCOL:
        if (*pos >= len) return PRODUCT_SKIMG_TRUNCATED;
        (*pos)++;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_DIRECTION:
        if (*pos >= len || b[*pos] < 1 || b[*pos] > 3) return PRODUCT_SKIMG_STRIDE;
        (*pos)++;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_NETWORK_CTX:
    case SKIMG2_OP_IFINDEX:
    case SKIMG2_OP_DOMAIN_SET:
    case SKIMG2_OP_SRC_IP_SET:
    case SKIMG2_OP_DST_IP_SET:
        if (*pos + 4 > len) return PRODUCT_SKIMG_TRUNCATED;
        *pos += 4;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_SRC_CIDR4:
    case SKIMG2_OP_DST_CIDR4:
        if (*pos + 5 > len) return PRODUCT_SKIMG_TRUNCATED;
        if (!ip_masked_ok(b + *pos, 4, b[*pos + 4])) return PRODUCT_SKIMG_PREFIX;
        *pos += 5;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_SRC_CIDR6:
    case SKIMG2_OP_DST_CIDR6:
        if (*pos + 17 > len) return PRODUCT_SKIMG_TRUNCATED;
        if (!ip_masked_ok(b + *pos, 16, b[*pos + 16])) return PRODUCT_SKIMG_PREFIX;
        *pos += 17;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_SRC_PORT_RANGE:
    case SKIMG2_OP_DST_PORT_RANGE: {
        if (*pos + 4 > len) return PRODUCT_SKIMG_TRUNCATED;
        uint16_t lo, hi;
        memcpy(&lo, b + *pos, 2);
        memcpy(&hi, b + *pos + 2, 2);
        if (lo > hi) return PRODUCT_SKIMG_ORDER;
        *pos += 4;
        return PRODUCT_SKIMG_OK;
    }
    case SKIMG2_OP_CT_STATE:
        if (*pos >= len || b[*pos] < 1 || b[*pos] > 3) return PRODUCT_SKIMG_STRIDE;
        (*pos)++;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_FLOW_DIRECTION:
        if (*pos >= len || b[*pos] < 1 || b[*pos] > 2) return PRODUCT_SKIMG_STRIDE;
        (*pos)++;
        return PRODUCT_SKIMG_OK;
    case SKIMG2_OP_APP_PROTOCOL:
        if (*pos + 2 > len) return PRODUCT_SKIMG_TRUNCATED;
        *pos += 2;
        return PRODUCT_SKIMG_OK;
    default:
        return PRODUCT_SKIMG_KIND;
    }
}

static product_skimg_error_t validate_pred_bytes(const uint8_t *b, size_t len) {
    if (len == 0) return PRODUCT_SKIMG_OK;
    if (len > SKIMG2_MAX_PRED_BYTES) return PRODUCT_SKIMG_OVERSIZED;
    size_t pos = 0;
    product_skimg_error_t e = validate_pred_walk(b, len, &pos, 0);
    if (e) return e;
    return pos == len ? PRODUCT_SKIMG_OK : PRODUCT_SKIMG_BOUNDS;
}

/* Extract Kleene-sound top-level AND necessary conditions for O(1) rule
 * rejection and zero-bytecode simple L4 evaluation. Only flattens top-level
 * AND chains (never crosses OR/NOT); sets SKIMG2_RFAST_SIMPLE_EXACT iff the
 * entire AST is completely captured without conflicting constraints. */
static void extract_rule_fast_walk(const uint8_t *b, size_t *pos, int in_top_and,
                                   skimg2_rule_fast_t *rf, int *simple_exact) {
    uint8_t op = b[(*pos)++];
    switch (op) {
    case SKIMG2_OP_TRUE:
        return;
    case SKIMG2_OP_AND: {
        uint8_t n = b[(*pos)++];
        for (uint8_t i = 0; i < n; ++i)
            extract_rule_fast_walk(b, pos, in_top_and, rf, simple_exact);
        return;
    }
    case SKIMG2_OP_OR: {
        *simple_exact = 0;
        uint8_t n = b[(*pos)++];
        for (uint8_t i = 0; i < n; ++i)
            extract_rule_fast_walk(b, pos, 0, rf, simple_exact);
        return;
    }
    case SKIMG2_OP_NOT:
        *simple_exact = 0;
        extract_rule_fast_walk(b, pos, 0, rf, simple_exact);
        return;
    case SKIMG2_OP_FAMILY: {
        uint8_t f = b[(*pos)++];
        if (in_top_and) {
            if (rf->req_family == 0) rf->req_family = f;
            else if (rf->req_family != f) *simple_exact = 0;
        }
        return;
    }
    case SKIMG2_OP_PROTOCOL: {
        uint8_t p = b[(*pos)++];
        if (in_top_and && p != 0) {
            if (rf->req_proto == 0) rf->req_proto = p;
            else if (rf->req_proto != p) *simple_exact = 0;
        } else {
            *simple_exact = 0;
        }
        return;
    }
    case SKIMG2_OP_DIRECTION: {
        uint8_t d = b[(*pos)++];
        if (in_top_and) {
            if (rf->req_dir == 0) rf->req_dir = d;
            else if (rf->req_dir != d) *simple_exact = 0;
        }
        return;
    }
    case SKIMG2_OP_NETWORK_CTX: {
        uint32_t v; memcpy(&v, b + *pos, 4); *pos += 4;
        if (in_top_and) {
            if (!(rf->flags & SKIMG2_RFAST_NET_CTX)) {
                rf->req_net_ctx = v;
                rf->flags |= SKIMG2_RFAST_NET_CTX;
            } else if (rf->req_net_ctx != v) {
                *simple_exact = 0;
            }
        }
        return;
    }
    case SKIMG2_OP_SRC_PORT_RANGE: {
        uint16_t lo, hi;
        memcpy(&lo, b + *pos, 2); memcpy(&hi, b + *pos + 2, 2);
        *pos += 4;
        if (in_top_and) {
            if (!(rf->flags & SKIMG2_RFAST_SRC_PORT)) {
                rf->src_port_lo = lo;
                rf->src_port_hi = hi;
                rf->flags |= SKIMG2_RFAST_SRC_PORT;
            } else {
                if (lo > rf->src_port_lo) rf->src_port_lo = lo;
                if (hi < rf->src_port_hi) rf->src_port_hi = hi;
                if (rf->src_port_lo > rf->src_port_hi) *simple_exact = 0;
            }
        }
        return;
    }
    case SKIMG2_OP_DST_PORT_RANGE: {
        uint16_t lo, hi;
        memcpy(&lo, b + *pos, 2); memcpy(&hi, b + *pos + 2, 2);
        *pos += 4;
        if (in_top_and) {
            if (!(rf->flags & SKIMG2_RFAST_DST_PORT)) {
                rf->dst_port_lo = lo;
                rf->dst_port_hi = hi;
                rf->flags |= SKIMG2_RFAST_DST_PORT;
            } else {
                if (lo > rf->dst_port_lo) rf->dst_port_lo = lo;
                if (hi < rf->dst_port_hi) rf->dst_port_hi = hi;
                if (rf->dst_port_lo > rf->dst_port_hi) *simple_exact = 0;
            }
        }
        return;
    }
    case SKIMG2_OP_DOMAIN_SET:
        *simple_exact = 0;
        rf->flags |= SKIMG2_RFAST_USES_DOMAIN;
        *pos += 4;
        return;
    case SKIMG2_OP_IFINDEX:
    case SKIMG2_OP_SRC_IP_SET:
    case SKIMG2_OP_DST_IP_SET:
        *simple_exact = 0;
        *pos += 4;
        return;
    case SKIMG2_OP_SRC_CIDR4:
    case SKIMG2_OP_DST_CIDR4:
        *simple_exact = 0;
        *pos += 5;
        return;
    case SKIMG2_OP_SRC_CIDR6:
    case SKIMG2_OP_DST_CIDR6:
        *simple_exact = 0;
        *pos += 17;
        return;
    case SKIMG2_OP_CT_STATE:
    case SKIMG2_OP_FLOW_DIRECTION:
        *simple_exact = 0;
        *pos += 1;
        return;
    case SKIMG2_OP_APP_PROTOCOL:
        *simple_exact = 0;
        *pos += 2;
        return;
    case SKIMG2_OP_SNI_ABSENT:
        *simple_exact = 0;
        return;
    default:
        *simple_exact = 0;
        return;
    }
}

static void scan_pred_safety_walk(const uint8_t *b, size_t *pos,
                                  uint8_t *has_domain_or_sni,
                                  uint8_t *has_l4_evasion) {
    uint8_t op = b[(*pos)++];
    switch (op) {
    case SKIMG2_OP_TRUE:
        return;
    case SKIMG2_OP_AND:
    case SKIMG2_OP_OR: {
        uint8_t n = b[(*pos)++];
        for (uint8_t i = 0; i < n; ++i)
            scan_pred_safety_walk(b, pos, has_domain_or_sni, has_l4_evasion);
        return;
    }
    case SKIMG2_OP_NOT:
        scan_pred_safety_walk(b, pos, has_domain_or_sni, has_l4_evasion);
        return;
    case SKIMG2_OP_FAMILY:
    case SKIMG2_OP_DIRECTION:
        *pos += 1;
        return;
    case SKIMG2_OP_PROTOCOL:
    case SKIMG2_OP_CT_STATE:
    case SKIMG2_OP_FLOW_DIRECTION:
        *has_l4_evasion = 1;
        *pos += 1;
        return;
    case SKIMG2_OP_APP_PROTOCOL:
        *has_l4_evasion = 1;
        *pos += 2;
        return;
    case SKIMG2_OP_SNI_ABSENT:
        *has_domain_or_sni = 1;
        *has_l4_evasion = 1;
        return;
    case SKIMG2_OP_DOMAIN_SET:
        *has_domain_or_sni = 1;
        *has_l4_evasion = 1;
        *pos += 4;
        return;
    case SKIMG2_OP_SRC_PORT_RANGE:
    case SKIMG2_OP_DST_PORT_RANGE:
        *has_l4_evasion = 1;
        *pos += 4;
        return;
    case SKIMG2_OP_NETWORK_CTX:
    case SKIMG2_OP_IFINDEX:
    case SKIMG2_OP_SRC_IP_SET:
    case SKIMG2_OP_DST_IP_SET:
        *has_l4_evasion = 1;
        *pos += 4;
        return;
    case SKIMG2_OP_SRC_CIDR4:
    case SKIMG2_OP_DST_CIDR4:
        *has_l4_evasion = 1;
        *pos += 5;
        return;
    case SKIMG2_OP_SRC_CIDR6:
    case SKIMG2_OP_DST_CIDR6:
        *has_l4_evasion = 1;
        *pos += 17;
        return;
    default:
        return;
    }
}

static void build_rule_fast(const skimg2_rule_t *r, const uint8_t *pred_buf,
                            skimg2_rule_fast_t *rf) {
    memset(rf, 0, sizeof(*rf));
    if (r->position == SKIMG2_POS_POST) rf->flags |= SKIMG2_RFAST_POS_POST;
    if (r->mode == SKIMG2_MODE_SHADOW) rf->flags |= SKIMG2_RFAST_SHADOW;
    int simple_exact = 1;
    if (r->pred_len) {
        size_t pos = 0;
        extract_rule_fast_walk(pred_buf, &pos, 1, rf, &simple_exact);
    }
    if (simple_exact) rf->flags |= SKIMG2_RFAST_SIMPLE_EXACT;
}

/* Streaming pread verification using at most 2 x 256 KiB buffers (<= 1 MiB total
 * including bounded auxiliary indices built inline in the same sequential pass). */
static product_skimg_error_t verify_fd_streaming(
    int fd, size_t size, skimg2_header_t *hdr_out,
    skimg_section_desc_t dir_out[SKIMG2_MAX_SEC + 1],
    skimg2_prefix_index_t *v4_out, skimg2_prefix_index_t *v6_out,
    skimg2_aux_index_t *aux_out)
{
    memset(aux_out, 0, sizeof(*aux_out));
    uint8_t *win_a = malloc(SKIMG2_WINDOW_BYTES);
    uint8_t *win_b = malloc(SKIMG2_WINDOW_BYTES);
    if (!win_a || !win_b) {
        free(win_a);
        free(win_b);
        return PRODUCT_SKIMG_MEMORY;
    }

    product_skimg_error_t err = PRODUCT_SKIMG_OK;
    uint8_t *action_has_scope = NULL;
    uint8_t *action_is_deny = NULL;
    uint8_t *rule_has_scope = NULL;
    uint8_t *rule_is_enforce = NULL;
    skimg2_header_t hdr;
    if (!pread_all(fd, &hdr, sizeof(hdr), 0)) { err = PRODUCT_SKIMG_IO; goto out; }
    if (memcmp(hdr.magic, SKIMG2_MAGIC, 8) != 0) { err = PRODUCT_SKIMG_MAGIC; goto out; }
    if (hdr.format_version != SKIMG2_VERSION) { err = PRODUCT_SKIMG_VERSION; goto out; }
    if (hdr.total_bytes < size) { err = PRODUCT_SKIMG_OVERSIZED; goto out; }
    if (hdr.total_bytes > size) { err = PRODUCT_SKIMG_TRUNCATED; goto out; }
    if (hdr.reserved != 0) { err = PRODUCT_SKIMG_RESERVED; goto out; }

    skimg2_header_t hcopy = hdr;
    hcopy.header_crc32c = 0;
    uint32_t hcrc = ~product_crc32c_update(UINT32_MAX, (const uint8_t *)&hcopy, sizeof(hcopy));
    if (hcrc != hdr.header_crc32c) { err = PRODUCT_SKIMG_HEADER_CRC; goto out; }

    /* Pass 1: Stream payload CRC32C in 256 KiB chunks via runtime-dispatched HW/Slicing-by-8 backend */
    uint32_t pcrc = UINT32_MAX;
    uint64_t off = sizeof(hdr);
    while (off < size) {
        size_t chunk = (size - off) < SKIMG2_WINDOW_BYTES ? (size_t)(size - off) : SKIMG2_WINDOW_BYTES;
        if (!pread_all(fd, win_a, chunk, off)) { err = PRODUCT_SKIMG_IO; goto out; }
        pcrc = product_crc32c_update(pcrc, win_a, chunk);
        off += chunk;
    }
    if (~pcrc != hdr.payload_crc32c) { err = PRODUCT_SKIMG_PAYLOAD_CRC; goto out; }

    /* Read & verify section directory */
    if (hdr.section_count > SKIMG2_MAX_SEC) { err = PRODUCT_SKIMG_DIRECTORY; goto out; }
    size_t dir_bytes = (size_t)hdr.section_count * sizeof(skimg_section_desc_t);
    size_t dir_end = sizeof(hdr) + dir_bytes;
    if (dir_end > size) { err = PRODUCT_SKIMG_DIRECTORY; goto out; }
    skimg_section_desc_t raw_dir[SKIMG2_MAX_SEC];
    if (dir_bytes && !pread_all(fd, raw_dir, dir_bytes, sizeof(hdr))) {
        err = PRODUCT_SKIMG_IO; goto out;
    }
    memset(dir_out, 0, sizeof(skimg_section_desc_t) * (SKIMG2_MAX_SEC + 1));
    uint8_t seen[SKIMG2_MAX_SEC + 1] = {0};
    for (uint32_t i = 0; i < hdr.section_count; ++i) {
        const skimg_section_desc_t *d = &raw_dir[i];
        if (d->kind == 0 || d->kind > SKIMG2_MAX_SEC || seen[d->kind]) {
            err = PRODUCT_SKIMG_KIND; goto out;
        }
        if (d->offset < dir_end || d->offset > size || d->length > size - d->offset) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        if (d->offset % 8 != 0) { err = PRODUCT_SKIMG_ALIGNMENT; goto out; }
        for (uint32_t j = 0; j < i; ++j) {
            if (d->length && raw_dir[j].length &&
                d->offset < raw_dir[j].offset + raw_dir[j].length &&
                raw_dir[j].offset < d->offset + d->length) {
                err = PRODUCT_SKIMG_OVERLAP; goto out;
            }
        }
        if (d->entry_stride != skimg2_strides[d->kind] ||
            (uint64_t)d->entry_count * d->entry_stride != d->length) {
            err = PRODUCT_SKIMG_STRIDE; goto out;
        }
        seen[d->kind] = 1;
        dir_out[d->kind] = *d;
    }

    uint32_t action_count = dir_out[SKIMG2_SEC_ACTION].entry_count;
    uint32_t rule_count = dir_out[SKIMG2_SEC_RULE].entry_count;
    uint32_t ref_count = dir_out[SKIMG2_SEC_RULE_REF].entry_count;
    uint32_t set_vec_count = dir_out[SKIMG2_SEC_SET_VEC].entry_count;
    uint32_t set_id_count = dir_out[SKIMG2_SEC_SET_IDS].entry_count;
    if (hdr.default_action_idx != SKIMG2_NO_DEFAULT_ACTION &&
        hdr.default_action_idx >= action_count) {
        err = PRODUCT_SKIMG_BOUNDS; goto out;
    }

    /* 1. ACTION (single 256 KiB sequential window) */
    seq_win_t wa, wb;
    int any_action_scope = 0;
    uint32_t scope_sec_count = dir_out[SKIMG2_SEC_SCOPE].entry_count;
    if (scope_sec_count > 0 && action_count > 0) {
        action_has_scope = calloc(action_count, 1);
        if (!action_has_scope) { err = PRODUCT_SKIMG_MEMORY; goto out; }
    }
    if (action_count > 0) {
        action_is_deny = calloc(action_count, 1);
        if (!action_is_deny) { err = PRODUCT_SKIMG_MEMORY; goto out; }
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_ACTION].offset, dir_out[SKIMG2_SEC_ACTION].length);
    for (uint32_t i = 0; i < action_count; ++i) {
        skimg2_action_t a;
        if (!seq_win_read(&wa, &a, sizeof(a))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (a.access > SKIMG2_ACCESS_REJECT || a.inspect_tier > 3 || a.reserved != 0) {
            err = PRODUCT_SKIMG_RESERVED; goto out;
        }
        if (a.scope_id != 0) {
            any_action_scope = 1;
            if (action_has_scope) action_has_scope[i] = 1;
            if (i == hdr.default_action_idx) aux_out->default_has_scope = 1;
        }
        if (a.access == SKIMG2_ACCESS_DROP || a.access == SKIMG2_ACCESS_REJECT) {
            if (action_is_deny) action_is_deny[i] = 1;
            if (i == hdr.default_action_idx)
                aux_out->has_l4_evasion_rules = 1;
        }
    }

    /* 2. RULE + monotonic PRED_BYTES + monotonic RULE_NAMES (dual 256 KiB windows) */
    if (rule_count > 0 && rule_count <= SKIMG2_MAX_FAST_RULES) {
        aux_out->rule_fast = calloc(rule_count, sizeof(skimg2_rule_fast_t));
        if (!aux_out->rule_fast) { err = PRODUCT_SKIMG_MEMORY; goto out; }
        aux_out->rule_fast_count = rule_count;
    }
    if (any_action_scope && rule_count > 0) {
        rule_has_scope = calloc(rule_count, 1);
        if (!rule_has_scope) { err = PRODUCT_SKIMG_MEMORY; goto out; }
    }
    if (rule_count > 0) {
        rule_is_enforce = calloc(rule_count, 1);
        if (!rule_is_enforce) { err = PRODUCT_SKIMG_MEMORY; goto out; }
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_RULE].offset, dir_out[SKIMG2_SEC_RULE].length);
    seq_win_init(&wb, fd, win_b, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_PRED_BYTES].offset, dir_out[SKIMG2_SEC_PRED_BYTES].length);
    uint32_t prev_rank = 0;
    uint64_t pred_cursor = 0, name_cursor = 0;
    uint8_t pred_buf[SKIMG2_MAX_PRED_BYTES];
    for (uint32_t i = 0; i < rule_count; ++i) {
        skimg2_rule_t r;
        if (!seq_win_read(&wa, &r, sizeof(r))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (r.reserved != 0) { err = PRODUCT_SKIMG_RESERVED; goto out; }
        if (i && prev_rank >= r.winner_rank) { err = PRODUCT_SKIMG_ORDER; goto out; }
        prev_rank = r.winner_rank;
        if (r.action_idx >= action_count ||
            (r.position != SKIMG2_POS_PRE && r.position != SKIMG2_POS_POST) ||
            (r.mode != SKIMG2_MODE_ENFORCE && r.mode != SKIMG2_MODE_SHADOW)) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        if (r.pred_off != pred_cursor || r.pred_len > SKIMG2_MAX_PRED_BYTES ||
            r.pred_len > dir_out[SKIMG2_SEC_PRED_BYTES].length - pred_cursor) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        if (r.pred_len) {
            if (!seq_win_read(&wb, pred_buf, r.pred_len)) { err = PRODUCT_SKIMG_IO; goto out; }
            err = validate_pred_bytes(pred_buf, r.pred_len);
            if (err) goto out;
        }
        if (r.mode == SKIMG2_MODE_ENFORCE) {
            if (rule_is_enforce) rule_is_enforce[i] = 1;
            if (r.pred_len) {
                size_t spos = 0;
                scan_pred_safety_walk(pred_buf, &spos,
                                      &aux_out->has_domain_or_sni_rules,
                                      &aux_out->has_l4_evasion_rules);
            }
            if ((action_has_scope && action_has_scope[r.action_idx])
                || (action_is_deny && action_is_deny[r.action_idx]))
                aux_out->has_l4_evasion_rules = 1;
        }
        if (aux_out->rule_fast)
            build_rule_fast(&r, pred_buf, &aux_out->rule_fast[i]);
        if (rule_has_scope && action_has_scope && action_has_scope[r.action_idx])
            rule_has_scope[i] = 1;
        pred_cursor += r.pred_len;
        if (r.name_off != name_cursor ||
            r.name_len > dir_out[SKIMG2_SEC_RULE_NAMES].length - name_cursor) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        name_cursor += r.name_len;
    }
    if (pred_cursor != dir_out[SKIMG2_SEC_PRED_BYTES].length ||
        name_cursor != dir_out[SKIMG2_SEC_RULE_NAMES].length) {
        err = PRODUCT_SKIMG_BOUNDS; goto out;
    }

    /* 3. BIND + monotonic RULE_REF (dual 256 KiB windows) */
    uint32_t bind_count = dir_out[SKIMG2_SEC_BIND].entry_count;
    if (any_action_scope && bind_count > 0) {
        aux_out->bind_has_scope = calloc(bind_count, 1);
        if (!aux_out->bind_has_scope) { err = PRODUCT_SKIMG_MEMORY; goto out; }
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_BIND].offset, dir_out[SKIMG2_SEC_BIND].length);
    seq_win_init(&wb, fd, win_b, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_RULE_REF].offset, dir_out[SKIMG2_SEC_RULE_REF].length);
    uint32_t prev_skind = 0;
    uint64_t prev_sid = 0;
    uint64_t ref_cursor = 0;
    for (uint32_t i = 0; i < bind_count; ++i) {
        skimg2_bind_t b;
        if (!seq_win_read(&wa, &b, sizeof(b))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (b.subject_kind > SKIMG2_SUBJECT_SUBNET) { err = PRODUCT_SKIMG_KIND; goto out; }
        if (i && (prev_skind > b.subject_kind ||
                  (prev_skind == b.subject_kind && prev_sid >= b.subject_id))) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        prev_skind = b.subject_kind;
        prev_sid = b.subject_id;
        if (b.first_ref != ref_cursor || b.ref_count > ref_count - ref_cursor) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        uint32_t prev_ridx = 0;
        uint8_t this_bind_has_scope = 0;
        uint8_t this_bind_has_enforce = 0;
        for (uint32_t j = 0; j < b.ref_count; ++j) {
            uint32_t ridx;
            if (!seq_win_read(&wb, &ridx, sizeof(ridx))) { err = PRODUCT_SKIMG_IO; goto out; }
            if (ridx >= rule_count) { err = PRODUCT_SKIMG_BOUNDS; goto out; }
            if (j && prev_ridx >= ridx) { err = PRODUCT_SKIMG_ORDER; goto out; }
            prev_ridx = ridx;
            if (rule_has_scope && rule_has_scope[ridx])
                this_bind_has_scope = 1;
            if (rule_is_enforce && rule_is_enforce[ridx])
                this_bind_has_enforce = 1;
        }
        if (this_bind_has_enforce &&
            (b.subject_kind == SKIMG2_SUBJECT_APP
             || b.subject_kind == SKIMG2_SUBJECT_UID
             || b.subject_kind == SKIMG2_SUBJECT_DEVICE
             || b.subject_kind == SKIMG2_SUBJECT_SUBNET))
            aux_out->has_l4_evasion_rules = 1;
        if (b.subject_kind == SKIMG2_SUBJECT_DEVICE || b.subject_kind == SKIMG2_SUBJECT_SUBNET)
            aux_out->has_forward_subjects = 1;
        if (this_bind_has_scope) {
            if (aux_out->bind_has_scope) aux_out->bind_has_scope[i] = 1;
            if (b.subject_kind == SKIMG2_SUBJECT_ANY)
                aux_out->any_subject_has_scope = 1;
            else if (b.subject_kind == SKIMG2_SUBJECT_UID)
                aux_out->any_uid_bind_has_scope = 1;
            else
                aux_out->any_other_subject_has_scope = 1;
        }
        ref_cursor += b.ref_count;
    }
    if (ref_cursor != ref_count) { err = PRODUCT_SKIMG_BOUNDS; goto out; }

    /* 4. SET_VEC + monotonic SET_IDS (dual 256 KiB windows) */
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_SET_VEC].offset, dir_out[SKIMG2_SEC_SET_VEC].length);
    seq_win_init(&wb, fd, win_b, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_SET_IDS].offset, dir_out[SKIMG2_SEC_SET_IDS].length);
    uint64_t set_cursor = 0;
    for (uint32_t i = 0; i < set_vec_count; ++i) {
        skimg2_set_vec_t sv;
        if (!seq_win_read(&wa, &sv, sizeof(sv))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (sv.first_id != set_cursor || sv.id_count == 0 ||
            sv.id_count > SKIMG2_MAX_ACCUM_SETS ||
            sv.id_count > set_id_count - set_cursor) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        uint32_t prev_id = 0;
        for (uint32_t j = 0; j < sv.id_count; ++j) {
            uint32_t sid;
            if (!seq_win_read(&wb, &sid, sizeof(sid))) { err = PRODUCT_SKIMG_IO; goto out; }
            if (j && prev_id >= sid) { err = PRODUCT_SKIMG_ORDER; goto out; }
            prev_id = sid;
        }
        set_cursor += sv.id_count;
    }
    if (set_cursor != set_id_count) { err = PRODUCT_SKIMG_BOUNDS; goto out; }

    /* 5. DOMAIN + monotonic STRINGS (dual 256 KiB windows — ZERO random seeks!) */
    if (!bloom_alloc(&aux_out->dom_bloom, dir_out[SKIMG2_SEC_DOMAIN].entry_count,
                     SKIMG2_DOM_BLOOM_MAX_BYTES)) {
        err = PRODUCT_SKIMG_MEMORY; goto out;
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_DOMAIN].offset, dir_out[SKIMG2_SEC_DOMAIN].length);
    seq_win_init(&wb, fd, win_b, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_STRINGS].offset, dir_out[SKIMG2_SEC_STRINGS].length);
    uint64_t str_cursor = 0;
    uint8_t prev_dom[SKIMG2_MAX_NAME + 1];
    uint8_t cur_dom[SKIMG2_MAX_NAME + 1];
    size_t prev_dom_len = 0;
    uint16_t prev_dom_exact = 0;
    for (uint32_t i = 0; i < dir_out[SKIMG2_SEC_DOMAIN].entry_count; ++i) {
        skimg2_domain_t d;
        if (!seq_win_read(&wa, &d, sizeof(d))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (d.flags & ~SKIMG2_DOMAIN_FLAG_EXACT) {
            err = PRODUCT_SKIMG_RESERVED; goto out;
        }
        if (d.name_off != str_cursor || d.name_len == 0 || d.name_len > SKIMG2_MAX_NAME ||
            d.name_len > dir_out[SKIMG2_SEC_STRINGS].length - str_cursor) {
            err = PRODUCT_SKIMG_DOMAIN; goto out;
        }
        if (!seq_win_read(&wb, cur_dom, d.name_len)) { err = PRODUCT_SKIMG_IO; goto out; }
        if (!valid_domain_v2(cur_dom, d.name_len)) { err = PRODUCT_SKIMG_DOMAIN; goto out; }
        uint16_t cur_exact = (uint16_t)(d.flags & SKIMG2_DOMAIN_FLAG_EXACT);
        if (i) {
            int cmp = key_cmp(prev_dom, prev_dom_len, cur_dom, d.name_len);
            if (cmp > 0 || (cmp == 0 && prev_dom_exact >= cur_exact)) {
                err = PRODUCT_SKIMG_ORDER; goto out;
            }
        }
        if (d.set_vec_idx != SKIMG2_NO_SET_VEC && d.set_vec_idx >= set_vec_count) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        bloom_add(&aux_out->dom_bloom, hash_bytes64(cur_dom, d.name_len));
        aux_out->dom_starts[dom_bucket_id(cur_dom, d.name_len) + 1]++;
        if (d.service_id != 0) aux_out->has_domain_service_id = 1;
        memcpy(prev_dom, cur_dom, d.name_len);
        prev_dom_len = d.name_len;
        prev_dom_exact = cur_exact;
        str_cursor += d.name_len;
    }
    if (str_cursor != dir_out[SKIMG2_SEC_STRINGS].length) {
        err = PRODUCT_SKIMG_BOUNDS; goto out;
    }
    for (uint32_t b = 1; b <= SKIMG2_DOM_BUCKETS; ++b)
        aux_out->dom_starts[b] += aux_out->dom_starts[b - 1];

    /* 6. IP4 (single 256 KiB window + builds prefix_index_t + 64B-blocked bloom) */
    memset(v4_out, 0, sizeof(*v4_out));
    if (!bloom_alloc(&aux_out->ip4_bloom, dir_out[SKIMG2_SEC_IP4].entry_count,
                     SKIMG2_IP4_BLOOM_MAX_BYTES)) {
        err = PRODUCT_SKIMG_MEMORY; goto out;
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_IP4].offset, dir_out[SKIMG2_SEC_IP4].length);
    skimg2_ip4_t prev4;
    for (uint32_t i = 0; i < dir_out[SKIMG2_SEC_IP4].entry_count; ++i) {
        skimg2_ip4_t r;
        if (!seq_win_read(&wa, &r, sizeof(r))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (!ip_masked_ok(r.net, 4, r.prefix_len)) { err = PRODUCT_SKIMG_PREFIX; goto out; }
        if (r.set_vec_idx != SKIMG2_NO_SET_VEC && r.set_vec_idx >= set_vec_count) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        if (i && (prev4.prefix_len > r.prefix_len ||
                  (prev4.prefix_len == r.prefix_len && memcmp(prev4.net, r.net, 4) >= 0))) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        if (!i || prev4.prefix_len != r.prefix_len)
            v4_out->starts[v4_out->count++] = i;
        bloom_add(&aux_out->ip4_bloom, hash_ip4_prefix(load_be32(r.net), r.prefix_len));
        if (r.geo_or_tag != 0) aux_out->has_ip4_geo_tag = 1;
        prev4 = r;
    }

    /* 7. IP6 (single 256 KiB window + builds prefix_index_t + 64B-blocked bloom) */
    memset(v6_out, 0, sizeof(*v6_out));
    if (!bloom_alloc(&aux_out->ip6_bloom, dir_out[SKIMG2_SEC_IP6].entry_count,
                     SKIMG2_IP6_BLOOM_MAX_BYTES)) {
        err = PRODUCT_SKIMG_MEMORY; goto out;
    }
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_IP6].offset, dir_out[SKIMG2_SEC_IP6].length);
    skimg2_ip6_t prev6;
    for (uint32_t i = 0; i < dir_out[SKIMG2_SEC_IP6].entry_count; ++i) {
        skimg2_ip6_t r;
        if (!seq_win_read(&wa, &r, sizeof(r))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (!ip_masked_ok(r.net, 16, r.prefix_len)) { err = PRODUCT_SKIMG_PREFIX; goto out; }
        if (r.set_vec_idx != SKIMG2_NO_SET_VEC && r.set_vec_idx >= set_vec_count) {
            err = PRODUCT_SKIMG_BOUNDS; goto out;
        }
        if (i && (prev6.prefix_len > r.prefix_len ||
                  (prev6.prefix_len == r.prefix_len && memcmp(prev6.net, r.net, 16) >= 0))) {
            err = PRODUCT_SKIMG_ORDER; goto out;
        }
        if (!i || prev6.prefix_len != r.prefix_len)
            v6_out->starts[v6_out->count++] = i;
        bloom_add(&aux_out->ip6_bloom, hash_ip6_prefix(r.net, r.prefix_len));
        if (r.geo_or_tag != 0) aux_out->has_ip6_geo_tag = 1;
        prev6 = r;
    }

    /* 8. SCOPE (single 256 KiB window + profile validity + ACTION->SCOPE referential integrity) */
    uint32_t scope_count = dir_out[SKIMG2_SEC_SCOPE].entry_count;
    if (scope_count > SKIMG2_MAX_SCOPES) { err = PRODUCT_SKIMG_OVERSIZED; goto out; }
    uint32_t scope_ids[SKIMG2_MAX_SCOPES];
    seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                 dir_out[SKIMG2_SEC_SCOPE].offset, dir_out[SKIMG2_SEC_SCOPE].length);
    uint32_t prev_scope = 0;
    for (uint32_t i = 0; i < scope_count; ++i) {
        skimg_scope_entry_t s;
        if (!seq_win_read(&wa, &s, sizeof(s))) { err = PRODUCT_SKIMG_IO; goto out; }
        if (s.reserved[0] || s.reserved[1] || s.reserved[2]) {
            err = PRODUCT_SKIMG_RESERVED; goto out;
        }
        if (s.scope_id == 0) { err = PRODUCT_SKIMG_BOUNDS; goto out; }
        if (s.mode > SK_SCOPE_MODE_LEASE) { err = PRODUCT_SKIMG_STRIDE; goto out; }
        if ((s.rate_bps == 0) != (s.burst_bytes == 0)) { err = PRODUCT_SKIMG_STRIDE; goto out; }
        if (s.rate_bps == 0 && s.burst_bytes == 0 && s.quota_bytes == 0 && s.max_conns == 0) {
            err = PRODUCT_SKIMG_STRIDE; goto out;
        }
        if (s.burst_bytes > UINT32_MAX) { err = PRODUCT_SKIMG_OVERSIZED; goto out; }
        if (i && prev_scope >= s.scope_id) { err = PRODUCT_SKIMG_ORDER; goto out; }
        prev_scope = s.scope_id;
        scope_ids[i] = s.scope_id;
    }
    if (any_action_scope) {
        seq_win_init(&wa, fd, win_a, SKIMG2_WINDOW_BYTES,
                     dir_out[SKIMG2_SEC_ACTION].offset, dir_out[SKIMG2_SEC_ACTION].length);
        for (uint32_t i = 0; i < action_count; ++i) {
            skimg2_action_t a;
            if (!seq_win_read(&wa, &a, sizeof(a))) { err = PRODUCT_SKIMG_IO; goto out; }
            if (a.scope_id == 0) continue;
            uint32_t lo = 0, hi = scope_count;
            int found = 0;
            while (lo < hi) {
                uint32_t mid = (lo + hi) >> 1;
                if (scope_ids[mid] == a.scope_id) { found = 1; break; }
                if (scope_ids[mid] < a.scope_id) lo = mid + 1;
                else hi = mid;
            }
            if (!found) { err = PRODUCT_SKIMG_BOUNDS; goto out; }
        }
    }

    *hdr_out = hdr;

out:
    free(action_has_scope);
    free(action_is_deny);
    free(rule_has_scope);
    free(rule_is_enforce);
    free(win_a);
    free(win_b);
    if (err != PRODUCT_SKIMG_OK)
        aux_index_free(aux_out);
    return err;
}

static int skimg2_ret(product_skimg_error_t *err, product_skimg_error_t code) {
    if (err) *err = code;
    return code == PRODUCT_SKIMG_OK;
}

static int fd_is_fully_sealed(int fd) {
#if defined(__linux__)
    int seals = fcntl(fd, F_GET_SEALS);
    const int req = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
    return seals >= 0 && (seals & req) == req;
#else
    (void)fd;
    return 0;
#endif
}

static int skimg2_uid_trusted(uid_t owner_uid) {
    uid_t euid = geteuid();
    if (owner_uid == euid || owner_uid == 0) return 1;
    if (euid == 0) {
        const char *env = getenv("SAKAMOTO_PRODUCT_SKIMG2_OWNER_UID");
        if (env && env[0]) {
            for (const char *p = env; *p; ++p) {
                if (*p < '0' || *p > '9') return 0;
            }
            errno = 0;
            char *end = NULL;
            unsigned long long v = strtoull(env, &end, 10);
            if (errno == 0 && end && *end == '\0' && v > 0 &&
                v <= (unsigned long long)UINT32_MAX &&
                owner_uid == (uid_t)v)
                return 1;
        }
    }
    return 0;
}

uint32_t product_skimg2_crc32c_bytes(const uint8_t *data, size_t len) {
    return ~product_crc32c_update(UINT32_MAX, data, len);
}

int product_skimg2_map_fd(int fd, uint64_t max_bytes,
                          product_skimg2_handle_t **out,
                          product_skimg_error_t *err) {
    if (!out) return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    *out = NULL;
    if (max_bytes == 0) max_bytes = SKIMG2_DEFAULT_MAX_BYTES;
    struct stat st_before, st_after;
    if (fstat(fd, &st_before) || !S_ISREG(st_before.st_mode))
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0) return skimg2_ret(err, PRODUCT_SKIMG_IO);
    if ((fl & O_ACCMODE) != O_RDONLY) return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    /* Require either kernel-enforced memfd seals or an immutable single-link
     * read-only file owned by euid/root (or the configured Android control UID
     * when running as root) so untrusted writers cannot mutate or truncate
     * the backing inode after verification. */
    if (!fd_is_fully_sealed(fd)) {
        if ((st_before.st_mode & 0222) != 0) return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
        if (st_before.st_nlink != 1) return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
        if (!skimg2_uid_trusted(st_before.st_uid))
            return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    }
    if (st_before.st_size < (off_t)sizeof(skimg2_header_t))
        return skimg2_ret(err, PRODUCT_SKIMG_TRUNCATED);
    if ((uint64_t)st_before.st_size > max_bytes || (uint64_t)st_before.st_size > UINT32_MAX)
        return skimg2_ret(err, PRODUCT_SKIMG_OVERSIZED);

    size_t size = (size_t)st_before.st_size;
    skimg2_header_t hdr;
    skimg_section_desc_t dir[SKIMG2_MAX_SEC + 1];
    skimg2_prefix_index_t v4, v6;
    skimg2_aux_index_t aux;
    product_skimg_error_t code = verify_fd_streaming(fd, size, &hdr, dir, &v4, &v6, &aux);
    if (code) return skimg2_ret(err, code);

    /* Ensure the inode did not mutate between streaming verify and mmap */
    if (fstat(fd, &st_after) ||
        st_after.st_dev != st_before.st_dev ||
        st_after.st_ino != st_before.st_ino ||
        st_after.st_size != st_before.st_size ||
        st_after.st_mode != st_before.st_mode ||
        st_after.st_nlink != st_before.st_nlink ||
        st_after.st_uid != st_before.st_uid ||
        st_after.st_mtim.tv_sec != st_before.st_mtim.tv_sec ||
        st_after.st_mtim.tv_nsec != st_before.st_mtim.tv_nsec ||
        st_after.st_ctim.tv_sec != st_before.st_ctim.tv_sec ||
        st_after.st_ctim.tv_nsec != st_before.st_ctim.tv_nsec) {
        aux_index_free(&aux);
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    }

    void *base = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) {
        aux_index_free(&aux);
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    }
    product_skimg2_handle_t *h = calloc(1, sizeof(*h));
    if (!h) {
        aux_index_free(&aux);
        munmap(base, size);
        return skimg2_ret(err, PRODUCT_SKIMG_MEMORY);
    }
    h->header = (const skimg2_header_t *)base;
    h->size = size;
    h->refs = 1;
    h->v4 = v4;
    h->v6 = v6;
    h->aux = aux;
    for (unsigned k = 1; k <= SKIMG2_MAX_SEC; ++k) {
        if (dir[k].kind == k) {
            h->secs[k].base = (const uint8_t *)base + dir[k].offset;
            h->secs[k].count = dir[k].entry_count;
            h->secs[k].length = (size_t)dir[k].length;
        }
    }
    *out = h;
    return skimg2_ret(err, PRODUCT_SKIMG_OK);
}

int product_skimg2_map_path(const char *path, uint64_t max_bytes,
                            product_skimg2_handle_t **out,
                            product_skimg_error_t *err) {
    if (!out) return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    *out = NULL;
    if (!path) return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return skimg2_ret(err, PRODUCT_SKIMG_IO);
    int ok = product_skimg2_map_fd(fd, max_bytes, out, err);
    close(fd);
    return ok;
}

static int open_dir_nofollow(const char *abs_dir) {
    if (!abs_dir || abs_dir[0] != '/') return -1;
#ifdef O_PATH
    const int dir_flags = O_PATH | O_DIRECTORY | O_CLOEXEC;
#else
    const int dir_flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
#endif
    int fd = open("/", dir_flags);
    if (fd < 0) return -1;
    const char *p = abs_dir;
    while (*p == '/') p++;
    while (*p) {
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 0 || len >= NAME_MAX ||
            (len == 1 && p[0] == '.') ||
            (len == 2 && p[0] == '.' && p[1] == '.')) {
            close(fd);
            return -1;
        }
        char comp[NAME_MAX + 1];
        memcpy(comp, p, len);
        comp[len] = '\0';
        int next = openat(fd, comp, dir_flags | O_NOFOLLOW);
        int saved_errno = errno;
        close(fd);
        if (next < 0) {
            errno = saved_errno;
            return -1;
        }
        fd = next;
        p = slash ? slash + 1 : p + len;
        while (*p == '/') p++;
    }
    return fd;
}

int product_skimg2_open_trusted_ro_file(const char *trusted_dir,
                                        const char *filename,
                                        uint64_t max_bytes,
                                        int *fd_out,
                                        uint64_t *size_out,
                                        product_skimg_error_t *err) {
    if (!fd_out) return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    *fd_out = -1;
    if (size_out) *size_out = 0;
    if (!trusted_dir || trusted_dir[0] != '/' || !filename || !filename[0] ||
        strchr(filename, '/') != NULL ||
        strcmp(filename, ".") == 0 || strcmp(filename, "..") == 0)
        return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);

    size_t tlen = strlen(trusted_dir);
    while (tlen > 1 && trusted_dir[tlen - 1] == '/') tlen--;
    char tdir_clean[PATH_MAX];
    if (tlen >= sizeof(tdir_clean))
        return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    memcpy(tdir_clean, trusted_dir, tlen);
    tdir_clean[tlen] = '\0';

    int dirfd = open_dir_nofollow(tdir_clean);
    if (dirfd < 0) return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    struct stat dst;
    if (fstat(dirfd, &dst) || !S_ISDIR(dst.st_mode) ||
        !skimg2_uid_trusted(dst.st_uid) ||
        (dst.st_mode & 0022) != 0) {
        int saved_errno = errno;
        close(dirfd);
        errno = saved_errno;
        return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    }
    int fd = openat(dirfd, filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    int open_errno = errno;
    close(dirfd);
    if (fd < 0) {
        errno = open_errno;
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    }
    struct stat st;
    if (fstat(fd, &st)) {
        int stat_errno = errno;
        close(fd);
        errno = stat_errno;
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        errno = EINVAL;
        return skimg2_ret(err, PRODUCT_SKIMG_IO);
    }
    if (!fd_is_fully_sealed(fd)) {
        if ((st.st_mode & 0222) != 0 || st.st_nlink != 1 || !skimg2_uid_trusted(st.st_uid)) {
            close(fd);
            return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
        }
    }
    if (st.st_size < 0 || (max_bytes && (uint64_t)st.st_size > max_bytes)) {
        close(fd);
        return skimg2_ret(err, PRODUCT_SKIMG_OVERSIZED);
    }
    *fd_out = fd;
    if (size_out) *size_out = (uint64_t)st.st_size;
    return skimg2_ret(err, PRODUCT_SKIMG_OK);
}

int product_skimg2_map_trusted_path(const char *trusted_dir, const char *path,
                                    uint64_t max_bytes,
                                    product_skimg2_handle_t **out,
                                    product_skimg_error_t *err) {
    if (!out) return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    *out = NULL;
    if (!trusted_dir || trusted_dir[0] != '/' || !path || path[0] != '/')
        return skimg2_ret(err, PRODUCT_SKIMG_ARGUMENT);
    size_t tlen = strlen(trusted_dir);
    while (tlen > 1 && trusted_dir[tlen - 1] == '/') tlen--;
    if (strncmp(path, trusted_dir, tlen) != 0 || path[tlen] != '/')
        return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    const char *base = path + tlen + 1;
    while (*base == '/') base++;
    if (!base[0] || strchr(base, '/') != NULL ||
        strcmp(base, ".") == 0 || strcmp(base, "..") == 0)
        return skimg2_ret(err, PRODUCT_SKIMG_NOT_READ_ONLY);

    int fd = -1;
    if (!product_skimg2_open_trusted_ro_file(trusted_dir, base, max_bytes ? max_bytes : SKIMG2_DEFAULT_MAX_BYTES,
                                             &fd, NULL, err))
        return 0;
    int ok = product_skimg2_map_fd(fd, max_bytes, out, err);
    close(fd);
    return ok;
}

void product_skimg2_release(product_skimg2_handle_t *h) {
    if (h && __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        free(h->scope_lease_slot);
        free(h->locals);
        free(h->scopes);
        aux_index_free(&h->aux);
        munmap((void *)h->header, h->size);
        free(h);
    }
}

uint64_t product_skimg2_slot_id(const product_skimg2_handle_t *h) {
    return h ? h->slot_id : 0;
}

uint64_t product_skimg2_generation(const product_skimg2_handle_t *h) {
    return h ? h->header->generation : 0;
}
uint64_t product_skimg2_revision(const product_skimg2_handle_t *h) {
    return h ? h->header->revision : 0;
}
uint64_t product_skimg2_epoch(const product_skimg2_handle_t *h) {
    return h ? h->epoch : 0;
}
uint32_t product_skimg2_file_crc32(const product_skimg2_handle_t *h) {
    return h ? (h->header->header_crc32c ^ h->header->payload_crc32c) : 0;
}
uint32_t product_skimg2_subject_kind_mask(const product_skimg2_handle_t *h) {
    if (!h) return 0;
    const skimg2_bind_t *binds = (const skimg2_bind_t *)h->secs[SKIMG2_SEC_BIND].base;
    uint32_t count = h->secs[SKIMG2_SEC_BIND].count;
    uint32_t mask = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (binds[i].subject_kind >= 31U)
            return UINT32_MAX;
        mask |= (1U << binds[i].subject_kind);
    }
    return mask;
}
uint64_t product_skimg2_mapped_bytes(const product_skimg2_handle_t *h) {
    return h ? (uint64_t)h->size : 0;
}
uint32_t product_skimg2_rule_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_RULE].count : 0;
}
int product_skimg2_has_forward_subjects(const product_skimg2_handle_t *h) {
    return h ? (int)h->aux.has_forward_subjects : 0;
}
int product_skimg2_has_domain_or_sni_rules(const product_skimg2_handle_t *h) {
    return h ? (int)h->aux.has_domain_or_sni_rules : 0;
}
int product_skimg2_has_l4_evasion_rules(const product_skimg2_handle_t *h) {
    return h ? (int)h->aux.has_l4_evasion_rules : 0;
}
uint32_t product_skimg2_bind_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_BIND].count : 0;
}
uint32_t product_skimg2_domain_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_DOMAIN].count : 0;
}
uint32_t product_skimg2_ip4_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_IP4].count : 0;
}
uint32_t product_skimg2_ip6_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_IP6].count : 0;
}
uint32_t product_skimg2_default_visibility_mask(const product_skimg2_handle_t *h) {
    return h ? h->header->default_visibility_mask : 0;
}
uint8_t product_skimg2_default_action(const product_skimg2_handle_t *h) {
    if (!h) return SKIMG2_ACCESS_ALLOW;
    if (h->header->default_action_idx != SKIMG2_NO_DEFAULT_ACTION) {
        const skimg2_action_t *acts = (const skimg2_action_t *)h->secs[SKIMG2_SEC_ACTION].base;
        return acts[h->header->default_action_idx].access;
    }
    return SKIMG2_ACCESS_ALLOW;
}

int product_skimg2_rule_name(const product_skimg2_handle_t *h, uint32_t rule_idx,
                             const char **name_out, uint16_t *len_out) {
    if (!h || !name_out || !len_out || rule_idx >= h->secs[SKIMG2_SEC_RULE].count)
        return 0;
    const skimg2_rule_t *rules = (const skimg2_rule_t *)h->secs[SKIMG2_SEC_RULE].base;
    const skimg2_rule_t *r = &rules[rule_idx];
    if (r->name_len == 0) {
        *name_out = "";
        *len_out = 0;
        return 1;
    }
    *name_out = (const char *)(h->secs[SKIMG2_SEC_RULE_NAMES].base + r->name_off);
    *len_out = r->name_len;
    return 1;
}

static int pred_scan_domain(const uint8_t *b, size_t len, size_t *pos, unsigned depth) {
    if (depth > SKIMG2_MAX_PRED_DEPTH || *pos >= len) return 0;
    uint8_t op = b[(*pos)++];
    switch (op) {
    case SKIMG2_OP_TRUE:
    case SKIMG2_OP_SNI_ABSENT:
        return 0;
    case SKIMG2_OP_NOT:
        return pred_scan_domain(b, len, pos, depth + 1);
    case SKIMG2_OP_AND:
    case SKIMG2_OP_OR: {
        if (*pos >= len) return 0;
        uint8_t cnt = b[(*pos)++];
        int found = 0;
        for (uint8_t i = 0; i < cnt; ++i)
            found |= pred_scan_domain(b, len, pos, depth + 1);
        return found;
    }
    case SKIMG2_OP_FAMILY:
    case SKIMG2_OP_PROTOCOL:
    case SKIMG2_OP_DIRECTION:
    case SKIMG2_OP_CT_STATE:
    case SKIMG2_OP_FLOW_DIRECTION:
        *pos += 1;
        return 0;
    case SKIMG2_OP_APP_PROTOCOL:
        *pos += 2;
        return 0;
    case SKIMG2_OP_NETWORK_CTX:
    case SKIMG2_OP_IFINDEX:
    case SKIMG2_OP_SRC_PORT_RANGE:
    case SKIMG2_OP_DST_PORT_RANGE:
    case SKIMG2_OP_SRC_IP_SET:
    case SKIMG2_OP_DST_IP_SET:
        *pos += 4;
        return 0;
    case SKIMG2_OP_SRC_CIDR4:
    case SKIMG2_OP_DST_CIDR4:
        *pos += 5;
        return 0;
    case SKIMG2_OP_SRC_CIDR6:
    case SKIMG2_OP_DST_CIDR6:
        *pos += 17;
        return 0;
    case SKIMG2_OP_DOMAIN_SET:
        *pos += 4;
        return 1;
    default:
        return 0;
    }
}

int product_skimg2_rule_uses_domain(const product_skimg2_handle_t *h, uint32_t rule_idx) {
    if (!h || rule_idx >= h->secs[SKIMG2_SEC_RULE].count) return 0;
    if (h->aux.rule_fast && rule_idx < h->aux.rule_fast_count)
        return (h->aux.rule_fast[rule_idx].flags & SKIMG2_RFAST_USES_DOMAIN) != 0;
    const skimg2_rule_t *rules = (const skimg2_rule_t *)h->secs[SKIMG2_SEC_RULE].base;
    const skimg2_rule_t *r = &rules[rule_idx];
    if (r->pred_len == 0) return 0;
    size_t pos = 0;
    return pred_scan_domain(h->secs[SKIMG2_SEC_PRED_BYTES].base + r->pred_off,
                            r->pred_len, &pos, 0);
}

/* ============================================================================
 * Window-Pinned Epoch Slot (<= 2 resident images, zero per-packet atomics)
 * ============================================================================ */

void product_skimg2_slot_init(product_skimg2_slot_t *slot, uint32_t worker_count) {
    if (!slot) return;
    memset(slot, 0, sizeof(*slot));
    if (worker_count == 0 || worker_count > SKIMG2_MAX_WORKERS)
        worker_count = SKIMG2_MAX_WORKERS;
    __atomic_store_n(&slot->worker_count, worker_count, __ATOMIC_RELEASE);
    slot->slot_id = atomic_fetch_add_explicit(&skimg2_next_slot_id, 1ULL, memory_order_relaxed);
}

static int skimg2_all_workers_quiesced(const product_skimg2_slot_t *slot);
static int skimg2_slot_reset_scopes_mode(product_skimg2_slot_t *slot, uint8_t target_mode);

int product_skimg2_slot_sync_worker_count(product_skimg2_slot_t *slot,
                                          uint32_t worker_count) {
    if (!slot) return PRODUCT_SKIMG_ARGUMENT;
    if (worker_count == 0 || worker_count > SKIMG2_MAX_WORKERS)
        worker_count = SKIMG2_MAX_WORKERS;
    product_skimg2_slot_collect(slot);
    if (!skimg2_all_workers_quiesced(slot))
        return PRODUCT_SKIMG2_BUSY;
    uint32_t prev_wc = __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE);
    if (prev_wc == worker_count)
        return PRODUCT_SKIMG_OK;
    __atomic_store_n(&slot->worker_count, worker_count, __ATOMIC_RELEASE);
    product_skimg2_handle_t *cur = __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE);
    if (cur && cur->scope_count > 0 && cur->scope_worker_count != worker_count) {
        int rc = skimg2_slot_reset_scopes_mode(slot, slot->allow_scope_lease);
        if (rc != PRODUCT_SKIMG_OK) {
            __atomic_store_n(&slot->worker_count, prev_wc, __ATOMIC_RELEASE);
            return rc;
        }
    }
    return PRODUCT_SKIMG_OK;
}

static int skimg2_alloc_handle_scopes(product_skimg2_handle_t *next,
                                      uint32_t worker_count, int allow_lease,
                                      sk_resource_scope_t **scopes_out,
                                      sk_resource_local_t **locals_out,
                                      uint16_t **lease_slot_out,
                                      uint32_t *lease_count_out);
static int skimg2_init_allocated_scopes(product_skimg2_handle_t *next,
                                        sk_resource_scope_t *scopes,
                                        uint32_t worker_count, int allow_lease,
                                        int is_reload, uint64_t now_ns,
                                        uint64_t new_epoch);

static int skimg2_all_workers_quiesced(const product_skimg2_slot_t *slot) {
    uint32_t wc = __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE);
    uint32_t n = wc ? wc : SKIMG2_MAX_WORKERS;
    for (uint32_t i = 0; i < n; ++i) {
        if (__atomic_load_n(&slot->pins[i].pinned_epoch, __ATOMIC_SEQ_CST) != 0ULL)
            return 0;
    }
    return 1;
}

static int skimg2_slot_reset_scopes_mode(product_skimg2_slot_t *slot, uint8_t target_mode) {
    if (!slot) return PRODUCT_SKIMG_ARGUMENT;
    product_skimg2_slot_collect(slot);
    if (!skimg2_all_workers_quiesced(slot))
        return PRODUCT_SKIMG2_BUSY;
    product_skimg2_handle_t *cur = __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE);
    if (!cur) {
        slot->allow_scope_lease = target_mode;
        return PRODUCT_SKIMG_OK;
    }
    uint32_t sc = cur->secs[SKIMG2_SEC_SCOPE].count;
    if (sc == 0) {
        cur->allow_scope_lease = target_mode;
        slot->allow_scope_lease = target_mode;
        return PRODUCT_SKIMG_OK;
    }
    uint32_t wc = __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE);
    if (!wc) wc = SKIMG2_MAX_WORKERS;

    /* Fast, allocation-free in-place reset when target_mode == 0 (Root CAS) and
     * cur->scopes is already allocated, OR when target_mode matches and existing
     * scope/local arrays can be reinitialized in place without fallible malloc. */
    int can_reuse_inplace = (cur->scopes != NULL && cur->scope_count == sc &&
                             cur->scope_worker_count == wc) &&
                            (target_mode == 0U || cur->allow_scope_lease == target_mode);

    sk_resource_scope_t *scopes = NULL;
    sk_resource_local_t *locals = NULL;
    uint16_t *lease_slot = NULL;
    uint32_t lease_n = 0;

    if (!can_reuse_inplace) {
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
        if (atomic_load_explicit(&skimg2_test_fail_lease_alloc, memory_order_acquire))
            return PRODUCT_SKIMG_MEMORY;
#endif
        int a_err = skimg2_alloc_handle_scopes(cur, wc, target_mode,
                                               &scopes, &locals, &lease_slot, &lease_n);
        if (a_err != PRODUCT_SKIMG_OK)
            return a_err;
    }

    /* All workers are verified unpinned; also close and drain scope_state as defense in depth. */
    skimg2_scope_retire_and_drain(cur);
    uint64_t now_ns = product_skimg2_monotonic_ns();
    uint64_t new_epoch = slot->published_epoch + 1ULL;

    if (can_reuse_inplace) {
        for (uint32_t w = 0; w < cur->scope_worker_count; ++w)
            product_skimg2_scope_release_worker_leases(cur, w, now_ns);
        if (target_mode == 0U) {
            free(cur->scope_lease_slot);
            free(cur->locals);
            cur->scope_lease_slot = NULL;
            cur->locals = NULL;
            cur->lease_scope_count = 0;
        } else if (cur->locals && cur->lease_scope_count > 0) {
            memset(cur->locals, 0,
                   (size_t)wc * (size_t)cur->lease_scope_count * sizeof(sk_resource_local_t));
        }
        memset(cur->scopes, 0, (size_t)sc * sizeof(sk_resource_scope_t));
        int i_err = skimg2_init_allocated_scopes(cur, cur->scopes, wc, target_mode,
                                                 0, now_ns, new_epoch);
        if (i_err != PRODUCT_SKIMG_OK) {
            atomic_fetch_and_explicit(&cur->scope_state, ~SKIMG2_SCOPE_STATE_CLOSED, memory_order_release);
            return i_err;
        }
        cur->allow_scope_lease = target_mode;
        cur->epoch = new_epoch;
        slot->allow_scope_lease = target_mode;
        __atomic_store_n(&slot->published_epoch, new_epoch, __ATOMIC_RELEASE);
        atomic_store_explicit(&cur->scope_state, 0U, memory_order_release);
        return PRODUCT_SKIMG_OK;
    }

    int i_err = skimg2_init_allocated_scopes(cur, scopes, wc, target_mode,
                                             0, now_ns, new_epoch);
    if (i_err != PRODUCT_SKIMG_OK) {
        atomic_fetch_and_explicit(&cur->scope_state, ~SKIMG2_SCOPE_STATE_CLOSED, memory_order_release);
        free(lease_slot);
        free(locals);
        free(scopes);
        return i_err;
    }
    for (uint32_t w = 0; w < cur->scope_worker_count; ++w)
        product_skimg2_scope_release_worker_leases(cur, w, now_ns);
    free(cur->scope_lease_slot);
    free(cur->locals);
    free(cur->scopes);
    cur->scopes = scopes;
    cur->locals = locals;
    cur->scope_lease_slot = lease_slot;
    cur->scope_count = sc;
    cur->lease_scope_count = lease_n;
    cur->scope_worker_count = wc;
    cur->allow_scope_lease = target_mode;
    cur->epoch = new_epoch;
    slot->allow_scope_lease = target_mode;
    __atomic_store_n(&slot->published_epoch, new_epoch, __ATOMIC_RELEASE);
    atomic_store_explicit(&cur->scope_state, 0U, memory_order_release);
    return PRODUCT_SKIMG_OK;
}

int product_skimg2_slot_reset_scopes(product_skimg2_slot_t *slot) {
    if (!slot) return PRODUCT_SKIMG_ARGUMENT;
    return skimg2_slot_reset_scopes_mode(slot, slot->allow_scope_lease);
}

int product_skimg2_slot_set_allow_lease(product_skimg2_slot_t *slot, int allow_lease) {
    if (!slot) return PRODUCT_SKIMG_ARGUMENT;
    uint8_t mode = allow_lease ? 1U : 0U;
    if (!skimg2_all_workers_quiesced(slot))
        return PRODUCT_SKIMG2_BUSY;
    product_skimg2_handle_t *cur = __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE);
    if (cur && cur->scope_count > 0 && cur->allow_scope_lease != mode)
        return skimg2_slot_reset_scopes_mode(slot, mode);
    slot->allow_scope_lease = mode;
    if (cur)
        cur->allow_scope_lease = mode;
    return PRODUCT_SKIMG_OK;
}

uint64_t product_skimg2_monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

int product_skimg2_slot_can_publish(product_skimg2_slot_t *slot) {
    if (!slot) return 0;
    product_skimg2_slot_collect(slot);
    return slot->retired == NULL;
}

int product_skimg2_slot_is_active(product_skimg2_slot_t *slot) {
    if (!slot) return 0;
    product_skimg2_slot_collect(slot);
    return __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE) != NULL ||
           slot->retired != NULL;
}

static int retired_reclaimable(const product_skimg2_slot_t *slot) {
    if (!slot->retired) return 1;
    uint64_t ret_ep = slot->retired_epoch;
    uint32_t wc = __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE);
    uint32_t n = wc ? wc : SKIMG2_MAX_WORKERS;
    for (uint32_t i = 0; i < n; ++i) {
        uint64_t pe = __atomic_load_n(&slot->pins[i].pinned_epoch, __ATOMIC_SEQ_CST);
        if (pe != 0 && pe <= ret_ep) return 0;
    }
    return 1;
}

void product_skimg2_slot_collect(product_skimg2_slot_t *slot) {
    if (!slot || !slot->retired) return;
    if (retired_reclaimable(slot)) {
        product_skimg2_handle_t *old = slot->retired;
        slot->retired = NULL;
        slot->retired_epoch = 0;
        product_skimg2_release(old);
    }
}

static int skimg2_alloc_handle_scopes(product_skimg2_handle_t *next,
                                      uint32_t worker_count, int allow_lease,
                                      sk_resource_scope_t **scopes_out,
                                      sk_resource_local_t **locals_out,
                                      uint16_t **lease_slot_out,
                                      uint32_t *lease_count_out) {
    *scopes_out = NULL;
    *locals_out = NULL;
    *lease_slot_out = NULL;
    *lease_count_out = 0;

    uint32_t sc = next->secs[SKIMG2_SEC_SCOPE].count;
    if (sc == 0) return PRODUCT_SKIMG_OK;
    if (sc > SKIMG2_MAX_SCOPES) return PRODUCT_SKIMG_OVERSIZED;

    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)next->secs[SKIMG2_SEC_SCOPE].base;
    uint32_t lease_n = 0;
    if (allow_lease) {
        for (uint32_t i = 0; i < sc; ++i) {
            if (entries[i].mode == SK_SCOPE_MODE_LEASE)
                lease_n++;
        }
    }

    void *scopes_ptr = NULL;
    if (posix_memalign(&scopes_ptr, 128, (size_t)sc * sizeof(sk_resource_scope_t)) != 0 ||
        !scopes_ptr) {
        return PRODUCT_SKIMG_MEMORY;
    }
    sk_resource_scope_t *scopes = (sk_resource_scope_t *)scopes_ptr;
    memset(scopes, 0, (size_t)sc * sizeof(sk_resource_scope_t));

    sk_resource_local_t *locals = NULL;
    uint16_t *lease_slot = NULL;
    if (lease_n > 0) {
        lease_slot = malloc((size_t)sc * sizeof(uint16_t));
        if (!lease_slot) {
            free(scopes);
            return PRODUCT_SKIMG_MEMORY;
        }
        size_t local_count = (size_t)worker_count * (size_t)lease_n;
        void *locals_ptr = NULL;
        if (posix_memalign(&locals_ptr, 64, local_count * sizeof(sk_resource_local_t)) != 0 ||
            !locals_ptr) {
            free(lease_slot);
            free(scopes);
            return PRODUCT_SKIMG_MEMORY;
        }
        locals = (sk_resource_local_t *)locals_ptr;
        memset(locals, 0, local_count * sizeof(sk_resource_local_t));
        uint16_t cursor = 0;
        for (uint32_t i = 0; i < sc; ++i) {
            if (entries[i].mode == SK_SCOPE_MODE_LEASE)
                lease_slot[i] = cursor++;
            else
                lease_slot[i] = UINT16_MAX;
        }
    }

    *scopes_out = scopes;
    *locals_out = locals;
    *lease_slot_out = lease_slot;
    *lease_count_out = lease_n;
    return PRODUCT_SKIMG_OK;
}

static int skimg2_init_allocated_scopes(product_skimg2_handle_t *next,
                                        sk_resource_scope_t *scopes,
                                        uint32_t worker_count, int allow_lease,
                                        int is_reload, uint64_t now_ns,
                                        uint64_t new_epoch) {
    uint32_t sc = next->secs[SKIMG2_SEC_SCOPE].count;
    if (sc == 0) return PRODUCT_SKIMG_OK;
    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)next->secs[SKIMG2_SEC_SCOPE].base;
    for (uint32_t i = 0; i < sc; ++i) {
        const skimg_scope_entry_t *e = &entries[i];
        sk_scope_mode_t mode = (allow_lease && e->mode == SK_SCOPE_MODE_LEASE)
            ? SK_SCOPE_MODE_LEASE : SK_SCOPE_MODE_CAS;
        sk_scope_profile_t prof;
        prof.bytes_per_second = e->rate_bps;
        prof.quota_bytes = e->quota_bytes;
        prof.burst_bytes = (uint32_t)e->burst_bytes;
        prof.max_connections = e->max_conns;
        prof.worker_count = worker_count;
        prof.mode = mode;

        int ok;
        if (!is_reload) {
            ok = sk_resource_scope_init(&scopes[i], &prof, now_ns, new_epoch);
        } else {
            ok = sk_resource_scope_init(&scopes[i], &prof, now_ns, new_epoch - 1ULL) &&
                 sk_resource_scope_reload(&scopes[i], &prof, now_ns, new_epoch);
        }
        if (!ok) return PRODUCT_SKIMG_STRIDE;
    }
    return PRODUCT_SKIMG_OK;
}

static int skimg2_slot_publish_internal(product_skimg2_slot_t *slot,
                                        product_skimg2_handle_t *next,
                                        int use_live_clock, uint64_t fixed_now_ns) {
    if (!slot || !next) return PRODUCT_SKIMG_ARGUMENT;
    product_skimg2_slot_collect(slot);
    if (slot->retired) return PRODUCT_SKIMG2_BUSY;
    if (next->epoch != 0) return PRODUCT_SKIMG_ARGUMENT;
    product_skimg2_handle_t *cur = __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE);
    uint64_t ng = next->header->generation;
    uint64_t nr = next->header->revision;
    if (slot->has_published) {
        if (ng < slot->high_generation ||
            (ng == slot->high_generation && nr <= slot->high_revision))
            return PRODUCT_SKIMG_STALE;
    } else if (cur) {
        uint64_t cg = cur->header->generation;
        uint64_t cr = cur->header->revision;
        if (ng < cg || (ng == cg && nr <= cr))
            return PRODUCT_SKIMG_STALE;
    }
    uint64_t new_epoch = slot->published_epoch + 1;
    uint32_t wc = __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE);
    if (!wc) wc = SKIMG2_MAX_WORKERS;

    /* Allocate scope/local tables BEFORE capturing start_ns or mutating slot. */
    sk_resource_scope_t *scopes = NULL;
    sk_resource_local_t *locals = NULL;
    uint16_t *lease_slot = NULL;
    uint32_t lease_n = 0;
    int a_err = skimg2_alloc_handle_scopes(next, wc, slot->allow_scope_lease,
                                           &scopes, &locals, &lease_slot, &lease_n);
    if (a_err != PRODUCT_SKIMG_OK)
        return a_err;

    /* Validate scope profile invariants BEFORE retiring cur so post-retire
     * initialization is infallible and cannot leave cur retired on error. */
    uint32_t next_sc = next->secs[SKIMG2_SEC_SCOPE].count;
    if (next_sc > 0) {
        const skimg_scope_entry_t *entries =
            (const skimg_scope_entry_t *)next->secs[SKIMG2_SEC_SCOPE].base;
        for (uint32_t i = 0; i < next_sc; ++i) {
            if ((entries[i].rate_bps == 0) != (entries[i].burst_bytes == 0) ||
                (entries[i].rate_bps == 0 && entries[i].burst_bytes == 0 &&
                 entries[i].quota_bytes == 0 && entries[i].max_conns == 0) ||
                entries[i].mode > SK_SCOPE_MODE_LEASE ||
                entries[i].burst_bytes > UINT32_MAX) {
                free(lease_slot);
                free(locals);
                free(scopes);
                return PRODUCT_SKIMG_STRIDE;
            }
        }
    }

    /* Retire old handle's scope ledger and drain all in-flight authorizations
     * BEFORE capturing start_ns or exposing next, preventing dual-ledger overlap. */
    if (cur && cur->scope_count > 0) {
        skimg2_scope_retire_and_drain(cur);
    }

    /* Capture monotonic timestamp AFTER draining cur, immediately before swap. */
    uint64_t now_ns = use_live_clock ? product_skimg2_monotonic_ns() : fixed_now_ns;
    int i_err = skimg2_init_allocated_scopes(next, scopes, wc, slot->allow_scope_lease,
                                             slot->has_published ? 1 : 0,
                                             now_ns, new_epoch);
    if (i_err != PRODUCT_SKIMG_OK) {
        if (cur && cur->scope_count > 0)
            atomic_fetch_and_explicit(&cur->scope_state, ~SKIMG2_SCOPE_STATE_CLOSED, memory_order_release);
        free(lease_slot);
        free(locals);
        free(scopes);
        return i_err;
    }

    next->scopes = scopes;
    next->locals = locals;
    next->scope_lease_slot = lease_slot;
    next->scope_count = next_sc;
    next->lease_scope_count = lease_n;
    next->scope_worker_count = wc;
    next->allow_scope_lease = slot->allow_scope_lease;
    next->slot_id = slot->slot_id;
    next->epoch = new_epoch;
    atomic_init(&next->scope_state, 0U);

    slot->high_generation = ng;
    slot->high_revision = nr;
    slot->has_published = 1;
    __atomic_store_n(&slot->published_epoch, new_epoch, __ATOMIC_RELEASE);
    product_skimg2_handle_t *old = __atomic_exchange_n(&slot->current, next, __ATOMIC_SEQ_CST);
    if (old) {
        atomic_fetch_or_explicit(&old->scope_state, SKIMG2_SCOPE_STATE_CLOSED, memory_order_acq_rel);
        slot->retired = old;
        slot->retired_epoch = new_epoch - 1;
        product_skimg2_slot_collect(slot);
    }
    return PRODUCT_SKIMG_OK;
}

int product_skimg2_slot_publish_at(product_skimg2_slot_t *slot,
                                   product_skimg2_handle_t *next,
                                   uint64_t now_ns) {
    return skimg2_slot_publish_internal(slot, next, 0, now_ns);
}

int product_skimg2_slot_publish(product_skimg2_slot_t *slot,
                                product_skimg2_handle_t *next) {
    return skimg2_slot_publish_internal(slot, next, 1, 0);
}

int product_skimg2_slot_clear(product_skimg2_slot_t *slot) {
    if (!slot) return PRODUCT_SKIMG_ARGUMENT;
    product_skimg2_slot_collect(slot);
    if (slot->retired) return PRODUCT_SKIMG2_BUSY;
    product_skimg2_handle_t *cur = __atomic_load_n(&slot->current, __ATOMIC_ACQUIRE);
    if (cur && cur->scope_count > 0) {
        skimg2_scope_retire_and_drain(cur);
    }
    uint64_t new_epoch = slot->published_epoch + 1;
    __atomic_store_n(&slot->published_epoch, new_epoch, __ATOMIC_RELEASE);
    product_skimg2_handle_t *old = __atomic_exchange_n(&slot->current, NULL, __ATOMIC_SEQ_CST);
    if (old) {
        atomic_fetch_or_explicit(&old->scope_state, SKIMG2_SCOPE_STATE_CLOSED, memory_order_acq_rel);
        slot->retired = old;
        slot->retired_epoch = new_epoch - 1;
        product_skimg2_slot_collect(slot);
    }
    return PRODUCT_SKIMG_OK;
}

void product_skimg2_slot_destroy(product_skimg2_slot_t *slot) {
    if (!slot) return;
    product_skimg2_handle_t *cur = __atomic_exchange_n(&slot->current, NULL, __ATOMIC_SEQ_CST);
    if (cur) product_skimg2_release(cur);
    if (slot->retired) {
        product_skimg2_release(slot->retired);
        slot->retired = NULL;
    }
}

const product_skimg2_handle_t *product_skimg2_window_pin(
    product_skimg2_slot_t *slot, uint32_t worker_index) {
    uint32_t wc = slot ? __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE) : 0U;
    if (!slot || worker_index >= wc || worker_index >= SKIMG2_MAX_WORKERS)
        return NULL;
    /* Announce conservative epoch <= current published_epoch before loading current.
     * Using 1 before reading published_epoch guarantees any concurrent retirement
     * sees a non-zero pin <= retired_epoch until we refine or unpin. */
    __atomic_store_n(&slot->pins[worker_index].pinned_epoch, 1ULL, __ATOMIC_SEQ_CST);
    const product_skimg2_handle_t *h = __atomic_load_n(&slot->current, __ATOMIC_SEQ_CST);
    if (!h) {
        __atomic_store_n(&slot->pins[worker_index].pinned_epoch, 0ULL, __ATOMIC_RELEASE);
        return NULL;
    }
    __atomic_store_n(&slot->pins[worker_index].pinned_epoch, h->epoch, __ATOMIC_RELEASE);
    return h;
}

void product_skimg2_window_unpin(product_skimg2_slot_t *slot,
                                 uint32_t worker_index) {
    uint32_t wc = slot ? __atomic_load_n(&slot->worker_count, __ATOMIC_ACQUIRE) : 0U;
    if (!slot || worker_index >= wc || worker_index >= SKIMG2_MAX_WORKERS)
        return;
    __atomic_store_n(&slot->pins[worker_index].pinned_epoch, 0ULL, __ATOMIC_RELEASE);
}

uint32_t product_skimg2_scope_count(const product_skimg2_handle_t *h) {
    return h ? h->secs[SKIMG2_SEC_SCOPE].count : 0;
}

uint32_t product_skimg2_scope_find(const product_skimg2_handle_t *h, uint32_t scope_id) {
    if (scope_id == 0) return SKIMG2_NO_SCOPE;
    if (!h) return SKIMG2_INVALID_SCOPE;
    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)h->secs[SKIMG2_SEC_SCOPE].base;
    uint32_t lo = 0, hi = h->secs[SKIMG2_SEC_SCOPE].count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (entries[mid].scope_id == scope_id) return mid;
        if (entries[mid].scope_id < scope_id) lo = mid + 1;
        else hi = mid;
    }
    return SKIMG2_INVALID_SCOPE;
}

uint32_t product_skimg2_scope_id_at(const product_skimg2_handle_t *h, uint32_t scope_idx) {
    if (!h || scope_idx >= h->secs[SKIMG2_SEC_SCOPE].count) return 0;
    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)h->secs[SKIMG2_SEC_SCOPE].base;
    return entries[scope_idx].scope_id;
}

uint32_t product_skimg2_scope_max_conns(const product_skimg2_handle_t *h, uint32_t scope_idx) {
    if (!h || scope_idx >= h->secs[SKIMG2_SEC_SCOPE].count) return 0;
    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)h->secs[SKIMG2_SEC_SCOPE].base;
    return entries[scope_idx].max_conns;
}

uint64_t product_skimg2_scope_quota_bytes(const product_skimg2_handle_t *h, uint32_t scope_idx) {
    if (!h || scope_idx >= h->secs[SKIMG2_SEC_SCOPE].count) return 0;
    const skimg_scope_entry_t *entries =
        (const skimg_scope_entry_t *)h->secs[SKIMG2_SEC_SCOPE].base;
    return entries[scope_idx].quota_bytes;
}

uint64_t product_skimg2_snapshot_hash(const product_skimg2_handle_t *h) {
    if (!h) return 0;
    uint64_t gen = product_skimg2_generation(h);
    uint64_t rev = product_skimg2_revision(h);
    uint64_t ep = product_skimg2_epoch(h);
    uint64_t crc = product_skimg2_file_crc32(h);
    uint64_t shash = (gen * 0x9e3779b97f4a7c15ULL) ^ (rev * 0xbf58476d1ce4e5b9ULL)
                   ^ (ep * 0x94d049bb133111ebULL) ^ crc;
    return shash ? shash : 1ULL;
}

int product_skimg2_scope_handle_allow_lease(const product_skimg2_handle_t *h) {
    return h ? (int)h->allow_scope_lease : 0;
}

sk_scope_result_t product_skimg2_scope_admit(const product_skimg2_handle_t *h,
                                             uint32_t scope_idx,
                                             uint32_t worker_index,
                                             uint64_t now_ns,
                                             uint32_t bytes) {
    if (scope_idx == SKIMG2_NO_SCOPE)
        return SK_SCOPE_ALLOW;
    if (!h || !h->scopes || h->epoch == 0 || scope_idx >= h->scope_count ||
        worker_index >= h->scope_worker_count)
        return SK_SCOPE_INVALID;
    product_skimg2_handle_t *hm = (product_skimg2_handle_t *)h;
    if (!skimg2_scope_enter(hm))
        return SK_SCOPE_RETIRED;
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
    product_skimg2_inflight_hook_t hk =
        atomic_load_explicit(&skimg2_test_inflight_hook, memory_order_acquire);
    if (hk) hk(h, atomic_load_explicit(&skimg2_test_inflight_ctx, memory_order_acquire));
#endif
    sk_resource_scope_t *sc = &hm->scopes[scope_idx];
    sk_resource_local_t *loc = NULL;
    if (hm->locals && hm->scope_lease_slot && hm->scope_lease_slot[scope_idx] != UINT16_MAX) {
        uint16_t lslot = hm->scope_lease_slot[scope_idx];
        loc = &hm->locals[(size_t)worker_index * (size_t)hm->lease_scope_count + lslot];
    }
    sk_scope_result_t res = sk_resource_scope_admit(sc, loc, now_ns, bytes, hm->epoch);
    skimg2_scope_leave(hm);
    return res;
}

sk_scope_result_t product_skimg2_scope_open(const product_skimg2_handle_t *h,
                                            uint32_t scope_idx,
                                            product_skimg2_scope_binding_t *binding) {
    if (!binding || binding->active) return SK_SCOPE_INVALID;
    if (scope_idx == SKIMG2_NO_SCOPE)
        return SK_SCOPE_ALLOW;
    if (!h || !h->scopes || h->epoch == 0 || scope_idx >= h->scope_count)
        return SK_SCOPE_INVALID;
    product_skimg2_handle_t *hm = (product_skimg2_handle_t *)h;
    if (!skimg2_scope_enter(hm))
        return SK_SCOPE_RETIRED;
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
    product_skimg2_inflight_hook_t hk =
        atomic_load_explicit(&skimg2_test_inflight_hook, memory_order_acquire);
    if (hk) hk(h, atomic_load_explicit(&skimg2_test_inflight_ctx, memory_order_acquire));
#endif
    sk_scope_result_t res = sk_resource_scope_open(&hm->scopes[scope_idx], hm->epoch);
    if (res == SK_SCOPE_ALLOW && hm->scopes[scope_idx].profile.max_connections != 0) {
        binding->slot_id = hm->slot_id;
        binding->epoch = hm->epoch;
        binding->scope_idx = scope_idx;
        binding->active = 1;
    }
    skimg2_scope_leave(hm);
    return res;
}

void product_skimg2_scope_close(const product_skimg2_handle_t *h,
                                product_skimg2_scope_binding_t *binding) {
    if (!binding || !binding->active || !h || !h->scopes) return;
    /* Wrong slot: preserve binding untouched so caller can still close against its real slot! */
    if (binding->slot_id == 0 || h->slot_id != binding->slot_id)
        return;
    uint64_t ep = binding->epoch;
    uint32_t idx = binding->scope_idx;
    memset(binding, 0, sizeof(*binding)); /* Exactly-once consumption for matching slot */
    if (ep != 0 && h->epoch == ep && idx < h->scope_count)
        sk_resource_scope_close(&h->scopes[idx], ep);
}

void product_skimg2_scope_release_worker_leases(const product_skimg2_handle_t *h,
                                                uint32_t worker_index,
                                                uint64_t now_ns) {
    if (!h || !h->scopes || !h->locals || !h->scope_lease_slot ||
        worker_index >= h->scope_worker_count)
        return;
    size_t base = (size_t)worker_index * (size_t)h->lease_scope_count;
    for (uint32_t i = 0; i < h->scope_count; ++i) {
        uint16_t lslot = h->scope_lease_slot[i];
        if (lslot != UINT16_MAX)
            sk_resource_local_release(&h->scopes[i], &h->locals[base + lslot], now_ns);
    }
}

/* ============================================================================
 * Multi-Membership Lookups & Full-Semantics Scalar Evaluator
 * ============================================================================ */

static void insert_set_sorted(uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                              uint32_t *count, uint8_t *overflow, uint32_t id) {
    uint32_t n = *count;
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (sets[mid] == id) return;
        if (sets[mid] < id) lo = mid + 1;
        else hi = mid;
    }
    if (n >= SKIMG2_MAX_ACCUM_SETS) {
        if (overflow) *overflow = 1;
        return;
    }
    if (lo < n) memmove(&sets[lo + 1], &sets[lo], (n - lo) * sizeof(uint32_t));
    sets[lo] = id;
    *count = n + 1;
}

static int set_contains(const uint32_t *sets, uint32_t count, uint32_t id) {
    uint32_t lo = 0, hi = count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        if (sets[mid] == id) return 1;
        if (sets[mid] < id) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

static void append_set_vec(const product_skimg2_handle_t *h, uint32_t vec_idx,
                           uint32_t sets[SKIMG2_MAX_ACCUM_SETS], uint32_t *count,
                           uint8_t *overflow) {
    if (vec_idx == SKIMG2_NO_SET_VEC) return;
    const skimg2_set_vec_t *vecs = (const skimg2_set_vec_t *)h->secs[SKIMG2_SEC_SET_VEC].base;
    const uint32_t *ids = (const uint32_t *)h->secs[SKIMG2_SEC_SET_IDS].base;
    uint32_t first = vecs[vec_idx].first_id;
    uint32_t n = vecs[vec_idx].id_count;
    for (uint32_t i = 0; i < n; ++i)
        insert_set_sorted(sets, count, overflow, ids[first + i]);
}

static uint32_t collect_domain_sets_ex(const product_skimg2_handle_t *h,
                                       const char *domain, size_t len,
                                       uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                       uint32_t *service_id_out,
                                       uint8_t *overflow_out,
                                       int use_index) {
    if (service_id_out) *service_id_out = 0;
    if (overflow_out) *overflow_out = 0;
    if (!h || !domain || !len || len > SKIMG2_MAX_NAME + 1) return 0;
    if (domain[len - 1] == '.') --len;
    if (!len || len > SKIMG2_MAX_NAME) return 0;
    uint8_t key[SKIMG2_MAX_NAME];
    size_t n = 0;
    for (size_t end = len;;) {
        size_t start = end;
        while (start && domain[start - 1] != '.') --start;
        if (start == end) return 0;
        if (n) key[n++] = '.';
        for (size_t i = start; i < end; ++i) {
            uint8_t c = (uint8_t)domain[i];
            key[n++] = ('A' <= c && c <= 'Z') ? (uint8_t)(c + ('a' - 'A')) : c;
        }
        if (!start) break;
        end = start - 1;
    }
    if (!valid_domain_v2(key, n)) return 0;

    const skimg2_domain_t *rows = (const skimg2_domain_t *)h->secs[SKIMG2_SEC_DOMAIN].base;
    uint32_t row_count = h->secs[SKIMG2_SEC_DOMAIN].count;
    if (!row_count) return 0;
    const uint8_t *strs = h->secs[SKIMG2_SEC_STRINGS].base;
    size_t full_len = n;
    uint32_t out_count = 0;
    uint32_t svc = 0;

    while (n) {
        uint32_t lo = 0, hi = row_count;
        if (use_index) {
            uint32_t bid = dom_bucket_id(key, n);
            lo = h->aux.dom_starts[bid];
            hi = h->aux.dom_starts[bid + 1];
            if (lo >= hi || !bloom_maybe_has(&h->aux.dom_bloom, hash_bytes64(key, n))) {
                while (n && key[--n] != '.') {}
                continue;
            }
        }
        uint32_t b_lo = lo, b_hi = hi;
        while (lo < hi) {
            uint32_t mid = (lo + hi) >> 1;
            const skimg2_domain_t *r = &rows[mid];
            int cmp = key_cmp(strs + r->name_off, r->name_len, key, n);
            if (cmp == 0) {
                /* Up to 2 adjacent rows may share the same reversed domain key:
                 * SUFFIX (flags=0) followed by EXACT (flags=SKIMG2_DOMAIN_FLAG_EXACT). */
                uint32_t start = mid;
                if (start > b_lo) {
                    const skimg2_domain_t *prev = &rows[start - 1];
                    if (key_cmp(strs + prev->name_off, prev->name_len, key, n) == 0)
                        start--;
                }
                for (uint32_t j = start; j < b_hi && j <= start + 1; ++j) {
                    const skimg2_domain_t *row = &rows[j];
                    if (j != mid && key_cmp(strs + row->name_off, row->name_len, key, n) != 0)
                        break;
                    if ((row->flags & SKIMG2_DOMAIN_FLAG_EXACT) == 0 || n == full_len) {
                        append_set_vec(h, row->set_vec_idx, sets, &out_count, overflow_out);
                        if (svc == 0) svc = row->service_id;
                    }
                }
                break;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
        while (n && key[--n] != '.') {}
    }
    if (service_id_out) *service_id_out = svc;
    return out_count;
}

uint32_t product_skimg2_collect_domain_sets(const product_skimg2_handle_t *h,
                                            const char *domain, size_t len,
                                            uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                            uint32_t *service_id_out) {
    return collect_domain_sets_ex(h, domain, len, sets, service_id_out, NULL, 1);
}

static uint32_t collect_ip4_sets_ex(const product_skimg2_handle_t *h,
                                    const uint8_t addr[4],
                                    uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                    uint16_t *geo_out, uint8_t *overflow_out,
                                    int use_index) {
    if (geo_out) *geo_out = 0;
    if (overflow_out) *overflow_out = 0;
    skimg2_table_t t = h->secs[SKIMG2_SEC_IP4];
    if (!t.count) return 0;
    const skimg2_ip4_t *rows = (const skimg2_ip4_t *)t.base;
    const skimg2_prefix_index_t *idx = &h->v4;
    uint32_t out_count = 0;
    uint16_t geo = 0;
    uint32_t end = t.count;
    if (!use_index) {
        uint8_t key[4];
        memcpy(key, addr, 4);
        for (uint32_t g = idx->count; g; --g) {
            uint32_t lo = idx->starts[g - 1], hi = end;
            end = lo;
            uint8_t prefix = rows[lo].prefix_len;
            mask_ip(key, 4, prefix);
            while (lo < hi) {
                uint32_t mid = (lo + hi) >> 1;
                int cmp = memcmp(rows[mid].net, key, 4);
                if (cmp == 0) {
                    append_set_vec(h, rows[mid].set_vec_idx, sets, &out_count, overflow_out);
                    if (geo == 0) geo = rows[mid].geo_or_tag;
                    break;
                }
                if (cmp < 0) lo = mid + 1;
                else hi = mid;
            }
        }
        if (geo_out) *geo_out = geo;
        return out_count;
    }
    uint32_t addr_be = load_be32(addr);
    for (uint32_t g = idx->count; g; --g) {
        uint32_t lo = idx->starts[g - 1], hi = end;
        end = lo;
        uint8_t prefix = rows[lo].prefix_len;
        uint32_t key_be = mask_be32(addr_be, prefix);
        if (!bloom_maybe_has(&h->aux.ip4_bloom, hash_ip4_prefix(key_be, prefix)))
            continue;
        while (lo < hi) {
            uint32_t mid = (lo + hi) >> 1;
            uint32_t row_be = load_be32(rows[mid].net);
            if (row_be == key_be) {
                append_set_vec(h, rows[mid].set_vec_idx, sets, &out_count, overflow_out);
                if (geo == 0) geo = rows[mid].geo_or_tag;
                break;
            }
            if (row_be < key_be) lo = mid + 1;
            else hi = mid;
        }
    }
    if (geo_out) *geo_out = geo;
    return out_count;
}

static uint32_t collect_ip6_sets_ex(const product_skimg2_handle_t *h,
                                    const uint8_t addr[16],
                                    uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                    uint16_t *geo_out, uint8_t *overflow_out,
                                    int use_index) {
    if (geo_out) *geo_out = 0;
    if (overflow_out) *overflow_out = 0;
    skimg2_table_t t = h->secs[SKIMG2_SEC_IP6];
    if (!t.count) return 0;
    const skimg2_ip6_t *rows = (const skimg2_ip6_t *)t.base;
    const skimg2_prefix_index_t *idx = &h->v6;
    uint8_t key[16];
    memcpy(key, addr, 16);
    uint32_t out_count = 0;
    uint16_t geo = 0;
    uint32_t end = t.count;
    for (uint32_t g = idx->count; g; --g) {
        uint32_t lo = idx->starts[g - 1], hi = end;
        end = lo;
        uint8_t prefix = rows[lo].prefix_len;
        mask_ip(key, 16, prefix);
        if (use_index && !bloom_maybe_has(&h->aux.ip6_bloom, hash_ip6_prefix(key, prefix)))
            continue;
        while (lo < hi) {
            uint32_t mid = (lo + hi) >> 1;
            int cmp = memcmp(rows[mid].net, key, 16);
            if (cmp == 0) {
                append_set_vec(h, rows[mid].set_vec_idx, sets, &out_count, overflow_out);
                if (geo == 0) geo = rows[mid].geo_or_tag;
                break;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
    }
    if (geo_out) *geo_out = geo;
    return out_count;
}

uint32_t product_skimg2_collect_ip4_sets(const product_skimg2_handle_t *h,
                                         const uint8_t addr[4],
                                         uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                         uint16_t *geo_out) {
    if (!h || !addr) { if (geo_out) *geo_out = 0; return 0; }
    return collect_ip4_sets_ex(h, addr, sets, geo_out, NULL, 1);
}

uint32_t product_skimg2_collect_ip6_sets(const product_skimg2_handle_t *h,
                                         const uint8_t addr[16],
                                         uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                         uint16_t *geo_out) {
    if (!h || !addr) { if (geo_out) *geo_out = 0; return 0; }
    return collect_ip6_sets_ex(h, addr, sets, geo_out, NULL, 1);
}

enum { TRI_FALSE = 0, TRI_TRUE = 1, TRI_UNKNOWN = 2 };

typedef struct {
    const product_skimg2_handle_t *h;
    const product_skimg2_packet_t *pkt;
    product_skimg2_eval_result_t *out;
    uint32_t dom_sets[SKIMG2_MAX_ACCUM_SETS];
    uint32_t src_sets[SKIMG2_MAX_ACCUM_SETS];
    uint32_t dst_sets[SKIMG2_MAX_ACCUM_SETS];
    uint32_t dom_count, src_count, dst_count;
    uint8_t dom_overflow, src_overflow, dst_overflow;
    uint8_t dom_loaded, src_loaded, dst_loaded;
    uint8_t use_index;
} eval_ctx_t;

static inline void ensure_dom_sets(eval_ctx_t *ctx) {
    if (ctx->dom_loaded) return;
    ctx->dom_loaded = 1;
    const product_skimg2_packet_t *pkt = ctx->pkt;
    if (pkt->domain_available && pkt->domain && pkt->domain_len) {
        ctx->dom_count = collect_domain_sets_ex(
            ctx->h, pkt->domain, pkt->domain_len, ctx->dom_sets,
            &ctx->out->service_id, &ctx->dom_overflow, ctx->use_index);
    }
}

static inline void ensure_src_ip_sets(eval_ctx_t *ctx) {
    if (ctx->src_loaded) return;
    ctx->src_loaded = 1;
    const product_skimg2_packet_t *pkt = ctx->pkt;
    if (pkt->family == 4) {
        ctx->src_count = collect_ip4_sets_ex(
            ctx->h, pkt->src_addr, ctx->src_sets,
            &ctx->out->src_geo_or_tag, &ctx->src_overflow, ctx->use_index);
    } else if (pkt->family == 6) {
        ctx->src_count = collect_ip6_sets_ex(
            ctx->h, pkt->src_addr, ctx->src_sets,
            &ctx->out->src_geo_or_tag, &ctx->src_overflow, ctx->use_index);
    }
}

static inline void ensure_dst_ip_sets(eval_ctx_t *ctx) {
    if (ctx->dst_loaded) return;
    ctx->dst_loaded = 1;
    const product_skimg2_packet_t *pkt = ctx->pkt;
    if (pkt->family == 4) {
        ctx->dst_count = collect_ip4_sets_ex(
            ctx->h, pkt->dst_addr, ctx->dst_sets,
            &ctx->out->dst_geo_or_tag, &ctx->dst_overflow, ctx->use_index);
    } else if (pkt->family == 6) {
        ctx->dst_count = collect_ip6_sets_ex(
            ctx->h, pkt->dst_addr, ctx->dst_sets,
            &ctx->out->dst_geo_or_tag, &ctx->dst_overflow, ctx->use_index);
    }
}

static int eval_pred_step(const uint8_t *b, size_t *pos, eval_ctx_t *ctx,
                          uint8_t *out_dom_unk) {
    const product_skimg2_packet_t *pkt = ctx->pkt;
    uint8_t op = b[(*pos)++];
    *out_dom_unk = 0;
    switch (op) {
    case SKIMG2_OP_TRUE:
        return TRI_TRUE;
    case SKIMG2_OP_AND: {
        uint8_t n = b[(*pos)++];
        int acc = TRI_TRUE;
        uint8_t any_dom_unk = 0;
        for (uint8_t i = 0; i < n; ++i) {
            uint8_t sub_dom = 0;
            int v = eval_pred_step(b, pos, ctx, &sub_dom);
            if (v == TRI_UNKNOWN && sub_dom) any_dom_unk = 1;
            if (acc == TRI_FALSE || v == TRI_FALSE) acc = TRI_FALSE;
            else if (acc == TRI_TRUE && v == TRI_TRUE) acc = TRI_TRUE;
            else acc = TRI_UNKNOWN;
        }
        *out_dom_unk = (acc == TRI_UNKNOWN) ? any_dom_unk : 0;
        return acc;
    }
    case SKIMG2_OP_OR: {
        uint8_t n = b[(*pos)++];
        int acc = TRI_FALSE;
        uint8_t any_dom_unk = 0;
        for (uint8_t i = 0; i < n; ++i) {
            uint8_t sub_dom = 0;
            int v = eval_pred_step(b, pos, ctx, &sub_dom);
            if (v == TRI_UNKNOWN && sub_dom) any_dom_unk = 1;
            if (acc == TRI_TRUE || v == TRI_TRUE) acc = TRI_TRUE;
            else if (acc == TRI_FALSE && v == TRI_FALSE) acc = TRI_FALSE;
            else acc = TRI_UNKNOWN;
        }
        *out_dom_unk = (acc == TRI_UNKNOWN) ? any_dom_unk : 0;
        return acc;
    }
    case SKIMG2_OP_NOT: {
        uint8_t sub_dom = 0;
        int v = eval_pred_step(b, pos, ctx, &sub_dom);
        if (v == TRI_UNKNOWN) {
            *out_dom_unk = sub_dom;
            return TRI_UNKNOWN;
        }
        return v == TRI_TRUE ? TRI_FALSE : TRI_TRUE;
    }
    case SKIMG2_OP_FAMILY: {
        uint8_t f = b[(*pos)++];
        return pkt->family == 0 ? TRI_UNKNOWN : (pkt->family == f ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_PROTOCOL: {
        uint8_t p = b[(*pos)++];
        return pkt->protocol == 0 ? TRI_UNKNOWN : (pkt->protocol == p ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_DIRECTION: {
        uint8_t d = b[(*pos)++];
        return pkt->direction == 0 ? TRI_UNKNOWN : (pkt->direction == d ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_NETWORK_CTX: {
        uint32_t v; memcpy(&v, b + *pos, 4); *pos += 4;
        return !pkt->network_ctx_known ? TRI_UNKNOWN : (pkt->network_ctx == v ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_IFINDEX: {
        uint32_t v; memcpy(&v, b + *pos, 4); *pos += 4;
        return !pkt->ifindex_known ? TRI_UNKNOWN : (pkt->ifindex == v ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_SRC_CIDR4: {
        const uint8_t *net = b + *pos;
        uint8_t pfx = b[*pos + 4];
        *pos += 5;
        if (pkt->family == 0) return TRI_UNKNOWN;
        if (pkt->family != 4) return TRI_FALSE;
        return skimg2_cidr4_match(pkt->src_addr, net, pfx) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_DST_CIDR4: {
        const uint8_t *net = b + *pos;
        uint8_t pfx = b[*pos + 4];
        *pos += 5;
        if (pkt->family == 0) return TRI_UNKNOWN;
        if (pkt->family != 4) return TRI_FALSE;
        return skimg2_cidr4_match(pkt->dst_addr, net, pfx) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_SRC_CIDR6: {
        const uint8_t *net = b + *pos;
        uint8_t pfx = b[*pos + 16];
        *pos += 17;
        if (pkt->family == 0) return TRI_UNKNOWN;
        if (pkt->family != 6) return TRI_FALSE;
        return skimg2_cidr6_match(pkt->src_addr, net, pfx) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_DST_CIDR6: {
        const uint8_t *net = b + *pos;
        uint8_t pfx = b[*pos + 16];
        *pos += 17;
        if (pkt->family == 0) return TRI_UNKNOWN;
        if (pkt->family != 6) return TRI_FALSE;
        return skimg2_cidr6_match(pkt->dst_addr, net, pfx) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_SRC_PORT_RANGE: {
        uint16_t lo, hi;
        memcpy(&lo, b + *pos, 2); memcpy(&hi, b + *pos + 2, 2);
        *pos += 4;
        if (!pkt->ports_available) return TRI_UNKNOWN;
        return (pkt->src_port >= lo && pkt->src_port <= hi) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_DST_PORT_RANGE: {
        uint16_t lo, hi;
        memcpy(&lo, b + *pos, 2); memcpy(&hi, b + *pos + 2, 2);
        *pos += 4;
        if (!pkt->ports_available) return TRI_UNKNOWN;
        return (pkt->dst_port >= lo && pkt->dst_port <= hi) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_CT_STATE: {
        uint8_t s = b[(*pos)++];
        return !pkt->ct_state_known ? TRI_UNKNOWN : (pkt->ct_state == s ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_FLOW_DIRECTION: {
        uint8_t d = b[(*pos)++];
        return !pkt->flow_direction_known ? TRI_UNKNOWN : (pkt->flow_direction == d ? TRI_TRUE : TRI_FALSE);
    }
    case SKIMG2_OP_APP_PROTOCOL: {
        uint16_t id; memcpy(&id, b + *pos, 2); *pos += 2;
        if (!pkt->protocol_set_known) return TRI_UNKNOWN;
        return (id < 64 && ((pkt->protocol_set >> id) & 1ULL)) ? TRI_TRUE : TRI_FALSE;
    }
    case SKIMG2_OP_SNI_ABSENT:
        if (pkt->sni_result == 0) {
            *out_dom_unk = 1;
            return TRI_UNKNOWN;
        }
        return pkt->sni_result == 2 ? TRI_TRUE : TRI_FALSE;
    case SKIMG2_OP_DOMAIN_SET: {
        uint32_t id; memcpy(&id, b + *pos, 4); *pos += 4;
        if (!pkt->domain_available) {
            *out_dom_unk = 1;
            return TRI_UNKNOWN;
        }
        ensure_dom_sets(ctx);
        if (set_contains(ctx->dom_sets, ctx->dom_count, id)) return TRI_TRUE;
        return ctx->dom_overflow ? TRI_UNKNOWN : TRI_FALSE;
    }
    case SKIMG2_OP_SRC_IP_SET: {
        uint32_t id; memcpy(&id, b + *pos, 4); *pos += 4;
        if (pkt->family != 4 && pkt->family != 6) return TRI_UNKNOWN;
        ensure_src_ip_sets(ctx);
        if (set_contains(ctx->src_sets, ctx->src_count, id)) return TRI_TRUE;
        return ctx->src_overflow ? TRI_UNKNOWN : TRI_FALSE;
    }
    case SKIMG2_OP_DST_IP_SET: {
        uint32_t id; memcpy(&id, b + *pos, 4); *pos += 4;
        if (pkt->family != 4 && pkt->family != 6) return TRI_UNKNOWN;
        ensure_dst_ip_sets(ctx);
        if (set_contains(ctx->dst_sets, ctx->dst_count, id)) return TRI_TRUE;
        return ctx->dst_overflow ? TRI_UNKNOWN : TRI_FALSE;
    }
    default:
        return TRI_FALSE;
    }
}

static skimg2_action_t default_action(const product_skimg2_handle_t *h) {
    skimg2_action_t a;
    memset(&a, 0, sizeof(a));
    if (h->header->default_action_idx != SKIMG2_NO_DEFAULT_ACTION) {
        const skimg2_action_t *acts = (const skimg2_action_t *)h->secs[SKIMG2_SEC_ACTION].base;
        a = acts[h->header->default_action_idx];
        a.visibility_mask |= h->header->default_visibility_mask;
    } else {
        a.access = SKIMG2_ACCESS_ALLOW;
        a.visibility_mask = h->header->default_visibility_mask;
    }
    return a;
}

static int find_bind_index(const product_skimg2_handle_t *h, uint32_t kind, uint64_t id,
                           uint32_t *idx_out) {
    const skimg2_bind_t *rows = (const skimg2_bind_t *)h->secs[SKIMG2_SEC_BIND].base;
    uint32_t lo = 0, hi = h->secs[SKIMG2_SEC_BIND].count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        const skimg2_bind_t *b = &rows[mid];
        if (b->subject_kind < kind || (b->subject_kind == kind && b->subject_id < id))
            lo = mid + 1;
        else if (b->subject_kind > kind || b->subject_id > id)
            hi = mid;
        else {
            if (idx_out) *idx_out = mid;
            return 1;
        }
    }
    return 0;
}

int product_skimg2_packet_may_touch_scope(const product_skimg2_handle_t *h,
                                          int uid_known, uint32_t uid,
                                          int net_ctx_known, uint32_t net_ctx,
                                          int ifindex_known, uint32_t ifindex) {
    (void)net_ctx_known;
    (void)net_ctx;
    (void)ifindex_known;
    (void)ifindex;
    if (!h || h->secs[SKIMG2_SEC_SCOPE].count == 0) return 0;
    if (h->aux.default_has_scope || h->aux.any_subject_has_scope ||
        h->aux.any_other_subject_has_scope)
        return 1;
    if (h->aux.any_uid_bind_has_scope) {
        if (!uid_known) return 1;
        uint32_t bidx = 0;
        if (find_bind_index(h, SKIMG2_SUBJECT_APP, (uint64_t)uid, &bidx) &&
            h->aux.bind_has_scope && h->aux.bind_has_scope[bidx])
            return 1;
    }
    return 0;
}

int product_skimg2_subjects_may_touch_scope(const product_skimg2_handle_t *h,
                                            const uint32_t *kinds,
                                            const uint64_t *ids,
                                            uint32_t count,
                                            int local_uid_unknown) {
    if (!h || h->secs[SKIMG2_SEC_SCOPE].count == 0) return 0;
    if (h->aux.default_has_scope || h->aux.any_subject_has_scope)
        return 1;
    if (h->aux.any_uid_bind_has_scope && local_uid_unknown)
        return 1;
    if (h->aux.any_other_subject_has_scope && count == 0)
        return 1;
    if (!kinds || !ids || !h->aux.bind_has_scope)
        return (h->aux.any_uid_bind_has_scope || h->aux.any_other_subject_has_scope) ? 1 : 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t bidx = 0;
        if (find_bind_index(h, kinds[i], ids[i], &bidx) && h->aux.bind_has_scope[bidx])
            return 1;
    }
    return 0;
}

static int find_bind(const product_skimg2_handle_t *h, uint32_t kind, uint64_t id,
                     uint32_t *cur_out, uint32_t *end_out) {
    const skimg2_bind_t *rows = (const skimg2_bind_t *)h->secs[SKIMG2_SEC_BIND].base;
    uint32_t lo = 0, hi = h->secs[SKIMG2_SEC_BIND].count;
    while (lo < hi) {
        uint32_t mid = (lo + hi) >> 1;
        const skimg2_bind_t *b = &rows[mid];
        if (b->subject_kind < kind || (b->subject_kind == kind && b->subject_id < id))
            lo = mid + 1;
        else if (b->subject_kind > kind || b->subject_id > id)
            hi = mid;
        else {
            *cur_out = b->first_ref;
            *end_out = b->first_ref + b->ref_count;
            return b->ref_count > 0;
        }
    }
    return 0;
}

static void skimg2_eval_impl(const product_skimg2_handle_t *h,
                             const product_skimg2_packet_t *pkt,
                             product_skimg2_eval_result_t *out,
                             int use_index) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!h || !pkt) return;

    eval_ctx_t ctx;
    ctx.h = h;
    ctx.pkt = pkt;
    ctx.out = out;
    ctx.dom_count = 0; ctx.src_count = 0; ctx.dst_count = 0;
    ctx.dom_overflow = 0; ctx.src_overflow = 0; ctx.dst_overflow = 0;
    ctx.dom_loaded = 0; ctx.src_loaded = 0; ctx.dst_loaded = 0;
    ctx.use_index = (uint8_t)(use_index != 0);

    /* Unindexed scalar oracle always eagerly evaluates domain/IP tables.
     * Indexed evaluator skips metadata lookups unless caller needs them AND
     * the image carries non-zero metadata; predicates still trigger lazy load. */
    if (!use_index) {
        if (pkt->domain_available && pkt->domain && pkt->domain_len)
            ensure_dom_sets(&ctx);
        if (pkt->family == 4 || pkt->family == 6) {
            ensure_src_ip_sets(&ctx);
            ensure_dst_ip_sets(&ctx);
        }
    } else if (!pkt->skip_metadata) {
        if (h->aux.has_domain_service_id &&
            pkt->domain_available && pkt->domain && pkt->domain_len) {
            ensure_dom_sets(&ctx);
        }
        if ((pkt->family == 4 && h->aux.has_ip4_geo_tag) ||
            (pkt->family == 6 && h->aux.has_ip6_geo_tag)) {
            ensure_src_ip_sets(&ctx);
            ensure_dst_ip_sets(&ctx);
        }
    }

    uint32_t curs[SKIMG2_MAX_SUBJECTS];
    uint32_t ends[SKIMG2_MAX_SUBJECTS];
    uint32_t n_curs = 0;
    uint32_t n_subs = pkt->subject_count > SKIMG2_MAX_SUBJECTS ? SKIMG2_MAX_SUBJECTS : pkt->subject_count;
    for (uint32_t i = 0; i < n_subs; ++i) {
        uint32_t c, e;
        if (find_bind(h, pkt->subjects[i].kind, pkt->subjects[i].id, &c, &e)) {
            curs[n_curs] = c;
            ends[n_curs] = e;
            n_curs++;
        }
    }

    const uint32_t *refs = (const uint32_t *)h->secs[SKIMG2_SEC_RULE_REF].base;
    const skimg2_rule_t *rules = (const skimg2_rule_t *)h->secs[SKIMG2_SEC_RULE].base;
    const skimg2_action_t *actions = (const skimg2_action_t *)h->secs[SKIMG2_SEC_ACTION].base;
    const uint8_t *preds = h->secs[SKIMG2_SEC_PRED_BYTES].base;
    const skimg2_rule_fast_t *rfast = (use_index && h->aux.rule_fast) ? h->aux.rule_fast : NULL;
    uint32_t rfast_count = rfast ? h->aux.rule_fast_count : 0;
    int saw_higher_defer = 0;
    int saw_shadow_defer = 0;
    int saw_domain_unknown = 0;

    for (;;) {
        uint32_t min_ridx;
        if (use_index && n_curs == 1) {
            if (curs[0] >= ends[0]) break;
            min_ridx = refs[curs[0]++];
        } else if (use_index && n_curs == 2) {
            int a_ok = curs[0] < ends[0];
            int b_ok = curs[1] < ends[1];
            if (!a_ok && !b_ok) break;
            if (a_ok && b_ok) {
                uint32_t ra = refs[curs[0]], rb = refs[curs[1]];
                if (ra < rb) { min_ridx = ra; curs[0]++; }
                else if (rb < ra) { min_ridx = rb; curs[1]++; }
                else { min_ridx = ra; curs[0]++; curs[1]++; }
            } else if (a_ok) {
                min_ridx = refs[curs[0]++];
            } else {
                min_ridx = refs[curs[1]++];
            }
        } else {
            min_ridx = UINT32_MAX;
            for (uint32_t i = 0; i < n_curs; ++i) {
                if (curs[i] < ends[i]) {
                    uint32_t ridx = refs[curs[i]];
                    if (ridx < min_ridx) min_ridx = ridx;
                }
            }
            if (min_ridx == UINT32_MAX) break;
            for (uint32_t i = 0; i < n_curs; ++i) {
                if (curs[i] < ends[i] && refs[curs[i]] == min_ridx) curs[i]++;
            }
        }

        const skimg2_rule_fast_t *rf = (min_ridx < rfast_count) ? &rfast[min_ridx] : NULL;
        uint8_t r_pos, r_mode;
        if (rf) {
            r_pos = (rf->flags & SKIMG2_RFAST_POS_POST) ? SKIMG2_POS_POST : SKIMG2_POS_PRE;
            r_mode = (rf->flags & SKIMG2_RFAST_SHADOW) ? SKIMG2_MODE_SHADOW : SKIMG2_MODE_ENFORCE;
        } else {
            r_pos = rules[min_ridx].position;
            r_mode = rules[min_ridx].mode;
        }

        if (pkt->position == SKIMG2_POS_PRE && r_pos == SKIMG2_POS_POST) {
            if (r_mode == SKIMG2_MODE_ENFORCE) saw_higher_defer = 1;
            else saw_shadow_defer = 1;
            continue;
        }
        if (pkt->position == SKIMG2_POS_POST && r_pos == SKIMG2_POS_PRE)
            continue;

        out->evaluated_rules++;
        int tri;
        uint8_t rule_domain_unknown = 0;
        if (rf) {
            if (rf->req_family && pkt->family != 0 && pkt->family != rf->req_family)
                continue;
            if (rf->req_proto && pkt->protocol != 0 && pkt->protocol != rf->req_proto)
                continue;
            if (rf->req_dir && pkt->direction != 0 && pkt->direction != rf->req_dir)
                continue;
            if ((rf->flags & SKIMG2_RFAST_DST_PORT) && pkt->ports_available &&
                (pkt->dst_port < rf->dst_port_lo || pkt->dst_port > rf->dst_port_hi))
                continue;
            if ((rf->flags & SKIMG2_RFAST_SRC_PORT) && pkt->ports_available &&
                (pkt->src_port < rf->src_port_lo || pkt->src_port > rf->src_port_hi))
                continue;
            if ((rf->flags & SKIMG2_RFAST_NET_CTX) && pkt->network_ctx_known &&
                pkt->network_ctx != rf->req_net_ctx)
                continue;
            if (rf->flags & SKIMG2_RFAST_SIMPLE_EXACT) {
                int unknown = (rf->req_family && pkt->family == 0) ||
                              (rf->req_proto && pkt->protocol == 0) ||
                              (rf->req_dir && pkt->direction == 0) ||
                              ((rf->flags & (SKIMG2_RFAST_SRC_PORT | SKIMG2_RFAST_DST_PORT)) &&
                               !pkt->ports_available) ||
                              ((rf->flags & SKIMG2_RFAST_NET_CTX) && !pkt->network_ctx_known);
                tri = unknown ? TRI_UNKNOWN : TRI_TRUE;
                goto have_tri;
            }
        }

        const skimg2_rule_t *r = &rules[min_ridx];
        tri = TRI_TRUE;
        if (r->pred_len) {
            size_t pos = 0;
            tri = eval_pred_step(preds + r->pred_off, &pos, &ctx, &rule_domain_unknown);
        }

    have_tri:
        if (tri == TRI_UNKNOWN) {
            if (r_mode == SKIMG2_MODE_ENFORCE && rule_domain_unknown)
                saw_domain_unknown = 1;
            if (pkt->position == SKIMG2_POS_PRE) {
                if (r_mode == SKIMG2_MODE_ENFORCE) saw_higher_defer = 1;
                else saw_shadow_defer = 1;
            }
            continue;
        }
        if (tri != TRI_TRUE) continue;

        const skimg2_rule_t *rw = &rules[min_ridx];
        skimg2_action_t act = actions[rw->action_idx];
        if (r_mode == SKIMG2_MODE_SHADOW) {
            if (out->shadow_count == 0) {
                out->shadow_rule_id = rw->rule_id;
                out->shadow_rule_idx = min_ridx;
                out->shadow_winner_rank = rw->winner_rank;
                out->shadow_reason_id = rw->reason_id;
                out->shadow_observe_tags = act.observe_tags;
                out->shadow_declared_action = act.access;
            }
            if (out->shadow_count < UINT32_MAX) out->shadow_count++;
            continue;
        }

        if (pkt->position == SKIMG2_POS_PRE && saw_higher_defer) {
            out->deferred_to_post = 1;
            out->shadow_deferred = (uint8_t)(saw_shadow_defer != 0);
            out->domain_unknown_before_winner = (uint8_t)(saw_domain_unknown != 0);
            out->action = default_action(h);
            return;
        }

        out->matched = 1;
        out->shadow_deferred = (uint8_t)(pkt->position == SKIMG2_POS_PRE && saw_shadow_defer);
        out->domain_unknown_before_winner = (uint8_t)(saw_domain_unknown != 0);
        out->rule_id = rw->rule_id;
        out->rule_idx = min_ridx;
        out->winner_rank = rw->winner_rank;
        out->reason_id = rw->reason_id;
        out->action = act;
        return;
    }

    out->deferred_to_post = (uint8_t)(pkt->position == SKIMG2_POS_PRE && saw_higher_defer);
    out->shadow_deferred = (uint8_t)(pkt->position == SKIMG2_POS_PRE && saw_shadow_defer);
    out->domain_unknown_before_winner = (uint8_t)(saw_domain_unknown != 0);
    out->action = default_action(h);
}

void product_skimg2_eval(const product_skimg2_handle_t *h,
                         const product_skimg2_packet_t *pkt,
                         product_skimg2_eval_result_t *out) {
    skimg2_eval_impl(h, pkt, out, 1);
}

void product_skimg2_eval_scalar(const product_skimg2_handle_t *h,
                                const product_skimg2_packet_t *pkt,
                                product_skimg2_eval_result_t *out) {
    skimg2_eval_impl(h, pkt, out, 0);
}
