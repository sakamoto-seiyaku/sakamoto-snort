/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "product_skimg2.h"
#include "../core/policy/product_policy_types.h"

#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static void sleep_us(long us) {
    struct timespec ts = { 0, us * 1000L };
    nanosleep(&ts, NULL);
}

static uint32_t crc32c_buf(const uint8_t *b, size_t n) {
    uint32_t table[256];
    for (unsigned i = 0; i < 256; ++i) {
        uint32_t x = i;
        for (unsigned j = 0; j < 8; ++j)
            x = (x >> 1) ^ ((x & 1) ? 0x82f63b78u : 0);
        table[i] = x;
    }
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < n; ++i)
        crc = (crc >> 8) ^ table[(crc ^ b[i]) & 255U];
    return ~crc;
}

static void reseal(uint8_t *buf, size_t n) {
    memset(buf + 44, 0, 8);
    uint32_t pcrc = crc32c_buf(buf + 64, n - 64);
    memcpy(buf + 48, &pcrc, 4);
    uint32_t hcrc = crc32c_buf(buf, 64);
    memcpy(buf + 44, &hcrc, 4);
}

static uint8_t *read_file_all(const char *path, size_t *len_out) {
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    uint8_t *buf = malloc((size_t)st.st_size);
    assert(buf != NULL);
    ssize_t r = read(fd, buf, (size_t)st.st_size);
    assert(r == st.st_size);
    close(fd);
    *len_out = (size_t)st.st_size;
    return buf;
}

static int write_temp(const char *path, const uint8_t *buf, size_t len) {
    unlink(path);
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0444);
    assert(fd >= 0);
    ssize_t w = write(fd, buf, len);
    assert(w == (ssize_t)len);
    assert(fchmod(fd, 0444) == 0);
    close(fd);
    return 0;
}

static void check_oracle_tsv(const product_skimg2_handle_t *h, const char *oracle_path) {
    FILE *fp = fopen(oracle_path, "r");
    assert(fp != NULL);
    char line[1024];
    int checked = 0;
    while (fgets(line, sizeof(line), fp)) {
        unsigned uid, fam, proto, dir, dport;
        unsigned exp_matched, exp_access, exp_sh_cnt, exp_svc;
        unsigned long long exp_rule, exp_sh_rule;
        char ip_s[64], dom_s[300];
        int n = sscanf(line, "%u\t%u\t%u\t%u\t%63s\t%u\t%299s\t%u\t%llu\t%u\t%u\t%llu\t%u",
                       &uid, &fam, &proto, &dir, ip_s, &dport, dom_s,
                       &exp_matched, &exp_rule, &exp_access, &exp_sh_cnt, &exp_sh_rule, &exp_svc);
        assert(n == 13);

        product_skimg2_packet_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
        pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, uid };
        pkt.subject_count = 2;
        pkt.family = (uint8_t)fam;
        pkt.protocol = (uint8_t)proto;
        pkt.direction = (uint8_t)dir;
        pkt.dst_port = (uint16_t)dport;
        pkt.ports_available = 1;
        pkt.position = SKIMG2_POS_ALL;
        assert(inet_pton(AF_INET, ip_s, pkt.dst_addr) == 1);
        if (strcmp(dom_s, "-") != 0) {
            pkt.domain = dom_s;
            pkt.domain_len = strlen(dom_s);
            pkt.domain_available = 1;
        }

        product_skimg2_eval_result_t res;
        product_skimg2_eval(h, &pkt, &res);
        if (res.matched != exp_matched || res.rule_id != exp_rule ||
            res.action.access != exp_access || res.shadow_count != exp_sh_cnt ||
            res.shadow_rule_id != exp_sh_rule || res.service_id != exp_svc) {
            fprintf(stderr, "ORACLE MISMATCH line %d: got m=%u r=%llu a=%u sc=%u sr=%llu svc=%u, "
                            "exp m=%u r=%llu a=%u sc=%u sr=%llu svc=%u\n",
                    checked + 1, res.matched, (unsigned long long)res.rule_id, res.action.access,
                    res.shadow_count, (unsigned long long)res.shadow_rule_id, res.service_id,
                    exp_matched, exp_rule, exp_access, exp_sh_cnt, exp_sh_rule, exp_svc);
            abort();
        }
        checked++;
    }
    fclose(fp);
    assert(checked >= 8);
    printf("oracle_diff_check: %d/%d EXACT MATCH\n", checked, checked);
}

typedef struct {
    product_skimg2_slot_t *slot;
    uint32_t worker_idx;
    volatile int *stop;
    uint64_t evals;
} worker_arg_t;

static void *worker_fn(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, 1000 };
    pkt.subject_count = 2;
    pkt.family = 4;
    pkt.protocol = 6;
    pkt.direction = 3;
    pkt.dst_port = 40001;
    pkt.ports_available = 1;
    pkt.position = SKIMG2_POS_ALL;
    pkt.dst_addr[0] = 10; pkt.dst_addr[1] = 252; pkt.dst_addr[2] = 0; pkt.dst_addr[3] = 137;

    while (!__atomic_load_n(wa->stop, __ATOMIC_ACQUIRE)) {
        const product_skimg2_handle_t *h = product_skimg2_window_pin(wa->slot, wa->worker_idx);
        if (h) {
            for (int k = 0; k < 64; ++k) {
                product_skimg2_eval_result_t r;
                product_skimg2_eval(h, &pkt, &r);
                assert(r.matched == 1);
                assert(r.rule_id == 900001);
                assert(r.action.access == SKIMG2_ACCESS_ALLOW || r.action.access == SKIMG2_ACCESS_DROP);
                wa->evals++;
            }
            product_skimg2_window_unpin(wa->slot, wa->worker_idx);
        }
    }
    return NULL;
}

static uint8_t *build_synthetic_skimg2(size_t *out_len) {
    /* Minimal valid SKIMG002 with 1 BIND, 1 RULE_REF, 1 RULE (empty name ->
     * exercises NULL+0 guard), 1 ACTION, 1 DOMAIN ("moc.elpmaxe"), 1 STRINGS,
     * 1 IP4 (10.252.0.137/32), 1 SET_VEC, 1 SET_IDS. All 8-byte aligned. */
    const uint32_t hdr_sz = 64, dir_sz = 9 * 32;
    uint32_t off = hdr_sz + dir_sz;
    uint32_t off_bind = off; off += 24;
    uint32_t off_rref = off; off += 8;
    uint32_t off_rule = off; off += 40;
    uint32_t off_act  = off; off += 24;
    uint32_t off_dom  = off; off += 16;
    uint32_t off_str  = off; off += 16;
    uint32_t off_ip4  = off; off += 16;
    uint32_t off_svec = off; off += 8;
    uint32_t off_sids = off; off += 8;

    uint8_t *b = calloc(1, off);
    assert(b != NULL);
    skimg2_header_t h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, "SKIMG002", 8);
    h.format_version = 2;
    h.section_count = 9;
    h.generation = 1;
    h.revision = 1;
    h.total_bytes = off;
    h.default_action_idx = 0;
    h.default_visibility_mask = 0x7;
    memcpy(b, &h, sizeof(h));

    skimg_section_desc_t d[9] = {
        { SKIMG2_SEC_BIND,     0, off_bind, 24, 1, 24 },
        { SKIMG2_SEC_RULE_REF, 0, off_rref,  4, 1,  4 },
        { SKIMG2_SEC_RULE,     0, off_rule, 40, 1, 40 },
        { SKIMG2_SEC_ACTION,   0, off_act,  24, 1, 24 },
        { SKIMG2_SEC_DOMAIN,   0, off_dom,  16, 1, 16 },
        { SKIMG2_SEC_STRINGS,  0, off_str,  11, 11, 1 },
        { SKIMG2_SEC_IP4,      0, off_ip4,  12, 1, 12 },
        { SKIMG2_SEC_SET_VEC,  0, off_svec,  8, 1,  8 },
        { SKIMG2_SEC_SET_IDS,  0, off_sids,  4, 1,  4 },
    };
    memcpy(b + hdr_sz, d, sizeof(d));

    skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
    memcpy(b + off_bind, &bind, sizeof(bind));
    uint32_t rref = 0;
    memcpy(b + off_rref, &rref, 4);
    skimg2_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 900001;
    rule.winner_rank = 1;
    rule.action_idx = 0;
    rule.position = SKIMG2_POS_PRE;
    rule.mode = SKIMG2_MODE_ENFORCE;
    rule.reason_id = 1;
    memcpy(b + off_rule, &rule, sizeof(rule));
    skimg2_action_t act;
    memset(&act, 0, sizeof(act));
    act.access = SKIMG2_ACCESS_ALLOW;
    memcpy(b + off_act, &act, sizeof(act));
    skimg2_domain_t dom = { 0, 11, 0, 0, 42 };
    memcpy(b + off_dom, &dom, sizeof(dom));
    memcpy(b + off_str, "moc.elpmaxe", 11);
    skimg2_ip4_t ip4 = { {10, 252, 0, 137}, 32, 0, 7, 0 };
    memcpy(b + off_ip4, &ip4, sizeof(ip4));
    skimg2_set_vec_t svec = { 0, 1 };
    memcpy(b + off_svec, &svec, sizeof(svec));
    uint32_t sid = 10;
    memcpy(b + off_sids, &sid, 4);

    reseal(b, off);
    *out_len = off;
    return b;
}

static uint64_t diff_rng(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    return *s = x;
}

static void assert_eval_parity(const product_skimg2_handle_t *h,
                               const product_skimg2_packet_t *pkt,
                               const char *tag) {
    product_skimg2_eval_result_t r_sc, r_ix;
    product_skimg2_eval_scalar(h, pkt, &r_sc);
    product_skimg2_eval(h, pkt, &r_ix);
    if (!pkt->skip_metadata) {
        if (memcmp(&r_sc, &r_ix, sizeof(r_sc)) != 0) {
            fprintf(stderr, "INDEX/SCALAR FULL MISMATCH (%s): sc(m=%u d=%u r=%llu a=%u sh=%u ev=%u svc=%u g=%u/%u) "
                            "ix(m=%u d=%u r=%llu a=%u sh=%u ev=%u svc=%u g=%u/%u)\n",
                    tag, r_sc.matched, r_sc.deferred_to_post, (unsigned long long)r_sc.rule_id,
                    r_sc.action.access, r_sc.shadow_count, r_sc.evaluated_rules,
                    r_sc.service_id, r_sc.src_geo_or_tag, r_sc.dst_geo_or_tag,
                    r_ix.matched, r_ix.deferred_to_post, (unsigned long long)r_ix.rule_id,
                    r_ix.action.access, r_ix.shadow_count, r_ix.evaluated_rules,
                    r_ix.service_id, r_ix.src_geo_or_tag, r_ix.dst_geo_or_tag);
            abort();
        }
    } else {
        if (r_sc.matched != r_ix.matched ||
            r_sc.deferred_to_post != r_ix.deferred_to_post ||
            r_sc.rule_id != r_ix.rule_id ||
            r_sc.rule_idx != r_ix.rule_idx ||
            r_sc.winner_rank != r_ix.winner_rank ||
            r_sc.reason_id != r_ix.reason_id ||
            memcmp(&r_sc.action, &r_ix.action, sizeof(r_sc.action)) != 0 ||
            r_sc.shadow_count != r_ix.shadow_count ||
            r_sc.shadow_rule_id != r_ix.shadow_rule_id ||
            r_sc.shadow_observe_tags != r_ix.shadow_observe_tags ||
            r_sc.evaluated_rules != r_ix.evaluated_rules) {
            fprintf(stderr, "INDEX/SCALAR SKIP_META DECISION MISMATCH (%s)\n", tag);
            abort();
        }
    }
}

/* Deterministic boundary tests for:
 *  - Interleaved non-subset 2-subject merge (ra < rb, rb < ra, ra == rb)
 *  - Contradictory PRE ENFORCE rule deferring lower-rank winner on UNKNOWN
 *  - Nested AND, OR containing L4, NOT containing L4 (no false fast-reject)
 *  - Domain bucket ASCII boundaries ('-', '.', '0', '_', 'a', 'z', 1B & 253B)
 *  - 64 -> 65 set accumulation overflow returning TRI_UNKNOWN deferral
 *  - 8193-rule graceful fallback when rule_fast cap (8192) is exceeded */
static void test_deterministic_cut1b1_edges(void) {
    /* Part A: 10 deterministic rules + interleaved ANY/UID binds + bucket boundaries + 65-set overflow */
    const uint32_t n_rules = 10;
    const uint32_t n_binds = 2;
    /* Interleaved non-subset refs:
     * ANY: [1, 3, 4, 5, 7, 8, 9] (7 refs)
     * UID 1000: [0, 2, 4, 6, 8]  (5 refs) -> exercises rb < ra (0<1, 2<3, 6<7), ra == rb (4, 8), ra < rb (1<2, 3<4, 5<6) */
    const uint32_t any_refs[7] = { 1, 3, 4, 5, 7, 8, 9 };
    const uint32_t uid_refs[5] = { 0, 2, 4, 6, 8 };
    const uint32_t n_rrefs = 12;
    const uint32_t n_acts = 3;

    /* 8 sorted reversed domain keys covering ASCII bucket boundaries + 1B + 253B + exact 64->65 overflow:
     *  0: "0"                       ('0' 1-byte)
     *  1: "0.0-a"                   ('0', '.')
     *  2: "_a"                      ('_')
     *  3: "a"                       ('a' 1-byte)
     *  4: "com.ovf"                 (ovf.com -> sets 1..32, 32 IDs)
     *  5: "com.ovf.exact64"         (exact64.ovf.com -> +33..64 = exact 64 IDs, NO overflow)
     *  6: "com.ovf.exact64.over65"  (over65.exact64.ovf.com -> +65 = 65 IDs, OVERFLOW!)
     *  7: 253-byte max key starting with "zz." (valid 61-char labels with '-') */
    char long_dom[254];
    {
        /* Reversed 253-byte valid domain: "zz." (3) + 4x(61 'a' + '.') + 2 'z' -> exact 253 bytes */
        size_t p = 0;
        long_dom[p++] = 'z'; long_dom[p++] = 'z'; long_dom[p++] = '.';
        for (int g = 0; g < 4; ++g) {
            for (int k = 0; k < 61; ++k) long_dom[p++] = (g == 0 && k == 10) ? '-' : 'a';
            long_dom[p++] = '.';
        }
        /* 3 + 4*62 = 251 bytes; add "zz" => 253 bytes! */
        long_dom[p++] = 'z'; long_dom[p++] = 'z';
        long_dom[p] = '\0';
        assert(p == 253);
    }
    const char *dom_keys[8] = {
        "0", "0.0-a", "_a", "a",
        "com.ovf", "com.ovf.exact64", "com.ovf.exact64.over65", long_dom
    };
    const uint32_t n_doms = 8;
    /* SET_VEC: vec 0 -> {1..32} (32), vec 1 -> {33..64} (32), vec 2 -> {65} (1), vec 3 -> {99} (1) */
    const uint32_t n_svecs = 4;
    const uint32_t n_sids = 66;
    const uint32_t dom_svecs[8] = { 3, 3, 3, 3, 0, 1, 2, 3 };
    const uint32_t dom_svcs[8]  = { 1, 2, 3, 4, 5, 6, 7, 8 };

    uint8_t preds[512];
    memset(preds, 0, sizeof(preds));
    skimg2_rule_t rules[10];
    memset(rules, 0, sizeof(rules));
    uint32_t poff = 0;

    for (uint32_t i = 0; i < n_rules; ++i) {
        rules[i].rule_id = 5000 + i;
        rules[i].winner_rank = i + 1;
        rules[i].action_idx = (i == 9) ? 0 : 1; /* 9=ALLOW fallback, others=DROP */
        rules[i].position = SKIMG2_POS_PRE;
        rules[i].mode = SKIMG2_MODE_ENFORCE;
        rules[i].reason_id = i + 1;
        rules[i].pred_off = poff;
        uint8_t *p = preds + poff;
        uint32_t l = 0;
        if (i == 0) {
            /* UID-only PRE ENFORCE contradictory FAMILY==4 && FAMILY==6 (must defer on family==0!) */
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 4;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 6;
        } else if (i == 1) {
            /* ANY-only SHADOW on dst_port==8080 (tests shadow_count & interleaved ordering) */
            uint16_t dp = 8080;
            rules[i].mode = SKIMG2_MODE_SHADOW;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &dp, 2); l += 2; memcpy(p + l, &dp, 2); l += 2;
        } else if (i == 2) {
            /* UID-only Nested AND(AND(FAMILY==4, PROTOCOL==6), DST_PORT==8080) */
            uint16_t dp = 8080;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 4;
            p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = 6;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &dp, 2); l += 2; memcpy(p + l, &dp, 2); l += 2;
        } else if (i == 3) {
            /* ANY-only OR containing L4: OR(DST_PORT==80, DST_PORT==443) */
            uint16_t a = 80, b = 443;
            p[l++] = SKIMG2_OP_OR; p[l++] = 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &a, 2); l += 2; memcpy(p + l, &a, 2); l += 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &b, 2); l += 2; memcpy(p + l, &b, 2); l += 2;
        } else if (i == 4) {
            /* Shared ANY+UID: AND(PROTOCOL==17, NOT(DST_PORT==53)) -> tests L4 inside NOT & ra==rb dedup */
            uint16_t dp = 53;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = 17;
            p[l++] = SKIMG2_OP_NOT;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &dp, 2); l += 2; memcpy(p + l, &dp, 2); l += 2;
        } else if (i == 5) {
            /* ANY-only: DOMAIN_SET(999) (not in 1..66 -> UNKNOWN on 65-set overflow, FALSE otherwise) */
            uint32_t sid = 999;
            p[l++] = SKIMG2_OP_DOMAIN_SET; memcpy(p + l, &sid, 4); l += 4;
        } else if (i == 6) {
            /* UID-only: DOMAIN_SET(99) -> matches boundary keys including 1B & 253B */
            uint32_t sid = 99;
            p[l++] = SKIMG2_OP_DOMAIN_SET; memcpy(p + l, &sid, 4); l += 4;
        } else if (i == 7) {
            /* ANY-only: OP_PROTOCOL(0) */
            p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = 0;
        } else if (i == 8) {
            /* Shared ANY+UID: AND(FAMILY==6, DST_PORT==9000) */
            uint16_t dp = 9000;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 6;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &dp, 2); l += 2; memcpy(p + l, &dp, 2); l += 2;
        } else {
            /* Rule 9: ANY-only catch-all PRE ALLOW (must be deferred by rule 0 when family==0, or rule 5 on 65-set overflow!) */
            p[l++] = SKIMG2_OP_TRUE;
        }
        rules[i].pred_len = (uint16_t)l;
        poff += l;
    }

    size_t str_len = 0;
    for (uint32_t i = 0; i < n_doms; ++i) str_len += strlen(dom_keys[i]);
    uint32_t hdr_sz = 64, dir_sz = 9 * 32;
    uint32_t off = hdr_sz + dir_sz;
    uint32_t off_bind = off; off += (uint32_t)((n_binds * 24 + 7) & ~7U);
    uint32_t off_rref = off; off += (uint32_t)((n_rrefs * 4 + 7) & ~7U);
    uint32_t off_rule = off; off += (uint32_t)((n_rules * 40 + 7) & ~7U);
    uint32_t off_act  = off; off += (uint32_t)((n_acts * 24 + 7) & ~7U);
    uint32_t off_pred = off; off += (uint32_t)((poff + 7) & ~7U);
    uint32_t off_dom  = off; off += (uint32_t)((n_doms * 16 + 7) & ~7U);
    uint32_t off_str  = off; off += (uint32_t)((str_len + 7) & ~7U);
    uint32_t off_svec = off; off += (uint32_t)((n_svecs * 8 + 7) & ~7U);
    uint32_t off_sids = off; off += (uint32_t)((n_sids * 4 + 7) & ~7U);

    uint8_t *buf = calloc(1, off);
    assert(buf != NULL);
    skimg2_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "SKIMG002", 8);
    hdr.format_version = 2; hdr.section_count = 9;
    hdr.generation = 88; hdr.revision = 1; hdr.total_bytes = off;
    hdr.default_action_idx = 0;
    memcpy(buf, &hdr, sizeof(hdr));
    skimg_section_desc_t d[9] = {
        { SKIMG2_SEC_BIND,       0, off_bind, n_binds * 24, n_binds, 24 },
        { SKIMG2_SEC_RULE_REF,   0, off_rref, n_rrefs * 4,  n_rrefs,  4 },
        { SKIMG2_SEC_RULE,       0, off_rule, n_rules * 40, n_rules, 40 },
        { SKIMG2_SEC_ACTION,     0, off_act,  n_acts * 24,  n_acts,  24 },
        { SKIMG2_SEC_PRED_BYTES, 0, off_pred, poff,         poff,     1 },
        { SKIMG2_SEC_DOMAIN,     0, off_dom,  n_doms * 16,  n_doms,  16 },
        { SKIMG2_SEC_STRINGS,    0, off_str,  (uint64_t)str_len, (uint32_t)str_len, 1 },
        { SKIMG2_SEC_SET_VEC,    0, off_svec, n_svecs * 8,  n_svecs,  8 },
        { SKIMG2_SEC_SET_IDS,    0, off_sids, n_sids * 4,   n_sids,   4 },
    };
    memcpy(buf + hdr_sz, d, sizeof(d));
    skimg2_bind_t binds[2] = {
        { SKIMG2_SUBJECT_ANY, 0, 0, 0, 7 },
        { SKIMG2_SUBJECT_UID, 0, 1000, 7, 5 },
    };
    memcpy(buf + off_bind, binds, sizeof(binds));
    memcpy(buf + off_rref, any_refs, sizeof(any_refs));
    memcpy(buf + off_rref + sizeof(any_refs), uid_refs, sizeof(uid_refs));
    memcpy(buf + off_rule, rules, sizeof(rules));
    skimg2_action_t acts[3];
    memset(acts, 0, sizeof(acts));
    acts[0].access = SKIMG2_ACCESS_ALLOW;
    acts[1].access = SKIMG2_ACCESS_DROP; acts[1].observe_tags = 0x55;
    acts[2].access = SKIMG2_ACCESS_REJECT;
    memcpy(buf + off_act, acts, sizeof(acts));
    memcpy(buf + off_pred, preds, poff);
    uint32_t soff = 0;
    for (uint32_t i = 0; i < n_doms; ++i) {
        uint16_t dl = (uint16_t)strlen(dom_keys[i]);
        skimg2_domain_t de = { soff, dl, 0, dom_svecs[i], dom_svcs[i] };
        memcpy(buf + off_dom + i * sizeof(de), &de, sizeof(de));
        memcpy(buf + off_str + soff, dom_keys[i], dl);
        soff += dl;
    }
    skimg2_set_vec_t svecs[4] = { {0, 32}, {32, 32}, {64, 1}, {65, 1} };
    uint32_t sids[66];
    for (uint32_t i = 0; i < 65; ++i) sids[i] = i + 1;
    sids[65] = 99;
    memcpy(buf + off_svec, svecs, sizeof(svecs));
    memcpy(buf + off_sids, sids, sizeof(sids));
    reseal(buf, off);

    char epath[256];
    snprintf(epath, sizeof(epath), "/tmp/skimg2-edges-%d.bin", (int)getpid());
    write_temp(epath, buf, off);
    free(buf);
    product_skimg2_handle_t *he = NULL;
    product_skimg_error_t err = PRODUCT_SKIMG_OK;
    assert(product_skimg2_map_path(epath, 0, &he, &err) == 1);

    /* Case 1: Contradictory PRE ENFORCE rule 0 with family==0 MUST defer lower-rank rule 9! */
    product_skimg2_packet_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.subject_count = 2;
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
    pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, 1000 };
    pkt.position = SKIMG2_POS_PRE;
    pkt.family = 0; pkt.protocol = 6; pkt.ports_available = 1; pkt.dst_port = 12345;
    pkt.domain_available = 1; pkt.domain = "miss.test"; pkt.domain_len = 9;
    product_skimg2_eval_result_t r;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 0 && r.deferred_to_post == 1 && r.evaluated_rules == 10);
    assert_eval_parity(he, &pkt, "contradictory-pre-unknown-defer");

    /* Case 2: Same packet with family==4 -> rule 0 is FALSE, rule 9 ALLOW wins! */
    pkt.family = 4;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5009 && r.deferred_to_post == 0 && r.evaluated_rules == 10);
    assert_eval_parity(he, &pkt, "contradictory-pre-known-pass");

    /* Case 3: Interleaved shadow rule 1 (ANY) + nested-AND rule 2 (UID) on dst_port==8080 */
    pkt.dst_port = 8080;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5002 && r.shadow_count == 1 &&
           r.shadow_rule_id == 5001 && r.evaluated_rules == 3);
    assert_eval_parity(he, &pkt, "interleaved-shadow-and-nested-and");
    /* Nested-AND inner mismatch: keep dst_port==8080, change inner protocol=1 -> rule 2 MUST miss! */
    pkt.protocol = 1;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5009 && r.shadow_count == 1 &&
           r.shadow_rule_id == 5001 && r.evaluated_rules == 10);
    assert_eval_parity(he, &pkt, "nested-and-inner-mismatch");
    pkt.protocol = 6;

    /* Case 4: OR(dst_port==80, 443) matches BOTH 80 and 443 (never falsely fast-rejected!) */
    pkt.dst_port = 80;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5003 && r.evaluated_rules == 4);
    assert_eval_parity(he, &pkt, "or-l4-80");
    pkt.dst_port = 443;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5003 && r.evaluated_rules == 4);
    assert_eval_parity(he, &pkt, "or-l4-443");

    /* Case 5: NOT(dst_port==53) inside shared rule 4 (deduped ra==rb -> evaluated_rules==5!) */
    pkt.protocol = 17; pkt.dst_port = 5353;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5004 && r.evaluated_rules == 5);
    assert_eval_parity(he, &pkt, "not-l4-match-dedup");
    pkt.dst_port = 53;
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5009 && r.evaluated_rules == 10);
    assert_eval_parity(he, &pkt, "not-l4-exclude");

    /* Case 6: Exact 64 -> 65 set accumulation boundary:
     *  - "exact64.ovf.com" collects exact 64 distinct IDs -> NO overflow -> rule 5 FALSE -> rule 9 ALLOW wins!
     *  - "over65.exact64.ovf.com" collects 65 distinct IDs -> OVERFLOW -> rule 5 UNKNOWN -> deferred_to_post==1! */
    pkt.protocol = 6; pkt.dst_port = 12345;
    pkt.domain = "exact64.ovf.com"; pkt.domain_len = strlen(pkt.domain);
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 5009 && r.deferred_to_post == 0 && r.service_id == 6);
    assert_eval_parity(he, &pkt, "set-exact-64-no-overflow");
    pkt.domain = "over65.exact64.ovf.com"; pkt.domain_len = strlen(pkt.domain);
    product_skimg2_eval(he, &pkt, &r);
    assert(r.matched == 0 && r.deferred_to_post == 1 && r.service_id == 7);
    assert_eval_parity(he, &pkt, "set-overflow-65-defer");

    /* Case 7: Domain bucket boundaries including '-', '.', '0', '_', 'a', 'z', 1B & 253B max key! */
    /* Build forward domain corresponding to 253-byte reversed key `long_dom` */
    char long_fwd[254];
    {
        size_t pos = 0, end = 253;
        for (;;) {
            size_t st = end;
            while (st && long_dom[st - 1] != '.') --st;
            if (pos) long_fwd[pos++] = '.';
            memcpy(long_fwd + pos, long_dom + st, end - st);
            pos += end - st;
            if (!st) break;
            end = st - 1;
        }
        long_fwd[pos] = '\0';
        assert(pos == 253);
    }
    const char *bound_doms[5] = { "0", "0-a.0", "_a", "a", long_fwd };
    const uint32_t bound_svcs[5] = { 1, 2, 3, 4, 8 };
    for (int k = 0; k < 5; ++k) {
        pkt.domain = bound_doms[k]; pkt.domain_len = strlen(bound_doms[k]);
        product_skimg2_eval(he, &pkt, &r);
        assert(r.matched == 1 && r.rule_id == 5006 && r.service_id == bound_svcs[k]);
        assert_eval_parity(he, &pkt, "domain-bucket-boundary");
    }

    product_skimg2_release(he);
    unlink(epath);

    /* Part B: 8193 rules (> SKIMG2_MAX_FAST_RULES=8192) -> graceful unindexed fallback
     * with positive tail-rule match on DOMAIN_SET(77) via real DOMAIN/STRINGS/SET tables! */
    const uint32_t big_n = 8193;
    uint32_t bp_off = 0;
    uint8_t big_pred[5]; /* rule 8192 has DOMAIN_SET(77) */
    big_pred[0] = SKIMG2_OP_DOMAIN_SET;
    uint32_t bsid = 77;
    memcpy(big_pred + 1, &bsid, 4);
    uint32_t b_hdr = 64, b_dir = 9 * 32;
    uint32_t boff = b_hdr + b_dir;
    uint32_t b_bind = boff; boff += 24;
    uint32_t b_rref = boff; boff += (uint32_t)((big_n * 4 + 7) & ~7U);
    uint32_t b_rule = boff; boff += (uint32_t)((big_n * 40 + 7) & ~7U);
    uint32_t b_act  = boff; boff += 24;
    uint32_t b_pred = boff; boff += 8;
    uint32_t b_dom  = boff; boff += 16;
    uint32_t b_str  = boff; boff += 8;
    uint32_t b_svec = boff; boff += 8;
    uint32_t b_sids = boff; boff += 8;
    uint8_t *bb = calloc(1, boff);
    assert(bb != NULL);
    skimg2_header_t bh;
    memset(&bh, 0, sizeof(bh));
    memcpy(bh.magic, "SKIMG002", 8);
    bh.format_version = 2; bh.section_count = 9;
    bh.generation = 89; bh.revision = 1; bh.total_bytes = boff;
    bh.default_action_idx = 0;
    memcpy(bb, &bh, sizeof(bh));
    skimg_section_desc_t bd[9] = {
        { SKIMG2_SEC_BIND,       0, b_bind, 24,         1,     24 },
        { SKIMG2_SEC_RULE_REF,   0, b_rref, big_n * 4,  big_n,  4 },
        { SKIMG2_SEC_RULE,       0, b_rule, big_n * 40, big_n, 40 },
        { SKIMG2_SEC_ACTION,     0, b_act,  24,         1,     24 },
        { SKIMG2_SEC_PRED_BYTES, 0, b_pred, 5,          5,      1 },
        { SKIMG2_SEC_DOMAIN,     0, b_dom,  16,         1,     16 },
        { SKIMG2_SEC_STRINGS,    0, b_str,  6,          6,      1 },
        { SKIMG2_SEC_SET_VEC,    0, b_svec, 8,          1,      8 },
        { SKIMG2_SEC_SET_IDS,    0, b_sids, 4,          1,      4 },
    };
    memcpy(bb + b_hdr, bd, sizeof(bd));
    skimg2_bind_t bbind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, big_n };
    memcpy(bb + b_bind, &bbind, sizeof(bbind));
    uint32_t *brrefs = (uint32_t *)(bb + b_rref);
    skimg2_rule_t *brules = (skimg2_rule_t *)(bb + b_rule);
    for (uint32_t i = 0; i < big_n; ++i) {
        brrefs[i] = i;
        brules[i].rule_id = i + 1;
        brules[i].winner_rank = i + 1;
        brules[i].action_idx = 0;
        brules[i].position = (i == big_n - 1) ? SKIMG2_POS_POST : SKIMG2_POS_PRE;
        brules[i].mode = SKIMG2_MODE_ENFORCE;
        brules[i].pred_off = bp_off;
        brules[i].pred_len = (i == big_n - 1) ? 5 : 0;
        if (i == big_n - 1) bp_off += 5;
    }
    skimg2_action_t bact;
    memset(&bact, 0, sizeof(bact));
    bact.access = SKIMG2_ACCESS_DROP;
    memcpy(bb + b_act, &bact, sizeof(bact));
    memcpy(bb + b_pred, big_pred, 5);
    skimg2_domain_t bdom = { 0, 6, 0, 0, 770 };
    memcpy(bb + b_dom, &bdom, sizeof(bdom));
    memcpy(bb + b_str, "test.x", 6);
    skimg2_set_vec_t bsvec = { 0, 1 };
    memcpy(bb + b_svec, &bsvec, sizeof(bsvec));
    memcpy(bb + b_sids, &bsid, 4);
    reseal(bb, boff);

    snprintf(epath, sizeof(epath), "/tmp/skimg2-8193-%d.bin", (int)getpid());
    write_temp(epath, bb, boff);
    free(bb);
    product_skimg2_handle_t *hbig = NULL;
    assert(product_skimg2_map_path(epath, 0, &hbig, &err) == 1);
    assert(product_skimg2_rule_count(hbig) == big_n);
    assert(product_skimg2_rule_uses_domain(hbig, 0) == 0);
    assert(product_skimg2_rule_uses_domain(hbig, big_n - 1) == 1);
    memset(&pkt, 0, sizeof(pkt));
    pkt.subject_count = 1;
    pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
    pkt.position = SKIMG2_POS_POST;
    pkt.domain_available = 1; pkt.domain = "x.test"; pkt.domain_len = 6;
    product_skimg2_eval(hbig, &pkt, &r);
    assert(r.matched == 1 && r.rule_id == 8193 && r.action.access == SKIMG2_ACCESS_DROP &&
           r.evaluated_rules == 1 && r.service_id == 770);
    assert_eval_parity(hbig, &pkt, "8193-rules-fallback-hit");
    pkt.domain = "miss.test"; pkt.domain_len = 9;
    product_skimg2_eval(hbig, &pkt, &r);
    assert(r.matched == 0 && r.evaluated_rules == 1);
    assert_eval_parity(hbig, &pkt, "8193-rules-fallback-miss");
    product_skimg2_release(hbig);
    unlink(epath);
    printf("deterministic_cut1b1_edges: PASS (interleaved, PRE-defer, OR/NOT-L4, 1B/253B, 64->65-ovf, 8193-hit)\n");
}

/* Cut 1b-2: SCOPE validation, referential integrity, CAS/LEASE policing,
 * max_connections open/close, and hot-swap epoch isolation. */
static uint8_t *build_scoped_skimg2(uint64_t gen, uint64_t rev,
                                    const skimg_scope_entry_t *scopes, uint32_t n_scopes,
                                    uint32_t action_scope_id, size_t *out_len) {
    uint32_t n_secs = n_scopes ? 5 : 4;
    uint32_t hdr_sz = 64, dir_sz = n_secs * 32;
    uint32_t off = hdr_sz + dir_sz;
    uint32_t off_bind = off; off += 24;
    uint32_t off_rref = off; off += 8;
    uint32_t off_rule = off; off += 40;
    uint32_t off_act  = off; off += 24;
    uint32_t off_scp  = off;
    if (n_scopes) off += n_scopes * (uint32_t)sizeof(skimg_scope_entry_t);

    uint8_t *b = calloc(1, off);
    assert(b != NULL);
    skimg2_header_t h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, "SKIMG002", 8);
    h.format_version = 2;
    h.section_count = n_secs;
    h.generation = gen;
    h.revision = rev;
    h.total_bytes = off;
    h.default_action_idx = 0;
    memcpy(b, &h, sizeof(h));

    skimg_section_desc_t d[5] = {
        { SKIMG2_SEC_BIND,     0, off_bind, 24, 1, 24 },
        { SKIMG2_SEC_RULE_REF, 0, off_rref,  4, 1,  4 },
        { SKIMG2_SEC_RULE,     0, off_rule, 40, 1, 40 },
        { SKIMG2_SEC_ACTION,   0, off_act,  24, 1, 24 },
        { SKIMG2_SEC_SCOPE,    0, off_scp, (uint64_t)n_scopes * sizeof(skimg_scope_entry_t), n_scopes, sizeof(skimg_scope_entry_t) },
    };
    memcpy(b + hdr_sz, d, n_secs * sizeof(skimg_section_desc_t));

    skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
    memcpy(b + off_bind, &bind, sizeof(bind));
    uint32_t rref = 0;
    memcpy(b + off_rref, &rref, 4);
    skimg2_rule_t rule;
    memset(&rule, 0, sizeof(rule));
    rule.rule_id = 7001; rule.winner_rank = 1; rule.action_idx = 0;
    rule.position = SKIMG2_POS_PRE; rule.mode = SKIMG2_MODE_ENFORCE;
    memcpy(b + off_rule, &rule, sizeof(rule));
    skimg2_action_t act;
    memset(&act, 0, sizeof(act));
    act.access = SKIMG2_ACCESS_ALLOW;
    act.scope_id = action_scope_id;
    memcpy(b + off_act, &act, sizeof(act));
    if (n_scopes)
        memcpy(b + off_scp, scopes, n_scopes * sizeof(skimg_scope_entry_t));

    reseal(b, off);
    *out_len = off;
    return b;
}

#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
typedef struct {
    _Atomic int entered;
    _Atomic int retire_reached;
    _Atomic int release;
    const product_skimg2_handle_t *target;
} inflight_gate_t;

static void test_inflight_pause_hook(const product_skimg2_handle_t *h, void *ctx) {
    inflight_gate_t *g = (inflight_gate_t *)ctx;
    if (!g || h != g->target) return;
    atomic_store_explicit(&g->entered, 1, memory_order_release);
    while (!atomic_load_explicit(&g->release, memory_order_acquire)) {
        struct timespec ts = { 0, 200000 }; /* 0.2ms */
        nanosleep(&ts, NULL);
    }
}

static void test_retire_reached_hook(const product_skimg2_handle_t *h, void *ctx) {
    inflight_gate_t *g = (inflight_gate_t *)ctx;
    if (!g || h != g->target) return;
    atomic_store_explicit(&g->retire_reached, 1, memory_order_release);
}

typedef struct {
    product_skimg2_slot_t *slot;
    const product_skimg2_handle_t *h;
    uint32_t scope_idx;
    uint64_t now_ns;
    sk_scope_result_t res;
} worker_admit_args_t;

static void *worker_admit_thread(void *arg) {
    worker_admit_args_t *a = (worker_admit_args_t *)arg;
    a->res = product_skimg2_scope_admit(a->h, a->scope_idx, 0, a->now_ns, 500);
    return NULL;
}

typedef struct {
    product_skimg2_slot_t *slot;
    product_skimg2_handle_t *next; /* NULL means clear() */
    uint64_t now_ns;
    int rc;
    _Atomic int done;
} ctrl_op_args_t;

static void *ctrl_op_thread(void *arg) {
    ctrl_op_args_t *a = (ctrl_op_args_t *)arg;
    if (a->next)
        a->rc = product_skimg2_slot_publish_at(a->slot, a->next, a->now_ns);
    else
        a->rc = product_skimg2_slot_clear(a->slot);
    atomic_store_explicit(&a->done, 1, memory_order_release);
    return NULL;
}
#endif

static void test_cut1b2_scope_runtime(void) {
    char spath[256];
    snprintf(spath, sizeof(spath), "/tmp/skimg2-scope-%d.bin", (int)getpid());
    product_skimg2_handle_t *h = NULL;
    product_skimg_error_t err = PRODUCT_SKIMG_OK;
    size_t len = 0;

    /* 1. Validation negatives: dangling action.scope_id, scope_id==0, mode>1,
     *    mismatched rate/burst, burst > UINT32_MAX */
    uint8_t *raw = build_scoped_skimg2(10, 1, NULL, 0, 42, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_BOUNDS);

    skimg_scope_entry_t bad_s;
    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.scope_id = 0; bad_s.rate_bps = 1000; bad_s.burst_bytes = 1000;
    raw = build_scoped_skimg2(10, 1, &bad_s, 1, 0, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_BOUNDS);

    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.scope_id = 1; bad_s.mode = 2; bad_s.rate_bps = 1000; bad_s.burst_bytes = 1000;
    raw = build_scoped_skimg2(10, 1, &bad_s, 1, 1, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_STRIDE);

    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.scope_id = 1; bad_s.rate_bps = 1000; bad_s.burst_bytes = 0;
    raw = build_scoped_skimg2(10, 1, &bad_s, 1, 1, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_STRIDE);

    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.scope_id = 1; bad_s.rate_bps = 1000; bad_s.burst_bytes = (uint64_t)UINT32_MAX + 1ULL;
    raw = build_scoped_skimg2(10, 1, &bad_s, 1, 1, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_OVERSIZED);

    /* Phase 1: unified 20 MiB default cap + all-zero scope rejected + quota-only scope enforced */
    assert(SKIMG2_DEFAULT_MAX_BYTES == (20ULL * 1024ULL * 1024ULL));
    memset(&bad_s, 0, sizeof(bad_s));
    bad_s.scope_id = 1;
    raw = build_scoped_skimg2(10, 1, &bad_s, 1, 1, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 0 && err == PRODUCT_SKIMG_STRIDE);

    {
        skimg_scope_entry_t qs;
        memset(&qs, 0, sizeof(qs));
        qs.scope_id = 77;
        qs.mode = SK_SCOPE_MODE_CAS;
        qs.quota_bytes = 2048ULL;
        raw = build_scoped_skimg2(10, 1, &qs, 1, 77, &len);
        write_temp(spath, raw, len); free(raw);
        product_skimg2_handle_t *qh = NULL;
        assert(product_skimg2_map_path(spath, 0, &qh, &err) == 1);
        uint32_t qidx = product_skimg2_scope_find(qh, 77);
        assert(qidx == 0 && product_skimg2_scope_quota_bytes(qh, qidx) == 2048ULL);
        product_skimg2_slot_t qslot;
        product_skimg2_slot_init(&qslot, 1);
        assert(product_skimg2_slot_publish_at(&qslot, qh, 1000ULL) == PRODUCT_SKIMG_OK);
        const product_skimg2_handle_t *qp = product_skimg2_window_pin(&qslot, 0);
        assert(qp == qh);
        assert(product_skimg2_scope_admit(qp, qidx, 0, 1000ULL, 1500) == SK_SCOPE_ALLOW);
        assert(product_skimg2_scope_admit(qp, qidx, 0, 2000ULL, 1000) == SK_SCOPE_QUOTA_EXCEEDED);
        product_skimg2_window_unpin(&qslot, 0);
        product_skimg2_slot_destroy(&qslot);
    }

    /* 2. Valid dual-scope image:
     *    scope 10 (CAS): 1 MB/s, 4000 B burst, max_conns = 2
     *    scope 20 (LEASE): 10 MB/s, 20000 B burst, max_conns = 0 */
    skimg_scope_entry_t scs[2];
    memset(scs, 0, sizeof(scs));
    scs[0].scope_id = 10; scs[0].mode = SK_SCOPE_MODE_CAS;
    scs[0].rate_bps = 1000000ULL; scs[0].burst_bytes = 4000ULL; scs[0].max_conns = 2;
    scs[1].scope_id = 20; scs[1].mode = SK_SCOPE_MODE_LEASE;
    scs[1].rate_bps = 10000000ULL; scs[1].burst_bytes = 20000ULL; scs[1].max_conns = 0;

    raw = build_scoped_skimg2(10, 1, scs, 2, 10, &len);
    write_temp(spath, raw, len); free(raw);
    assert(product_skimg2_map_path(spath, 0, &h, &err) == 1);
    assert(product_skimg2_scope_count(h) == 2);
    uint32_t idx10 = product_skimg2_scope_find(h, 10);
    uint32_t idx20 = product_skimg2_scope_find(h, 20);
    assert(idx10 == 0 && idx20 == 1);
    assert(product_skimg2_scope_find(h, 99) == SKIMG2_INVALID_SCOPE);
    assert(product_skimg2_scope_find(h, 0) == SKIMG2_NO_SCOPE);
    assert(product_skimg2_scope_find(NULL, 10) == SKIMG2_INVALID_SCOPE);

    /* Unpublished handle & SKIMG2_INVALID_SCOPE must both fail closed with SK_SCOPE_INVALID! */
    assert(product_skimg2_scope_admit(h, idx10, 0, 1000000ULL, 1000) == SK_SCOPE_INVALID);
    assert(product_skimg2_scope_admit(h, SKIMG2_INVALID_SCOPE, 0, 1000000ULL, 1000) == SK_SCOPE_INVALID);
    product_skimg2_scope_binding_t b_unpub;
    memset(&b_unpub, 0, sizeof(b_unpub));
    assert(product_skimg2_scope_open(h, idx10, &b_unpub) == SK_SCOPE_INVALID && !b_unpub.active);
    assert(product_skimg2_scope_open(h, SKIMG2_INVALID_SCOPE, &b_unpub) == SK_SCOPE_INVALID && !b_unpub.active);
    assert(product_skimg2_scope_admit(h, SKIMG2_NO_SCOPE, 0, 1000000ULL, 1000) == SK_SCOPE_ALLOW);

    /* 3. Publish into CAS-only slot (Root NFQUEUE): first publish starts FULL;
     *    wire LEASE scope 20 MUST obey exact CAS burst boundary (20000 B) when allow_lease==0! */
    product_skimg2_slot_t slot;
    product_skimg2_slot_init(&slot, 2);
    product_skimg2_slot_set_allow_lease(&slot, 0);
    const uint64_t T0 = UINT64_C(1000000000);
    assert(product_skimg2_slot_publish_at(&slot, h, T0) == PRODUCT_SKIMG_OK);
    /* Double-publish of same handle rejected */
    assert(product_skimg2_slot_publish_at(&slot, h, T0) == PRODUCT_SKIMG_ARGUMENT);

    const product_skimg2_handle_t *p1 = product_skimg2_window_pin(&slot, 0);
    assert(p1 == h);
    /* OOB worker_index MUST fail closed with SK_SCOPE_INVALID (distinct from rate limit) */
    assert(product_skimg2_scope_admit(p1, idx10, 2, T0, 1000) == SK_SCOPE_INVALID);
    /* Burst is 4000 B: 2 x 2000 B allowed at T0, 3rd 1000 B rate-limited! */
    assert(product_skimg2_scope_admit(p1, idx10, 0, T0, 2000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p1, idx10, 0, T0, 2000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p1, idx10, 0, T0, 1000) == SK_SCOPE_RATE_LIMITED);
    /* Wire LEASE scope 20 in forced-CAS slot: 4 x 1000 B on worker 0 leaves exact
     * 16000 B centrally for worker 1 (would FAIL if LEASE withheld speculative credit!). */
    for (int k = 0; k < 4; ++k)
        assert(product_skimg2_scope_admit(p1, idx20, 0, T0, 1000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p1, idx20, 1, T0, 16000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p1, idx20, 1, T0, 1) == SK_SCOPE_RATE_LIMITED);
    /* After 1 ms at 1 MB/s -> 1000 B refilled -> 1000 B allowed, next 100 B limited! */
    assert(product_skimg2_scope_admit(p1, idx10, 0, T0 + 1000000ULL, 1000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p1, idx10, 0, T0 + 1000000ULL, 100) == SK_SCOPE_RATE_LIMITED);
    /* max_conns == 2: open 2 OK, 3rd rejected, duplicate close of b1 MUST NOT free b2's slot! */
    product_skimg2_scope_binding_t b1 = {0}, b2 = {0}, b3 = {0};
    assert(product_skimg2_scope_open(p1, idx10, &b1) == SK_SCOPE_ALLOW && b1.active && b1.epoch == 1);
    assert(product_skimg2_scope_open(p1, idx10, &b2) == SK_SCOPE_ALLOW && b2.active && b2.epoch == 1);
    assert(product_skimg2_scope_open(p1, idx10, &b3) == SK_SCOPE_QUOTA_EXCEEDED && !b3.active);
    /* Already-active binding cannot be opened again */
    assert(product_skimg2_scope_open(p1, idx10, &b1) == SK_SCOPE_INVALID);
    product_skimg2_scope_close(p1, &b1);
    assert(!b1.active);
    /* Duplicate close of b1 is a strict no-op: only 1 slot freed (NOT 2!) */
    product_skimg2_scope_close(p1, &b1);
    assert(product_skimg2_scope_open(p1, idx10, &b3) == SK_SCOPE_ALLOW && b3.active && b3.epoch == 1);
    product_skimg2_scope_binding_t b4 = {0};
    assert(product_skimg2_scope_open(p1, idx10, &b4) == SK_SCOPE_QUOTA_EXCEEDED && !b4.active);

    /* Wrong-slot same-epoch close test: open 2 connections in slot B (epoch 1, full),
     * pass slot A's binding b3 to slot B -> MUST NOT consume b3 OR decrement slot B;
     * closing b3 on its real slot A afterwards MUST succeed and free 1 slot in A! */
    raw = build_scoped_skimg2(10, 1, scs, 2, 10, &len);
    write_temp(spath, raw, len); free(raw);
    product_skimg2_handle_t *hb = NULL;
    assert(product_skimg2_map_path(spath, 0, &hb, &err) == 1);
    product_skimg2_slot_t slot_b;
    product_skimg2_slot_init(&slot_b, 2);
    assert(product_skimg2_slot_publish_at(&slot_b, hb, T0) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *pb = product_skimg2_window_pin(&slot_b, 0);
    assert(pb == hb && product_skimg2_epoch(pb) == 1 &&
           product_skimg2_slot_id(pb) != product_skimg2_slot_id(p1));
    product_skimg2_scope_binding_t bb1 = {0}, bb2 = {0}, bb3 = {0};
    assert(product_skimg2_scope_open(pb, idx10, &bb1) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_open(pb, idx10, &bb2) == SK_SCOPE_ALLOW);
    product_skimg2_scope_close(pb, &b3); /* wrong slot! */
    assert(b3.active == 1); /* preserved for slot A */
    assert(product_skimg2_scope_open(pb, idx10, &bb3) == SK_SCOPE_QUOTA_EXCEEDED); /* slot B still full */
    product_skimg2_window_unpin(&slot_b, 0);
    product_skimg2_slot_destroy(&slot_b);

    /* Free b3 on slot A BEFORE hot-swap so p1 has a free connection slot (1/2) ->
     * proves dual-pin retired check below actively blocks open() on p1 rather than full-cap! */
    product_skimg2_scope_close(p1, &b3);
    assert(!b3.active);

    /* Direct zero-count underflow protection on sk_resource_scope_close() */
    sk_resource_scope_t zscope;
    sk_scope_profile_t zprof = { 0, 0, 0, 1, 1, SK_SCOPE_MODE_CAS };
    assert(sk_resource_scope_init(&zscope, &zprof, T0, 1) == 1);
    sk_resource_scope_close(&zscope, 1); /* count is 0 -> must NOT wrap to UINT32_MAX! */
    assert(sk_resource_scope_open(&zscope, 1) == SK_SCOPE_ALLOW);
    assert(sk_resource_scope_open(&zscope, 1) == SK_SCOPE_QUOTA_EXCEEDED);

    /* 4. Dual-pin scoped hot-swap (worker 0 STILL pins p1 while rev=2 publishes at T1!):
     *    - Old handle p1 immediately fails closed (no dual-ledger overlap!)
     *    - New handle p2 starts EMPTY at T1 (no burst doubling!)
     *    - Stale epoch=1 binding b2 close on p2 is a safe no-op! */
    raw = build_scoped_skimg2(10, 2, scs, 2, 10, &len);
    write_temp(spath, raw, len); free(raw);
    product_skimg2_handle_t *h2 = NULL;
    assert(product_skimg2_map_path(spath, 0, &h2, &err) == 1);
    const uint64_t T1 = T0 + 10000000ULL;
    assert(product_skimg2_slot_publish_at(&slot, h2, T1) == PRODUCT_SKIMG_OK);
    /* Worker 0 still holds p1 -> p1 MUST immediately fail closed with SK_SCOPE_RETIRED! */
    assert(product_skimg2_scope_admit(p1, idx10, 0, T1 + 5000000ULL, 1000) == SK_SCOPE_RETIRED);
    assert(product_skimg2_scope_open(p1, idx10, &b4) == SK_SCOPE_RETIRED);
    /* Worker 1 pins p2 concurrently while p1 is still pinned */
    const product_skimg2_handle_t *p2 = product_skimg2_window_pin(&slot, 1);
    assert(p2 == h2 && product_skimg2_epoch(p2) == 2);
    /* Reload started empty: 1000 B at T1 rejected; after 1 ms (1000 B earned) allowed! */
    assert(product_skimg2_scope_admit(p2, idx10, 1, T1, 1000) == SK_SCOPE_RATE_LIMITED);
    assert(product_skimg2_scope_admit(p2, idx10, 1, T1 + 1000000ULL, 1000) == SK_SCOPE_ALLOW);
    /* Fill p2 to 2/2 BEFORE testing stale epoch=1 binding b2 close so an underflow
     * guard on an empty counter cannot mask a wrong decrement! */
    product_skimg2_scope_binding_t n1 = {0}, n2 = {0}, n3 = {0};
    assert(product_skimg2_scope_open(p2, idx10, &n1) == SK_SCOPE_ALLOW && n1.epoch == 2);
    assert(product_skimg2_scope_open(p2, idx10, &n2) == SK_SCOPE_ALLOW && n2.epoch == 2);
    assert(product_skimg2_scope_open(p2, idx10, &n3) == SK_SCOPE_QUOTA_EXCEEDED && !n3.active);
    /* Stale epoch=1 binding b2 close on FULL p2 consumes b2 without decrementing p2! */
    assert(b2.active == 1 && b2.epoch == 1);
    product_skimg2_scope_close(p2, &b2);
    assert(!b2.active);
    /* p2 MUST remain full (2/2)! */
    assert(product_skimg2_scope_open(p2, idx10, &n3) == SK_SCOPE_QUOTA_EXCEEDED && !n3.active);
    product_skimg2_window_unpin(&slot, 0);
    product_skimg2_window_unpin(&slot, 1);
    product_skimg2_slot_destroy(&slot);

    /* 5. Real VPN LEASE contention + release proof (allow_scope_lease=1):
     *    burst=8000 B, rate=10 MB/s, 2 workers -> lease_cap = min(20000, 4000) = 4000 B.
     *    Worker 0 ramps lease (1000 B -> target=1000, 2nd 1000 B -> grants 2000 B keeping 1000 B local,
     *    3rd 2000 B -> grants 4000 B keeping 2000 B local! Central has only 1000 B left).
     *    Worker 1 requests 2500 B -> RATE_LIMITED before release, ALLOWED after worker 0 releases! */
    scs[1].burst_bytes = 8000ULL;
    raw = build_scoped_skimg2(11, 1, scs, 2, 20, &len);
    write_temp(spath, raw, len); free(raw);
    product_skimg2_handle_t *h3 = NULL;
    assert(product_skimg2_map_path(spath, 0, &h3, &err) == 1);
    product_skimg2_slot_t lslot;
    product_skimg2_slot_init(&lslot, 2);
    product_skimg2_slot_set_allow_lease(&lslot, 1);
    assert(product_skimg2_slot_publish_at(&lslot, h3, T0) == PRODUCT_SKIMG_OK);
    const product_skimg2_handle_t *p3 = product_skimg2_window_pin(&lslot, 0);
    /* Ramp worker 0's local lease so it holds >= 2000 B of speculative credit */
    assert(product_skimg2_scope_admit(p3, idx20, 0, T0, 1000) == SK_SCOPE_ALLOW); /* grant 1000, rem 0, tot 1000 */
    assert(product_skimg2_scope_admit(p3, idx20, 0, T0, 1000) == SK_SCOPE_ALLOW); /* grant 2000, rem 1000, tot 3000 */
    assert(product_skimg2_scope_admit(p3, idx20, 0, T0, 1000) == SK_SCOPE_ALLOW); /* local hit, rem 0, tot 3000 */
    assert(product_skimg2_scope_admit(p3, idx20, 0, T0, 1000) == SK_SCOPE_ALLOW); /* grant 4000, rem 3000, tot 7000! */
    /* Central has only 1000 B left while worker 0 hoards 3000 B locally -> worker 1 2500 B MUST be limited! */
    assert(product_skimg2_scope_admit(p3, idx20, 1, T0, 2500) == SK_SCOPE_RATE_LIMITED);
    /* Worker 0 returns its 3000 B unused local lease -> central now has 4000 B -> worker 1 2500 B ALLOWED! */
    product_skimg2_scope_release_worker_leases(p3, 0, T0);
    assert(product_skimg2_scope_admit(p3, idx20, 1, T0, 2500) == SK_SCOPE_ALLOW);
    /* OOB worker_index fails closed with SK_SCOPE_INVALID even in LEASE slot */
    assert(product_skimg2_scope_admit(p3, idx20, 99, T0, 100) == SK_SCOPE_INVALID);
    assert(product_skimg2_scope_handle_allow_lease(p3) == 1);
    /* 6. Adapter mode switch (VPN LEASE -> Root CAS) on a surviving handle MUST:
     *    - Reject while any worker holds a pin (PRODUCT_SKIMG2_BUSY, preserving LEASE mode!)
     *    - Once unpinned, reset in place with ZERO fallible allocation under a fresh epoch & zeroed connections! */
    product_skimg2_scope_binding_t lb1 = {0}, lb2 = {0};
    assert(product_skimg2_scope_open(p3, idx10, &lb1) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_open(p3, idx10, &lb2) == SK_SCOPE_ALLOW);
    /* Still pinned -> MUST fail with BUSY and leave mode untouched! */
    assert(product_skimg2_slot_set_allow_lease(&lslot, 0) == PRODUCT_SKIMG2_BUSY);
    assert(lslot.allow_scope_lease == 1 && product_skimg2_scope_handle_allow_lease(p3) == 1);
    product_skimg2_window_unpin(&lslot, 0);
    assert(product_skimg2_slot_set_allow_lease(&lslot, 0) == PRODUCT_SKIMG_OK); /* switches surviving h3 from LEASE -> CAS! */
    const product_skimg2_handle_t *p3_cas = product_skimg2_window_pin(&lslot, 0);
    assert(p3_cas == h3 && product_skimg2_scope_handle_allow_lease(p3_cas) == 0);
    assert(product_skimg2_epoch(p3_cas) == 2); /* fresh epoch invalidates old lb1/lb2 */
    /* Connections reset to 0: 2 fresh connections MUST open cleanly! */
    product_skimg2_scope_binding_t cb1 = {0}, cb2 = {0};
    assert(product_skimg2_scope_open(p3_cas, idx10, &cb1) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_open(p3_cas, idx10, &cb2) == SK_SCOPE_ALLOW);
    /* Forced-CAS check on scope 20 (burst=8000): 4 x 1000 B on worker 0 leaves EXACT 4000 B for worker 1! */
    uint64_t t_cas = product_skimg2_monotonic_ns();
    for (int k = 0; k < 4; ++k)
        assert(product_skimg2_scope_admit(p3_cas, idx20, 0, t_cas, 1000) == SK_SCOPE_ALLOW);
    assert(product_skimg2_scope_admit(p3_cas, idx20, 1, t_cas, 4000) == SK_SCOPE_ALLOW);
    product_skimg2_window_unpin(&lslot, 0);
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
    /* Sol P2-3a: CAS -> LEASE allocation failure MUST return PRODUCT_SKIMG_MEMORY and leave
     * the existing CAS mode, epoch, and live ledger completely intact! */
    product_skimg2_set_test_fail_lease_alloc(1);
    assert(product_skimg2_slot_set_allow_lease(&lslot, 1) == PRODUCT_SKIMG_MEMORY);
    assert(lslot.allow_scope_lease == 0 && product_skimg2_scope_handle_allow_lease(h3) == 0);
    assert(product_skimg2_epoch(h3) == 2);
    /* Live CAS connection count (2/2 on idx10) MUST remain intact after failed switch! */
    product_skimg2_scope_binding_t cb3 = {0};
    assert(product_skimg2_scope_open(h3, idx10, &cb3) == SK_SCOPE_QUOTA_EXCEEDED);
    product_skimg2_set_test_fail_lease_alloc(0);
    /* Now CAS -> LEASE succeeds cleanly! */
    assert(product_skimg2_slot_set_allow_lease(&lslot, 1) == PRODUCT_SKIMG_OK);
    assert(lslot.allow_scope_lease == 1 && product_skimg2_scope_handle_allow_lease(h3) == 1);
    assert(product_skimg2_epoch(h3) == 3);
#endif
    product_skimg2_slot_destroy(&lslot);

    /* Sol P2-3b: Scope-less current image MUST ALSO require worker pin quiescence before mode switch! */
    {
        raw = build_scoped_skimg2(12, 1, NULL, 0, 0, &len);
        write_temp(spath, raw, len); free(raw);
        product_skimg2_handle_t *h_noscope = NULL;
        assert(product_skimg2_map_path(spath, 0, &h_noscope, &err) == 1);
        assert(product_skimg2_scope_count(h_noscope) == 0);
        product_skimg2_slot_t zslot;
        product_skimg2_slot_init(&zslot, 2);
        assert(product_skimg2_slot_publish_at(&zslot, h_noscope, T0) == PRODUCT_SKIMG_OK);
        const product_skimg2_handle_t *pz = product_skimg2_window_pin(&zslot, 1);
        assert(pz == h_noscope);
        assert(product_skimg2_slot_set_allow_lease(&zslot, 1) == PRODUCT_SKIMG2_BUSY);
        assert(zslot.allow_scope_lease == 0);
        product_skimg2_window_unpin(&zslot, 1);
        assert(product_skimg2_slot_set_allow_lease(&zslot, 1) == PRODUCT_SKIMG_OK);
        assert(zslot.allow_scope_lease == 1);
        product_skimg2_slot_destroy(&zslot);
    }

#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
    /* 7. Deterministic concurrent in-flight drain proof for BOTH publish() AND clear():
     *    Pause an already-entered worker inside scope_admit(); verify publish() and
     *    clear() block until the in-flight worker leaves (would FAIL if drain loop deleted!). */
    for (int test_clear = 0; test_clear < 2; ++test_clear) {
        scs[1].burst_bytes = 20000ULL;
        raw = build_scoped_skimg2(20 + (uint64_t)test_clear, 1, scs, 2, 10, &len);
        write_temp(spath, raw, len); free(raw);
        product_skimg2_handle_t *ha = NULL;
        assert(product_skimg2_map_path(spath, 0, &ha, &err) == 1);
        product_skimg2_handle_t *hb2 = NULL;
        if (!test_clear) {
            raw = build_scoped_skimg2(20 + (uint64_t)test_clear, 2, scs, 2, 10, &len);
            write_temp(spath, raw, len); free(raw);
            assert(product_skimg2_map_path(spath, 0, &hb2, &err) == 1);
        }
        product_skimg2_slot_t dslot;
        product_skimg2_slot_init(&dslot, 2);
        assert(product_skimg2_slot_publish_at(&dslot, ha, T0) == PRODUCT_SKIMG_OK);
        const product_skimg2_handle_t *pa = product_skimg2_window_pin(&dslot, 0);
        assert(pa == ha);

        inflight_gate_t gate;
        atomic_init(&gate.entered, 0);
        atomic_init(&gate.retire_reached, 0);
        atomic_init(&gate.release, 0);
        gate.target = pa;
        product_skimg2_set_test_inflight_hook(test_inflight_pause_hook, &gate);
        product_skimg2_set_test_retire_hook(test_retire_reached_hook, &gate);

        worker_admit_args_t wargs = { &dslot, pa, idx10, T0, SK_SCOPE_INVALID };
        pthread_t wt, ct;
        assert(pthread_create(&wt, NULL, worker_admit_thread, &wargs) == 0);
        uint64_t wait_deadline = product_skimg2_monotonic_ns() + 2000000000ULL;
        while (!atomic_load_explicit(&gate.entered, memory_order_acquire)) {
            assert(product_skimg2_monotonic_ns() < wait_deadline && "timed out waiting for worker inflight hook");
            struct timespec ts = { 0, 200000 };
            nanosleep(&ts, NULL);
        }

        ctrl_op_args_t cargs = { &dslot, hb2, T0 + 10000000ULL, -99, 0 };
        atomic_init(&cargs.done, 0);
        assert(pthread_create(&ct, NULL, ctrl_op_thread, &cargs) == 0);

        /* Deterministically wait (with bounded 2s timeout) until the control thread has
         * executed CLOSED retirement and entered the nonzero-inflight drain loop;
         * THEN verify it cannot finish while worker is held! */
        wait_deadline = product_skimg2_monotonic_ns() + 2000000000ULL;
        while (!atomic_load_explicit(&gate.retire_reached, memory_order_acquire)) {
            assert(product_skimg2_monotonic_ns() < wait_deadline && "timed out waiting for retire drain hook");
            struct timespec ts = { 0, 200000 };
            nanosleep(&ts, NULL);
        }
        struct timespec hold = { 0, 10000000 }; /* 10 ms */
        nanosleep(&hold, NULL);
        assert(atomic_load_explicit(&cargs.done, memory_order_acquire) == 0);

        /* Release worker -> both worker and control thread complete cleanly */
        atomic_store_explicit(&gate.release, 1, memory_order_release);
        assert(pthread_join(wt, NULL) == 0);
        assert(pthread_join(ct, NULL) == 0);
        product_skimg2_set_test_inflight_hook(NULL, NULL);
        product_skimg2_set_test_retire_hook(NULL, NULL);
        assert(wargs.res == SK_SCOPE_ALLOW);
        assert(cargs.rc == PRODUCT_SKIMG_OK);
        /* Subsequent calls on retired pa MUST immediately return SK_SCOPE_RETIRED */
        assert(product_skimg2_scope_admit(pa, idx10, 0, T0 + 20000000ULL, 100) == SK_SCOPE_RETIRED);
        product_skimg2_window_unpin(&dslot, 0);
        product_skimg2_slot_destroy(&dslot);
    }
#endif

    unlink(spath);
    printf("cut1b2_scope_runtime: PASS (validate, CAS, real-LEASE-release, mode-switch-reset, in-flight-drain, max_conns-oneshot, dual-pin-hotswap, full-ledger-stale-close)\n");
}

/* Build a multi-rule, multi-predicate synthetic SKIMG002 exercising every
 * Cut 1b-1 acceleration seam: Kleene 3-valued UNKNOWNs, contradictory AND
 * conjuncts, OP_PROTOCOL(0), OR/NOT, SHADOW + PRE->POST deferral, underscore
 * & exact/suffix domains, IPv4 /0../32, IPv6 /0../128, and 512+ rules. */
static void test_indexed_differential_fuzz(const product_skimg2_handle_t *heavy_h) {
    const uint32_t n_rules = 516;
    const uint32_t n_binds = 2; /* ANY + UID 1000 */
    const uint32_t n_rrefs = n_rules + 64; /* ANY has all 516, UID 1000 has 64 */
    const uint32_t n_acts = 3; /* ALLOW, DROP, REJECT */
    const uint32_t n_svecs = 3;
    const uint32_t n_sids = 3;
    const uint32_t n_ip4 = 4;
    const uint32_t n_ip6 = 3;
    /* Sorted reversed-label domain keys (strict ASCII order):
     * 0: "a" (1-byte TLD)
     * 1: "arpa.resolver._dns" (_dns.resolver.arpa, exact)
     * 2: "com.example" (example.com, suffix)
     * 3: "com.example.sub" (sub.example.com, exact)
     * 4: "test.blocked" (blocked.test, suffix) */
    const char *dom_keys[5] = {
        "a",
        "arpa.resolver._dns",
        "com.example",
        "com.example.sub",
        "test.blocked"
    };
    const uint16_t dom_flags[5] = { 0, SKIMG2_DOMAIN_FLAG_EXACT, 0, SKIMG2_DOMAIN_FLAG_EXACT, 0 };
    const uint32_t dom_svecs[5] = { 0, 1, 0, 1, 2 };
    const uint32_t dom_svcs[5]  = { 11, 53, 100, 101, 200 };
    const uint32_t n_doms = 5;

    uint8_t *preds = calloc(1, n_rules * 32);
    assert(preds != NULL);
    skimg2_rule_t *rules = calloc(n_rules, sizeof(*rules));
    assert(rules != NULL);
    uint8_t expected_uses_dom[516];
    memset(expected_uses_dom, 0, sizeof(expected_uses_dom));
    uint32_t poff = 0;

    for (uint32_t i = 0; i < n_rules; ++i) {
        rules[i].rule_id = 1000 + i;
        rules[i].winner_rank = i + 1;
        rules[i].action_idx = (i % 2 == 0) ? 1 : 0;
        rules[i].position = (i % 3 == 0) ? SKIMG2_POS_POST : SKIMG2_POS_PRE;
        rules[i].mode = (i % 17 == 0) ? SKIMG2_MODE_SHADOW : SKIMG2_MODE_ENFORCE;
        rules[i].reason_id = i + 1;
        rules[i].pred_off = poff;
        uint8_t *p = preds + poff;
        uint32_t l = 0;
        if (i == 0) {
            /* Contradictory FAMILY==4 && FAMILY==6 (Kleene: UNKNOWN if fam==0, FALSE else) */
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 4;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 6;
        } else if (i == 1) {
            /* Contradictory DST_PORT [80,100] && [200,300] */
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE;
            uint16_t a = 80, b = 100, c = 200, d = 300;
            memcpy(p + l, &a, 2); l += 2; memcpy(p + l, &b, 2); l += 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE;
            memcpy(p + l, &c, 2); l += 2; memcpy(p + l, &d, 2); l += 2;
        } else if (i == 2) {
            /* OP_PROTOCOL(0) edge case */
            p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = 0;
        } else if (i == 3) {
            /* OR with DOMAIN_SET inside (tests uses_domain + non-top-AND) */
            uint32_t sid = 30;
            p[l++] = SKIMG2_OP_OR; p[l++] = 2;
            p[l++] = SKIMG2_OP_DOMAIN_SET; memcpy(p + l, &sid, 4); l += 4;
            p[l++] = SKIMG2_OP_DST_IP_SET; sid = 20; memcpy(p + l, &sid, 4); l += 4;
            expected_uses_dom[i] = 1;
        } else if (i == 4) {
            /* NOT(DOMAIN_SET(10)) && FAMILY==4 */
            uint32_t sid = 10;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 4;
            p[l++] = SKIMG2_OP_NOT;
            p[l++] = SKIMG2_OP_DOMAIN_SET; memcpy(p + l, &sid, 4); l += 4;
            expected_uses_dom[i] = 1;
        } else if (i == 5) {
            /* SRC_IP_SET(10) && NETWORK_CTX==0 (zero ctx edge case) */
            uint32_t z = 0, sid = 10;
            p[l++] = SKIMG2_OP_AND; p[l++] = 2;
            p[l++] = SKIMG2_OP_NETWORK_CTX; memcpy(p + l, &z, 4); l += 4;
            p[l++] = SKIMG2_OP_SRC_IP_SET; memcpy(p + l, &sid, 4); l += 4;
        } else if (i == 6) {
            /* Narrowed port intersection [100, 500] && [200, 400] -> [200, 400] SIMPLE_EXACT */
            uint16_t a = 100, b = 500, c = 200, d = 400;
            p[l++] = SKIMG2_OP_AND; p[l++] = 3;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = 4;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &a, 2); l += 2; memcpy(p + l, &b, 2); l += 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &c, 2); l += 2; memcpy(p + l, &d, 2); l += 2;
        } else if (i < 500) {
            /* Bulk L4 SIMPLE_EXACT rules with distinct ports/proto/dir/family */
            uint16_t dp = (uint16_t)(10000 + i);
            uint16_t sp_lo = (uint16_t)((i & 1) ? 0 : 1024);
            uint16_t sp_hi = (uint16_t)((i & 1) ? 65535 : 60000);
            p[l++] = SKIMG2_OP_AND; p[l++] = 5;
            p[l++] = SKIMG2_OP_FAMILY; p[l++] = (i % 5 == 0) ? 6 : 4;
            p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = (i % 3 == 0) ? 17 : 6;
            p[l++] = SKIMG2_OP_DIRECTION; p[l++] = (uint8_t)(1 + (i % 3));
            p[l++] = SKIMG2_OP_SRC_PORT_RANGE; memcpy(p + l, &sp_lo, 2); l += 2; memcpy(p + l, &sp_hi, 2); l += 2;
            p[l++] = SKIMG2_OP_DST_PORT_RANGE; memcpy(p + l, &dp, 2); l += 2; memcpy(p + l, &dp, 2); l += 2;
        } else {
            /* Tail domain/IP/mixed rules */
            uint32_t sid = (i % 3 == 0) ? 10 : ((i % 3 == 1) ? 20 : 30);
            if (i % 2 == 0) {
                p[l++] = SKIMG2_OP_AND; p[l++] = 2;
                p[l++] = SKIMG2_OP_PROTOCOL; p[l++] = 6;
                p[l++] = SKIMG2_OP_DOMAIN_SET; memcpy(p + l, &sid, 4); l += 4;
                expected_uses_dom[i] = 1;
            } else {
                p[l++] = SKIMG2_OP_DST_IP_SET; memcpy(p + l, &sid, 4); l += 4;
            }
        }
        rules[i].pred_len = (uint16_t)l;
        poff += l;
    }

    size_t str_len = 0;
    for (uint32_t i = 0; i < n_doms; ++i) str_len += strlen(dom_keys[i]);
    uint32_t hdr_sz = 64, dir_sz = 11 * 32;
    uint32_t off = hdr_sz + dir_sz;
    uint32_t off_bind = off; off += (uint32_t)((n_binds * sizeof(skimg2_bind_t) + 7) & ~7U);
    uint32_t off_rref = off; off += (uint32_t)((n_rrefs * 4 + 7) & ~7U);
    uint32_t off_rule = off; off += (uint32_t)((n_rules * sizeof(skimg2_rule_t) + 7) & ~7U);
    uint32_t off_act  = off; off += (uint32_t)((n_acts * sizeof(skimg2_action_t) + 7) & ~7U);
    uint32_t off_pred = off; off += (uint32_t)((poff + 7) & ~7U);
    uint32_t off_dom  = off; off += (uint32_t)((n_doms * sizeof(skimg2_domain_t) + 7) & ~7U);
    uint32_t off_str  = off; off += (uint32_t)((str_len + 7) & ~7U);
    uint32_t off_ip4  = off; off += (uint32_t)((n_ip4 * sizeof(skimg2_ip4_t) + 7) & ~7U);
    uint32_t off_ip6  = off; off += (uint32_t)((n_ip6 * sizeof(skimg2_ip6_t) + 7) & ~7U);
    uint32_t off_svec = off; off += (uint32_t)((n_svecs * sizeof(skimg2_set_vec_t) + 7) & ~7U);
    uint32_t off_sids = off; off += (uint32_t)((n_sids * 4 + 7) & ~7U);

    uint8_t *buf = calloc(1, off);
    assert(buf != NULL);
    skimg2_header_t hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, "SKIMG002", 8);
    hdr.format_version = 2;
    hdr.section_count = 11;
    hdr.generation = 77;
    hdr.revision = 1;
    hdr.total_bytes = off;
    hdr.default_action_idx = 0;
    hdr.default_visibility_mask = 0x5;
    memcpy(buf, &hdr, sizeof(hdr));

    skimg_section_desc_t d[11] = {
        { SKIMG2_SEC_BIND,       0, off_bind, n_binds * 24, n_binds, 24 },
        { SKIMG2_SEC_RULE_REF,   0, off_rref, n_rrefs * 4,  n_rrefs,  4 },
        { SKIMG2_SEC_RULE,       0, off_rule, n_rules * 40, n_rules, 40 },
        { SKIMG2_SEC_ACTION,     0, off_act,  n_acts * 24,  n_acts,  24 },
        { SKIMG2_SEC_PRED_BYTES, 0, off_pred, poff,         poff,     1 },
        { SKIMG2_SEC_DOMAIN,     0, off_dom,  n_doms * 16,  n_doms,  16 },
        { SKIMG2_SEC_STRINGS,    0, off_str,  (uint64_t)str_len, (uint32_t)str_len, 1 },
        { SKIMG2_SEC_IP4,        0, off_ip4,  n_ip4 * 12,   n_ip4,   12 },
        { SKIMG2_SEC_IP6,        0, off_ip6,  n_ip6 * 24,   n_ip6,   24 },
        { SKIMG2_SEC_SET_VEC,    0, off_svec, n_svecs * 8,  n_svecs,  8 },
        { SKIMG2_SEC_SET_IDS,    0, off_sids, n_sids * 4,   n_sids,   4 },
    };
    memcpy(buf + hdr_sz, d, sizeof(d));

    skimg2_bind_t binds[2] = {
        { SKIMG2_SUBJECT_ANY, 0, 0, 0, n_rules },
        { SKIMG2_SUBJECT_UID, 0, 1000, n_rules, 64 }
    };
    memcpy(buf + off_bind, binds, sizeof(binds));
    uint32_t *rrefs = (uint32_t *)(buf + off_rref);
    for (uint32_t i = 0; i < n_rules; ++i) rrefs[i] = i;
    for (uint32_t i = 0; i < 64; ++i) rrefs[n_rules + i] = i * 8;
    memcpy(buf + off_rule, rules, n_rules * sizeof(*rules));
    skimg2_action_t acts[3];
    memset(acts, 0, sizeof(acts));
    acts[0].access = SKIMG2_ACCESS_ALLOW;
    acts[1].access = SKIMG2_ACCESS_DROP; acts[1].observe_tags = 0xAA;
    acts[2].access = SKIMG2_ACCESS_REJECT;
    memcpy(buf + off_act, acts, sizeof(acts));
    memcpy(buf + off_pred, preds, poff);

    uint32_t soff = 0;
    for (uint32_t i = 0; i < n_doms; ++i) {
        uint16_t dl = (uint16_t)strlen(dom_keys[i]);
        skimg2_domain_t de = { soff, dl, dom_flags[i], dom_svecs[i], dom_svcs[i] };
        memcpy(buf + off_dom + i * sizeof(de), &de, sizeof(de));
        memcpy(buf + off_str + soff, dom_keys[i], dl);
        soff += dl;
    }

    skimg2_ip4_t ip4s[4] = {
        { {0, 0, 0, 0},       0, 0, 1, 0 },
        { {10, 0, 0, 0},      8, 0, 2, 1 },
        { {10, 252, 0, 0},   16, 0, 3, 2 },
        { {10, 252, 0, 137}, 32, 0, 4, 1 },
    };
    memcpy(buf + off_ip4, ip4s, sizeof(ip4s));
    skimg2_ip6_t ip6s[3] = {
        { {0}, 0, 0, 5, 0 },
        { {0x20, 0x01, 0x0d, 0xb8, 0}, 32, 0, 6, 1 },
        { {0x20, 0x01, 0x0d, 0xb8, 0,0,0,0, 0,0,0,0, 0,0,0,1}, 128, 0, 7, 2 },
    };
    memcpy(buf + off_ip6, ip6s, sizeof(ip6s));
    skimg2_set_vec_t svecs[3] = { {0, 1}, {1, 1}, {2, 1} };
    uint32_t sids[3] = { 10, 20, 30 };
    memcpy(buf + off_svec, svecs, sizeof(svecs));
    memcpy(buf + off_sids, sids, sizeof(sids));
    reseal(buf, off);

    char fpath[256];
    snprintf(fpath, sizeof(fpath), "/tmp/skimg2-diff-%d.bin", (int)getpid());
    write_temp(fpath, buf, off);
    free(buf); free(rules); free(preds);

    product_skimg2_handle_t *hf = NULL;
    product_skimg_error_t err = PRODUCT_SKIMG_OK;
    assert(product_skimg2_map_path(fpath, 0, &hf, &err) == 1);
    for (uint32_t i = 0; i < n_rules; ++i)
        assert(product_skimg2_rule_uses_domain(hf, i) == expected_uses_dom[i]);

    const char *sample_doms[9] = {
        NULL, "a", "x.a", "_dns.resolver.arpa", "x._dns.resolver.arpa",
        "sub.example.com", "deep.sub.example.com", "foo.blocked.test", "miss.unknown.org"
    };
    uint64_t rng = 0xfeedfacecafebeefULL;
    for (int i = 0; i < 5000; ++i) {
        uint64_t r = diff_rng(&rng);
        product_skimg2_packet_t pkt;
        memset(&pkt, 0, sizeof(pkt));
        pkt.subject_count = (uint32_t)(r % 3); /* 0, 1, or 2 subjects */
        pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
        pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, (r & 4) ? 1000 : 9999 };
        unsigned fpick = (unsigned)((r >> 4) % 3);
        pkt.family = (fpick == 0) ? 0 : (fpick == 1 ? 4 : 6);
        unsigned ppick = (unsigned)((r >> 7) % 4);
        pkt.protocol = (ppick == 0) ? 0 : (ppick == 1 ? 6 : (ppick == 2 ? 17 : 1));
        pkt.direction = (uint8_t)((r >> 10) % 4); /* 0..3 */
        pkt.position = (uint8_t)((r >> 12) % 3);  /* ALL/PRE/POST */
        pkt.ports_available = (uint8_t)((r >> 14) & 1);
        pkt.src_port = (uint16_t)((r >> 15) & 0xffff);
        pkt.dst_port = (uint16_t)((r & 0x20000) ? (10000 + ((r >> 18) % 520)) : ((r >> 18) & 1023));
        pkt.network_ctx_known = (uint8_t)((r >> 28) & 1);
        pkt.network_ctx = (uint32_t)((r >> 29) & 3);
        pkt.skip_metadata = (uint8_t)((r >> 31) & 1);
        if (pkt.family == 4) {
            pkt.src_addr[0] = (r & (1ULL << 32)) ? 10 : 192;
            pkt.src_addr[1] = (r & (1ULL << 33)) ? 252 : 168;
            pkt.src_addr[2] = 0;
            pkt.src_addr[3] = (r & (1ULL << 34)) ? 137 : (uint8_t)(r >> 35);
            pkt.dst_addr[0] = (r & (1ULL << 40)) ? 10 : 198;
            pkt.dst_addr[1] = (r & (1ULL << 41)) ? 252 : 51;
            pkt.dst_addr[2] = 0;
            pkt.dst_addr[3] = (r & (1ULL << 42)) ? 137 : (uint8_t)(r >> 43);
        } else if (pkt.family == 6) {
            pkt.dst_addr[0] = 0x20; pkt.dst_addr[1] = 0x01;
            pkt.dst_addr[2] = (r & (1ULL << 44)) ? 0x0d : 0x00;
            pkt.dst_addr[3] = 0xb8;
            pkt.dst_addr[15] = (uint8_t)((r >> 45) & 3);
            pkt.src_addr[0] = 0x20; pkt.src_addr[1] = 0x01;
            pkt.src_addr[15] = (uint8_t)((r >> 48) & 3);
        }
        const char *dom = sample_doms[(r >> 52) % 9];
        pkt.domain_available = (uint8_t)((r >> 56) & 1);
        if (dom) {
            pkt.domain = dom;
            pkt.domain_len = strlen(dom);
        }
        assert_eval_parity(hf, &pkt, "synthetic-516-rules");
    }
    product_skimg2_release(hf);
    unlink(fpath);
    printf("indexed_diff_fuzz_synthetic: 5000/5000 EXACT MATCH (516 rules)\n");

    if (heavy_h) {
        static const char *tlds[4] = { "com", "net", "org", "io" };
        uint64_t hrng = 0x9876543210abcdefULL;
        uint32_t dom_hits = 0, ip4_hits = 0, ip6_hits = 0;
        for (int i = 0; i < 4096; ++i) {
            uint64_t r = diff_rng(&hrng);
            char dombuf[96];
            /* Half positive (in-table exact + subdomain suffix matching skimg2_tool gen-heavy),
             * half near-miss negatives! */
            if ((i & 1) == 0) {
                uint32_t idx = 3U + (uint32_t)((r >> 12) % 299997U);
                if (i & 2) {
                    snprintf(dombuf, sizeof(dombuf), "sub.h%u.b%u.cat%u.%s",
                             idx, idx % 1024U, idx % 64U, tlds[idx & 3U]);
                } else {
                    snprintf(dombuf, sizeof(dombuf), "h%u.b%u.cat%u.%s",
                             idx, idx % 1024U, idx % 64U, tlds[idx & 3U]);
                }
            } else {
                uint32_t idx = 300003U + (uint32_t)((r >> 12) % 200000U);
                snprintf(dombuf, sizeof(dombuf), "h%u.b%u.cat%u.%s",
                         idx, idx % 1024U, idx % 64U, tlds[idx & 3U]);
            }
            product_skimg2_packet_t pkt;
            memset(&pkt, 0, sizeof(pkt));
            pkt.subject_count = 2;
            pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
            pkt.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, 1000 + (r % 16) };
            pkt.family = (i & 4) ? 6 : 4;
            pkt.protocol = (r & 2) ? 6 : 17;
            pkt.direction = (uint8_t)(1 + ((r >> 2) % 3));
            pkt.position = (uint8_t)((r >> 4) % 3);
            pkt.ports_available = 1;
            pkt.src_port = (uint16_t)(40000 + (r & 1023));
            pkt.dst_port = (uint16_t)((r & 8) ? 18080 : (40000 + ((r >> 10) & 255)));
            pkt.skip_metadata = 0; /* verify full service_id & geo_or_tag hits too */
            pkt.domain_available = 1;
            pkt.domain = dombuf;
            pkt.domain_len = strlen(dombuf);
            if (pkt.family == 4) {
                if ((i & 1) == 0) {
                    /* Bulk /16 (11..50.x) or /24 (60..61.x.y) positive CIDRs */
                    if (r & 16) {
                        uint32_t k = 1U + (uint32_t)((r >> 20) % 9999U);
                        pkt.dst_addr[0] = (uint8_t)(11U + (k / 256U));
                        pkt.dst_addr[1] = (uint8_t)(k % 256U);
                        pkt.dst_addr[2] = (uint8_t)(r >> 36);
                        pkt.dst_addr[3] = (uint8_t)(r >> 44);
                    } else {
                        uint32_t k = (uint32_t)((r >> 20) % 69998U);
                        pkt.dst_addr[0] = (uint8_t)(60U + (k >> 16));
                        pkt.dst_addr[1] = (uint8_t)((k >> 8) & 0xffU);
                        pkt.dst_addr[2] = (uint8_t)(k & 0xffU);
                        pkt.dst_addr[3] = (uint8_t)(r >> 44);
                    }
                } else {
                    pkt.dst_addr[0] = 198; pkt.dst_addr[1] = 51;
                    pkt.dst_addr[2] = (uint8_t)(r >> 20); pkt.dst_addr[3] = (uint8_t)(r >> 28);
                }
                pkt.src_addr[0] = 10; pkt.src_addr[1] = 252;
                pkt.src_addr[2] = 0; pkt.src_addr[3] = (uint8_t)(128 + ((r >> 32) & 63));
            } else {
                pkt.src_addr[0] = 0x20; pkt.src_addr[1] = 0x01;
                pkt.src_addr[2] = 0x0d; pkt.src_addr[3] = 0xb8;
                pkt.dst_addr[0] = 0x20; pkt.dst_addr[1] = 0x01;
                pkt.dst_addr[2] = 0x0d; pkt.dst_addr[3] = 0xb8;
                if ((i & 1) == 0) {
                    if (r & 16) {
                        uint32_t idx6 = (uint32_t)((r >> 20) % 4000U);
                        pkt.dst_addr[4] = (uint8_t)((idx6 >> 8) & 0xffU);
                        pkt.dst_addr[5] = (uint8_t)(idx6 & 0xffU);
                        pkt.dst_addr[15] = (uint8_t)(r >> 40);
                    } else {
                        uint32_t k6 = (uint32_t)((r >> 20) % 16000U);
                        pkt.dst_addr[4] = (uint8_t)(0x80U | (k6 >> 16));
                        pkt.dst_addr[5] = (uint8_t)((k6 >> 8) & 0xffU);
                        pkt.dst_addr[6] = (uint8_t)(k6 & 0xffU);
                        pkt.dst_addr[15] = (uint8_t)(r >> 40);
                    }
                } else {
                    pkt.dst_addr[4] = 0x7f; pkt.dst_addr[5] = 0xff;
                    pkt.dst_addr[15] = (uint8_t)(r >> 40);
                }
            }
            assert_eval_parity(heavy_h, &pkt, "heavy-5k-300k-100k");
            product_skimg2_eval_result_t check_r;
            product_skimg2_eval(heavy_h, &pkt, &check_r);
            int expect_pos = ((i & 1) == 0);
            assert((check_r.service_id != 0) == expect_pos);
            assert((check_r.dst_geo_or_tag != 0) == expect_pos);
            if (check_r.service_id != 0) dom_hits++;
            if (pkt.family == 4 && check_r.dst_geo_or_tag != 0) ip4_hits++;
            if (pkt.family == 6 && check_r.dst_geo_or_tag != 0) ip6_hits++;
            /* Also cross-check skip_metadata=1 decision parity */
            pkt.skip_metadata = 1;
            assert_eval_parity(heavy_h, &pkt, "heavy-5k-300k-100k-skipmeta");
        }
        assert(dom_hits == 2048);
        assert(ip4_hits == 1024);
        assert(ip6_hits == 1024);
        printf("indexed_diff_fuzz_heavy: 4096/4096 EXACT MATCH (exact pos hits: dom=%u ip4=%u ip6=%u)\n",
               dom_hits, ip4_hits, ip6_hits);
    }
}

static void test_simd_cidr_boundaries(void) {
    /* Exhaustive boundary check for SIMD CIDR6 & branchless CIDR4 ops:
     * prefix lengths 0, 1, 24, 31, 32 (v4) and 0, 1, 32, 48, 63, 64, 65, 96, 127, 128 (v6). */
    const uint8_t v4_pfxs[] = { 0, 1, 24, 31, 32 };
    const uint8_t v6_pfxs[] = { 0, 1, 32, 48, 63, 64, 65, 96, 127, 128 };
    const uint8_t base_v4[4] = { 0xcb, 0x00, 0x71, 0xa5 };
    const uint8_t base_v6[16] = {
        0x20, 0x01, 0x0d, 0xb8, 0xca, 0xfe, 0xba, 0xbe,
        0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x79
    };
    const uint32_t n_v4 = (uint32_t)(sizeof(v4_pfxs) / sizeof(v4_pfxs[0]));
    const uint32_t n_v6 = (uint32_t)(sizeof(v6_pfxs) / sizeof(v6_pfxs[0]));
    char cpath[256];
    snprintf(cpath, sizeof(cpath), "/tmp/skimg2-cidr-%d.bin", (int)getpid());

    for (unsigned is_dst = 0; is_dst < 2; ++is_dst) {
        for (uint32_t i = 0; i < n_v4; ++i) {
            uint8_t pfx = v4_pfxs[i];
            uint8_t net[4];
            memcpy(net, base_v4, 4);
            if (pfx < 32U) {
                unsigned pos = pfx / 8U;
                net[pos] &= (uint8_t)(0xffU << (8U - (pfx % 8U)));
                if (pos + 1U < 4U) memset(net + pos + 1U, 0, 3U - pos);
            }
            uint8_t pred[6];
            pred[0] = (uint8_t)(is_dst ? SKIMG2_OP_DST_CIDR4 : SKIMG2_OP_SRC_CIDR4);
            memcpy(pred + 1, net, 4);
            pred[5] = pfx;
            skimg2_rule_t rule = {0};
            rule.rule_id = 7000U + i; rule.pred_off = 0; rule.pred_len = 6;
            rule.action_idx = 0; rule.winner_rank = 1; rule.position = SKIMG2_POS_PRE;
            rule.mode = SKIMG2_MODE_ENFORCE; rule.reason_id = 1;
            skimg2_action_t act = {0};
            act.access = SKIMG2_ACCESS_ALLOW;
            skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
            uint32_t rref = 0;
            size_t off_bind = sizeof(skimg2_header_t) + 5U * sizeof(skimg_section_desc_t);
            size_t off_rref = (off_bind + sizeof(bind) + 7U) & ~7U;
            size_t off_rule = (off_rref + sizeof(rref) + 7U) & ~7U;
            size_t off_act  = (off_rule + sizeof(rule) + 7U) & ~7U;
            size_t off_pred = (off_act  + sizeof(act)  + 7U) & ~7U;
            size_t total    = (off_pred + sizeof(pred) + 7U) & ~7U;
            uint8_t *buf = calloc(1, total);
            assert(buf != NULL);
            skimg2_header_t hdr = {0};
            memcpy(hdr.magic, SKIMG2_MAGIC, 8);
            hdr.format_version = SKIMG2_VERSION;
            hdr.generation = 77; hdr.revision = 1; hdr.total_bytes = total; hdr.section_count = 5;
            skimg_section_desc_t dirs5[5] = {
                { SKIMG2_SEC_BIND,     0, off_bind, sizeof(bind), 1, sizeof(bind) },
                { SKIMG2_SEC_RULE_REF, 0, off_rref, sizeof(rref), 1, sizeof(rref) },
                { SKIMG2_SEC_RULE,     0, off_rule, sizeof(rule), 1, sizeof(rule) },
                { SKIMG2_SEC_ACTION,   0, off_act,  sizeof(act),  1, sizeof(act)  },
                { SKIMG2_SEC_PRED_BYTES, 0, off_pred, sizeof(pred), sizeof(pred), 1 },
            };
            memcpy(buf, &hdr, sizeof(hdr));
            memcpy(buf + sizeof(hdr), dirs5, sizeof(dirs5));
            memcpy(buf + off_bind, &bind, sizeof(bind));
            memcpy(buf + off_rref, &rref, sizeof(rref));
            memcpy(buf + off_rule, &rule, sizeof(rule));
            memcpy(buf + off_act,  &act,  sizeof(act));
            memcpy(buf + off_pred, pred,  sizeof(pred));
            reseal(buf, total);
            write_temp(cpath, buf, total);
            free(buf);

            product_skimg2_handle_t *hc = NULL;
            product_skimg_error_t cerr = PRODUCT_SKIMG_OK;
            assert(product_skimg2_map_path(cpath, 0, &hc, &cerr) == 1);
            product_skimg2_packet_t pkt = {0};
            pkt.subject_count = 1;
            pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
            pkt.position = SKIMG2_POS_PRE;
            pkt.family = 4;
            uint8_t *slot_addr = is_dst ? pkt.dst_addr : pkt.src_addr;
            memcpy(slot_addr, base_v4, 4);
            product_skimg2_eval_result_t r;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 1 && r.rule_id == 7000U + i);
            /* Flip highest host bit (outside prefix): MUST still match! */
            if (pfx < 32U) {
                slot_addr[pfx / 8U] ^= (uint8_t)(0x80U >> (pfx % 8U));
                product_skimg2_eval(hc, &pkt, &r);
                assert(r.matched == 1);
            }
            /* Flip lowest prefix bit (inside prefix): MUST NOT match! */
            if (pfx > 0U) {
                memcpy(slot_addr, base_v4, 4);
                unsigned bidx = pfx - 1U;
                slot_addr[bidx / 8U] ^= (uint8_t)(0x80U >> (bidx % 8U));
                product_skimg2_eval(hc, &pkt, &r);
                assert(r.matched == 0 && r.deferred_to_post == 0);
            }
            /* Family mismatch (v6) -> FALSE; family unknown (0) -> UNKNOWN deferred! */
            memcpy(slot_addr, base_v4, 4);
            pkt.family = 6;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 0 && r.deferred_to_post == 0);
            pkt.family = 0;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 0 && r.deferred_to_post == 1);
            product_skimg2_release(hc);
        }

        for (uint32_t i = 0; i < n_v6; ++i) {
            uint8_t pfx = v6_pfxs[i];
            uint8_t net[16];
            memcpy(net, base_v6, 16);
            if (pfx < 128U) {
                unsigned pos = pfx / 8U;
                net[pos] &= (uint8_t)(0xffU << (8U - (pfx % 8U)));
                if (pos + 1U < 16U) memset(net + pos + 1U, 0, 15U - pos);
            }
            uint8_t pred[18];
            pred[0] = (uint8_t)(is_dst ? SKIMG2_OP_DST_CIDR6 : SKIMG2_OP_SRC_CIDR6);
            memcpy(pred + 1, net, 16);
            pred[17] = pfx;
            skimg2_rule_t rule = {0};
            rule.rule_id = 8000U + i; rule.pred_off = 0; rule.pred_len = 18;
            rule.action_idx = 0; rule.winner_rank = 1; rule.position = SKIMG2_POS_PRE;
            rule.mode = SKIMG2_MODE_ENFORCE; rule.reason_id = 1;
            skimg2_action_t act = {0};
            act.access = SKIMG2_ACCESS_ALLOW;
            skimg2_bind_t bind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 1 };
            uint32_t rref = 0;
            size_t off_bind = sizeof(skimg2_header_t) + 5U * sizeof(skimg_section_desc_t);
            size_t off_rref = (off_bind + sizeof(bind) + 7U) & ~7U;
            size_t off_rule = (off_rref + sizeof(rref) + 7U) & ~7U;
            size_t off_act  = (off_rule + sizeof(rule) + 7U) & ~7U;
            size_t off_pred = (off_act  + sizeof(act)  + 7U) & ~7U;
            size_t total    = (off_pred + sizeof(pred) + 7U) & ~7U;
            uint8_t *buf = calloc(1, total);
            assert(buf != NULL);
            skimg2_header_t hdr = {0};
            memcpy(hdr.magic, SKIMG2_MAGIC, 8);
            hdr.format_version = SKIMG2_VERSION;
            hdr.generation = 78; hdr.revision = 1; hdr.total_bytes = total; hdr.section_count = 5;
            skimg_section_desc_t dirs5[5] = {
                { SKIMG2_SEC_BIND,     0, off_bind, sizeof(bind), 1, sizeof(bind) },
                { SKIMG2_SEC_RULE_REF, 0, off_rref, sizeof(rref), 1, sizeof(rref) },
                { SKIMG2_SEC_RULE,     0, off_rule, sizeof(rule), 1, sizeof(rule) },
                { SKIMG2_SEC_ACTION,   0, off_act,  sizeof(act),  1, sizeof(act)  },
                { SKIMG2_SEC_PRED_BYTES, 0, off_pred, sizeof(pred), sizeof(pred), 1 },
            };
            memcpy(buf, &hdr, sizeof(hdr));
            memcpy(buf + sizeof(hdr), dirs5, sizeof(dirs5));
            memcpy(buf + off_bind, &bind, sizeof(bind));
            memcpy(buf + off_rref, &rref, sizeof(rref));
            memcpy(buf + off_rule, &rule, sizeof(rule));
            memcpy(buf + off_act,  &act,  sizeof(act));
            memcpy(buf + off_pred, pred,  sizeof(pred));
            reseal(buf, total);
            write_temp(cpath, buf, total);
            free(buf);

            product_skimg2_handle_t *hc = NULL;
            product_skimg_error_t cerr = PRODUCT_SKIMG_OK;
            assert(product_skimg2_map_path(cpath, 0, &hc, &cerr) == 1);
            product_skimg2_packet_t pkt = {0};
            pkt.subject_count = 1;
            pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
            pkt.position = SKIMG2_POS_PRE;
            pkt.family = 6;
            uint8_t *slot_addr = is_dst ? pkt.dst_addr : pkt.src_addr;
            memcpy(slot_addr, base_v6, 16);
            product_skimg2_eval_result_t r;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 1 && r.rule_id == 8000U + i);
            /* Flip highest host bit (outside prefix): MUST still match! */
            if (pfx < 128U) {
                slot_addr[pfx / 8U] ^= (uint8_t)(0x80U >> (pfx % 8U));
                product_skimg2_eval(hc, &pkt, &r);
                assert(r.matched == 1);
            }
            /* Flip lowest prefix bit (inside prefix): MUST NOT match! */
            if (pfx > 0U) {
                memcpy(slot_addr, base_v6, 16);
                unsigned bidx = pfx - 1U;
                slot_addr[bidx / 8U] ^= (uint8_t)(0x80U >> (bidx % 8U));
                product_skimg2_eval(hc, &pkt, &r);
                assert(r.matched == 0 && r.deferred_to_post == 0);
            }
            /* Family mismatch (v4) -> FALSE; family unknown (0) -> UNKNOWN deferred! */
            memcpy(slot_addr, base_v6, 16);
            pkt.family = 4;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 0 && r.deferred_to_post == 0);
            pkt.family = 0;
            product_skimg2_eval(hc, &pkt, &r);
            assert(r.matched == 0 && r.deferred_to_post == 1);
            product_skimg2_release(hc);
        }
    }
    unlink(cpath);
    printf("simd_cidr_boundaries: v4(%u x 2) + v6(%u x 2) PASS\n", n_v4, n_v6);
}

int main(int argc, char **argv) {
    char synth_path[256] = {0};
    int synthetic = (argc < 3);
    const char *img_path = NULL;
    const char *oracle_path = NULL;
    if (synthetic) {
        size_t slen = 0;
        uint8_t *sb = build_synthetic_skimg2(&slen);
        snprintf(synth_path, sizeof(synth_path), "/tmp/skimg2-synth-%d.bin", (int)getpid());
        write_temp(synth_path, sb, slen);
        free(sb);
        img_path = synth_path;
    } else {
        img_path = argv[1];
        oracle_path = argv[2];
    }

    /* 1. Map & verify image via 256 KiB dual-window streaming pread */
    product_skimg2_handle_t *h1 = NULL;
    product_skimg_error_t err = PRODUCT_SKIMG_OK;
    assert(product_skimg2_map_path(img_path, 20ULL * 1024ULL * 1024ULL, &h1, &err) == 1);
    assert(err == PRODUCT_SKIMG_OK && h1 != NULL);
    if (synthetic) {
        assert(product_skimg2_rule_count(h1) == 1);
        assert(product_skimg2_domain_count(h1) == 1);
        assert(product_skimg2_ip4_count(h1) == 1);
        /* Verify empty RULE_NAMES section never performs NULL+0 UB */
        const char *rn = NULL;
        uint16_t rlen = 99;
        assert(product_skimg2_rule_name(h1, 0, &rn, &rlen) == 1);
        assert(rn != NULL && rlen == 0 && rn[0] == '\0');
    } else {
        assert(product_skimg2_rule_count(h1) == 5000);
        assert(product_skimg2_domain_count(h1) == 300000);
        assert(product_skimg2_ip4_count(h1) == 80000);
        assert(product_skimg2_ip6_count(h1) == 20000);
        printf("mapped heavy image: gen=%llu rev=%llu rules=%u domains=%u ip4=%u ip6=%u\n",
               (unsigned long long)product_skimg2_generation(h1),
               (unsigned long long)product_skimg2_revision(h1),
               product_skimg2_rule_count(h1),
               product_skimg2_domain_count(h1),
               product_skimg2_ip4_count(h1),
               product_skimg2_ip6_count(h1));
        /* 2. Differential zero-diff check against Rust scalar oracle */
        check_oracle_tsv(h1, oracle_path);
    }
    test_deterministic_cut1b1_edges();
    test_simd_cidr_boundaries();
    test_cut1b2_scope_runtime();
    test_indexed_differential_fuzz(synthetic ? NULL : h1);

    /* 3. Negative / tamper tests */
    product_skimg2_handle_t *bad = NULL;
    assert(product_skimg2_map_path(img_path, 64, &bad, &err) == 0);
    assert(err == PRODUCT_SKIMG_OVERSIZED && bad == NULL);

    size_t raw_len = 0;
    uint8_t *raw = read_file_all(img_path, &raw_len);
    char tmp_path[256];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/skimg2-test-%d.bin", (int)getpid());

    /* O_RDWR fd and writable 0600 file must both fail NOT_READ_ONLY */
    unlink(tmp_path);
    int rw_fd = open(tmp_path, O_CREAT | O_EXCL | O_RDWR, 0600);
    assert(rw_fd >= 0);
    assert(write(rw_fd, raw, raw_len) == (ssize_t)raw_len);
    assert(product_skimg2_map_fd(rw_fd, 0, &bad, &err) == 0);
    assert(err == PRODUCT_SKIMG_NOT_READ_ONLY && bad == NULL);
    close(rw_fd);
    /* Even opened O_RDONLY, writable mode 0600 must be rejected! */
    assert(product_skimg2_map_path(tmp_path, 0, &bad, &err) == 0);
    assert(err == PRODUCT_SKIMG_NOT_READ_ONLY && bad == NULL);

    /* Payload CRC flip */
    raw[raw_len - 1] ^= 0x55;
    write_temp(tmp_path, raw, raw_len);
    assert(product_skimg2_map_path(tmp_path, 0, &bad, &err) == 0);
    assert(err == PRODUCT_SKIMG_PAYLOAD_CRC && bad == NULL);
    raw[raw_len - 1] ^= 0x55;

    /* Truncated file */
    write_temp(tmp_path, raw, raw_len - 16);
    assert(product_skimg2_map_path(tmp_path, 0, &bad, &err) == 0);
    assert(err == PRODUCT_SKIMG_TRUNCATED && bad == NULL);

    /* Break parent-child monotonic STRINGS invariant (with valid resealed CRC!) */
    {
        uint8_t *broken = malloc(raw_len);
        assert(broken != NULL);
        memcpy(broken, raw, raw_len);
        /* Locate DOMAIN section descriptor (kind == 6) in directory */
        uint32_t sec_count = 0;
        memcpy(&sec_count, broken + 40, 4);
        uint64_t dom_off = 0;
        for (uint32_t s = 0; s < sec_count; ++s) {
            skimg_section_desc_t d;
            memcpy(&d, broken + 64 + s * sizeof(d), sizeof(d));
            if (d.kind == SKIMG2_SEC_DOMAIN) {
                dom_off = d.offset;
                break;
            }
        }
        assert(dom_off != 0);
        /* Corrupt first domain row's name_off from 0 -> 1 to break monotonic packing */
        uint32_t bad_off = 1;
        memcpy(broken + dom_off, &bad_off, 4);
        reseal(broken, raw_len);
        write_temp(tmp_path, broken, raw_len);
        assert(product_skimg2_map_path(tmp_path, 0, &bad, &err) == 0);
        assert(err == PRODUCT_SKIMG_DOMAIN && bad == NULL);
        free(broken);
    }

    /* Same-generation higher revision hot-swap + <= 2 resident BUSY bound */
    uint8_t *rev2 = malloc(raw_len);
    uint8_t *rev3 = malloc(raw_len);
    assert(rev2 && rev3);
    memcpy(rev2, raw, raw_len);
    memcpy(rev3, raw, raw_len);
    uint64_t r2 = 2, r3 = 3;
    memcpy(rev2 + 24, &r2, 8); reseal(rev2, raw_len);
    memcpy(rev3 + 24, &r3, 8); reseal(rev3, raw_len);

    write_temp(tmp_path, rev2, raw_len);
    product_skimg2_handle_t *h2 = NULL;
    assert(product_skimg2_map_path(tmp_path, 0, &h2, &err) == 1);
    write_temp(tmp_path, rev3, raw_len);
    product_skimg2_handle_t *h3 = NULL;
    assert(product_skimg2_map_path(tmp_path, 0, &h3, &err) == 1);

    product_skimg2_slot_t slot;
    product_skimg2_slot_init(&slot, 4);
    assert(product_skimg2_slot_publish(&slot, h1) == PRODUCT_SKIMG_OK);

    /* Out-of-range worker_index >= worker_count must be rejected cleanly */
    assert(product_skimg2_window_pin(&slot, 4) == NULL);

    /* Worker 0 pins rev=1 */
    const product_skimg2_handle_t *pinned = product_skimg2_window_pin(&slot, 0);
    assert(pinned == h1);

    /* Same gen (1), higher rev (2) publishes OK, holding rev=1 in retired */
    assert(product_skimg2_slot_publish(&slot, h2) == PRODUCT_SKIMG_OK);
    assert(product_skimg2_slot_can_publish(&slot) == 0);
    /* Stale rev=2 rejected */
    assert(product_skimg2_slot_publish(&slot, h2) == PRODUCT_SKIMG2_BUSY);
    /* rev=3 blocked with BUSY while worker 0 still pins rev=1 (<= 2 resident images!) */
    assert(product_skimg2_slot_publish(&slot, h3) == PRODUCT_SKIMG2_BUSY);

    /* Worker 0 unpins -> rev=1 reclaimed -> can_publish==1 -> rev=3 succeeds! */
    product_skimg2_window_unpin(&slot, 0);
    assert(product_skimg2_slot_can_publish(&slot) == 1);
    assert(product_skimg2_slot_publish(&slot, h3) == PRODUCT_SKIMG_OK);
    /* Stale rev=2 (gen=1, rev=2 < rev=3) rejected with STALE */
    write_temp(tmp_path, rev2, raw_len);
    product_skimg2_handle_t *h2_stale = NULL;
    assert(product_skimg2_map_path(tmp_path, 0, &h2_stale, &err) == 1);
    assert(product_skimg2_slot_publish(&slot, h2_stale) == PRODUCT_SKIMG_STALE);
    product_skimg2_release(h2_stale);

    /* 4. Multi-threaded hot-swap concurrency test (4 workers + live publisher) */
    volatile int stop = 0;
    pthread_t th[4];
    worker_arg_t args[4];
    for (int i = 0; i < 4; ++i) {
        args[i] = (worker_arg_t){ &slot, (uint32_t)i, &stop, 0 };
        assert(pthread_create(&th[i], NULL, worker_fn, &args[i]) == 0);
    }
    for (uint64_t r = 4; r <= 20; ++r) {
        memcpy(rev3 + 24, &r, 8);
        reseal(rev3, raw_len);
        write_temp(tmp_path, rev3, raw_len);
        product_skimg2_handle_t *hn = NULL;
        assert(product_skimg2_map_path(tmp_path, 0, &hn, &err) == 1);
        int rc;
        while ((rc = product_skimg2_slot_publish(&slot, hn)) == PRODUCT_SKIMG2_BUSY)
            sleep_us(100);
        assert(rc == PRODUCT_SKIMG_OK);
        sleep_us(500);
    }
    __atomic_store_n(&stop, 1, __ATOMIC_RELEASE);
    uint64_t total_evals = 0;
    for (int i = 0; i < 4; ++i) {
        pthread_join(th[i], NULL);
        total_evals += args[i].evals;
    }
    printf("mt_hotswap_stress: 4 workers x 17 live swaps = %llu evals OK\n",
           (unsigned long long)total_evals);
    assert(total_evals > 10000);

    /* Trusted directory boundary, ancestor symlink, subject kind & domain-use checks */
    char tdir[128], tdir_sym[160], tfile[256], tfile_via_sym[256], tlink[256];
    snprintf(tdir, sizeof(tdir), "/tmp/skimg2-trusted-%d", (int)getpid());
    snprintf(tdir_sym, sizeof(tdir_sym), "/tmp/skimg2-tsym-%d", (int)getpid());
    mkdir(tdir, 0700);
    chmod(tdir, 0700);
    unlink(tdir_sym);
    assert(symlink(tdir, tdir_sym) == 0);
    snprintf(tfile, sizeof(tfile), "%s/ok.skimg2", tdir);
    snprintf(tfile_via_sym, sizeof(tfile_via_sym), "%s/ok.skimg2", tdir_sym);
    snprintf(tlink, sizeof(tlink), "%s/sym.skimg2", tdir);
    write_temp(tfile, raw, raw_len);
    unlink(tlink);
    assert(symlink(tfile, tlink) == 0);
    product_skimg2_handle_t *ht = NULL;
    /* Outside trusted dir must be rejected */
    assert(product_skimg2_map_trusted_path(tdir, tmp_path, 0, &ht, &err) == 0);
    assert(err == PRODUCT_SKIMG_NOT_READ_ONLY);
    /* Ancestor symlink in trusted_dir must be rejected */
    assert(product_skimg2_map_trusted_path(tdir_sym, tfile_via_sym, 0, &ht, &err) == 0);
    assert(err == PRODUCT_SKIMG_NOT_READ_ONLY);
    /* Symlink inside trusted dir must be rejected */
    assert(product_skimg2_map_trusted_path(tdir, tlink, 0, &ht, &err) == 0);
    /* Group-writable trusted dir must be rejected */
    chmod(tdir, 0770);
    assert(product_skimg2_map_trusted_path(tdir, tfile, 0, &ht, &err) == 0);
    assert(err == PRODUCT_SKIMG_NOT_READ_ONLY);
    chmod(tdir, 0700);
    /* Valid 0444 regular single-link file inside 0700 trusted dir passes */
    assert(product_skimg2_map_trusted_path(tdir, tfile, 0, &ht, &err) == 1);
    assert(product_skimg2_file_crc32(ht) != 0);
    if (synth_path[0]) {
        assert((product_skimg2_subject_kind_mask(ht) & ~PRODUCT_SKIMG2_SUPPORTED_SUBJECT_MASK) == 0);
        /* Synthetic image rule 0 has empty predicate (no domain); rule 1 is out-of-range */
        assert(product_skimg2_rule_uses_domain(ht, 0) == 0);
        assert(product_skimg2_rule_uses_domain(ht, 999) == 0);
    } else {
        assert(product_skimg2_subject_kind_mask(ht) != 0);
    }
    product_skimg2_release(ht);
    /* Unknown subject_kind > SKIMG2_SUBJECT_SUBNET must fail streaming verify */
    if (synth_path[0]) {
        uint8_t *bad_kind = malloc(raw_len);
        assert(bad_kind != NULL);
        memcpy(bad_kind, raw, raw_len);
        uint64_t bind_off = 0;
        memcpy(&bind_off, bad_kind + sizeof(skimg2_header_t) + offsetof(skimg_section_desc_t, offset), 8);
        uint32_t bad_sk = 99U;
        memcpy(bad_kind + bind_off, &bad_sk, 4);
        reseal(bad_kind, raw_len);
        write_temp(tfile, bad_kind, raw_len);
        assert(product_skimg2_map_trusted_path(tdir, tfile, 0, &ht, &err) == 0);
        assert(err == PRODUCT_SKIMG_KIND);
        free(bad_kind);
    }
    unlink(tlink);
    unlink(tfile);
    unlink(tdir_sym);
    rmdir(tdir);

    /* Post-clear monotonic rollback protection: rev=20 was published, clear,
     * then re-publishing rev=20 (or rev=3) MUST fail with PRODUCT_SKIMG_STALE! */
    assert(product_skimg2_slot_clear(&slot) == PRODUCT_SKIMG_OK);
    write_temp(tmp_path, rev3, raw_len); /* rev3 currently holds r=20 */
    product_skimg2_handle_t *h_rollback = NULL;
    assert(product_skimg2_map_path(tmp_path, 0, &h_rollback, &err) == 1);
    assert(product_skimg2_slot_publish(&slot, h_rollback) == PRODUCT_SKIMG_STALE);
    product_skimg2_release(h_rollback);

    /* Exact + Suffix coexistence on the same domain in SEC_DOMAIN:
     * Row 0: SUFFIX (flags=0) "test.coex" -> set 1
     * Row 1: EXACT  (flags=1) "test.coex" -> set 2
     * Rule 0 (rank 0): AND(DOMAIN_SET(1), DOMAIN_SET(2)) -> DROP (matches apex ONLY)
     * Rule 1 (rank 1): DOMAIN_SET(1) -> ALLOW (matches subdomain ONLY) */
    {
        const char *rdom = "test.coex";
        size_t rlen = strlen(rdom);
        uint8_t pred[32];
        memset(pred, 0, sizeof(pred));
        uint32_t s1 = 1, s2 = 2;
        size_t p = 0;
        pred[p++] = SKIMG2_OP_AND; pred[p++] = 2;
        pred[p++] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + p, &s1, 4); p += 4;
        pred[p++] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + p, &s2, 4); p += 4;
        size_t r0_len = p;
        size_t r1_off = p;
        pred[p++] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + p, &s1, 4); p += 4;
        size_t r1_len = p - r1_off;
        uint32_t pred_pad = (uint32_t)((p + 7U) & ~7U);
        uint32_t str_pad = (uint32_t)((2U * rlen + 7U) & ~7U);
        const uint32_t hdr_sz = 64, dir_sz = 9 * 32;
        uint32_t off = hdr_sz + dir_sz;
        uint32_t off_bind = off; off += 24;
        uint32_t off_rref = off; off += 8;
        uint32_t off_rule = off; off += 80;
        uint32_t off_act  = off; off += 48;
        uint32_t off_pred = off; off += pred_pad;
        uint32_t off_dom  = off; off += 32;
        uint32_t off_str  = off; off += str_pad;
        uint32_t off_svec = off; off += 16;
        uint32_t off_sids = off; off += 8;
        uint8_t *cb = calloc(1, off); assert(cb);
        skimg2_header_t ch; memset(&ch, 0, sizeof(ch));
        memcpy(ch.magic, "SKIMG002", 8);
        ch.format_version = SKIMG2_VERSION; ch.section_count = 9;
        ch.generation = 9; ch.revision = 1; ch.total_bytes = off;
        ch.default_action_idx = 0; ch.default_visibility_mask = 0x7;
        memcpy(cb, &ch, sizeof(ch));
        skimg_section_desc_t cd[9] = {
            { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
            { SKIMG2_SEC_RULE_REF,   0, off_rref,  8, 2,  4 },
            { SKIMG2_SEC_RULE,       0, off_rule, 80, 2, 40 },
            { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
            { SKIMG2_SEC_PRED_BYTES, 0, off_pred, (uint32_t)p, (uint32_t)p, 1 },
            { SKIMG2_SEC_DOMAIN,     0, off_dom,  32, 2, 16 },
            { SKIMG2_SEC_STRINGS,    0, off_str,  (uint32_t)(2U * rlen), (uint32_t)(2U * rlen), 1 },
            { SKIMG2_SEC_SET_VEC,    0, off_svec, 16, 2,  8 },
            { SKIMG2_SEC_SET_IDS,    0, off_sids,  8, 2,  4 },
        };
        memcpy(cb + hdr_sz, cd, sizeof(cd));
        skimg2_bind_t cbind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 2 };
        memcpy(cb + off_bind, &cbind, sizeof(cbind));
        uint32_t crrefs[2] = { 0, 1 }; memcpy(cb + off_rref, crrefs, 8);
        skimg2_rule_t crs[2]; memset(crs, 0, sizeof(crs));
        crs[0].rule_id = 801; crs[0].winner_rank = 0; crs[0].action_idx = 1;
        crs[0].pred_off = 0; crs[0].pred_len = (uint16_t)r0_len;
        crs[0].position = SKIMG2_POS_POST; crs[0].mode = SKIMG2_MODE_ENFORCE;
        crs[1].rule_id = 802; crs[1].winner_rank = 1; crs[1].action_idx = 0;
        crs[1].pred_off = (uint32_t)r1_off; crs[1].pred_len = (uint16_t)r1_len;
        crs[1].position = SKIMG2_POS_POST; crs[1].mode = SKIMG2_MODE_ENFORCE;
        memcpy(cb + off_rule, crs, sizeof(crs));
        skimg2_action_t cacts[2]; memset(cacts, 0, sizeof(cacts));
        cacts[0].access = SKIMG2_ACCESS_ALLOW; cacts[1].access = SKIMG2_ACCESS_DROP;
        memcpy(cb + off_act, cacts, sizeof(cacts));
        memcpy(cb + off_pred, pred, p);
        skimg2_domain_t cdoms[2] = {
            { 0, (uint16_t)rlen, 0, 0, 0 },
            { (uint32_t)rlen, (uint16_t)rlen, SKIMG2_DOMAIN_FLAG_EXACT, 1, 0 },
        };
        memcpy(cb + off_dom, cdoms, sizeof(cdoms));
        memcpy(cb + off_str, rdom, rlen);
        memcpy(cb + off_str + rlen, rdom, rlen);
        skimg2_set_vec_t csvec[2] = { { 0, 1 }, { 1, 1 } };
        memcpy(cb + off_svec, csvec, sizeof(csvec));
        uint32_t csids[2] = { 1, 2 };
        memcpy(cb + off_sids, csids, sizeof(csids));
        reseal(cb, off);
        char cpath[128];
        snprintf(cpath, sizeof(cpath), "/tmp/skimg2-coex-%d.skimg", (int)getpid());
        write_temp(cpath, cb, off);
        product_skimg2_handle_t *hc = NULL;
        assert(product_skimg2_map_path(cpath, 0, &hc, &err) == 1 && hc != NULL);
        product_skimg2_packet_t cpkt; memset(&cpkt, 0, sizeof(cpkt));
        cpkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
        cpkt.subject_count = 1; cpkt.position = SKIMG2_POS_ALL; cpkt.domain_available = 1;
        cpkt.domain = "coex.test"; cpkt.domain_len = 9;
        product_skimg2_eval_result_t cres;
        product_skimg2_eval(hc, &cpkt, &cres);
        assert(cres.matched && cres.rule_id == 801 && cres.action.access == SKIMG2_ACCESS_DROP);
        cpkt.domain = "sub.coex.test"; cpkt.domain_len = 13;
        product_skimg2_eval(hc, &cpkt, &cres);
        assert(cres.matched && cres.rule_id == 802 && cres.action.access == SKIMG2_ACCESS_ALLOW);
        product_skimg2_release(hc);
        /* Reversed flag order (EXACT before SUFFIX) MUST fail streaming verify */
        skimg2_domain_t bad_ord[2] = { cdoms[1], cdoms[0] };
        bad_ord[0].name_off = 0;
        bad_ord[1].name_off = (uint32_t)rlen;
        memcpy(cb + off_dom, bad_ord, sizeof(bad_ord));
        reseal(cb, off);
        write_temp(cpath, cb, off);
        assert(product_skimg2_map_path(cpath, 0, &hc, &err) == 0 && err == PRODUCT_SKIMG_ORDER);
        unlink(cpath);
        free(cb);
    }

    /* Shadow declared action normalization + higher-priority SHADOW over lower-priority ENFORCE ALLOW */
    {
        const uint32_t hdr_sz = 64, dir_sz = 5 * 32;
        uint32_t off = hdr_sz + dir_sz;
        uint32_t off_bind = off; off += 24;
        uint32_t off_rref = off; off += 16;
        uint32_t off_rule = off; off += 120; /* 3 rules */
        uint32_t off_act  = off; off += 72;  /* 3 actions: ALLOW, DROP, REJECT */
        uint32_t off_pred = off; off += 8;   /* OP_TRUE x3 */
        uint8_t *sb = calloc(1, off); assert(sb);
        skimg2_header_t sh; memset(&sh, 0, sizeof(sh));
        memcpy(sh.magic, "SKIMG002", 8);
        sh.format_version = SKIMG2_VERSION;
        sh.section_count = 5;
        sh.generation = 1; sh.revision = 91; sh.total_bytes = off;
        sh.default_action_idx = 0; sh.default_visibility_mask = 0x7;
        memcpy(sb, &sh, sizeof(sh));
        skimg_section_desc_t sd[5] = {
            { SKIMG2_SEC_BIND,       0, off_bind, 24,  1, 24 },
            { SKIMG2_SEC_RULE_REF,   0, off_rref, 12,  3,  4 },
            { SKIMG2_SEC_RULE,       0, off_rule, 120, 3, 40 },
            { SKIMG2_SEC_ACTION,     0, off_act,  72,  3, 24 },
            { SKIMG2_SEC_PRED_BYTES, 0, off_pred,  3,  3,  1 },
        };
        memcpy(sb + hdr_sz, sd, sizeof(sd));
        skimg2_bind_t sbind = { SKIMG2_SUBJECT_ANY, 0, 0, 0, 3 };
        memcpy(sb + off_bind, &sbind, sizeof(sbind));
        uint32_t srrefs[3] = { 0, 1, 2 };
        memcpy(sb + off_rref, srrefs, 12);
        skimg2_rule_t srs[3]; memset(srs, 0, sizeof(srs));
        /* Rule 0 (rank 0): SHADOW DROP */
        srs[0].rule_id = 901; srs[0].winner_rank = 0; srs[0].action_idx = 1;
        srs[0].pred_off = 0; srs[0].pred_len = 1; srs[0].position = SKIMG2_POS_PRE; srs[0].mode = SKIMG2_MODE_SHADOW;
        /* Rule 1 (rank 1): SHADOW ALLOW (never beats rank 0 shadow) */
        srs[1].rule_id = 902; srs[1].winner_rank = 1; srs[1].action_idx = 0;
        srs[1].pred_off = 1; srs[1].pred_len = 1; srs[1].position = SKIMG2_POS_PRE; srs[1].mode = SKIMG2_MODE_SHADOW;
        /* Rule 2 (rank 2): ENFORCE ALLOW */
        srs[2].rule_id = 903; srs[2].winner_rank = 2; srs[2].action_idx = 0;
        srs[2].pred_off = 2; srs[2].pred_len = 1; srs[2].position = SKIMG2_POS_PRE; srs[2].mode = SKIMG2_MODE_ENFORCE;
        memcpy(sb + off_rule, srs, sizeof(srs));
        skimg2_action_t sacts[3]; memset(sacts, 0, sizeof(sacts));
        sacts[0].access = SKIMG2_ACCESS_ALLOW;
        sacts[1].access = SKIMG2_ACCESS_DROP;
        sacts[2].access = SKIMG2_ACCESS_REJECT;
        memcpy(sb + off_act, sacts, sizeof(sacts));
        sb[off_pred] = SKIMG2_OP_TRUE; sb[off_pred + 1] = SKIMG2_OP_TRUE; sb[off_pred + 2] = SKIMG2_OP_TRUE;
        reseal(sb, off);
        char spath[128];
        snprintf(spath, sizeof(spath), "/tmp/skimg2-shadow-enum-%d.skimg", (int)getpid());
        write_temp(spath, sb, off);
        product_skimg2_handle_t *hs = NULL;
        assert(product_skimg2_map_path(spath, 0, &hs, &err) == 1 && hs != NULL);
        product_skimg2_packet_t spkt; memset(&spkt, 0, sizeof(spkt));
        spkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0 };
        spkt.subject_count = 1; spkt.position = SKIMG2_POS_ALL;
        product_skimg2_eval_result_t sres;
        product_skimg2_eval(hs, &spkt, &sres);
        assert(sres.matched && sres.rule_id == 903 && sres.action.access == SKIMG2_ACCESS_ALLOW);
        assert(sres.shadow_count == 2 && sres.shadow_rule_id == 901 && sres.shadow_winner_rank == 0);
        assert(sres.shadow_declared_action == SKIMG2_ACCESS_DROP);
        /* Verify mapping to PRODUCT_L4_POLICY_ACTION_* and shadow attribution over lower-rank ENFORCE ALLOW */
        product_l4_policy_match_result_t mr; memset(&mr, 0, sizeof(mr));
        mr.evaluation = PRODUCT_L4_POLICY_EVALUATION_MATCH;
        mr.rule_id = sres.rule_id; mr.rule_index = sres.rule_idx; mr.winner_rank = sres.winner_rank;
        mr.mode = SKIMG2_MODE_ENFORCE;
        mr.action = PRODUCT_L4_POLICY_ACTION_ALLOW; mr.actual_action = PRODUCT_L4_POLICY_ACTION_ALLOW;
        mr.skimg2_shadow_count = sres.shadow_count;
        mr.skimg2_shadow_rule_id = sres.shadow_rule_id;
        mr.skimg2_shadow_rule_index = sres.shadow_rule_idx;
        mr.skimg2_shadow_winner_rank = sres.shadow_winner_rank;
        mr.skimg2_shadow_declared_action =
            (sres.shadow_declared_action == SKIMG2_ACCESS_DROP || sres.shadow_declared_action == SKIMG2_ACCESS_REJECT)
            ? PRODUCT_L4_POLICY_ACTION_DROP : PRODUCT_L4_POLICY_ACTION_ALLOW;
        product_policy_apply_shadow_attribution(&mr);
        assert(mr.rule_id == 901 && mr.mode == SKIMG2_MODE_SHADOW);
        assert(mr.action == PRODUCT_L4_POLICY_ACTION_DROP && mr.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
        product_skimg2_release(hs);

        /* Also verify SHADOW ALLOW -> declared=ALLOW(1), actual=ALLOW(1) */
        srs[0].action_idx = 0; /* ALLOW */
        memcpy(sb + off_rule, srs, sizeof(srs));
        reseal(sb, off);
        write_temp(spath, sb, off);
        assert(product_skimg2_map_path(spath, 0, &hs, &err) == 1 && hs != NULL);
        product_skimg2_eval(hs, &spkt, &sres);
        assert(sres.shadow_declared_action == SKIMG2_ACCESS_ALLOW);
        memset(&mr, 0, sizeof(mr));
        mr.evaluation = PRODUCT_L4_POLICY_EVALUATION_NO_MATCH;
        mr.skimg2_shadow_count = sres.shadow_count;
        mr.skimg2_shadow_rule_id = sres.shadow_rule_id;
        mr.skimg2_shadow_rule_index = sres.shadow_rule_idx;
        mr.skimg2_shadow_winner_rank = sres.shadow_winner_rank;
        mr.skimg2_shadow_declared_action =
            (sres.shadow_declared_action == SKIMG2_ACCESS_DROP || sres.shadow_declared_action == SKIMG2_ACCESS_REJECT)
            ? PRODUCT_L4_POLICY_ACTION_DROP : PRODUCT_L4_POLICY_ACTION_ALLOW;
        product_policy_apply_shadow_attribution(&mr);
        assert(mr.rule_id == 901 && mr.mode == SKIMG2_MODE_SHADOW);
        assert(mr.action == PRODUCT_L4_POLICY_ACTION_ALLOW && mr.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
        product_skimg2_release(hs);
        unlink(spath);
        free(sb);
    }

    /* ADR-0012: Subject-scoped Resource Scope gating (`product_skimg2_packet_may_touch_scope`) */
    {
        const uint32_t hdr_sz = 64, dir_sz = 6 * 32;
        uint32_t off = hdr_sz + dir_sz;
        uint32_t off_bind  = off; off += 48; /* 2 bindings: UID 1001 (scoped), UID 1002 (unscoped) */
        uint32_t off_rref  = off; off += 8;  /* 2 rule refs */
        uint32_t off_rule  = off; off += 80; /* 2 rules */
        uint32_t off_act   = off; off += 48; /* 2 actions: ALLOW(scope=0), ALLOW(scope=1) */
        uint32_t off_pred  = off; off += 8;  /* OP_TRUE x2 */
        uint32_t off_scope = off; off += (uint32_t)sizeof(skimg_scope_entry_t);
        uint8_t *gb = calloc(1, off); assert(gb);
        skimg2_header_t gh; memset(&gh, 0, sizeof(gh));
        memcpy(gh.magic, "SKIMG002", 8);
        gh.format_version = SKIMG2_VERSION;
        gh.section_count = 6;
        gh.generation = 1; gh.revision = 95; gh.total_bytes = off;
        gh.default_action_idx = 0; gh.default_visibility_mask = 0x7;
        memcpy(gb, &gh, sizeof(gh));
        skimg_section_desc_t gd[6] = {
            { SKIMG2_SEC_BIND,       0, off_bind,  48, 2, 24 },
            { SKIMG2_SEC_RULE_REF,   0, off_rref,   8, 2,  4 },
            { SKIMG2_SEC_RULE,       0, off_rule,  80, 2, 40 },
            { SKIMG2_SEC_ACTION,     0, off_act,   48, 2, 24 },
            { SKIMG2_SEC_PRED_BYTES, 0, off_pred,   2, 2,  1 },
            { SKIMG2_SEC_SCOPE,      0, off_scope, (uint32_t)sizeof(skimg_scope_entry_t), 1, (uint32_t)sizeof(skimg_scope_entry_t) },
        };
        memcpy(gb + hdr_sz, gd, sizeof(gd));
        skimg2_bind_t gbinds[2] = {
            { SKIMG2_SUBJECT_UID, 0, 1001, 0, 1 },
            { SKIMG2_SUBJECT_UID, 0, 1002, 1, 1 },
        };
        memcpy(gb + off_bind, gbinds, sizeof(gbinds));
        uint32_t grrefs[2] = { 0, 1 };
        memcpy(gb + off_rref, grrefs, sizeof(grrefs));
        skimg2_rule_t grs[2]; memset(grs, 0, sizeof(grs));
        grs[0].rule_id = 1001; grs[0].winner_rank = 0; grs[0].action_idx = 1; /* scope_id = 1 */
        grs[0].pred_off = 0; grs[0].pred_len = 1; grs[0].position = SKIMG2_POS_PRE; grs[0].mode = SKIMG2_MODE_ENFORCE;
        grs[1].rule_id = 1002; grs[1].winner_rank = 1; grs[1].action_idx = 0; /* scope_id = 0 */
        grs[1].pred_off = 1; grs[1].pred_len = 1; grs[1].position = SKIMG2_POS_PRE; grs[1].mode = SKIMG2_MODE_ENFORCE;
        memcpy(gb + off_rule, grs, sizeof(grs));
        skimg2_action_t gacts[2]; memset(gacts, 0, sizeof(gacts));
        gacts[0].access = SKIMG2_ACCESS_ALLOW; gacts[0].scope_id = 0;
        gacts[1].access = SKIMG2_ACCESS_ALLOW; gacts[1].scope_id = 1;
        memcpy(gb + off_act, gacts, sizeof(gacts));
        gb[off_pred] = SKIMG2_OP_TRUE; gb[off_pred + 1] = SKIMG2_OP_TRUE;
        skimg_scope_entry_t gsc; memset(&gsc, 0, sizeof(gsc));
        gsc.scope_id = 1; gsc.rate_bps = 1000000; gsc.burst_bytes = 65536;
        memcpy(gb + off_scope, &gsc, sizeof(gsc));
        reseal(gb, off);
        char gpath[128];
        snprintf(gpath, sizeof(gpath), "/tmp/skimg2-scope-gate-%d.skimg", (int)getpid());
        write_temp(gpath, gb, off);
        product_skimg2_handle_t *hg = NULL;
        assert(product_skimg2_map_path(gpath, 0, &hg, &err) == 1 && hg != NULL);
        assert(product_skimg2_scope_count(hg) == 1);
        /* UID 1001 has scope -> MUST NOT promote */
        assert(product_skimg2_packet_may_touch_scope(hg, 1, 1001, 0, 0, 0, 0) == 1);
        /* Unknown UID -> Fail-Closed MUST NOT promote */
        assert(product_skimg2_packet_may_touch_scope(hg, 0, 0, 0, 0, 0, 0) == 1);
        /* UID 1002 has no scope -> eligible for ct-fastpath */
        assert(product_skimg2_packet_may_touch_scope(hg, 1, 1002, 0, 0, 0, 0) == 0);
        /* Unmentioned UID 1003 -> eligible for ct-fastpath */
        assert(product_skimg2_packet_may_touch_scope(hg, 1, 1003, 0, 0, 0, 0) == 0);
        product_skimg2_release(hg);

        /* When default action carries scope_id != 0, ALL subjects must report may_touch_scope == 1 */
        gh.default_action_idx = 1;
        memcpy(gb, &gh, sizeof(gh));
        reseal(gb, off);
        write_temp(gpath, gb, off);
        assert(product_skimg2_map_path(gpath, 0, &hg, &err) == 1 && hg != NULL);
        assert(product_skimg2_packet_may_touch_scope(hg, 1, 1002, 0, 0, 0, 0) == 1);
        product_skimg2_release(hg);

        /* When SUBJECT_ANY carries a scoped rule, ALL subjects must report may_touch_scope == 1 */
        gh.default_action_idx = 0;
        memcpy(gb, &gh, sizeof(gh));
        gbinds[0].subject_kind = SKIMG2_SUBJECT_ANY;
        gbinds[0].subject_id = 0;
        memcpy(gb + off_bind, gbinds, sizeof(gbinds));
        reseal(gb, off);
        write_temp(gpath, gb, off);
        assert(product_skimg2_map_path(gpath, 0, &hg, &err) == 1 && hg != NULL);
        assert(product_skimg2_packet_may_touch_scope(hg, 1, 1002, 0, 0, 0, 0) == 1);
        product_skimg2_release(hg);
        unlink(gpath);
        free(gb);
    }

    /* C-P1-07 & C-P0-10/11: dynamic worker_count sync preserves active handle &
     * policy safety flags accurately distinguish empty-predicate vs scoped/L4 rules. */
    {
        if (synthetic) {
            /* Synthetic h1 has pred_len=0, SUBJECT_ANY, PASS -> neither safety flag set. */
            assert(product_skimg2_has_domain_or_sni_rules(h1) == 0U);
            assert(product_skimg2_has_l4_evasion_rules(h1) == 0U);
        }
        skimg_scope_entry_t sc;
        memset(&sc, 0, sizeof(sc));
        sc.scope_id = 1;
        sc.rate_bps = 1000000;
        sc.burst_bytes = 65536;
        size_t slen = 0;
        uint8_t *sb = build_scoped_skimg2(1, 2, &sc, 1, 1, &slen);
        char spath[256];
        snprintf(spath, sizeof(spath), "/tmp/skimg2-safety-%d.bin", (int)getpid());
        write_temp(spath, sb, slen);
        free(sb);
        product_skimg2_handle_t *hs = NULL;
        assert(product_skimg2_map_path(spath, 0, &hs, &err) == 1 && hs != NULL);
        assert(product_skimg2_has_l4_evasion_rules(hs) == 1U);
        product_skimg2_slot_t dslot;
        product_skimg2_slot_init(&dslot, 2);
        assert(product_skimg2_slot_publish(&dslot, hs) == PRODUCT_SKIMG_OK);
        assert(product_skimg2_window_pin(&dslot, 2) == NULL);
        assert(product_skimg2_slot_sync_worker_count(&dslot, 4) == PRODUCT_SKIMG_OK);
        assert(dslot.worker_count == 4U);
        const product_skimg2_handle_t *p3 = product_skimg2_window_pin(&dslot, 3);
        assert(p3 == hs);
        product_skimg2_window_unpin(&dslot, 3);
        assert(product_skimg2_window_pin(&dslot, 4) == NULL);
        product_skimg2_slot_clear(&dslot);
        product_skimg2_slot_destroy(&dslot);
        product_skimg2_release(hs);
        unlink(spath);

        /* M-P1-3: Default ALLOW with L3 DST_CIDR4 ENFORCE DROP rule MUST set has_l4_evasion_rules=1
         * (fragment overflow bypass would otherwise skip full policy evaluation). */
        uint8_t *l3b = calloc(1, 4096);
        assert(l3b != NULL);
        skimg2_header_t lh; memset(&lh, 0, sizeof(lh));
        memcpy(lh.magic, SKIMG2_MAGIC, 8);
        lh.format_version = SKIMG2_VERSION;
        lh.generation = 1; lh.revision = 10; lh.section_count = 5;
        lh.default_action_idx = 0; /* ALLOW */
        size_t loff = sizeof(lh) + 5 * sizeof(skimg_section_desc_t);
        skimg_section_desc_t ldir[5]; memset(ldir, 0, sizeof(ldir));
        /* ACTION[0]=ALLOW, ACTION[1]=DROP */
        size_t lo_act = loff; loff += 2 * sizeof(skimg2_action_t);
        /* RULE[0]: ENFORCE DROP with DST_CIDR4 predicate */
        size_t lo_rule = loff; loff += sizeof(skimg2_rule_t);
        /* PRED: OP_DST_CIDR4 (1 byte op + 4 byte ip + 1 byte prefix = 6 bytes) */
        size_t lo_pred = loff; loff += 8;
        /* BIND[0]: SUBJECT_ANY -> rule 0 */
        size_t lo_bind = loff; loff += sizeof(skimg2_bind_t);
        /* RULE_REF[0] = 0 */
        size_t lo_rref = loff; loff += 8;
        ldir[0] = (skimg_section_desc_t){ SKIMG2_SEC_ACTION, 0, (uint32_t)lo_act, (uint32_t)(2 * sizeof(skimg2_action_t)), 2, (uint32_t)sizeof(skimg2_action_t) };
        ldir[1] = (skimg_section_desc_t){ SKIMG2_SEC_RULE, 0, (uint32_t)lo_rule, (uint32_t)sizeof(skimg2_rule_t), 1, (uint32_t)sizeof(skimg2_rule_t) };
        ldir[2] = (skimg_section_desc_t){ SKIMG2_SEC_PRED_BYTES, 0, (uint32_t)lo_pred, 6, 6, 1 };
        ldir[3] = (skimg_section_desc_t){ SKIMG2_SEC_BIND, 0, (uint32_t)lo_bind, (uint32_t)sizeof(skimg2_bind_t), 1, (uint32_t)sizeof(skimg2_bind_t) };
        ldir[4] = (skimg_section_desc_t){ SKIMG2_SEC_RULE_REF, 0, (uint32_t)lo_rref, 4, 1, 4 };
        lh.total_bytes = (uint32_t)loff;
        memcpy(l3b, &lh, sizeof(lh));
        memcpy(l3b + sizeof(lh), ldir, sizeof(ldir));
        skimg2_action_t lacts[2]; memset(lacts, 0, sizeof(lacts));
        lacts[0].access = SKIMG2_ACCESS_ALLOW;
        lacts[1].access = SKIMG2_ACCESS_DROP;
        memcpy(l3b + lo_act, lacts, sizeof(lacts));
        skimg2_rule_t lr; memset(&lr, 0, sizeof(lr));
        lr.rule_id = 777; lr.winner_rank = 0; lr.action_idx = 1;
        lr.pred_off = 0; lr.pred_len = 6; lr.position = SKIMG2_POS_PRE; lr.mode = SKIMG2_MODE_ENFORCE;
        memcpy(l3b + lo_rule, &lr, sizeof(lr));
        l3b[lo_pred + 0] = SKIMG2_OP_DST_CIDR4;
        l3b[lo_pred + 1] = 198; l3b[lo_pred + 2] = 51; l3b[lo_pred + 3] = 100; l3b[lo_pred + 4] = 0;
        l3b[lo_pred + 5] = 24;
        skimg2_bind_t lb; memset(&lb, 0, sizeof(lb));
        lb.subject_kind = SKIMG2_SUBJECT_ANY; lb.first_ref = 0; lb.ref_count = 1;
        memcpy(l3b + lo_bind, &lb, sizeof(lb));
        uint32_t lref = 0;
        memcpy(l3b + lo_rref, &lref, sizeof(lref));
        reseal(l3b, loff);
        char l3path[256];
        snprintf(l3path, sizeof(l3path), "/tmp/skimg2-l3evasion-%d.bin", (int)getpid());
        write_temp(l3path, l3b, loff);
        product_skimg2_handle_t *hl3 = NULL;
        assert(product_skimg2_map_path(l3path, 0, &hl3, &err) == 1 && hl3 != NULL);
        assert(product_skimg2_has_l4_evasion_rules(hl3) == 1U);
        assert(product_skimg2_has_domain_or_sni_rules(hl3) == 0U);
        product_skimg2_release(hl3);
        /* Also verify DEVICE subject binding with OP_TRUE + ENFORCE ALLOW sets has_l4_evasion_rules=1. */
        lacts[1].access = SKIMG2_ACCESS_ALLOW;
        memcpy(l3b + lo_act, lacts, sizeof(lacts));
        lr.pred_len = 1;
        memcpy(l3b + lo_rule, &lr, sizeof(lr));
        l3b[lo_pred + 0] = SKIMG2_OP_TRUE;
        ldir[2].length = 1; ldir[2].entry_count = 1;
        memcpy(l3b + sizeof(lh), ldir, sizeof(ldir));
        lb.subject_kind = SKIMG2_SUBJECT_DEVICE; lb.subject_id = 0x12345678ULL;
        memcpy(l3b + lo_bind, &lb, sizeof(lb));
        reseal(l3b, loff);
        write_temp(l3path, l3b, loff);
        assert(product_skimg2_map_path(l3path, 0, &hl3, &err) == 1 && hl3 != NULL);
        assert(product_skimg2_has_l4_evasion_rules(hl3) == 1U);
        product_skimg2_release(hl3);
        unlink(l3path);
        free(l3b);
    }

    /* R2-P1-1: domain_unknown_before_winner precision test:
     * (a) High-priority ENFORCE ALLOW (rank 0) + lower-priority SHADOW (rank 1, defers PRE->POST)
     *     + lower-priority ENFORCE domain DENY (rank 2) -> domain_unknown_before_winner == 0!
     * (b) Higher-priority ENFORCE domain DENY (rank 0) + lower-priority ENFORCE ALLOW (rank 1)
     *     -> domain_unknown_before_winner == 1 when domain_available == 0! */
    {
        uint8_t *db = calloc(1, 2048); assert(db != NULL);
        skimg2_header_t dh; memset(&dh, 0, sizeof(dh));
        memcpy(dh.magic, SKIMG2_MAGIC, 8);
        dh.format_version = SKIMG2_VERSION;
        dh.generation = 1; dh.revision = 11; dh.section_count = 5;
        dh.default_action_idx = 0; /* ALLOW */
        size_t doff = sizeof(dh) + 5 * sizeof(skimg_section_desc_t);
        skimg_section_desc_t ddir[5]; memset(ddir, 0, sizeof(ddir));
        size_t do_act = doff; doff += 2 * sizeof(skimg2_action_t);
        size_t do_rule = doff; doff += 3 * sizeof(skimg2_rule_t);
        size_t do_pred = doff; doff += 8; /* 3 contiguous 1-byte predicates */
        size_t do_bind = doff; doff += sizeof(skimg2_bind_t);
        size_t do_rref = doff; doff += 16; /* 3 * 4 bytes */
        ddir[0] = (skimg_section_desc_t){ SKIMG2_SEC_ACTION, 0, (uint32_t)do_act, (uint32_t)(2 * sizeof(skimg2_action_t)), 2, (uint32_t)sizeof(skimg2_action_t) };
        ddir[1] = (skimg_section_desc_t){ SKIMG2_SEC_RULE, 0, (uint32_t)do_rule, (uint32_t)(3 * sizeof(skimg2_rule_t)), 3, (uint32_t)sizeof(skimg2_rule_t) };
        ddir[2] = (skimg_section_desc_t){ SKIMG2_SEC_PRED_BYTES, 0, (uint32_t)do_pred, 3, 3, 1 };
        ddir[3] = (skimg_section_desc_t){ SKIMG2_SEC_BIND, 0, (uint32_t)do_bind, (uint32_t)sizeof(skimg2_bind_t), 1, (uint32_t)sizeof(skimg2_bind_t) };
        ddir[4] = (skimg_section_desc_t){ SKIMG2_SEC_RULE_REF, 0, (uint32_t)do_rref, 12, 3, 4 };
        dh.total_bytes = (uint32_t)doff;
        memcpy(db, &dh, sizeof(dh));
        memcpy(db + sizeof(dh), ddir, sizeof(ddir));
        skimg2_action_t dacts[2]; memset(dacts, 0, sizeof(dacts));
        dacts[0].access = SKIMG2_ACCESS_ALLOW;
        dacts[1].access = SKIMG2_ACCESS_DROP;
        memcpy(db + do_act, dacts, sizeof(dacts));
        skimg2_bind_t dbind; memset(&dbind, 0, sizeof(dbind));
        dbind.subject_kind = SKIMG2_SUBJECT_ANY; dbind.first_ref = 0; dbind.ref_count = 3;
        memcpy(db + do_bind, &dbind, sizeof(dbind));
        uint32_t drefs[3] = { 0, 1, 2 };
        memcpy(db + do_rref, drefs, sizeof(drefs));

        /* Case (a): rank 0 ENFORCE PRE ALLOW, rank 1 SHADOW POST SNI_ABSENT, rank 2 ENFORCE POST SNI_ABSENT DROP */
        db[do_pred + 0] = SKIMG2_OP_TRUE;
        db[do_pred + 1] = SKIMG2_OP_SNI_ABSENT;
        db[do_pred + 2] = SKIMG2_OP_SNI_ABSENT;
        skimg2_rule_t dr[3]; memset(dr, 0, sizeof(dr));
        dr[0].rule_id = 1001; dr[0].winner_rank = 0; dr[0].action_idx = 0;
        dr[0].pred_off = 0; dr[0].pred_len = 1; dr[0].position = SKIMG2_POS_PRE; dr[0].mode = SKIMG2_MODE_ENFORCE;
        dr[1].rule_id = 1002; dr[1].winner_rank = 1; dr[1].action_idx = 1;
        dr[1].pred_off = 1; dr[1].pred_len = 1; dr[1].position = SKIMG2_POS_POST; dr[1].mode = SKIMG2_MODE_SHADOW;
        dr[2].rule_id = 1003; dr[2].winner_rank = 2; dr[2].action_idx = 1;
        dr[2].pred_off = 2; dr[2].pred_len = 1; dr[2].position = SKIMG2_POS_POST; dr[2].mode = SKIMG2_MODE_ENFORCE;
        memcpy(db + do_rule, dr, sizeof(dr));
        reseal(db, doff);
        char dpath[256];
        snprintf(dpath, sizeof(dpath), "/tmp/skimg2-domunk-%d.bin", (int)getpid());
        write_temp(dpath, db, doff);
        product_skimg2_handle_t *hd = NULL;
        assert(product_skimg2_map_path(dpath, 0, &hd, &err) == 1 && hd != NULL);
        product_skimg2_packet_t pkt; memset(&pkt, 0, sizeof(pkt));
        pkt.protocol = 6; pkt.dst_port = 443; pkt.position = SKIMG2_POS_ALL;
        pkt.subject_count = 1; pkt.subjects[0].kind = SKIMG2_SUBJECT_ANY;
        pkt.domain_available = 0; pkt.sni_result = 0;
        product_skimg2_eval_result_t res;
        product_skimg2_eval(hd, &pkt, &res);
        assert(res.matched == 1 && res.rule_id == 1001 && res.action.access == SKIMG2_ACCESS_ALLOW);
        assert(res.domain_unknown_before_winner == 0U);
        product_skimg2_release(hd);

        /* Case (b): rank 0 ENFORCE POST SNI_ABSENT DROP, rank 1 ENFORCE POST ALLOW -> domain_unknown_before_winner == 1 */
        db[do_pred + 0] = SKIMG2_OP_SNI_ABSENT;
        db[do_pred + 1] = SKIMG2_OP_TRUE;
        db[do_pred + 2] = SKIMG2_OP_SNI_ABSENT;
        dr[0].rule_id = 2001; dr[0].winner_rank = 0; dr[0].action_idx = 1;
        dr[0].pred_off = 0; dr[0].pred_len = 1; dr[0].position = SKIMG2_POS_POST; dr[0].mode = SKIMG2_MODE_ENFORCE;
        dr[1].rule_id = 2002; dr[1].winner_rank = 1; dr[1].action_idx = 0;
        dr[1].pred_off = 1; dr[1].pred_len = 1; dr[1].position = SKIMG2_POS_POST; dr[1].mode = SKIMG2_MODE_ENFORCE;
        dr[2].rule_id = 2003; dr[2].winner_rank = 2; dr[2].action_idx = 1;
        dr[2].pred_off = 2; dr[2].pred_len = 1; dr[2].position = SKIMG2_POS_POST; dr[2].mode = SKIMG2_MODE_SHADOW;
        memcpy(db + do_rule, dr, sizeof(dr));
        reseal(db, doff);
        write_temp(dpath, db, doff);
        assert(product_skimg2_map_path(dpath, 0, &hd, &err) == 1 && hd != NULL);
        product_skimg2_eval(hd, &pkt, &res);
        assert(res.matched == 1 && res.rule_id == 2002 && res.action.access == SKIMG2_ACCESS_ALLOW);
        assert(res.domain_unknown_before_winner == 1U);
        product_skimg2_release(hd);

        /* Case (c) R3: Cross-rule pollution & compound predicate precision:
         *  - Rule 0: SHADOW POST SNI_ABSENT (returns TRI_UNKNOWN with domain_unknown=1, SHADOW)
         *  - Rule 1: ENFORCE POST SIMPLE_EXACT DST_PORT_RANGE(443,443) (no domain pred, TRI_UNKNOWN when ports_available=0)
         *  - Rule 2: ENFORCE POST AND(OR(DOMAIN_SET(1), TRUE), DST_PORT_RANGE(443,443)) (TRI_UNKNOWN solely from port, NOT domain!)
         * Both indexed fast-path and scalar oracle MUST return domain_unknown_before_winner == 0! */
        uint8_t *cb = calloc(1, 2048); assert(cb != NULL);
        skimg2_header_t ch; memset(&ch, 0, sizeof(ch));
        memcpy(ch.magic, SKIMG2_MAGIC, 8);
        ch.format_version = SKIMG2_VERSION;
        ch.generation = 1; ch.revision = 12; ch.section_count = 5;
        ch.default_action_idx = 0; /* ALLOW */
        size_t coff = sizeof(ch) + 5 * sizeof(skimg_section_desc_t);
        skimg_section_desc_t cdir[5]; memset(cdir, 0, sizeof(cdir));
        size_t co_act = coff; coff += 2 * sizeof(skimg2_action_t);
        size_t co_rule = coff; coff += 3 * sizeof(skimg2_rule_t);
        /* Pred 0 (1B): SNI_ABSENT
         * Pred 1 (5B): DST_PORT_RANGE(443, 443) -> eligible for SKIMG2_RFAST_SIMPLE_EXACT!
         * Pred 2 (15B): AND(2, OR(2, DOMAIN_SET(1), TRUE), DST_PORT_RANGE(443, 443)) */
        uint8_t cpreds[24]; memset(cpreds, 0, sizeof(cpreds));
        uint32_t p0_off = 0, p0_len = 1;
        cpreds[0] = SKIMG2_OP_SNI_ABSENT;
        uint32_t p1_off = 1, p1_len = 5;
        cpreds[1] = SKIMG2_OP_DST_PORT_RANGE;
        uint16_t p443 = 443;
        memcpy(cpreds + 2, &p443, 2); memcpy(cpreds + 4, &p443, 2);
        uint32_t p2_off = 6;
        uint32_t k = p2_off;
        cpreds[k++] = SKIMG2_OP_AND; cpreds[k++] = 2;
        cpreds[k++] = SKIMG2_OP_OR;  cpreds[k++] = 2;
        cpreds[k++] = SKIMG2_OP_DOMAIN_SET;
        uint32_t dsid = 1;
        memcpy(cpreds + k, &dsid, 4); k += 4;
        cpreds[k++] = SKIMG2_OP_TRUE;
        cpreds[k++] = SKIMG2_OP_DST_PORT_RANGE;
        memcpy(cpreds + k, &p443, 2); k += 2;
        memcpy(cpreds + k, &p443, 2); k += 2;
        uint32_t p2_len = k - p2_off;
        size_t co_pred = coff; coff += 24;
        size_t co_bind = coff; coff += sizeof(skimg2_bind_t);
        size_t co_rref = coff; coff += 16;
        cdir[0] = (skimg_section_desc_t){ SKIMG2_SEC_ACTION, 0, (uint32_t)co_act, (uint32_t)(2 * sizeof(skimg2_action_t)), 2, (uint32_t)sizeof(skimg2_action_t) };
        cdir[1] = (skimg_section_desc_t){ SKIMG2_SEC_RULE, 0, (uint32_t)co_rule, (uint32_t)(3 * sizeof(skimg2_rule_t)), 3, (uint32_t)sizeof(skimg2_rule_t) };
        cdir[2] = (skimg_section_desc_t){ SKIMG2_SEC_PRED_BYTES, 0, (uint32_t)co_pred, k, k, 1 };
        cdir[3] = (skimg_section_desc_t){ SKIMG2_SEC_BIND, 0, (uint32_t)co_bind, (uint32_t)sizeof(skimg2_bind_t), 1, (uint32_t)sizeof(skimg2_bind_t) };
        cdir[4] = (skimg_section_desc_t){ SKIMG2_SEC_RULE_REF, 0, (uint32_t)co_rref, 12, 3, 4 };
        ch.total_bytes = (uint32_t)coff;
        memcpy(cb, &ch, sizeof(ch));
        memcpy(cb + sizeof(ch), cdir, sizeof(cdir));
        memcpy(cb + co_act, dacts, sizeof(dacts));
        memcpy(cb + co_pred, cpreds, k);
        memcpy(cb + co_bind, &dbind, sizeof(dbind));
        memcpy(cb + co_rref, drefs, sizeof(drefs));
        skimg2_rule_t cr[3]; memset(cr, 0, sizeof(cr));
        cr[0].rule_id = 3001; cr[0].winner_rank = 0; cr[0].action_idx = 1;
        cr[0].pred_off = p0_off; cr[0].pred_len = p0_len; cr[0].position = SKIMG2_POS_POST; cr[0].mode = SKIMG2_MODE_SHADOW;
        cr[1].rule_id = 3002; cr[1].winner_rank = 1; cr[1].action_idx = 1;
        cr[1].pred_off = p1_off; cr[1].pred_len = p1_len; cr[1].position = SKIMG2_POS_POST; cr[1].mode = SKIMG2_MODE_ENFORCE;
        cr[2].rule_id = 3003; cr[2].winner_rank = 2; cr[2].action_idx = 1;
        cr[2].pred_off = p2_off; cr[2].pred_len = p2_len; cr[2].position = SKIMG2_POS_POST; cr[2].mode = SKIMG2_MODE_ENFORCE;
        memcpy(cb + co_rule, cr, sizeof(cr));
        reseal(cb, coff);
        write_temp(dpath, cb, coff);
        assert(product_skimg2_map_path(dpath, 0, &hd, &err) == 1 && hd != NULL);
        product_skimg2_packet_t cpkt; memset(&cpkt, 0, sizeof(cpkt));
        cpkt.family = 4; cpkt.protocol = 6; cpkt.ports_available = 0;
        cpkt.position = SKIMG2_POS_ALL;
        cpkt.subject_count = 1; cpkt.subjects[0].kind = SKIMG2_SUBJECT_ANY;
        cpkt.domain_available = 0; cpkt.sni_result = 0;
        product_skimg2_eval_result_t r_fast, r_scalar;
        product_skimg2_eval(hd, &cpkt, &r_fast);
        product_skimg2_eval_scalar(hd, &cpkt, &r_scalar);
        assert(r_fast.matched == 0 && r_scalar.matched == 0);
        assert(r_fast.domain_unknown_before_winner == 0U);
        assert(r_scalar.domain_unknown_before_winner == 0U);
        product_skimg2_release(hd);
        free(cb);

        unlink(dpath);
        free(db);
    }

    product_skimg2_slot_destroy(&slot);
    unlink(tmp_path);
    if (synth_path[0]) unlink(synth_path);
    free(rev2);
    free(rev3);
    free(raw);
    printf("PRODUCT_SKIMG2_TEST_PASS\n");
    return 0;
}
