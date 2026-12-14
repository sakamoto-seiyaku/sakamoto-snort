/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "product_skimg2.h"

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
    assert((product_skimg2_subject_kind_mask(ht) & ~PRODUCT_SKIMG2_SUPPORTED_SUBJECT_MASK) == 0);
    if (synth_path[0]) {
        /* Synthetic image rule 0 has empty predicate (no domain); rule 1 is out-of-range */
        assert(product_skimg2_rule_uses_domain(ht, 0) == 0);
        assert(product_skimg2_rule_uses_domain(ht, 999) == 0);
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

    product_skimg2_slot_destroy(&slot);
    unlink(tmp_path);
    if (synth_path[0]) unlink(synth_path);
    free(rev2);
    free(rev3);
    free(raw);
    printf("PRODUCT_SKIMG2_TEST_PASS\n");
    return 0;
}
