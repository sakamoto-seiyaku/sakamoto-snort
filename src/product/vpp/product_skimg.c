/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include "product_skimg.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "Direct SKIMG001 mappings require a little-endian host"
#endif
_Static_assert(__atomic_always_lock_free(sizeof(void *), 0), "atomic snapshot pointer");
_Static_assert(__atomic_always_lock_free(sizeof(uint64_t), 0), "atomic reader count");

enum { MAX_KIND = SKIMG_RULE_PLAN_TABLE, MAX_NAME = 253 };
typedef struct {
    const uint8_t *base;
    uint32_t count;
} table_t;

/* Each start indexes the first row of a nonempty prefix length. */
typedef struct {
    uint32_t count;
    uint32_t starts[129];
} prefix_index_t;

struct product_skimg_handle {
    const skimg_header_t *header;
    size_t size;
    table_t tables[MAX_KIND + 1];
    prefix_index_t v4, v6;
    uint64_t refs;
    product_skimg_handle_t *retired_next;
};

static uint32_t crc32c(const uint8_t *bytes, size_t length, const uint32_t table[256]) {
    uint32_t crc = UINT32_MAX;
    for (size_t i = 0; i < length; ++i)
        crc = (crc >> 8) ^ table[(crc ^ bytes[i]) & 255];
    return ~crc;
}

static product_skimg_error_t validate_header(const skimg_header_t *hdr, size_t size) {
    if (memcmp(hdr->magic, "SKIMG001", 8)) return PRODUCT_SKIMG_MAGIC;
    if (hdr->format_version != 1) return PRODUCT_SKIMG_VERSION;
    if (hdr->total_bytes > UINT32_MAX || hdr->total_bytes < size) return PRODUCT_SKIMG_OVERSIZED;
    if (hdr->total_bytes > size) return PRODUCT_SKIMG_TRUNCATED;

    uint32_t table[256];
    for (unsigned i = 0; i < 256; ++i) {
        uint32_t x = i;
        for (unsigned j = 0; j < 8; ++j)
            x = (x >> 1) ^ ((x & 1) ? 0x82f63b78u : 0);
        table[i] = x;
    }
    skimg_header_t copy = *hdr;
    copy.header_crc32c = 0;
    if (crc32c((const uint8_t *)&copy, sizeof(copy), table) != hdr->header_crc32c)
        return PRODUCT_SKIMG_HEADER_CRC;
    if (crc32c((const uint8_t *)hdr + sizeof(copy), size - sizeof(copy), table) != hdr->payload_crc32c)
        return PRODUCT_SKIMG_PAYLOAD_CRC;
    if (memcmp(hdr->reserved, (uint8_t[12]){0}, 12)) return PRODUCT_SKIMG_RESERVED;
    return PRODUCT_SKIMG_OK;
}

static int valid_key(const uint8_t *key, size_t len) {
    if (!len || len > MAX_NAME) return 0;
    size_t label = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned c = key[i];
        if (c == '.') {
            if (!label || key[i - 1] == '-') return 0;
            label = 0;
        } else {
            if (!(('a' <= c && c <= 'z') || ('0' <= c && c <= '9') || (c == '-' && label)))
                return 0;
            if (++label > 63) return 0;
        }
    }
    return label && key[len - 1] != '-';
}

static int key_cmp(const uint8_t *a, size_t na, const uint8_t *b, size_t nb) {
    int diff = memcmp(a, b, na < nb ? na : nb);
    return diff ? diff : (na > nb) - (na < nb);
}

static product_skimg_error_t validate_domains(table_t t, size_t length) {
    const skimg_domain_entry_t *rows = (const void *)t.base;
    for (uint32_t i = 0; i < t.count; ++i) {
        const skimg_domain_entry_t *r = rows + i;
        if (r->offset < t.count * sizeof(*r) || r->offset > length ||
            r->len > length - r->offset || !valid_key(t.base + r->offset, r->len))
            return PRODUCT_SKIMG_DOMAIN;
        if (i && key_cmp(t.base + r[-1].offset, r[-1].len, t.base + r->offset, r->len) >= 0)
            return PRODUCT_SKIMG_ORDER;
    }
    return PRODUCT_SKIMG_OK;
}

static void mask_ip(uint8_t *ip, unsigned width, unsigned prefix) {
    if (prefix == width * 8) return;
    unsigned pos = prefix / 8;
    ip[pos] &= (uint8_t)(0xffu << (8 - prefix % 8));
    memset(ip + pos + 1, 0, width - pos - 1);
}

static product_skimg_error_t validate_ip(table_t t, unsigned width, unsigned stride,
                                         prefix_index_t *index) {
    const uint8_t *prev = NULL;
    for (uint32_t i = 0; i < t.count; ++i) {
        const uint8_t *row = t.base + (size_t)i * stride;
        unsigned prefix = row[width];
        if (prefix > width * 8) return PRODUCT_SKIMG_PREFIX;
        uint8_t net[16];
        memcpy(net, row, width);
        mask_ip(net, width, prefix);
        if (memcmp(net, row, width)) return PRODUCT_SKIMG_PREFIX;
        if (prev && (prev[width] > prefix ||
                     (prev[width] == prefix && memcmp(prev, row, width) >= 0)))
            return PRODUCT_SKIMG_ORDER;
        if (!prev || prev[width] != prefix)
            index->starts[index->count++] = i;
        prev = row;
    }
    return PRODUCT_SKIMG_OK;
}

static product_skimg_error_t validate_rows(product_skimg_handle_t *h, size_t domain_length) {
    product_skimg_error_t e = validate_domains(h->tables[SKIMG_DOMAIN_SUFFIX_TABLE], domain_length);
    if (e) return e;
    e = validate_ip(h->tables[SKIMG_IPV4_CIDR_TABLE], 4, sizeof(skimg_ipv4_entry_t), &h->v4);
    if (e) return e;
    e = validate_ip(h->tables[SKIMG_IPV6_CIDR_TABLE], 16, sizeof(skimg_ipv6_entry_t), &h->v6);
    if (e) return e;

    table_t t = h->tables[SKIMG_PROTOCOL_SERVICE_TABLE];
    const skimg_proto_entry_t *protocols = (const void *)t.base;
    for (uint32_t i = 0; i < t.count; ++i) {
        if (protocols[i].reserved) return PRODUCT_SKIMG_RESERVED;
        if (i && protocols[i - 1].protocol_id >= protocols[i].protocol_id)
            return PRODUCT_SKIMG_ORDER;
    }
    t = h->tables[SKIMG_RESOURCE_SCOPE_TABLE];
    const skimg_scope_entry_t *scopes = (const void *)t.base;
    for (uint32_t i = 0; i < t.count; ++i) {
        if (memcmp(scopes[i].reserved, (uint8_t[3]){0}, 3)) return PRODUCT_SKIMG_RESERVED;
        if (i && scopes[i - 1].scope_id >= scopes[i].scope_id) return PRODUCT_SKIMG_ORDER;
    }
    return PRODUCT_SKIMG_OK;
}

static product_skimg_error_t validate(product_skimg_handle_t *h) {
    static const unsigned strides[MAX_KIND + 1] = {
        [SKIMG_DOMAIN_SUFFIX_TABLE] = sizeof(skimg_domain_entry_t),
        [SKIMG_IPV4_CIDR_TABLE] = sizeof(skimg_ipv4_entry_t),
        [SKIMG_IPV6_CIDR_TABLE] = sizeof(skimg_ipv6_entry_t),
        [SKIMG_PROTOCOL_SERVICE_TABLE] = sizeof(skimg_proto_entry_t),
        [SKIMG_RESOURCE_SCOPE_TABLE] = sizeof(skimg_scope_entry_t)
    };
    const skimg_header_t *hdr = h->header;
    product_skimg_error_t e = validate_header(hdr, h->size);
    if (e) return e;
    const skimg_section_desc_t *dir = (const void *)(hdr + 1);
    if (hdr->section_count > MAX_KIND) return PRODUCT_SKIMG_DIRECTORY;
    size_t end = sizeof(*hdr) + hdr->section_count * sizeof(*dir);
    if (end > h->size) return PRODUCT_SKIMG_DIRECTORY;
    size_t domain_length = 0;
    for (unsigned i = 0; i < hdr->section_count; ++i) {
        const skimg_section_desc_t *d = dir + i;
        unsigned kind = d->kind;
        if (!kind || kind > MAX_KIND || h->tables[kind].base) return PRODUCT_SKIMG_KIND;
        if (d->offset < end || d->offset > h->size || d->length > h->size - d->offset)
            return PRODUCT_SKIMG_BOUNDS;
        if (d->offset % 8) return PRODUCT_SKIMG_ALIGNMENT;
        for (unsigned j = 0; j < i; ++j)
            if (d->length && dir[j].length && d->offset < dir[j].offset + dir[j].length &&
                dir[j].offset < d->offset + d->length)
                return PRODUCT_SKIMG_OVERLAP;
        if (!d->entry_stride || (kind != SKIMG_RULE_PLAN_TABLE && d->entry_stride != strides[kind]))
            return PRODUCT_SKIMG_STRIDE;
        uint64_t n = d->entry_count;
        uint64_t rows = n * d->entry_stride;
        if (rows > d->length) return PRODUCT_SKIMG_STRIDE;
        if (kind == SKIMG_DOMAIN_SUFFIX_TABLE)
            domain_length = d->length;
        else if (d->length != rows + (kind == SKIMG_IPV6_CIDR_TABLE ? n * 4 : 0))
            return PRODUCT_SKIMG_STRIDE;
        h->tables[kind] = (table_t){ (const uint8_t *)hdr + d->offset, d->entry_count };
    }
    return validate_rows(h, domain_length);
}

static int result(product_skimg_error_t *err, product_skimg_error_t code) {
    if (err) *err = code;
    return code == PRODUCT_SKIMG_OK;
}

int product_skimg_map_fd(int fd, product_skimg_handle_t **out, product_skimg_error_t *err) {
    if (!out) return result(err, PRODUCT_SKIMG_ARGUMENT);
    *out = NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) return result(err, PRODUCT_SKIMG_IO);
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return result(err, PRODUCT_SKIMG_IO);
    if ((flags & O_ACCMODE) != O_RDONLY) return result(err, PRODUCT_SKIMG_NOT_READ_ONLY);
    if (st.st_size < (off_t)sizeof(skimg_header_t)) return result(err, PRODUCT_SKIMG_TRUNCATED);
    if ((uint64_t)st.st_size > UINT32_MAX) return result(err, PRODUCT_SKIMG_OVERSIZED);
    size_t size = (size_t)st.st_size;
    void *base = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) return result(err, PRODUCT_SKIMG_IO);
    product_skimg_handle_t *h = calloc(1, sizeof(*h));
    if (!h) {
        munmap(base, size);
        return result(err, PRODUCT_SKIMG_MEMORY);
    }
    h->header = base;
    h->size = size;
    h->refs = 1;
    product_skimg_error_t code = validate(h);
    if (code) {
        product_skimg_release(h);
        return result(err, code);
    }
    *out = h;
    return result(err, PRODUCT_SKIMG_OK);
}

int product_skimg_map_path(const char *path, product_skimg_handle_t **out, product_skimg_error_t *err) {
    if (!out) return result(err, PRODUCT_SKIMG_ARGUMENT);
    *out = NULL;
    if (!path) return result(err, PRODUCT_SKIMG_ARGUMENT);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return result(err, PRODUCT_SKIMG_IO);
    int ok = product_skimg_map_fd(fd, out, err);
    close(fd);
    return ok;
}

void product_skimg_release(product_skimg_handle_t *h) {
    if (h && __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL) == 0) {
        munmap((void *)h->header, h->size);
        free(h);
    }
}

uint64_t product_skimg_generation(const product_skimg_handle_t *h) {
    return h->header->generation;
}

uint64_t product_skimg_revision(const product_skimg_handle_t *h) {
    return h->header->revision;
}

/* A plain load followed by ref++ races unmap. In the single SC order, any
 * reader that saw the old pointer entered before exchange and cannot leave
 * until its ref is pinned. Only the writer touches the retirement list. */
product_skimg_handle_t *product_skimg_slot_acquire(product_skimg_slot_t *slot) {
    __atomic_add_fetch(&slot->acquiring, 1, __ATOMIC_SEQ_CST);
    product_skimg_handle_t *h = __atomic_load_n(&slot->current, __ATOMIC_SEQ_CST);
    if (h) __atomic_add_fetch(&h->refs, 1, __ATOMIC_RELAXED);
    __atomic_sub_fetch(&slot->acquiring, 1, __ATOMIC_SEQ_CST);
    return h;
}

void product_skimg_slot_collect(product_skimg_slot_t *slot) {
    if (__atomic_load_n(&slot->acquiring, __ATOMIC_SEQ_CST)) return;
    while (slot->retired) {
        product_skimg_handle_t *h = slot->retired;
        slot->retired = h->retired_next;
        product_skimg_release(h);
    }
}

product_skimg_error_t product_skimg_slot_publish(product_skimg_slot_t *slot,
                                                product_skimg_handle_t *next) {
    if (!slot || !next) return PRODUCT_SKIMG_ARGUMENT;
    product_skimg_handle_t *old = __atomic_load_n(&slot->current, __ATOMIC_SEQ_CST);
    if (old && product_skimg_generation(old) >= product_skimg_generation(next))
        return PRODUCT_SKIMG_STALE;
    old = __atomic_exchange_n(&slot->current, next, __ATOMIC_SEQ_CST);
    if (old) {
        old->retired_next = slot->retired;
        slot->retired = old;
    }
    product_skimg_slot_collect(slot);
    return PRODUCT_SKIMG_OK;
}

void product_skimg_slot_destroy(product_skimg_slot_t *slot) {
    product_skimg_release(__atomic_exchange_n(&slot->current, NULL, __ATOMIC_SEQ_CST));
    product_skimg_slot_collect(slot);
}

int product_skimg_lookup_domain(const product_skimg_handle_t *h, const char *domain,
                                size_t len, product_skimg_domain_match_t *out) {
    if (!h || !domain || !out || !len || len > MAX_NAME + 1) return 0;
    if (domain[len - 1] == '.') --len;
    if (!len || len > MAX_NAME) return 0;
    uint8_t key[MAX_NAME];
    size_t n = 0;
    for (size_t end = len; ; ) {
        size_t start = end;
        while (start && domain[start - 1] != '.') --start;
        if (start == end) return 0;
        if (n) key[n++] = '.';
        for (size_t i = start; i < end; ++i) {
            uint8_t c = (uint8_t)domain[i];
            key[n++] = ('A' <= c && c <= 'Z') ? c + ('a' - 'A') : c;
        }
        if (!start) break;
        end = start - 1;
    }
    if (!valid_key(key, n)) return 0;
    table_t t = h->tables[SKIMG_DOMAIN_SUFFIX_TABLE];
    const skimg_domain_entry_t *rows = (const void *)t.base;
    while (n) {
        size_t lo = 0, hi = t.count;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            const skimg_domain_entry_t *r = rows + mid;
            int cmp = key_cmp(t.base + r->offset, r->len, key, n);
            if (!cmp) {
                *out = (product_skimg_domain_match_t){ r->len, r->flags, r->rule_action, r->service_id };
                return 1;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
        while (n && key[--n] != '.') {}
    }
    return 0;
}

/* Probe only populated prefix lengths. A shorter mask can be applied
 * directly to the result of the preceding, longer mask. */
static int lookup_ip(table_t t, const prefix_index_t *index, const void *addr,
                     unsigned width, unsigned stride, product_skimg_ip_match_t *out) {
    uint8_t key[16];
    memcpy(key, addr, width);
    size_t end = t.count;
    for (uint32_t group = index->count; group; --group) {
        size_t lo = index->starts[group - 1], hi = end;
        end = lo;
        unsigned prefix = t.base[lo * stride + width];
        mask_ip(key, width, prefix);
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            const uint8_t *row = t.base + mid * stride;
            int cmp = memcmp(row, key, width);
            if (!cmp) {
                out->prefix_len = (uint8_t)prefix;
                out->flags = row[width + 1];
                memcpy(&out->action, row + width + 2, 2);
                memcpy(&out->scope_or_geo, row + width + 4, 4);
                const uint8_t *tag = width == 4 ? row + 12 : t.base + (size_t)t.count * stride + mid * 4;
                memcpy(&out->tag, tag, 4);
                return 1;
            }
            if (cmp < 0) lo = mid + 1;
            else hi = mid;
        }
    }
    return 0;
}

int product_skimg_lookup_ipv4(const product_skimg_handle_t *h, uint32_t ip_be,
                              product_skimg_ip_match_t *out) {
    return h && out && lookup_ip(h->tables[SKIMG_IPV4_CIDR_TABLE], &h->v4,
                                 &ip_be, 4, sizeof(skimg_ipv4_entry_t), out);
}

int product_skimg_lookup_ipv6(const product_skimg_handle_t *h, const uint8_t ip[16],
                              product_skimg_ip_match_t *out) {
    return h && ip && out && lookup_ip(h->tables[SKIMG_IPV6_CIDR_TABLE], &h->v6,
                                       ip, 16, sizeof(skimg_ipv6_entry_t), out);
}

int product_skimg_lookup_protocol(const product_skimg_handle_t *h, uint16_t protocol_id,
                                  product_skimg_proto_match_t *out) {
    if (!h || !out) return 0;
    table_t t = h->tables[SKIMG_PROTOCOL_SERVICE_TABLE];
    const skimg_proto_entry_t *rows = (const void *)t.base;
    size_t lo = 0, hi = t.count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (rows[mid].protocol_id == protocol_id) {
            *out = rows[mid];
            return 1;
        }
        if (rows[mid].protocol_id < protocol_id) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}

int product_skimg_lookup_scope(const product_skimg_handle_t *h, uint32_t scope_id,
                               skimg_scope_entry_t *out) {
    if (!h || !out) return 0;
    table_t t = h->tables[SKIMG_RESOURCE_SCOPE_TABLE];
    const skimg_scope_entry_t *rows = (const void *)t.base;
    size_t lo = 0, hi = t.count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (rows[mid].scope_id == scope_id) {
            *out = rows[mid];
            return 1;
        }
        if (rows[mid].scope_id < scope_id) lo = mid + 1;
        else hi = mid;
    }
    return 0;
}
