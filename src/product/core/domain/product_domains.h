/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DOMAINS_NATIVE_H
#define SAKAMOTO_PRODUCT_DOMAINS_NATIVE_H
#include "../../include/sakamoto_product_domains.h"
#include <stddef.h>
#include <string.h>

/* Immutable after build. Destruction requires that all borrowing readers have
 * left. The captured allocation heap must outlive the object. */
typedef struct product_domains product_domains_t;
#define PRODUCT_DOMAINS_MAX_BYTES (128U * 1024U)
enum { PRODUCT_DOMAINS_OK, PRODUCT_DOMAINS_INVALID, PRODUCT_DOMAINS_MEMORY };

/* In-place source canonicalization; called only on a private candidate. */
int product_domains_normalize(sakamoto_product_domains_t *);
int product_domains_build(const sakamoto_product_domains_t *, product_domains_t **);
void product_domains_destroy(product_domains_t *);
/* No allocation or mutation. Input is a validated network name, not a URL. */
uint64_t product_domains_match(const product_domains_t *, const uint8_t *, size_t);

/* Owner-private, zero-initialized. Only normalized, nonempty flow names are
 * cached. A zero length denotes a vacant slot, not a negative match. */
#define PRODUCT_DOMAIN_CACHE_SLOTS 256U
typedef struct {
    uint64_t generation, revision, snapshot_hash, incarnation;
    uint8_t domain_source;
} product_domain_cache_key_t;

typedef struct {
    product_domain_cache_key_t key;
    uint64_t domain_lists;
    uint16_t length;
    uint8_t name[SAKAMOTO_DOMAIN_NAME_BYTES];
} product_domain_cache_entry_t;

typedef struct {
    product_domain_cache_entry_t entries[PRODUCT_DOMAIN_CACHE_SLOTS];
} product_domain_cache_t;

static inline uint64_t
product_domains_match_cached(product_domain_cache_t *cache, const product_domains_t *domains,
                             product_domain_cache_key_t key, const uint8_t *name, size_t length)
{
    if (!cache || !domains || !key.incarnation || !name || !length || length > SAKAMOTO_DOMAIN_NAME_BYTES)
        return product_domains_match(domains, name, length);

    /* Incarnations advance sequentially on each owner. No second name hash
     * or borrowed pointers are needed to select or validate a slot. */
    product_domain_cache_entry_t *entry = &cache->entries[key.incarnation % PRODUCT_DOMAIN_CACHE_SLOTS];
    if (entry->key.incarnation == key.incarnation && entry->key.generation == key.generation &&
        entry->key.revision == key.revision && entry->key.snapshot_hash == key.snapshot_hash &&
        entry->key.domain_source == key.domain_source && entry->length == length &&
        !memcmp(entry->name, name, length))
        return entry->domain_lists;

    entry->domain_lists = product_domains_match(domains, name, length);
    entry->key = key;
    entry->length = (uint16_t)length;
    memcpy(entry->name, name, length);
    return entry->domain_lists;
}

/* DNS presentation input may include service-label underscores. An escaped,
 * binary or otherwise unrepresentable name is unavailable, never membership0.
 * Source/import validation and existing SNI matching retain their grammar. */
int product_domains_lookup_dns(const product_domains_t *, const uint8_t *, size_t,
                                uint64_t *memberships);
size_t product_domains_bytes(const product_domains_t *);
#endif
