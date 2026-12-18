/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DOMAINS_NATIVE_H
#define SAKAMOTO_PRODUCT_DOMAINS_NATIVE_H
#include "../../include/sakamoto_product_domains.h"
#include <stddef.h>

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
/* DNS presentation input may include service-label underscores. An escaped,
 * binary or otherwise unrepresentable name is unavailable, never membership0.
 * Source/import validation and existing SNI matching retain their grammar. */
int product_domains_lookup_dns(const product_domains_t *, const uint8_t *, size_t,
                                uint64_t *memberships);
size_t product_domains_bytes(const product_domains_t *);
#endif
