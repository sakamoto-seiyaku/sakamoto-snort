/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_domains_internal.h"
#include "product_domains_rax.h"
#include <assert.h>
#include <string.h>

/* rax's allocator ABI has no context argument. Build/free are synchronous and
 * scoped; read-only raxFind never uses this context or allocates. */
_Thread_local product_domains_t *product_domains_building;

void *product_domains_rax_alloc(size_t bytes) {
    assert(product_domains_building);
    if (!bytes || bytes > PRODUCT_DOMAINS_MAX_BYTES - product_domains_building->bytes) {
        return NULL;
    }
    void *p = product_domains_memory_alloc(product_domains_building->heap, bytes);
    if (!p) return NULL;
    size_t actual = product_domains_memory_size(p);
    if (actual > PRODUCT_DOMAINS_MAX_BYTES - product_domains_building->bytes) {
        product_domains_memory_free(product_domains_building->heap, p);
        return NULL;
    }
    product_domains_building->bytes += actual;
    return p;
}
void product_domains_rax_free(void *p) {
    if (!p) return;
    assert(product_domains_building);
    size_t bytes = product_domains_memory_size(p);
    assert(bytes <= product_domains_building->bytes);
    product_domains_building->bytes -= bytes;
    product_domains_memory_free(product_domains_building->heap, p);
}
size_t product_domains_rax_size(void *p) { return p ? product_domains_memory_size(p) : 0; }
void *product_domains_rax_realloc(void *p, size_t bytes) {
    if (!bytes) { product_domains_rax_free(p); return NULL; }
    void *next = product_domains_rax_alloc(bytes);
    if (!next) return NULL;
    if (p) {
        size_t old = product_domains_memory_size(p);
        memcpy(next, p, old < bytes ? old : bytes);
        product_domains_rax_free(p);
    }
    return next;
}
