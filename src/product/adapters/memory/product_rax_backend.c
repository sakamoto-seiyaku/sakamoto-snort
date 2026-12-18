/* SPDX-License-Identifier: AGPL-3.0-only */
/* The upstream sources stay byte-identical. Its supported allocator include
 * and assertion integration are the only compile-time bindings. */
#include "../../core/domain/product_domains_rax.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

/* rax reports failed nonzero allocations via errno. Keep that convention
 * at the library boundary, outside the C11 budget implementation. */
static void *rax_malloc(size_t bytes) {
    void *result = product_domains_rax_alloc(bytes);
    if (!result) errno = ENOMEM;
    return result;
}
static void *rax_realloc(void *ptr, size_t bytes) {
    void *result = product_domains_rax_realloc(ptr, bytes);
    if (!result && bytes) errno = ENOMEM;
    return result;
}
#define rax_free product_domains_rax_free
#define rax_ptr_alloc_size product_domains_rax_size

/* Upstream assertions include rollback operations and remain enabled even in
 * release builds. Preserve that contract without a Valkey server dependency. */
#define _serverAssert product_domains_rax_assert
#define _serverPanic product_domains_rax_panic
#define RAX_MALLOC_INCLUDE "../../src/product/core/domain/product_domains_rax.h"
#include "../../../../third_party/rax/rax.c"

void product_domains_rax_assert(const char *expression, const char *file, int line) {
    fprintf(stderr, "Product rax assertion: %s (%s:%d)\n", expression, file, line);
    abort();
}

#include "../../core/domain/product_domains_internal.h"

void *product_rax_create(void) { return raxNew(); }
void product_rax_destroy(void *tree) { raxFree(tree); }
int product_rax_find(void *tree, uint8_t *key, size_t length, void **value) {
    return raxFind(tree, key, length, value);
}
int product_rax_insert(void *tree, uint8_t *key, size_t length, void *value) {
    return raxInsert(tree, key, length, value, NULL);
}
