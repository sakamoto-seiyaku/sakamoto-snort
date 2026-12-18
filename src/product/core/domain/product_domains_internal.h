/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DOMAINS_INTERNAL_H
#define SAKAMOTO_PRODUCT_DOMAINS_INTERNAL_H
#include "product_domains.h"
#include "product_domains_memory.h"

struct product_domains {
    void *tree;
    void *heap;
    size_t bytes;
    uint32_t values_used;
    uint64_t values[SAKAMOTO_DOMAIN_MAX_ENTRIES];
};

extern _Thread_local product_domains_t *product_domains_building;
void *product_rax_create(void);
void product_rax_destroy(void *tree);
int product_rax_find(void *tree, uint8_t *key, size_t length, void **value);
int product_rax_insert(void *tree, uint8_t *key, size_t length, void *value);
#endif
