/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef PRODUCT_DOMAINS_RAX_H
#define PRODUCT_DOMAINS_RAX_H
#include <stddef.h>
void *product_domains_rax_alloc(size_t);
void *product_domains_rax_realloc(void *, size_t);
void product_domains_rax_free(void *);
size_t product_domains_rax_size(void *);
#endif
