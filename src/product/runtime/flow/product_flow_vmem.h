/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_FLOW_VMEM_H
#define SAKAMOTO_PRODUCT_FLOW_VMEM_H

#include <stddef.h>

size_t product_flow_vmem_page_size (void);
void *product_flow_vmem_alloc (size_t bytes);
int product_flow_vmem_reclaim_prefix (void *p, size_t used_bytes,
                                      size_t mapped_bytes, size_t page);
void product_flow_vmem_free (void *p, size_t bytes);
int product_flow_http_lazy_cold_enabled (void);

#endif
