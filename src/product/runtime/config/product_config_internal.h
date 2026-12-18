/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_CONFIG_INTERNAL_H
#define SAKAMOTO_PRODUCT_CONFIG_INTERNAL_H
#include "product_rule_config.h"
#include <stddef.h>

#define SOURCE_BYTES                                                                               \
    (68 + 8 * SAKAMOTO_RULE_CONFIG_MAX_IDENTITIES + 180 * SAKAMOTO_RULE_CONFIG_MAX_RULES +         \
     4 * SAKAMOTO_RULE_CONFIG_MAX_GROUPS + 12 * SAKAMOTO_RULE_CONFIG_MAX_EDGES +                   \
     20 * SAKAMOTO_RULE_CONFIG_MAX_BINDINGS + 8 + 268 * SAKAMOTO_DOMAIN_MAX_ENTRIES + \
     sizeof(sakamoto_product_config_metadata_t) + sizeof(sakamoto_product_dns_config_t) - 32U)
struct product_rule_config {
    char *path;
    sakamoto_product_rule_config_status_t state;
    uint32_t retained_count;
    uint64_t retained[SAKAMOTO_RULE_CONFIG_MAX_IDENTITIES];
};

size_t product_config_encode(const product_rule_config_t *config, uint8_t *bytes);
uint32_t product_config_decode(product_rule_config_t *config, const uint8_t *bytes, size_t length);
uint32_t product_config_save_source(product_rule_config_t *config, const product_rule_config_t *candidate);
int product_config_random(uint64_t *value);
#endif
