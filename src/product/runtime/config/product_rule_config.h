/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_RULE_CONFIG_H
#define SAKAMOTO_PRODUCT_RULE_CONFIG_H

#include "sakamoto_product_rule_config.h"
#include "../../core/policy/product_l4_policy.h"
#include "../../core/domain/product_domains.h"

/* Main-thread-only ownership. A publish callback borrows rule bytes for the
 * duration of the call and returns only after protected publication or failure.
 * It must preserve the preceding snapshot on failure. No worker sees this
 * mutable source object. A zero callback result transfers domains ownership
 * to the complete snapshot; failure leaves ownership with this compiler. */
typedef struct product_rule_config product_rule_config_t;

#define PRODUCT_RULE_CONFIG_COMPILE_MEMORY_LIMIT (2176U * 1024U)
/* Conservative complete policy storage overlap, including the bounded DNS
 * endpoint/route/exception source and saved/active request/status copies.
 * runtime: compiler views/sources, saved/candidate configuration, serialization,
 * request/status adaptation, and both caller-local empty views/query scratch.
 * Excludes existing thread-stack reservation, API transport pools and allocator
 * metadata; this is a representation budget, not a process-RSS cap. */
uint32_t product_rule_config_compile_peak_bytes (void);
typedef uint32_t (*product_rule_config_publish_t) (
  void *, uint64_t revision, uint64_t hash,
  const product_l4_policy_rule_t *, uint32_t count, product_domains_t *domains,
  const sakamoto_product_dns_config_t *dns);

product_rule_config_t *product_rule_config_open (const char *path);
void product_rule_config_close (product_rule_config_t *);
void product_rule_config_query (const product_rule_config_t *,
                               sakamoto_product_rule_config_status_t *);
uint32_t product_rule_config_activate (product_rule_config_t *,
                                     product_rule_config_publish_t, void *);
uint32_t product_rule_config_replace (
  product_rule_config_t *, const sakamoto_product_rule_config_request_t *,
  product_rule_config_publish_t, void *);

#endif
