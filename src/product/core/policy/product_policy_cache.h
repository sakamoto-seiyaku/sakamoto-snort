/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_POLICY_CACHE_H
#define SAKAMOTO_PRODUCT_POLICY_CACHE_H
#include "product_l4_policy.h"

const product_l4_policy_uid_bucket_t *
product_policy_find_uid_bucket (const product_l4_policy_view_t *view, uint32_t uid,
                 uint32_t *subject_probes);
#endif
