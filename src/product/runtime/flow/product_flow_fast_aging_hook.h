/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_FLOW_FAST_AGING_HOOK_H
#define SAKAMOTO_PRODUCT_FLOW_FAST_AGING_HOOK_H

#include "../../core/ct/product_flow_tracker.h"
#include <stdint.h>

#if SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
/* Debug-only flow and blocked-observation idle-aging override.
 * Active ONLY when SAKAMOTO_PRODUCT_DEBUG_FAST_IDLE_MS is explicitly set
 * to an integer in [500, 30000]. Never active by default even in Debug,
 * and completely zero-compiled when SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS is 0. */
uint64_t product_flow_debug_fast_idle_override_us (product_ct_timeout_t timeout);
uint64_t product_blocked_debug_fast_idle_override_us (void);
#endif

#endif
