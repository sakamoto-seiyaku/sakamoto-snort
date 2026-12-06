/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_CORE_POLICY_H
#define SAKAMOTO_PRODUCT_CORE_POLICY_H
#include <stdint.h>
/* Called only during main-thread graph startup, before Adapter admission. */
int product_core_policy_start (uint64_t generation);
#endif
