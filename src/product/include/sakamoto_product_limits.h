/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_LIMITS_H
#define SAKAMOTO_PRODUCT_LIMITS_H

/* Pinned VPP FRAME_QUEUE_MAX_NELTS=64 rejects main + workers >= 64. */
#define SAKAMOTO_PRODUCT_MAX_FLOW_OWNERS 62U

#endif
