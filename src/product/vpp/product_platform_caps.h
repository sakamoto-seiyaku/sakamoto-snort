/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PLATFORM_CAPS_H
#define SAKAMOTO_PRODUCT_PLATFORM_CAPS_H

#include <stddef.h>
#include <stdint.h>

/* Runtime ISA capability bits (architecture-scoped; never assume cross-arch). */
#define PRODUCT_CAP_ISA_NEON     (UINT64_C (1) << 0)
#define PRODUCT_CAP_ISA_CRC32    (UINT64_C (1) << 1)
#define PRODUCT_CAP_ISA_PMULL    (UINT64_C (1) << 2)
#define PRODUCT_CAP_ISA_AES      (UINT64_C (1) << 3)
#define PRODUCT_CAP_ISA_SHA2     (UINT64_C (1) << 4)
#define PRODUCT_CAP_ISA_ATOMICS  (UINT64_C (1) << 5)
#define PRODUCT_CAP_ISA_SVE2     (UINT64_C (1) << 6)

#define PRODUCT_CAP_ISA_SSE2     (UINT64_C (1) << 16)
#define PRODUCT_CAP_ISA_SSE42    (UINT64_C (1) << 17)
#define PRODUCT_CAP_ISA_PCLMUL   (UINT64_C (1) << 18)
#define PRODUCT_CAP_ISA_AVX2     (UINT64_C (1) << 19)
#define PRODUCT_CAP_ISA_BMI2     (UINT64_C (1) << 20)
#define PRODUCT_CAP_ISA_ADX      (UINT64_C (1) << 21)
#define PRODUCT_CAP_ISA_AESNI    (UINT64_C (1) << 22)

/* Runtime kernel capability bits (NF_TABLES, CONNTRACK_ACCT, UCLAMP are
 * live-probed; TUN_VNET_HDR and TUN_USO are diagnostic pre-flight hints only —
 * actual TUN offload enablement is governed by ioctl(TUNSETOFFLOAD)). */
#define PRODUCT_CAP_KERN_NF_TABLES       (UINT64_C (1) << 0)
#define PRODUCT_CAP_KERN_CONNTRACK_ACCT  (UINT64_C (1) << 1)
#define PRODUCT_CAP_KERN_TUN_VNET_HDR    (UINT64_C (1) << 2)
#define PRODUCT_CAP_KERN_TUN_USO         (UINT64_C (1) << 3)
#define PRODUCT_CAP_KERN_UCLAMP          (UINT64_C (1) << 4)

typedef struct
{
  uint64_t isa_mask;
  uint64_t raw_isa_mask;
  uint64_t kernel_mask;
  uint64_t forced_mask;
  uint32_t page_size;
  uint32_t kernel_major;
  uint32_t kernel_minor;
  uint8_t is_android;
  uint8_t forced_mask_applied;
  uint8_t arch_id; /* 1 = aarch64, 2 = x86_64, 0 = other */
  uint8_t reserved;
} product_platform_caps_t;

/* Idempotent one-time probe (safe to call from startup or lazily). */
void product_platform_caps_init (void);
const product_platform_caps_t *product_platform_caps_get (void);

/* Deterministic probe helper (reads host ISA/kernel, optionally masks with force_mask_env). */
void product_platform_caps_probe (product_platform_caps_t *out,
                                  const char *force_mask_env);

/* Formats a stable single-line summary for CLI / diagnostics. */
size_t product_platform_caps_format (const product_platform_caps_t *caps,
                                     char *buf, size_t cap);

#endif
