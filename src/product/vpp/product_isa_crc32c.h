/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_ISA_CRC32C_H
#define SAKAMOTO_PRODUCT_ISA_CRC32C_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Active multi-branch Castagnoli CRC32C (polynomial 0x82f63b78 reflected):
 * - ARM64 with PRODUCT_ISA_ARM64_CRC32: hardware __crc32cd 4x unrolled
 * - x86_64 with PRODUCT_ISA_X86_SSE42: hardware _mm_crc32_u64 4x unrolled
 * - Baseline fallback (ARMv8.0 / x86-64 without SSE4.2 / forced cap mask):
 *   Slicing-by-8 lookup table (8 bytes/iter).
 *
 * Callers pass initial crc = UINT32_MAX and finalize with ~crc.
 * Compiled with -fno-lto under ThinLTO so target-specific HW instructions
 * can never be hoisted into baseline callers. */
uint32_t product_crc32c_update (uint32_t crc, const uint8_t *bytes, size_t len);

/* Portable Slicing-by-8 reference implementation (for differential tests). */
uint32_t product_crc32c_update_sw (uint32_t crc, const uint8_t *bytes, size_t len);

/* Human-readable active backend name ("arm64-crc32", "x86-sse4.2", "sw-slicing8"). */
const char *product_crc32c_active_backend (void);

#ifdef __cplusplus
}
#endif

#endif /* SAKAMOTO_PRODUCT_ISA_CRC32C_H */
