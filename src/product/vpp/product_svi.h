/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_SVI_H
#define SAKAMOTO_PRODUCT_SVI_H

#include <stddef.h>
#include <stdint.h>

/* R1: low 12 bits are the protocol ID. Transport and already published
 * FTP context travel in the same word. Direction stays with the C owner. */
enum {
  SVI_ABI_VERSION = 1, SVI_PROTOCOL_COUNT = 43,
  SVI_UDP = 0x8000, SVI_FTP_CONTROL = 0x4000,
  SVI_MISS = 0, SVI_MATCH = 1, SVI_PENDING = 2,
  SVI_ECH = 1, SVI_COMPLETE_HELLO = 2, SVI_QUIC_V2 = 4,
  SVI_AUTH_TLS = 8, SVI_RESPONSE = 16, SVI_CONTINUATION = 32,
  SVI_GRPC = 64, SVI_EMPTY_HELLO = 128
};

typedef struct {
  const uint8_t *payload;
  uint16_t payload_len, candidate_id, sport, dport;
} sk_verify_job_t;

typedef struct {
  uint16_t protocol_id;
  uint8_t evidence_tier, status;
  uint32_t detail_flags; /* numeric mail reply in bits 16..31 */
} sk_verify_result_t;

_Static_assert (sizeof (sk_verify_job_t) == 16 &&
                offsetof (sk_verify_job_t, payload_len) == 8 &&
                offsetof (sk_verify_job_t, candidate_id) == 10 &&
                offsetof (sk_verify_job_t, sport) == 12 &&
                offsetof (sk_verify_job_t, dport) == 14, "SVI job ABI");
_Static_assert (sizeof (sk_verify_result_t) == 8 &&
                offsetof (sk_verify_result_t, evidence_tier) == 2 &&
                offsetof (sk_verify_result_t, status) == 3 &&
                offsetof (sk_verify_result_t, detail_flags) == 4, "SVI result ABI");

/* Inputs are aligned immutable borrows for this call. Output is an exclusive,
 * non-overlapping array of count elements; it need not be initialized. */
uint32_t svi_abi_version (void);
uint32_t svi_protocol_count (void);
void svi_verify_batch (const sk_verify_job_t *jobs, sk_verify_result_t *results, uint32_t count);
sk_verify_result_t svi_verify_one (const sk_verify_job_t *job);

/* Initialize on the serialized startup path before admitting workers. */
int product_svi_init (void);
sk_verify_result_t product_svi_identify (const uint8_t *payload, uint16_t length,
  uint16_t sport, uint16_t dport, uint8_t ip_proto, uint8_t side, uint16_t context);
#endif
