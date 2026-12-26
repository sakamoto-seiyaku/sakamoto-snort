/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_LPI_H
#define SAKAMOTO_PRODUCT_LPI_H
#include <stdint.h>
#include "../../include/sakamoto_product_observation.h"
#define PRODUCT_LPI_MAX_ATTEMPTS 20U
#define PRODUCT_LPI_MAX_BYTES 32768U

typedef enum {
  PRODUCT_LPI_RUNNING = 0,
  PRODUCT_LPI_STOP_PACKET_BUDGET,
  PRODUCT_LPI_STOP_BYTE_BUDGET,
  PRODUCT_LPI_STOP_FLOW_END,
  PRODUCT_LPI_STOP_UNSUPPORTED
} product_lpi_stop_t;
typedef enum {
  PRODUCT_LPI_NO_ATTEMPT = 0,
  PRODUCT_LPI_MISS,
  PRODUCT_LPI_UNMAPPED,
  PRODUCT_LPI_MAPPED
} product_lpi_outcome_t;
/* Internal catalog bit and (payload ordinal << 1 | reply). */
typedef struct { uint8_t bit, packet_side; } product_lpi_sample_t;

/* Owner-local values only, embedded in FlowEntry. No heap/packet ownership. */
typedef struct {
  uint64_t protocols;
  /* Extensions are owner-local; never serialized as catalog bits. */
  uint32_t extended_protocols; /* 2001 + bit */
  uint8_t last_evidence_tier, ech_seen, grpc_seen, tls_record_sides;
  uint8_t quic_v2_seen;
  uint32_t bytes;
  uint8_t attempts, available, stop_reason, last_outcome;
  uint32_t payload_packets[2];
  product_lpi_sample_t sequence[PRODUCT_RECOGNITION_RESULTS];
  uint8_t result_count;
  /* Direction is the existing ORIG/REPLY observation, never inferred from port. */
  uint8_t mail_pending, mail_side, ftps_stage, ftps_side;
  uint8_t socks_version, socks_side, socks_methods[32];
  uint8_t wg_stage, wg_side;
  uint32_t wg_index[2];
  uint8_t ovpn_session[2][8], ovpn_count[2], ovpn_reset[2];
  uint8_t rdp_pending, rdp_side;
  uint32_t rdp_sequence;
  uint32_t rtp_ssrc[2];
  uint16_t rtp_sequence[2];
  uint8_t rtp_count[2];
  uint32_t rtcp_ssrc[2];
  uint8_t rtcp_count[2];
} product_lpi_state_t;
static inline const char *product_lpi_stop_name (unsigned reason)
{
  switch (reason) {
    case PRODUCT_LPI_RUNNING: return "running";
    case PRODUCT_LPI_STOP_PACKET_BUDGET: return "packet_budget";
    case PRODUCT_LPI_STOP_BYTE_BUDGET: return "byte_budget";
    case PRODUCT_LPI_STOP_FLOW_END: return "flow_end";
    case PRODUCT_LPI_STOP_UNSUPPORTED: return "unsupported";
    default: return "invalid";
  }
}
/* Main-thread initialization before owner admission, exactly once per process. */
int product_lpi_init (void);
#endif
