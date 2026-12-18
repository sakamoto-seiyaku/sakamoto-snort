/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_BATCH_VALIDATE_H
#define SAKAMOTO_PRODUCT_BATCH_VALIDATE_H
#include "../packet/product_packet.h"

typedef struct
{
  int16_t current_data, span_current_data;
  uint16_t current_length, span_length;
  uint32_t packet_length;
  uint16_t l3_header_length;
  uint8_t l4_header_length, l3_status, ip_family;
} product_batch_span_facts_t;

int
product_batch_span_valid (const product_batch_span_facts_t *span);
#endif
