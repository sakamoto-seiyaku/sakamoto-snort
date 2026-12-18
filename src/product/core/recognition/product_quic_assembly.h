/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_QUIC_ASSEMBLY_H
#define SAKAMOTO_PRODUCT_QUIC_ASSEMBLY_H
#include "product_sni.h"
#define QUIC_WORK_LIMIT 131072U

unsigned product_quic_insert_crypto(product_quic_crypto_t *q,product_sni_state_t *s,
  unsigned first,const uint8_t *data,unsigned size);
#endif
