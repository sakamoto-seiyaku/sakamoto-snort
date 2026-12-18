/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_protocol_pair.h"

uint64_t product_protocol_pair (const char *alias, const char *companion)
{
  return product_protocol_bit (product_protocol_provider_id (alias))
    | product_protocol_bit (product_protocol_provider_id (companion));
}
