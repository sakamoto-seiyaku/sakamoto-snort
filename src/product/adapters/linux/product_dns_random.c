/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_routing.h"
#include <sys/random.h>

int product_dns_random_id (uint16_t *id)
{
  return getrandom (id, sizeof (*id), GRND_NONBLOCK) == sizeof (*id);
}
