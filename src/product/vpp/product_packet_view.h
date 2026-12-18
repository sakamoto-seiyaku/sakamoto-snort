/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_PACKET_VIEW_H
#define SAKAMOTO_PRODUCT_PACKET_VIEW_H

#include <string.h>
#include "product_packet.h"

/* Product Root never prepends headers. A large capture borrows the entire
 * immutable netlink payload, not just the native prefix, until the same
 * receive loan is returned at origin. No view may outlive that loan. */
typedef struct
{
  const uint8_t *data;
  uint32_t length;      /* Readable captured bytes at data. */
  uint32_t wire_length; /* Full wire IP packet length (>= length for bounded GSO). */
} product_packet_view_t;

_Static_assert (sizeof (product_packet_view_t) <= sizeof (((vlib_buffer_t *) 0)->pre_data),
                "Root capture descriptor fits existing VPP headroom");

static inline product_packet_view_t
product_packet_view (const vlib_buffer_t *buffer,
                     const product_platform_packet_facts_t *platform)
{
  product_packet_view_t view;
  if (platform->provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
      && (platform->availability & PRODUCT_PLATFORM_ROOT_STAGED))
    {
      memcpy (&view, buffer->pre_data, sizeof (view));
      if (!view.wire_length)
        view.wire_length = view.length;
    }
  else
    {
      view.data = vlib_buffer_get_current ((vlib_buffer_t *) buffer);
      view.length = buffer->current_length;
      view.wire_length = buffer->current_length;
    }
  return view;
}

static inline const uint8_t *
product_packet_slice (const vlib_buffer_t *buffer,
                      const product_platform_packet_facts_t *platform,
                      uint32_t offset, uint32_t length)
{
  product_packet_view_t view = product_packet_view (buffer, platform);
  return offset <= view.length && length <= view.length - offset
    ? view.data + offset : NULL;
}

#endif
