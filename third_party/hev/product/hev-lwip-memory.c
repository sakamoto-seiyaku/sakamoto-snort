/* SPDX-License-Identifier: MIT */
#include "hev-lwip-context.h"
#include <stdlib.h>
#include <string.h>

/* This accounts only for the real lwIP heap, not HEV task stacks or session
 * objects. Keep the payload suitably aligned for every C allocation type. */
typedef union {
  max_align_t alignment;
  struct {
    hev_lwip_context_t *owner;
    size_t bytes;
    uint16_t slab_class;
    uint16_t reserved;
  } allocation;
} allocation_header_t;

_Static_assert(sizeof(allocation_header_t) % _Alignof(max_align_t) == 0,
               "lwIP allocation header must preserve max_align_t alignment");

enum {
  LWIP_SLAB_CLASSES = 4,
  LWIP_SLAB_NONE = UINT16_MAX
};

/* Tight non-bloating size classes matched to compiled Sakamoto lwIP memp
 * sizes (lwipopts.h PBUF_POOL_BUFSIZE=2048 -> memp_PBUF=24B, memp_TCP_SEG=32B,
 * memp_UDP_PCB=88B / FIN PBUF_RAM<=96B, memp_TCP_PCB=296B,
 * memp_PBUF_POOL=2072B). Unmatched gap sizes fall through to exact malloc()
 * so long-lived allocations never suffer multi-kilobyte internal fragmentation. */
static const size_t lwip_slab_sizes[LWIP_SLAB_CLASSES] = { 32U, 96U, 320U, 2112U };
static const uint16_t lwip_slab_caps[LWIP_SLAB_CLASSES] = { 64U, 64U, 32U, 16U };

static inline uint16_t lwip_slab_class_for(size_t size)
{
  if (size <= 32U) return 0U;
  if (size <= 96U) return 1U;
  if (size >= 240U && size <= 320U) return 2U;
  if (size >= 2048U && size <= 2112U) return 3U;
  return LWIP_SLAB_NONE;
}

void hev_lwip_context_drain_cache(hev_lwip_context_t *context)
{
  if (!context) return;
  for (unsigned cls = 0; cls < LWIP_SLAB_CLASSES; ++cls) {
    allocation_header_t *hdr = context->slab_head[cls];
    while (hdr) {
      allocation_header_t *next;
      memcpy(&next, hdr + 1, sizeof(next));
      free(hdr);
      hdr = next;
    }
    context->slab_head[cls] = NULL;
    context->slab_count[cls] = 0;
  }
  hev_lwip_context_drain_rings(context);
}

void *hev_lwip_malloc(size_t size)
{
  hev_lwip_context_t *owner = hev_lwip_context_current();
  allocation_header_t *header = NULL;
  if (!owner)
    abort();
  if (size > SIZE_MAX - sizeof(*header) ||
      size > SIZE_MAX - owner->heap_bytes || owner->heap_live == SIZE_MAX)
    return NULL;
  uint16_t cls = owner->slab_cache_enabled ? lwip_slab_class_for(size) : LWIP_SLAB_NONE;
  if (cls < LWIP_SLAB_CLASSES && owner->slab_head[cls]) {
    header = owner->slab_head[cls];
    allocation_header_t *next;
    memcpy(&next, header + 1, sizeof(next));
    owner->slab_head[cls] = next;
    --owner->slab_count[cls];
    ++owner->slab_hits;
  } else {
    size_t alloc_bytes = cls < LWIP_SLAB_CLASSES ? lwip_slab_sizes[cls] : size;
    if (alloc_bytes > SIZE_MAX - sizeof(*header))
      return NULL;
    header = malloc(sizeof(*header) + alloc_bytes);
    if (!header)
      return NULL;
    if (owner->slab_cache_enabled && cls < LWIP_SLAB_CLASSES)
      ++owner->slab_misses;
  }
  header->allocation.owner = owner;
  header->allocation.bytes = size;
  header->allocation.slab_class = cls;
  header->allocation.reserved = 0;
  ++owner->heap_live;
  ++owner->heap_allocations;
  owner->heap_bytes += size;
  if (owner->heap_bytes > owner->heap_peak_bytes)
    owner->heap_peak_bytes = owner->heap_bytes;
  return header + 1;
}

void *hev_lwip_calloc(size_t count, size_t size)
{
  void *memory;
  if (size && count > SIZE_MAX / size)
    return NULL;
  size *= count;
  memory = hev_lwip_malloc(size);
  if (memory)
    memset(memory, 0, size);
  return memory;
}

void hev_lwip_free(void *memory)
{
  allocation_header_t *header;
  hev_lwip_context_t *owner;
  if (!memory)
    return;
  header = (allocation_header_t *)memory - 1;
  owner = hev_lwip_context_current();
  /* A wrong-owner release is a programming error even in NDEBUG builds.
   * Never charge it to the current owner or silently mutate another owner. */
  if (!owner || header->allocation.owner != owner || !owner->heap_live ||
      header->allocation.bytes > owner->heap_bytes)
    abort();
  --owner->heap_live;
  ++owner->heap_frees;
  owner->heap_bytes -= header->allocation.bytes;
  uint16_t cls = header->allocation.slab_class;
  if (owner->slab_cache_enabled && cls < LWIP_SLAB_CLASSES &&
      owner->slab_count[cls] < lwip_slab_caps[cls]) {
    allocation_header_t *head = owner->slab_head[cls];
    memcpy(header + 1, &head, sizeof(head));
    owner->slab_head[cls] = header;
    ++owner->slab_count[cls];
    return;
  }
  free(header);
}
