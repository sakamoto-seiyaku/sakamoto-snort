/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "../../runtime/flow/product_flow_vmem.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

size_t
product_flow_vmem_page_size (void)
{
  long raw = sysconf (_SC_PAGESIZE);
  return (raw > 0 && (((size_t) raw) & (((size_t) raw) - 1U)) == 0U)
         ? (size_t) raw : 4096U;
}

void *
product_flow_vmem_alloc (size_t bytes)
{
  if (!bytes)
    return NULL;
  void *p = mmap (NULL, bytes, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}

int
product_flow_vmem_reclaim_prefix (void *p, size_t used_bytes,
                                  size_t mapped_bytes, size_t page)
{
  if (!p || !used_bytes || !mapped_bytes)
    return 0;
  if (!page || (page & (page - 1U)) != 0U)
    page = 4096U;
  size_t len = used_bytes > mapped_bytes ? mapped_bytes : used_bytes;
  if (len <= SIZE_MAX - (page - 1U))
    len = (len + page - 1U) & ~(page - 1U);
  if (len > mapped_bytes)
    len = mapped_bytes;
  return madvise (p, len, MADV_DONTNEED);
}

void
product_flow_vmem_free (void *p, size_t bytes)
{
  if (p && bytes)
    munmap (p, bytes);
}

int
product_flow_http_lazy_cold_enabled (void)
{
  const char *lazy = getenv ("SAKAMOTO_PRODUCT_HTTP_LAZY_COLD");
  return !(lazy && !strcmp (lazy, "0"));
}
