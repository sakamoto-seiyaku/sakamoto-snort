/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_dns_assoc_internal.h"
#include "../memory/product_vmem.h"
#include "../recognition/product_text.h"
#include <string.h>

static inline void assoc_cpu_relax (void)
{
#if defined(__aarch64__)
  __asm__ __volatile__ ("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
  __asm__ __volatile__ ("pause" ::: "memory");
#endif
}

static inline void assoc_slot_load (assoc_slot_t *dst, const assoc_slot_t *src)
{
  const size_t nwords = sizeof (assoc_slot_t) / sizeof (uint64_t);
  for (size_t i = 0; i < nwords; ++i)
    dst->words[i] = __atomic_load_n (&src->words[i], __ATOMIC_RELAXED);
}

static inline void assoc_slot_store (assoc_slot_t *dst, const assoc_slot_t *src)
{
  const size_t nwords = sizeof (assoc_slot_t) / sizeof (uint64_t);
  for (size_t i = 0; i < nwords; ++i)
    __atomic_store_n (&dst->words[i], src->words[i], __ATOMIC_RELAXED);
}

static inline void assoc_slot_zero (assoc_slot_t *dst)
{
  const size_t nwords = sizeof (assoc_slot_t) / sizeof (uint64_t);
  for (size_t i = 0; i < nwords; ++i)
    __atomic_store_n (&dst->words[i], UINT64_C (0), __ATOMIC_RELAXED);
}

static inline void bucket_write_begin (assoc_bucket_t *b)
{
  while (__atomic_exchange_n (&b->write_lock, 1U, __ATOMIC_ACQUIRE) != 0U)
    assoc_cpu_relax ();
  uint32_t seq = __atomic_load_n (&b->seq, __ATOMIC_RELAXED);
  __atomic_store_n (&b->seq, seq + 1U, __ATOMIC_RELEASE);
  __atomic_thread_fence (__ATOMIC_ACQ_REL);
}

static inline void bucket_write_end (assoc_bucket_t *b)
{
  uint32_t seq = __atomic_load_n (&b->seq, __ATOMIC_RELAXED);
  __atomic_store_n (&b->seq, seq + 1U, __ATOMIC_RELEASE);
  __atomic_store_n (&b->write_lock, 0U, __ATOMIC_RELEASE);
}

static inline void stat_inc64 (uint64_t *p, uint64_t delta)
{
  __atomic_fetch_add (p, delta, __ATOMIC_RELAXED);
}

static inline void stat_count_inc (product_dns_assoc_t *table)
{
  uint32_t c = __atomic_add_fetch (&table->stats.count, 1U, __ATOMIC_RELEASE);
  uint32_t hw = __atomic_load_n (&table->stats.high_water, __ATOMIC_RELAXED);
  while (c > hw && !__atomic_compare_exchange_n (&table->stats.high_water, &hw, c,
                                                 1, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
    {}
}

static inline void stat_count_dec (product_dns_assoc_t *table)
{
  __atomic_sub_fetch (&table->stats.count, 1U, __ATOMIC_RELEASE);
}

static inline uint64_t atomic_max_u64 (uint64_t *slot, uint64_t val)
{
  uint64_t cur = __atomic_load_n (slot, __ATOMIC_ACQUIRE);
  while (val > cur)
    {
      if (__atomic_compare_exchange_n (slot, &cur, val, 1,
                                       __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return val;
    }
  return cur;
}

size_t product_dns_assoc_bytes (void) { return sizeof (product_dns_assoc_t); }

product_dns_assoc_t *product_dns_assoc_open (void)
{
  return (product_dns_assoc_t *) product_flow_vmem_alloc (sizeof (product_dns_assoc_t));
}

void product_dns_assoc_close (product_dns_assoc_t *table)
{
  product_flow_vmem_free (table, sizeof (*table));
}

void product_dns_assoc_clear (product_dns_assoc_t *table)
{
  if (!table) return;
  __atomic_store_n (&table->max_network_revision, UINT64_C (0), __ATOMIC_RELEASE);
  __atomic_store_n (&table->max_route_revision, UINT64_C (0), __ATOMIC_RELEASE);
  for (unsigned i = 0; i < PRODUCT_DNS_ASSOC_BUCKETS; ++i)
    {
      assoc_bucket_t *b = &table->buckets[i];
      bucket_write_begin (b);
      for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
        {
          assoc_slot_t cur;
          assoc_slot_load (&cur, &b->ways[w]);
          if (cur.entry.used)
            {
              assoc_slot_zero (&b->ways[w]);
              stat_count_dec (table);
            }
        }
      bucket_write_end (b);
    }
}

static unsigned u16 (const uint8_t *p) { return ((unsigned) p[0] << 8) | p[1]; }

/* Strict view isolation: both network_revision and route_revision must be non-zero
 * and match the active view exactly (route_revision == 0 is never admitted or matched). */
static inline int same_view (const product_dns_assoc_source_t *s, uint64_t network, uint64_t route)
{
  return network != 0 && route != 0 &&
         s->network_revision == network && s->route_revision == route;
}

static inline int entry_strictly_newer (const product_dns_assoc_source_t *entry_src,
                                        const product_dns_assoc_source_t *writer_src)
{
  return entry_src->network_revision > writer_src->network_revision ||
         entry_src->route_revision > writer_src->route_revision;
}

static inline int entry_strictly_older (const product_dns_assoc_source_t *entry_src,
                                        const product_dns_assoc_source_t *writer_src)
{
  return (entry_src->network_revision < writer_src->network_revision ||
          entry_src->route_revision < writer_src->route_revision) &&
         !entry_strictly_newer (entry_src, writer_src);
}

/* Decode one possibly compressed name into lower-case dotted form without a
 * trailing dot ("" is the root). The codec already accepted this message; the
 * walk is still bounded and refuses forward or looping pointers. */
static int wire_name (const uint8_t *wire, size_t length, size_t *offset, char out[256])
{
  size_t at = *offset, end = 0, written = 0;
  unsigned steps = 0;
  while (at < length && ++steps <= 128)
    {
      unsigned n = wire[at++];
      if ((n & 0xc0) == 0xc0)
        {
          if (at >= length) return 0;
          size_t target = ((n & 63U) << 8) | wire[at++];
          if (target >= at - 2) return 0;
          if (!end) end = at;
          at = target; continue;
        }
      if (n & 0xc0 || n > length - at) return 0;
      if (!n) { out[written] = 0; *offset = end ? end : at; return 1; }
      if (written + n + 1 > 254) return 0;
      if (written) out[written++] = '.';
      for (unsigned i = 0; i < n; ++i)
        {
          unsigned c = wire[at++];
          out[written++] = (char) (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c);
        }
    }
  return 0;
}

static int chain_name (const char *wire_form, const char *chain_form)
{
  size_t n = strlen (chain_form);
  if (n && chain_form[n - 1] == '.') --n;
  if (!strcmp (chain_form, ".")) n = 0;
  return strlen (wire_form) == n && !product_ascii_compare_n (wire_form, chain_form, n);
}

static int usable (unsigned family, const uint8_t *a)
{
  if (family == 4) return a[0] && a[0] != 127 && a[0] < 224;
  static const uint8_t zero[16];
  static const uint8_t v4_mapped_prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
  if (!memcmp (a, zero, 16) || a[0] == 0xff) return 0;
  /* Reject RFC 4291 ::ffff:0:0/96 IPv4-mapped AAAA records to prevent IPv4 rule bypass. */
  if (!memcmp (a, v4_mapped_prefix, sizeof (v4_mapped_prefix))) return 0;
  for (unsigned i = 0; i < 15; ++i) if (a[i]) return 1;
  return a[15] != 1;
}

typedef struct { uint8_t address[16], family, name_index; } found_t;

unsigned product_dns_assoc_admit (product_dns_assoc_t *table, const uint8_t *wire, size_t length,
  const product_dns_response_t *response, const product_dns_assoc_source_t *source, uint64_t now_us,
  product_dns_assoc_admission_t *result)
{
  product_dns_assoc_admission_t none = {0};
  if (result) *result = none;
  if (!table || !wire || !response || !source) return 0;
  if (length < 12 || response->rcode != 0 || response->chain_status || !response->name_count ||
      response->name_count > (sizeof (response->names) / sizeof (response->names[0])) ||
      response->correlation != PRODUCT_DNS_CORRELATED || (u16 (wire + 2) & 0x0200) ||
      u16 (wire + 4) != 1 || !source->network_revision || !source->route_revision)
    {
      stat_inc64 (&table->stats.rejected, 1U);
      if (result) result->reason = PRODUCT_DNS_ASSOC_NOT_ELIGIBLE;
      return 0;
    }
  size_t at = 12;
  char name[256];
  if (!wire_name (wire, length, &at, name) || length - at < 4)
    {
      stat_inc64 (&table->stats.rejected, 1U);
      if (result) result->reason = PRODUCT_DNS_ASSOC_NOT_ELIGIBLE;
      return 0;
    }
  at += 4;
  /* Answer section only: authority/additional records can never be reliable
   * association evidence, so they are not even visited. */
  found_t found[PRODUCT_DNS_ASSOC_PER_ANSWER + 1];
  unsigned found_count = 0, unusable = 0, addresses = 0, pairs = 0;
  for (unsigned i = 0, count = u16 (wire + 6); i < count; ++i)
    {
      if (!wire_name (wire, length, &at, name) || length - at < 10) break;
      unsigned type = u16 (wire + at), klass = u16 (wire + at + 2), bytes = u16 (wire + at + 8);
      size_t data = at + 10;
      if (bytes > length - data) break;
      at = data + bytes;
      if (klass != 1 || (type != 1 && type != 28) || bytes != (type == 1 ? 4U : 16U)) continue;
      int index = -1;
      for (unsigned n = 0; n < response->name_count && index < 0; ++n)
        if (chain_name (name, response->names[n].name)) index = (int) n;
      if (index < 0) continue;                    /* unrelated owner */
      unsigned family = type == 1 ? 4 : 6;
      ++addresses;
      if (!usable (family, wire + data)) { ++unusable; continue; }
      if (found_count == PRODUCT_DNS_ASSOC_PER_ANSWER || pairs + (unsigned) index + 1 > PRODUCT_DNS_ASSOC_PER_ANSWER)
        {
          stat_inc64 (&table->stats.rejected, 1U);
          if (result) result->reason = PRODUCT_DNS_ASSOC_OVER_LIMIT;
          return 0;
        }
      pairs += (unsigned) index + 1;
      found_t *f = &found[found_count++];
      memset (f, 0, sizeof (*f));
      f->family = (uint8_t) family; f->name_index = (uint8_t) index;
      memcpy (f->address, wire + data, family == 4 ? 4 : 16);
    }
  if (!found_count)
    {
      if (result)
        {
          result->reason = addresses ? PRODUCT_DNS_ASSOC_UNUSABLE_ONLY : PRODUCT_DNS_ASSOC_NO_ADDRESS;
          result->skipped = unusable > 255 ? 255 : (uint8_t) unusable;
        }
      if (unusable) stat_inc64 (&table->stats.skipped, unusable);
      return 0;
    }

  /* Advance monotonic high-water marks only after packet & limit validation passes,
   * and symmetrically reject lagging workers whose (network, route) view is behind. */
  uint64_t high_net = atomic_max_u64 (&table->max_network_revision, source->network_revision);
  uint64_t high_route = atomic_max_u64 (&table->max_route_revision, source->route_revision);
  if (source->network_revision < high_net || source->route_revision < high_route)
    {
      stat_inc64 (&table->stats.rejected, 1U);
      if (result) result->reason = PRODUCT_DNS_ASSOC_NOT_ELIGIBLE;
      return 0;
    }

  /* Precompute normalized lowercase chain names on stack before acquiring any
   * bucket seqlock write window so odd-seq critical sections stay minimal. */
  char lowered_chain[sizeof (response->names) / sizeof (response->names[0])][256];
  size_t lowered_len[sizeof (response->names) / sizeof (response->names[0])];
  for (unsigned n = 0; n < response->name_count; ++n)
    {
      const char *chain = response->names[n].name;
      size_t chain_length = strlen (chain);
      if (!strcmp (chain, ".")) chain_length = 0;
      else if (chain_length && chain[chain_length - 1] == '.') --chain_length;
      if (chain_length > 255U) chain_length = 255U;
      for (size_t k = 0; k < chain_length; ++k)
        lowered_chain[n][k] = (char) (chain[k] >= 'A' && chain[k] <= 'Z' ? chain[k] + ('a' - 'A') : chain[k]);
      lowered_chain[n][chain_length] = 0;
      lowered_len[n] = chain_length;
    }

  unsigned touched = 0;
  int lagging_abort = 0;
  for (unsigned f = 0; f < found_count; ++f)
    {
      assoc_bucket_t *b = &table->buckets[assoc_bucket_index (found[f].family, found[f].address)];
      bucket_write_begin (b);
      /* Load bucket ways once via atomic 64-bit word ops so writers never mix
       * plain and atomic accesses on shared slots. */
      assoc_slot_t local_ways[PRODUCT_DNS_ASSOC_WAYS];
      uint8_t way_dirty[PRODUCT_DNS_ASSOC_WAYS] = {0};
      int count_delta = 0;
      for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
        assoc_slot_load (&local_ways[w], &b->ways[w]);

      /* The chain is linear: an address owned by names[k] is reached from every
       * name before it (QName first), and from nothing after it. */
      for (unsigned n = 0; n <= found[f].name_index; ++n)
        {
          const char *lowered = lowered_chain[n];
          size_t chain_length = lowered_len[n];

          int match_way = -1;
          for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
            {
              const assoc_entry_t *e = &local_ways[w].entry;
              if (e->used && e->family == found[f].family &&
                  !memcmp (e->address, found[f].address, 16))
                {
                  match_way = (int) w;
                  break;
                }
            }

          int fresh = 0, evicted = 0;
          unsigned target_way = 0;
          if (match_way >= 0)
            {
              target_way = (unsigned) match_way;
              assoc_entry_t *entry = &local_ways[target_way].entry;
              if (entry->expires <= now_us)
                {
                  stat_inc64 (&table->stats.expired, 1U);
                  --count_delta;
                  memset (&local_ways[target_way], 0, sizeof (local_ways[target_way]));
                  fresh = 1;
                }
              else if (!same_view (&entry->source, source->network_revision, source->route_revision))
                {
                  if (entry_strictly_newer (&entry->source, source))
                    {
                      /* Secondary bucket-lock guard: never let a lagging worker clobber
                       * a newer-view entry (including sticky ambiguous entries). */
                      stat_inc64 (&table->stats.rejected, 1U);
                      lagging_abort = 1;
                      break;
                    }
                  stat_inc64 (&table->stats.view_dropped, 1U);
                  --count_delta;
                  memset (&local_ways[target_way], 0, sizeof (local_ways[target_way]));
                  fresh = 1;
                }
              else if (!strcmp (entry->name, lowered))
                {
                  /* Same IP, same active view, same QName: refresh while preserving sticky ambiguous. */
                  entry->via_cname = response->names[n].source;
                  entry->source = *source;
                  entry->refreshed = now_us;
                  entry->expires = now_us + PRODUCT_DNS_ASSOC_WINDOW_US;
                  way_dirty[target_way] = 1U;
                  stat_inc64 (&table->stats.refreshed, 1U);
                  if (result && result->refreshed < 255) ++result->refreshed;
                  ++touched;
                  continue;
                }
              else
                {
                  /* Same IP, same active view, distinct QName: mark sticky ambiguous so shared
                   * CDN/edge IPs can never collapse back to ONE_CANDIDATE via way eviction. */
                  entry->ambiguous = 1U;
                  if (entry->candidate_count < UINT32_MAX)
                    ++entry->candidate_count;
                  if (entry->candidate_count < 2U)
                    entry->candidate_count = 2U;
                  entry->refreshed = now_us;
                  if (now_us + PRODUCT_DNS_ASSOC_WINDOW_US > entry->expires)
                    entry->expires = now_us + PRODUCT_DNS_ASSOC_WINDOW_US;
                  way_dirty[target_way] = 1U;
                  stat_inc64 (&table->stats.admitted, 1U);
                  if (result && result->admitted < 255) ++result->admitted;
                  ++touched;
                  continue;
                }
            }
          else
            {
              /* Pick free way -> expired way -> strictly-older-view way ->
               * soonest-to-expire non-newer way. Never evict a strictly newer view. */
              unsigned chosen = 0;
              int found_slot = 0;
              for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
                if (!local_ways[w].entry.used) { chosen = w; found_slot = 1; break; }
              if (!found_slot)
                for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
                  if (local_ways[w].entry.expires <= now_us)
                    {
                      chosen = w; found_slot = 1;
                      stat_inc64 (&table->stats.expired, 1U);
                      --count_delta;
                      break;
                    }
              if (!found_slot)
                for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
                  if (entry_strictly_older (&local_ways[w].entry.source, source))
                    {
                      chosen = w; found_slot = 1;
                      stat_inc64 (&table->stats.view_dropped, 1U);
                      --count_delta;
                      break;
                    }
              if (!found_slot)
                {
                  int victim = -1;
                  for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
                    {
                      if (entry_strictly_newer (&local_ways[w].entry.source, source))
                        continue;
                      if (victim < 0 || local_ways[w].entry.expires < local_ways[victim].entry.expires)
                        victim = (int) w;
                    }
                  if (victim < 0)
                    {
                      stat_inc64 (&table->stats.rejected, 1U);
                      lagging_abort = 1;
                      break;
                    }
                  chosen = (unsigned) victim;
                  stat_inc64 (&table->stats.evicted, 1U);
                  --count_delta;
                  evicted = 1;
                }
              target_way = chosen;
              memset (&local_ways[target_way], 0, sizeof (local_ways[target_way]));
              fresh = 1;
            }

          if (fresh)
            {
              assoc_entry_t *entry = &local_ways[target_way].entry;
              entry->used = 1U;
              entry->ambiguous = 0U;
              entry->candidate_count = 1U;
              memcpy (entry->name, lowered, chain_length + 1);
              memcpy (entry->address, found[f].address, 16);
              entry->family = found[f].family;
              entry->via_cname = response->names[n].source;
              entry->source = *source;
              entry->refreshed = now_us;
              entry->expires = now_us + PRODUCT_DNS_ASSOC_WINDOW_US;
              way_dirty[target_way] = 1U;
              ++count_delta;
              stat_inc64 (&table->stats.admitted, 1U);
              if (result)
                {
                  if (result->admitted < 255) ++result->admitted;
                  if (evicted && result->evicted < 255) ++result->evicted;
                }
              ++touched;
            }
        }
      for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
        if (way_dirty[w])
          assoc_slot_store (&b->ways[w], &local_ways[w]);
      for (; count_delta > 0; --count_delta)
        stat_count_inc (table);
      for (; count_delta < 0; ++count_delta)
        stat_count_dec (table);
      bucket_write_end (b);
    }
  if (!touched && lagging_abort && result)
    result->reason = PRODUCT_DNS_ASSOC_NOT_ELIGIBLE;
  if (result) result->skipped = unusable > 255 ? 255 : (uint8_t) unusable;
  if (unusable) stat_inc64 (&table->stats.skipped, unusable);
  return touched;
}

void product_dns_assoc_advance (product_dns_assoc_t *table, uint64_t now_us,
  uint64_t network_revision, uint64_t route_revision)
{
  if (!table) return;
  uint64_t high_net = network_revision
    ? atomic_max_u64 (&table->max_network_revision, network_revision)
    : __atomic_load_n (&table->max_network_revision, __ATOMIC_ACQUIRE);
  uint64_t high_route = route_revision
    ? atomic_max_u64 (&table->max_route_revision, route_revision)
    : __atomic_load_n (&table->max_route_revision, __ATOMIC_ACQUIRE);
  if (!__atomic_load_n (&table->stats.count, __ATOMIC_ACQUIRE)) return;
  int lagging = !network_revision || !route_revision ||
                network_revision < high_net || route_revision < high_route;
  for (unsigned i = 0; i < PRODUCT_DNS_ASSOC_BUCKETS; ++i)
    {
      assoc_bucket_t *b = &table->buckets[i];
      int dirty = 0;
      uint32_t s0 = __atomic_load_n (&b->seq, __ATOMIC_ACQUIRE);
      if ((s0 & 1U) != 0U)
        {
          dirty = 1;
        }
      else
        {
          for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
            {
              assoc_slot_t peek;
              assoc_slot_load (&peek, &b->ways[w]);
              if (peek.entry.used
                  && (peek.entry.expires <= now_us
                      || (!lagging
                          && (peek.entry.source.network_revision < high_net
                              || peek.entry.source.route_revision < high_route))))
                {
                  dirty = 1;
                  break;
                }
            }
          __atomic_thread_fence (__ATOMIC_ACQUIRE);
          uint32_t s1 = __atomic_load_n (&b->seq, __ATOMIC_ACQUIRE);
          if (s0 != s1)
            dirty = 1;
        }
      if (!dirty) continue;
      bucket_write_begin (b);
      for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
        {
          assoc_slot_t cur;
          assoc_slot_load (&cur, &b->ways[w]);
          if (!cur.entry.used) continue;
          if (cur.entry.expires <= now_us) stat_inc64 (&table->stats.expired, 1U);
          else if (!lagging &&
                   (cur.entry.source.network_revision < high_net ||
                    cur.entry.source.route_revision < high_route))
            stat_inc64 (&table->stats.view_dropped, 1U);
          else continue;
          assoc_slot_zero (&b->ways[w]);
          stat_count_dec (table);
        }
      bucket_write_end (b);
    }
}

void product_dns_assoc_qualify (const product_dns_assoc_t *table, uint64_t now_us,
  uint64_t network_revision, uint64_t route_revision, unsigned family,
  const uint8_t address[16], product_dns_assoc_qualification_t *out)
{
  if (!out) return;
  memset (out, 0, sizeof (*out));
  if (!table || !address || (family != 4 && family != 6) ||
      !network_revision || !route_revision)
    return;
  uint8_t norm_addr[16] = {0};
  memcpy (norm_addr, address, family == 4 ? 4U : 16U);
  if (!usable (family, norm_addr))
    return;
  const assoc_bucket_t *b = &table->buckets[assoc_bucket_index (family, norm_addr)];
  assoc_slot_t snap;
  int found = 0;
  int consistent = 0;
  for (unsigned attempt = 0; attempt < PRODUCT_DNS_ASSOC_SEQLOCK_MAX_RETRIES; ++attempt)
    {
      uint32_t s1 = __atomic_load_n (&b->seq, __ATOMIC_ACQUIRE);
      if (s1 & 1U)
        {
          assoc_cpu_relax ();
          continue;
        }
      found = 0;
      for (unsigned w = 0; w < PRODUCT_DNS_ASSOC_WAYS; ++w)
        {
          assoc_slot_t cand;
          assoc_slot_load (&cand, &b->ways[w]);
          if (cand.entry.used && cand.entry.family == family &&
              !memcmp (cand.entry.address, norm_addr, 16))
            {
              snap = cand;
              found = 1;
              break;
            }
        }
      __atomic_thread_fence (__ATOMIC_ACQUIRE);
      uint32_t s2 = __atomic_load_n (&b->seq, __ATOMIC_RELAXED);
      if (s1 == s2)
        {
          consistent = 1;
          break;
        }
      assoc_cpu_relax ();
    }
  if (!consistent || !found || !snap.entry.used || snap.entry.expires <= now_us ||
      !same_view (&snap.entry.source, network_revision, route_revision))
    return;
  if (snap.entry.ambiguous || snap.entry.candidate_count > 1U)
    {
      out->status = PRODUCT_DNS_ASSOC_MANY_CANDIDATES;
      out->candidates = snap.entry.candidate_count >= 2U ? snap.entry.candidate_count : 2U;
      return;
    }
  out->status = PRODUCT_DNS_ASSOC_ONE_CANDIDATE;
  out->candidates = 1U;
  memcpy (out->name, snap.entry.name, sizeof (out->name));
  out->caller = snap.entry.source.caller;
  out->delivery = snap.entry.source.delivery;
  out->via_cname = snap.entry.via_cname;
  out->expires_us = snap.entry.expires;
  out->refreshed_us = snap.entry.refreshed;
}

product_dns_assoc_stats_t product_dns_assoc_stats (const product_dns_assoc_t *table)
{
  product_dns_assoc_stats_t out = {0};
  if (!table) return out;
  out.admitted = __atomic_load_n (&table->stats.admitted, __ATOMIC_RELAXED);
  out.refreshed = __atomic_load_n (&table->stats.refreshed, __ATOMIC_RELAXED);
  out.expired = __atomic_load_n (&table->stats.expired, __ATOMIC_RELAXED);
  out.evicted = __atomic_load_n (&table->stats.evicted, __ATOMIC_RELAXED);
  out.view_dropped = __atomic_load_n (&table->stats.view_dropped, __ATOMIC_RELAXED);
  out.skipped = __atomic_load_n (&table->stats.skipped, __ATOMIC_RELAXED);
  out.rejected = __atomic_load_n (&table->stats.rejected, __ATOMIC_RELAXED);
  out.count = __atomic_load_n (&table->stats.count, __ATOMIC_ACQUIRE);
  out.high_water = __atomic_load_n (&table->stats.high_water, __ATOMIC_RELAXED);
  return out;
}
