/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include <string.h>

/* Cleartext HTTP/1.x request targets, after SNI saw the same packet. */
_Static_assert (offsetof (product_flow_cold_t, head) + PRODUCT_HTTP_HEAD_BYTES <=
                sizeof (product_tcp_byte_cache_t), "HTTP storage fits the TCP cache");

static void remember (product_flow_entry_t *entry, const product_http_request_t *request)
{
  product_http_flow_t *h = entry->http_state;
  h->current = *request; h->has_current = 1;
  if (request->kind) { h->recent_valid = *request; h->has_recent_valid = 1; }
  entry->cold->pending[h->pending_count++] = *request;
  if (h->pending_used < h->pending_count) h->pending_used = h->pending_count;
  if (h->completed_in_packet < UINT16_MAX) ++h->completed_in_packet;
  ++entry->names_revision;
}

/* In-order bytes of one direction: 1 with payload and length trimmed to the new bytes,
 * 0 for a pure retransmission, -1 when bytes were lost to us. The caller advances
 * *next by what it actually consumed. */
static int in_order (uint32_t *next, uint8_t *valid, uint32_t sequence, const uint8_t **payload, uint32_t *length)
{
  if (!*valid) { *valid = 1; *next = sequence; }
  int32_t delta = (int32_t) (sequence - *next);
  if (delta > 0) return -1;
  if (delta < 0)
    {
      uint32_t overlap = *next - sequence;
      if (overlap >= *length) return 0;
      *payload += overlap; *length -= overlap;
    }
  return 1;
}

static void feed_target (product_flow_entry_t *entry, unsigned side, uint32_t sequence,
                         const uint8_t *payload, uint32_t length)
{
  product_http_flow_t *h = entry->http_state;
  if (entry->http_mode == PRODUCT_HTTP_SOCKS)
    {
      product_http_request_t request;
      int result;
      if (side != h->side)
        {
          int order = in_order (&h->server_next_sequence, &h->server_seq_valid, sequence, &payload, &length);
          if (order < 0) { product_socks_target_lost (&h->socks); return; }
          if (!order) return;
          h->server_next_sequence += length;
          result = product_socks_target_server (&h->socks, payload, length, &request);
        }
      else
        {
          int order = in_order (&h->next_sequence, &h->seq_valid, sequence, &payload, &length);
          if (order < 0) { product_socks_target_lost (&h->socks); return; }
          if (!order || h->socks.stop) return;
          h->next_sequence += length;
          size_t consumed;
          result = product_socks_target_client (&h->socks, payload, length, &consumed, &request);
        }
      if (result == PRODUCT_HTTP_FEED_REQUEST) remember (entry, &request);
      return;
    }
  if (side != h->side || h->parser.stop) return;
  int order = in_order (&h->next_sequence, &h->seq_valid, sequence, &payload, &length);
  if (order < 0) { product_http_target_lost (&h->parser); return; }
  if (!order) return;
  /* Only consumed bytes advance the stream. A full batch leaves the rest of this packet
   * for product_flow_http_resume, or for its retransmission if the packet is refused. */
  while (length)
    {
      if (h->pending_count == PRODUCT_HTTP_PENDING) { entry->http.more = 1; h->overflow = 1; break; }
      size_t consumed = 0;
      product_http_request_t request;
      size_t start = h->parser.head_length;
      int result = product_http_target_feed (&h->parser, entry->cold->head, payload, length, &consumed, &request);
      /* A completed head may reset head_length inside feed. A body-only
       * call does not write the head, even when it consumes many KiB. */
      size_t touched = result == PRODUCT_HTTP_FEED_REQUEST ? start + consumed : h->parser.head_length;
      if (touched > PRODUCT_HTTP_HEAD_BYTES) touched = PRODUCT_HTTP_HEAD_BYTES;
      if (h->head_used < touched) h->head_used = (uint16_t) touched;
      if (result == PRODUCT_HTTP_FEED_REQUEST) remember (entry, &request);
      if (result == PRODUCT_HTTP_FEED_STOPPED) consumed = length;   /* nothing after a stop is parsed */
      h->next_sequence += (uint32_t) consumed;
      payload += consumed; length -= (uint32_t) consumed;
      if (result == PRODUCT_HTTP_FEED_STOPPED || !consumed) break;
    }
}

/* Borrow the current span. Only a split token needs replay; overlap is
 * trimmed here exactly as in feed_target, including across sequence wrap. */
static int prefix_ready (product_flow_entry_t *entry, uint32_t sequence,
                         const uint8_t **payload, uint32_t *length)
{
  product_flow_recog_t *recog = product_flow_recog_acquire (entry);
  unsigned saved = entry->http.prefix_length;
  uint8_t valid = saved != 0;
  int order = in_order (&recog->http_prefix_next, &valid, sequence, payload, length);
  if (!order) return 0;
  if (order < 0)
    {
      entry->http.prefix_length = 0;
      entry->http_mode = PRODUCT_HTTP_NOT_HTTP;
      return 0;
    }
  uint8_t joined[PRODUCT_HTTP_METHOD_BYTES + 1];
  const uint8_t *p = *payload;
  unsigned take = *length < sizeof joined - saved ? *length : sizeof joined - saved;
  if (saved)
    {
      memcpy (joined, recog->http_prefix, saved);
      memcpy (joined + saved, p, take);
      p = joined;
    }
  int result = product_http_target_prefix (p, saved + take);
  if (result == PRODUCT_PREFIX_MATCH) return 1;
  if (result != PRODUCT_PREFIX_MORE) entry->http_mode = PRODUCT_HTTP_NOT_HTTP;
  if (result == PRODUCT_PREFIX_INVALID) entry->http.prefix_length = 0;
  else
    {
      memcpy (recog->http_prefix + saved, *payload, take);
      entry->http.prefix_length = saved + take;
      recog->http_prefix_next += take;
    }
  return 0;
}

void product_flow_http_observe (product_flow_entry_t *entry, const product_packet_facts_t *facts,
  const uint8_t *payload, uint32_t length)
{
  if (entry->key.protocol != 6 || facts->protocol != 6) return;
  unsigned side = entry->last_flow_direction == PRODUCT_FLOW_DIRECTION_REPLY;
  uint32_t sequence = facts->tcp_sequence + !!(facts->tcp_flags & 2);
  if (!product_flow_direct_target (entry))
    {
      /* Only the connection's first client bytes decide. TLS starts with 0x16, so neither an upper-case
       * HTTP method nor a SOCKS version byte can be a ClientHello. */
      unsigned saved = entry->http.prefix_length;
      if (!length || side || (entry->http_mode == PRODUCT_HTTP_NOT_HTTP && !saved)) return;
      const product_flow_recog_t *recog_ro = product_flow_recog_ro (entry);
      if (!saved)
        {
          if (recog_ro && recog_ro->sni.stop != PRODUCT_SNI_RUNNING
              && recog_ro->sni.stop != PRODUCT_SNI_UNSUPPORTED)
            {
              entry->http_mode = PRODUCT_HTTP_NOT_HTTP;
              return;
            }
          int have_base = 0;
          uint32_t base_seq = 0;
          if (entry->cold && entry->cold->tcp_bytes.started[0])
            {
              have_base = 1;
              base_seq = entry->cold->tcp_bytes.base_sequence[0];
            }
          else if ((entry->syn_started & 1U) != 0U && recog_ro)
            {
              have_base = 1;
              base_seq = recog_ro->syn_sequence[0];
            }
          if (have_base && sequence != base_seq)
            return;
        }
      unsigned first = saved ? recog_ro->http_prefix[0] : payload[0];
      unsigned mode = first >= 'A' && first <= 'Z' ? PRODUCT_HTTP_ACTIVE
                    : first == 4 || first == 5 ? PRODUCT_HTTP_SOCKS : PRODUCT_HTTP_NOT_HTTP;
      if (mode == PRODUCT_HTTP_NOT_HTTP) { entry->http_mode = PRODUCT_HTTP_NOT_HTTP; return; }
      /* A previous reply may already have stopped SNI and released its slot. */
      product_flow_sni_stop (entry, PRODUCT_SNI_UNSUPPORTED);
      if (mode == PRODUCT_HTTP_ACTIVE && product_flow_http_lazy_cold (entry))
        {
          if (!prefix_ready (entry, sequence, &payload, &length)) return;
          sequence = product_flow_recog_acquire (entry)->http_prefix_next;
        }
      entry->http_mode = (uint8_t) mode;
      entry->http_state = &product_flow_cold_acquire (entry)->http;
      if (mode == PRODUCT_HTTP_ACTIVE) product_http_target_init (&entry->http_state->parser);
      else product_socks_target_init (&entry->http_state->socks, first);
      entry->http_state->side = (uint8_t) side;
      if (saved)
        {
          feed_target (entry, side, sequence - saved, product_flow_recog_ro (entry)->http_prefix, saved);
          entry->http.prefix_length = 0;
        }
      ++entry->names_revision;
    }
  product_http_flow_t *h = entry->http_state;
  h->pending_count = 0; h->overflow = 0; h->completed_in_packet = 0; entry->http.more = 0;
  if (!length) return;
  unsigned previous = product_flow_request_stop (entry);
  feed_target (entry, side, sequence, payload, length);
  /* On a bounded GSO capture (length < wire payload), after inspecting the
   * captured prefix (and any resume batches), invalidate further stream
   * tracking for the unseen tail so keep-alive connections never reuse a
   * stale http->current across an uninspected segment tail. */
  uint32_t expected_len = facts->transport_length >= facts->l4_header_length
    ? (uint32_t) facts->transport_length - facts->l4_header_length : 0U;
  if (facts->is_gso && length < expected_len && !entry->http.more)
    {
      if (entry->http_mode == PRODUCT_HTTP_ACTIVE && side == h->side
          && h->parser.stop != PRODUCT_HTTP_STOP_TUNNEL)
        {
          product_http_target_lost (&h->parser);
          h->unavailable = 1;
        }
      else if (entry->http_mode == PRODUCT_HTTP_SOCKS
               && h->socks.stop != PRODUCT_SOCKS_STOP_TUNNEL)
        {
          product_socks_target_lost (&h->socks);
          h->unavailable = 1;
        }
    }
  unsigned stop = product_flow_request_stop (entry);
  if (stop != previous)
    {
      /* Only a tunnel keeps its target available after parsing stops. */
      unsigned tunnel = entry->http_mode == PRODUCT_HTTP_SOCKS
        ? PRODUCT_SOCKS_STOP_TUNNEL : PRODUCT_HTTP_STOP_TUNNEL;
      if (stop != tunnel) h->unavailable = 1;
      ++entry->names_revision;
    }
}

product_flow_entry_status_t product_flow_http_resume (product_flow_runtime_t *pool, uint32_t slot,
  uint64_t generation, uint64_t incarnation, const product_packet_facts_t *facts,
  const uint8_t *payload, uint32_t length, int give_up)
{
  if (!pool || !facts || (length && !payload)) return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry;
  product_flow_entry_status_t status = product_flow_runtime_active_entry (
    pool, slot, generation, incarnation, &entry);
  if (status) return status;
  if (entry->http_mode != PRODUCT_HTTP_ACTIVE || !entry->http.more)
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  if (give_up)
    {
      product_http_target_lost (&entry->http_state->parser);
      entry->http_state->parser.stop = PRODUCT_HTTP_STOP_HEAD_LIMIT;
      entry->http_state->unavailable = 1; entry->http.more = 0; entry->http_state->pending_count = 0;
      ++entry->names_revision;
      return PRODUCT_FLOW_ENTRY_STATUS_OK;
    }
  /* The same packet: in-order trimming skips what the previous batch consumed. */
  product_flow_http_observe (entry, facts, payload, length);
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

product_flow_entry_status_t product_flow_http_deny (product_flow_runtime_t *pool, uint32_t slot,
  uint64_t generation, uint64_t incarnation, const product_http_request_t *target,
  const product_observation_attribution_t *rule)
{
  if (!pool || !target) return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry;
  product_flow_entry_status_t status = product_flow_runtime_active_entry (
    pool, slot, generation, incarnation, &entry);
  if (status) return status;
  if (!product_flow_direct_target (entry))
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  /* The latest refused target is what the rest of the connection is evaluated against. */
  static const product_observation_attribution_t no_rule;
  if (!rule) rule = &no_rule;
  if (entry->http.has_denied &&
      (target == &entry->http_state->denied || !memcmp (target, &entry->http_state->denied, sizeof (*target))) &&
      !memcmp (rule, &entry->http_state->denied_rule, sizeof (*rule)))
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  entry->http_state->denied = *target; entry->http.has_denied = 1;
  entry->http_state->denied_rule = *rule;
  ++entry->names_revision;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

void product_flow_http_snapshot_capture (const product_flow_entry_t *entry,
  product_flow_http_snapshot_t *out)
{
  if (!out) return;
  out->valid = 0;
  if (!entry || entry->key.protocol != 6) return;
  out->had_direct_target = 0;
  out->had_non_http_cold = 0;
  out->syn_started = entry->syn_started;
  out->had_recog = entry->recog != NULL ? 1U : 0U;
  out->http_mode = entry->http_mode;
  out->more = entry->http.more;
  out->has_denied = entry->http.has_denied;
  out->prefix_length = entry->http.prefix_length;
  const product_flow_recog_t *recog = product_flow_recog_ro (entry);
  memcpy (out->http_prefix, recog->http_prefix, sizeof (out->http_prefix));
  out->http_prefix_next = recog->http_prefix_next;
  out->names_revision = entry->names_revision;
  out->sni = recog->sni;
  out->head_length = 0;
  if (product_flow_direct_target (entry) && entry->cold && entry->http_state == &entry->cold->http)
    {
      out->had_direct_target = 1;
      out->http = entry->cold->http;
      if (out->http.pending_count)
        {
          unsigned n = out->http.pending_count <= PRODUCT_HTTP_PENDING
            ? out->http.pending_count : PRODUCT_HTTP_PENDING;
          memcpy (out->pending, entry->cold->pending, n * sizeof (out->pending[0]));
        }
      uint16_t hlen = entry->http_mode == PRODUCT_HTTP_ACTIVE
        ? entry->cold->http.parser.head_length : 0;
      if (hlen > PRODUCT_HTTP_HEAD_BYTES) hlen = PRODUCT_HTTP_HEAD_BYTES;
      out->head_length = hlen;
      if (hlen)
        memcpy (out->head, entry->cold->head, hlen);
    }
  else if (entry->cold != NULL)
    {
      out->had_non_http_cold = 1;
    }
  out->valid = 1;
}

product_flow_entry_status_t product_flow_http_snapshot_restore (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_flow_http_snapshot_t *snap)
{
  if (!pool || !snap || !snap->valid) return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry = NULL;
  product_flow_entry_status_t status = product_flow_runtime_active_entry (
    pool, slot, generation, incarnation, &entry);
  if (status) return status;
  if (entry->key.protocol != 6) return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  if (!snap->had_direct_target)
    {
      if ((product_flow_direct_target (entry) || !snap->had_non_http_cold) && entry->cold)
        product_flow_cold_release (entry);
      entry->http_mode = snap->http_mode;
      entry->http.more = snap->more;
      entry->http.has_denied = snap->has_denied;
      entry->http.identify_done = 0U;
      entry->http.prefix_length = snap->prefix_length;
      entry->syn_started = snap->syn_started;
      entry->names_revision = snap->names_revision;
      if (entry->recog)
        {
          if (snap->had_recog || snap->prefix_length)
            memcpy (entry->recog->http_prefix, snap->http_prefix, sizeof (entry->recog->http_prefix));
          else
            memset (entry->recog->http_prefix, 0, sizeof (entry->recog->http_prefix));
          entry->recog->http_prefix_next = snap->http_prefix_next;
          if (!snap->had_non_http_cold)
            entry->recog->sni = snap->sni;
        }
      product_flow_runtime_features_changed (pool, slot);
      return PRODUCT_FLOW_ENTRY_STATUS_OK;
    }
  if (!entry->cold || !product_flow_direct_target (entry))
    return PRODUCT_FLOW_ENTRY_STATUS_WRONG_STATE;
  product_http_flow_t *cur = &entry->cold->http;
  if (cur->head_used)
    {
      uint16_t clear_h = cur->head_used <= PRODUCT_HTTP_HEAD_BYTES
        ? cur->head_used : PRODUCT_HTTP_HEAD_BYTES;
      memset (entry->cold->head, 0, clear_h);
    }
  if (cur->pending_used)
    {
      unsigned clear_p = cur->pending_used <= PRODUCT_HTTP_PENDING
        ? cur->pending_used : PRODUCT_HTTP_PENDING;
      memset (entry->cold->pending, 0, clear_p * sizeof (entry->cold->pending[0]));
    }
  entry->http_mode = snap->http_mode;
  entry->http.more = snap->more;
  entry->http.has_denied = snap->has_denied;
  entry->http.identify_done = 0U;
  entry->http.prefix_length = snap->prefix_length;
  entry->names_revision = snap->names_revision;
  product_flow_recog_acquire (entry)->sni = snap->sni;
  entry->cold->http = snap->http;
  entry->http_state = &entry->cold->http;
  if (snap->http.pending_count)
    {
      unsigned n = snap->http.pending_count <= PRODUCT_HTTP_PENDING
        ? snap->http.pending_count : PRODUCT_HTTP_PENDING;
      memcpy (entry->cold->pending, snap->pending, n * sizeof (snap->pending[0]));
    }
  if (snap->head_length)
    memcpy (entry->cold->head, snap->head, snap->head_length);
  product_flow_runtime_features_changed (pool, slot);
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

void product_flow_names (const product_flow_entry_t *entry, product_flow_names_t *out)
{
  memset (out, 0, sizeof (*out));
  out->available = 1;
  const product_sni_state_t *sni = product_flow_sni (entry);
  out->sni_result = sni->result; out->sni_stop = sni->stop;
  if (sni->result == PRODUCT_SNI_NAME) {
    out->sni.kind = PRODUCT_HTTP_TARGET_NAME;
    out->sni.name_length = sni->name_length;
    memcpy (out->sni.name, sni->name, sni->name_length);
    out->sni.source = entry->key.protocol == 6 ? PRODUCT_TARGET_TLS_SNI
      : sni->dtls ? PRODUCT_TARGET_DTLS_SNI : PRODUCT_TARGET_QUIC_SNI;
  }
  if (!product_flow_direct_target (entry)) return;
  const product_http_flow_t *h = entry->http_state;
  out->request_mode = entry->http_mode;
  out->request_stop = product_flow_request_stop (entry);
  out->request_available = h->has_current && h->current.kind && !h->unavailable;
  out->request_reason = h->has_current ? h->current.reason : 0;
  if (h->has_recent_valid) out->request = h->recent_valid;
  if (entry->http.has_denied) { out->denied = h->denied; out->denied_rule = h->denied_rule; }
  product_target_value_t *values[] = { &out->request, &out->denied };
  for (unsigned i = 0; i < 2; i++) if (values[i]->kind) {
    values[i]->source = entry->http_mode == PRODUCT_HTTP_SOCKS
      ? (h->socks.version == 4 ? PRODUCT_TARGET_SOCKS4 : PRODUCT_TARGET_SOCKS5)
      : values[i]->connect ? PRODUCT_TARGET_HTTP_CONNECT
      : values[i]->via_host_field ? PRODUCT_TARGET_HTTP_HOST : PRODUCT_TARGET_HTTP_ABSOLUTE;
  }
}
