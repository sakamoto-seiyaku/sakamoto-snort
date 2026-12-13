/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include <string.h>

/* Cleartext HTTP/1.x request targets of one TCP flow. Runs on the owner thread
 * immediately after SNI recognition saw the same packet. A flow whose first
 * payload byte is an upper-case letter is an HTTP candidate: TLS cannot start
 * that way, so SNI is stopped and its reserved storage is handed over. Any
 * other first byte leaves the flow alone for good. */
_Static_assert (sizeof (product_http_flow_t) <= sizeof (product_tcp_byte_cache_t),
  "HTTP state shares the TCP-owned reserved storage without growing the Flow");

static void remember (product_flow_entry_t *entry, const product_http_request_t *request)
{
  product_http_flow_t *h = &entry->http;
  h->current = *request; h->has_current = 1;
  if (request->kind) { h->recent_valid = *request; h->has_recent_valid = 1; }
  h->pending[h->pending_count++] = *request;   /* callers stop feeding before the batch is full */
  if (h->completed_in_packet < UINT16_MAX) ++h->completed_in_packet;
  ++entry->names_revision;
}

static unsigned request_stop (const product_flow_entry_t *entry)
{
  return entry->http_mode == PRODUCT_HTTP_SOCKS
    ? entry->http.socks.stop : entry->http.parser.stop;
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
      uint32_t overlap = (uint32_t) -delta;
      if (overlap >= *length) return 0;
      *payload += overlap; *length -= overlap;
    }
  return 1;
}

static void feed_target (product_flow_entry_t *entry, unsigned side, uint32_t sequence,
                         const uint8_t *payload, uint32_t length)
{
  product_http_flow_t *h = &entry->http;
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
      if (h->pending_count == PRODUCT_HTTP_PENDING) { h->more = 1; h->overflow = 1; break; }
      size_t consumed = 0;
      product_http_request_t request;
      int result = product_http_target_feed (&h->parser, h->head, payload, length, &consumed, &request);
      if (result == PRODUCT_HTTP_FEED_REQUEST) remember (entry, &request);
      if (result == PRODUCT_HTTP_FEED_STOPPED) consumed = length;   /* nothing after a stop is parsed */
      h->next_sequence += (uint32_t) consumed;
      payload += consumed; length -= (uint32_t) consumed;
      if (result == PRODUCT_HTTP_FEED_STOPPED || !consumed) break;
    }
}

void product_flow_http_observe (product_flow_entry_t *entry, const product_packet_facts_t *facts,
  const uint8_t *payload, uint32_t length)
{
  if (entry->key.protocol != 6 || facts->protocol != 6 || entry->http_mode == PRODUCT_HTTP_NOT_HTTP) return;
  unsigned side = entry->last_flow_direction == PRODUCT_FLOW_DIRECTION_REPLY;
  if (entry->http_mode == PRODUCT_HTTP_UNDECIDED)
    {
      /* Only the connection's first client bytes decide. TLS starts with 0x16, so neither an upper-case
       * HTTP method nor a SOCKS version byte can be a ClientHello. */
      if (!length || side) return;
      unsigned first = payload[0];
      unsigned mode = first >= 'A' && first <= 'Z' ? PRODUCT_HTTP_ACTIVE
                    : first == 4 || first == 5 ? PRODUCT_HTTP_SOCKS : PRODUCT_HTTP_NOT_HTTP;
      if (mode == PRODUCT_HTTP_NOT_HTTP) { entry->http_mode = PRODUCT_HTTP_NOT_HTTP; return; }
      /* First SNI stop leaves zero storage, even if an earlier reply stopped it. */
      product_flow_sni_stop (entry, PRODUCT_SNI_UNSUPPORTED);
      if (mode == PRODUCT_HTTP_ACTIVE) product_http_target_init (&entry->http.parser);
      else product_socks_target_init (&entry->http.socks, first);
      entry->http.side = (uint8_t) side;
      entry->http_mode = (uint8_t) mode;
      ++entry->names_revision;
    }
  product_http_flow_t *h = &entry->http;
  h->pending_count = 0; h->overflow = 0; h->completed_in_packet = 0; h->more = 0;
  if (!length) return;
  unsigned previous = request_stop (entry);
  feed_target (entry, side, facts->tcp_sequence + !!(facts->tcp_flags & 2), payload, length);
  unsigned stop = request_stop (entry);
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
      product_http_target_lost (&entry->http.parser);
      entry->http.parser.stop = PRODUCT_HTTP_STOP_HEAD_LIMIT;
      entry->http.unavailable = 1; entry->http.more = 0; entry->http.pending_count = 0;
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
      (target == &entry->http.denied || !memcmp (target, &entry->http.denied, sizeof (*target))) &&
      !memcmp (rule, &entry->http.denied_rule, sizeof (*rule)))
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  entry->http.denied = *target; entry->http.has_denied = 1;
  entry->http.denied_rule = *rule;
  ++entry->names_revision;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}

void product_flow_names (const product_flow_entry_t *entry, product_flow_names_t *out)
{
  memset (out, 0, sizeof (*out));
  out->available = 1;
  out->sni_result = entry->sni.result; out->sni_stop = entry->sni.stop;
  if (entry->sni.result == PRODUCT_SNI_NAME) {
    out->sni.kind = PRODUCT_HTTP_TARGET_NAME;
    out->sni.name_length = entry->sni.name_length;
    memcpy (out->sni.name, entry->sni.name, entry->sni.name_length);
    out->sni.source = entry->key.protocol == 6 ? PRODUCT_TARGET_TLS_SNI
      : entry->sni.dtls ? PRODUCT_TARGET_DTLS_SNI : PRODUCT_TARGET_QUIC_SNI;
  }
  if (!product_flow_direct_target (entry)) return;
  const product_http_flow_t *h = &entry->http;
  out->request_mode = entry->http_mode;
  out->request_stop = request_stop (entry);
  out->request_available = h->has_current && h->current.kind && !h->unavailable;
  out->request_reason = h->has_current ? h->current.reason : 0;
  if (h->has_recent_valid) out->request = h->recent_valid;
  if (h->has_denied) { out->denied = h->denied; out->denied_rule = h->denied_rule; }
  product_target_value_t *values[] = { &out->request, &out->denied };
  for (unsigned i = 0; i < 2; i++) if (values[i]->kind) {
    values[i]->source = entry->http_mode == PRODUCT_HTTP_SOCKS
      ? (h->socks.version == 4 ? PRODUCT_TARGET_SOCKS4 : PRODUCT_TARGET_SOCKS5)
      : values[i]->connect ? PRODUCT_TARGET_HTTP_CONNECT
      : values[i]->via_host_field ? PRODUCT_TARGET_HTTP_HOST : PRODUCT_TARGET_HTTP_ABSOLUTE;
  }
}
