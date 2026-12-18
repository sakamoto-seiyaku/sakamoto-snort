/* SPDX-License-Identifier: AGPL-3.0-only */
#include "../../core/dns/product_dns_response.h"
#include <string.h>

void product_dns_owner_start (product_dns_owner_t *owner, uint64_t generation)
{
  if (!owner) return;
  memset (owner, 0, sizeof (*owner));
  owner->generation = generation;
  owner->accepting = generation != 0;
}

void product_dns_owner_stop (product_dns_owner_t *owner)
{
  if (!owner) return;
  memset (owner->requests, 0, sizeof (owner->requests));
  owner->accepting = 0;
  owner->overflow_until = 0;
}

uint64_t product_dns_owner_deadline (const product_dns_owner_t *owner)
{
  uint64_t next = UINT64_MAX;
  if (!owner || !owner->accepting) return next;
  if (owner->overflow_until) next = owner->overflow_until;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    if (owner->requests[i].active && owner->requests[i].deadline < next)
      next = owner->requests[i].deadline;
  return next;
}

unsigned product_dns_owner_active (product_dns_owner_t *owner, uint64_t now)
{
  if (!owner) return 0;
  unsigned active = 0;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *request = &owner->requests[i];
      if (request->active && request->deadline <= now)
        { memset (request, 0, sizeof (*request)); ++owner->expired; }
      active += request->active;
    }
  if (owner->overflow_until <= now) owner->overflow_until = 0;
  return active;
}

static int same_context (const product_l4_policy_packet_t *a,
                         const product_l4_policy_packet_t *b, int reverse)
{
  return a->family == b->family && a->protocol == b->protocol &&
    a->source_port == (reverse ? b->destination_port : b->source_port) &&
    a->destination_port == (reverse ? b->source_port : b->destination_port) &&
    !memcmp (a->source_address, reverse ? b->destination_address : b->source_address, 16) &&
    !memcmp (a->destination_address, reverse ? b->source_address : b->destination_address, 16);
}

static int same_identity (const product_dns_identity_t *a, const product_dns_identity_t *b)
{
  return a->generation == b->generation && a->incarnation == b->incarnation &&
    a->network_revision == b->network_revision && a->profile == b->profile;
}

static int same_platform_context (const product_l4_policy_packet_t *a,
                                  const product_l4_policy_packet_t *b)
{
  return a->network_context_known == b->network_context_known &&
    (!a->network_context_known || a->network_context_id == b->network_context_id) &&
    a->ifindex_known == b->ifindex_known && (!a->ifindex_known || a->ifindex == b->ifindex);
}

void product_dns_generated_return (product_dns_owner_t *owner,
  const product_dns_query_t *query, uint64_t now)
{
  if (!owner || !owner->accepting || !query || query->packet.protocol != 17 ||
      query->coverage != PRODUCT_DNS_QUERY_COMPLETE) return;
  unsigned active = product_dns_owner_active (owner, now);
  product_dns_request_t *slot = NULL;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *r = &owner->requests[i];
      if (!r->active) { if (!slot) slot = r; continue; }
      if (product_dns_same_question (&r->query, query) && same_context (&r->query.packet, &query->packet, 0))
        { if (!r->ambiguous) ++owner->ambiguous; r->ambiguous = 1; slot = r; }
    }
  if (!slot)
    { ++owner->capacity; owner->overflow_until = now + PRODUCT_DNS_REQUEST_US; return; }
  int empty = !slot->active;
  *slot = (product_dns_request_t) {.query = *query,
    .identity = {.generation = owner->generation, .profile = 1},
    .deadline = now + PRODUCT_DNS_REQUEST_US, .active = 1, .ambiguous = 1, .generated_return = 1};
  slot->query.caller = PRODUCT_DNS_CALLER_UNKNOWN;
  slot->query.packet.uid = UINT32_MAX; slot->query.packet.uid_known = 0;
  slot->query.packet.domain_available = 0; slot->query.packet.domain_lists = 0;
  if (empty && owner->high_water < active + 1) owner->high_water = active + 1;
}

static int generated_return_match (const product_dns_owner_t *owner,
  const product_dns_query_t *query, int reverse)
{
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      const product_dns_request_t *r = &owner->requests[i];
      if (r->active && r->generated_return && product_dns_same_question (&r->query, query) &&
          same_context (&r->query.packet, &query->packet, reverse)) return 1;
    }
  return 0;
}

product_dns_correlation_t product_dns_remember (product_dns_owner_t *owner,
  const product_dns_query_t *query, const product_dns_identity_t *identity,
  uint64_t token, const product_dns_policy_identity_t *policy)
{
  if (!owner || !query || !identity || !policy || !token || !owner->accepting ||
      owner->generation != identity->generation ||
      (!identity->incarnation && !(query->packet.protocol == 6 && query->message_sequence)) ||
      query->coverage != PRODUCT_DNS_QUERY_COMPLETE || query->packet.direction != 3)
    return PRODUCT_DNS_UNMATCHED;
  unsigned active = product_dns_owner_active (owner, identity->now_us);
  if (generated_return_match (owner, query, 0)) return PRODUCT_DNS_AMBIGUOUS;
  product_dns_request_t *empty = NULL;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *request = &owner->requests[i];
      if (!request->active) { if (!empty) empty = request; continue; }
      if (!same_identity (&request->identity, identity) ||
          !product_dns_same_question (&request->query, query) ||
          !same_context (&request->query.packet, &query->packet, 0) ||
          !same_platform_context (&request->query.packet, &query->packet)) continue;
      /* TCP retransmission is resolved by the byte observer. A subsequent
       * framed request may legitimately reuse an ID after its answer, while
       * two simultaneous identical Questions remain ambiguous. UDP keeps its
       * finite datagram tombstone/retransmission contract. */
      if (query->packet.protocol == 6 && request->replied)
        { memset (request, 0, sizeof (*request)); --active; if (!empty) empty = request; continue; }
      request->transport_token = token;
      ++owner->retransmits;
      if (request->retransmits < UINT16_MAX) ++request->retransmits;
      if (request->replied ||
          (query->packet.protocol == 6 && request->query.message_sequence != query->message_sequence) ||
          request->query.wire_hash != query->wire_hash ||
          request->policy.generation != policy->generation ||
          request->policy.revision != policy->revision || request->policy.hash != policy->hash ||
          request->policy.winner != policy->winner ||
          request->query.caller != query->caller ||
          request->query.packet.uid_known != query->packet.uid_known ||
          request->query.packet.uid != query->packet.uid)
        {
          if (!request->ambiguous) ++owner->ambiguous;
          request->ambiguous = 1;
          if (request->requests < UINT16_MAX) ++request->requests;
        }
      return request->ambiguous ? PRODUCT_DNS_AMBIGUOUS : PRODUCT_DNS_CORRELATED;
    }
  if (!empty)
    {
      ++owner->capacity;
      owner->overflow_until = identity->now_us + PRODUCT_DNS_REQUEST_US;
      return PRODUCT_DNS_REQUEST_CAPACITY;
    }
  *empty = (product_dns_request_t) {.query = *query, .identity = *identity,
    .policy = *policy, .token = token, .transport_token = token, .deadline = identity->now_us + PRODUCT_DNS_REQUEST_US,
    .requests = 1, .active = 1};
  if (owner->high_water < active + 1) owner->high_water = active + 1;
  return PRODUCT_DNS_CORRELATED;
}

void product_dns_request_transport (product_dns_owner_t *owner, uint64_t generation,
  uint64_t token, uint64_t incarnation, uint64_t session, uint64_t epoch,
  uint32_t context, int known)
{
  if (!owner || !owner->accepting || owner->generation != generation || !session) return;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *r = &owner->requests[i];
      if (!r->active || (r->token != token && r->transport_token != token) || r->identity.incarnation != incarnation ||
          r->identity.profile != 2) continue;
      if (r->identity.transport_session && r->identity.transport_session != session)
        { r->ambiguous = 1; ++owner->ambiguous; continue; }
      r->identity.transport_session = session;
      r->identity.underlay_epoch = epoch;
      r->bound_context = context;
      r->bound_context_known = !!known;
    }
}

void product_dns_transport_bound (product_dns_owner_t *owner, uint64_t generation,
  uint64_t session, uint64_t epoch, uint32_t context, int known)
{
  if (!owner || !owner->accepting || owner->generation != generation || !session || !epoch) return;
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *r = &owner->requests[i];
      if (!r->active || r->identity.profile != 2 ||
          r->identity.transport_session != session || r->identity.underlay_epoch) continue;
      r->identity.underlay_epoch = epoch;
      r->bound_context = context;
      r->bound_context_known = !!known;
    }
}

void product_dns_inspect_response (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, const product_dns_identity_t *identity,
  product_dns_owner_t *owner, product_dns_response_t *out)
{
  product_dns_inspect_response_message (wire, length, context, out);
  if (!out || !context || !identity) return;
  if (!owner || !owner->accepting || identity->generation != owner->generation ||
      context->packet.direction != 1 || !identity->incarnation || !out->question.name_length) return;
  (void) product_dns_owner_active (owner, identity->now_us);
  if (generated_return_match (owner, &out->question, 1))
    { out->correlation = PRODUCT_DNS_AMBIGUOUS; return; }
  if (owner->overflow_until)
    { out->correlation = PRODUCT_DNS_REQUEST_CAPACITY; return; }
  for (unsigned i = 0; i < PRODUCT_DNS_REQUESTS; ++i)
    {
      product_dns_request_t *r = &owner->requests[i];
      if (!r->active || !same_identity (&r->identity, identity) ||
          !product_dns_same_question (&r->query, &out->question) ||
          !same_context (&r->query.packet, &context->packet, 1)) continue;
      if (identity->profile == 1 && !same_platform_context (&r->query.packet, &context->packet)) continue;
      out->matched_requests = r->requests; out->retransmits = r->retransmits;
      if (r->ambiguous)
        { out->correlation = PRODUCT_DNS_AMBIGUOUS; return; }
      if (identity->profile == 2 && (!r->identity.transport_session || !r->identity.underlay_epoch ||
          r->identity.transport_session != identity->transport_session ||
          r->identity.underlay_epoch != identity->underlay_epoch))
        { out->correlation = PRODUCT_DNS_BINDING_UNAVAILABLE; return; }
      int known = identity->profile == 2 ? r->bound_context_known : r->query.packet.network_context_known;
      uint32_t network = identity->profile == 2 ? r->bound_context : r->query.packet.network_context_id;
      if (known != context->packet.network_context_known ||
          (known && network != context->packet.network_context_id)) continue;
      out->correlation = PRODUCT_DNS_CORRELATED;
      out->query_token = r->token; out->query_policy = r->policy;
      out->query_incarnation = r->identity.incarnation;
      out->query_uid = r->query.packet.uid;
      out->query_uid_known = r->query.packet.uid_known;
      out->question.caller = r->query.caller;
      out->transport_session = r->identity.transport_session;
      out->underlay_epoch = r->identity.underlay_epoch;
      r->replied = 1;
      ++owner->matched;
      break;
    }
  if (out->correlation != PRODUCT_DNS_CORRELATED) ++owner->unmatched;
  product_dns_response_names (context, out);
}
