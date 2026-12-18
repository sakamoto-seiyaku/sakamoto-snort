/* SPDX-License-Identifier: AGPL-3.0-only */
#include "../../core/dns/product_dns_response.h"
#include <string.h>

static inline unsigned vacant_request (const product_dns_owner_t *owner)
{
  if (!owner->active_count) return 0;
  for (unsigned word = 0; word < PRODUCT_DNS_REQUESTS / 64U; ++word)
    {
      uint64_t free_bits = ~owner->active_bitmap[word];
      if (free_bits) return word * 64U + (unsigned) __builtin_ctzll (free_bits);
    }
  return PRODUCT_DNS_REQUESTS;
}

static inline void activate_request (product_dns_owner_t *owner, unsigned i)
{
  product_dns_request_t *request = &owner->requests[i];
  request->active = 1;
  owner->active_bitmap[i / 64U] |= UINT64_C (1) << (i % 64U);
  ++owner->active_count;
  if (i + 1U > owner->touched_slots) owner->touched_slots = i + 1U;
  if (owner->high_water < owner->active_count) owner->high_water = owner->active_count;
  if (!owner->min_deadline_valid || request->deadline < owner->min_request_deadline)
    {
      owner->min_request_deadline = request->deadline;
      owner->min_deadline_valid = 1;
    }
}

static inline void clear_request (product_dns_owner_t *owner, unsigned i)
{
  owner->active_bitmap[i / 64U] &= ~(UINT64_C (1) << (i % 64U));
  --owner->active_count;
  memset (&owner->requests[i], 0, sizeof (owner->requests[i]));
}

/* Only a due or displaced minimum needs a walk. Fold the next minimum into
 * the same pass, even when many requests expire together. */
static void refresh_requests (product_dns_owner_t *owner, uint64_t now)
{
  uint64_t next = UINT64_MAX;
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      uint64_t deadline = owner->requests[i].deadline;
      if (deadline <= now)
        { clear_request (owner, i); ++owner->expired; }
      else if (deadline < next) next = deadline;
    }
  owner->min_request_deadline = owner->active_count ? next : 0;
  owner->min_deadline_valid = owner->active_count != 0;
}

static inline void release_for_reuse (product_dns_owner_t *owner, unsigned i, uint64_t now)
{
  int earliest = owner->requests[i].deadline == owner->min_request_deadline;
  clear_request (owner, i);
  if (earliest) refresh_requests (owner, now);
}

void product_dns_owner_start (product_dns_owner_t *owner, uint64_t generation)
{
  if (!owner) return;
  memset (owner, 0, sizeof (*owner));
  owner->generation = generation;
  owner->accepting = generation != 0;
}

void product_dns_owner_start_zeroed (product_dns_owner_t *owner, uint64_t generation)
{
  if (!owner) return;
  unsigned clear_n = owner->touched_slots > PRODUCT_DNS_REQUESTS
    ? PRODUCT_DNS_REQUESTS : owner->touched_slots;
  if (clear_n)
    memset (owner->requests, 0, (size_t) clear_n * sizeof (owner->requests[0]));
  owner->generation = generation;
  owner->overflow_until = 0;
  owner->next_request_seq = 0;
  owner->expired = 0;
  owner->capacity = 0;
  owner->retransmits = 0;
  owner->ambiguous = 0;
  owner->matched = 0;
  owner->unmatched = 0;
  owner->high_water = 0;
  owner->accepting = generation != 0;
  owner->min_deadline_valid = 0;
  owner->min_request_deadline = 0;
  owner->active_count = 0;
  owner->touched_slots = 0;
  memset (owner->active_bitmap, 0, sizeof (owner->active_bitmap));
}

void product_dns_owner_stop (product_dns_owner_t *owner)
{
  if (!owner) return;
  unsigned clear_n = owner->touched_slots > PRODUCT_DNS_REQUESTS
    ? PRODUCT_DNS_REQUESTS : owner->touched_slots;
  if (clear_n)
    memset (owner->requests, 0, (size_t) clear_n * sizeof (owner->requests[0]));
  memset (owner->active_bitmap, 0, sizeof (owner->active_bitmap));
  owner->active_count = 0;
  owner->touched_slots = 0;
  owner->min_request_deadline = 0;
  owner->min_deadline_valid = 0;
  owner->accepting = 0;
  owner->overflow_until = 0;
}

uint64_t product_dns_owner_deadline (const product_dns_owner_t *owner)
{
  if (!owner || !owner->accepting) return UINT64_MAX;
  uint64_t overflow = owner->overflow_until ? owner->overflow_until : UINT64_MAX;
  uint64_t request = owner->min_deadline_valid ? owner->min_request_deadline : UINT64_MAX;
  return overflow < request ? overflow : request;
}

unsigned product_dns_owner_active (product_dns_owner_t *owner, uint64_t now)
{
  if (!owner) return 0;
  if (owner->overflow_until && owner->overflow_until <= now) owner->overflow_until = 0;
  if (owner->active_count && owner->min_request_deadline <= now)
    refresh_requests (owner, now);
  return owner->active_count;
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
  (void) product_dns_owner_active (owner, now);
  unsigned slot = PRODUCT_DNS_REQUESTS, i;
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  while (product_dns_request_next (&it, &i))
    {
      product_dns_request_t *r = &owner->requests[i];
      if (product_dns_same_question (&r->query, query) && same_context (&r->query.packet, &query->packet, 0))
        { if (!r->ambiguous) ++owner->ambiguous; r->ambiguous = 1; slot = i; }
    }
  if (slot == PRODUCT_DNS_REQUESTS) slot = vacant_request (owner);
  if (slot == PRODUCT_DNS_REQUESTS)
    { ++owner->capacity; owner->overflow_until = now + PRODUCT_DNS_REQUEST_US; return; }
  product_dns_request_t replacement = {.query = *query,
    .identity = {.generation = owner->generation, .profile = 1},
    .deadline = now + PRODUCT_DNS_REQUEST_US, .ambiguous = 1, .generated_return = 1};
  replacement.query.caller = PRODUCT_DNS_CALLER_UNKNOWN;
  replacement.query.packet.uid = UINT32_MAX; replacement.query.packet.uid_known = 0;
  replacement.query.packet.domain_available = 0; replacement.query.packet.domain_lists = 0;
  if (owner->requests[slot].active) release_for_reuse (owner, slot, now);
  owner->requests[slot] = replacement;
  activate_request (owner, slot);
}

static int generated_return_match (const product_dns_owner_t *owner,
  const product_dns_query_t *query, int reverse)
{
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      const product_dns_request_t *r = &owner->requests[i];
      if (r->generated_return && product_dns_same_question (&r->query, query) &&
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
  (void) product_dns_owner_active (owner, identity->now_us);
  if (generated_return_match (owner, query, 0)) return PRODUCT_DNS_AMBIGUOUS;
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      product_dns_request_t *request = &owner->requests[i];
      if (!same_identity (&request->identity, identity) ||
          !product_dns_same_question (&request->query, query) ||
          !same_context (&request->query.packet, &query->packet, 0) ||
          !same_platform_context (&request->query.packet, &query->packet)) continue;
      /* TCP retransmission is resolved by the byte observer. A subsequent
       * framed request may legitimately reuse an ID after its answer, while
       * two simultaneous identical Questions remain ambiguous. UDP keeps its
       * finite datagram tombstone/retransmission contract. */
      if (query->packet.protocol == 6 && request->replied)
        { release_for_reuse (owner, i, identity->now_us); continue; }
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
  unsigned empty = vacant_request (owner);
  if (empty == PRODUCT_DNS_REQUESTS)
    {
      ++owner->capacity;
      owner->overflow_until = identity->now_us + PRODUCT_DNS_REQUEST_US;
      return PRODUCT_DNS_REQUEST_CAPACITY;
    }
  owner->requests[empty] = (product_dns_request_t) {.query = *query, .identity = *identity,
    .policy = *policy, .token = token, .transport_token = token, .deadline = identity->now_us + PRODUCT_DNS_REQUEST_US,
    .request_seq = ++owner->next_request_seq, .requests = 1};
  activate_request (owner, empty);
  return PRODUCT_DNS_CORRELATED;
}

void product_dns_request_transport (product_dns_owner_t *owner, uint64_t generation,
  uint64_t token, uint64_t incarnation, uint64_t session, uint64_t epoch,
  uint32_t context, int known)
{
  if (!owner || !owner->active_count || !owner->accepting || owner->generation != generation || !session) return;
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      product_dns_request_t *r = &owner->requests[i];
      if ((r->token != token && r->transport_token != token) || r->identity.incarnation != incarnation ||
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
  if (!owner || !owner->active_count || !owner->accepting || owner->generation != generation || !session || !epoch) return;
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      product_dns_request_t *r = &owner->requests[i];
      if (r->identity.profile != 2 ||
          r->identity.transport_session != session || r->identity.underlay_epoch) continue;
      r->identity.underlay_epoch = epoch;
      r->bound_context = context;
      r->bound_context_known = !!known;
    }
}

void product_dns_inspect_response_ex (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, const product_dns_identity_t *identity,
  product_dns_owner_t *owner, product_dns_response_t *out, int commit_reply)
{
  product_dns_inspect_response_message (wire, length, context, out);
  if (!out || !context || !identity) return;
  out->reply_commit = PRODUCT_DNS_REPLY_COMMIT_NONE;
  out->matched_request_seq = 0;
  out->matched_request_slot = UINT32_MAX;
  if (!owner || !owner->accepting || identity->generation != owner->generation ||
      context->packet.direction != 1 || !identity->incarnation || !out->question.name_length) return;
  (void) product_dns_owner_active (owner, identity->now_us);
  if (generated_return_match (owner, &out->question, 1))
    { out->correlation = PRODUCT_DNS_AMBIGUOUS; return; }
  if (owner->overflow_until)
    { out->correlation = PRODUCT_DNS_REQUEST_CAPACITY; return; }
  product_dns_request_iter_t it = product_dns_active_requests (owner);
  unsigned i;
  while (product_dns_request_next (&it, &i))
    {
      product_dns_request_t *r = &owner->requests[i];
      if (!same_identity (&r->identity, identity) ||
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
      out->matched_request_slot = i;
      out->matched_request_seq = r->request_seq;
      if (commit_reply)
        {
          r->replied = 1;
          ++owner->matched;
          out->reply_commit = PRODUCT_DNS_REPLY_COMMIT_NONE;
          out->matched_request_seq = 0;
          out->matched_request_slot = UINT32_MAX;
        }
      else
        {
          out->reply_commit = PRODUCT_DNS_REPLY_COMMIT_MATCHED;
        }
      break;
    }
  if (out->correlation != PRODUCT_DNS_CORRELATED)
    {
      if (commit_reply)
        ++owner->unmatched;
      else
        out->reply_commit = PRODUCT_DNS_REPLY_COMMIT_UNMATCHED;
    }
  product_dns_response_names (context, out);
}

void product_dns_inspect_response (const uint8_t *wire, size_t length,
  const product_dns_context_t *context, const product_dns_identity_t *identity,
  product_dns_owner_t *owner, product_dns_response_t *out)
{
  product_dns_inspect_response_ex (wire, length, context, identity, owner, out, 1);
}

void product_dns_commit_response_reply (product_dns_owner_t *owner,
  uint64_t generation, product_dns_response_t *response)
{
  if (!owner || !owner->accepting || owner->generation != generation || !response) return;
  uint8_t action = response->reply_commit;
  response->reply_commit = PRODUCT_DNS_REPLY_COMMIT_NONE;
  if (action == PRODUCT_DNS_REPLY_COMMIT_UNMATCHED)
    {
      ++owner->unmatched;
      return;
    }
  if (action != PRODUCT_DNS_REPLY_COMMIT_MATCHED)
    return;
  unsigned cap = (unsigned) (sizeof (owner->requests) / sizeof (owner->requests[0]));
  unsigned slot = response->matched_request_slot;
  if (slot < cap && response->matched_request_seq != 0)
    {
      product_dns_request_t *r = &owner->requests[slot];
      if (r->active && r->request_seq == response->matched_request_seq
          && r->token == response->query_token
          && product_dns_same_question (&r->query, &response->question))
        {
          r->replied = 1;
          ++owner->matched;
          return;
        }
    }
}
