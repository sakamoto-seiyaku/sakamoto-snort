/* SPDX-License-Identifier: AGPL-3.0-only */

#include "product_packet.h"
#include "product_fragment.h"

#include <limits.h>
#include <string.h>

enum
{
  PRODUCT_IP_PROTOCOL_TCP = 6,
  PRODUCT_IP_PROTOCOL_UDP = 17,
};

product_packet_identity_t
product_packet_identity (const product_platform_packet_facts_t *platform,
                         product_deployment_mode_t deployment,
                         uint64_t netns_domain_id)
{
  product_packet_identity_t identity = {
    .deployment = deployment,
    .netns_domain_id = netns_domain_id,
    .egress_ifindex = product_packet_egress_ifindex (platform),
  };
  switch (platform->direction)
    {
    case PRODUCT_PACKET_DIRECTION_FORWARD:
      identity.path = PRODUCT_PATH_TRANSIT_FORWARD;
      /* This class describes a transit subject, never a resolved client ID
       * or the UID of an application on the downstream device. */
      identity.subject_kind =
        (platform->availability & PRODUCT_PLATFORM_IFINDEX_KNOWN)
          && identity.egress_ifindex ? PRODUCT_SUBJECT_CLIENT_DEVICE
                                     : PRODUCT_SUBJECT_UNRESOLVED;
      break;
    case PRODUCT_PACKET_DIRECTION_INPUT:
    case PRODUCT_PACKET_DIRECTION_OUTPUT:
      identity.path = platform->direction;
      identity.subject_kind = (platform->availability & PRODUCT_PLATFORM_UID_KNOWN)
        ? PRODUCT_SUBJECT_APPLICATION : PRODUCT_SUBJECT_UNRESOLVED;
      break;
    }
  return identity;
}

static uint16_t
read_be16 (const uint8_t *value)
{
  return (uint16_t) (((uint16_t) value[0] << 8) | value[1]);
}

static uint32_t
read_be32 (const uint8_t *value)
{
  return ((uint32_t) read_be16 (value) << 16) | read_be16 (value + 2);
}

_Static_assert (sizeof (product_canonical_owner_key_t) == 40,
                "canonical owner key must remain 40 deterministic bytes");

static inline uint64_t
product_wymix (uint64_t a, uint64_t b)
{
#if defined(__SIZEOF_INT128__)
  __extension__ unsigned __int128 r =
    (__extension__ (unsigned __int128) a) * (__extension__ (unsigned __int128) b);
  return (uint64_t) r ^ (uint64_t) (r >> 64);
#else
  uint64_t a_lo = (uint32_t) a, a_hi = a >> 32;
  uint64_t b_lo = (uint32_t) b, b_hi = b >> 32;
  uint64_t p0 = a_lo * b_lo;
  uint64_t p1 = a_lo * b_hi;
  uint64_t p2 = a_hi * b_lo;
  uint64_t p3 = a_hi * b_hi;
  uint64_t mid = (p0 >> 32) + (uint32_t) p1 + (uint32_t) p2;
  uint64_t lo = (p0 & UINT64_C (0xffffffff)) | (mid << 32);
  uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
  return lo ^ hi;
#endif
}

static inline uint64_t
product_hash_canonical_key (const product_canonical_owner_key_t *key,
                            uint64_t hash_seed)
{
  /* Parallel 2-depth wide-multiply mix over all 40 deterministic key bytes:
   * ~8 cycles critical-path latency vs ~114 cycles for 38-step bytewise FNV-1a,
   * 100% baseline ISA on ARM64 (UMULH) and x86_64 (MULQ). */
  uint64_t w[5];
  memcpy (w, key, sizeof (w));
  uint64_t seed = hash_seed ^ UINT64_C (0xa0761d6478bd642f);
  uint64_t h0 = product_wymix (w[0] ^ seed, w[1] ^ UINT64_C (0xe7037ed1a0b428db));
  uint64_t h1 = product_wymix (w[2] ^ seed, w[3] ^ UINT64_C (0x8ebc6af09c88c6e3));
  return product_wymix (h0 ^ w[4], h1 ^ UINT64_C (0x589965cc75374cc3));
}

static uint32_t
rotate_left (uint32_t x, unsigned shift)
{
  return (x << shift) | (x >> (32 - shift));
}

/* Bob Jenkins' public-domain lookup3, specialized to the 8/32-byte
 * concatenation of sorted network addresses. Linux nft_jhash_eval uses
 * native words for full blocks, little-endian tail bytes and reciprocal
 * scaling (high product, NOT remainder). Use the L4 protocol as nft seed.
 * Neither transport ports nor lane identity enter this placement hash. */
uint16_t
product_root_queue_owner (const product_canonical_owner_key_t *key, uint16_t owners)
{
  int ipv6 = key->ip_family == 6;
  uint32_t c = UINT32_C (0xdeadbeef) + (ipv6 ? 32 : 8) + key->protocol;
  uint32_t a = c, b = c;
  const uint8_t *first = key->address_a + 12, *second = key->address_b + 12;
  if (ipv6)
    {
      uint32_t block[6];
      memcpy (block, key->address_a, 16);
      memcpy (block + 4, key->address_b, 8);
      for (unsigned i = 0; i < 6; i += 3)
        {
          a += block[i];
          b += block[i + 1];
          c += block[i + 2];
          a = (a - c) ^ rotate_left (c, 4);  c += b;
          b = (b - a) ^ rotate_left (a, 6);  a += c;
          c = (c - b) ^ rotate_left (b, 8);  b += a;
          a = (a - c) ^ rotate_left (c, 16); c += b;
          b = (b - a) ^ rotate_left (a, 19); a += c;
          c = (c - b) ^ rotate_left (b, 4);  b += a;
        }
      first = key->address_b + 8;
    }
  a += __builtin_bswap32 (read_be32 (first));
  b += __builtin_bswap32 (read_be32 (second));
  c = (c ^ b) - rotate_left (b, 14);
  a = (a ^ c) - rotate_left (c, 11);
  b = (b ^ a) - rotate_left (a, 25);
  c = (c ^ b) - rotate_left (b, 16);
  a = (a ^ c) - rotate_left (c, 4);
  b = (b ^ a) - rotate_left (a, 14);
  c = (c ^ b) - rotate_left (b, 24);
  return (uint16_t) (((uint64_t) c * owners) >> 32);
}

static void
clear_owner_assignment (product_owner_assignment_t *assignment)
{
  memset (assignment, 0, sizeof (*assignment));
  assignment->execution_owner = PRODUCT_EXECUTION_OWNER_UNKNOWN;
}

static int
prefix12_is_zero (const uint8_t address[16])
{
  uint64_t hi;
  uint32_t mid;
  memcpy (&hi, address, sizeof (hi));
  memcpy (&mid, address + sizeof (hi), sizeof (mid));
  return (hi | (uint64_t) mid) == 0;
}

product_packet_result_t
product_owner_assign (const product_worker_layout_t *layout,
                      const product_packet_facts_t *facts,
                      product_owner_assignment_t *assignment)
{
  if (assignment == NULL)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (layout == NULL || facts == NULL || layout->worker_count == 0)
    {
      clear_owner_assignment (assignment);
      return PRODUCT_PACKET_INVALID_ARGUMENT;
    }
  if (facts->l3_status != PRODUCT_PACKET_L3_COMPLETE
      || (facts->ip_family != 4 && facts->ip_family != 6))
    {
      clear_owner_assignment (assignment);
      return PRODUCT_PACKET_INVALID_L3;
    }

  product_canonical_owner_key_t *key = &assignment->key;
  key->kind = PRODUCT_OWNER_KEY_L3;
  key->ip_family = facts->ip_family;
  key->protocol = facts->protocol;
  key->query_class = 0;
  memset (&key->transport, 0, sizeof (key->transport));
  if (facts->l4_status == PRODUCT_PACKET_L4_COMPLETE
      && (facts->protocol == PRODUCT_IP_PROTOCOL_TCP
          || facts->protocol == PRODUCT_IP_PROTOCOL_UDP))
    key->kind = PRODUCT_OWNER_KEY_L4_PORTS;
  else if (facts->icmp_identity_known && facts->icmp_code == 0
           && ((facts->ip_family == 4 && facts->protocol == 1
                && (facts->icmp_type == 8 || facts->icmp_type == 0))
               || (facts->ip_family == 6 && facts->protocol == 58
                   && (facts->icmp_type == 128 || facts->icmp_type == 129))))
    {
      key->kind = PRODUCT_OWNER_KEY_ICMP_QUERY;
      key->query_class = PRODUCT_ICMP_QUERY_ECHO;
      key->transport.query.identifier = facts->icmp_identifier;
    }
  /* Parsed IPv4 addresses are zero-extended. Preserve the full ordering
   * and hash for callers supplying arbitrary 16-byte address facts. */
  const uint8_t *source = facts->source_address;
  const uint8_t *destination = facts->destination_address;
  int ipv4 = facts->ip_family == 4
    && prefix12_is_zero (source) && prefix12_is_zero (destination);
  int order;
  if (ipv4)
    {
      uint32_t src = read_be32 (source + 12);
      uint32_t dst = read_be32 (destination + 12);
      order = (src > dst) - (src < dst);
    }
  else
    order = memcmp (source, destination, 16);
  if (!order && key->kind == PRODUCT_OWNER_KEY_L4_PORTS)
    order = (int) facts->source_port - (int) facts->destination_port;
  int source_is_a = order <= 0;
  memcpy (key->address_a, source_is_a ? source : destination, 16);
  memcpy (key->address_b, source_is_a ? destination : source, 16);
  if (key->kind == PRODUCT_OWNER_KEY_L4_PORTS)
    {
      key->transport.ports.a = source_is_a ? facts->source_port : facts->destination_port;
      key->transport.ports.b = source_is_a ? facts->destination_port : facts->source_port;
    }

  uint64_t hash = product_hash_canonical_key (key, layout->hash_seed);
  assignment->canonical_hash = hash;
  /* Metadata round trips compare the complete assignment, including padding. */
  const size_t tail = offsetof (product_owner_assignment_t, execution_owner);
  memset ((uint8_t *) assignment + tail, 0, sizeof (*assignment) - tail);
  uint32_t workers = layout->worker_count;
  if (workers == 1U)
    assignment->execution_owner = 0;
  else if ((workers & (workers - 1U)) == 0U)
    assignment->execution_owner = (uint16_t) (hash & (workers - 1U));
  else
    assignment->execution_owner = (uint16_t) (hash % workers);
  assignment->source_is_a = source_is_a;
  assignment->valid = 1;
  return PRODUCT_PACKET_OK;
}

static product_packet_result_t
parse_transport (const uint8_t *packet, size_t readable_length,
                 size_t wire_length, size_t transport_offset,
                 product_packet_facts_t *facts)
{
  size_t transport_length;
  size_t readable_transport;
  uint16_t declared_length;

  if (transport_offset > readable_length || transport_offset > wire_length)
    {
      facts->l4_status = PRODUCT_PACKET_L4_INVALID_OR_UNAVAILABLE;
      return PRODUCT_PACKET_OK;
    }
  readable_transport = readable_length - transport_offset;
  transport_length = wire_length - transport_offset;
  facts->transport_offset = (uint16_t) transport_offset;
  facts->transport_length = (uint16_t) transport_length;
  if (facts->protocol == PRODUCT_IP_PROTOCOL_TCP)
    {
      uint8_t header_length;
      if (readable_transport < 20)
        {
          facts->l4_status = PRODUCT_PACKET_L4_INVALID_OR_UNAVAILABLE;
          return PRODUCT_PACKET_OK;
        }
      header_length = (uint8_t) ((packet[transport_offset + 12] >> 4) * 4U);
      if (header_length < 20 || header_length > readable_transport)
        {
          facts->l4_status = PRODUCT_PACKET_L4_INVALID_OR_UNAVAILABLE;
          return PRODUCT_PACKET_OK;
        }
      /* Validate options before exposing any complete TCP facts. */
      size_t option = 20;
      uint8_t scale = 0, scale_known = 0;
      while (option < header_length)
        {
          const uint8_t *value = packet + transport_offset + option;
          if (value[0] == 0)
            break;
          if (value[0] == 1)
            {
              option++;
              continue;
            }
          if (option + 2 > header_length || value[1] < 2
              || option + value[1] > header_length
              || (value[0] == 3 && (value[1] != 3 || scale_known)))
            return PRODUCT_PACKET_OK;
          if (value[0] == 3)
            {
              scale = value[2] > 14 ? 14 : value[2];
              scale_known = 1;
            }
          option += value[1];
        }
      facts->tcp_sequence = read_be32 (packet + transport_offset + 4);
      facts->tcp_acknowledgment = read_be32 (packet + transport_offset + 8);
      facts->tcp_flags = packet[transport_offset + 13];
      facts->tcp_window = read_be16 (packet + transport_offset + 14);
      facts->tcp_window_scale = scale;
      facts->tcp_window_scale_known = scale_known;
      facts->l4_header_length = header_length;
    }
  else if (facts->protocol == PRODUCT_IP_PROTOCOL_UDP)
    {
      if (readable_transport < 8)
        {
          facts->l4_status = PRODUCT_PACKET_L4_INVALID_OR_UNAVAILABLE;
          return PRODUCT_PACKET_OK;
        }
      declared_length = read_be16 (packet + transport_offset + 4);
      if (declared_length < 8 || declared_length > transport_length)
        {
          facts->l4_status = PRODUCT_PACKET_L4_INVALID_OR_UNAVAILABLE;
          return PRODUCT_PACKET_OK;
        }
      /* UDP consumes its declared datagram, not any trailing IP payload.
       * All owner-local application parsers use this validated boundary. */
      facts->transport_length = declared_length;
      facts->l4_header_length = 8;
    }
  else if ((facts->ip_family == 4 && facts->protocol == 1)
           || (facts->ip_family == 6 && facts->protocol == 58))
    {
      if (readable_transport < 8)
        return PRODUCT_PACKET_OK;
      facts->icmp_type = packet[transport_offset];
      facts->icmp_code = packet[transport_offset + 1];
      facts->l4_header_length = 8;
      if (facts->icmp_code == 0
          && ((facts->ip_family == 4
               && (facts->icmp_type == 0 || facts->icmp_type == 8))
              || (facts->ip_family == 6
                  && (facts->icmp_type == 128 || facts->icmp_type == 129))))
        {
          facts->icmp_identifier = read_be16 (packet + transport_offset + 4);
          facts->icmp_sequence = read_be16 (packet + transport_offset + 6);
          facts->icmp_identity_known = 1;
        }
      facts->l4_status = PRODUCT_PACKET_L4_OTHER_TERMINAL;
      return PRODUCT_PACKET_OK;
    }
  else
    {
      /* Deeper IPv6 encapsulation is not a terminal transport. */
      if (facts->ip_family == 6
          && (facts->protocol == 0 || facts->protocol == 43
              || facts->protocol == 44 || facts->protocol == 50
              || facts->protocol == 51 || facts->protocol == 60
              || facts->protocol == 135 || facts->protocol == 139
              || facts->protocol == 140))
        facts->l4_status = PRODUCT_PACKET_L4_UNAVAILABLE;
      else
        facts->l4_status = PRODUCT_PACKET_L4_OTHER_TERMINAL;
      return PRODUCT_PACKET_OK;
    }

  facts->source_port = read_be16 (packet + transport_offset);
  facts->destination_port = read_be16 (packet + transport_offset + 2);
  facts->l4_status = PRODUCT_PACKET_L4_COMPLETE;
  return PRODUCT_PACKET_OK;
}

static product_packet_result_t
parse_ipv4 (const uint8_t *packet, size_t readable_length, size_t wire_length,
            int gso, product_packet_facts_t *facts)
{
  size_t header_length;
  uint16_t packet_length;
  uint16_t fragment;

  if (readable_length < 20)
    return PRODUCT_PACKET_TRUNCATED_ENVELOPE;
  header_length = (size_t) (packet[0] & 0x0fU) * 4U;
  packet_length = read_be16 (packet + 2);
  if (gso && !packet_length)
    packet_length = (uint16_t) wire_length;
  if (header_length < 20 || packet_length < header_length)
    return PRODUCT_PACKET_INVALID_L3;
  if (header_length > readable_length || packet_length > wire_length)
    return PRODUCT_PACKET_TRUNCATED_ENVELOPE;
  fragment = read_be16 (packet + 6);
  if ((fragment & UINT16_C (0x3fff)) != 0)
    return PRODUCT_PACKET_INVALID_L3;

  facts->ip_family = 4;
  facts->protocol = packet[9];
  memset (facts->source_address, 0, 12);
  memset (facts->destination_address, 0, 12);
  memcpy (facts->source_address + 12, packet + 12, 4);
  memcpy (facts->destination_address + 12, packet + 16, 4);
  facts->l3_header_length = (uint16_t) header_length;
  facts->packet_length = packet_length;
  facts->l3_status = PRODUCT_PACKET_L3_COMPLETE;
  size_t bounded_readable = readable_length < packet_length
    ? readable_length : (size_t) packet_length;
  return parse_transport (packet, bounded_readable, packet_length,
                          header_length, facts);
}

static int
ipv6_is_v4_mapped (const uint8_t address[16])
{
  static const uint8_t prefix[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
  return memcmp (address, prefix, sizeof (prefix)) == 0;
}

static product_packet_result_t
parse_ipv6 (const uint8_t *packet, size_t readable_length, size_t wire_length,
            int gso, product_packet_facts_t *facts)
{
  size_t packet_length;

  if (readable_length < 40)
    return PRODUCT_PACKET_TRUNCATED_ENVELOPE;
  /* RFC 4291 IPv4-mapped IPv6 addresses (::ffff:0:0/96) must never appear on
   * the wire; rejecting them prevents bypassing IPv4 policy rules via IPv6. */
  if (ipv6_is_v4_mapped (packet + 8) || ipv6_is_v4_mapped (packet + 24))
    return PRODUCT_PACKET_INVALID_L3;
  packet_length = 40U + read_be16 (packet + 4);
  if (gso && packet_length == 40)
    packet_length = wire_length;
  if (packet_length > wire_length)
    return PRODUCT_PACKET_TRUNCATED_ENVELOPE;
  if (packet_length > UINT32_MAX)
    return PRODUCT_PACKET_INVALID_L3;

  facts->ip_family = 6;
  facts->protocol = packet[6];
  memcpy (facts->source_address, packet + 8, 16);
  memcpy (facts->destination_address, packet + 24, 16);
  facts->l3_header_length = 40;
  facts->packet_length = (uint32_t) packet_length;
  facts->l3_status = PRODUCT_PACKET_L3_COMPLETE;
  size_t bounded_readable = readable_length < packet_length
    ? readable_length : packet_length;
  /* Bounded shared extension walk. Addresses always remain the outer IPv6
   * endpoints; Routing/AH contents do not replace policy or owner identity. */
  size_t offset = 40, walked = 0;
  unsigned headers = 0;
  while (facts->protocol == 0 || facts->protocol == 43
         || facts->protocol == 60 || facts->protocol == 51)
    {
      facts->l3_header_length = (uint16_t) offset;
      facts->transport_offset = (uint16_t) offset;
      facts->transport_length = (uint16_t) (packet_length - offset);
      if (headers == PRODUCT_IPV6_MAX_EXT_HEADERS || bounded_readable - offset < 2)
        return PRODUCT_PACKET_OK;
      size_t bytes = facts->protocol == 51
        ? ((size_t) packet[offset + 1] + 2) * 4
        : ((size_t) packet[offset + 1] + 1) * 8;
      if (bytes > bounded_readable - offset || bytes > PRODUCT_IPV6_MAX_EXT_BYTES - walked)
        return PRODUCT_PACKET_OK;
      facts->protocol = packet[offset];
      offset += bytes;
      walked += bytes;
      headers++;
    }
  facts->l3_header_length = (uint16_t) offset;
  return parse_transport (packet, bounded_readable, packet_length,
                          offset, facts);
}

static product_packet_result_t
product_packet_parse_ingress (const product_worker_layout_t *layout,
                      const product_packet_ingress_t *ingress,
                      product_packet_lease_t *lease)
{
  product_packet_result_t result;
  uint8_t version;

  if (layout == NULL || ingress == NULL || lease == NULL
      || ingress->data == NULL || layout->worker_count == 0
      || (ingress->io_only_worker
            ? ingress->current_worker != layout->worker_count
            : ingress->current_worker >= layout->worker_count)
      || ingress->origin_obligation_id == 0)
    return PRODUCT_PACKET_INVALID_ARGUMENT;

  /* The L3 parsers fill both addresses and all L3 fields on success.
   * Default the optional transport facts and the lease lifecycle only;
   * assignment is written once by the selector or reassembly caller. */
  const size_t transport = offsetof (product_packet_facts_t, source_port);
  const size_t lifecycle = offsetof (product_packet_lease_t, distribution);
  lease->facts.l4_status = PRODUCT_PACKET_L4_UNAVAILABLE;
  memset ((uint8_t *) &lease->facts + transport, 0, sizeof (lease->facts) - transport);
  memset ((uint8_t *) lease + lifecycle, 0, sizeof (*lease) - lifecycle);
  lease->origin_obligation_id = ingress->origin_obligation_id;
  lease->platform = ingress->platform;
  /* Only a complete Root capture (or kernel-validated GSO bounded prefix with
   * NFQA_CAP_LEN) can supply an offload length. Header reads always remain
   * bounded by ingress->length; wire_length carries the full skb byte count. */
  int gso = ingress->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
    && (ingress->platform.availability & PRODUCT_PLATFORM_ROOT_GSO);
  size_t wire_length = (gso && ingress->wire_length > ingress->length)
    ? (size_t) ingress->wire_length : ingress->length;
  lease->facts.is_gso = gso;
  if (ingress->length == 0 || (gso && wire_length > UINT16_MAX))
    result = PRODUCT_PACKET_TRUNCATED_ENVELOPE;
  else
    {
      version = ingress->data[0] >> 4;
      if (version == 4)
        result = parse_ipv4 (ingress->data, ingress->length, wire_length,
                             gso, &lease->facts);
      else if (version == 6)
        result = parse_ipv6 (ingress->data, ingress->length, wire_length,
                             gso, &lease->facts);
      else
        result = PRODUCT_PACKET_UNSUPPORTED_ENVELOPE;
      if (gso && result == PRODUCT_PACKET_OK &&
          (lease->facts.packet_length != wire_length ||
           lease->facts.l4_status == PRODUCT_PACKET_L4_UNAVAILABLE))
        result = PRODUCT_PACKET_INVALID_L3;
    }
  if (result != PRODUCT_PACKET_OK)
    {
      clear_owner_assignment (&lease->assignment);
      if (result == PRODUCT_PACKET_INVALID_L3
          || result == PRODUCT_PACKET_TRUNCATED_ENVELOPE
          || result == PRODUCT_PACKET_UNSUPPORTED_ENVELOPE)
        {
          memset (&lease->facts, 0, sizeof (lease->facts));
          lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
          lease->terminal_count = 1;
          if (result == PRODUCT_PACKET_INVALID_L3)
            lease->runtime_drop_reason =
              PRODUCT_PACKET_DROP_INVALID_ENVELOPE;
          else if (result == PRODUCT_PACKET_TRUNCATED_ENVELOPE)
            lease->runtime_drop_reason =
              PRODUCT_PACKET_DROP_TRUNCATED_ENVELOPE;
          else
            lease->runtime_drop_reason =
              PRODUCT_PACKET_DROP_UNSUPPORTED_ENVELOPE;
        }
      return result;
    }

  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_admit (const product_worker_layout_t *layout,
                      const product_packet_ingress_t *ingress,
                      product_packet_lease_t *lease)
{
  product_packet_result_t result = product_packet_parse_ingress (layout, ingress, lease);
  if (result != PRODUCT_PACKET_OK) return result;
  result = product_owner_assign (layout, &lease->facts, &lease->assignment);
  if (result != PRODUCT_PACKET_OK)
    return result;
  if (lease->assignment.execution_owner == ingress->current_worker)
    lease->distribution = PRODUCT_PACKET_DISTRIBUTION_LOCAL;
  else
    {
      lease->distribution = PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE;
      lease->primary_handoff_count = 1;
    }
  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_admit_selected (const product_worker_layout_t *layout,
                               const product_packet_ingress_t *ingress,
                               const product_owner_assignment_t *assignment,
                               product_packet_lease_t *lease)
{
  product_packet_result_t result = product_packet_parse_ingress (layout, ingress, lease);
  if (result != PRODUCT_PACKET_OK) return result;
  const product_packet_facts_t *f = &lease->facts;
  clear_owner_assignment (&lease->assignment);
  if (!assignment || assignment->valid != 1 || assignment->source_is_a > 1 ||
      assignment->execution_owner >= layout->worker_count)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  const product_canonical_owner_key_t *key = &assignment->key;
  const uint8_t *source = assignment->source_is_a ? key->address_a : key->address_b;
  const uint8_t *destination = assignment->source_is_a ? key->address_b : key->address_a;
  int matches = key->ip_family == f->ip_family && key->protocol == f->protocol
    && !memcmp(source, f->source_address, 16) && !memcmp(destination, f->destination_address, 16);
  if (key->kind == PRODUCT_OWNER_KEY_L4_PORTS)
    matches = matches && f->l4_status == PRODUCT_PACKET_L4_COMPLETE
      && f->source_port == (assignment->source_is_a ? key->transport.ports.a : key->transport.ports.b)
      && f->destination_port == (assignment->source_is_a ? key->transport.ports.b : key->transport.ports.a);
  else if (key->kind == PRODUCT_OWNER_KEY_ICMP_QUERY)
    matches = matches && f->icmp_identity_known && key->query_class == PRODUCT_ICMP_QUERY_ECHO
      && key->transport.query.identifier == f->icmp_identifier;
  else matches = matches && key->kind == PRODUCT_OWNER_KEY_L3;
  lease->assignment = *assignment;
  if (!matches)
    {
      lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
      lease->terminal_count = 1;
      lease->runtime_drop_reason = PRODUCT_PACKET_DROP_REASSEMBLY_MALFORMED;
      return PRODUCT_PACKET_INVALID_L3;
    }
  lease->distribution = assignment->execution_owner == ingress->current_worker
    ? PRODUCT_PACKET_DISTRIBUTION_LOCAL : PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE;
  lease->primary_handoff_count = lease->distribution == PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE;
  return PRODUCT_PACKET_OK;
}

#ifdef SAKAMOTO_PRODUCT_HOST_EVIDENCE
product_packet_result_t
product_packet_owner_guard (product_packet_lease_t *lease,
                            uint16_t current_worker)
{
  if (lease == NULL)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (current_worker != lease->assignment.execution_owner)
    {
      if (lease->corrective_handoff_count == 0)
        {
          lease->corrective_handoff_count = 1;
          return PRODUCT_PACKET_CORRECTIVE_HANDOFF;
        }
      if (lease->terminal_count == 0 && !lease->settled)
        {
          lease->terminal_intent = PRODUCT_PACKET_INTENT_DROP_RUNTIME;
          lease->terminal_count = 1;
          lease->runtime_drop_reason =
            PRODUCT_PACKET_DROP_REPEATED_OWNER_MISMATCH;
        }
      return PRODUCT_PACKET_REPEATED_OWNER_MISMATCH;
    }
  lease->policy_owner_ready = 1;
  return PRODUCT_PACKET_OK;
}
#endif

product_packet_result_t
product_packet_set_terminal (product_packet_lease_t *lease,
                             product_packet_terminal_intent_t intent)
{
  if (lease == NULL || (intent != PRODUCT_PACKET_INTENT_PASS_ADAPTER
                        && intent != PRODUCT_PACKET_INTENT_DROP_RUNTIME))
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (!lease->policy_owner_ready || lease->terminal_count != 0 || lease->settled)
    return PRODUCT_PACKET_ORDER_VIOLATION;
  lease->terminal_intent = (uint8_t) intent;
  lease->terminal_count = 1;
  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_bypass_primary_capacity (
  product_packet_lease_t *lease,
  product_packet_processing_bypass_reason_t reason)
{
  if (lease == NULL
      || (reason != PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED
          && reason != PRODUCT_PACKET_BYPASS_PRIMARY_ENQUEUE_REJECTED))
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (lease->platform.provenance != PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
      || !lease->assignment.valid
      || lease->facts.l3_status != PRODUCT_PACKET_L3_COMPLETE
      || lease->facts.l4_status == PRODUCT_PACKET_L4_FRAGMENT
      || lease->distribution != PRODUCT_PACKET_DISTRIBUTION_PRIMARY_REMOTE
      || lease->policy_owner_ready || lease->terminal_count || lease->settled
      || lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE
      || lease->runtime_drop_reason != PRODUCT_PACKET_DROP_NONE)
    return PRODUCT_PACKET_ORDER_VIOLATION;
  lease->terminal_intent = PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  lease->processing_bypass_reason = (uint8_t) reason;
  lease->terminal_count = 1;
  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_bypass_flow_capacity (product_packet_lease_t *lease)
{
  if (!lease)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (!lease->assignment.valid || !lease->policy_owner_ready
      || lease->terminal_count || lease->settled
      || lease->terminal_intent != PRODUCT_PACKET_INTENT_NONE
      || lease->runtime_drop_reason != PRODUCT_PACKET_DROP_NONE)
    return PRODUCT_PACKET_ORDER_VIOLATION;
  lease->terminal_intent = PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS;
  lease->processing_bypass_reason = PRODUCT_PACKET_BYPASS_FLOW_CAPACITY;
  lease->terminal_count = 1;
  return PRODUCT_PACKET_OK;
}

product_packet_result_t
product_packet_settle (product_packet_lease_t *lease)
{
  if (lease == NULL)
    return PRODUCT_PACKET_INVALID_ARGUMENT;
  if (lease->settled)
    return PRODUCT_PACKET_ALREADY_SETTLED;
  if (lease->terminal_count != 1
      || lease->terminal_intent == PRODUCT_PACKET_INTENT_NONE)
    return PRODUCT_PACKET_ORDER_VIOLATION;
  if (!lease->policy_owner_ready
      && !(lease->terminal_intent == PRODUCT_PACKET_INTENT_DROP_RUNTIME
           && lease->runtime_drop_reason != PRODUCT_PACKET_DROP_NONE)
      && !(lease->terminal_intent == PRODUCT_PACKET_INTENT_PROCESSING_CAPACITY_BYPASS
           && lease->platform.provenance == PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE
           && (lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_PRIMARY_CREDIT_EXHAUSTED
               || lease->processing_bypass_reason == PRODUCT_PACKET_BYPASS_PRIMARY_ENQUEUE_REJECTED)))
    return PRODUCT_PACKET_ORDER_VIOLATION;
  lease->settled = 1;
  return PRODUCT_PACKET_OK;
}
