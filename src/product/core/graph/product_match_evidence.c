/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_match_evidence.h"

#define PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET \
  UINT64_C (14695981039346656037)
#define PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_PRIME UINT64_C (1099511628211)

static uint64_t
product_packet_graph_l4_evidence_hash_byte (uint64_t hash, uint8_t value)
{
  return (hash ^ value) * PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_PRIME;
}

static uint64_t
product_packet_graph_l4_evidence_hash_u16 (uint64_t hash, uint16_t value)
{
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 8);
  return product_packet_graph_l4_evidence_hash_byte (hash, (uint8_t) value);
}

static uint64_t
product_packet_graph_l4_evidence_hash_u32 (uint64_t hash, uint32_t value)
{
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 24);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 16);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 8);
  return product_packet_graph_l4_evidence_hash_byte (hash, (uint8_t) value);
}

static uint64_t
product_packet_graph_l4_evidence_hash_u64 (uint64_t hash, uint64_t value)
{
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 56);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 48);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 40);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 32);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 24);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 16);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, value >> 8);
  return product_packet_graph_l4_evidence_hash_byte (hash, (uint8_t) value);
}

static uint64_t
product_packet_graph_l4_evidence_hash_bytes (uint64_t hash, const uint8_t *value,
                                             uint32_t length)
{
  uint32_t index;

  for (index = 0; index < length; index++)
    hash = product_packet_graph_l4_evidence_hash_byte (hash, value[index]);
  return hash;
}

uint64_t
product_packet_graph_l4_match_policy_key (uint64_t generation, uint64_t revision,
                                          uint64_t snapshot_hash)
{
  uint64_t hash = PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET;

  hash = product_packet_graph_l4_evidence_hash_u64 (hash, generation);
  hash = product_packet_graph_l4_evidence_hash_u64 (hash, revision);
  hash = product_packet_graph_l4_evidence_hash_u64 (hash, snapshot_hash);
  /* Zero is the invalid/empty commit marker. */
  return hash == 0 ? 1 : hash;
}

static inline uint64_t
product_packet_graph_l4_match_evidence_prefix (
  const product_l4_policy_packet_t *packet, uint64_t policy_key)
{
  uint64_t hash = PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET;

  hash = product_packet_graph_l4_evidence_hash_u64 (hash, policy_key);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, packet->family);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, packet->protocol);
  hash = product_packet_graph_l4_evidence_hash_bytes (
    hash, packet->source_address, sizeof (packet->source_address));
  hash = product_packet_graph_l4_evidence_hash_bytes (
    hash, packet->destination_address, sizeof (packet->destination_address));
  return hash;
}

static inline uint64_t
product_packet_graph_l4_match_evidence_suffix (
  const product_l4_policy_packet_t *packet, uint64_t hash)
{
  hash = product_packet_graph_l4_evidence_hash_u32 (hash, packet->uid);
  hash = product_packet_graph_l4_evidence_hash_u32 (
    hash, packet->network_context_id);
  hash = product_packet_graph_l4_evidence_hash_u32 (hash, packet->ifindex);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, packet->direction);
  hash = product_packet_graph_l4_evidence_hash_byte (hash,
                                                     packet->uid_known);
  hash = product_packet_graph_l4_evidence_hash_byte (
    hash, packet->network_context_known);
  hash = product_packet_graph_l4_evidence_hash_byte (hash, packet->ifindex_known);
  hash = product_packet_graph_l4_evidence_hash_byte (hash,
                                                     packet->direction_known);
  return hash == 0 ? 1 : hash;
}

uint64_t
product_packet_graph_l4_match_evidence_key (
  const product_packet_lease_t *lease, uint64_t generation, uint64_t revision,
  uint64_t snapshot_hash, int include_destination_port)
{
  product_l4_policy_packet_t packet;
  uint64_t hash;

  product_packet_graph_l4_packet_projection (lease, &packet);
  hash = product_packet_graph_l4_match_evidence_prefix (
    &packet, product_packet_graph_l4_match_policy_key (generation, revision,
                                                        snapshot_hash));
  if (include_destination_port)
    hash = product_packet_graph_l4_evidence_hash_u16 (
      hash, packet.destination_port);
  return product_packet_graph_l4_match_evidence_suffix (&packet, hash);
}

void
product_packet_graph_l4_match_evidence_keys (
  const product_packet_lease_t *lease, uint64_t policy_key,
  uint64_t *probe_key, uint64_t *subject_key)
{
  product_l4_policy_packet_t packet;
  uint64_t prefix;

  /* The two identities differ only by destination-port bytes before the
   * subject suffix. Reuse this record's projection and uncommitted prefix;
   * retain the exact byte order and final zero-marker normalization. */
  product_packet_graph_l4_packet_projection (lease, &packet);
  prefix = product_packet_graph_l4_match_evidence_prefix (&packet, policy_key);
  *probe_key = product_packet_graph_l4_match_evidence_suffix (
    &packet, product_packet_graph_l4_evidence_hash_u16 (
      prefix, packet.destination_port));
  *subject_key = product_packet_graph_l4_match_evidence_suffix (&packet, prefix);
}
