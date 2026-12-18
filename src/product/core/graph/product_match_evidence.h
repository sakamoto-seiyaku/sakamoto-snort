/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_MATCH_EVIDENCE_H
#define SAKAMOTO_PRODUCT_MATCH_EVIDENCE_H
#include "product_packet_projection.h"

uint64_t
product_packet_graph_l4_evidence_hash_u16 (uint64_t hash, uint16_t value);
uint64_t
product_packet_graph_l4_match_policy_key (uint64_t generation, uint64_t revision,
                                          uint64_t snapshot_hash);
uint64_t
product_packet_graph_l4_match_evidence_prefix (
  const product_l4_policy_packet_t *packet, uint64_t policy_key);
uint64_t
product_packet_graph_l4_match_evidence_suffix (
  const product_l4_policy_packet_t *packet, uint64_t hash);
uint64_t
product_packet_graph_l4_match_evidence_key (
  const product_packet_lease_t *lease, uint64_t generation, uint64_t revision,
  uint64_t snapshot_hash, int include_destination_port);
void
product_packet_graph_l4_match_evidence_keys (
  const product_packet_lease_t *lease, uint64_t policy_key,
  uint64_t *probe_key, uint64_t *subject_key);
#endif
