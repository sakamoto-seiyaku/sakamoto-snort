/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_hello.h"
#include "product_protocol_catalog.h"
#include "product_svi.h"
#include <string.h>

_Static_assert (PRODUCT_LPI_MAX_ATTEMPTS <= PRODUCT_RECOGNITION_RESULTS,
                "recognition sequence holds bounded per-attempt results");

_Static_assert (PRODUCT_LPI_MAX_ATTEMPTS <= UINT8_MAX / 2, "Compact payload ordinal");

static void record_result (product_lpi_state_t *state, uint32_t id, unsigned side)
{
  uint64_t mask = product_protocol_bit (id);
  if (!mask) return;
  unsigned bit = (unsigned) __builtin_ctzll (mask);
  for (unsigned i = 0; i < state->result_count; ++i)
    if (state->sequence[i].bit == bit) return;
  if (state->result_count >= PRODUCT_RECOGNITION_RESULTS) return;
  unsigned i = state->result_count++;
  state->sequence[i].bit = (uint8_t) bit;
  state->sequence[i].packet_side = (uint8_t) (state->attempts * 2U + side);
}

product_recognition_result_t product_flow_recognition_result (product_lpi_sample_t sample)
{
  return (product_recognition_result_t) {
    .id = product_protocol_id_at (sample.bit),
    .payload_packet = (uint8_t) (sample.packet_side >> 1),
    .flow_direction = (sample.packet_side & 1) ? PRODUCT_FLOW_DIRECTION_REPLY
                                               : PRODUCT_FLOW_DIRECTION_ORIG,
  };
}

void product_flow_recognition (const product_flow_entry_t *entry,
                               product_flow_recognition_t *out)
{
  const product_lpi_state_t *lpi = product_flow_lpi (entry);
  *out = (product_flow_recognition_t) { .available = 1,
    .count = lpi->result_count, .stop_reason = lpi->stop_reason };
  memcpy (out->payload_packets, lpi->payload_packets, sizeof out->payload_packets);
  for (unsigned i = 0; i < out->count; ++i)
    out->sequence[i] = product_flow_recognition_result (lpi->sequence[i]);
}

int product_lpi_init (void)
{
  int rc = product_svi_init ();
  return rc ? rc : product_quic_init ();
}

/* Framing and variable-length fields have already been checked by SVI.
 * Keep just the identifiers needed for the next owner-local transition. */
enum { MAIL_PENDING_NONE, MAIL_PENDING_SMTP, MAIL_PENDING_FTP };
enum { FTPS_PLAIN, FTPS_AUTH_PENDING, FTPS_TLS_READY };

static unsigned
mail_exchange (product_lpi_state_t *s, unsigned side, sk_verify_result_t r)
{
  if (!(r.detail_flags & SVI_RESPONSE)) {
    s->mail_pending = r.protocol_id == 1007 ? MAIL_PENDING_SMTP : MAIL_PENDING_FTP;
    s->mail_side = side;
    if (r.detail_flags & SVI_AUTH_TLS) {
      s->ftps_stage = FTPS_AUTH_PENDING;
      s->ftps_side = side;
    }
    return 0;
  }
  unsigned code = r.detail_flags >> 16;
  if (s->ftps_stage == FTPS_AUTH_PENDING && side != s->ftps_side) {
    if (code != 234) s->ftps_stage = FTPS_PLAIN;
    else if (!(r.detail_flags & SVI_CONTINUATION)) s->ftps_stage = FTPS_TLS_READY;
  }
  if (side == s->mail_side) return 0;
  unsigned pending = s->mail_pending;
  s->mail_pending = MAIL_PENDING_NONE;
  if (pending == MAIL_PENDING_FTP) return 1008;
  return pending == MAIL_PENDING_SMTP && code == 250 ? 1007 : 0;
}

static int openvpn_exchange (product_lpi_state_t *state, unsigned side, const uint8_t *p)
{
  unsigned opcode = p[0] >> 3;
  int client = opcode == 1 || opcode == 7, server = opcode == 2 || opcode == 8;
  const uint8_t *remote = p[9] ? p + 10 + p[9] * 4 : NULL;
  if (!state->ovpn_count[side]) {
    if (!client && !server) return 0;
    memcpy (state->ovpn_session[side], p + 1, 8);
    state->ovpn_reset[side] = (uint8_t)(client ? 1 : 2);
  } else if (memcmp (state->ovpn_session[side], p + 1, 8)) {
    state->ovpn_count[0] = state->ovpn_count[1] = 0;
    return 0;
  }
  if (remote && state->ovpn_count[!side] && memcmp (remote, state->ovpn_session[!side], 8)) {
    state->ovpn_count[0] = state->ovpn_count[1] = 0;
    return 0;
  }
  if (state->ovpn_count[side] < 2) ++state->ovpn_count[side];
  if (server && remote && state->ovpn_count[!side] && state->ovpn_reset[!side] == 1) return 1;
  return state->ovpn_count[0] == 2 && state->ovpn_count[1] == 2 &&
         state->ovpn_reset[0] != state->ovpn_reset[1];
}

enum { WG_NONE, WG_INITIATION, WG_TRANSPORT_ONE, WG_TRANSPORT_BOTH };
/* WireGuard fixed framing and cross-direction indices; opaque encrypted body.
 * An initiation alone never publishes. */
static int wireguard_exchange (product_lpi_state_t *state, unsigned side, const uint8_t *p)
{
  uint32_t index;
  memcpy (&index, p + 4, 4);
  if (p[0] == 1) {
    state->wg_stage = WG_INITIATION;
    state->wg_side = (uint8_t)side;
    state->wg_index[side] = index;
  } else if (p[0] == 2 || p[0] == 3) {
    if (p[0] == 2) memcpy (&index, p + 8, 4);
    if (state->wg_stage == WG_INITIATION && side != state->wg_side) {
      int match = index == state->wg_index[!side];
      state->wg_stage = WG_NONE;
      return match;
    }
  } else if (p[0] == 4) {
    if (state->wg_stage == WG_NONE) {
      state->wg_stage = WG_TRANSPORT_ONE;
      state->wg_side = (uint8_t)side;
      state->wg_index[side] = index;
    } else if (state->wg_stage == WG_TRANSPORT_ONE && side != state->wg_side) {
      state->wg_index[side] = index;
      state->wg_stage = WG_TRANSPORT_BOTH;
    } else if (state->wg_stage == WG_TRANSPORT_BOTH) {
      if (state->wg_index[side] == index) return 1;
      state->wg_stage = WG_NONE;
    }
  }
  return 0;
}

static int rtp_progress (product_lpi_state_t *state, unsigned side, const uint8_t *p)
{
  uint32_t ssrc;
  memcpy (&ssrc, p + 8, 4);
  uint16_t seq = (uint16_t)((unsigned)p[2] * 256 + p[3]);
  if (!state->rtp_count[side] || state->rtp_ssrc[side] != ssrc) {
    state->rtp_count[side] = 1;
  } else {
    unsigned delta = (uint16_t)(seq - state->rtp_sequence[side]);
    if (delta == 0 || delta >= 0x8000) return 0;
    if (delta > 16)
      state->rtp_count[side] = 1;
    else if (state->rtp_count[side] < 3)
      ++state->rtp_count[side];
  }
  state->rtp_ssrc[side] = ssrc;
  state->rtp_sequence[side] = seq;
  return state->rtp_count[side] >= 3;
}

static int rtcp_progress (product_lpi_state_t *state, unsigned side, const uint8_t *p)
{
  uint32_t ssrc;
  memcpy (&ssrc, p + 4, 4);
  if (!state->rtcp_count[side] || state->rtcp_ssrc[side] != ssrc)
    state->rtcp_count[side] = 1;
  else if (state->rtcp_count[side] < 4)
    ++state->rtcp_count[side];
  state->rtcp_ssrc[side] = ssrc;
  return state->rtcp_count[side] >= 4;
}

/* Only a matching opposite response consumes an offer successfully. Even
 * malformed opposite traffic invalidates a pending SOCKS or TCP RDP offer. */
static unsigned
correlate (product_lpi_state_t *s, unsigned side, const product_packet_facts_t *f,
           const uint8_t *p, unsigned n, sk_verify_result_t r)
{
  unsigned id = r.protocol_id;
  int tcp = f->protocol == 6;
  int reply = (r.detail_flags & SVI_RESPONSE) != 0;
  unsigned socks = 0;
  if (tcp && s->socks_version && side != s->socks_side) {
    socks = s->socks_version;
    s->socks_version = 0;
  }
  int rdp_reply = s->rdp_pending && side != s->rdp_side;
  if (rdp_reply && (tcp || id == 1015)) s->rdp_pending = 0;
  if (r.status == SVI_MATCH) {
    /* A response alone cannot supersede a contradictory request. */
    if (id == 1002 && rdp_reply && n >= 5 && !memcmp (p, "HTTP/", 5)) return 0;
    if (id == 1003 && (r.detail_flags & SVI_COMPLETE_HELLO)) {
      if (s->ftps_stage == FTPS_TLS_READY && side == s->ftps_side) return 1010;
      /* An empty handshake envelope is not a new TLS fact in an
       * established unrelated exchange without an upgrade witness. */
      if ((r.detail_flags & SVI_EMPTY_HELLO) && s->attempts > 1 &&
          !(s->protocols & (product_protocol_bit (1007) | product_protocol_bit (1008))) &&
          !s->mail_pending) return 0;
    }
    return id;
  }
  if (r.status != SVI_PENDING) return 0;
  switch (id) {
    case 1003:
      s->tls_record_sides |= 1U << side;
      return s->tls_record_sides == 3 ? id : 0;
    case 1007: case 1008:
      return mail_exchange (s, side, r);
    case 1011:
      return openvpn_exchange (s, side, p + (tcp ? 2 : 0)) ? id : 0;
    case 1012:
      return wireguard_exchange (s, side, p) ? id : 0;
    case 1013: case 1014:
      if (reply) {
        if (id == 1013) return socks == 4 ? id : 0;
        return socks == 5 && (p[1] == 255 ||
          (s->socks_methods[p[1]/8] & (1U << (p[1]%8)))) ? id : 0;
      }
      s->socks_version = p[0];
      s->socks_side = side;
      if (id == 1014) {
        memset (s->socks_methods, 0, sizeof s->socks_methods);
        for (unsigned i = 2; i < n; ++i)
          s->socks_methods[p[i]/8] |= 1U << (p[i]%8);
      }
      return 0;
    case 1015:
      if (reply)
        return rdp_reply && (tcp || !memcmp (p, &s->rdp_sequence, 4)) ? id : 0;
      if (!tcp) memcpy (&s->rdp_sequence, p + 8, 4);
      s->rdp_side = side;
      s->rdp_pending = 1;
      return 0;
    case 1017:
      return rtp_progress (s, side, p + (tcp ? 2 : 0)) ? id : 0;
    case 1018:
      return rtcp_progress (s, side, p + (tcp ? 2 : 0)) ? id : 0;
    default: return 0;
  }
}

static uint32_t sni_protocol (const product_flow_entry_t *entry)
{
  const product_sni_state_t *sni = product_flow_sni (entry);
  if (!sni->result) return 0;
  return entry->key.protocol == 17 ? (sni->dtls ? 1020 : 1004) : 1003;
}

static int recognition_finished (const product_flow_entry_t *entry)
{
  if (!entry->recog) return 0;
  const product_flow_recog_t *r = entry->recog;
  if (!r->lpi.stop_reason || !r->sni.stop) return 0;
  /* correlate() only runs on a budgeted submit. After the last one, only
   * independent Hello completion can still add a catalog bit and its result.
   * Both are published synchronously in the same owner call. */
  if (r->sni.result && !(r->lpi.protocols & product_protocol_bit (sni_protocol (entry))))
    return 0;
  if (entry->key.protocol != 6) return 1;
  /* The standard method filter can reject before a fragmented extension
   * method has enough syntax to decide its request target. */
  if (entry->http_mode == PRODUCT_HTTP_NOT_HTTP) return !entry->http.prefix_length;
  /* A server-first exchange has not ruled out a client request yet. */
  if (entry->http_mode == PRODUCT_HTTP_UNDECIDED) return 0;
  const product_http_flow_t *h = entry->http_state;
  /* The next packet must retire the previous batch even after CONNECT. */
  if (h->pending_count || h->completed_in_packet || entry->http.more || h->overflow) return 0;
  if (entry->http_mode == PRODUCT_HTTP_ACTIVE) return h->parser.stop != 0;
  /* SOCKS4 may stop at the request but still needs the two reply bytes. */
  return h->socks.stop && h->socks.server_bytes >= 2;
}

product_flow_entry_status_t product_flow_entry_identify (
  product_flow_runtime_t *pool, uint32_t slot, uint64_t generation,
  uint64_t incarnation, const product_packet_facts_t *facts,
  const uint8_t *payload, uint32_t length)
{
  if (!pool || !facts || (length && !payload)) return PRODUCT_FLOW_ENTRY_STATUS_INVALID_ARGUMENT;
  product_flow_entry_t *entry;
  product_flow_entry_status_t status = product_flow_runtime_active_entry (
    pool, slot, generation, incarnation, &entry);
  if (status) return status;
  if (entry->key.protocol != 6 && entry->key.protocol != 17) {
    product_lpi_state_t *state = &product_flow_recog_acquire (entry)->lpi;
    if (!state->stop_reason) {
      state->stop_reason = PRODUCT_LPI_STOP_UNSUPPORTED;
      ++entry->recognition_revision;
    }
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  }
  unsigned source_is_a = entry->last_flow_direction == PRODUCT_FLOW_DIRECTION_ORIG
    ? entry->origin_is_endpoint_a : !entry->origin_is_endpoint_a;
  const uint8_t *source = source_is_a ? entry->key.address_a : entry->key.address_b;
  const uint8_t *destination = source_is_a ? entry->key.address_b : entry->key.address_a;
  uint32_t expected_len = facts->transport_length >= facts->l4_header_length
    ? (uint32_t)facts->transport_length - facts->l4_header_length : 0;
  if (facts->protocol != entry->key.protocol || facts->ip_family != entry->key.ip_family
      || facts->l4_status != PRODUCT_PACKET_L4_COMPLETE
      || facts->transport_length < facts->l4_header_length
      || (facts->is_gso ? (length > expected_len || (expected_len > 0 && length == 0))
                        : (length != expected_len))
      || memcmp (facts->source_address, source, 16)
      || memcmp (facts->destination_address, destination, 16)
      || facts->source_port != (source_is_a ? entry->key.transport.ports.a : entry->key.transport.ports.b)
      || facts->destination_port != (source_is_a ? entry->key.transport.ports.b : entry->key.transport.ports.a))
    return PRODUCT_FLOW_ENTRY_STATUS_INVALID_PACKET;
  if (entry->http.identify_done)
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  /* A pure ACK without a pending Hello or request batch has no feature
   * work. Keep the full tuple and length validation above this fast path. */
  if (!length && facts->protocol == 6 && !(facts->tcp_flags & 2) &&
      (!entry->recog || !entry->recog->sni.deadline_us) && !product_flow_direct_target (entry))
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  if (recognition_finished (entry)) {
    if (product_flow_entry_identify_complete_slow (entry))
      entry->http.identify_done = 1U;
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  }
  product_lpi_state_t *state = &product_flow_recog_acquire (entry)->lpi;
  uint64_t prev_protocols = state->protocols;
  uint32_t prev_ext_protocols = state->extended_protocols;
  uint8_t prev_available = state->available;
  uint8_t prev_ech = state->ech_seen;
  uint8_t prev_quic_v2 = state->quic_v2_seen;
  uint8_t prev_grpc = state->grpc_seen;
  uint64_t previous = product_flow_scheduled_deadline (entry);
  product_flow_sni_observe (entry, facts, payload, length);
  product_flow_http_observe (entry, facts, payload, length);
  product_flow_reschedule_if_changed (pool, slot, entry, previous);
  /* TLS has its own bounded lifetime. Reassembly can finish after recognition
   * stops on duplicate wire traffic; publish its valid evidence independently. */
  uint32_t sni_id = sni_protocol (entry);
  unsigned side = entry->last_flow_direction == PRODUCT_FLOW_DIRECTION_REPLY;
  int new_sni = sni_id && !(state->protocols & product_protocol_bit (sni_id));
  if (new_sni) {
    state->protocols |= product_protocol_bit (sni_id);
    state->available = 1;
  }
  if (state->stop_reason || !length) {
    if (new_sni) {
      record_result (state, sni_id, side);
      ++entry->recognition_revision;
      entry->policy_recog_rev = (uint8_t) ((entry->policy_recog_rev + 1U) & 0x7FU);
    }
    if (product_flow_entry_identify_complete_slow (entry))
      entry->http.identify_done = 1U;
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  }
  /* Each submit changes payload_packets even on a miss. A rejected submit
   * changes stop_reason. Include all results of this packet in one revision.
   * policy_recog_rev bumps only when policy-visible LPI facts actually change. */
  ++entry->recognition_revision;
  /* A coalesced TCP span may exceed the entire recognition budget on the
   * first submit. Inspect the remaining stream prefix, never a partial UDP
   * datagram. Tuple validation, SNI and HTTP above used the complete span. */
  if (facts->is_gso && facts->protocol == 6 && length > PRODUCT_LPI_MAX_BYTES - state->bytes)
    length = PRODUCT_LPI_MAX_BYTES - state->bytes;
  if (length > PRODUCT_LPI_MAX_BYTES - state->bytes) {
    state->stop_reason = PRODUCT_LPI_STOP_BYTE_BUDGET;
    if (new_sni) {
      record_result (state, sni_id, side);
      entry->policy_recog_rev = (uint8_t) ((entry->policy_recog_rev + 1U) & 0x7FU);
    }
    if (product_flow_entry_identify_complete_slow (entry))
      entry->http.identify_done = 1U;
    return PRODUCT_FLOW_ENTRY_STATUS_OK;
  }
  state->bytes += length;
  ++state->attempts;
  ++state->payload_packets[side];
  if (new_sni) record_result (state, sni_id, side);
  uint16_t context = state->protocols & product_protocol_bit (1008) ? SVI_FTP_CONTROL : 0;
  sk_verify_result_t verified = product_svi_identify (payload, (uint16_t)length,
    facts->source_port, facts->destination_port, facts->protocol, side, context);
  unsigned id = correlate (state, side, facts, payload, length, verified);
  state->last_evidence_tier = verified.evidence_tier;
  if (id && id != 1003 && (verified.status == SVI_PENDING || id != verified.protocol_id))
    state->last_evidence_tier = 4;
  uint64_t feature_flags = 0;
  if (verified.detail_flags & SVI_ECH) {
    state->ech_seen = 1;
    feature_flags |= PRODUCT_PROTOCOL_FLAG_ECH_SEEN;
  }
  if (verified.detail_flags & SVI_QUIC_V2) {
    state->quic_v2_seen = 1;
    feature_flags |= PRODUCT_PROTOCOL_FLAG_QUIC_V2_SEEN;
  }
  if (verified.detail_flags & SVI_GRPC) {
    state->grpc_seen = 1;
    feature_flags |= PRODUCT_PROTOCOL_FLAG_GRPC_SEEN;
  }
  if (id >= 2001 && id <= 2023) state->extended_protocols |= UINT32_C (1) << (id - 2001);
  unsigned companion = id == 1010 ? 1003 : id == 2023 ? 1002 : 0;
  record_result (state, id, side);
  record_result (state, companion, side);
  uint64_t result = product_protocol_bit (id) | product_protocol_bit (companion)
                  | product_protocol_bit (sni_id) | feature_flags;
  state->last_outcome = result ? PRODUCT_LPI_MAPPED : id ? PRODUCT_LPI_UNMAPPED : PRODUCT_LPI_MISS;
  state->protocols |= result;
  state->available = state->protocols != 0;
  if (state->protocols != prev_protocols || state->available != prev_available
      || state->extended_protocols != prev_ext_protocols
      || state->ech_seen != prev_ech || state->quic_v2_seen != prev_quic_v2
      || state->grpc_seen != prev_grpc)
    entry->policy_recog_rev = (uint8_t) ((entry->policy_recog_rev + 1U) & 0x7FU);
  if (state->attempts == PRODUCT_LPI_MAX_ATTEMPTS)
    state->stop_reason = PRODUCT_LPI_STOP_PACKET_BUDGET;
  else if (state->bytes == PRODUCT_LPI_MAX_BYTES)
    state->stop_reason = PRODUCT_LPI_STOP_BYTE_BUDGET;
  if (product_flow_entry_identify_complete_slow (entry))
    entry->http.identify_done = 1U;
  return PRODUCT_FLOW_ENTRY_STATUS_OK;
}
