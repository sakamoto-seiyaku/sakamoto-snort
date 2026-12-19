/* SPDX-License-Identifier: AGPL-3.0-only */
#include "product_flow_entry.h"
#include "product_policy_types.h"
#include "product_protocol_catalog.h"
#include "product_skimg2.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Fixtures are datagrams a real OpenSSL 3.0 DTLS client sent with no server
 * answering (tests/host/fixtures/capture_dtls_hello.py), one hex line each. */
static const char *fixtures;
typedef struct { uint8_t bytes[8][1600]; unsigned length[8], count; } capture_t;

static capture_t load (const char *name)
{
  char path[512]; snprintf (path, sizeof (path), "%s/%s.hex", fixtures, name);
  FILE *file = fopen (path, "r"); assert (file);
  capture_t c = {0}; char line[4096];
  while (fgets (line, sizeof (line), file) && c.count < 8)
    {
      size_t n = strcspn (line, "\r\n"); if (!n) continue;
      for (size_t i = 0; i + 1 < n; i += 2) { unsigned v; sscanf (line + i, "%2x", &v); c.bytes[c.count][i / 2] = (uint8_t) v; }
      c.length[c.count++] = (unsigned) (n / 2);
    }
  fclose (file); assert (c.count); return c;
}

typedef struct { product_flow_runtime_t *pool; product_packet_facts_t f; product_flow_entry_observation_t o; uint64_t clock; } flow_t;

static void open_flow (flow_t *x, unsigned family)
{
  memset (x, 0, sizeof (*x));
  assert (!product_flow_runtime_create (&x->pool, 0, 1, 7, 1));
  x->f = (product_packet_facts_t){.l3_status = 1, .l4_status = 1, .ip_family = (uint8_t) family, .protocol = 17,
    .source_port = 40000, .destination_port = 4433, .l4_header_length = 8};
  x->f.source_address[family == 4 ? 0 : 15] = 10; x->f.destination_address[family == 4 ? 0 : 15] = 11;
  x->clock = 1;
}

static void send (flow_t *x, int reply, const uint8_t *bytes, unsigned size)
{
  product_packet_facts_t f = x->f;
  if (reply)
    {
      f.source_port = x->f.destination_port; f.destination_port = x->f.source_port;
      memcpy (f.source_address, x->f.destination_address, 16); memcpy (f.destination_address, x->f.source_address, 16);
    }
  f.transport_length = (uint16_t) (8 + size); f.packet_length = (uint16_t) (40 + 8 + size);
  product_worker_layout_t layout = {1, 1}; product_owner_assignment_t owner;
  assert (!product_owner_assign (&layout, &f, &owner));
  product_flow_entry_packet_t input = {.facts = &f, .policy = {7, 1, 1}, .uid = 17, .timestamp = x->clock++};
  assert (!product_flow_entry_observe (x->pool, &owner, &input, 0, &x->o) && x->o.entry);
  assert (!product_flow_entry_identify (x->pool, x->o.slot, 7, x->o.entry->incarnation, &f, bytes, size));
  if (product_flow_sni (x->o.entry)->stop) assert (!x->o.entry->cold);
}

static const product_flow_entry_t *e (flow_t *x) { return x->o.entry; }

static void real_hello_publishes_the_name_and_dtls (void)
{
  for (unsigned family = 4; family <= 6; family += 2)
    {
      capture_t c = load ("dtls12_named");
      flow_t x; open_flow (&x, family);
      send (&x, 0, c.bytes[0], c.length[0]);
      assert (product_flow_sni (e (&x))->dtls && product_flow_sni (e (&x))->result == PRODUCT_SNI_NAME && !strcmp (product_flow_sni (e (&x))->name, "blocked.http.test"));
      assert (product_flow_sni (e (&x))->stop == PRODUCT_SNI_COMPLETE);
      assert (product_flow_lpi (e (&x))->protocols & product_protocol_bit (1020));
      assert (!(product_flow_lpi (e (&x))->protocols & product_protocol_bit (1004)));        /* never a QUIC fact */
      send (&x, 0, c.bytes[1], c.length[1]);                                  /* OpenSSL's own retransmission */
      assert (product_flow_sni (e (&x))->result == PRODUCT_SNI_NAME && !strcmp (product_flow_sni (e (&x))->name, "blocked.http.test"));
      product_flow_runtime_destroy (x.pool);
    }
  capture_t c = load ("dtls10_named");
  flow_t x; open_flow (&x, 4);
  send (&x, 0, c.bytes[0], c.length[0]);
  assert (product_flow_sni (e (&x))->result == PRODUCT_SNI_NAME && !strcmp (product_flow_sni (e (&x))->name, "blocked.http.test"));
  product_flow_runtime_destroy (x.pool);
  c = load ("dtls12_noname");
  open_flow (&x, 4);
  send (&x, 0, c.bytes[0], c.length[0]);
  assert (product_flow_sni (e (&x))->result == PRODUCT_SNI_ABSENT && product_flow_sni (e (&x))->stop == PRODUCT_SNI_COMPLETE);
  product_flow_runtime_destroy (x.pool);
}

static void fragments_in_any_order_and_retransmitted (void)
{
  capture_t c = load ("dtls12_fragmented");
  assert (c.count >= 2);
  flow_t x; open_flow (&x, 4);
  send (&x, 0, c.bytes[1], c.length[1]);               /* second fragment first */
  assert (product_flow_sni (e (&x))->dtls && !product_flow_sni (e (&x))->result && !product_flow_sni (e (&x))->stop);
  send (&x, 0, c.bytes[1], c.length[1]);               /* duplicate */
  assert (!product_flow_sni (e (&x))->result && !product_flow_sni (e (&x))->stop);
  send (&x, 0, c.bytes[0], c.length[0]);
  assert (product_flow_sni (e (&x))->result == PRODUCT_SNI_NAME && !strcmp (product_flow_sni (e (&x))->name, "blocked.http.test"));
  product_flow_runtime_destroy (x.pool);
  open_flow (&x, 4);
  for (unsigned i = 0; i < c.count; ++i) send (&x, 0, c.bytes[i], c.length[i]);
  assert (product_flow_sni (e (&x))->result == PRODUCT_SNI_NAME);
  product_flow_runtime_destroy (x.pool);
}

static unsigned stop_after (const uint8_t *bytes, unsigned size)
{
  flow_t x; open_flow (&x, 4);
  send (&x, 0, bytes, size);
  unsigned stop = product_flow_sni (e (&x))->stop, result = product_flow_sni (e (&x))->result;
  assert (!result);
  product_flow_runtime_destroy (x.pool);
  return stop;
}

static void malformed_conflicting_and_budgets (void)
{
  capture_t c = load ("dtls12_named");
  uint8_t b[1600];
  /* A conflicting retransmission of the same fragment bytes. */
  capture_t f = load ("dtls12_fragmented");
  flow_t x; open_flow (&x, 4);
  send (&x, 0, f.bytes[0], f.length[0]);
  memcpy (b, f.bytes[0], f.length[0]); b[f.length[0] - 1] ^= 1;
  send (&x, 0, b, f.length[0]);
  assert (product_flow_sni (e (&x))->stop == PRODUCT_SNI_MALFORMED && !product_flow_sni (e (&x))->result);
  product_flow_runtime_destroy (x.pool);
  /* Record length beyond the datagram. */
  memcpy (b, c.bytes[0], c.length[0]); b[11] = 0xff;
  assert (stop_after (b, c.length[0]) == PRODUCT_SNI_MALFORMED);
  /* Handshake fragment beyond its record. */
  memcpy (b, c.bytes[0], c.length[0]); b[13 + 9] = 0xff;
  assert (stop_after (b, c.length[0]) == PRODUCT_SNI_MALFORMED);
  /* Not a ClientHello. */
  memcpy (b, c.bytes[0], c.length[0]); b[13] = 2;
  assert (stop_after (b, c.length[0]) == PRODUCT_SNI_UNSUPPORTED);
  /* A non-handshake record before the ClientHello finished. */
  memcpy (b, c.bytes[0], c.length[0]); b[0] = 23;
  flow_t y; open_flow (&y, 4); send (&y, 0, b, c.length[0]);
  assert (!product_flow_sni (e (&y))->dtls);                           /* never a DTLS candidate: not a handshake start */
  product_flow_runtime_destroy (y.pool);
  open_flow (&y, 4); send (&y, 0, f.bytes[1], f.length[1]);
  send (&y, 0, b, c.length[0]);
  assert (product_flow_sni (e (&y))->stop == PRODUCT_SNI_UNSUPPORTED);
  product_flow_runtime_destroy (y.pool);
  /* The ClientHello's own declared length above the reserved storage. */
  memcpy (b, c.bytes[0], c.length[0]); b[13 + 1] = 0x01;   /* length 0x01xxxx */
  assert (stop_after (b, c.length[0]) == PRODUCT_SNI_BYTE_BUDGET);
  /* Packet budget: endless fragments of nothing new. */
  open_flow (&y, 4);
  for (unsigned i = 0; i < PRODUCT_SNI_MAX_PACKETS; ++i) send (&y, 0, f.bytes[1], f.length[1]);
  assert (product_flow_sni (e (&y))->stop == PRODUCT_SNI_PACKET_BUDGET && !product_flow_sni (e (&y))->result);
  product_flow_runtime_destroy (y.pool);
  /* Reply-direction datagrams (HelloVerifyRequest, ServerHello) never feed the client's hello. */
  open_flow (&y, 4);
  send (&y, 0, f.bytes[1], f.length[1]);
  send (&y, 1, f.bytes[0], f.length[0]);
  assert (!product_flow_sni (e (&y))->result && !product_flow_sni (e (&y))->stop);
  product_flow_runtime_destroy (y.pool);
}

static void quic_and_other_udp_are_unchanged (void)
{
  flow_t x; open_flow (&x, 4);
  static const uint8_t opaque[] = "not a handshake";
  send (&x, 0, opaque, sizeof (opaque));
  assert (!product_flow_sni (e (&x))->dtls);
  product_flow_runtime_destroy (x.pool);
}

static product_skimg2_handle_t *build_dtls_sni_skimg2 (const char *rev_dom)
{
  size_t dom_len = strlen (rev_dom);
  uint8_t pred[32];
  memset (pred, 0, sizeof (pred));
  /* Rule 0: AND(DOMAIN_SET(0), APP_PROTOCOL(DTLS bit)) -> DROP
   * Rule 1: AND(SNI_ABSENT, APP_PROTOCOL(DTLS bit)) -> DROP */
  uint32_t set0 = 0;
  uint16_t dtls_bit = (uint16_t) __builtin_ctzll (product_protocol_bit (1020));
  size_t p = 0;
  size_t r0_off = p;
  pred[p++] = SKIMG2_OP_AND;
  pred[p++] = 2;
  pred[p++] = SKIMG2_OP_DOMAIN_SET;
  memcpy (pred + p, &set0, 4); p += 4;
  pred[p++] = SKIMG2_OP_APP_PROTOCOL;
  memcpy (pred + p, &dtls_bit, 2); p += 2;
  size_t r0_len = p - r0_off;

  size_t r1_off = p;
  pred[p++] = SKIMG2_OP_AND;
  pred[p++] = 2;
  pred[p++] = SKIMG2_OP_SNI_ABSENT;
  pred[p++] = SKIMG2_OP_APP_PROTOCOL;
  memcpy (pred + p, &dtls_bit, 2); p += 2;
  size_t r1_len = p - r1_off;

  uint32_t pred_pad = (uint32_t) ((p + 7U) & ~7U);
  uint32_t str_pad = (uint32_t) ((dom_len + 7U) & ~7U);
  const uint32_t hdr_sz = 64, dir_sz = 9 * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += 80;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += pred_pad;
  uint32_t off_dom  = off; off += 16;
  uint32_t off_str  = off; off += str_pad;
  uint32_t off_svec = off; off += 8;
  uint32_t off_sids = off; off += 8;

  uint8_t *b = calloc (1, off); assert (b);
  skimg2_header_t h; memset (&h, 0, sizeof (h));
  memcpy (h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = 9;
  h.generation = 7;
  h.revision = 1;
  h.total_bytes = off;
  h.default_action_idx = 0; /* ALLOW */
  h.default_visibility_mask = 0x7;
  memcpy (b, &h, sizeof (h));

  skimg_section_desc_t d[9] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref,  8, 2,  4 },
    { SKIMG2_SEC_RULE,       0, off_rule, 80, 2, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, (uint32_t) p, (uint32_t) p, 1 },
    { SKIMG2_SEC_DOMAIN,     0, off_dom,  16, 1, 16 },
    { SKIMG2_SEC_STRINGS,    0, off_str,  (uint32_t) dom_len, (uint32_t) dom_len, 1 },
    { SKIMG2_SEC_SET_VEC,    0, off_svec,  8, 1,  8 },
    { SKIMG2_SEC_SET_IDS,    0, off_sids,  4, 1,  4 },
  };
  memcpy (b + hdr_sz, d, sizeof (d));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_UID, 0, 17, 0, 2 };
  memcpy (b + off_bind, &bind, sizeof (bind));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy (b + off_rref, rrefs, sizeof (rrefs));

  skimg2_rule_t rs[2]; memset (rs, 0, sizeof (rs));
  rs[0].rule_id = 401; rs[0].winner_rank = 0; rs[0].action_idx = 1;
  rs[0].pred_off = (uint32_t) r0_off; rs[0].pred_len = (uint16_t) r0_len;
  rs[0].position = SKIMG2_POS_POST; rs[0].mode = SKIMG2_MODE_ENFORCE; rs[0].reason_id = 401;
  rs[1].rule_id = 402; rs[1].winner_rank = 1; rs[1].action_idx = 1;
  rs[1].pred_off = (uint32_t) r1_off; rs[1].pred_len = (uint16_t) r1_len;
  rs[1].position = SKIMG2_POS_POST; rs[1].mode = SKIMG2_MODE_ENFORCE; rs[1].reason_id = 402;
  memcpy (b + off_rule, rs, sizeof (rs));

  skimg2_action_t acts[2]; memset (acts, 0, sizeof (acts));
  acts[0].access = SKIMG2_ACCESS_ALLOW;
  acts[1].access = SKIMG2_ACCESS_DROP;
  memcpy (b + off_act, acts, sizeof (acts));
  memcpy (b + off_pred, pred, p);

  skimg2_domain_t dom = { 0, (uint16_t) dom_len, SKIMG2_DOMAIN_FLAG_EXACT, 0, 0 };
  memcpy (b + off_dom, &dom, sizeof (dom));
  memcpy (b + off_str, rev_dom, dom_len);
  skimg2_set_vec_t svec = { 0, 1 };
  memcpy (b + off_svec, &svec, sizeof (svec));
  uint32_t sid = 0;
  memcpy (b + off_sids, &sid, sizeof (sid));

  uint32_t pcrc = product_skimg2_crc32c_bytes (b + 64, off - 64);
  memcpy (b + 48, &pcrc, 4);
  uint32_t hcrc = product_skimg2_crc32c_bytes (b, 64);
  memcpy (b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-dtls-XXXXXX";
  int fd = mkstemp (tmpl); assert (fd >= 0);
  assert (write (fd, b, off) == (ssize_t) off);
  assert (fchmod (fd, 0444) == 0);
  close (fd);
  free (b);
  product_skimg2_handle_t *out = NULL;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert (product_skimg2_map_path (tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &out, &err) == 1 && out != NULL);
  unlink (tmpl);
  return out;
}

static void policy_applies_sni_rules_to_dtls (void)
{
  /* Real OpenSSL DTLS ClientHello fixtures evaluated end-to-end against SKIMG002 */
  capture_t c = load ("dtls12_named");
  flow_t x; open_flow (&x, 4);
  send (&x, 0, c.bytes[0], c.length[0]);
  const product_sni_state_t *sni = product_flow_sni (e (&x));
  const product_lpi_state_t *lpi = product_flow_lpi (e (&x));
  assert (sni->result == PRODUCT_SNI_NAME && sni->dtls);
  assert (lpi->protocols & product_protocol_bit (1020));

  /* Reverse labels of sni->name (e.g. "dtls.example.test" -> "test.example.dtls") */
  char rev[256];
  size_t rpos = 0;
  size_t slen = strlen (sni->name);
  const char *end = sni->name + slen;
  while (end > sni->name)
    {
      const char *dot = end;
      while (dot > sni->name && dot[-1] != '.') --dot;
      size_t llen = (size_t) (end - dot);
      if (rpos) rev[rpos++] = '.';
      memcpy (rev + rpos, dot, llen);
      rpos += llen;
      end = (dot > sni->name) ? dot - 1 : sni->name;
    }
  rev[rpos] = '\0';

  product_skimg2_handle_t *img = build_dtls_sni_skimg2 (rev);

  /* 1. Matching DTLS SNI hits rule 401 (DROP) */
  product_skimg2_packet_t pkt; memset (&pkt, 0, sizeof (pkt));
  pkt.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_UID, 17 };
  pkt.subject_count = 1;
  pkt.family = 4; pkt.protocol = 17; pkt.position = SKIMG2_POS_ALL;
  pkt.protocol_set = lpi->protocols; pkt.protocol_set_known = 1;
  pkt.sni_result = sni->result;
  pkt.domain = sni->name; pkt.domain_len = slen; pkt.domain_available = 1;
  product_skimg2_eval_result_t res;
  product_skimg2_eval (img, &pkt, &res);
  assert (res.matched && res.rule_id == 401 && res.action.access == SKIMG2_ACCESS_DROP);

  /* 2. Different domain does NOT match rule 401 or rule 402 (default ALLOW) */
  pkt.domain = "other.example.test"; pkt.domain_len = 18;
  product_skimg2_eval (img, &pkt, &res);
  assert (!res.matched && res.action.access == SKIMG2_ACCESS_ALLOW);

  /* 3. DTLS ClientHello with NO SNI hits rule 402 (SNI_ABSENT + DTLS -> DROP) */
  product_flow_runtime_destroy (x.pool);
  capture_t no_sni = load ("dtls12_noname");
  open_flow (&x, 4);
  send (&x, 0, no_sni.bytes[0], no_sni.length[0]);
  sni = product_flow_sni (e (&x));
  lpi = product_flow_lpi (e (&x));
  assert (sni->result == PRODUCT_SNI_ABSENT && sni->dtls);
  pkt.protocol_set = lpi->protocols; pkt.protocol_set_known = 1;
  pkt.sni_result = sni->result;
  pkt.domain = NULL; pkt.domain_len = 0; pkt.domain_available = 0;
  product_skimg2_eval (img, &pkt, &res);
  assert (res.matched && res.rule_id == 402 && res.action.access == SKIMG2_ACCESS_DROP);

  /* 4. Non-DTLS UDP packet with SNI_ABSENT must NOT match DTLS rule 402 */
  pkt.protocol_set = 0;
  product_skimg2_eval (img, &pkt, &res);
  assert (!res.matched && res.action.access == SKIMG2_ACCESS_ALLOW);

  product_skimg2_release (img);
  product_flow_runtime_destroy (x.pool);
}

int main (int argc, char **argv)
{
  assert (argc == 2); fixtures = argv[1];
  assert (!product_lpi_init ());
  real_hello_publishes_the_name_and_dtls ();
  fragments_in_any_order_and_retransmitted ();
  malformed_conflicting_and_budgets ();
  quic_and_other_udp_are_unchanged ();
  policy_applies_sni_rules_to_dtls ();
  puts ("DTLS ClientHello SNI PASS");
  return 0;
}
