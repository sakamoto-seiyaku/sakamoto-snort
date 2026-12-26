/* SPDX-License-Identifier: AGPL-3.0-only */
/* Included after the source-linked production owner target policy functions. */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static product_packet_graph_dns_bank_t dns_bank;
static product_skimg2_handle_t *skimg2_handle;
static uint64_t current_revision;
static uint64_t current_hash;
static product_policy_snapshot_t snapshot;
static vlib_main_t vm = {.thread_index = 1};
static product_flow_runtime_t *pool;
static product_packet_lease_t lease;
static product_flow_entry_observation_t observation;
static uint32_t sequences[2];

static uint32_t http_crc32c(const uint8_t *d, size_t n)
{
  uint32_t c = UINT32_MAX;
  for (size_t i = 0; i < n; ++i) {
    c ^= d[i];
    for (unsigned b = 0; b < 8; ++b)
      c = (c >> 1) ^ ((c & 1u) ? 0x82f63b78u : 0u);
  }
  return ~c;
}

static void rules(unsigned action, int allowlist)
{
  if (skimg2_handle) {
    product_skimg2_release(skimg2_handle);
    skimg2_handle = NULL;
  }
  ++current_revision;
  const char *rev_dom = allowlist ? "test.allowed" : "test.blocked";
  size_t dom_len = strlen(rev_dom);
  uint8_t pred[32];
  memset(pred, 0, sizeof(pred));
  uint32_t set0 = 0;
  /* Rule 0: DOMAIN_SET(0) (5 bytes) */
  pred[0] = SKIMG2_OP_DOMAIN_SET;
  memcpy(pred + 1, &set0, 4);
  /* Rule 1 (when allowlist): APP_PROTO(bit 1 = HTTP, 2-byte u16 operand) (3 bytes) */
  uint16_t http_bit = 1;
  pred[5] = SKIMG2_OP_APP_PROTOCOL;
  memcpy(pred + 6, &http_bit, 2);
  uint32_t rule_count = allowlist ? 2U : 1U;
  uint32_t pred_len = allowlist ? 8U : 5U;
  uint32_t pred_pad = (pred_len + 7U) & ~7U;
  uint32_t str_pad = ((uint32_t)dom_len + 7U) & ~7U;

  const uint32_t hdr_sz = 64, dir_sz = 9 * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += rule_count * 40U;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += pred_pad;
  uint32_t off_dom  = off; off += 16;
  uint32_t off_str  = off; off += str_pad;
  uint32_t off_svec = off; off += 8;
  uint32_t off_sids = off; off += 8;

  uint8_t *b = calloc(1, off);
  assert(b != NULL);
  skimg2_header_t h;
  memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = 9;
  h.generation = 7;
  h.revision = current_revision;
  h.total_bytes = off;
  h.default_action_idx = 1; /* ALLOW */
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[9] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, rule_count * 4U, rule_count, 4 },
    { SKIMG2_SEC_RULE,       0, off_rule, rule_count * 40U, rule_count, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, pred_len, pred_len, 1 },
    { SKIMG2_SEC_DOMAIN,     0, off_dom,  16, 1, 16 },
    { SKIMG2_SEC_STRINGS,    0, off_str,  (uint32_t)dom_len, (uint32_t)dom_len, 1 },
    { SKIMG2_SEC_SET_VEC,    0, off_svec,  8, 1,  8 },
    { SKIMG2_SEC_SET_IDS,    0, off_sids,  4, 1,  4 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_APP, 0, sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_DEFAULT, 17), 0, rule_count };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy(b + off_rref, rrefs, rule_count * 4U);

  skimg2_rule_t rs[2];
  memset(rs, 0, sizeof(rs));
  rs[0].rule_id = 71; rs[0].winner_rank = 0;
  rs[0].action_idx = (action == PRODUCT_L4_POLICY_ACTION_DROP) ? 0 : 1;
  rs[0].pred_off = 0; rs[0].pred_len = 5;
  rs[0].position = SKIMG2_POS_POST; rs[0].mode = SKIMG2_MODE_ENFORCE; rs[0].reason_id = 9;
  rs[1].rule_id = 72; rs[1].winner_rank = 1;
  rs[1].action_idx = 0; /* DROP */
  rs[1].pred_off = 5; rs[1].pred_len = 3;
  rs[1].position = SKIMG2_POS_POST; rs[1].mode = SKIMG2_MODE_ENFORCE; rs[1].reason_id = 9;
  memcpy(b + off_rule, rs, rule_count * sizeof(skimg2_rule_t));

  skimg2_action_t acts[2];
  memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, pred_len);

  skimg2_domain_t dom = { 0, (uint16_t)dom_len, SKIMG2_DOMAIN_FLAG_EXACT, 0, 0 };
  memcpy(b + off_dom, &dom, sizeof(dom));
  memcpy(b + off_str, rev_dom, dom_len);
  skimg2_set_vec_t svec = { 0, 1 };
  memcpy(b + off_svec, &svec, sizeof(svec));
  uint32_t sid = 0;
  memcpy(b + off_sids, &sid, sizeof(sid));

  uint32_t pcrc = http_crc32c(b + 64, off - 64);
  memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = http_crc32c(b, 64);
  memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-http-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd);
  free(b);
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &skimg2_handle, &err) == 1
         && skimg2_handle != NULL);
  unlink(tmpl);
  current_hash = product_skimg2_snapshot_hash(skimg2_handle);
}

static void open_flow(unsigned port, int allowlist)
{
  memset(&dns_bank, 0, sizeof(dns_bank)); memset(&snapshot, 0, sizeof(snapshot));
  dns_bank.generation = 7;
  rules(allowlist ? PRODUCT_L4_POLICY_ACTION_ALLOW : PRODUCT_L4_POLICY_ACTION_DROP, allowlist);
  assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
  product_packet_graph_main.generation = 7;
  product_packet_graph_main.flow_pools[0] = pool;
  lease = (product_packet_lease_t){.policy_owner_ready = 1,
    .platform = {.uid = 17, .availability = PRODUCT_PLATFORM_UID_KNOWN,
      .direction = PRODUCT_PACKET_DIRECTION_OUTPUT,
      .provenance = PRODUCT_PACKET_PROVENANCE_ROOT_NFQUEUE},
    .facts = {.ip_family = 4, .protocol = 6, .l3_status = 1, .l4_status = 1,
      .source_port = 42000, .destination_port = port, .l4_header_length = 20,
      .tcp_flags = 2, .tcp_window = 65535, .tcp_sequence = 999,
      .transport_length = 20, .packet_length = 40}};
  lease.facts.source_address[0] = 10; lease.facts.destination_address[0] = 11;
  product_worker_layout_t layout = {1, 1};
  assert(!product_owner_assign(&layout, &lease.facts, &lease.assignment));
  product_flow_entry_packet_t input = {.facts = &lease.facts,
    .policy = {7, current_revision, current_hash}, .uid = 17, .timestamp = 1};
  assert(!product_flow_entry_observe(pool, &lease.assignment, &input, 0, &observation));
  assert(observation.entry);
  sequences[0] = 1000; sequences[1] = 5000; clock_us = 2;
}

static product_l4_policy_match_result_t packet(unsigned reply, const void *bytes, size_t length)
{
  product_packet_lease_t current = lease;
  product_packet_facts_t *f = &current.facts;
  if (reply) {
    memcpy(f->source_address, lease.facts.destination_address, 16);
    memcpy(f->destination_address, lease.facts.source_address, 16);
    f->source_port = lease.facts.destination_port; f->destination_port = lease.facts.source_port;
    current.platform.direction = PRODUCT_PACKET_DIRECTION_INPUT;
  }
  f->tcp_flags = 16; f->tcp_sequence = sequences[reply]; sequences[reply] += length;
  f->transport_length = 20 + length; f->packet_length = 40 + length;
  product_worker_layout_t layout = {1, 1};
  assert(!product_owner_assign(&layout, f, &current.assignment));
  product_flow_entry_packet_t input = {.facts = f, .policy = {7, current_revision, current_hash},
    .uid = 17, .timestamp = clock_us++};
  assert(!product_flow_entry_observe(pool, &current.assignment, &input, 0, &observation));
  assert(observation.entry);
  assert(!product_flow_entry_identify(pool, observation.slot, 7, observation.entry->incarnation,
    f, bytes, length));
  memset(&packet_buffer, 0, sizeof(packet_buffer));
  assert(20 + length <= sizeof(packet_buffer.data));
  if (length) memcpy(packet_buffer.data + 20, bytes, length);
  packet_buffer.current_length = 20 + length;
  snapshot = (product_policy_snapshot_t){.dns_bank = &dns_bank, .skimg2 = skimg2_handle,
    .identity = {7, current_revision, current_hash}, .position = PRODUCT_L4_POLICY_POSITION_POST,
    .flow_incarnation = observation.entry->incarnation,
    .ct = observation.tracker.facts, .protocols = product_flow_lpi (observation.entry)->protocols,
    .protocols_available = product_flow_lpi (observation.entry)->available, .sni_result = product_flow_sni (observation.entry)->result};
  product_l4_policy_match_result_t result = {0};
  product_skimg2_packet_scopes_t http_scopes = {0};
  int fresh_target = 0;
  if (!product_packet_graph_http_targets(&vm, 0, &current, &snapshot, &observation, &result,
        &http_scopes, &fresh_target))
    assert(!product_packet_graph_l4_view_evaluate(&product_packet_graph_main, &current, &snapshot, &result));
  return result;
}

static product_l4_policy_match_result_t send_text(const char *text)
{ return packet(0, text, strlen(text)); }
static product_flow_names_t names(void)
{
  product_flow_names_t result;
  product_flow_names(observation.entry, &result);
  return result;
}
static void close_flow(void)
{
  product_flow_runtime_destroy(pool); pool = NULL;
  if (skimg2_handle) {
    product_skimg2_release(skimg2_handle);
    skimg2_handle = NULL;
  }
}

static void pipeline(void)
{
  open_flow(8080, 0);
  /* Complete NoMatch is the unified policy default ALLOW. */
  assert(send_text("GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n").evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH);
  char heads[1024] = "";
  for (unsigned i = 0; i < 6; ++i)
    strcat(heads, i == 5 ? "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"
                         : "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n");
  product_l4_policy_match_result_t r = send_text(heads);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  product_flow_names_t n = names();
  assert(!strcmp(n.denied.name, "blocked.test") && n.denied_rule.winner == 71);
  assert(n.denied.index == 6 && n.denied_rule.policy_revision == current_revision);
  close_flow();
}

static void fragmented_request(void)
{
  open_flow(80, 0);
  const char head[] = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
  const size_t split = 26;
  assert(packet(0, head, split).evaluation == PRODUCT_L4_POLICY_EVALUATION_NO_MATCH);
  product_l4_policy_match_result_t r = packet(0, head + split, strlen(head) - split);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  product_flow_names_t first = names();
  assert(first.request_available && first.request.source == PRODUCT_TARGET_HTTP_HOST);
  assert(!strcmp(first.request.name, "blocked.test") && first.request.index == 0);
  sequences[0] = 1000; /* Replay the exact same TCP bytes, as an actual retransmission. */
  r = packet(0, head, strlen(head));
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  product_flow_names_t repeated = names();
  assert(repeated.request.index == first.request.index && repeated.denied.index == first.denied.index);
  close_flow();

  /* Neither split fast tokens nor extension methods may bypass Host policy
   * when the classifier runs out of packet attempts before the target. */
  const char *requests[] = {"PATCH / HTTP/1.1\r\nHost: blocked.test\r\n\r\n",
                            "PROPFIND / HTTP/1.1\r\nHost: blocked.test\r\n\r\n"};
  for (unsigned i = 0; i < sizeof requests / sizeof requests[0]; ++i) {
    open_flow(80, 0);
    for (const char *p = requests[i]; *p; ++p) r = packet(0, p, 1);
    assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
    assert(names().denied_rule.winner == 71);
    close_flow();
  }
}

static void stopped(void)
{
  open_flow(80, 1);
  assert(send_text("GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n").rule_id == 71);
  assert(send_text("GET / HTTP/1.1\r\nHost: allowed.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n").rule_id == 71);
  product_l4_policy_match_result_t r = send_text("GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 72);
  product_flow_names_t n = names();
  assert(!n.request_available && !strcmp(n.request.name, "allowed.test"));
  close_flow();
}

static void denial(void)
{
  open_flow(80, 0);
  assert(send_text("GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n").actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  product_l4_policy_match_result_t r = send_text("GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n");
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  product_flow_names_t n = names();
  assert(!strcmp(n.request.name, "allowed.test") && !strcmp(n.denied.name, "blocked.test"));
  uint64_t refused_revision = n.denied_rule.policy_revision;
  rules(PRODUCT_L4_POLICY_ACTION_ALLOW, 0);
  r = packet(1, NULL, 0);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW && r.rule_id == 71);
  assert(packet(0, NULL, 0).actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  n = names(); assert(n.denied_rule.policy_revision == refused_revision);
  /* Keep the cache and Flow intact across another revision. */
  rules(PRODUCT_L4_POLICY_ACTION_DROP, 0);
  r = packet(0, NULL, 0);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  close_flow();
}

static void socks(unsigned version)
{
  open_flow(1080, 0);
  product_l4_policy_match_result_t r;
  if (version == 5) {
    packet(0, "\x05\x01\x00", 3);
    packet(1, "\x05\x00", 2);
    const uint8_t request[] = {5,1,0,3,12,'b','l','o','c','k','e','d','.','t','e','s','t',0,80};
    r = packet(0, request, sizeof(request));
  } else {
    const uint8_t request[] = {4,1,0,80,0,0,0,9,0,'b','l','o','c','k','e','d','.','t','e','s','t',0};
    r = packet(0, request, sizeof(request));
  }
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  product_flow_names_t n = names();
  assert(!strcmp(n.denied.name, "blocked.test") && n.denied.port == 80);
  assert(n.denied.source == (version == 5 ? PRODUCT_TARGET_SOCKS5 : PRODUCT_TARGET_SOCKS4));
  assert(packet(1, NULL, 0).actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  rules(PRODUCT_L4_POLICY_ACTION_ALLOW, 0);
  assert(packet(0, NULL, 0).actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  close_flow();
}

static void root_orphan_retransmit(void)
{
  open_flow(8080, 0);
  const char head[] = "GET / HTTP/1.1\r\nHost: blocked.test\r\n\r\n";
  product_l4_policy_match_result_t r = send_text(head);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  assert(observation.entry->uid == 17 && observation.entry->http.has_denied);

  /* Orphan TCP retransmission after process exit/kill: Root NFQUEUE OUTPUT,
   * non-SYN, no NFQA_UID (uid_known == 0). Must hydrate owner UID=17 from the
   * live ORIG FlowEntry and stay DROP rather than falling back to UNKNOWN_UID
   * default ALLOW or overwriting flow attribution. */
  product_packet_lease_t orphan = lease;
  orphan.platform.uid = 0;
  orphan.platform.availability = 0;
  orphan.facts.tcp_flags = 16; /* ACK, non-SYN */
  orphan.facts.tcp_sequence = 1000;
  orphan.facts.transport_length = 20 + strlen(head);
  orphan.facts.packet_length = 40 + strlen(head);
  product_worker_layout_t layout = {1, 1};
  assert(!product_owner_assign(&layout, &orphan.facts, &orphan.assignment));

  /* Negative guards before hydrating the real orphan packet: */
  /* 1. Fresh TCP SYN on same 4-tuple must NOT inherit old UID. */
  product_packet_lease_t syn_probe = orphan;
  syn_probe.facts.tcp_flags = 2;
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &syn_probe, 7));
  assert(!(syn_probe.platform.availability & PRODUCT_PLATFORM_UID_KNOWN));
  /* 2. VPN provenance must NOT use Root orphan hydration. */
  product_packet_lease_t vpn_probe = orphan;
  vpn_probe.platform.provenance = PRODUCT_PACKET_PROVENANCE_VPN_TUN;
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &vpn_probe, 7));
  assert(!(vpn_probe.platform.availability & PRODUCT_PLATFORM_UID_KNOWN));
  /* 3. UDP packet must NOT use TCP orphan hydration. */
  product_packet_lease_t udp_probe = orphan;
  udp_probe.facts.protocol = 17;
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &udp_probe, 7));
  /* 4. INPUT / REPLY direction must NOT hydrate owner UID. */
  product_packet_lease_t reply_probe = orphan;
  reply_probe.platform.direction = PRODUCT_PACKET_DIRECTION_INPUT;
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &reply_probe, 7));
  /* 5. Wrong generation must NOT hydrate. */
  product_packet_lease_t gen_probe = orphan;
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &gen_probe, 8));

  /* Now hydrate the genuine Root orphan TCP retransmission and evaluate. */
  (void) product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &orphan, 7);
  product_flow_entry_packet_t input = {
    .facts = &orphan.facts,
    .policy = {7, current_revision, current_hash},
    .uid = (orphan.platform.availability & PRODUCT_PLATFORM_UID_KNOWN)
      ? orphan.platform.uid : PRODUCT_FLOW_ENTRY_UID_UNKNOWN,
    .timestamp = clock_us++,
  };
  assert(!product_flow_entry_observe(pool, &orphan.assignment, &input, 0, &observation));
  assert(observation.entry);
  assert(!product_flow_entry_identify(pool, observation.slot, 7, observation.entry->incarnation,
    &orphan.facts, (const uint8_t *)head, strlen(head)));
  memset(&packet_buffer, 0, sizeof(packet_buffer));
  memcpy(packet_buffer.data + 20, head, strlen(head));
  packet_buffer.current_length = 20 + strlen(head);
  snapshot = (product_policy_snapshot_t){.dns_bank = &dns_bank, .skimg2 = skimg2_handle,
    .identity = {7, current_revision, current_hash}, .position = PRODUCT_L4_POLICY_POSITION_POST,
    .flow_incarnation = observation.entry->incarnation,
    .ct = observation.tracker.facts, .protocols = product_flow_lpi (observation.entry)->protocols,
    .protocols_available = product_flow_lpi (observation.entry)->available, .sni_result = product_flow_sni (observation.entry)->result};
  memset(&r, 0, sizeof(r));
  product_skimg2_packet_scopes_t http_scopes = {0};
  int fresh_target = 0;
  if (!product_packet_graph_http_targets(&vm, 0, &orphan, &snapshot, &observation, &r,
        &http_scopes, &fresh_target))
    assert(!product_packet_graph_l4_view_evaluate(&product_packet_graph_main, &orphan, &snapshot, &r));
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP && r.rule_id == 71);
  assert((orphan.platform.availability & PRODUCT_PLATFORM_UID_KNOWN) && orphan.platform.uid == 17);
  assert(observation.entry->uid == 17);

  /* 6. Expired flow must NOT hydrate UID. */
  uint64_t saved_clock = clock_us;
  assert(!product_flow_runtime_set_deadline(pool, observation.slot, 7, observation.entry->incarnation,
    1000000, PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED));
  clock_us = 1000001;
  product_packet_lease_t expired_probe = lease;
  expired_probe.platform.uid = 0;
  expired_probe.platform.availability = 0;
  expired_probe.facts.tcp_flags = 16;
  assert(!product_owner_assign(&layout, &expired_probe.facts, &expired_probe.assignment));
  assert(!product_packet_graph_hydrate_root_orphan_tcp_uid(&vm, &expired_probe, 7));
  clock_us = saved_clock;
  close_flow();
}

static void build_multi_target_skimg2(int case_mode)
{
  /* case_mode:
   *  0 (Case A): rank 0 SHADOW DROP on shadow.test (id=81, name="http-shadow-watch")
   *  1 (Case B): rank 0 ENFORCE ALLOW on allow.test (id=82), rank 1 SHADOW DROP on shadow.test (id=81)
   *  2 (Case C): rank 0 SHADOW DROP on shadow.test (id=81), rank 1 ENFORCE DROP on blocked.test (id=83) */
  if (skimg2_handle) {
    product_skimg2_release(skimg2_handle);
    skimg2_handle = NULL;
  }
  ++current_revision;
  /* Reversed labels sorted lexicographically:
   *  "test.allow" (set 0), "test.blocked" (set 1), "test.shadow" (set 2) */
  const char *d0 = "test.allow";
  const char *d1 = "test.blocked";
  const char *d2 = "test.shadow";
  uint32_t l0 = (uint32_t)strlen(d0), l1 = (uint32_t)strlen(d1), l2 = (uint32_t)strlen(d2);
  uint32_t str_len = l0 + l1 + l2;
  uint32_t str_pad = (str_len + 7U) & ~7U;

  const char *rname = "http-shadow-watch";
  uint32_t rn_len = (uint32_t)strlen(rname);
  uint32_t rn_pad = (rn_len + 7U) & ~7U;

  uint8_t pred[16];
  memset(pred, 0, sizeof(pred));
  uint32_t s0 = 0, s1 = 1, s2 = 2;
  uint32_t rule_count = (case_mode == 0) ? 1U : 2U;
  uint32_t pred_len = rule_count * 5U;
  uint32_t pred_pad = (pred_len + 7U) & ~7U;

  skimg2_rule_t rs[2];
  memset(rs, 0, sizeof(rs));
  if (case_mode == 0) {
    pred[0] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 1, &s2, 4);
    rs[0].rule_id = 81; rs[0].winner_rank = 0; rs[0].action_idx = 0;
    rs[0].pred_off = 0; rs[0].pred_len = 5;
    rs[0].position = SKIMG2_POS_POST; rs[0].mode = SKIMG2_MODE_SHADOW; rs[0].reason_id = 81;
    rs[0].name_off = 0; rs[0].name_len = (uint16_t)rn_len;
  } else if (case_mode == 1) {
    pred[0] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 1, &s0, 4);
    pred[5] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 6, &s2, 4);
    rs[0].rule_id = 82; rs[0].winner_rank = 0; rs[0].action_idx = 1;
    rs[0].pred_off = 0; rs[0].pred_len = 5;
    rs[0].position = SKIMG2_POS_POST; rs[0].mode = SKIMG2_MODE_ENFORCE; rs[0].reason_id = 82;
    rs[1].rule_id = 81; rs[1].winner_rank = 1; rs[1].action_idx = 0;
    rs[1].pred_off = 5; rs[1].pred_len = 5;
    rs[1].position = SKIMG2_POS_POST; rs[1].mode = SKIMG2_MODE_SHADOW; rs[1].reason_id = 81;
    rs[1].name_off = 0; rs[1].name_len = (uint16_t)rn_len;
  } else {
    pred[0] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 1, &s2, 4);
    pred[5] = SKIMG2_OP_DOMAIN_SET; memcpy(pred + 6, &s1, 4);
    rs[0].rule_id = 81; rs[0].winner_rank = 0; rs[0].action_idx = 0;
    rs[0].pred_off = 0; rs[0].pred_len = 5;
    rs[0].position = SKIMG2_POS_POST; rs[0].mode = SKIMG2_MODE_SHADOW; rs[0].reason_id = 81;
    rs[0].name_off = 0; rs[0].name_len = (uint16_t)rn_len;
    rs[1].rule_id = 83; rs[1].winner_rank = 1; rs[1].action_idx = 0;
    rs[1].pred_off = 5; rs[1].pred_len = 5;
    rs[1].position = SKIMG2_POS_POST; rs[1].mode = SKIMG2_MODE_ENFORCE; rs[1].reason_id = 83;
    rs[1].name_off = rn_len; rs[1].name_len = 0;
  }

  const uint32_t hdr_sz = 64, dir_sz = 10 * 32;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 24;
  uint32_t off_rref = off; off += 8;
  uint32_t off_rule = off; off += rule_count * 40U;
  uint32_t off_act  = off; off += 48;
  uint32_t off_pred = off; off += pred_pad;
  uint32_t off_dom  = off; off += 3 * 16;
  uint32_t off_str  = off; off += str_pad;
  uint32_t off_svec = off; off += 3 * 8;
  uint32_t off_sids = off; off += 16;
  uint32_t off_rnam = off; off += rn_pad;

  uint8_t *b = calloc(1, off);
  assert(b != NULL);
  skimg2_header_t h;
  memset(&h, 0, sizeof(h));
  memcpy(h.magic, "SKIMG002", 8);
  h.format_version = SKIMG2_VERSION;
  h.section_count = 10;
  h.generation = 7;
  h.revision = current_revision;
  h.total_bytes = off;
  h.default_action_idx = 1;
  h.default_visibility_mask = 0x7;
  memcpy(b, &h, sizeof(h));

  skimg_section_desc_t d[10] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 24, 1, 24 },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, rule_count * 4U, rule_count, 4 },
    { SKIMG2_SEC_RULE,       0, off_rule, rule_count * 40U, rule_count, 40 },
    { SKIMG2_SEC_ACTION,     0, off_act,  48, 2, 24 },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, pred_len, pred_len, 1 },
    { SKIMG2_SEC_DOMAIN,     0, off_dom,  3 * 16, 3, 16 },
    { SKIMG2_SEC_STRINGS,    0, off_str,  str_len, str_len, 1 },
    { SKIMG2_SEC_SET_VEC,    0, off_svec, 3 * 8, 3, 8 },
    { SKIMG2_SEC_SET_IDS,    0, off_sids, 3 * 4, 3, 4 },
    { SKIMG2_SEC_RULE_NAMES, 0, off_rnam, rn_len, rn_len, 1 },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  skimg2_bind_t bind = { SKIMG2_SUBJECT_APP, 0, sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_DEFAULT, 17), 0, rule_count };
  memcpy(b + off_bind, &bind, sizeof(bind));
  uint32_t rrefs[2] = { 0, 1 };
  memcpy(b + off_rref, rrefs, rule_count * 4U);
  memcpy(b + off_rule, rs, rule_count * sizeof(skimg2_rule_t));

  skimg2_action_t acts[2];
  memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));
  memcpy(b + off_pred, pred, pred_len);

  skimg2_domain_t doms[3] = {
    { 0,       (uint16_t)l0, SKIMG2_DOMAIN_FLAG_EXACT, 0, 0 },
    { l0,      (uint16_t)l1, SKIMG2_DOMAIN_FLAG_EXACT, 1, 0 },
    { l0 + l1, (uint16_t)l2, SKIMG2_DOMAIN_FLAG_EXACT, 2, 0 },
  };
  memcpy(b + off_dom, doms, sizeof(doms));
  memcpy(b + off_str, d0, l0);
  memcpy(b + off_str + l0, d1, l1);
  memcpy(b + off_str + l0 + l1, d2, l2);
  skimg2_set_vec_t svecs[3] = { { 0, 1 }, { 1, 1 }, { 2, 1 } };
  memcpy(b + off_svec, svecs, sizeof(svecs));
  uint32_t sids[3] = { 0, 1, 2 };
  memcpy(b + off_sids, sids, sizeof(sids));
  memcpy(b + off_rnam, rname, rn_len);

  uint32_t pcrc = http_crc32c(b + 64, off - 64);
  memcpy(b + 48, &pcrc, 4);
  uint32_t hcrc = http_crc32c(b, 64);
  memcpy(b + 44, &hcrc, 4);

  char tmpl[] = "/tmp/skimg2-http-sh-XXXXXX";
  int fd = mkstemp(tmpl);
  assert(fd >= 0);
  assert(write(fd, b, off) == (ssize_t)off);
  assert(fchmod(fd, 0444) == 0);
  close(fd);
  free(b);
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  assert(product_skimg2_map_path(tmpl, PRODUCT_SKIMG2_DEFAULT_MAX_BYTES, &skimg2_handle, &err) == 1
         && skimg2_handle != NULL);
  unlink(tmpl);
  current_hash = product_skimg2_snapshot_hash(skimg2_handle);
}

static void pipelined_shadow_merge(void)
{
  /* Case A: Target 1 SHADOW DROP (id=81, name="http-shadow-watch") + Target 2 NO_MATCH
   * -> stream merge MUST preserve Target 1's SHADOW attribution and rule name! */
  open_flow(8080, 0);
  build_multi_target_skimg2(0);
  product_l4_policy_match_result_t r = send_text(
    "GET /a HTTP/1.1\r\nHost: shadow.test\r\n\r\n"
    "GET /b HTTP/1.1\r\nHost: other.test\r\n\r\n");
  assert(r.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  assert(r.rule_id == 81 && r.mode == SKIMG2_MODE_SHADOW);
  assert(r.action == PRODUCT_L4_POLICY_ACTION_DROP && r.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(r.skimg2_shadow_count == 1);
  const char *rname = NULL;
  uint16_t rlen = 0;
  assert(product_skimg2_rule_name(skimg2_handle, r.rule_index, &rname, &rlen) == 1);
  assert(rlen == strlen("http-shadow-watch") && memcmp(rname, "http-shadow-watch", rlen) == 0);
  close_flow();

  /* Case B: Target 1 high-priority ENFORCE ALLOW (rank 0, id=82) + Target 2 low-priority SHADOW (rank 1, id=81)
   * -> stream merge MUST keep Target 1's ENFORCE ALLOW (no priority inversion) while keeping shadow_count > 0! */
  open_flow(8080, 0);
  build_multi_target_skimg2(1);
  r = send_text(
    "GET /a HTTP/1.1\r\nHost: allow.test\r\n\r\n"
    "GET /b HTTP/1.1\r\nHost: shadow.test\r\n\r\n");
  assert(r.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  assert(r.rule_id == 82 && r.mode == SKIMG2_MODE_ENFORCE);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(r.skimg2_shadow_count == 1 && r.skimg2_shadow_rule_id == 81);
  close_flow();

  /* Case C: Target 1 high-priority SHADOW (rank 0, id=81) + Target 2 low-priority ENFORCE DROP (rank 1, id=83)
   * -> stream merge MUST DROP immediately and attribute to Target 2 (id=83)! */
  open_flow(8080, 0);
  build_multi_target_skimg2(2);
  r = send_text(
    "GET /a HTTP/1.1\r\nHost: shadow.test\r\n\r\n"
    "GET /b HTTP/1.1\r\nHost: blocked.test\r\n\r\n");
  assert(r.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  assert(r.rule_id == 83 && r.mode == SKIMG2_MODE_ENFORCE);
  assert(r.actual_action == PRODUCT_L4_POLICY_ACTION_DROP);
  assert(r.skimg2_shadow_count == 1 && r.skimg2_shadow_rule_id == 81);
  close_flow();

  /* Case D: 6 pipelined HTTP requests crossing PRODUCT_HTTP_PENDING multi-batch
   * (triggers product_flow_http_resume): Target 1 SHADOW DROP (id=81, name="http-shadow-watch")
   * followed by 5 NO_MATCH targets -> cross-batch merge MUST preserve Target 1 SHADOW! */
  open_flow(8080, 0);
  build_multi_target_skimg2(0);
  char multi_batch[1024] = "GET /0 HTTP/1.1\r\nHost: shadow.test\r\n\r\n";
  for (unsigned i = 1; i < 6; ++i)
    strcat(multi_batch, "GET /x HTTP/1.1\r\nHost: other.test\r\n\r\n");
  r = send_text(multi_batch);
  assert(r.evaluation == PRODUCT_L4_POLICY_EVALUATION_MATCH);
  assert(r.rule_id == 81 && r.mode == SKIMG2_MODE_SHADOW);
  assert(r.action == PRODUCT_L4_POLICY_ACTION_DROP && r.actual_action == PRODUCT_L4_POLICY_ACTION_ALLOW);
  assert(r.skimg2_shadow_count == 1 && r.skimg2_shadow_rule_id == 81);
  rname = NULL;
  rlen = 0;
  assert(product_skimg2_rule_name(skimg2_handle, r.rule_index, &rname, &rlen) == 1);
  assert(rlen == strlen("http-shadow-watch") && memcmp(rname, "http-shadow-watch", rlen) == 0);
  close_flow();
}

int main(int argc, char **argv)
{
  assert(argc == 2);
  assert(!product_lpi_init());
  if (!strcmp(argv[1], "pipeline") || !strcmp(argv[1], "all")) { pipeline(); pipelined_shadow_merge(); }
  if (!strcmp(argv[1], "stopped") || !strcmp(argv[1], "all")) stopped();
  if (!strcmp(argv[1], "denial") || !strcmp(argv[1], "all")) denial();
  if (!strcmp(argv[1], "root_orphan") || !strcmp(argv[1], "all")) root_orphan_retransmit();
  if (!strcmp(argv[1], "all")) { fragmented_request(); socks(4); socks(5); }
  puts("HTTP/SOCKS real Flow + target policy integration PASS");
  return 0;
}
