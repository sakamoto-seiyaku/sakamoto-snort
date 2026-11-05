/* SPDX-License-Identifier: Apache-2.0 */
/* Included after the source-linked production owner target policy functions. */
static product_packet_graph_l4_policy_bank_t bank;
static product_policy_cache_t cache;
static product_policy_snapshot_t snapshot;
static vlib_main_t vm = {.thread_index = 1};
static product_flow_runtime_t *pool;
static product_packet_lease_t lease;
static product_flow_entry_observation_t observation;
static uint32_t sequences[2];
static uint64_t clock_us;

static void rules(unsigned action, int allowlist)
{
  const uint8_t domain[] = {PRODUCT_EXPRESSION_DOMAIN_LIST, 0};
  const uint8_t http[] = {PRODUCT_EXPRESSION_APPLICATION_PROTOCOL, 0xea, 0x03, 0, 0};
  product_l4_policy_rule_t r[2] = {{.rule_id = 71, .reason_id = 9, .uid = 17, .action = action,
    .network_context_id = UINT32_MAX, .ifindex = UINT32_MAX,
    .source_port_last = 65535, .destination_port_last = 65535,
    .expression_length = sizeof(domain)}};
  memcpy(r[0].expression, domain, sizeof(domain));
  memcpy(r[0].name, "target rule", 12);
  r[1] = r[0]; r[1].rule_id = 72; r[1].action = PRODUCT_L4_POLICY_ACTION_DROP;
  r[1].priority = 1000; r[1].expression_length = sizeof(http);
  memcpy(r[1].expression, http, sizeof(http));
  assert(!product_l4_policy_compile(&bank.view, r, allowlist ? 2 : 1));
  ++bank.revision; bank.snapshot_hash = bank.revision + 100;
}

static void open_flow(unsigned port, int allowlist)
{
  memset(&bank, 0, sizeof(bank)); memset(&snapshot, 0, sizeof(snapshot));
  memset(&cache, 0, sizeof(cache));
  sakamoto_product_domains_t domains = {.list_count = 1, .entry_count = 1};
  const char *name = allowlist ? "allowed.test" : "blocked.test";
  domains.entries[0].length = strlen(name);
  memcpy(domains.entries[0].name, name, strlen(name));
  assert(!product_domains_build(&domains, &bank.domains));
  bank.generation = 7;
  rules(allowlist ? PRODUCT_L4_POLICY_ACTION_ALLOW : PRODUCT_L4_POLICY_ACTION_DROP, allowlist);
  assert(!product_flow_runtime_create(&pool, 0, 1, 7, 1));
  product_packet_graph_main.generation = 7;
  product_packet_graph_main.flow_pools[0] = pool;
  lease = (product_packet_lease_t){.policy_owner_ready = 1,
    .platform = {.uid = 17, .availability = PRODUCT_PLATFORM_UID_KNOWN,
      .direction = PRODUCT_PACKET_DIRECTION_OUTPUT},
    .facts = {.ip_family = 4, .protocol = 6, .l3_status = 1, .l4_status = 1,
      .source_port = 42000, .destination_port = port, .l4_header_length = 20,
      .tcp_flags = 2, .tcp_window = 65535, .tcp_sequence = 999,
      .transport_length = 20, .packet_length = 40}};
  lease.facts.source_address[0] = 10; lease.facts.destination_address[0] = 11;
  product_worker_layout_t layout = {1, 1};
  assert(!product_owner_assign(&layout, &lease.facts, &lease.assignment));
  product_flow_entry_packet_t input = {.facts = &lease.facts,
    .policy = {7, bank.revision, bank.snapshot_hash}, .uid = 17, .timestamp = 1};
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
  product_flow_entry_packet_t input = {.facts = f, .policy = {7, bank.revision, bank.snapshot_hash},
    .uid = 17, .timestamp = clock_us++};
  assert(!product_flow_entry_observe(pool, &current.assignment, &input, 0, &observation));
  assert(observation.entry);
  assert(!product_flow_entry_identify(pool, observation.slot, 7, observation.entry->incarnation,
    f, bytes, length));
  memset(&packet_buffer, 0, sizeof(packet_buffer));
  assert(20 + length <= sizeof(packet_buffer.data));
  if (length) memcpy(packet_buffer.data + 20, bytes, length);
  packet_buffer.current_length = 20 + length;
  snapshot = (product_policy_snapshot_t){.bank = &bank,
    .identity = {7, bank.revision, bank.snapshot_hash}, .position = PRODUCT_L4_POLICY_POSITION_POST,
    .cache = &cache, .flow_incarnation = observation.entry->incarnation,
    .ct = observation.tracker.facts, .protocols = observation.entry->lpi.protocols,
    .protocols_available = observation.entry->lpi.available, .sni_result = observation.entry->sni.result};
#ifdef SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  product_l4_policy_prepared_query_t prepared = {0};
  snapshot.prepared_query = &prepared;
#endif
  product_l4_policy_match_result_t result = {0};
  if (!product_packet_graph_http_targets(&vm, 0, &current, &snapshot, &observation, &result))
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
  product_domains_destroy(bank.domains);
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
  assert(n.denied.index == 6 && n.denied_rule.policy_revision == bank.revision);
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

int main(int argc, char **argv)
{
  assert(argc == 2);
  assert(!product_lpi_init());
  if (!strcmp(argv[1], "pipeline") || !strcmp(argv[1], "all")) pipeline();
  if (!strcmp(argv[1], "stopped") || !strcmp(argv[1], "all")) stopped();
  if (!strcmp(argv[1], "denial") || !strcmp(argv[1], "all")) denial();
  if (!strcmp(argv[1], "all")) { fragmented_request(); socks(4); socks(5); }
  puts("HTTP/SOCKS real Flow + target policy integration PASS");
  return 0;
}
