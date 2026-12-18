#include "sakamoto_product_abi.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int sakamoto_test_request_available;
extern int sakamoto_test_reply_available;
extern int sakamoto_test_send_calls;
extern int sakamoto_test_send_invalid_id_calls;
extern int sakamoto_test_omit_callback;
extern int sakamoto_test_ctx_alloc_error;
extern int sakamoto_test_connect_error;
extern int sakamoto_test_alloc_message;
extern int sakamoto_test_send_error;
extern int sakamoto_test_callback_error;
extern int sakamoto_test_null_reply;
extern int sakamoto_test_reply_retval;
extern int sakamoto_test_disconnect_error;
extern int sakamoto_test_diagnostics_mode;
extern int sakamoto_test_diagnostics_calls;
extern int sakamoto_test_network_send_calls;
extern int sakamoto_test_network_omit_callback;
extern int sakamoto_test_network_send_error;
extern int sakamoto_test_context_count;
extern int sakamoto_test_live_messages;
extern int sakamoto_test_rule_config_mode;
extern int sakamoto_test_rule_config_calls;
extern int sakamoto_test_root_stop_mode;
extern int sakamoto_test_root_stop_calls;
extern int sakamoto_test_diagnostics_mode;
extern int sakamoto_test_diagnostics_calls;
static sakamoto_product_session_t **current_session;
static int expect_retired(sakamoto_product_session_t *session);

static void
reset_faults (void)
{
  sakamoto_test_ctx_alloc_error = 0;
  sakamoto_test_connect_error = 0;
  sakamoto_test_alloc_message = 0;
  sakamoto_test_send_error = 0;
  sakamoto_test_callback_error = 0;
  sakamoto_test_null_reply = 0;
  sakamoto_test_reply_retval = 0;
  sakamoto_test_disconnect_error = 0;
  sakamoto_test_omit_callback = 0;
  sakamoto_test_network_omit_callback = 0;
  sakamoto_test_network_send_error = 0;
  sakamoto_test_root_stop_mode = 0;
  sakamoto_test_rule_config_mode = 0;
  sakamoto_test_diagnostics_mode = 0;
  // Transport dispatch failures now retire the session. Each independent
  // fault case starts with a new handle instead of reusing retired callbacks.
  if (current_session && *current_session) {
    int stops_before_close = sakamoto_test_root_stop_calls;
    if (sakamoto_product_session_destroy(*current_session)) abort();
    if (stops_before_close != sakamoto_test_root_stop_calls) {
      fprintf(stderr, "ordinary session close stopped the runtime\n");
      abort();
    }
    const char socket_path[] = "/tmp/unused-vapi-callback-contract.sock";
    sakamoto_product_bytes_t path = {(const uint8_t *)socket_path, sizeof(socket_path) - 1};
    sakamoto_product_status_t status;
    if (sakamoto_product_session_connect(path, 77, current_session, &status)) abort();
  }
}

static int
expect_connect_code (sakamoto_product_bytes_t path, uint32_t expected,
                     const char *case_name)
{
  sakamoto_product_session_t *session = NULL;
  sakamoto_product_status_t status;
  uint32_t code = sakamoto_product_session_connect (path, 77U, &session,
                                                     &status);
  if (code != expected || status.status_code != expected || session != NULL)
    {
      fprintf (stderr, "%s: got code=%u status=%u session=%p expected=%u\n",
               case_name, code, status.status_code, (void *) session, expected);
      if (session != NULL)
        sakamoto_product_session_destroy (session);
      return 1;
    }
  return 0;
}

static int
expect_connect_code_detail (sakamoto_product_bytes_t path, uint32_t expected,
                            const char *detail, const char *case_name)
{
  sakamoto_product_session_t *session = NULL;
  sakamoto_product_status_t status;
  uint32_t code = sakamoto_product_session_connect (path, 77U, &session,
                                                     &status);
  if (code != expected || status.status_code != expected || session != NULL
      || strstr (status.error_detail, detail) == NULL)
    {
      fprintf (stderr, "%s: got code=%u status=%u detail=%s expected=%u/%s\n",
               case_name, code, status.status_code, status.error_detail,
               expected, detail);
      if (session != NULL)
        sakamoto_product_session_destroy (session);
      return 1;
    }
  return 0;
}

static int
expect_query_code_detail (sakamoto_product_session_t *session,
                          uint32_t expected, const char *detail,
                          const char *case_name)
{
  sakamoto_product_status_t status;
  uint32_t code = sakamoto_product_session_query (session, 77U, &status);
  if (code != expected || status.status_code != expected
      || strstr (status.error_detail, detail) == NULL)
    {
      fprintf (stderr, "%s: got code=%u status=%u detail=%s expected=%u/%s\n",
               case_name, code, status.status_code, status.error_detail,
               expected, detail);
      return 1;
    }
  return (sakamoto_test_send_error || sakamoto_test_omit_callback)
    ? expect_retired(session) : 0;
}

static int expect_retired(sakamoto_product_session_t *session)
{
  uint32_t stopped = 99;
  sakamoto_product_network_snapshot_t network = {.revision = 2};
  sakamoto_product_status_t status;
  sakamoto_product_diagnostics_t diagnostics;
  sakamoto_product_rule_config_request_t request = {.schema = 1, .operation = 1};
  sakamoto_product_rule_config_status_t config;
  int sends = sakamoto_test_network_send_calls + sakamoto_test_send_calls
    + sakamoto_test_rule_config_calls
    + sakamoto_test_root_stop_calls
    + sakamoto_test_diagnostics_calls;
  if (sakamoto_product_session_publish_network(session, 77, &network) != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_query(session, 77, &status) != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_query_diagnostics(session, 77, &diagnostics) != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_rule_config(session, 77, &request, &config) != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_stop_root(session, 77, &stopped) != SAKAMOTO_PRODUCT_STALE_HANDLE
      || stopped != 0
      || sends != sakamoto_test_network_send_calls + sakamoto_test_send_calls
        + sakamoto_test_rule_config_calls
        + sakamoto_test_root_stop_calls
        + sakamoto_test_diagnostics_calls) {
    fprintf(stderr, "retired VAPI context admitted a subsequent generated request\n");
    return 1;
  }
  return 0;
}

int
main (void)
{
  const char socket_path[] = "/tmp/unused-vapi-callback-contract.sock";
  sakamoto_product_bytes_t path = {
    .data = (const uint8_t *) socket_path,
    .length = (uint32_t) (sizeof (socket_path) - 1U),
  };
  sakamoto_product_session_t *session = NULL;
  sakamoto_product_status_t status;

  sakamoto_test_ctx_alloc_error = 99;
  if (expect_connect_code (path, SAKAMOTO_PRODUCT_ALLOCATION_FAILED,
                           "VAPI context allocation") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_connect_error = 99;
  if (expect_connect_code (path, SAKAMOTO_PRODUCT_CONNECT_FAILED,
                           "VAPI connect") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_alloc_message = 1;
  if (expect_connect_code (path, SAKAMOTO_PRODUCT_ALLOCATION_FAILED,
                           "VAPI request allocation") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_send_error = 99;
  if (expect_connect_code_detail (path, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                  "VAPI status request send failed",
                                  "VAPI request send") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_callback_error = 99;
  if (expect_connect_code_detail (path, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                  "VAPI status callback failed",
                                  "VAPI callback error") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_null_reply = 1;
  if (expect_connect_code_detail (path, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                  "VAPI status callback returned a null reply",
                                  "VAPI null reply") != 0)
    return 1;
  reset_faults ();

  sakamoto_test_reply_retval = 17;
  if (expect_connect_code_detail (path, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                  "VPP status request returned retval=17",
                                  "VPP retval") != 0)
    return 1;
  reset_faults ();
  sakamoto_test_send_calls = 0;
  sakamoto_test_send_invalid_id_calls = 0;

  sakamoto_test_request_available = 0;
  sakamoto_test_reply_available = 1;
  uint32_t code = sakamoto_product_session_connect (path, 77U, &session,
                                                    &status);
  if (code != SAKAMOTO_PRODUCT_API_UNAVAILABLE
      || status.status_code != SAKAMOTO_PRODUCT_API_UNAVAILABLE
      || session != NULL || sakamoto_test_send_calls != 0
      || sakamoto_test_send_invalid_id_calls != 0)
    {
      fprintf (stderr, "missing VAPI request must not allocate/send\n");
      return 1;
    }

  sakamoto_test_request_available = 1;
  sakamoto_test_reply_available = 0;
  code = sakamoto_product_session_connect (path, 77U, &session, &status);
  if (code != SAKAMOTO_PRODUCT_API_UNAVAILABLE
      || status.status_code != SAKAMOTO_PRODUCT_API_UNAVAILABLE
      || session != NULL || sakamoto_test_send_calls != 0
      || sakamoto_test_send_invalid_id_calls != 0)
    {
      fprintf (stderr, "missing VAPI reply must not allocate/send\n");
      return 1;
    }

  sakamoto_test_request_available = 1;
  sakamoto_test_reply_available = 1;
  code = sakamoto_product_session_connect (path, 77U, &session, &status);
  if (code != SAKAMOTO_PRODUCT_OK || session == NULL
      || sakamoto_test_send_calls != 1
      || sakamoto_test_send_invalid_id_calls != 0)
    {
      fprintf (stderr, "available VAPI messages did not use the normal path\n");
      return 1;
    }

  current_session = &session;
  const uint32_t config_codes[] = {0, 14, 14, 14, 0, 5, 14, 2, 14, 14, 14, 14};
  for (unsigned operation = 1; operation <= 2; ++operation)
  for (unsigned mode = 0; mode < sizeof(config_codes)/sizeof(config_codes[0]); ++mode) {
    reset_faults();
    sakamoto_test_rule_config_mode = mode;
    sakamoto_product_rule_config_request_t request = {
      .schema = 1, .operation = operation, .expected_saved_revision = 8,
      .rule = {.present = 1, .uid = 12345, .protocol = 17, .direction = 3, .action = 2,
        .source_port = 32000, .destination_port = 40608, .source_address = {127,0,0,1},
        .destination_address = {127,0,0,2}},
      .dns = {.enabled=1,.family=6,.port=53053,.address={0x20,1,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,53}}
    };
    if (operation == 2) {
      request.graph = (sakamoto_product_rule_graph_t){.group_count=1,.groups={10},.edge_count=1,.edges={{10,1,1}},.binding_count=1,.bindings={{7,12345,2,10,1}}};
      request.domains = (sakamoto_product_domains_t){.list_count=64,.entry_count=1,
        .entries={{.list=63,.mode=1,.length=11,.name="example.com"}}};
      strcpy((char *)request.metadata.rules[1].name,"Imported rule");
      strcpy((char *)request.metadata.rules[1].source,"policy.json");
      strcpy((char *)request.metadata.lists[63].name,"Imported list");
      strcpy((char *)request.metadata.lists[63].source,"domains.txt");
      request.count = 2;
      request.rules[1] = (sakamoto_product_direct_rule_t) {
        .version = UINT64_C(0xfedcba9876540002), .uid = 12345, .network_context = 3, .ifindex = 7,
        .family = 6, .protocol = 6, .direction = 1, .action = 2,
        .source_port_first = 100, .source_port_last = 65000,
        .source_address = {0x20,1,0xd,0xb8,0,0,0,0,0,0,0,0,0,0,0,1}
      };
    }
    sakamoto_product_rule_config_status_t config;
    int before = sakamoto_test_rule_config_calls;
    code = sakamoto_product_session_rule_config(session, 77, &request, &config);
    if (code != config_codes[mode] || sakamoto_test_rule_config_calls-before != (mode != 7)) {
      fprintf(stderr, "rule config mode=%u code=%u calls=%d\n", mode, code, sakamoto_test_rule_config_calls-before); return 1;
    }
    if (!code && (config.saved_revision != 9 || config.active_revision != (mode == 4 ? 8U : 9U)
        || config.saved_rule_version != UINT64_C(0xfedcba9876540002)
        || config.result != (mode == 4 ? 4U : 0U) || config.rule.uid != 12345)) return 1;
    if (!code && (memcmp(&config.dns,&request.dns,sizeof config.dns)
        || config.active_dns.enabled != (mode == 4 ? 0U : 1U)
        || (mode != 4 && memcmp(&config.active_dns,&request.dns,sizeof config.active_dns)))) return 1;
    if (!code && operation == 2 && (config.count != 2 || config.active_count != 2
        || config.rules[1].version != UINT64_C(0xfedcba9876540002)
        || config.rules[1].network_context != 3 || config.rules[1].ifindex != 7
        || config.rules[1].source_port_last != 65000 || config.rules[1].source_address[15] != 1
        || config.active_versions[1] != UINT64_C(0xfedcba9876540001)
        || config.graph.group_count != 1 || config.graph.groups[0] != 10
        || config.graph.edge_count != 1 || config.graph.edges[0].target != 1
        || config.graph.binding_count != 1 || config.graph.bindings[0].uid != 12345 || config.graph.bindings[0].mode != 1
        || memcmp(&config.domains,&request.domains,sizeof config.domains)
        || memcmp(&config.metadata,&request.metadata,sizeof config.metadata))) return 1;
    if ((mode == 1 || mode == 2 || mode == 3 || mode == 5 || mode == 6 || mode >= 8)
        && expect_retired(session)) return 1;
  }
  reset_faults();
  const uint32_t stop_codes[] = {
    SAKAMOTO_PRODUCT_OK, SAKAMOTO_PRODUCT_OK, SAKAMOTO_PRODUCT_INTERNAL_ERROR,
    SAKAMOTO_PRODUCT_STALE_HANDLE, SAKAMOTO_PRODUCT_PROTOCOL_MISMATCH,
    SAKAMOTO_PRODUCT_PROTOCOL_MISMATCH, SAKAMOTO_PRODUCT_INTERNAL_ERROR,
    SAKAMOTO_PRODUCT_INTERNAL_ERROR, SAKAMOTO_PRODUCT_API_UNAVAILABLE,
    SAKAMOTO_PRODUCT_ALLOCATION_FAILED, SAKAMOTO_PRODUCT_INTERNAL_ERROR,
  };
  uint32_t stopped = 99;
  if (sakamoto_product_session_stop_root(NULL, 77, &stopped)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT || stopped != 0
      || sakamoto_product_session_stop_root(session, 0, &stopped)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT
      || sakamoto_product_session_stop_root(session, 77, NULL)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT
      || sakamoto_product_session_stop_root(session, 76, &stopped)
        != SAKAMOTO_PRODUCT_STALE_HANDLE || sakamoto_test_root_stop_calls != 0)
    return 1;
  for (unsigned mode = 0; mode < sizeof(stop_codes)/sizeof(stop_codes[0]); ++mode) {
    reset_faults();
    sakamoto_test_root_stop_mode = (int)mode;
    int before = sakamoto_test_root_stop_calls;
    stopped = 99;
    code = sakamoto_product_session_stop_root(session, 77, &stopped);
    if (code != stop_codes[mode] || stopped != (mode == 0)
        || sakamoto_test_root_stop_calls - before != (mode != 8 && mode != 9)) {
      fprintf(stderr, "root stop mode=%u code=%u stopped=%u calls=%d\n",
        mode, code, stopped, sakamoto_test_root_stop_calls - before);
      return 1;
    }
    if ((mode == 6 || mode == 7) && expect_retired(session)) return 1;
  }
  reset_faults();
  /* A real blocking VAPI failure may retain a stack callback. No subsequent
   * network publication, query or policy request may reach that context. */
  sakamoto_product_network_snapshot_t network = {.revision = 1};
  sakamoto_test_network_omit_callback = 1;
  if (sakamoto_product_session_publish_network(session, 77, &network)
      != SAKAMOTO_PRODUCT_INTERNAL_ERROR) return 1;
  int network_sends = sakamoto_test_network_send_calls;
  int old_status_sends = sakamoto_test_send_calls;
  int old_rule_sends = sakamoto_test_rule_config_calls;
  sakamoto_product_rule_config_request_t request = {.schema = 1, .operation = 1};
  sakamoto_product_rule_config_status_t config;
  if (sakamoto_product_session_publish_network(session, 77, &network)
        != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_query(session, 77, &status)
        != SAKAMOTO_PRODUCT_STALE_HANDLE
      || sakamoto_product_session_rule_config(session, 77, &request, &config)
        != SAKAMOTO_PRODUCT_STALE_HANDLE
      || network_sends != sakamoto_test_network_send_calls
      || old_status_sends != sakamoto_test_send_calls
      || old_rule_sends != sakamoto_test_rule_config_calls) {
    fprintf(stderr, "failed dispatch allowed another request on a retired callback context\n");
    return 1;
  }
  reset_faults();
  sakamoto_test_network_send_error = 99;
  if (sakamoto_product_session_publish_network(session, 77, &network)
      != SAKAMOTO_PRODUCT_INTERNAL_ERROR || expect_retired(session)) return 1;
  reset_faults();
  sakamoto_test_send_error = 99;
  if (expect_query_code_detail (session, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                "VAPI status request send failed",
                                "VAPI query send") != 0)
    return 1;
  reset_faults ();
  sakamoto_test_callback_error = 99;
  if (expect_query_code_detail (session, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                "VAPI status callback failed",
                                "VAPI query callback") != 0)
    return 1;
  reset_faults ();
  sakamoto_test_null_reply = 1;
  if (expect_query_code_detail (session, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                "VAPI status callback returned a null reply",
                                "VAPI query null reply") != 0)
    return 1;
  reset_faults ();
  sakamoto_test_reply_retval = 17;
  if (expect_query_code_detail (session, SAKAMOTO_PRODUCT_QUERY_FAILED,
                                "VPP status request returned retval=17",
                                "VAPI query VPP retval") != 0)
    return 1;
  reset_faults ();
  const uint32_t diag_codes[] = {
    SAKAMOTO_PRODUCT_OK,
    SAKAMOTO_PRODUCT_API_UNAVAILABLE,
    SAKAMOTO_PRODUCT_ALLOCATION_FAILED,
    SAKAMOTO_PRODUCT_QUERY_FAILED,
    SAKAMOTO_PRODUCT_QUERY_FAILED,
    SAKAMOTO_PRODUCT_QUERY_FAILED,
    SAKAMOTO_PRODUCT_QUERY_FAILED,
    SAKAMOTO_PRODUCT_QUERY_FAILED,
  };
  sakamoto_product_diagnostics_t diagnostics;
  if (sakamoto_product_session_query_diagnostics (NULL, 77U, &diagnostics)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT
      || sakamoto_product_session_query_diagnostics (session, 0U, &diagnostics)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT
      || sakamoto_product_session_query_diagnostics (session, 77U, NULL)
        != SAKAMOTO_PRODUCT_INVALID_ARGUMENT
      || sakamoto_product_session_query_diagnostics (session, 76U, &diagnostics)
        != SAKAMOTO_PRODUCT_STALE_HANDLE)
    {
      fprintf (stderr, "diagnostics invalid-arg or generation check failed\n");
      return 1;
    }
  for (unsigned mode = 0; mode < sizeof (diag_codes) / sizeof (diag_codes[0]); ++mode)
    {
      reset_faults ();
      sakamoto_test_diagnostics_mode = (int) mode;
      int before = sakamoto_test_diagnostics_calls;
      code = sakamoto_product_session_query_diagnostics (session, 77U, &diagnostics);
      if (code != diag_codes[mode]
          || diagnostics.status_code != diag_codes[mode]
          || sakamoto_test_diagnostics_calls - before != (mode != 1 && mode != 2))
        {
          fprintf (stderr, "diagnostics mode=%u code=%u status=%u calls=%d\n",
                   mode, code, diagnostics.status_code,
                   sakamoto_test_diagnostics_calls - before);
          return 1;
        }
      if (mode == 0
          && (diagnostics.abi_version != 8U || diagnostics.api_version != 1U
              || diagnostics.generation != 77U
              || diagnostics.root_nfqueue_verdict_attempts != 42U
              || diagnostics.vpn_tun_ingress_packets != 19U
              || diagnostics.policy_l4_last_match_rule_id != 7001U
              || diagnostics.policy_l4_view_active != 1U))
        {
          fprintf (stderr, "diagnostics success fields mismatched\n");
          return 1;
        }
      if ((mode == 3 || mode == 4) && expect_retired (session))
        return 1;
    }
  reset_faults ();

  sakamoto_test_disconnect_error = 99;
  code = sakamoto_product_session_disconnect (session);
  if (code != SAKAMOTO_PRODUCT_DISCONNECT_FAILED)
    {
      fprintf (stderr, "VAPI disconnect failure was not preserved: got %u\n",
               code);
      sakamoto_product_session_destroy (session);
      return 1;
    }
  sakamoto_test_disconnect_error = 0;
  sakamoto_product_session_destroy (session);
  session = NULL;

  sakamoto_test_omit_callback = 1;
  code = sakamoto_product_session_connect (path, 77U, &session, &status);
  if (code != SAKAMOTO_PRODUCT_QUERY_FAILED
      || status.status_code != SAKAMOTO_PRODUCT_QUERY_FAILED
      || strstr (status.error_detail, "callback was not invoked") == NULL
      || session != NULL)
    {
      fprintf (stderr, "callback omission was not reported as QUERY_FAILED\n");
      return 1;
    }
  reset_faults();
  extern int sakamoto_test_sni_mode;
  for(int mode=0;mode<13;++mode) {
    sakamoto_test_sni_mode=mode;
    sakamoto_product_sni_status_t facts={0};
    if(sakamoto_product_session_connect(path,77U,&session,&status)) return 1;
    uint32_t expected=(mode==0 || (mode>=8 && mode<=11))?SAKAMOTO_PRODUCT_OK:mode==7?SAKAMOTO_PRODUCT_STALE_HANDLE:SAKAMOTO_PRODUCT_QUERY_FAILED;
    code=sakamoto_product_session_sni_query(session,77U,1,2,3,&facts);
    if(code!=expected || (mode==0 && (facts.result!=2 || facts.incarnation!=3))
       || (mode!=0 && facts.result)
       || (mode>=8 && mode<=11 && facts.stop!=(uint32_t)mode+1)) return 1;
    if(mode>0 && mode<7 && sakamoto_product_session_sni_query(session,77U,1,2,3,&facts)!=SAKAMOTO_PRODUCT_STALE_HANDLE) return 1;
    sakamoto_product_session_destroy(session);session=NULL;
  }
  if (sakamoto_test_context_count != 0) {
    fprintf(stderr, "retired VAPI context was not reclaimed\n");
    return 1;
  }
  if (sakamoto_test_live_messages != 0) {
    fprintf(stderr, "unsent VAPI messages were not reclaimed: %d\n", sakamoto_test_live_messages);
    return 1;
  }
  return 0;
}
