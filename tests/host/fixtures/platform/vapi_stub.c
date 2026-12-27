#include "vapi/vapi_stub.h"
#include <stdlib.h>
#include <string.h>

/* This callback-only seam has no VPP allocator. The actual co-located
 * VAPI/observation/fresh-thread heap seam is product_client_heap_test.py. */
void *product_client_heap_enter (void) { return (void *) 1; }
void product_client_heap_leave (void *caller_heap) { (void) caller_heap; }

int sakamoto_test_request_available = 1;
int sakamoto_test_reply_available = 1;
int sakamoto_test_send_calls = 0;
int sakamoto_test_send_invalid_id_calls = 0;
int sakamoto_test_omit_callback = 0;
int sakamoto_test_ctx_alloc_error = 0;
int sakamoto_test_connect_error = 0;
int sakamoto_test_alloc_message = 0;
int sakamoto_test_send_error = 0;
int sakamoto_test_callback_error = 0;
int sakamoto_test_null_reply = 0;
int sakamoto_test_reply_retval = 0;
int sakamoto_test_disconnect_error = 0;
int sakamoto_test_network_send_calls = 0;
int sakamoto_test_network_omit_callback = 0;
int sakamoto_test_network_send_error = 0;
int sakamoto_test_context_count = 0;
int sakamoto_test_live_messages = 0;
static size_t pending_requests;
int sakamoto_test_skimg2_mode;
int sakamoto_test_skimg2_calls;
int sakamoto_test_dns_config_mode;
int sakamoto_test_dns_config_calls;
int sakamoto_test_root_stop_mode;
int sakamoto_test_root_stop_calls;
int sakamoto_test_diagnostics_mode;
int sakamoto_test_diagnostics_calls;

static void *test_message_alloc(size_t size)
{
  void *message = calloc(1, size);
  if (message) ++sakamoto_test_live_messages;
  return message;
}

void vapi_msg_free(vapi_ctx_t context, void *message)
{
  (void)context;
  if (--sakamoto_test_live_messages < 0) abort();
  free(message);
}

size_t vapi_get_request_count(vapi_ctx_t context)
{
  (void)context;
  return pending_requests;
}

vapi_error_e
vapi_ctx_alloc (vapi_ctx_t *context)
{
  if (sakamoto_test_ctx_alloc_error != 0)
    return sakamoto_test_ctx_alloc_error;
  *context = (vapi_ctx_t) (uintptr_t) 1U;
  ++sakamoto_test_context_count;
  pending_requests = 0;
  vapi_msg_id_product_core_status = 100U;
  vapi_msg_id_product_core_status_reply = 101U;
  vapi_msg_id_product_core_diagnostics = 102U;
  vapi_msg_id_product_core_diagnostics_reply = 103U;
  vapi_msg_id_product_core_network_publish = 106U;
  vapi_msg_id_product_core_network_publish_reply = 107U;
  vapi_msg_id_product_core_root_stop = 108U;
  vapi_msg_id_product_core_root_stop_reply = 109U;
  vapi_msg_id_product_core_sni_query = 112U;
  vapi_msg_id_product_core_sni_query_reply = 113U;
  vapi_msg_id_product_core_flow_query = 114U;
  vapi_msg_id_product_core_flow_query_reply = 115U;
  vapi_msg_id_product_core_skimg2_publish = 110U;
  vapi_msg_id_product_core_skimg2_publish_reply = 111U;
  vapi_msg_id_product_core_skimg2_clear = 116U;
  vapi_msg_id_product_core_skimg2_clear_reply = 117U;
  vapi_msg_id_product_core_dns_config = 118U;
  vapi_msg_id_product_core_dns_config_reply = 119U;
  vapi_msg_id_product_core_ct_fastpath_config = 120U;
  vapi_msg_id_product_core_ct_fastpath_config_reply = 121U;
  vapi_msg_id_product_core_subject_map_publish = 122U;
  vapi_msg_id_product_core_subject_map_publish_reply = 123U;
  vapi_msg_id_product_core_fail_closed_config = 124U;
  vapi_msg_id_product_core_fail_closed_config_reply = 125U;
  return VAPI_OK;
}

void
vapi_ctx_free (vapi_ctx_t context)
{
  (void) context;
  if (--sakamoto_test_context_count < 0) abort();
}

bool
vapi_is_msg_available (vapi_ctx_t context, vapi_msg_id_t type)
{
  (void) context;
  if (type == vapi_msg_id_product_core_sni_query || type == vapi_msg_id_product_core_sni_query_reply) return true;
  if (type == vapi_msg_id_product_core_flow_query || type == vapi_msg_id_product_core_flow_query_reply) return true;
  if (type == vapi_msg_id_product_core_skimg2_publish || type == vapi_msg_id_product_core_skimg2_publish_reply) return true;
  if (type == vapi_msg_id_product_core_skimg2_clear || type == vapi_msg_id_product_core_skimg2_clear_reply) return true;
  if (type == vapi_msg_id_product_core_dns_config || type == vapi_msg_id_product_core_dns_config_reply) return true;
  if (type == vapi_msg_id_product_core_ct_fastpath_config || type == vapi_msg_id_product_core_ct_fastpath_config_reply) return true;
  if (type == vapi_msg_id_product_core_subject_map_publish || type == vapi_msg_id_product_core_subject_map_publish_reply) return true;
  if (type == vapi_msg_id_product_core_fail_closed_config || type == vapi_msg_id_product_core_fail_closed_config_reply) return true;
  if (type == vapi_msg_id_product_core_root_stop
      || type == vapi_msg_id_product_core_root_stop_reply)
    return sakamoto_test_root_stop_mode != 8;
  if (type == vapi_msg_id_product_core_status)
    return sakamoto_test_request_available != 0;
  if (type == vapi_msg_id_product_core_status_reply)
    return sakamoto_test_reply_available != 0;
  if (type == vapi_msg_id_product_core_diagnostics
      || type == vapi_msg_id_product_core_diagnostics_reply)
    return sakamoto_test_diagnostics_mode != 1;
  if (type == vapi_msg_id_product_core_network_publish
      || type == vapi_msg_id_product_core_network_publish_reply)
    return true;
  return false;
}

vapi_error_e
vapi_connect_ex (vapi_ctx_t context, const char *name, const char *socket,
                 int retries, int timeout, int mode, bool do_pthread,
                 bool do_auto_handle)
{
  (void) context;
  (void) name;
  (void) socket;
  (void) retries;
  (void) timeout;
  (void) mode;
  (void) do_pthread;
  (void) do_auto_handle;
  if (sakamoto_test_connect_error != 0)
    return sakamoto_test_connect_error;
  return VAPI_OK;
}

vapi_error_e
vapi_disconnect (vapi_ctx_t context)
{
  (void) context;
  pending_requests = 0;
  return sakamoto_test_disconnect_error;
}

vapi_msg_product_core_skimg2_publish *vapi_alloc_product_core_skimg2_publish(vapi_ctx_t context)
{
  (void) context;
  return sakamoto_test_skimg2_mode == 7 ? NULL : test_message_alloc(sizeof(vapi_msg_product_core_skimg2_publish));
}
vapi_error_e vapi_product_core_skimg2_publish(vapi_ctx_t context, vapi_msg_product_core_skimg2_publish *message,
  vapi_product_core_skimg2_publish_callback_t callback, void *opaque)
{
  ++sakamoto_test_skimg2_calls;
  int mode = sakamoto_test_skimg2_mode;
  if (mode == 6) return VAPI_EINVAL;
  if (strcmp(message->payload.path, "policy-r9.skimg") != 0) abort();
  vapi_payload_product_core_skimg2_publish_reply reply = {
    .retval = mode == 4 ? -1 : 0,
    .error_code = mode == 4 ? 4 : 0,
    .generation = message->payload.generation + (mode == 5),
    .active_revision = 9,
    .epoch = 3,
    .snapshot_hash = UINT64_C(0x1122334455667788),
    .rule_count = 2,
    .domain_count = 10000,
    .scope_count = 1,
  };
  vapi_msg_free(context, message);
  pending_requests = mode == 1;
  if (mode == 1) return VAPI_OK;
  return callback(context, opaque, mode == 2 ? VAPI_EINVAL : VAPI_OK, true, mode == 3 ? NULL : &reply);
}

vapi_msg_product_core_skimg2_clear *vapi_alloc_product_core_skimg2_clear(vapi_ctx_t context)
{
  (void) context;
  return test_message_alloc(sizeof(vapi_msg_product_core_skimg2_clear));
}
vapi_error_e vapi_product_core_skimg2_clear(vapi_ctx_t context, vapi_msg_product_core_skimg2_clear *message,
  vapi_product_core_skimg2_clear_callback_t callback, void *opaque)
{
  ++sakamoto_test_skimg2_calls;
  vapi_payload_product_core_skimg2_clear_reply reply = {
    .retval = 0,
    .generation = message->payload.generation,
    .epoch = 4,
  };
  vapi_msg_free(context, message);
  return callback(context, opaque, VAPI_OK, true, &reply);
}

vapi_msg_product_core_dns_config *vapi_alloc_product_core_dns_config(vapi_ctx_t context)
{
  (void) context;
  return sakamoto_test_dns_config_mode == 7 ? NULL : test_message_alloc(sizeof(vapi_msg_product_core_dns_config));
}
vapi_error_e vapi_product_core_dns_config(vapi_ctx_t context, vapi_msg_product_core_dns_config *message,
  vapi_product_core_dns_config_callback_t callback, void *opaque)
{
  ++sakamoto_test_dns_config_calls;
  int mode = sakamoto_test_dns_config_mode;
  if (mode == 6) return VAPI_EINVAL;
  vapi_payload_product_core_dns_config_reply reply = {
    .retval = mode == 4 ? -1 : 0,
    .error_code = mode == 4 ? 2 : 0,
    .generation = message->payload.generation + (mode == 5),
    .active_revision = message->payload.revision ? message->payload.revision : 9,
    .dns = message->payload.dns,
  };
  vapi_msg_free(context, message);
  pending_requests = mode == 1;
  if (mode == 1) return VAPI_OK;
  return callback(context, opaque, mode == 2 ? VAPI_EINVAL : VAPI_OK, true, mode == 3 ? NULL : &reply);
}

vapi_msg_product_core_ct_fastpath_config *vapi_alloc_product_core_ct_fastpath_config(vapi_ctx_t context)
{
  (void) context;
  return test_message_alloc(sizeof(vapi_msg_product_core_ct_fastpath_config));
}
vapi_error_e vapi_product_core_ct_fastpath_config(vapi_ctx_t context, vapi_msg_product_core_ct_fastpath_config *message,
  vapi_product_core_ct_fastpath_config_callback_t callback, void *opaque)
{
  vapi_payload_product_core_ct_fastpath_config_reply reply = {
    .retval = 0,
    .active_enabled = message->payload.enable ? 1U : 0U,
    .flushed_conntrack_entries = 0U,
  };
  vapi_msg_free(context, message);
  return callback(context, opaque, VAPI_OK, true, &reply);
}

vapi_msg_product_core_subject_map_publish *vapi_alloc_product_core_subject_map_publish(vapi_ctx_t context)
{
  (void) context;
  return test_message_alloc(sizeof(vapi_msg_product_core_subject_map_publish));
}
vapi_error_e vapi_product_core_subject_map_publish(vapi_ctx_t context, vapi_msg_product_core_subject_map_publish *message,
  vapi_product_core_subject_map_publish_callback_t callback, void *opaque)
{
  vapi_payload_product_core_subject_map_publish_reply reply = {
    .retval = 0,
    .active_revision = message->payload.revision,
    .active_version = 1U,
    .entry_count = message->payload.entry_count,
  };
  vapi_msg_free(context, message);
  return callback(context, opaque, VAPI_OK, true, &reply);
}

vapi_msg_product_core_fail_closed_config *vapi_alloc_product_core_fail_closed_config(vapi_ctx_t context)
{
  (void) context;
  return test_message_alloc(sizeof(vapi_msg_product_core_fail_closed_config));
}
vapi_error_e vapi_product_core_fail_closed_config(vapi_ctx_t context, vapi_msg_product_core_fail_closed_config *message,
  vapi_product_core_fail_closed_config_callback_t callback, void *opaque)
{
  vapi_payload_product_core_fail_closed_config_reply reply = {
    .retval = 0,
    .active_enabled = message->payload.enable ? 1U : 0U,
  };
  vapi_msg_free(context, message);
  return callback(context, opaque, VAPI_OK, true, &reply);
}

vapi_msg_product_core_root_stop *
vapi_alloc_product_core_root_stop(vapi_ctx_t context)
{
  (void) context;
  return sakamoto_test_root_stop_mode == 9 ? NULL
    : test_message_alloc(sizeof(vapi_msg_product_core_root_stop));
}
vapi_error_e
vapi_product_core_root_stop(vapi_ctx_t context, vapi_msg_product_core_root_stop *message,
  vapi_product_core_root_stop_callback_t callback, void *opaque)
{
  ++sakamoto_test_root_stop_calls;
  int mode = sakamoto_test_root_stop_mode;
  if (mode == 6) return VAPI_EINVAL;
  vapi_payload_product_core_root_stop_reply reply = {
    .generation = message->payload.generation + (mode == 3),
    .stopped = mode == 1 ? 0 : (mode == 4 ? 2 : 1),
    .retval = mode == 5 ? -1 : 0,
  };
  vapi_msg_free(context, message);
  pending_requests = mode == 7;
  if (mode == 7) return VAPI_OK;
  return callback(context, opaque, mode == 10 ? VAPI_EINVAL : VAPI_OK,
                  true, mode == 2 ? NULL : &reply);
}

vapi_msg_product_core_network_publish *
vapi_alloc_product_core_network_publish(vapi_ctx_t context)
{
  (void) context;
  return test_message_alloc(sizeof(vapi_msg_product_core_network_publish));
}
vapi_error_e
vapi_product_core_network_publish(vapi_ctx_t context,
  vapi_msg_product_core_network_publish *message,
  vapi_product_core_network_publish_callback_t callback, void *opaque)
{
  ++sakamoto_test_network_send_calls;
  if (sakamoto_test_network_send_error) return sakamoto_test_network_send_error;
  vapi_msg_free(context, message);
  pending_requests = !!sakamoto_test_network_omit_callback;
  if (sakamoto_test_network_omit_callback) return VAPI_OK;
  vapi_payload_product_core_network_publish_reply reply = {0};
  return callback(context, opaque, VAPI_OK, true, &reply);
}

vapi_msg_product_core_status *
vapi_alloc_product_core_status (vapi_ctx_t context)
{
  (void) context;
  if (sakamoto_test_alloc_message != 0)
    return NULL;
  vapi_msg_product_core_status *message =
    test_message_alloc (sizeof (vapi_msg_product_core_status));
  if (message != NULL)
    message->header._vl_msg_id =
      sakamoto_test_request_available ? 7U : UINT16_MAX;
  return message;
}

vapi_error_e
vapi_product_core_status (vapi_ctx_t context,
                          vapi_msg_product_core_status *message,
                          vapi_product_core_status_callback_t callback,
                          void *callback_context)
{
  (void) context;
  ++sakamoto_test_send_calls;
  if (message->header._vl_msg_id == UINT16_MAX)
    ++sakamoto_test_send_invalid_id_calls;
  if (sakamoto_test_send_error != 0)
    return sakamoto_test_send_error;
  vapi_msg_free(context, message);
  pending_requests = !!sakamoto_test_omit_callback;
  if (sakamoto_test_omit_callback)
    return VAPI_OK;
  if (sakamoto_test_null_reply)
    {
      callback (context, callback_context, VAPI_OK, true, NULL);
      return VAPI_OK;
    }
  vapi_payload_product_core_status_reply reply = {0};
  reply.generation = 77U;
  reply.core_ready = 1U;
  reply.artifact_id[0] = 'a';
  reply.api_identity[0] = 'b';
  reply.vpp_revision[0] = 'c';
  reply.retval = (uint32_t) sakamoto_test_reply_retval;
  callback (context, callback_context,
            sakamoto_test_callback_error == 0 ? VAPI_OK
                                                : sakamoto_test_callback_error,
            true, &reply);
  return VAPI_OK;
}

vapi_msg_product_core_diagnostics *
vapi_alloc_product_core_diagnostics (vapi_ctx_t context)
{
  (void) context;
  if (sakamoto_test_diagnostics_mode == 2)
    return NULL;
  vapi_msg_product_core_diagnostics *message =
    test_message_alloc (sizeof (vapi_msg_product_core_diagnostics));
  if (message != NULL)
    message->header._vl_msg_id = 8U;
  return message;
}

vapi_error_e
vapi_product_core_diagnostics (vapi_ctx_t context,
                               vapi_msg_product_core_diagnostics *message,
                               vapi_product_core_diagnostics_callback_t callback,
                               void *callback_context)
{
  ++sakamoto_test_diagnostics_calls;
  int mode = sakamoto_test_diagnostics_mode;
  if (mode == 3)
    return VAPI_EINVAL;
  vapi_msg_free (context, message);
  pending_requests = (mode == 4);
  if (mode == 4)
    return VAPI_OK;
  if (mode == 5)
    {
      callback (context, callback_context, VAPI_OK, true, NULL);
      return VAPI_OK;
    }
  vapi_payload_product_core_diagnostics_reply reply = {0};
  reply.abi_version = 8U;
  reply.api_version = 1U;
  reply.generation = 77U;
  reply.root_nfqueue_verdict_attempts = 42U;
  reply.vpn_tun_ingress_packets = 19U;
  reply.policy_l4_last_match_rule_id = 7001U;
  reply.policy_l4_view_active = 1U;
  reply.retval = (mode == 7) ? 23U : 0U;
  callback (context, callback_context,
            (mode == 6) ? VAPI_EINVAL : VAPI_OK, true, &reply);
  return VAPI_OK;
}

vapi_msg_product_core_observation_query *vapi_alloc_product_core_observation_query(vapi_ctx_t context)
{ (void)context;return test_message_alloc(sizeof(vapi_msg_product_core_observation_query)); }
vapi_error_e vapi_product_core_observation_query(vapi_ctx_t context,vapi_msg_product_core_observation_query *message,
  vapi_product_core_observation_query_callback_t callback,void *opaque)
{
  vapi_payload_product_core_observation_query_reply reply={.generation=message->payload.generation,.owners=2,.version=PRODUCT_OBSERVATION_TRANSPORT_VERSION};
  vapi_msg_free(context,message);
  return callback(context,opaque,VAPI_OK,true,&reply);
}
vapi_msg_product_core_flow_query *vapi_alloc_product_core_flow_query(vapi_ctx_t context)
{ (void)context;return test_message_alloc(sizeof(vapi_msg_product_core_flow_query)); }
vapi_error_e vapi_product_core_flow_query(vapi_ctx_t context,vapi_msg_product_core_flow_query *message,
  vapi_product_core_flow_query_callback_t callback,void *opaque)
{
  vapi_payload_product_core_flow_query_reply reply={.generation=message->payload.generation,
    .cursor=message->payload.cursor,.done=1};
  vapi_msg_free(context,message);
  return callback(context,opaque,VAPI_OK,true,&reply);
}
int sakamoto_test_sni_mode;
vapi_msg_product_core_sni_query *vapi_alloc_product_core_sni_query(vapi_ctx_t context)
{ (void)context;return test_message_alloc(sizeof(vapi_msg_product_core_sni_query)); }
vapi_error_e vapi_product_core_sni_query(vapi_ctx_t context,vapi_msg_product_core_sni_query *message,
  vapi_product_core_sni_query_callback_t callback,void *opaque)
{
  vapi_payload_product_core_sni_query_reply reply={.generation=message->payload.generation,
    .incarnation=message->payload.incarnation,.worker=message->payload.worker,.slot=message->payload.slot,
    .result=2,.stop=1};
  if(sakamoto_test_sni_mode==6) return VAPI_EINVAL;
  vapi_msg_free(context,message);
  if(sakamoto_test_sni_mode==1) ++reply.generation;
  if(sakamoto_test_sni_mode==2) ++reply.incarnation;
  if(sakamoto_test_sni_mode==3) return callback(context,opaque,VAPI_OK,true,NULL);
  if(sakamoto_test_sni_mode==4) {pending_requests=1;return VAPI_OK;}
  if(sakamoto_test_sni_mode==5) reply.name_length=254;
  if(sakamoto_test_sni_mode==7) reply.retval=-5;
  if(sakamoto_test_sni_mode>=8) {reply.result=0;reply.stop=(uint32_t)sakamoto_test_sni_mode+1;}
  return callback(context,opaque,VAPI_OK,true,&reply);
}
