#ifndef SAKAMOTO_TEST_VAPI_STUB_H
#define SAKAMOTO_TEST_VAPI_STUB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef void *vapi_ctx_t;
typedef unsigned int vapi_msg_id_t;
typedef int vapi_error_e;
typedef struct {
  uint32_t retval;
  uint32_t abi_version;
  uint32_t api_version;
  uint64_t generation;
  uint8_t core_ready;
  uint8_t adapter_available;
  uint8_t protection_running;
  uint64_t vpn_tun_fd_attached;
  uint32_t product_graph_worker_count;
  uint32_t product_graph_vpp_worker_count;
  uint32_t product_graph_tun_io_worker_index;
  uint32_t product_graph_vpp_main_core;
  uint32_t product_graph_vpp_worker0_thread_index;
  uint32_t product_graph_vpp_worker0_core;
  uint32_t product_graph_vpp_worker1_thread_index;
  uint32_t product_graph_vpp_worker1_core;
  uint32_t product_graph_vpp_owner_thread_index[62];
  uint32_t product_graph_vpp_owner_core[62];
  uint32_t product_graph_enabled;
  uint32_t product_graph_accepting;
  uint32_t product_graph_worker_layout_ready;
  uint64_t policy_requested_revision;
  uint64_t policy_active_revision;
  uint64_t policy_generation;
  uint64_t policy_snapshot_hash;
  uint64_t policy_worker0_revision;
  uint64_t policy_worker1_revision;
  uint32_t policy_snapshot_empty;
  uint32_t policy_default_pass;
  uint32_t policy_gate_claim_count;
  uint32_t policy_l4_rule_count;
  uint32_t policy_last_apply_status_code;
  uint32_t policy_mixed_revision;
  uint32_t policy_artifact_match;
  uint32_t policy_generation_match;
  uint64_t policy_drop_records;
  uint64_t policy_l4_match_records;
  uint8_t artifact_id[96];
  uint8_t api_identity[96];
  uint8_t vpp_revision[48];
  uint8_t policy_snapshot_identity[96];
  uint32_t runtime_health_flags;
  uint64_t queue_overflow_count;
  uint64_t reassembly_fail_closed_drops;
} vapi_payload_product_core_status_reply;
typedef struct {
  struct {
    uint32_t client_index;
    uint32_t context;
    uint16_t _vl_msg_id;
  } header;
} vapi_msg_product_core_status;
typedef vapi_error_e (*vapi_product_core_status_callback_t)(
  vapi_ctx_t, void *, vapi_error_e, bool,
  vapi_payload_product_core_status_reply *);
typedef struct {
  uint32_t retval;
  uint32_t abi_version;
  uint32_t api_version;
  uint64_t generation;
  uint32_t root_nfqueue_queue_id;
  uint32_t root_nfqueue_queue_last;
  uint32_t root_nfqueue_lane_count;
  uint32_t root_nfqueue_ready_lane_mask;
  uint64_t root_nfqueue_generation;
  uint64_t root_nfqueue_verdict_attempts;
  uint64_t root_nfqueue_internal_settlements;
  uint64_t root_nfqueue_buffer_returns;
  uint64_t root_nfqueue_origin_local_completions;
  uint64_t root_nfqueue_origin_remote_completions;
  uint64_t root_nfqueue_lane0_verdict_attempts;
  uint64_t root_nfqueue_lane1_verdict_attempts;
  uint64_t root_nfqueue_input_packets;
  uint64_t root_nfqueue_output_packets;
  uint64_t root_nfqueue_ipv4_packets;
  uint64_t root_nfqueue_ipv6_packets;
  uint64_t root_nfqueue_tcp_packets;
  uint64_t root_nfqueue_udp_packets;
  uint64_t root_nfqueue_uid_known_packets;
  uint64_t root_nfqueue_uid_unknown_packets;
  uint32_t root_nfqueue_last_ip_family;
  uint32_t root_nfqueue_last_protocol;
  uint32_t root_nfqueue_last_hook;
  uint32_t root_nfqueue_last_uid_known;
  uint32_t root_nfqueue_last_uid;
  uint32_t root_nfqueue_last_queue_id;
  uint32_t root_nfqueue_last_packet_id;
  uint64_t root_nfqueue_verdict_succeeded;
  uint64_t root_nfqueue_verdict_failed_definite;
  uint64_t root_nfqueue_verdict_outcome_unknown;
  uint64_t root_nfqueue_ingress_identity_missing;
  uint64_t root_nfqueue_graph_submit_fail_opens;
  uint64_t root_nfqueue_non_owner_bypasses;
  uint64_t root_nfqueue_duplicate_completion_drops;
  uint64_t root_nfqueue_stale_completion_drops;
  uint64_t vpn_direct_udp4_socket_attached;
  uint64_t vpn_direct_udp4_protect_succeeded;
  uint64_t vpn_direct_udp4_bind_succeeded;
  uint64_t vpn_tun_ingress_packets;
  uint64_t vpn_tun_udp4_tun_origin_packets;
  uint64_t vpn_flow_stack_admissions;
  uint64_t vpn_direct_udp4_send_succeeded;
  uint64_t vpn_direct_udp4_transport_failed;
  uint64_t vpn_flow_stack_return_packets;
  uint64_t vpn_flow_stack_return_provenance_packets;
  uint64_t vpn_tun_write_completions;
  uint64_t vpn_infrastructure_faults;
  uint64_t vpn_duplicate_or_stale_drops;
  uint64_t product_graph_hash_seed;
  uint32_t product_graph_handoff_credits;
  uint32_t product_graph_vpp_worker0_thread_index;
  uint64_t product_graph_obligation_debt;
  uint64_t product_graph_buffer_debt;
  uint64_t product_graph_handoff_debt;
  uint32_t policy_gate_subject_uid;
  uint32_t policy_gate_network_context;
  uint8_t policy_gate_blocked;
  uint32_t policy_gate_reason_id;
  uint64_t policy_gate_rule_id;
  uint64_t policy_last_drop_revision;
  uint64_t policy_last_drop_rule_id;
  uint64_t policy_last_drop_completion_attempts;
  uint32_t policy_last_drop_uid;
  uint32_t policy_last_drop_network_context;
  uint32_t policy_last_drop_reason_id;
  uint32_t policy_last_drop_verdict;
  uint32_t policy_last_drop_winner;
  uint8_t policy_last_drop_uid_known;
  uint32_t policy_last_drop_device_direction;
  uint64_t policy_l4_active_revision;
  uint64_t policy_l4_rule_id;
  uint64_t policy_l4_no_match_records;
  uint64_t policy_l4_last_match_revision;
  uint64_t policy_l4_last_match_rule_id;
  uint32_t policy_l4_subject_uid;
  uint32_t policy_l4_network_context;
  uint32_t policy_l4_ip_family;
  uint32_t policy_l4_ip_protocol;
  uint32_t policy_l4_direction;
  uint32_t policy_l4_action;
  uint32_t policy_l4_priority;
  uint32_t policy_l4_order;
  uint32_t policy_l4_reason_id;
  uint32_t policy_l4_last_match_uid;
  uint32_t policy_l4_last_match_network_context;
  uint32_t policy_l4_last_match_reason_id;
  uint32_t policy_l4_last_match_verdict;
  uint32_t policy_l4_last_match_winner;
  uint32_t policy_l4_last_match_uid_known;
  uint32_t policy_l4_last_match_device_direction;
  uint32_t policy_l4_last_match_action;
  uint32_t policy_l4_last_evaluation_result;
  uint32_t policy_l4_last_evaluation_verdict;
  uint32_t policy_l4_last_evaluation_device_direction;
  uint32_t policy_l4_view_active;
  uint32_t policy_l4_view_rule_count;
  uint32_t policy_l4_view_max_probes;
  uint32_t policy_l4_view_last_match_winner_rank;
  uint32_t policy_l4_view_last_match_probes;
  uint32_t policy_l4_view_last_match_candidate_count;
  uint32_t policy_l4_view_last_no_match_reason;
  uint64_t policy_l4_typed_match_policy_key;
  uint64_t policy_l4_typed_match_probe_key;
  uint64_t policy_l4_last_evaluation_probe_key;
  uint32_t runtime_health_flags;
  uint64_t queue_overflow_count;
  uint64_t reassembly_fail_closed_drops;
} vapi_payload_product_core_diagnostics_reply;
typedef struct {
  struct {
    uint32_t client_index;
    uint32_t context;
    uint16_t _vl_msg_id;
  } header;
} vapi_msg_product_core_diagnostics;
typedef vapi_error_e (*vapi_product_core_diagnostics_callback_t)(
  vapi_ctx_t, void *, vapi_error_e, bool,
  vapi_payload_product_core_diagnostics_reply *);
typedef struct { int32_t retval; } vapi_payload_product_core_network_publish_reply;
typedef struct {
  struct {
    uint64_t generation, revision, event_elapsed_ns;
    uint32_t count, reserved;
    struct { uint32_t linux_ifindex, network_context; } entries[32];
    uint32_t dns_count, dns_ifindex;
    struct {uint32_t family; uint8_t address[16];} dns[4];
  } payload;
} vapi_msg_product_core_network_publish;
typedef vapi_error_e (*vapi_product_core_network_publish_callback_t)(
  vapi_ctx_t, void *, vapi_error_e, bool,
  vapi_payload_product_core_network_publish_reply *);

typedef struct { int32_t retval; uint64_t generation; uint32_t stopped; }
  vapi_payload_product_core_root_stop_reply;
typedef struct { struct { uint64_t generation; } payload; } vapi_msg_product_core_root_stop;
typedef vapi_error_e (*vapi_product_core_root_stop_callback_t)(
  vapi_ctx_t, void *, vapi_error_e, bool, vapi_payload_product_core_root_stop_reply *);

#include "sakamoto_product_observation.h"
#include "sakamoto_product_flow_query.h"
typedef struct { struct { uint64_t generation; } payload; } vapi_msg_product_core_observation_query;
typedef struct { int32_t retval; uint64_t generation, mapping_bytes; uint32_t version, owners, flow_capacity, connected, blocked_capacity, blocked_active[62]; uint64_t blocked_capacity_misses[62], blocked_retired[62]; product_observation_channel_status_t channels[124]; } vapi_payload_product_core_observation_query_reply;
typedef vapi_error_e (*vapi_product_core_observation_query_callback_t)(vapi_ctx_t,void *,vapi_error_e,bool,vapi_payload_product_core_observation_query_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_observation_query, vapi_msg_id_product_core_observation_query_reply;
vapi_msg_product_core_observation_query *vapi_alloc_product_core_observation_query(vapi_ctx_t);
vapi_error_e vapi_product_core_observation_query(vapi_ctx_t,vapi_msg_product_core_observation_query *,vapi_product_core_observation_query_callback_t,void *);
typedef product_observation_attribution_t vapi_type_product_flow_query_attribution;
typedef sakamoto_product_flow_entry_t vapi_type_product_flow_query_entry;
typedef struct { struct { uint64_t generation; uint32_t cursor; } payload; } vapi_msg_product_core_flow_query;
typedef struct { int32_t retval; uint64_t generation; uint64_t allocated_bytes[62], capacity_misses[62]; uint32_t capacity[62], active[62], high_watermark[62]; uint32_t owner_count, cursor, next_cursor, scanned, count, done; vapi_type_product_flow_query_entry entries[16]; } vapi_payload_product_core_flow_query_reply;
typedef vapi_error_e (*vapi_product_core_flow_query_callback_t)(vapi_ctx_t,void *,vapi_error_e,bool,vapi_payload_product_core_flow_query_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_flow_query, vapi_msg_id_product_core_flow_query_reply;
vapi_msg_product_core_flow_query *vapi_alloc_product_core_flow_query(vapi_ctx_t);
vapi_error_e vapi_product_core_flow_query(vapi_ctx_t,vapi_msg_product_core_flow_query *,vapi_product_core_flow_query_callback_t,void *);
typedef struct { struct { uint64_t generation, incarnation; uint32_t worker, slot; } payload; } vapi_msg_product_core_sni_query;
typedef struct { int32_t retval; uint64_t generation, incarnation, protocols; uint32_t worker, slot, result, stop, attempts, bytes, work, cache_bytes, name_length, protocols_available; char name[254]; } vapi_payload_product_core_sni_query_reply;
typedef vapi_error_e (*vapi_product_core_sni_query_callback_t)(vapi_ctx_t,void *,vapi_error_e,bool,vapi_payload_product_core_sni_query_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_sni_query, vapi_msg_id_product_core_sni_query_reply;
vapi_msg_product_core_sni_query *vapi_alloc_product_core_sni_query(vapi_ctx_t);
vapi_error_e vapi_product_core_sni_query(vapi_ctx_t,vapi_msg_product_core_sni_query *,vapi_product_core_sni_query_callback_t,void *);
#include "sakamoto_product_dns_config.h"
typedef struct {
  struct { uint64_t generation, max_bytes; char path[256]; } payload;
} vapi_msg_product_core_skimg2_publish;
typedef struct {
  int32_t retval; uint32_t error_code; uint64_t generation, active_revision, epoch, snapshot_hash;
  uint32_t rule_count, domain_count, scope_count;
} vapi_payload_product_core_skimg2_publish_reply;
typedef vapi_error_e (*vapi_product_core_skimg2_publish_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_skimg2_publish_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_skimg2_publish;
extern vapi_msg_id_t vapi_msg_id_product_core_skimg2_publish_reply;
vapi_msg_product_core_skimg2_publish *vapi_alloc_product_core_skimg2_publish(vapi_ctx_t);
vapi_error_e vapi_product_core_skimg2_publish(vapi_ctx_t, vapi_msg_product_core_skimg2_publish *,
  vapi_product_core_skimg2_publish_callback_t, void *);

typedef struct {
  struct { uint64_t generation; } payload;
} vapi_msg_product_core_skimg2_clear;
typedef struct {
  int32_t retval; uint64_t generation, epoch;
} vapi_payload_product_core_skimg2_clear_reply;
typedef vapi_error_e (*vapi_product_core_skimg2_clear_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_skimg2_clear_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_skimg2_clear;
extern vapi_msg_id_t vapi_msg_id_product_core_skimg2_clear_reply;
vapi_msg_product_core_skimg2_clear *vapi_alloc_product_core_skimg2_clear(vapi_ctx_t);
vapi_error_e vapi_product_core_skimg2_clear(vapi_ctx_t, vapi_msg_product_core_skimg2_clear *,
  vapi_product_core_skimg2_clear_callback_t, void *);

typedef struct {
  struct { uint64_t generation, revision; uint32_t op; sakamoto_product_dns_config_t dns; } payload;
} vapi_msg_product_core_dns_config;
typedef struct {
  int32_t retval; uint32_t error_code; uint64_t generation, active_revision;
  sakamoto_product_dns_config_t dns;
} vapi_payload_product_core_dns_config_reply;
typedef vapi_error_e (*vapi_product_core_dns_config_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_dns_config_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_dns_config;
extern vapi_msg_id_t vapi_msg_id_product_core_dns_config_reply;
vapi_msg_product_core_dns_config *vapi_alloc_product_core_dns_config(vapi_ctx_t);
vapi_error_e vapi_product_core_dns_config(vapi_ctx_t, vapi_msg_product_core_dns_config *,
  vapi_product_core_dns_config_callback_t, void *);

typedef struct {
  struct {
    uint8_t enable;
    uint8_t reserved[3];
    uint32_t flush_slot_mask;
    uint64_t expected_generation;
  } payload;
} vapi_msg_product_core_ct_fastpath_config;
typedef struct {
  int32_t retval;
  uint8_t active_enabled;
  uint8_t reserved[3];
  uint32_t flushed_conntrack_entries;
} vapi_payload_product_core_ct_fastpath_config_reply;
typedef vapi_error_e (*vapi_product_core_ct_fastpath_config_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_ct_fastpath_config_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_ct_fastpath_config;
extern vapi_msg_id_t vapi_msg_id_product_core_ct_fastpath_config_reply;
vapi_msg_product_core_ct_fastpath_config *vapi_alloc_product_core_ct_fastpath_config(vapi_ctx_t);
vapi_error_e vapi_product_core_ct_fastpath_config(vapi_ctx_t, vapi_msg_product_core_ct_fastpath_config *,
  vapi_product_core_ct_fastpath_config_callback_t, void *);

typedef struct {
  uint32_t uid;
  uint8_t subject_count;
  uint8_t reserved[3];
  uint64_t subject_ids[6];
} vapi_type_product_subject_map_entry;
typedef struct {
  struct {
    uint64_t expected_generation;
    uint64_t revision;
    uint8_t platform;
    uint8_t flags;
    uint16_t entry_count;
    vapi_type_product_subject_map_entry entries[64];
  } payload;
} vapi_msg_product_core_subject_map_publish;
typedef struct {
  int32_t retval;
  uint64_t active_revision;
  uint64_t active_version;
  uint32_t entry_count;
} vapi_payload_product_core_subject_map_publish_reply;
typedef vapi_error_e (*vapi_product_core_subject_map_publish_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_subject_map_publish_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_subject_map_publish;
extern vapi_msg_id_t vapi_msg_id_product_core_subject_map_publish_reply;
vapi_msg_product_core_subject_map_publish *vapi_alloc_product_core_subject_map_publish(vapi_ctx_t);
vapi_error_e vapi_product_core_subject_map_publish(vapi_ctx_t, vapi_msg_product_core_subject_map_publish *,
  vapi_product_core_subject_map_publish_callback_t, void *);

typedef struct {
  struct {
    uint64_t expected_generation;
    uint8_t enable;
    uint8_t reserved[7];
  } payload;
} vapi_msg_product_core_fail_closed_config;
typedef struct {
  int32_t retval;
  uint8_t active_enabled;
  uint8_t reserved[3];
} vapi_payload_product_core_fail_closed_config_reply;
typedef vapi_error_e (*vapi_product_core_fail_closed_config_callback_t)(vapi_ctx_t, void *,
  vapi_error_e, bool, vapi_payload_product_core_fail_closed_config_reply *);
extern vapi_msg_id_t vapi_msg_id_product_core_fail_closed_config;
extern vapi_msg_id_t vapi_msg_id_product_core_fail_closed_config_reply;
vapi_msg_product_core_fail_closed_config *vapi_alloc_product_core_fail_closed_config(vapi_ctx_t);
vapi_error_e vapi_product_core_fail_closed_config(vapi_ctx_t, vapi_msg_product_core_fail_closed_config *,
  vapi_product_core_fail_closed_config_callback_t, void *);

typedef struct __attribute__((__packed__)) {
  uint16_t _vl_msg_id;
  uint32_t context;
} vapi_type_msg_header1_t;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_status_reply payload;
} vapi_msg_product_core_status_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_diagnostics_reply payload;
} vapi_msg_product_core_diagnostics_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_observation_query_reply payload;
} vapi_msg_product_core_observation_query_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_flow_query_reply payload;
} vapi_msg_product_core_flow_query_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_sni_query_reply payload;
} vapi_msg_product_core_sni_query_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_skimg2_publish_reply payload;
} vapi_msg_product_core_skimg2_publish_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_skimg2_clear_reply payload;
} vapi_msg_product_core_skimg2_clear_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_dns_config_reply payload;
} vapi_msg_product_core_dns_config_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_network_publish_reply payload;
} vapi_msg_product_core_network_publish_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_root_stop_reply payload;
} vapi_msg_product_core_root_stop_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_ct_fastpath_config_reply payload;
} vapi_msg_product_core_ct_fastpath_config_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_subject_map_publish_reply payload;
} vapi_msg_product_core_subject_map_publish_reply;
typedef struct __attribute__((__packed__)) {
  vapi_type_msg_header1_t header;
  vapi_payload_product_core_fail_closed_config_reply payload;
} vapi_msg_product_core_fail_closed_config_reply;

#define VAPI_OK 0
#define VAPI_EINVAL 22
#define VAPI_MODE_BLOCKING 1
#define DEFINE_VAPI_MSG_IDS_MEMCLNT_API_JSON \
  vapi_msg_id_t vapi_msg_id_memclnt;
#define DEFINE_VAPI_MSG_IDS_VLIB_API_JSON \
  vapi_msg_id_t vapi_msg_id_vlib;
#define DEFINE_VAPI_MSG_IDS_PRODUCT_CORE_API_JSON \
  vapi_msg_id_t vapi_msg_id_product_core_observation_query; \
  vapi_msg_id_t vapi_msg_id_product_core_observation_query_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_flow_query; \
  vapi_msg_id_t vapi_msg_id_product_core_flow_query_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_sni_query; \
  vapi_msg_id_t vapi_msg_id_product_core_sni_query_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_skimg2_publish; \
  vapi_msg_id_t vapi_msg_id_product_core_skimg2_publish_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_skimg2_clear; \
  vapi_msg_id_t vapi_msg_id_product_core_skimg2_clear_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_dns_config; \
  vapi_msg_id_t vapi_msg_id_product_core_dns_config_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_status; \
  vapi_msg_id_t vapi_msg_id_product_core_status_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_diagnostics; \
  vapi_msg_id_t vapi_msg_id_product_core_diagnostics_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_network_publish; \
  vapi_msg_id_t vapi_msg_id_product_core_network_publish_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_root_stop; \
  vapi_msg_id_t vapi_msg_id_product_core_root_stop_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_ct_fastpath_config; \
  vapi_msg_id_t vapi_msg_id_product_core_ct_fastpath_config_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_subject_map_publish; \
  vapi_msg_id_t vapi_msg_id_product_core_subject_map_publish_reply; \
  vapi_msg_id_t vapi_msg_id_product_core_fail_closed_config; \
  vapi_msg_id_t vapi_msg_id_product_core_fail_closed_config_reply;

extern vapi_msg_id_t vapi_msg_id_product_core_status;
extern vapi_msg_id_t vapi_msg_id_product_core_status_reply;
extern vapi_msg_id_t vapi_msg_id_product_core_diagnostics;
extern vapi_msg_id_t vapi_msg_id_product_core_diagnostics_reply;
extern vapi_msg_id_t vapi_msg_id_product_core_network_publish;
extern vapi_msg_id_t vapi_msg_id_product_core_network_publish_reply;
extern vapi_msg_id_t vapi_msg_id_product_core_root_stop;
extern vapi_msg_id_t vapi_msg_id_product_core_root_stop_reply;
vapi_msg_product_core_root_stop *vapi_alloc_product_core_root_stop(vapi_ctx_t);
vapi_error_e vapi_product_core_root_stop(vapi_ctx_t, vapi_msg_product_core_root_stop *,
  vapi_product_core_root_stop_callback_t, void *);

vapi_error_e vapi_ctx_alloc(vapi_ctx_t *);
void vapi_ctx_free(vapi_ctx_t);
void vapi_msg_free(vapi_ctx_t, void *);
size_t vapi_get_request_count(vapi_ctx_t);
bool vapi_is_msg_available(vapi_ctx_t, vapi_msg_id_t);
vapi_error_e vapi_connect_ex(vapi_ctx_t, const char *, const char *, int, int,
                             int, bool, bool);
vapi_error_e vapi_disconnect(vapi_ctx_t);
vapi_msg_product_core_status *vapi_alloc_product_core_status(vapi_ctx_t);
vapi_error_e vapi_product_core_status(
  vapi_ctx_t, vapi_msg_product_core_status *,
  vapi_product_core_status_callback_t, void *);
vapi_msg_product_core_diagnostics *vapi_alloc_product_core_diagnostics(vapi_ctx_t);
vapi_error_e vapi_product_core_diagnostics(
  vapi_ctx_t, vapi_msg_product_core_diagnostics *,
  vapi_product_core_diagnostics_callback_t, void *);
vapi_msg_product_core_network_publish *vapi_alloc_product_core_network_publish(vapi_ctx_t);
vapi_error_e vapi_product_core_network_publish(vapi_ctx_t,
  vapi_msg_product_core_network_publish *, vapi_product_core_network_publish_callback_t, void *);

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

#endif
