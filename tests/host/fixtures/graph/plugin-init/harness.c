#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "vlib/vlib.h"
#include "vlib/threads.h"
#include "product_packet_graph.h"
#include "product_network_snapshot.h"
#include "sakamoto_product_abi.h"

clib_error_t sakamoto_test_error;
u16 sakamoto_test_message_id_base;
vlib_worker_thread_t sakamoto_test_workers[3] = {
  {.cpu_id=0, .lwp=0}, {.cpu_id=1, .lwp=0}, {.cpu_id=2, .lwp=0}
};
vlib_worker_thread_t *vlib_worker_threads = sakamoto_test_workers;
vlib_thread_main_t vlib_thread_main = {
  .n_vlib_mains = 3U,
  .main_lcore = 0U,
};
unsigned long sakamoto_test_worker_thread_count = 3U;

#define SAKAMOTO_PRODUCT_VPP_REVISION "test-revision"
int
product_root_nfqueue_adapter_available (void)
{
  return 0;
}

uint32_t
product_root_nfqueue_adapter_queue_id (void)
{
  return 176U;
}

uint32_t
product_root_nfqueue_adapter_queue_last (void)
{
  return 177U;
}

uint32_t
product_root_nfqueue_adapter_lane_count (void)
{
  return 2U;
}

uint32_t
product_root_nfqueue_adapter_ready_lane_mask (void)
{
  return 3U;
}

uint64_t
product_root_nfqueue_adapter_generation (void)
{
  return 0U;
}

uint64_t
product_root_nfqueue_adapter_verdict_attempts (void)
{
  return 0U;
}

uint64_t product_root_nfqueue_adapter_verdict_succeeded (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_verdict_failed_definite (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_verdict_outcome_unknown (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_ingress_identity_missing (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_graph_submit_fail_opens (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_non_owner_bypasses (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_duplicate_completion_drops (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_stale_completion_drops (void) { return 0U; }

uint64_t
product_root_nfqueue_adapter_internal_settlements (void)
{
  return 0U;
}

uint64_t
product_root_nfqueue_adapter_buffer_returns (void)
{
  return 0U;
}

uint64_t
product_root_nfqueue_adapter_origin_local_completions (void)
{
  return 0U;
}

uint64_t
product_root_nfqueue_adapter_origin_remote_completions (void)
{
  return 0U;
}

uint64_t
product_root_nfqueue_adapter_lane_verdict_attempts (uint32_t lane_index)
{
  (void) lane_index;
  return 0U;
}

uint64_t product_root_nfqueue_adapter_input_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_output_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_ipv4_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_ipv6_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_tcp_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_udp_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_uid_known_packets (void) { return 0U; }
uint64_t product_root_nfqueue_adapter_uid_unknown_packets (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_ip_family (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_protocol (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_hook (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_uid_known (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_uid (void) { return UINT32_MAX; }
uint32_t product_root_nfqueue_adapter_last_queue_id (void) { return 0U; }
uint32_t product_root_nfqueue_adapter_last_packet_id (void) { return 0U; }

int
product_root_nfqueue_adapter_start (vlib_main_t *vm, u64 generation)
{
  (void) vm;
  (void) generation;
  return 0;
}

int product_vpn_udp4_adapter_available (void) { return 0; }
int product_vpn_tun_product_ready (void) { return 0; }
int product_vpn_tun_start (vlib_main_t *vm, u64 generation) {
  (void) vm; (void) generation; return 0;
}
u64 product_vpn_tun_attached (void) { return 0; }
u64 product_vpn_tun_captured (void) { return 0; }
int product_root_nfqueue_adapter_stop_step (vlib_main_t *vm, u64 generation) {
  (void) vm; (void) generation; return 0;
}
int product_network_snapshot_publish (vlib_main_t *vm, u64 generation,
  const sakamoto_product_network_snapshot_t *snapshot) {
  (void) vm; (void) generation; (void) snapshot; return 0;
}
int product_vpn_udp4_adapter_protection_running (void) { return 0; }
uint64_t product_vpn_udp4_adapter_tun_fd_attached (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_direct_socket_attached (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_direct_protect_succeeded (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_direct_bind_succeeded (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_tun_ingress_packets (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_udp4_tun_origin_packets (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_flow_stack_admissions (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_direct_send_succeeded (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_direct_transport_failed (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_flow_stack_return_packets (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_flow_stack_return_provenance_packets (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_tun_write_completions (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_infrastructure_faults (void) { return 0U; }
uint64_t product_vpn_udp4_adapter_duplicate_or_stale_drops (void) { return 0U; }
int product_vpn_udp4_adapter_start (vlib_main_t *vm, uint64_t generation)
{
  (void) vm;
  (void) generation;
  return 0;
}
int product_packet_graph_sni_query(uint64_t generation,uint32_t worker,uint32_t slot,
  uint64_t incarnation,sakamoto_product_sni_status_t *out)
{(void)generation;(void)worker;(void)slot;(void)incarnation;memset(out,0,sizeof *out);return -5;}
int product_packet_graph_flow_query(uint64_t generation,uint32_t cursor,
  sakamoto_product_flow_page_t *out)
{(void)generation;(void)cursor;memset(out,0,sizeof *out);return -5;}
#include "sakamoto_product_observation.h"
void product_observation_status (product_observation_status_t *out) { memset(out,0,sizeof *out); }
uint32_t product_packet_graph_worker_count (void) { return 2U; }
uint64_t product_packet_graph_hash_seed (void) { return 0x6f776e65722d3137ULL; }
uint32_t product_packet_graph_handoff_credits (void) { return 32U; }
uint32_t product_packet_graph_enabled (void) { return 1U; }
uint32_t product_packet_graph_accepting (void) { return 1U; }
uint64_t product_packet_graph_obligation_debt (void) { return 0U; }
uint64_t product_packet_graph_buffer_debt (void) { return 0U; }
uint64_t product_packet_graph_handoff_debt (void) { return 0U; }
void product_packet_graph_gate_status (product_packet_graph_gate_status_t *status)
{
  if (status != NULL)
    memset (status, 0, sizeof (*status));
}
void product_packet_graph_l4_status (product_packet_graph_l4_status_t *status)
{
  if (status != NULL)
    memset (status, 0, sizeof (*status));
}
int product_packet_graph_skimg2_publish_path (
  vlib_main_t *vm, uint64_t expected_generation, const char *path,
  uint64_t max_bytes, product_packet_graph_skimg2_info_t *info_out,
  product_skimg_error_t *err_out)
{
  (void) vm; (void) expected_generation; (void) path; (void) max_bytes;
  if (info_out) memset (info_out, 0, sizeof (*info_out));
  if (err_out) *err_out = PRODUCT_SKIMG_OK;
  return 1;
}
int product_packet_graph_skimg2_clear (vlib_main_t *vm)
{
  (void) vm;
  return 1;
}
void product_packet_graph_skimg2_status (product_packet_graph_skimg2_info_t *out_info)
{
  if (out_info) memset (out_info, 0, sizeof (*out_info));
}
int product_packet_graph_skimg2_boot_load (vlib_main_t *vm)
{
  (void) vm;
  return 0;
}
int product_packet_graph_dns_boot_load (vlib_main_t *vm)
{
  (void) vm;
  return 0;
}
product_packet_result_t product_packet_graph_publish_dns_config (
  uint64_t generation, uint64_t revision, const sakamoto_product_dns_config_t *config,
  uint64_t *active_revision_out)
{
  (void) generation; (void) config;
  if (active_revision_out) *active_revision_out = revision;
  return PRODUCT_PACKET_OK;
}
void product_packet_graph_dns_config_snapshot (
  sakamoto_product_dns_config_t *out_config, uint64_t *out_revision, uint64_t *out_generation)
{
  if (out_generation) *out_generation = 0;
  if (out_revision) *out_revision = 0;
  if (out_config) memset (out_config, 0, sizeof (*out_config));
}
int product_packet_graph_ct_fastpath_config (
  vlib_main_t *vm, uint8_t enable, uint32_t flush_slot_mask,
  uint64_t expected_generation, uint8_t *active_enabled_out,
  uint32_t *flushed_entries_out)
{
  (void) vm; (void) flush_slot_mask; (void) expected_generation;
  if (active_enabled_out) *active_enabled_out = enable ? 1U : 0U;
  if (flushed_entries_out) *flushed_entries_out = 0U;
  return 0;
}
int product_packet_graph_subject_map_publish (
  uint64_t expected_generation, uint64_t revision, uint8_t platform,
  uint8_t flags, const void *entries, uint32_t count,
  uint64_t *active_revision_out, uint64_t *active_version_out,
  uint32_t *entry_count_out)
{
  (void) expected_generation; (void) platform; (void) flags; (void) entries;
  if (active_revision_out) *active_revision_out = revision;
  if (active_version_out) *active_version_out = 1U;
  if (entry_count_out) *entry_count_out = count;
  return 0;
}
int product_packet_graph_fail_closed_config (
  uint8_t enable, uint64_t expected_generation, uint8_t *active_enabled_out)
{
  (void) expected_generation;
  if (active_enabled_out) *active_enabled_out = enable ? 1U : 0U;
  return 0;
}
uint64_t product_packet_graph_reassembly_fail_closed_drops (void)
{
  return 0ULL;
}
void product_packet_graph_runtime_health_summary (
  uint32_t *flags_out, uint64_t *queue_overflows_out)
{
  if (flags_out) *flags_out = SAKAMOTO_PRODUCT_STATUS_FLAG_OVER_BUDGET_FAIL_CLOSED;
  if (queue_overflows_out) *queue_overflows_out = 0ULL;
}

#include "product_core_plugin.c"

int
main (void)
{
  vlib_main_t vm = {0};
  sakamoto_test_message_id_base = UINT16_MAX;
  sakamoto_test_error.message = NULL;
  clib_error_t *error = sakamoto_test_init (&vm);
  if (error == NULL || product_core_main.core_ready != 0U
      || product_core_main.msg_id_base != UINT16_MAX
      || strstr (error->message, "unavailable") == NULL)
    {
      fprintf (stderr, "message-id setup failure was not fail-closed\n");
      return 1;
    }

  sakamoto_test_message_id_base = 42U;
  sakamoto_test_error.message = NULL;
  error = sakamoto_test_init (&vm);
  if (error != NULL || product_core_main.core_ready == 0U
      || product_core_main.msg_id_base != 42U
      || sakamoto_test_thread_safe[42U + VL_API_PRODUCT_CORE_ROOT_STOP] != 0
      || sakamoto_test_thread_safe[42U + VL_API_PRODUCT_CORE_FAIL_CLOSED_CONFIG] == 0
      || product_core_start_adapters_node.process_log2_n_stack_bytes < 18)
    {
      fprintf (stderr, "available message-id setup did not reach ready\n");
      return 1;
    }
  return 0;
}
