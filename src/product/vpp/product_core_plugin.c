/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE

/*
 * Product identity and coarse readiness share this plugin with the VPP-native
 * packet kernel graph. Root NFQUEUE exposes the dual-stack INPUT/OUTPUT
 * platform adapter. The VPN Flow Stack remains separate.
 */

#include <errno.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>

#include <vlib/vlib.h>
#include <vlib/threads.h>
#include <vlibapi/api.h>
#include <vlibmemory/api.h>
#include <vnet/plugin/plugin.h>
#include <vnet/vnet.h>
#include <vpp/app/version.h>

#include "product_core.api_enum.h"
#include "product_skimg2.h"
#include "product_subject_map.h"
#include "product_core.api_types.h"
#include "sakamoto_product_abi.h"
#include "sakamoto_product_dns_config.h"
#include "sakamoto_product_dns_config_copy.h"
#include "product_core_identity.h"
#include "product_flow_fast_aging_hook.h"
#include "product_policy_types.h"
#include "product_packet_graph.h"
#include "product_root_nfqueue_adapter.h"
#include "product_network_snapshot.h"
#include "product_vpn_tun_adapter.h"
#include "product_core_policy.h"
#include "product_observation.h"
#include "product_runtime_topology.h"
#include "product_skimg.h"

#ifndef SAKAMOTO_PRODUCT_VPP_REVISION
#error "the product plugin must be compiled with the pinned VPP revision"
#endif

typedef struct
{
  vlib_main_t *vlib_main;
  u16 msg_id_base;
  u64 generation;
  u8 core_ready;
  u64 policy_requested_revision;
  u64 policy_active_revision;
  u64 policy_generation;
  u64 policy_snapshot_hash;
  u64 policy_worker0_revision;
  u64 policy_worker1_revision;
  u32 policy_snapshot_empty;
  u32 policy_default_pass;
  u32 policy_gate_claim_count;
  u32 policy_l4_rule_count;
  u32 policy_last_apply_status_code;
  u32 policy_mixed_revision;
  u32 policy_artifact_match;
  u32 policy_generation_match;
  u8 policy_snapshot_identity[96];
  u32 policy_gate_subject_uid;
  u32 policy_gate_network_context;
  u32 policy_gate_blocked;
  u32 policy_gate_reason_id;
  u64 policy_gate_rule_id;
  u64 policy_drop_records;
  u64 policy_last_drop_revision;
  u64 policy_last_drop_rule_id;
  u64 policy_last_drop_completion_attempts;
  u32 policy_last_drop_uid;
  u32 policy_last_drop_network_context;
  u32 policy_last_drop_reason_id;
  u32 policy_last_drop_verdict;
  u32 policy_last_drop_winner;
  u32 policy_last_drop_uid_known;
  u32 policy_last_drop_device_direction;
} product_core_main_t;

product_core_main_t product_core_main;
static u32 product_core_worker_ready_count;
static int product_core_waiting_for_policy;
static int product_core_boot_skimg2_failed;
static int product_core_boot_dns_failed;
extern vlib_node_registration_t product_core_start_adapters_node;

static void
product_core_sync_skimg2_status_cache (product_core_main_t *pcm,
                                       const product_packet_graph_skimg2_info_t *info)
{
  if (!pcm || !info)
    return;
  pcm->policy_active_revision = info->active_revision;
  if (info->active_revision)
    pcm->policy_requested_revision = info->active_revision;
  u64 effective_gen = info->active
    ? (info->generation ? info->generation : pcm->generation)
    : pcm->generation;
  pcm->policy_generation = effective_gen;
  pcm->policy_snapshot_hash = info->snapshot_hash;
  pcm->policy_worker0_revision = info->active_revision;
  pcm->policy_worker1_revision = info->active_revision;
  pcm->policy_snapshot_empty = info->rule_count == 0 ? 1 : 0;
  pcm->policy_default_pass = info->default_pass;
  pcm->policy_gate_claim_count = 0;
  pcm->policy_l4_rule_count = info->rule_count;
  pcm->policy_artifact_match = info->active ? 1 : 0;
  pcm->policy_generation_match =
    (info->active && effective_gen != 0
     && (pcm->generation == 0 || effective_gen == pcm->generation)) ? 1 : 0;
  if (info->active)
    snprintf ((char *) pcm->policy_snapshot_identity,
              sizeof (pcm->policy_snapshot_identity), "skimg2/1/%llu/%llu",
              (unsigned long long) info->active_revision,
              (unsigned long long) info->snapshot_hash);
  else
    pcm->policy_snapshot_identity[0] = '\0';
}

int
product_core_policy_start (uint64_t generation)
{
  product_core_main_t *pcm = &product_core_main;
  if (generation != pcm->generation)
    return 0;
  if (product_core_boot_dns_failed)
    return 0;
  product_packet_graph_skimg2_info_t info;
  product_packet_graph_skimg2_status (&info);
  if (info.active)
    {
      product_core_boot_skimg2_failed = 0;
      product_core_sync_skimg2_status_cache (pcm, &info);
      return 1;
    }
  const char *boot_path = getenv ("SAKAMOTO_PRODUCT_SKIMG2_BOOT_PATH");
  if (!boot_path || !boot_path[0])
    {
      product_core_boot_skimg2_failed = 0;
      product_core_sync_skimg2_status_cache (pcm, &info);
      return 1;
    }
  int rc = product_packet_graph_skimg2_boot_load (pcm->vlib_main);
  if (rc != 0)
    {
      product_core_boot_skimg2_failed = 1;
      pcm->policy_last_apply_status_code = (u32) (-rc);
      return 0;
    }
  product_core_boot_skimg2_failed = 0;
  pcm->policy_last_apply_status_code = 0;
  product_packet_graph_skimg2_status (&info);
  product_core_sync_skimg2_status_cache (pcm, &info);
  return 1;
}

#define REPLY_MSG_ID_BASE product_core_main.msg_id_base
#include <vlibapi/api_helper_macros.h>

static u64
product_core_generation (void)
{
  const char *value = getenv ("SAKAMOTO_PRODUCT_GENERATION");
  if (value == NULL || *value == '\0')
    return 1;
  errno = 0;
  char *end = 0;
  unsigned long long generation = strtoull (value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || generation == 0)
    return 1;
  return (u64) generation;
}

static int
product_core_profile_is_root (void)
{
  const char *profile = getenv ("SAKAMOTO_RUNTIME_PROFILE");
  return profile != 0 && strcmp (profile, "root") == 0;
}

static product_runtime_topology_profile_t
product_core_topology_profile (void)
{
  const char *profile = getenv ("SAKAMOTO_RUNTIME_PROFILE");
  if (profile && strcmp (profile, "root") == 0)
    return PRODUCT_TOPOLOGY_ROOT;
  if (profile && strcmp (profile, "vpn") == 0)
    return PRODUCT_TOPOLOGY_VPN;
  return PRODUCT_TOPOLOGY_INVALID;
}

static product_runtime_topology_t
product_core_topology (void)
{
  return product_runtime_topology_current (product_core_topology_profile ());
}

static int
product_core_adapter_available (void)
{
  if (product_core_profile_is_root ())
    return product_root_nfqueue_adapter_available ();
  return product_vpn_tun_product_ready ();
}

static int
product_core_protection_running (void)
{
  if (product_core_profile_is_root ())
    return product_root_nfqueue_adapter_available ();
  return product_vpn_tun_product_ready ();
}

static u32
product_core_actual_thread_core (u32 thread_index)
{
  if (thread_index >= vec_len (vlib_worker_threads)) return UINT32_MAX;
  cpu_set_t allowed;
  if (sched_getaffinity ((pid_t) vlib_worker_threads[thread_index].lwp,
                         sizeof (allowed), &allowed)) return UINT32_MAX;
  u32 found = UINT32_MAX;
  for (u32 cpu = 0; cpu < CPU_SETSIZE; cpu++)
    if (CPU_ISSET (cpu, &allowed))
      {
        if (found != UINT32_MAX) return UINT32_MAX;
        found = cpu;
      }
  return found;
}

static u32
product_core_vpp_main_core (void)
{
  return product_core_actual_thread_core (0);
}

static u32
product_core_vpp_worker_thread_index (u32 worker)
{
  if (worker >= vlib_num_workers ())
    return UINT32_MAX;
  return vlib_get_worker_thread_index (worker);
}

static u32
product_core_vpp_worker_core (u32 worker)
{
  u32 thread_index = product_core_vpp_worker_thread_index (worker);
  if (thread_index == UINT32_MAX) return UINT32_MAX;
  return product_core_actual_thread_core (thread_index);
}

static u32
product_core_graph_worker_layout_ready (void)
{
  product_runtime_topology_profile_t profile = product_core_topology_profile ();
  product_runtime_topology_t topology = product_core_topology ();
  return topology.owner_count == product_packet_graph_worker_count ()
         && product_runtime_topology_valid (profile, topology,
                                             vlib_num_workers ());
}

static int
product_core_tun_io_cpu_ready (product_runtime_topology_t topology)
{
  const char *value = getenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID");
  if (!value || !topology.owner_count) return 0;
  u32 requested = (u32) strtoul (value, 0, 10);
  if (product_core_vpp_main_core () == requested ||
      product_core_vpp_worker_core (topology.tun_io_worker) != requested)
    return 0;
  for (u32 owner = 0; owner < topology.owner_count; owner++)
    if (product_core_vpp_worker_core (owner) == requested) return 0;
  return 1;
}

static clib_error_t *
product_core_topology_status_cli (vlib_main_t *vm, unformat_input_t *input,
                                  vlib_cli_command_t *command)
{
  const char *runtime_profile = getenv ("SAKAMOTO_RUNTIME_PROFILE");
  product_runtime_topology_profile_t profile;
  product_runtime_topology_t topology;
  (void) command;
  if (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    return clib_error_return (0, "show product topology takes no arguments");
  if (runtime_profile && strcmp (runtime_profile, "root") == 0)
    profile = PRODUCT_TOPOLOGY_ROOT;
  else if (runtime_profile && strcmp (runtime_profile, "vpn") == 0)
    profile = PRODUCT_TOPOLOGY_VPN;
  else
    return clib_error_return (0, "runtime profile is not Root or VPN");
  topology = product_runtime_topology_current (profile);
  vlib_cli_output (vm,
    "topology.profile=%s owner_count=%u vpp_worker_count=%u actual_vpp_workers=%u worker_init_ready=%u vpn_mode_enabled=%u ready=%u",
    runtime_profile, topology.owner_count, topology.vpp_worker_count,
    vlib_num_workers (), clib_atomic_load_acq_n (&product_core_worker_ready_count),
    product_vpn_tun_enabled (),
    product_core_graph_worker_layout_ready ());
  if (profile == PRODUCT_TOPOLOGY_VPN &&
      (topology.tun_io_worker != UINT32_MAX || topology.owner_count == 0))
    vlib_cli_output (vm,
      "topology.tun_io_lane=0 worker=%u thread_index=%u actual_core=%u is_flow_owner=%u",
      topology.tun_io_worker,
      product_core_vpp_worker_thread_index (topology.tun_io_worker),
      product_core_vpp_worker_core (topology.tun_io_worker),
      product_runtime_topology_is_owner (topology, topology.tun_io_worker));
  else
    vlib_cli_output (vm, "topology.tun_io_lane=none");
  vlib_cli_output (vm, "topology.main thread_index=0 actual_core=%u",
                   product_core_vpp_main_core ());
  for (u32 owner = 0; owner < topology.owner_count; owner++)
    vlib_cli_output (vm,
      "topology.owner=%u thread_index=%u actual_core=%u",
      owner, product_core_vpp_worker_thread_index (owner),
      product_core_vpp_worker_core (owner));
  return 0;
}

VLIB_CLI_COMMAND (product_core_topology_status_command, static) = {
  .path = "show product topology",
  .short_help = "show product topology",
  .function = product_core_topology_status_cli,
};

static void
product_core_set_policy_status_fields (vl_api_product_core_status_reply_t *rmp)
{
  product_core_main_t *pcm = &product_core_main;
  product_packet_graph_gate_status_t gate_status;
  product_packet_graph_l4_status_t l4_status;
  product_packet_graph_skimg2_info_t skinfo;
  product_packet_graph_gate_status (&gate_status);
  product_packet_graph_l4_status (&l4_status);
  product_packet_graph_skimg2_status (&skinfo);
  product_core_sync_skimg2_status_cache (pcm, &skinfo);

  u64 requested_rev = pcm->policy_requested_revision
    ? pcm->policy_requested_revision : skinfo.active_revision;
  rmp->policy_requested_revision = clib_host_to_net_u64 (requested_rev);
  rmp->policy_active_revision = clib_host_to_net_u64 (skinfo.active_revision);
  u64 effective_gen = skinfo.active
    ? (skinfo.generation ? skinfo.generation : pcm->generation)
    : pcm->generation;
  rmp->policy_generation = clib_host_to_net_u64 (effective_gen);
  rmp->policy_snapshot_hash = clib_host_to_net_u64 (skinfo.snapshot_hash);
  rmp->policy_worker0_revision = clib_host_to_net_u64 (skinfo.active_revision);
  rmp->policy_worker1_revision = clib_host_to_net_u64 (skinfo.active_revision);
  rmp->policy_snapshot_empty = htonl (skinfo.rule_count == 0 ? 1U : 0U);
  rmp->policy_default_pass = htonl (skinfo.default_pass);
  rmp->policy_gate_claim_count = htonl (0U);
  rmp->policy_l4_rule_count = htonl (skinfo.rule_count);
  rmp->policy_last_apply_status_code =
    htonl (pcm->policy_last_apply_status_code);
  rmp->policy_mixed_revision = htonl (0U);
  rmp->policy_artifact_match = htonl (skinfo.active ? 1U : 0U);
  rmp->policy_generation_match = htonl (
    (skinfo.active && effective_gen != 0
     && (pcm->generation == 0 || effective_gen == pcm->generation)) ? 1U : 0U);
  clib_memset (rmp->policy_snapshot_identity, 0,
               sizeof (rmp->policy_snapshot_identity));
  clib_memcpy (rmp->policy_snapshot_identity, pcm->policy_snapshot_identity,
               sizeof (pcm->policy_snapshot_identity));
  rmp->policy_drop_records = clib_host_to_net_u64 (gate_status.drop_records);
  rmp->policy_l4_match_records =
    clib_host_to_net_u64 (l4_status.match_records);
}

static void
product_core_set_policy_diagnostics_fields (
  vl_api_product_core_diagnostics_reply_t *rmp)
{
  product_core_main_t *pcm = &product_core_main;
  product_packet_graph_gate_status_t gate_status;
  product_packet_graph_l4_status_t l4_status;
  product_packet_graph_gate_status (&gate_status);
  product_packet_graph_l4_status (&l4_status);

  rmp->policy_gate_subject_uid = htonl (pcm->policy_gate_subject_uid);
  rmp->policy_gate_network_context = htonl (pcm->policy_gate_network_context);
  rmp->policy_gate_blocked = pcm->policy_gate_blocked != 0;
  rmp->policy_gate_reason_id = htonl (pcm->policy_gate_reason_id);
  rmp->policy_gate_rule_id = clib_host_to_net_u64 (pcm->policy_gate_rule_id);
  rmp->policy_last_drop_revision =
    clib_host_to_net_u64 (gate_status.last_drop_revision);
  rmp->policy_last_drop_rule_id =
    clib_host_to_net_u64 (gate_status.last_drop_rule_id);
  rmp->policy_last_drop_completion_attempts =
    clib_host_to_net_u64 (gate_status.last_drop_completion_attempts);
  rmp->policy_last_drop_uid = htonl (gate_status.last_drop_uid);
  rmp->policy_last_drop_network_context =
    htonl (gate_status.last_drop_network_context);
  rmp->policy_last_drop_reason_id =
    htonl (gate_status.last_drop_reason_id);
  rmp->policy_last_drop_verdict = htonl (gate_status.last_drop_verdict);
  rmp->policy_last_drop_winner = htonl (gate_status.last_drop_winner);
  rmp->policy_last_drop_uid_known = gate_status.last_drop_uid_known != 0;
  rmp->policy_last_drop_device_direction =
    htonl (gate_status.last_drop_device_direction);
  rmp->policy_l4_active_revision =
    clib_host_to_net_u64 (l4_status.active_revision);
  rmp->policy_l4_rule_id = clib_host_to_net_u64 (l4_status.rule_id);
  rmp->policy_l4_no_match_records =
    clib_host_to_net_u64 (l4_status.no_match_records);
  rmp->policy_l4_last_match_revision =
    clib_host_to_net_u64 (l4_status.last_match_revision);
  rmp->policy_l4_last_match_rule_id =
    clib_host_to_net_u64 (l4_status.last_match_rule_id);
  rmp->policy_l4_subject_uid = htonl (l4_status.subject_uid);
  rmp->policy_l4_network_context = htonl (l4_status.network_context_id);
  rmp->policy_l4_ip_family = htonl (l4_status.rule_id == 0
                                      ? 0 : 4);
  rmp->policy_l4_ip_protocol = htonl (l4_status.protocol);
  rmp->policy_l4_direction = htonl (l4_status.direction);
  rmp->policy_l4_action = htonl (l4_status.action);
  rmp->policy_l4_priority = htonl (l4_status.priority);
  rmp->policy_l4_order = htonl (l4_status.order);
  rmp->policy_l4_reason_id = htonl (l4_status.reason_id);
  rmp->policy_l4_last_match_uid = htonl (l4_status.last_match_uid);
  rmp->policy_l4_last_match_network_context =
    htonl (l4_status.last_match_network_context);
  rmp->policy_l4_last_match_reason_id =
    htonl (l4_status.last_match_reason_id);
  rmp->policy_l4_last_match_verdict = htonl (l4_status.last_match_verdict);
  rmp->policy_l4_last_match_winner = htonl (l4_status.last_match_winner);
  rmp->policy_l4_last_match_uid_known =
    htonl (l4_status.last_match_uid_known);
  rmp->policy_l4_last_match_device_direction =
    htonl (l4_status.last_match_device_direction);
  rmp->policy_l4_last_match_action = htonl (l4_status.last_match_action);
  rmp->policy_l4_last_evaluation_result =
    htonl (l4_status.last_evaluation_result);
  rmp->policy_l4_last_evaluation_verdict =
    htonl (l4_status.last_evaluation_verdict);
  rmp->policy_l4_last_evaluation_device_direction =
    htonl (l4_status.last_evaluation_device_direction);
  rmp->policy_l4_view_active = htonl (l4_status.view_active);
  rmp->policy_l4_view_rule_count = htonl (l4_status.view_rule_count);
  rmp->policy_l4_view_max_probes = htonl (l4_status.view_max_probes);
  rmp->policy_l4_view_last_match_winner_rank =
    htonl (l4_status.last_match_winner_rank);
  rmp->policy_l4_view_last_match_probes =
    htonl (l4_status.last_match_probes);
  rmp->policy_l4_view_last_match_candidate_count =
    htonl (l4_status.last_match_candidate_count);
  rmp->policy_l4_view_last_no_match_reason =
    htonl (l4_status.last_no_match_reason);
  rmp->policy_l4_typed_match_policy_key =
    clib_host_to_net_u64 (l4_status.typed_match_policy_key);
  rmp->policy_l4_typed_match_probe_key =
    clib_host_to_net_u64 (l4_status.typed_match_probe_key);
  rmp->policy_l4_last_evaluation_probe_key =
    clib_host_to_net_u64 (l4_status.last_evaluation_probe_key);
}

static void
vl_api_product_core_status_t_handler (vl_api_product_core_status_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_status_reply_t *rmp;
  int rv = 0;
  (void) mp;

  REPLY_MACRO2 (VL_API_PRODUCT_CORE_STATUS_REPLY,
                ({
                  rmp->retval = htonl (rv);
                  rmp->abi_version = htonl (SAKAMOTO_PRODUCT_ABI_VERSION);
                  rmp->api_version = htonl (SAKAMOTO_PRODUCT_API_VERSION);
                  rmp->generation = clib_host_to_net_u64 (pcm->generation);
                  rmp->core_ready = pcm->core_ready;
                  rmp->adapter_available =
                    product_core_adapter_available () ? 1 : 0;
                  rmp->protection_running =
                    product_core_protection_running () ? 1 : 0;
                  rmp->vpn_tun_fd_attached =
                    clib_host_to_net_u64 (product_vpn_tun_attached ());
                  u32 owner_count = product_packet_graph_worker_count ();
                  if (owner_count > PRODUCT_VPP_MAX_FLOW_OWNERS)
                    owner_count = PRODUCT_VPP_MAX_FLOW_OWNERS;
                  rmp->product_graph_worker_count = htonl (owner_count);
                  rmp->product_graph_vpp_worker_count =
                    htonl (vlib_num_workers ());
                  rmp->product_graph_tun_io_worker_index =
                    htonl (product_core_topology ().tun_io_worker);
                  rmp->product_graph_vpp_main_core =
                    htonl (product_core_vpp_main_core ());
                  rmp->product_graph_vpp_worker0_core =
                    htonl (product_core_vpp_worker_core (0));
                  rmp->product_graph_vpp_worker1_thread_index =
                    htonl (product_core_vpp_worker_thread_index (1));
                  rmp->product_graph_vpp_worker1_core =
                    htonl (product_core_vpp_worker_core (1));
                  for (u32 owner = 0; owner < owner_count; owner++)
                    {
                      rmp->product_graph_vpp_owner_thread_index[owner] =
                        htonl (product_core_vpp_worker_thread_index (owner));
                      rmp->product_graph_vpp_owner_core[owner] =
                        htonl (product_core_vpp_worker_core (owner));
                    }
                  rmp->product_graph_enabled =
                    htonl (product_packet_graph_enabled ());
                  rmp->product_graph_accepting =
                    htonl (product_packet_graph_accepting ());
                  rmp->product_graph_worker_layout_ready =
                    htonl (product_core_graph_worker_layout_ready ());
                  product_core_set_policy_status_fields (rmp);
                  clib_memset (rmp->artifact_id, 0, sizeof (rmp->artifact_id));
                  clib_memset (rmp->api_identity, 0, sizeof (rmp->api_identity));
                  clib_memset (rmp->vpp_revision, 0, sizeof (rmp->vpp_revision));
                  clib_memcpy (rmp->artifact_id,
                               SAKAMOTO_PRODUCT_ARTIFACT_ID,
                               sizeof (SAKAMOTO_PRODUCT_ARTIFACT_ID));
                  clib_memcpy (rmp->api_identity,
                               SAKAMOTO_PRODUCT_API_IDENTITY,
                               sizeof (SAKAMOTO_PRODUCT_API_IDENTITY));
                  clib_memcpy (rmp->vpp_revision,
                               SAKAMOTO_PRODUCT_MANIFEST_VPP_REVISION,
                               sizeof (SAKAMOTO_PRODUCT_MANIFEST_VPP_REVISION));
                  uint32_t health_flags = 0U;
                  uint64_t queue_overflows = 0ULL;
                  product_packet_graph_runtime_health_summary (
                    &health_flags, &queue_overflows);
                  rmp->runtime_health_flags = htonl (health_flags);
                  rmp->queue_overflow_count =
                    clib_host_to_net_u64 (queue_overflows);
                  rmp->reassembly_fail_closed_drops = clib_host_to_net_u64 (
                    product_packet_graph_reassembly_fail_closed_drops ());
                }));
}

static void
vl_api_product_core_diagnostics_t_handler (
  vl_api_product_core_diagnostics_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_diagnostics_reply_t *rmp;
  int rv = 0;
  (void) mp;

  REPLY_MACRO2 (VL_API_PRODUCT_CORE_DIAGNOSTICS_REPLY,
                ({
                  rmp->retval = htonl (rv);
                  rmp->abi_version = htonl (SAKAMOTO_PRODUCT_ABI_VERSION);
                  rmp->api_version = htonl (SAKAMOTO_PRODUCT_API_VERSION);
                  rmp->generation = clib_host_to_net_u64 (pcm->generation);
                  rmp->root_nfqueue_queue_id =
                    htonl (product_root_nfqueue_adapter_queue_id ());
                  rmp->root_nfqueue_queue_last =
                    htonl (product_root_nfqueue_adapter_queue_last ());
                  rmp->root_nfqueue_lane_count =
                    htonl (product_root_nfqueue_adapter_lane_count ());
                  rmp->root_nfqueue_ready_lane_mask =
                    htonl (product_root_nfqueue_adapter_ready_lane_mask ());
                  rmp->root_nfqueue_generation =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_generation ());
                  rmp->root_nfqueue_verdict_attempts =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_verdict_attempts ());
                  rmp->root_nfqueue_internal_settlements =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_internal_settlements ());
                  rmp->root_nfqueue_buffer_returns =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_buffer_returns ());
                  rmp->root_nfqueue_origin_local_completions =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_origin_local_completions ());
                  rmp->root_nfqueue_origin_remote_completions =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_origin_remote_completions ());
                  rmp->root_nfqueue_lane0_verdict_attempts =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_lane_verdict_attempts (0));
                  rmp->root_nfqueue_lane1_verdict_attempts =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_lane_verdict_attempts (1));
                  rmp->root_nfqueue_input_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_input_packets ());
                  rmp->root_nfqueue_output_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_output_packets ());
                  rmp->root_nfqueue_ipv4_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_ipv4_packets ());
                  rmp->root_nfqueue_ipv6_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_ipv6_packets ());
                  rmp->root_nfqueue_tcp_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_tcp_packets ());
                  rmp->root_nfqueue_udp_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_udp_packets ());
                  rmp->root_nfqueue_uid_known_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_uid_known_packets ());
                  rmp->root_nfqueue_uid_unknown_packets =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_uid_unknown_packets ());
                  rmp->root_nfqueue_last_ip_family =
                    htonl (product_root_nfqueue_adapter_last_ip_family ());
                  rmp->root_nfqueue_last_protocol =
                    htonl (product_root_nfqueue_adapter_last_protocol ());
                  rmp->root_nfqueue_last_hook =
                    htonl (product_root_nfqueue_adapter_last_hook ());
                  rmp->root_nfqueue_last_uid_known =
                    htonl (product_root_nfqueue_adapter_last_uid_known ());
                  rmp->root_nfqueue_last_uid =
                    htonl (product_root_nfqueue_adapter_last_uid ());
                  rmp->root_nfqueue_last_queue_id =
                    htonl (product_root_nfqueue_adapter_last_queue_id ());
                  rmp->root_nfqueue_last_packet_id =
                    htonl (product_root_nfqueue_adapter_last_packet_id ());
                  rmp->root_nfqueue_verdict_succeeded =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_verdict_succeeded ());
                  rmp->root_nfqueue_verdict_failed_definite =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_verdict_failed_definite ());
                  rmp->root_nfqueue_verdict_outcome_unknown =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_verdict_outcome_unknown ());
                  rmp->root_nfqueue_ingress_identity_missing =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_ingress_identity_missing ());
                  rmp->root_nfqueue_graph_submit_fail_opens =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_graph_submit_fail_opens ());
                  rmp->root_nfqueue_non_owner_bypasses =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_non_owner_bypasses ());
                  rmp->root_nfqueue_duplicate_completion_drops =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_duplicate_completion_drops ());
                  rmp->root_nfqueue_stale_completion_drops =
                    clib_host_to_net_u64 (
                      product_root_nfqueue_adapter_stale_completion_drops ());
                  rmp->vpn_direct_udp4_socket_attached =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_direct_udp4_protect_succeeded =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_direct_udp4_bind_succeeded =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_tun_ingress_packets =
                    clib_host_to_net_u64 (product_vpn_tun_captured ());
                  rmp->vpn_tun_udp4_tun_origin_packets =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_flow_stack_admissions =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_direct_udp4_send_succeeded =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_direct_udp4_transport_failed =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_flow_stack_return_packets =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_flow_stack_return_provenance_packets =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_tun_write_completions =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_infrastructure_faults =
                    clib_host_to_net_u64 (0);
                  rmp->vpn_duplicate_or_stale_drops =
                    clib_host_to_net_u64 (0);
                  rmp->product_graph_hash_seed =
                    clib_host_to_net_u64 (product_packet_graph_hash_seed ());
                  rmp->product_graph_handoff_credits =
                    htonl (product_packet_graph_handoff_credits ());
                  rmp->product_graph_vpp_worker0_thread_index =
                    htonl (product_core_vpp_worker_thread_index (0));
                  rmp->product_graph_obligation_debt =
                    clib_host_to_net_u64 (
                      product_packet_graph_obligation_debt ());
                  rmp->product_graph_buffer_debt =
                    clib_host_to_net_u64 (product_packet_graph_buffer_debt ());
                  rmp->product_graph_handoff_debt =
                    clib_host_to_net_u64 (product_packet_graph_handoff_debt ());
                  product_core_set_policy_diagnostics_fields (rmp);
                  uint32_t health_flags = 0U;
                  uint64_t queue_overflows = 0ULL;
                  product_packet_graph_runtime_health_summary (
                    &health_flags, &queue_overflows);
                  rmp->runtime_health_flags = htonl (health_flags);
                  rmp->queue_overflow_count =
                    clib_host_to_net_u64 (queue_overflows);
                  rmp->reassembly_fail_closed_drops = clib_host_to_net_u64 (
                    product_packet_graph_reassembly_fail_closed_drops ());
                }));
}

static void
vl_api_product_core_observation_query_t_handler (vl_api_product_core_observation_query_t *mp)
{
  vl_api_product_core_observation_query_reply_t *rmp;
  product_observation_status_t status;
  product_observation_status (&status);
  int rv = clib_net_to_host_u64 (mp->generation) == product_core_main.generation ? 0 : -1;
#define OBS_FIELD(name) rmp->channels[i].name = clib_host_to_net_u64 (status.channels[i].name)
  REPLY_MACRO2_ZERO (VL_API_PRODUCT_CORE_OBSERVATION_QUERY_REPLY, ({
    rmp->retval = htonl (rv);
    rmp->generation = clib_host_to_net_u64 (product_core_main.generation);
    rmp->mapping_bytes = clib_host_to_net_u64 (status.mapping_bytes);
    rmp->version = htonl (status.version); rmp->owners = htonl (status.owners);
    rmp->flow_capacity = htonl (status.flow_capacity); rmp->connected = htonl (status.connected);
    rmp->blocked_capacity = htonl (status.blocked_capacity);
    for (unsigned i = 0; i < PRODUCT_OBSERVATION_OWNERS; i++) {
      rmp->blocked_active[i] = htonl (status.blocked_active[i]);
      rmp->blocked_capacity_misses[i] = clib_host_to_net_u64 (status.blocked_capacity_misses[i]);
      rmp->blocked_retired[i] = clib_host_to_net_u64 (status.blocked_retired[i]);
    }
    for (unsigned i = 0; i < PRODUCT_OBSERVATION_CHANNELS; i++) {
      OBS_FIELD (attempted); OBS_FIELD (published); OBS_FIELD (full); OBS_FIELD (oversize);
      OBS_FIELD (consumed); OBS_FIELD (notify_errors); OBS_FIELD (allocation_lost);
      OBS_FIELD (pending); OBS_FIELD (notifications);
      for (unsigned j = 0; j < 3; j++) {
        rmp->channels[i].basic_packets[j] = clib_host_to_net_u64 (status.channels[i].basic_packets[j]);
        rmp->channels[i].basic_bytes[j] = clib_host_to_net_u64 (status.channels[i].basic_bytes[j]);
      }
      rmp->channels[i].occupancy = htonl (status.channels[i].occupancy);
      rmp->channels[i].capacity = htonl (status.channels[i].capacity);
    }
  }));
#undef OBS_FIELD
}

static void
vl_api_product_core_flow_query_t_handler (vl_api_product_core_flow_query_t *mp)
{
  vl_api_product_core_flow_query_reply_t *rmp;
  sakamoto_product_flow_page_t page;
  int rv = product_packet_graph_flow_query (
    clib_net_to_host_u64 (mp->generation), clib_net_to_host_u32 (mp->cursor),
    &page);
#define FLOW_U64(field) out->field = clib_host_to_net_u64 (in->field)
#define FLOW_U32(field) out->field = htonl (in->field)
  REPLY_MACRO2_ZERO (VL_API_PRODUCT_CORE_FLOW_QUERY_REPLY, ({
    rmp->retval = htonl (rv);
    if (!rv)
      {
        rmp->generation = clib_host_to_net_u64 (page.generation);
        rmp->owner_count = htonl (page.owner_count);
        for (unsigned worker = 0; worker < page.owner_count; worker++)
          {
            rmp->allocated_bytes[worker] = clib_host_to_net_u64 (page.allocated_bytes[worker]);
            rmp->capacity_misses[worker] = clib_host_to_net_u64 (page.capacity_misses[worker]);
            rmp->capacity[worker] = htonl (page.capacity[worker]);
            rmp->active[worker] = htonl (page.active[worker]);
            rmp->high_watermark[worker] = htonl (page.high_watermark[worker]);
          }
        rmp->cursor = htonl (page.cursor);
        rmp->next_cursor = htonl (page.next_cursor);
        rmp->scanned = htonl (page.scanned);
        rmp->count = htonl (page.count);
        rmp->done = htonl (page.done);
        for (unsigned i = 0; i < page.count; i++)
          {
            sakamoto_product_flow_entry_t *in = &page.entries[i];
            vl_api_product_flow_query_entry_t *out = &rmp->entries[i];
            FLOW_U64 (incarnation); FLOW_U64 (first_seen); FLOW_U64 (last_seen);
            FLOW_U64 (policy_generation); FLOW_U64 (policy_revision);
            FLOW_U64 (policy_hash); FLOW_U64 (winner); FLOW_U64 (protocols);
            FLOW_U32 (worker); FLOW_U32 (slot); FLOW_U32 (uid);
            FLOW_U32 (network); FLOW_U32 (query_class);
            FLOW_U32 (sni_result); FLOW_U32 (sni_stop); FLOW_U32 (lpi_stop);
            for (unsigned side = 0; side < 2; side++)
              {
                out->packets[side] = clib_host_to_net_u64 (in->packets[side]);
                out->bytes[side] = clib_host_to_net_u64 (in->bytes[side]);
                out->ports[side] = clib_host_to_net_u16 (in->ports[side]);
              }
            out->family = in->family; out->protocol = in->protocol;
            out->kind = in->kind; out->origin_is_a = in->origin_is_a;
            out->flow_origin_direction = in->flow_origin_direction;
            out->last_device_direction = in->last_device_direction;
            out->last_flow_direction = in->last_flow_direction;
            out->protocols_available = in->protocols_available;
            memcpy (out->addresses, in->addresses, sizeof out->addresses);
            memcpy (&out->target_names, &in->target_names, sizeof out->target_names);
            memcpy (&out->recognition, &in->recognition, sizeof out->recognition);
            out->subject_id = clib_host_to_net_u64 (in->subject_id);
            out->subject_kind = in->subject_kind;
            memset (out->subject_reserved, 0, sizeof out->subject_reserved);
            for (unsigned side = 0; side < 2; side++)
              {
                const product_observation_attribution_t *a = &in->attribution[side];
                vl_api_product_flow_query_attribution_t *b = &out->attribution[side];
                b->segment = clib_host_to_net_u64 (a->segment);
                b->start_packets = clib_host_to_net_u64 (a->start_packets);
                b->start_bytes = clib_host_to_net_u64 (a->start_bytes);
                b->activity_utc_us = clib_host_to_net_u64 (a->activity_utc_us);
                b->policy_generation = clib_host_to_net_u64 (a->policy_generation);
                b->policy_revision = clib_host_to_net_u64 (a->policy_revision);
                b->policy_hash = clib_host_to_net_u64 (a->policy_hash);
                b->winner = clib_host_to_net_u64 (a->winner);
                b->uid = htonl (a->uid); b->network = htonl (a->network);
                b->declared_action = a->declared_action;
                b->actual_action = a->actual_action;
                b->mode = a->mode; b->valid = a->valid;
                _Static_assert (sizeof (*b) == sizeof (*a),
                                "VPP API attribution layout must match product_observation_attribution_t");
                _Static_assert (offsetof (product_observation_attribution_t, scope_id) == 140,
                                "scope_id offset must match API padding[4]");
                _Static_assert (offsetof (product_observation_attribution_t, scope_drop_reason) == 153,
                                "scope_drop_reason offset must match API protocol_padding[0]");
                memcpy (b->name, a->name, sizeof b->name);
                b->protocol_set = clib_host_to_net_u64 (a->protocol_set);
                b->protocols_available = a->protocols_available;
                u8 *raw = (u8 *) b;
                raw[140] = (u8) (a->scope_id & 0xFFU);
                raw[141] = (u8) ((a->scope_id >> 8) & 0xFFU);
                raw[142] = (u8) ((a->scope_id >> 16) & 0xFFU);
                raw[143] = (u8) ((a->scope_id >> 24) & 0xFFU);
                raw[153] = a->scope_drop_reason;
                raw[154] = a->subject_kind;
                memset (raw + 155, 0, 5);
              }
          }
      }
  }));
#undef FLOW_U64
#undef FLOW_U32
}

static void
vl_api_product_core_sni_query_t_handler (vl_api_product_core_sni_query_t *mp)
{
  vl_api_product_core_sni_query_reply_t *rmp;
  sakamoto_product_sni_status_t status={0};
  int rv=product_packet_graph_sni_query(clib_net_to_host_u64(mp->generation),
    clib_net_to_host_u32(mp->worker),clib_net_to_host_u32(mp->slot),
    clib_net_to_host_u64(mp->incarnation),&status);
  REPLY_MACRO2(VL_API_PRODUCT_CORE_SNI_QUERY_REPLY, ({
    rmp->retval=htonl(rv);
    rmp->generation=clib_host_to_net_u64(status.generation);
    rmp->incarnation=clib_host_to_net_u64(status.incarnation);
    rmp->protocols=clib_host_to_net_u64(status.protocols);
    rmp->worker=clib_host_to_net_u32(status.worker);
    rmp->slot=clib_host_to_net_u32(status.slot);
    rmp->result=clib_host_to_net_u32(status.result);
    rmp->stop=clib_host_to_net_u32(status.stop);
    rmp->attempts=clib_host_to_net_u32(status.attempts);
    rmp->bytes=clib_host_to_net_u32(status.bytes);
    rmp->work=clib_host_to_net_u32(status.work);
    rmp->cache_bytes=clib_host_to_net_u32(status.cache_bytes);
    rmp->name_length=clib_host_to_net_u32(status.name_length);
    rmp->protocols_available=clib_host_to_net_u32(status.protocols_available);
    memcpy(rmp->name,status.name,sizeof status.name);
  }));
}

static void
vl_api_product_core_skimg2_publish_t_handler (
  vl_api_product_core_skimg2_publish_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_skimg2_publish_reply_t *rmp;
  if (!vl_api_client_index_to_registration (mp->client_index))
    return;

  u64 generation = clib_net_to_host_u64 (mp->generation);
  u64 max_bytes = clib_net_to_host_u64 (mp->max_bytes);
  char path[256];
  memcpy (path, mp->path, sizeof (path));
  path[sizeof (path) - 1] = '\0';

  int rv = 0;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  product_packet_graph_skimg2_info_t info;
  clib_memset (&info, 0, sizeof (info));
  if (generation != pcm->generation)
    {
      rv = -5;
      err = PRODUCT_SKIMG_ARGUMENT;
    }
  else
    {
      rv = product_packet_graph_skimg2_publish_path (
        pcm->vlib_main, generation, path, max_bytes, &info, &err);
      if (rv == 0)
        {
          product_core_boot_skimg2_failed = 0;
          pcm->policy_last_apply_status_code = 0;
          product_core_sync_skimg2_status_cache (pcm, &info);
          if (product_core_waiting_for_policy && !product_core_boot_dns_failed)
            vlib_process_signal_event (
              pcm->vlib_main, product_core_start_adapters_node.index, 1, 0);
        }
      else
        {
          pcm->policy_last_apply_status_code = (u32) err;
          product_packet_graph_skimg2_status (&info);
        }
    }

  REPLY_MACRO2_ZERO (VL_API_PRODUCT_CORE_SKIMG2_PUBLISH_REPLY, ({
    rmp->retval = htonl (rv);
    rmp->error_code = htonl ((u32) err);
    rmp->generation = clib_host_to_net_u64 (pcm->generation);
    rmp->active_revision = clib_host_to_net_u64 (info.active_revision);
    rmp->epoch = clib_host_to_net_u64 (info.epoch);
    rmp->snapshot_hash = clib_host_to_net_u64 (info.snapshot_hash);
    rmp->rule_count = htonl (info.rule_count);
    rmp->domain_count = htonl (info.domain_count);
    rmp->scope_count = htonl (info.scope_count);
    rmp->reserved = htonl (0U);
  }));
}

static void
vl_api_product_core_skimg2_clear_t_handler (
  vl_api_product_core_skimg2_clear_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_skimg2_clear_reply_t *rmp;
  if (!vl_api_client_index_to_registration (mp->client_index))
    return;

  u64 generation = clib_net_to_host_u64 (mp->generation);
  int rv = 0;
  u64 epoch = 0;
  if (generation != pcm->generation)
    rv = -5;
  else
    {
      int rc = product_packet_graph_skimg2_clear (pcm->vlib_main);
      rv = (rc == PRODUCT_SKIMG_OK) ? 0 : -1;
      if (rv == 0)
        {
          product_packet_graph_skimg2_info_t info;
          product_packet_graph_skimg2_status (&info);
          epoch = info.epoch;
          product_core_sync_skimg2_status_cache (pcm, &info);
        }
    }

  REPLY_MACRO2_ZERO (VL_API_PRODUCT_CORE_SKIMG2_CLEAR_REPLY, ({
    rmp->retval = htonl (rv);
    rmp->generation = clib_host_to_net_u64 (pcm->generation);
    rmp->epoch = clib_host_to_net_u64 (epoch);
  }));
}

static void
vl_api_product_core_dns_config_t_handler (
  vl_api_product_core_dns_config_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_dns_config_reply_t *rmp;
  if (!vl_api_client_index_to_registration (mp->client_index))
    return;

  u64 generation = clib_net_to_host_u64 (mp->generation);
  u64 revision = clib_net_to_host_u64 (mp->revision);
  u32 op = ntohl (mp->op);
  sakamoto_product_dns_config_t req_dns;
  clib_memset (&req_dns, 0, sizeof (req_dns));
  SAKAMOTO_DNS_CONFIG_COPY (req_dns, mp->dns, ntohl);

  int rv = 0;
  u32 error_code = 0;
  if (generation != pcm->generation)
    {
      rv = -5;
      error_code = 1;
    }
  else if (op == SAKAMOTO_DNS_CONFIG_OP_QUERY)
    error_code = 0;
  else if (op == SAKAMOTO_DNS_CONFIG_OP_APPLY)
    {
      u64 active_rev = 0;
      product_packet_result_t pr = product_packet_graph_publish_dns_config (
        generation, revision, &req_dns, &active_rev);
      if (pr != PRODUCT_PACKET_OK)
        {
          rv = -1;
          error_code = (u32) pr;
        }
      else
        {
          product_core_boot_dns_failed = 0;
          if (product_core_waiting_for_policy && !product_core_boot_skimg2_failed)
            vlib_process_signal_event (
              pcm->vlib_main, product_core_start_adapters_node.index, 1, 0);
        }
    }
  else
    {
      rv = -1;
      error_code = 2;
    }

  sakamoto_product_dns_config_t active_dns;
  u64 active_revision = 0;
  clib_memset (&active_dns, 0, sizeof (active_dns));
  product_packet_graph_dns_config_snapshot (&active_dns, &active_revision, NULL);

  REPLY_MACRO2_ZERO (VL_API_PRODUCT_CORE_DNS_CONFIG_REPLY, ({
    rmp->retval = htonl (rv);
    rmp->error_code = htonl (error_code);
    rmp->generation = clib_host_to_net_u64 (pcm->generation);
    rmp->active_revision = clib_host_to_net_u64 (active_revision);
    SAKAMOTO_DNS_CONFIG_COPY (rmp->dns, active_dns, htonl);
  }));
}

static void
vl_api_product_core_network_publish_t_handler (
  vl_api_product_core_network_publish_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_network_publish_reply_t *rmp;
  sakamoto_product_network_snapshot_t snapshot = {0};
  u64 generation = clib_net_to_host_u64 (mp->generation);
  snapshot.revision = clib_net_to_host_u64 (mp->revision);
  snapshot.event_elapsed_ns = clib_net_to_host_u64 (mp->event_elapsed_ns);
  snapshot.count = ntohl (mp->count);
  snapshot.reserved = ntohl (mp->reserved);
  for (u32 i = 0; i < SAKAMOTO_PRODUCT_NETWORK_MAX_INTERFACES; ++i)
    {
      snapshot.entries[i].linux_ifindex = ntohl (mp->entries[i].linux_ifindex);
      snapshot.entries[i].context = ntohl (mp->entries[i].network_context);
    }
  snapshot.dns_count = ntohl (mp->dns_count);
  snapshot.dns_ifindex = ntohl (mp->dns_ifindex);
  for (u32 i = 0; i < SAKAMOTO_PRODUCT_NETWORK_MAX_DNS; ++i)
    {
      snapshot.dns[i].family = ntohl (mp->dns[i].family);
      memcpy (snapshot.dns[i].address, mp->dns[i].address, 16);
    }
  int rv = generation == pcm->generation && pcm->core_ready
    && product_network_snapshot_publish (pcm->vlib_main, generation, &snapshot)
    ? 0 : -1;
  REPLY_MACRO2 (VL_API_PRODUCT_CORE_NETWORK_PUBLISH_REPLY,
               ({ rmp->retval = htonl (rv); }));
}

static void
vl_api_product_core_root_stop_t_handler (vl_api_product_core_root_stop_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_root_stop_reply_t *rmp;
  u64 generation = clib_net_to_host_u64 (mp->generation);
  /* Default VPP API dispatch holds the worker barrier. No blocking wait
   * here: the supervisor retries only after this reply releases workers. */
  int stopped = product_core_profile_is_root () && generation == pcm->generation
    ? product_root_nfqueue_adapter_stop_step (pcm->vlib_main, generation) : -1;
  int rv = stopped < 0 ? -1 : 0;
  REPLY_MACRO2 (VL_API_PRODUCT_CORE_ROOT_STOP_REPLY,
    ({ rmp->retval = htonl (rv);
       rmp->generation = clib_host_to_net_u64 (pcm->generation);
       rmp->stopped = htonl (stopped == 1); }));
}

static void
vl_api_product_core_ct_fastpath_config_t_handler (
  vl_api_product_core_ct_fastpath_config_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_ct_fastpath_config_reply_t *rmp;
  u64 expected_generation = clib_net_to_host_u64 (mp->expected_generation);
  u32 flush_slot_mask = clib_net_to_host_u32 (mp->flush_slot_mask);
  u8 enable = mp->enable ? 1U : 0U;
  uint8_t active_enabled = 0U;
  uint32_t flushed_entries = 0U;
  int rv = 0;
  if (!product_core_profile_is_root ())
    rv = -EOPNOTSUPP;
  else if (expected_generation != 0 && expected_generation != pcm->generation)
    rv = -ESTALE;
  else
    rv = product_packet_graph_ct_fastpath_config (
      pcm->vlib_main, enable, flush_slot_mask, 0U,
      &active_enabled, &flushed_entries);
  REPLY_MACRO2 (VL_API_PRODUCT_CORE_CT_FASTPATH_CONFIG_REPLY,
    ({ rmp->retval = htonl (rv);
       rmp->flushed_conntrack_entries = htonl (flushed_entries);
       rmp->active_enabled = active_enabled; }));
}

static void
vl_api_product_core_subject_map_publish_t_handler (
  vl_api_product_core_subject_map_publish_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_subject_map_publish_reply_t *rmp;
  u64 expected_generation = clib_net_to_host_u64 (mp->expected_generation);
  u64 revision = clib_net_to_host_u64 (mp->revision);
  u16 count = ntohs (mp->entry_count);
  uint64_t active_revision = 0U;
  uint64_t active_version = 0U;
  uint32_t entry_count = 0U;
  int rv = 0;
  if (expected_generation != 0 && expected_generation != pcm->generation)
    rv = -ESTALE;
  else if (count > 64U)
    rv = -EINVAL;
  else
    {
      product_subject_map_entry_t inputs[64];
      for (u16 i = 0; i < count; ++i)
        {
          inputs[i].uid = ntohl (mp->entries[i].uid);
          inputs[i].count = mp->entries[i].subject_count;
          inputs[i].reserved[0] = 0;
          inputs[i].reserved[1] = 0;
          inputs[i].reserved[2] = 0;
          for (u32 j = 0; j < PRODUCT_SUBJECT_MAP_MAX_ALIASES; ++j)
            inputs[i].subject_ids[j] =
              clib_net_to_host_u64 (mp->entries[i].subject_ids[j]);
        }
      rv = product_packet_graph_subject_map_publish (
        0U, revision, mp->platform, mp->flags, inputs, count,
        &active_revision, &active_version, &entry_count);
    }
  REPLY_MACRO2 (VL_API_PRODUCT_CORE_SUBJECT_MAP_PUBLISH_REPLY,
    ({ rmp->retval = htonl (rv);
       rmp->active_revision = clib_host_to_net_u64 (active_revision);
       rmp->active_version = clib_host_to_net_u64 (active_version);
       rmp->entry_count = htonl (entry_count); }));
}

static void
vl_api_product_core_fail_closed_config_t_handler (
  vl_api_product_core_fail_closed_config_t *mp)
{
  product_core_main_t *pcm = &product_core_main;
  vl_api_product_core_fail_closed_config_reply_t *rmp;
  u64 expected_generation = clib_net_to_host_u64 (mp->expected_generation);
  u8 enable = mp->enable ? 1U : 0U;
  uint8_t active_enabled = 0U;
  int rv = 0;
  if (expected_generation != 0 && expected_generation != pcm->generation)
    rv = -ESTALE;
  else
    rv = product_packet_graph_fail_closed_config (enable, 0U, &active_enabled);
  REPLY_MACRO2 (VL_API_PRODUCT_CORE_FAIL_CLOSED_CONFIG_REPLY,
    ({ rmp->retval = htonl (rv);
       rmp->active_enabled = active_enabled; }));
}

#include "product_core.api.c"

static clib_error_t *
product_core_init (vlib_main_t *vm)
{
#ifndef SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  if (product_flow_fast_aging_latch_env)
#endif
    product_flow_fast_aging_latch_env ();
  product_vpn_tun_mode_init ();
  product_core_main_t *pcm = &product_core_main;
  pcm->vlib_main = vm;
  pcm->generation = product_core_generation ();
  pcm->msg_id_base = setup_message_id_table ();
  if (pcm->msg_id_base == UINT16_MAX)
    {
      pcm->core_ready = 0;
      return clib_error_return (0,
                                "product core API message ID table unavailable");
    }
  /* SKIMG2 publish/clear and DNS config manage their own worker barrier only
   * when resource scope reconciliation requires it. */
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_SKIMG2_PUBLISH, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_SKIMG2_CLEAR, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_DNS_CONFIG, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_CT_FASTPATH_CONFIG, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_SUBJECT_MAP_PUBLISH, 1);
  vl_api_set_msg_thread_safe (vlibapi_get_main (),
    pcm->msg_id_base + VL_API_PRODUCT_CORE_FAIL_CLOSED_CONFIG, 1);
  if (product_packet_graph_skimg2_boot_load (vm) == 0)
    {
      product_packet_graph_skimg2_info_t boot_info;
      product_packet_graph_skimg2_status (&boot_info);
      if (boot_info.active)
        product_core_sync_skimg2_status_cache (pcm, &boot_info);
    }
  else
    {
      product_core_boot_skimg2_failed = 1;
    }
  if (product_packet_graph_dns_boot_load (vm) != 0)
    product_core_boot_dns_failed = 1;
  pcm->core_ready = 1;
  return 0;
}

VLIB_INIT_FUNCTION (product_core_init) = {
  .runs_after = VLIB_INITS ("product_packet_graph_init"),
};

/* Worker clones initially contain the main epoll fd. Wait until worker init
 * has created each worker's own file-poll state before assigning an fd. */

static clib_error_t *
product_core_worker_ready (vlib_main_t *vm)
{
  product_runtime_topology_t topology = product_core_topology ();
  if (vm->thread_index > 0 && vm->thread_index <= topology.vpp_worker_count)
    __atomic_fetch_add (&product_core_worker_ready_count, 1, __ATOMIC_RELEASE);
  return 0;
}

VLIB_WORKER_INIT_FUNCTION (product_core_worker_ready);

static clib_error_t *
product_rule_budget_cli (vlib_main_t *vm, unformat_input_t *input,
                         vlib_cli_command_t *command)
{
  (void) input; (void) command;
  product_packet_graph_skimg2_info_t info;
  product_packet_graph_skimg2_status (&info);
  vlib_cli_output (vm,
    "rule.budget engine=skimg2 active=%llu mapped_bytes=%llu limit_bytes=%llu rules=%u domains=%u scopes=%u",
    (unsigned long long) info.active_revision,
    (unsigned long long) info.mapped_bytes,
    (unsigned long long) PRODUCT_SKIMG2_DEFAULT_MAX_BYTES,
    info.rule_count, info.domain_count, info.scope_count);
  return 0;
}
VLIB_CLI_COMMAND (product_rule_budget_command, static) = {
  .path = "show product rule-budget", .function = product_rule_budget_cli,
};

static uword
product_core_start_adapters (vlib_main_t *vm, vlib_node_runtime_t *node,
                             vlib_frame_t *frame)
{
  product_core_main_t *pcm = &product_core_main;
  f64 deadline = vlib_time_now (vm) + 1.0;
  (void)node; (void)frame;
  if (!product_core_profile_is_root () && !product_vpn_tun_enabled ())
    return 0;
  if (!product_core_graph_worker_layout_ready ())
    {
      product_runtime_topology_t topology = product_core_topology ();
      if (!topology.owner_count && product_core_profile_is_root ())
        clib_warning ("Product Root owner count rejected before adapter capture: expected decimal 1..%u within pinned VPP thread limit, got '%s'",
          PRODUCT_VPP_MAX_FLOW_OWNERS,
          getenv ("SAKAMOTO_PRODUCT_OWNER_COUNT")
            ? getenv ("SAKAMOTO_PRODUCT_OWNER_COUNT") : "(default)");
      else
        clib_warning ("Product topology rejected before adapter capture: expected %u VPP workers, found %u",
          topology.vpp_worker_count, vlib_num_workers ());
      return 0;
    }
  u32 expected_workers = product_core_topology ().vpp_worker_count;
  while (clib_atomic_load_acq_n (&product_core_worker_ready_count) !=
         expected_workers)
    {
      if (vlib_time_now (vm) >= deadline)
        {
          clib_warning ("Product adapter startup stopped: %u/%u VPP workers initialized",
                        clib_atomic_load_acq_n (&product_core_worker_ready_count),
                        expected_workers);
          return 0;
        }
      vlib_process_wait_for_event_or_clock (vm, 0.001);
    }
  if (!product_core_profile_is_root () &&
      product_core_topology ().tun_io_worker != UINT32_MAX &&
      !product_core_tun_io_cpu_ready (product_core_topology ()))
    {
      clib_warning ("Product VPN tunIoCpuId rejected before adapter capture: missing or conflicts with actual affinity");
      return 0;
    }
  for (;;)
    {
      vlib_worker_thread_barrier_sync (vm);
      int started = product_core_profile_is_root ()
        ? product_root_nfqueue_adapter_start (vm, pcm->generation)
        : product_vpn_tun_start (vm, pcm->generation);
      vlib_worker_thread_barrier_release (vm);
      if (started || (!product_core_boot_skimg2_failed && !product_core_boot_dns_failed))
        break;
      product_core_waiting_for_policy = 1;
      vlib_process_wait_for_event (vm);
      (void) vlib_process_get_events (vm, 0);
      product_core_waiting_for_policy = 0;
    }
  return 0;
}

VLIB_REGISTER_NODE (product_core_start_adapters_node) = {
  .function = product_core_start_adapters,
  .type = VLIB_NODE_TYPE_PROCESS,
  .name = "product-adapter-start",
  /* Root startup partitions real VPP buffers before opening listeners. The
   * unoptimized startup + failed-start rollback allocator/free chain needs
   * more than 282 KiB, including its caller, so reserve 512 KiB here.
   * This is one bounded control-plane stack, not packet receive storage. */
  .process_log2_n_stack_bytes = 19,
};

VLIB_PLUGIN_REGISTER () = {
  .version = VPP_BUILD_VER,
  .description = "Sakamoto Product VPP packet kernel and control identity",
};
