/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_CORE_FFI_H
#define SAKAMOTO_PRODUCT_CORE_FFI_H

#include "sakamoto_product_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The handle is allocated and owned by the Rust Product Core cdylib. */
typedef struct sakamoto_product_core_handle sakamoto_product_core_handle_t;

#define SAKAMOTO_OBSERVATION_REPLY_BYTES (4U * 1024U * 1024U)
uint32_t sakamoto_product_core_observation_start(
    sakamoto_product_core_handle_t *, uint64_t generation);
/* Explicit persistent path, separate from generation-owned runtime files. */
uint32_t sakamoto_product_core_observation_start_at(
    sakamoto_product_core_handle_t *, uint64_t generation, sakamoto_product_bytes_t store_path);
/* Android BOOT_COUNT identifies the shared BOOTTIME epoch; -1 uses the host
 * boot-id probe. Invalid counts are rejected rather than trusted as an epoch. */
uint32_t sakamoto_product_core_observation_start_at_boot(
    sakamoto_product_core_handle_t *, uint64_t generation,
    sakamoto_product_bytes_t store_path, int64_t boot_count);
/* operation 0=current query, 1/2=controlled pause/resume validation. */
uint32_t sakamoto_product_core_observation_query(
    sakamoto_product_core_handle_t *, uint64_t generation, uint32_t operation,
    uint8_t *reply, uint32_t reply_capacity, uint32_t *out_length);
/* Same independent producer/consumer query plus a bounded VPP live-flow page. */
uint32_t sakamoto_product_core_observation_page_query(
    sakamoto_product_core_handle_t *, uint64_t generation, uint32_t operation,
    uint32_t cursor, uint8_t *reply, uint32_t reply_capacity, uint32_t *out_length);
/* Committed history only, with no native session or capture startup. Missing
 * history and read errors are distinct JSON results; no store is created. */
uint32_t sakamoto_product_core_observation_saved_query(
    sakamoto_product_bytes_t store_path,
    uint8_t *reply, uint32_t reply_capacity, uint32_t *out_length);

uint32_t sakamoto_product_core_sni_query(
    sakamoto_product_core_handle_t *, uint64_t, uint32_t, uint32_t, uint64_t,
    sakamoto_product_sni_status_t *);
typedef struct {
  uint64_t generation;
  uint64_t active_revision;
  uint32_t save_error;
  uint32_t compile_error;
} sakamoto_product_policy_startup_t;

uint32_t sakamoto_product_core_policy_startup_state(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    sakamoto_product_policy_startup_t *out_state);

uint32_t sakamoto_product_core_connect(
    sakamoto_product_bytes_t api_socket, uint64_t generation,
    sakamoto_product_core_handle_t **out_handle,
    sakamoto_product_status_t *out_status);

uint32_t sakamoto_product_core_query(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    sakamoto_product_status_t *out_status);

uint32_t sakamoto_product_core_query_diagnostics(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    sakamoto_product_diagnostics_t *out_diagnostics);

uint32_t sakamoto_product_core_publish_network(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    const sakamoto_product_network_snapshot_t *snapshot);

uint32_t sakamoto_product_core_stop_root(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    uint32_t *out_stopped);

uint32_t sakamoto_product_core_disconnect(
    sakamoto_product_core_handle_t *handle);

uint32_t sakamoto_product_core_destroy(
    sakamoto_product_core_handle_t *handle);


/* The caller owns context through shutdown, which joins all workers.
 * Callbacks may run concurrently and handle lifecycle/status requests plus
 * Root CT fastpath kernel epoch updates:
 * 1 status, 2 start, 3 stop, 4 pause, 5 resume, 6 set_ct_fastpath_epoch (profile=epoch).
 * Profile: 0 default, 1 Root, 2 VPN.
 * Management requests (rules.*, observations.*, health.ping) run directly on
 * the Rust control-server worker thread via the lock-protected active session slot.
 * Byte spans and the reply sink are valid only for the synchronous call. */
#define SAKAMOTO_CONTROL_MAX_BYTES (8U * 1024U * 1024U)
typedef struct sakamoto_product_control_server sakamoto_product_control_server_t;
typedef void (*sakamoto_control_reply_fn)(void *, sakamoto_product_bytes_t);
typedef void (*sakamoto_control_call_fn)(void *, uint32_t, uint32_t,
    sakamoto_product_bytes_t, sakamoto_control_reply_fn, void *);
sakamoto_product_control_server_t *sakamoto_product_control_start(
    sakamoto_product_bytes_t socket_path,
    sakamoto_product_bytes_t observation_store,
    void *owner, sakamoto_control_call_fn call);
void sakamoto_product_control_shutdown(sakamoto_product_control_server_t *);
/* Prepare a newly connected ProductCore session BEFORE packet capture starts:
 * synchronizes canonical SKIMG002 + DNS config, seeds the initial installed
 * application subject directory into the session, and publishes the initial
 * VPP subject_map so the very first packet evaluates with full subject_id. */
uint32_t sakamoto_product_control_server_prepare_session(
    sakamoto_product_control_server_t *server,
    sakamoto_product_core_handle_t *handle,
    uint64_t generation);
/* Attach an active ProductCore session to the control server's lock-protected
 * session slot so UDS management and live status enrichment run directly in Rust.
 * Atomically replaces any previous session after draining in-flight calls. */
uint32_t sakamoto_product_control_server_attach_session(
    sakamoto_product_control_server_t *server,
    sakamoto_product_core_handle_t *handle,
    uint64_t generation,
    sakamoto_product_bytes_t observation_store);
/* Atomically clear the active session slot (preventing new management calls
 * from entering that generation) and synchronously drain all in-flight
 * management/status calls before returning. */
void sakamoto_product_control_server_detach_session(
    sakamoto_product_control_server_t *server);
/* Mark the cached Android application catalog stale (e.g. on package
 * add/remove/replace). When refresh_now != 0 and a live session is attached,
 * synchronously refetches the catalog and republishes VPP subject_map. */
uint32_t sakamoto_product_control_server_invalidate_app_catalog(
    sakamoto_product_control_server_t *server,
    uint8_t refresh_now);
/* Configure (or clear when configured==0) the active Root CT fastpath slot
 * metadata for the control server's policy hot-swap coordinator. */
uint32_t sakamoto_product_control_server_set_ct_fastpath(
    sakamoto_product_control_server_t *server,
    uint8_t configured,
    uint8_t enabled,
    uint32_t slot_mask,
    uint8_t shift,
    uint8_t width,
    uint32_t epoch,
    uint32_t max_epoch,
    sakamoto_product_bytes_t degraded_reason);
/* Query the trusted SKIMG002 directory and current precompiled boot filename
 * held by the Rust canonical policy authority for passing to VPP at startup. */
uint32_t sakamoto_product_control_policy_boot_paths(
    sakamoto_product_control_server_t *server,
    uint8_t *out_dir, uint32_t dir_capacity, uint32_t *out_dir_length,
    uint8_t *out_boot, uint32_t boot_capacity, uint32_t *out_boot_length);
typedef struct {
  sakamoto_product_bytes_t profile;
  sakamoto_product_bytes_t state;
  uint64_t generation;
  sakamoto_product_bytes_t health;
  uint8_t protection_running;
  uint8_t reserved[7];
  sakamoto_product_bytes_t error_code;
  sakamoto_product_bytes_t error_message;
} sakamoto_product_control_status_meta_t;

/* Project ControlRuntimeStatus from compact Android lifecycle metadata plus
 * live ProductCore health (when handle is non-NULL) through the single shared
 * update_core_status projection used by Linux Host Firewall. */
void sakamoto_product_control_status(
    sakamoto_product_core_handle_t *handle, uint64_t generation,
    const sakamoto_product_control_status_meta_t *meta,
    sakamoto_control_reply_fn, void *);

#ifdef __cplusplus
}
#endif

#endif
