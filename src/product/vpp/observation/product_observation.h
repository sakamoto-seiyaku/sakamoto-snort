/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_OBSERVATION_VPP_H
#define SAKAMOTO_PRODUCT_OBSERVATION_VPP_H
#include "../../runtime/flow/product_flow_entry.h"
#include "sakamoto_product_observation.h"
#include <vlib/vlib.h>
int product_observation_bind (uint64_t, product_flow_runtime_t **);
void product_observation_unbind (void);
void product_observation_quiesce (void);
void product_observation_frame_begin (vlib_main_t *, uint64_t frame_mono_us);
void product_observation_frame_end (vlib_main_t *);
uint64_t product_observation_frame_mono_us (vlib_main_t *);
int product_observation_active (void);
void product_observation_observed (vlib_main_t *, const product_flow_entry_t *, uint32_t,
                                   const product_observation_attribution_t *);
void product_observation_ct_fastpath_promoted (vlib_main_t *, const product_flow_entry_t *, uint32_t);
void product_observation_blocked (vlib_main_t *, const product_owner_assignment_t *,
                                  uint32_t, uint32_t, uint8_t, uint32_t,
                                  const product_observation_attribution_t *);
void product_observation_blocked_subject (vlib_main_t *, const product_owner_assignment_t *,
                                          uint32_t uid, uint64_t subject_id, uint8_t subject_kind,
                                          uint32_t network, uint8_t device_direction, uint32_t bytes,
                                          const product_observation_attribution_t *);
void product_observation_end (vlib_main_t *, const product_flow_entry_t *, uint32_t);
uint64_t product_observation_deadline (unsigned owner);
void product_observation_flush_due (vlib_main_t *, uint64_t);
void product_observation_basic (vlib_main_t *, unsigned outcome, uint32_t bytes);
void product_observation_basic_batch (vlib_main_t *, const uint64_t packets[3],
                                      const uint64_t bytes[3]);
void product_observation_dns (vlib_main_t *, const product_dns_observation_record_t *);
void product_observation_status (product_observation_status_t *);
/* Read only under the VPP worker barrier; an absent context remains invalid. */
void product_observation_current (unsigned owner, uint32_t slot,
                                  uint64_t incarnation,
                                  product_observation_attribution_t out[2]);
#endif
