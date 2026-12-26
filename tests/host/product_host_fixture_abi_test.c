/* SPDX-License-Identifier: AGPL-3.0-only */

#include "sakamoto_product_abi.h"
#include "sakamoto/product/sakamoto_product_dns_config.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

_Static_assert (sizeof (sakamoto_product_bytes_t) == 16U,
                "bytes ABI changed");
_Static_assert (offsetof (sakamoto_product_status_t, generation) == 16U,
                "status generation ABI changed");
_Static_assert (offsetof (sakamoto_product_status_t, artifact_id) == 52U,
                "status identity ABI changed");
_Static_assert (sizeof (sakamoto_product_status_t) == 1160U,
                "status ABI changed");
_Static_assert (offsetof (sakamoto_product_diagnostics_t, generation) == 16U,
                "diagnostics generation ABI changed");
_Static_assert (sizeof (sakamoto_product_diagnostics_t) == 784U,
                "diagnostics ABI changed");

/* Compiler-enforced C11 ABI layout assertions for DNS and SKIMG002 FFI structs. */
_Static_assert (sizeof (sakamoto_product_dns_endpoint_t) == 288U, "sakamoto_product_dns_endpoint_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_endpoint_t) == 4U, "sakamoto_product_dns_endpoint_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, transport) == 0U, "sakamoto_product_dns_endpoint_t.transport offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, family) == 4U, "sakamoto_product_dns_endpoint_t.family offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, port) == 8U, "sakamoto_product_dns_endpoint_t.port offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, reserved) == 12U, "sakamoto_product_dns_endpoint_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, address) == 16U, "sakamoto_product_dns_endpoint_t.address offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_endpoint_t, identity) == 32U, "sakamoto_product_dns_endpoint_t.identity offset ABI");
_Static_assert (sizeof (sakamoto_product_dns_route_t) == 40U, "sakamoto_product_dns_route_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_route_t) == 4U, "sakamoto_product_dns_route_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_route_t, count) == 0U, "sakamoto_product_dns_route_t.count offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_route_t, reserved) == 4U, "sakamoto_product_dns_route_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_route_t, candidates) == 8U, "sakamoto_product_dns_route_t.candidates offset ABI");
_Static_assert (sizeof (sakamoto_product_dns_exception_t) == 272U, "sakamoto_product_dns_exception_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_exception_t) == 4U, "sakamoto_product_dns_exception_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_exception_t, match) == 0U, "sakamoto_product_dns_exception_t.match offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_exception_t, target) == 4U, "sakamoto_product_dns_exception_t.target offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_exception_t, route) == 8U, "sakamoto_product_dns_exception_t.route offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_exception_t, length) == 12U, "sakamoto_product_dns_exception_t.length offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_exception_t, name) == 16U, "sakamoto_product_dns_exception_t.name offset ABI");
_Static_assert (sizeof (sakamoto_product_dns_config_t) == 11376U, "sakamoto_product_dns_config_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_config_t) == 4U, "sakamoto_product_dns_config_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, enabled) == 0U, "sakamoto_product_dns_config_t.enabled offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, family) == 4U, "sakamoto_product_dns_config_t.family offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, port) == 8U, "sakamoto_product_dns_config_t.port offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, reserved) == 12U, "sakamoto_product_dns_config_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, address) == 16U, "sakamoto_product_dns_config_t.address offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, endpoint_count) == 32U, "sakamoto_product_dns_config_t.endpoint_count offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, route_count) == 36U, "sakamoto_product_dns_config_t.route_count offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, exception_count) == 40U, "sakamoto_product_dns_config_t.exception_count offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, reserved2) == 44U, "sakamoto_product_dns_config_t.reserved2 offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, endpoints) == 48U, "sakamoto_product_dns_config_t.endpoints offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, routes) == 2352U, "sakamoto_product_dns_config_t.routes offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_t, exceptions) == 2672U, "sakamoto_product_dns_config_t.exceptions offset ABI");
_Static_assert (sizeof (sakamoto_product_dns_config_request_t) == 11400U, "sakamoto_product_dns_config_request_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_config_request_t) == 8U, "sakamoto_product_dns_config_request_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_request_t, generation) == 0U, "sakamoto_product_dns_config_request_t.generation offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_request_t, revision) == 8U, "sakamoto_product_dns_config_request_t.revision offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_request_t, op) == 16U, "sakamoto_product_dns_config_request_t.op offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_request_t, reserved) == 20U, "sakamoto_product_dns_config_request_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_request_t, dns) == 24U, "sakamoto_product_dns_config_request_t.dns offset ABI");
_Static_assert (sizeof (sakamoto_product_dns_config_status_t) == 11400U, "sakamoto_product_dns_config_status_t size ABI");
_Static_assert (_Alignof (sakamoto_product_dns_config_status_t) == 8U, "sakamoto_product_dns_config_status_t align ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_status_t, generation) == 0U, "sakamoto_product_dns_config_status_t.generation offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_status_t, active_revision) == 8U, "sakamoto_product_dns_config_status_t.active_revision offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_status_t, error_code) == 16U, "sakamoto_product_dns_config_status_t.error_code offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_status_t, reserved) == 20U, "sakamoto_product_dns_config_status_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_dns_config_status_t, dns) == 24U, "sakamoto_product_dns_config_status_t.dns offset ABI");
_Static_assert (sizeof (sakamoto_product_skimg2_publish_result_t) == 48U, "sakamoto_product_skimg2_publish_result_t size ABI");
_Static_assert (_Alignof (sakamoto_product_skimg2_publish_result_t) == 8U, "sakamoto_product_skimg2_publish_result_t align ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, generation) == 0U, "sakamoto_product_skimg2_publish_result_t.generation offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, active_revision) == 8U, "sakamoto_product_skimg2_publish_result_t.active_revision offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, epoch) == 16U, "sakamoto_product_skimg2_publish_result_t.epoch offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, snapshot_hash) == 24U, "sakamoto_product_skimg2_publish_result_t.snapshot_hash offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, error_code) == 32U, "sakamoto_product_skimg2_publish_result_t.error_code offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, rule_count) == 36U, "sakamoto_product_skimg2_publish_result_t.rule_count offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, domain_count) == 40U, "sakamoto_product_skimg2_publish_result_t.domain_count offset ABI");
_Static_assert (offsetof (sakamoto_product_skimg2_publish_result_t, scope_count) == 44U, "sakamoto_product_skimg2_publish_result_t.scope_count offset ABI");
_Static_assert (sizeof (sakamoto_product_subject_map_entry_t) == 56U, "sakamoto_product_subject_map_entry_t size ABI");
_Static_assert (_Alignof (sakamoto_product_subject_map_entry_t) == 8U, "sakamoto_product_subject_map_entry_t align ABI");
_Static_assert (offsetof (sakamoto_product_subject_map_entry_t, uid) == 0U, "sakamoto_product_subject_map_entry_t.uid offset ABI");
_Static_assert (offsetof (sakamoto_product_subject_map_entry_t, subject_count) == 4U, "sakamoto_product_subject_map_entry_t.subject_count offset ABI");
_Static_assert (offsetof (sakamoto_product_subject_map_entry_t, reserved) == 5U, "sakamoto_product_subject_map_entry_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_subject_map_entry_t, subject_ids) == 8U, "sakamoto_product_subject_map_entry_t.subject_ids offset ABI");

static int
expect_code (uint32_t actual, uint32_t expected, const char *case_name)
{
  if (actual == expected)
    return 0;
  fprintf (stderr, "%s: got %u, expected %u\n", case_name, actual, expected);
  return 1;
}

int
main (void)
{
  int failures = 0;
  failures += expect_code (sakamoto_product_abi_version (),
                           SAKAMOTO_PRODUCT_ABI_VERSION, "ABI version");
  failures += expect_code (sakamoto_product_api_version (),
                           SAKAMOTO_PRODUCT_API_VERSION, "API version");

  sakamoto_product_status_t status;
  sakamoto_product_diagnostics_t diagnostics;
  sakamoto_product_session_t *session =
    (sakamoto_product_session_t *) (uintptr_t) 1U;
  sakamoto_product_bytes_t empty = {.data = NULL, .length = 0};
  failures += expect_code (sakamoto_product_session_connect (
                             empty, 0, &session, &status),
                           SAKAMOTO_PRODUCT_INVALID_ARGUMENT,
                           "invalid connect");
  if (session != NULL)
    {
      fprintf (stderr, "invalid connect left a stale session pointer\n");
      ++failures;
    }
  failures += expect_code (sakamoto_product_session_query (
                             NULL, 1, &status),
                           SAKAMOTO_PRODUCT_INVALID_ARGUMENT,
                           "invalid query");
  failures += expect_code (sakamoto_product_session_query_diagnostics (
                             NULL, 1, &diagnostics),
                           SAKAMOTO_PRODUCT_INVALID_ARGUMENT,
                           "invalid diagnostics query");
  failures += expect_code (sakamoto_product_session_disconnect (NULL),
                           SAKAMOTO_PRODUCT_INVALID_ARGUMENT,
                           "invalid disconnect");
  return failures == 0 ? 0 : 1;
}
