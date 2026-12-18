/* SPDX-License-Identifier: AGPL-3.0-only */

#include "sakamoto_product_abi.h"
#include "sakamoto/product/sakamoto_product_domains.h"
#include "sakamoto/product/sakamoto_product_rule_config.h"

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

/* Compiler-enforced C11 ABI layout assertions for all 15 domain/rule-config FFI structs. */
_Static_assert (sizeof (sakamoto_product_domain_entry_t) == 268U, "sakamoto_product_domain_entry_t size ABI");
_Static_assert (_Alignof (sakamoto_product_domain_entry_t) == 4U, "sakamoto_product_domain_entry_t align ABI");
_Static_assert (offsetof (sakamoto_product_domain_entry_t, list) == 0U, "sakamoto_product_domain_entry_t.list offset ABI");
_Static_assert (offsetof (sakamoto_product_domain_entry_t, mode) == 4U, "sakamoto_product_domain_entry_t.mode offset ABI");
_Static_assert (offsetof (sakamoto_product_domain_entry_t, length) == 8U, "sakamoto_product_domain_entry_t.length offset ABI");
_Static_assert (offsetof (sakamoto_product_domain_entry_t, name) == 12U, "sakamoto_product_domain_entry_t.name offset ABI");
_Static_assert (sizeof (sakamoto_product_domains_t) == 68616U, "sakamoto_product_domains_t size ABI");
_Static_assert (_Alignof (sakamoto_product_domains_t) == 4U, "sakamoto_product_domains_t align ABI");
_Static_assert (offsetof (sakamoto_product_domains_t, list_count) == 0U, "sakamoto_product_domains_t.list_count offset ABI");
_Static_assert (offsetof (sakamoto_product_domains_t, entry_count) == 4U, "sakamoto_product_domains_t.entry_count offset ABI");
_Static_assert (offsetof (sakamoto_product_domains_t, entries) == 8U, "sakamoto_product_domains_t.entries offset ABI");
_Static_assert (sizeof (sakamoto_product_config_rule_t) == 40U, "sakamoto_product_config_rule_t size ABI");
_Static_assert (_Alignof (sakamoto_product_config_rule_t) == 4U, "sakamoto_product_config_rule_t align ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, present) == 0U, "sakamoto_product_config_rule_t.present offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, uid) == 4U, "sakamoto_product_config_rule_t.uid offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, protocol) == 8U, "sakamoto_product_config_rule_t.protocol offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, direction) == 12U, "sakamoto_product_config_rule_t.direction offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, action) == 16U, "sakamoto_product_config_rule_t.action offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, source_port) == 20U, "sakamoto_product_config_rule_t.source_port offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, destination_port) == 24U, "sakamoto_product_config_rule_t.destination_port offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, reserved) == 28U, "sakamoto_product_config_rule_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, source_address) == 32U, "sakamoto_product_config_rule_t.source_address offset ABI");
_Static_assert (offsetof (sakamoto_product_config_rule_t, destination_address) == 36U, "sakamoto_product_config_rule_t.destination_address offset ABI");
_Static_assert (sizeof (sakamoto_product_direct_rule_t) == 184U, "sakamoto_product_direct_rule_t size ABI");
_Static_assert (_Alignof (sakamoto_product_direct_rule_t) == 8U, "sakamoto_product_direct_rule_t align ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, version) == 0U, "sakamoto_product_direct_rule_t.version offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, base_version) == 8U, "sakamoto_product_direct_rule_t.base_version offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, uid) == 16U, "sakamoto_product_direct_rule_t.uid offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, network_context) == 20U, "sakamoto_product_direct_rule_t.network_context offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, ifindex) == 24U, "sakamoto_product_direct_rule_t.ifindex offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, priority) == 28U, "sakamoto_product_direct_rule_t.priority offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, order) == 32U, "sakamoto_product_direct_rule_t.order offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, family) == 36U, "sakamoto_product_direct_rule_t.family offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, protocol) == 40U, "sakamoto_product_direct_rule_t.protocol offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, direction) == 44U, "sakamoto_product_direct_rule_t.direction offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, action) == 48U, "sakamoto_product_direct_rule_t.action offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, source_prefix) == 52U, "sakamoto_product_direct_rule_t.source_prefix offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, destination_prefix) == 56U, "sakamoto_product_direct_rule_t.destination_prefix offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, source_port_first) == 60U, "sakamoto_product_direct_rule_t.source_port_first offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, source_port_last) == 64U, "sakamoto_product_direct_rule_t.source_port_last offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, destination_port_first) == 68U, "sakamoto_product_direct_rule_t.destination_port_first offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, destination_port_last) == 72U, "sakamoto_product_direct_rule_t.destination_port_last offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, reserved) == 76U, "sakamoto_product_direct_rule_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, source_address) == 80U, "sakamoto_product_direct_rule_t.source_address offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, destination_address) == 96U, "sakamoto_product_direct_rule_t.destination_address offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, expression_length) == 112U, "sakamoto_product_direct_rule_t.expression_length offset ABI");
_Static_assert (offsetof (sakamoto_product_direct_rule_t, expression) == 116U, "sakamoto_product_direct_rule_t.expression offset ABI");
_Static_assert (sizeof (sakamoto_product_group_edge_t) == 12U, "sakamoto_product_group_edge_t size ABI");
_Static_assert (_Alignof (sakamoto_product_group_edge_t) == 4U, "sakamoto_product_group_edge_t align ABI");
_Static_assert (offsetof (sakamoto_product_group_edge_t, group) == 0U, "sakamoto_product_group_edge_t.group offset ABI");
_Static_assert (offsetof (sakamoto_product_group_edge_t, kind) == 4U, "sakamoto_product_group_edge_t.kind offset ABI");
_Static_assert (offsetof (sakamoto_product_group_edge_t, target) == 8U, "sakamoto_product_group_edge_t.target offset ABI");
_Static_assert (sizeof (sakamoto_product_rule_binding_t) == 20U, "sakamoto_product_rule_binding_t size ABI");
_Static_assert (_Alignof (sakamoto_product_rule_binding_t) == 4U, "sakamoto_product_rule_binding_t align ABI");
_Static_assert (offsetof (sakamoto_product_rule_binding_t, id) == 0U, "sakamoto_product_rule_binding_t.id offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_binding_t, uid) == 4U, "sakamoto_product_rule_binding_t.uid offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_binding_t, kind) == 8U, "sakamoto_product_rule_binding_t.kind offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_binding_t, target) == 12U, "sakamoto_product_rule_binding_t.target offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_binding_t, mode) == 16U, "sakamoto_product_rule_binding_t.mode offset ABI");
_Static_assert (sizeof (sakamoto_product_rule_graph_t) == 8972U, "sakamoto_product_rule_graph_t size ABI");
_Static_assert (_Alignof (sakamoto_product_rule_graph_t) == 4U, "sakamoto_product_rule_graph_t align ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, group_count) == 0U, "sakamoto_product_rule_graph_t.group_count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, edge_count) == 4U, "sakamoto_product_rule_graph_t.edge_count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, binding_count) == 8U, "sakamoto_product_rule_graph_t.binding_count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, groups) == 12U, "sakamoto_product_rule_graph_t.groups offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, edges) == 268U, "sakamoto_product_rule_graph_t.edges offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_graph_t, bindings) == 6412U, "sakamoto_product_rule_graph_t.bindings offset ABI");
_Static_assert (sizeof (sakamoto_product_source_metadata_t) == 192U, "sakamoto_product_source_metadata_t size ABI");
_Static_assert (_Alignof (sakamoto_product_source_metadata_t) == 1U, "sakamoto_product_source_metadata_t align ABI");
_Static_assert (offsetof (sakamoto_product_source_metadata_t, name) == 0U, "sakamoto_product_source_metadata_t.name offset ABI");
_Static_assert (offsetof (sakamoto_product_source_metadata_t, source) == 64U, "sakamoto_product_source_metadata_t.source offset ABI");
_Static_assert (sizeof (sakamoto_product_config_metadata_t) == 61440U, "sakamoto_product_config_metadata_t size ABI");
_Static_assert (_Alignof (sakamoto_product_config_metadata_t) == 1U, "sakamoto_product_config_metadata_t align ABI");
_Static_assert (offsetof (sakamoto_product_config_metadata_t, rules) == 0U, "sakamoto_product_config_metadata_t.rules offset ABI");
_Static_assert (offsetof (sakamoto_product_config_metadata_t, lists) == 49152U, "sakamoto_product_config_metadata_t.lists offset ABI");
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
_Static_assert (sizeof (sakamoto_product_rule_config_request_t) == 197576U, "sakamoto_product_rule_config_request_t size ABI");
_Static_assert (_Alignof (sakamoto_product_rule_config_request_t) == 8U, "sakamoto_product_rule_config_request_t align ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, schema) == 0U, "sakamoto_product_rule_config_request_t.schema offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, operation) == 4U, "sakamoto_product_rule_config_request_t.operation offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, expected_saved_revision) == 8U, "sakamoto_product_rule_config_request_t.expected_saved_revision offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, rule) == 16U, "sakamoto_product_rule_config_request_t.rule offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, count) == 56U, "sakamoto_product_rule_config_request_t.count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, reserved) == 60U, "sakamoto_product_rule_config_request_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, rules) == 64U, "sakamoto_product_rule_config_request_t.rules offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, graph) == 47168U, "sakamoto_product_rule_config_request_t.graph offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, domains) == 56140U, "sakamoto_product_rule_config_request_t.domains offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, metadata) == 124756U, "sakamoto_product_rule_config_request_t.metadata offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_request_t, dns) == 186196U, "sakamoto_product_rule_config_request_t.dns offset ABI");
_Static_assert (sizeof (sakamoto_product_rule_config_status_t) == 211048U, "sakamoto_product_rule_config_status_t size ABI");
_Static_assert (_Alignof (sakamoto_product_rule_config_status_t) == 8U, "sakamoto_product_rule_config_status_t align ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, generation) == 0U, "sakamoto_product_rule_config_status_t.generation offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, saved_revision) == 8U, "sakamoto_product_rule_config_status_t.saved_revision offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, active_revision) == 16U, "sakamoto_product_rule_config_status_t.active_revision offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, saved_rule_version) == 24U, "sakamoto_product_rule_config_status_t.saved_rule_version offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, active_rule_version) == 32U, "sakamoto_product_rule_config_status_t.active_rule_version offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, result) == 40U, "sakamoto_product_rule_config_status_t.result offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, save_error) == 44U, "sakamoto_product_rule_config_status_t.save_error offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, compile_error) == 48U, "sakamoto_product_rule_config_status_t.compile_error offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, reserved) == 52U, "sakamoto_product_rule_config_status_t.reserved offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, rule) == 56U, "sakamoto_product_rule_config_status_t.rule offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, count) == 96U, "sakamoto_product_rule_config_status_t.count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, active_count) == 100U, "sakamoto_product_rule_config_status_t.active_count offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, error_index) == 104U, "sakamoto_product_rule_config_status_t.error_index offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, compiler_status) == 108U, "sakamoto_product_rule_config_status_t.compiler_status offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, rules) == 112U, "sakamoto_product_rule_config_status_t.rules offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, active_versions) == 47216U, "sakamoto_product_rule_config_status_t.active_versions offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, graph) == 49264U, "sakamoto_product_rule_config_status_t.graph offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, domains) == 58236U, "sakamoto_product_rule_config_status_t.domains offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, metadata) == 126852U, "sakamoto_product_rule_config_status_t.metadata offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, dns) == 188292U, "sakamoto_product_rule_config_status_t.dns offset ABI");
_Static_assert (offsetof (sakamoto_product_rule_config_status_t, active_dns) == 199668U, "sakamoto_product_rule_config_status_t.active_dns offset ABI");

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
