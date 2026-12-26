# SPDX-License-Identifier: AGPL-3.0-only
# Paths only: each translation unit belongs to one base group. Named leaves
# let smaller Host targets and the plugin's source properties select subsets.
get_filename_component(PRODUCT_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(PRODUCT_PUBLIC_INCLUDE_DIR "${PRODUCT_ROOT}/include")
set(PRODUCT_VPP_DIR "${PRODUCT_ROOT}/vpp")

set(PRODUCT_PUBLIC_INCLUDE_DIRS
  "${PRODUCT_PUBLIC_INCLUDE_DIR}"
  "${PRODUCT_PUBLIC_INCLUDE_DIR}/sakamoto/product")

# Private integration search path for the plugin and multi-module fixtures.
# Host libraries publish only the interfaces their consumers actually use.
set(PRODUCT_INCLUDE_DIRS
  ${PRODUCT_PUBLIC_INCLUDE_DIRS}
  "${PRODUCT_ROOT}/adapters/linux"
  "${PRODUCT_ROOT}/adapters/resolver"
  "${PRODUCT_ROOT}/adapters/root"
  "${PRODUCT_ROOT}/adapters/vpn"
  "${PRODUCT_ROOT}/bridge"
  "${PRODUCT_ROOT}/core/ct"
  "${PRODUCT_ROOT}/core/dns"
  "${PRODUCT_ROOT}/core/graph"
  "${PRODUCT_ROOT}/core/memory"
  "${PRODUCT_ROOT}/core/packet"
  "${PRODUCT_ROOT}/core/policy"
  "${PRODUCT_ROOT}/core/recognition"
  "${PRODUCT_ROOT}/core/reject"
  "${PRODUCT_ROOT}/native"
  "${PRODUCT_ROOT}/runtime/flow"
  "${PRODUCT_ROOT}/runtime/observation"
  "${PRODUCT_ROOT}/runtime/topology"
  "${PRODUCT_ROOT}/vpp"
  "${PRODUCT_ROOT}/vpp/diagnostics"
  "${PRODUCT_ROOT}/vpp/dns"
  "${PRODUCT_ROOT}/vpp/flow"
  "${PRODUCT_ROOT}/vpp/graph"
  "${PRODUCT_ROOT}/vpp/observation"
)

set(PRODUCT_PACKET_SOURCE "${PRODUCT_ROOT}/core/packet/product_packet.c")
set(PRODUCT_FRAGMENT_SOURCE "${PRODUCT_ROOT}/core/packet/product_fragment.c")
set(PRODUCT_REJECT_PACKET_SOURCE "${PRODUCT_ROOT}/core/reject/product_reject_packet.c")
set(PRODUCT_PACKET_SOURCES ${PRODUCT_PACKET_SOURCE} ${PRODUCT_FRAGMENT_SOURCE} ${PRODUCT_REJECT_PACKET_SOURCE})
set(PRODUCT_CT_SOURCES
  "${PRODUCT_ROOT}/core/ct/product_ct_policy.c"
  "${PRODUCT_ROOT}/core/ct/product_flow_udp.c"
  "${PRODUCT_ROOT}/core/ct/product_flow_tcp.c"
  "${PRODUCT_ROOT}/core/ct/product_flow_icmp.c")
set(PRODUCT_HTTP_TARGET_SOURCE "${PRODUCT_ROOT}/core/recognition/product_http_target.c")
set(PRODUCT_SOCKS_TARGET_SOURCE "${PRODUCT_ROOT}/core/recognition/product_socks_target.c")
set(PRODUCT_FLOW_RECOGNITION_UNITS
  "${PRODUCT_ROOT}/core/recognition/product_quic_assembly.c"
  "${PRODUCT_ROOT}/core/recognition/product_protocol_catalog.c")
set(PRODUCT_RECOGNITION_SOURCES
  ${PRODUCT_HTTP_TARGET_SOURCE}
  ${PRODUCT_SOCKS_TARGET_SOURCE}
  ${PRODUCT_FLOW_RECOGNITION_UNITS})
set(PRODUCT_DNS_CORE_SOURCES
  "${PRODUCT_ROOT}/core/dns/product_dns_query.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_response.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_proxy.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_routing.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_cache.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_coalescing.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_tcp.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_http.c"
  "${PRODUCT_ROOT}/core/dns/product_dns_assoc.c")
set(PRODUCT_GRAPH_SOURCES
  "${PRODUCT_ROOT}/core/graph/product_packet_projection.c"
  "${PRODUCT_ROOT}/core/graph/product_match_evidence.c"
  "${PRODUCT_ROOT}/core/graph/product_dns_context.c"
  "${PRODUCT_ROOT}/core/graph/product_proxy_select.c"
  "${PRODUCT_ROOT}/core/graph/product_flow_identity.c"
  "${PRODUCT_ROOT}/core/graph/product_batch_validate.c")

set(PRODUCT_VPP_SVI_SOURCES
  "${PRODUCT_ROOT}/vpp/product_platform_caps.c"
  "${PRODUCT_ROOT}/vpp/product_isa_crc32c.c"
  "${PRODUCT_ROOT}/vpp/product_flow_slab.c"
  "${PRODUCT_ROOT}/vpp/product_resource_scope.c"
  "${PRODUCT_ROOT}/vpp/product_skimg2.c"
  "${PRODUCT_ROOT}/vpp/product_subject_map.c"
  "${PRODUCT_ROOT}/vpp/product_svi.c")
set(PRODUCT_FLOW_RUNTIME_SOURCES
  "${PRODUCT_ROOT}/runtime/flow/product_flow_entry.c"
  "${PRODUCT_ROOT}/runtime/flow/product_flow_sni.c"
  "${PRODUCT_ROOT}/runtime/flow/product_flow_http.c"
  "${PRODUCT_ROOT}/runtime/flow/product_flow_dtls.c")
set(PRODUCT_DNS_RUNTIME_SOURCES "${PRODUCT_ROOT}/runtime/dns/product_dns.c")
set(PRODUCT_OBSERVATION_RUNTIME_SOURCES "${PRODUCT_ROOT}/runtime/observation/product_blocked_observation.c")
set(PRODUCT_TOPOLOGY_SOURCES "${PRODUCT_ROOT}/runtime/topology/product_runtime_topology.c")

set(PRODUCT_ROOT_DNS_IO_SOURCE "${PRODUCT_ROOT}/adapters/root/product_root_dns_io.c")
set(PRODUCT_ROOT_DNS_TCP_IO_SOURCE "${PRODUCT_ROOT}/adapters/root/product_root_dns_tcp_io.c")
set(PRODUCT_ROOT_CT_NETLINK_SOURCE "${PRODUCT_ROOT}/adapters/root/product_root_ct_netlink.c")
set(PRODUCT_ROOT_NFQUEUE_SOURCE "${PRODUCT_ROOT}/adapters/root/product_root_nfqueue_adapter.c")
set(PRODUCT_ROOT_ADAPTER_SOURCES
  ${PRODUCT_ROOT_DNS_IO_SOURCE}
  ${PRODUCT_ROOT_DNS_TCP_IO_SOURCE}
  ${PRODUCT_ROOT_CT_NETLINK_SOURCE}
  ${PRODUCT_ROOT_NFQUEUE_SOURCE})

set(PRODUCT_SOCKET_BROKER_SOURCE "${PRODUCT_ROOT}/adapters/vpn/product_vpn_socket_broker.c")
set(PRODUCT_HEV_FLOW_SOURCE "${PRODUCT_ROOT}/adapters/vpn/product_vpn_flow_stack_hev.c")
set(PRODUCT_VPN_FAULT_UNITS
  "${PRODUCT_ROOT}/adapters/vpn/product_vpn_tun_mode.c"
  "${PRODUCT_ROOT}/adapters/vpn/product_vpn_tun_adapter.c"
  "${PRODUCT_ROOT}/adapters/vpn/product_vpn_flow_stack.c"
  ${PRODUCT_SOCKET_BROKER_SOURCE})
set(PRODUCT_VPN_ADAPTER_SOURCES
  ${PRODUCT_VPN_FAULT_UNITS}
  "${PRODUCT_ROOT}/adapters/vpn/product_vpn_uid_resolver.c"
  ${PRODUCT_HEV_FLOW_SOURCE})

set(PRODUCT_LINUX_NETWORK_SOURCE "${PRODUCT_ROOT}/adapters/linux/product_linux_network.c")
set(PRODUCT_LINUX_SOCK_DIAG_SOURCE "${PRODUCT_ROOT}/adapters/linux/product_linux_sock_diag.c")
set(PRODUCT_DNS_RANDOM_SOURCE "${PRODUCT_ROOT}/adapters/linux/product_dns_random.c")
set(PRODUCT_FAST_AGING_SOURCE "${PRODUCT_ROOT}/adapters/linux/product_flow_fast_aging_hook.c")
set(PRODUCT_TOPOLOGY_ENV_SOURCE "${PRODUCT_ROOT}/adapters/linux/product_topology_env.c")
set(PRODUCT_LINUX_ADAPTER_SOURCES
  ${PRODUCT_TOPOLOGY_ENV_SOURCE}
  ${PRODUCT_FAST_AGING_SOURCE}
  ${PRODUCT_DNS_RANDOM_SOURCE}
  ${PRODUCT_LINUX_NETWORK_SOURCE}
  ${PRODUCT_LINUX_SOCK_DIAG_SOURCE})
set(PRODUCT_CRYPTO_SOURCES "${PRODUCT_ROOT}/adapters/crypto/product_flow_quic.c")
set(PRODUCT_LPI_SOURCES "${PRODUCT_ROOT}/adapters/recognition/product_flow_lpi.c")
set(PRODUCT_RESOLVER_SOURCES
  "${PRODUCT_ROOT}/adapters/resolver/product_dns_wire.c"
  "${PRODUCT_ROOT}/adapters/resolver/product_dns_tls.c"
  "${PRODUCT_ROOT}/adapters/resolver/product_dns_bootstrap.c")
set(PRODUCT_FLOW_VMEM_SOURCE "${PRODUCT_ROOT}/adapters/memory/product_flow_vmem.c")
set(PRODUCT_MEMORY_SOURCES
  ${PRODUCT_FLOW_VMEM_SOURCE})
set(PRODUCT_BRIDGE_SOURCES "${PRODUCT_ROOT}/bridge/product_dns_bridge.c")

set(PRODUCT_TRANSPORT_SOURCE "${PRODUCT_ROOT}/native/product_observation_transport.c")
set(PRODUCT_NATIVE_SOURCES
  ${PRODUCT_TRANSPORT_SOURCE}
  "${PRODUCT_ROOT}/native/sakamoto_product_vapi.c")
set(PRODUCT_PACKET_GRAPH_SOURCE "${PRODUCT_ROOT}/vpp/product_packet_graph.c")
set(PRODUCT_VPP_FAULT_UNITS
  ${PRODUCT_PACKET_GRAPH_SOURCE}
  "${PRODUCT_ROOT}/vpp/graph/product_graph_lifecycle.c"
  "${PRODUCT_ROOT}/vpp/flow/product_flow_evaluate.c"
  "${PRODUCT_ROOT}/vpp/flow/product_flow_scope.c"
  "${PRODUCT_ROOT}/vpp/dns/product_dns_datapath.c"
  "${PRODUCT_ROOT}/vpp/diagnostics/product_graph_status.c"
  "${PRODUCT_ROOT}/vpp/flow/product_flow_end.c"
  "${PRODUCT_ROOT}/vpp/flow/product_flow_expiry.c")
set(PRODUCT_VPP_SOURCES
  ${PRODUCT_VPP_FAULT_UNITS}
  "${PRODUCT_ROOT}/vpp/product_core_plugin.c"
  "${PRODUCT_ROOT}/vpp/observation/product_observation.c"
  "${PRODUCT_ROOT}/vpp/product_linux_tun_vnet.c"
  "${PRODUCT_ROOT}/vpp/product_network_snapshot.c")

# Source-level overlay, not another owner.
set(PRODUCT_FAULT_CONTROLLED_SOURCES
  ${PRODUCT_VPP_FAULT_UNITS}
  ${PRODUCT_FAST_AGING_SOURCE}
  ${PRODUCT_OBSERVATION_RUNTIME_SOURCES}
  ${PRODUCT_ROOT_NFQUEUE_SOURCE}
  ${PRODUCT_VPN_FAULT_UNITS})
