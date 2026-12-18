# SPDX-License-Identifier: AGPL-3.0-only
# Included after the Host libraries. Keep build rules and generated files local
# to each variant so parallel builds never race on a shared custom command.
function(product_graph_fixture name extensions)
  product_add_host_fixture(NAME ${name} ${ARGN})
  target_include_directories(${name} PRIVATE "${PRODUCT_ROOT}" ${PRODUCT_INCLUDE_DIRS})
  target_compile_options(${name} PRIVATE -Wall -Wextra -Werror -UNDEBUG)
  set_target_properties(${name} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON
    C_EXTENSIONS ${extensions})
  list(APPEND SAKAMOTO_HOST_FIXTURE_TARGETS ${name})
  set(SAKAMOTO_HOST_FIXTURE_TARGETS "${SAKAMOTO_HOST_FIXTURE_TARGETS}" PARENT_SCOPE)
endfunction()

function(product_register_graph_fixtures)
  set(gen "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  get_filename_component(host "${gen}/../.." ABSOLUTE)
  set(out "${CMAKE_CURRENT_BINARY_DIR}/generated/graph")
  set(common "${gen}/common.py" "${gen}/../safe_io.py" "${gen}/registry.cmake")
  set(graph ${PRODUCT_PACKET_GRAPH_SOURCE})
  set(bridge "${PRODUCT_ROOT}/bridge/product_dns_bridge.h")
  set(mark "${host}/product_root_dns_mark_fixture.py")
  set(owner "${PRODUCT_VPP_DIR}/dns/product_dns_owner.inc")
  set(dns sakamoto_product_dns sakamoto_product_l4_policy sakamoto_product_domains sakamoto_dns_wire)

  set(projection ${PRODUCT_GRAPH_SOURCES})
  list(FILTER projection INCLUDE REGEX "/product_packet_projection\\.c$")
  set(context ${PRODUCT_GRAPH_SOURCES})
  list(FILTER context INCLUDE REGEX "/product_dns_context\\.c$")
  set(proxy ${PRODUCT_GRAPH_SOURCES})
  list(FILTER proxy INCLUDE REGEX "/product_proxy_select\\.c$")
  set(identity ${PRODUCT_GRAPH_SOURCES} ${PRODUCT_CT_SOURCES})
  list(FILTER identity INCLUDE REGEX "/product_(flow_identity|ct_policy)\\.c$")
  set(tcp ${PRODUCT_CT_SOURCES})
  list(FILTER tcp INCLUDE REGEX "/product_flow_tcp\\.c$")
  set(udp ${PRODUCT_CT_SOURCES})
  list(FILTER udp INCLUDE REGEX "/product_flow_udp\\.c$")

  # P01: these shared libraries are already defined by ProductHostLibraries.
  list(APPEND SAKAMOTO_HOST_FIXTURE_TARGETS
    sakamoto-policy-reference-base sakamoto-policy-reference-prepared)

  # Reuse compiled plain C objects across graph fixtures that share identical flags.
  add_library(sakamoto_graph_dns_units_obj OBJECT ${projection} ${context})
  target_include_directories(sakamoto_graph_dns_units_obj PRIVATE "${PRODUCT_ROOT}" ${PRODUCT_INCLUDE_DIRS})
  target_compile_options(sakamoto_graph_dns_units_obj PRIVATE -Wall -Wextra -Werror -UNDEBUG)
  set_target_properties(sakamoto_graph_dns_units_obj PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)

  add_library(sakamoto_graph_policy_units_obj OBJECT ${projection} ${identity} ${PRODUCT_PACKET_SOURCE})
  target_include_directories(sakamoto_graph_policy_units_obj PRIVATE "${PRODUCT_ROOT}" ${PRODUCT_INCLUDE_DIRS})
  target_compile_options(sakamoto_graph_policy_units_obj PRIVATE -Wall -Wextra -Werror -UNDEBUG -Wno-unused-function)
  set_target_properties(sakamoto_graph_policy_units_obj PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)

  add_library(sakamoto_graph_proxy_obj OBJECT ${proxy})
  target_include_directories(sakamoto_graph_proxy_obj PRIVATE "${PRODUCT_ROOT}" ${PRODUCT_INCLUDE_DIRS})
  target_compile_options(sakamoto_graph_proxy_obj PRIVATE -Wall -Wextra -Werror -UNDEBUG -Wno-unused-function)
  set_target_properties(sakamoto_graph_proxy_obj PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS ON)

  # P02/P03. DNS -> policy exports the configured batch ABI to its consumers.
  add_custom_command(OUTPUT "${out}/dns-graph.c"
    COMMAND python3 -B "${gen}/dns_graph.py" "${out}/dns-graph.c"
    DEPENDS ${common} "${gen}/dns_graph.py" ${graph} ${bridge} VERBATIM)
  product_graph_fixture(sakamoto-fixture-dns-graph ON
    SOURCES "${out}/dns-graph.c" $<TARGET_OBJECTS:sakamoto_graph_dns_units_obj>)

  add_custom_command(OUTPUT "${out}/dns-tcp-graph.c"
    COMMAND python3 -B "${gen}/dns_tcp_graph.py" "${out}/dns-tcp-graph.c"
    DEPENDS ${common} "${gen}/dns_tcp_graph.py" ${graph} ${mark} ${owner} VERBATIM)
  product_graph_fixture(sakamoto-fixture-dns-tcp-graph ON
    SOURCES "${out}/dns-tcp-graph.c" $<TARGET_OBJECTS:sakamoto_graph_dns_units_obj> ${tcp}
    LIBRARIES ${dns} m)

  # P04: same adapter for all ordinary cases; real IO only for tls-view.
  foreach(variant IN ITEMS adapter tls)
    set(dir "${out}/root-dns-${variant}")
    set(target "sakamoto-root-dns-${variant}-fixture")
    set(headers "${dir}/root_dns_projection.inc" "${dir}/vlib/vlib.h" "${dir}/vlib/file.h")
    add_custom_command(OUTPUT ${headers}
      COMMAND python3 -B "${gen}/root_dns.py" "${dir}"
      DEPENDS ${common} "${gen}/root_dns.py" ${graph} ${bridge} ${owner}
        "${host}/product_root_dns_tls_view_test.inc" VERBATIM)
    if(variant STREQUAL "adapter")
      set(units "${host}/product_root_dns_adapter_test.c"
        $<TARGET_OBJECTS:sakamoto_graph_dns_units_obj> ${PRODUCT_PACKET_SOURCE} ${udp})
    else()
      set(units "${host}/product_root_dns_adapter_test.c" ${projection} ${context}
        ${PRODUCT_PACKET_SOURCE} ${udp} ${PRODUCT_ROOT_DNS_IO_SOURCE})
    endif()
    set(libraries ${dns})
    if(variant STREQUAL "tls")
      list(APPEND libraries sakamoto_quic_crypto)
    endif()
    product_graph_fixture(${target} ON
      SOURCES ${units} GENERATED_INPUTS ${headers}
      COMPILE_OPTIONS -Wno-unused-function -Wno-unused-variable
      LINK_OPTIONS -Wl,--wrap=malloc
      LIBRARIES ${libraries} m)
    if(variant STREQUAL "tls")
      target_compile_definitions(${target} PRIVATE
        PRODUCT_ROOT_DNS_REAL_IO=1 SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1)
      target_link_options(${target} PRIVATE -Wl,--wrap=setsockopt)
    endif()
    target_include_directories(${target} BEFORE PRIVATE "${dir}")
  endforeach()

  # P05: an explicitly selected pre-split graph already owns the two kernels.
  set(SAKAMOTO_L4_MATCH_EVIDENCE_SOURCE "${graph}" CACHE FILEPATH
    "Graph source for the L4 match evidence oracle")
  set(source "${SAKAMOTO_L4_MATCH_EVIDENCE_SOURCE}")
  set(dir "${out}/l4-match-evidence")
  set(units "${dir}/test.c")
  set(inputs)
  set(inline_hash FALSE)
  if(NOT source STREQUAL graph)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${source}")
    file(STRINGS "${source}" inline_hash REGEX "^#define PRODUCT_PACKET_GRAPH_L4_EVIDENCE_FNV_OFFSET" LIMIT_COUNT 1)
  endif()
  if(NOT inline_hash)
    list(APPEND units "${dir}/product_packet_projection.c" "${dir}/product_match_evidence.c")
    set(inputs ${PRODUCT_GRAPH_SOURCES})
    list(FILTER inputs INCLUDE REGEX "/product_(packet_projection|match_evidence)\\.c$")
  endif()
  add_custom_command(OUTPUT ${units} "${dir}/source.path"
    COMMAND python3 -B "${gen}/match_evidence.py" "${dir}" --source "${source}"
    DEPENDS ${common} "${gen}/match_evidence.py" "${source}" ${inputs} VERBATIM)
  product_graph_fixture(sakamoto-fixture-l4-match-evidence-as OFF
    SOURCES ${units} GENERATED_INPUTS "${dir}/source.path"
    COMPILE_OPTIONS -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
    LINK_OPTIONS -fsanitize=address,undefined -no-pie)

  # P06/P07: the shared policy generator owns the VPP seam, evidence and
  # qualification macros. Only availability changes the proxy implementation.
  set(policy_inputs ${common} "${gen}/policy_batch.py" ${graph} ${PRODUCT_ROOT_NFQUEUE_SOURCE}
    ${mark} "${PRODUCT_ROOT}/adapters/root/product_root_dns_tcp_mark.h" ${proxy}
    "${PRODUCT_ROOT}/core/graph/product_match_evidence.c"
    "${host}/fixtures/product_packet_graph_host_fixtures.inc"
    "${host}/fixtures/product_packet_graph_host_evidence.c")
  set(policy_units $<TARGET_OBJECTS:sakamoto_graph_policy_units_obj>)
  set(svi_c ${PRODUCT_VPP_SVI_SOURCES})
  list(FILTER svi_c INCLUDE REGEX "/product_(platform_caps|isa_crc32c|skimg2|resource_scope|flow_slab)\\.c$")
  foreach(variant IN ITEMS current batch availability denial root-orphan-retransmit)
    set(dir "${out}/http-policy-${variant}")
    set(target "sakamoto-fixture-http-policy-${variant}")
    set(proxy_unit $<TARGET_OBJECTS:sakamoto_graph_proxy_obj>)
    set(outputs "${dir}/test.c" "${dir}/vlib/vlib.h")
    if(variant STREQUAL "availability")
      set(proxy_unit "${dir}/product_proxy_select.c")
      list(APPEND outputs "${proxy_unit}")
    endif()
    add_custom_command(OUTPUT ${outputs}
      COMMAND python3 -B "${gen}/http_policy.py" "${dir}" "${variant}"
      DEPENDS ${policy_inputs} "${gen}/http_policy.py"
        "${host}/product_http_policy_integration_test.c" VERBATIM)
    product_graph_fixture(${target} ON
      SOURCES "${dir}/test.c" ${proxy_unit} ${policy_units}
      GENERATED_INPUTS "${dir}/vlib/vlib.h"
      COMPILE_OPTIONS -Wno-unused-function
      LIBRARIES -Wl,--start-group sakamoto_product_flow_entry sakamoto_product_l4_policy
        sakamoto_product_domains sakamoto_product_dns sakamoto_dns_wire
        sakamoto_svi_ffi sakamoto_quic_crypto -Wl,--end-group pthread m)
    target_include_directories(${target} BEFORE PRIVATE "${dir}")
  endforeach()

  foreach(variant IN ITEMS off on)
    set(dir "${out}/policy-batch-${variant}")
    set(target "sakamoto-fixture-policy-batch-${variant}")
    add_custom_command(OUTPUT "${dir}/test.c" "${dir}/vlib/vlib.h"
      COMMAND python3 -B "${gen}/policy_batch.py" "${dir}"
      DEPENDS ${policy_inputs} VERBATIM)
    product_graph_fixture(${target} ON
      SOURCES "${dir}/test.c" $<TARGET_OBJECTS:sakamoto_graph_proxy_obj>
        ${policy_units} ${PRODUCT_POLICY_SOURCES} ${svi_c}
      GENERATED_INPUTS "${dir}/vlib/vlib.h"
      COMPILE_OPTIONS -pthread LINK_OPTIONS -pthread)
    target_include_directories(${target} BEFORE PRIVATE "${dir}")
  endforeach()

  # P08: the template defines PRODUCT_VPN_RETURN_WORKERS before the resolver.
  add_custom_command(OUTPUT "${out}/vpn-uid-dns.c"
    COMMAND python3 -B "${gen}/vpn_uid_dns.py" "${out}/vpn-uid-dns.c"
    DEPENDS ${common} "${gen}/vpn_uid_dns.py"
      "${PRODUCT_ROOT}/adapters/vpn/product_vpn_uid_resolver.c" VERBATIM)
  product_graph_fixture(sakamoto-fixture-vpn-uid-dns ON SOURCES "${out}/vpn-uid-dns.c")

  # S01/S02: compile both sides of each ABI with the same definition.
  # The crypto target publishes the pinned include paths and MBEDTLS_CONFIG_FILE.
  set(flow ${PRODUCT_VPP_SVI_SOURCES} ${PRODUCT_CT_SOURCES} ${PRODUCT_FLOW_RUNTIME_SOURCES}
    ${PRODUCT_FLOW_VMEM_SOURCE} ${PRODUCT_FLOW_RECOGNITION_UNITS} ${PRODUCT_LPI_SOURCES})
  set_source_files_properties("${host}/product_flow_entry_test.c" PROPERTIES
    COMPILE_OPTIONS "-pedantic")
  foreach(variant IN ITEMS off on)
    product_graph_fixture(sakamoto-fixture-flow-entry-${variant} OFF
      SOURCES "${host}/product_flow_entry_test.c" ${PRODUCT_PACKET_SOURCE} ${flow} ${PRODUCT_CRYPTO_SOURCES}
      LIBRARIES sakamoto_product_http_target sakamoto_product_socks_target
        sakamoto_svi_ffi sakamoto_quic_crypto pthread)
  endforeach()
  foreach(variant IN ITEMS baseline root-batch)
    product_graph_fixture(sakamoto-fixture-l4-policy-${variant} OFF
      SOURCES "${host}/product_l4_policy_test.c" ${PRODUCT_POLICY_SOURCES}
      COMPILE_OPTIONS -pedantic)
  endforeach()
  foreach(target IN ITEMS sakamoto-fixture-flow-entry-on sakamoto-fixture-l4-policy-root-batch
                          sakamoto-fixture-policy-batch-on)
    target_compile_definitions(${target} PRIVATE SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
  endforeach()

  # S03: the static harness directly includes the plugin and its controlled API.
  set(stubs "${host}/fixtures/graph/plugin-init")
  set(platform ${PRODUCT_VPN_ADAPTER_SOURCES} ${PRODUCT_LINUX_ADAPTER_SOURCES})
  list(FILTER platform INCLUDE REGEX "/product_(vpn_tun_mode|topology_env)\\.c$")
  product_graph_fixture(sakamoto-fixture-plugin-init OFF
    SOURCES "${stubs}/harness.c" ${PRODUCT_CONFIG_RUNTIME_SOURCES} ${PRODUCT_STORAGE_SOURCES}
      ${PRODUCT_POLICY_SOURCES} ${PRODUCT_DOMAIN_SOURCES} ${PRODUCT_MEMORY_SOURCES}
      ${platform} ${PRODUCT_TOPOLOGY_SOURCES}
    LIBRARIES m)
  target_include_directories(sakamoto-fixture-plugin-init BEFORE PRIVATE "${stubs}")

  # V3 Cut 2-4 prebuilt host fixtures (zero runtime compilation under B10).
  add_custom_command(OUTPUT "${out}/consumer-terminal.c"
    COMMAND python3 -B "${gen}/consumer_terminal.py" "${out}/consumer-terminal.c"
    DEPENDS ${common} "${gen}/consumer_terminal.py" ${graph}
      "${PRODUCT_VPP_DIR}/graph/product_packet_batch_admit.inc" VERBATIM)
  product_graph_fixture(sakamoto-fixture-consumer-terminal ON
    SOURCES "${out}/consumer-terminal.c" ${PRODUCT_PACKET_SOURCE}
    DEFINITIONS SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1 SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS=1
    COMPILE_OPTIONS -O1 -g -fno-pie -fsanitize=address,undefined -fno-omit-frame-pointer
    LINK_OPTIONS -no-pie -fsanitize=address,undefined)

  add_custom_command(OUTPUT "${out}/flow-expiry-coalesce.c"
    COMMAND python3 -B "${gen}/flow_expiry_coalesce.py" "${out}/flow-expiry-coalesce.c"
    DEPENDS ${common} "${gen}/flow_expiry_coalesce.py"
      "${PRODUCT_VPP_DIR}/flow/product_flow_expiry.c" VERBATIM)
  product_graph_fixture(sakamoto-fixture-flow-expiry-coalesce ON
    SOURCES "${out}/flow-expiry-coalesce.c"
    DEFINITIONS SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1)

  add_custom_command(OUTPUT "${out}/flow-pools-lifecycle.c"
    COMMAND python3 -B "${gen}/flow_pools_lifecycle.py" "${out}/flow-pools-lifecycle.c"
    DEPENDS ${common} "${gen}/flow_pools_lifecycle.py" ${graph} VERBATIM)
  product_graph_fixture(sakamoto-fixture-flow-pools-lifecycle OFF
    SOURCES "${out}/flow-pools-lifecycle.c"
    COMPILE_OPTIONS -O1 -g -fno-pie -fsanitize=address,undefined -fno-omit-frame-pointer
    LINK_OPTIONS -no-pie -fsanitize=address,undefined)

  add_custom_command(OUTPUT "${out}/observation-frame.c"
    COMMAND python3 -B "${gen}/observation_frame.py" "${out}/observation-frame.c"
    DEPENDS ${common} "${gen}/observation_frame.py"
      "${PRODUCT_VPP_DIR}/observation/product_observation.c"
      "${PRODUCT_TRANSPORT_SOURCE}" VERBATIM)
  product_graph_fixture(sakamoto-fixture-observation-frame ON
    SOURCES "${out}/observation-frame.c")

  set(SAKAMOTO_HOST_FIXTURE_TARGETS "${SAKAMOTO_HOST_FIXTURE_TARGETS}" PARENT_SCOPE)
endfunction()

product_register_graph_fixtures()
