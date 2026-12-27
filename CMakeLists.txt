cmake_minimum_required(VERSION 3.18)

project(sakamoto_snort_workspace LANGUAGES C)
option(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  "Build the Root whole-path batch implementation" ON)
option(SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  "Record policy completion coupled to successful Root verdicts" OFF)
set(SAKAMOTO_SVI_FFI_LIB "" CACHE FILEPATH
  "Prebuilt #![no_std] SVI FFI static archive (libsvi_ffi.a)")
if(SAKAMOTO_SVI_FFI_LIB)
  set(_sakamoto_svi_ffi_archive "${SAKAMOTO_SVI_FFI_LIB}")
else()
  set(_sakamoto_svi_ffi_dir "${CMAKE_CURRENT_BINARY_DIR}/svi-ffi")
  set(_sakamoto_svi_ffi_archive "${_sakamoto_svi_ffi_dir}/libsvi_ffi.a")
  set(_sakamoto_svi_rust_sources
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/Cargo.toml"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/src/lib.rs"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/src/catalog.rs"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/src/extended.rs"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/src/secure.rs"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-core/src/tests.rs"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-ffi/Cargo.toml"
    "${CMAKE_CURRENT_SOURCE_DIR}/crates/svi-ffi/src/lib.rs")
  add_custom_command(
    OUTPUT "${_sakamoto_svi_ffi_archive}"
    COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tools/product/build-svi-ffi.sh"
      --target host
      --out-dir "${_sakamoto_svi_ffi_dir}"
    DEPENDS
      "${CMAKE_CURRENT_SOURCE_DIR}/tools/product/build-svi-ffi.sh"
      "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml"
      "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.lock"
      ${_sakamoto_svi_rust_sources}
    COMMENT "Building verifier-only #![no_std] SVI FFI static archive"
    VERBATIM)
  add_custom_target(sakamoto_svi_ffi_build DEPENDS "${_sakamoto_svi_ffi_archive}")
endif()
add_library(sakamoto_svi_ffi STATIC IMPORTED GLOBAL)
set_target_properties(sakamoto_svi_ffi PROPERTIES
  IMPORTED_LOCATION "${_sakamoto_svi_ffi_archive}")
if(TARGET sakamoto_svi_ffi_build)
  add_dependencies(sakamoto_svi_ffi sakamoto_svi_ffi_build)
endif()
add_subdirectory(third_party/mbedtls)
add_subdirectory(third_party/cares)

include(src/product/cmake/ProductSources.cmake)
include(cmake/ProductHostFixtures.cmake)
include(cmake/ProductHostLibraries.cmake)
enable_testing()

# The former C++ sucre-snort daemon, its host model, and its NDK/APK staging
# target were deliberately removed. This workspace tests standalone C semantics
# and the packet-free Host ABI; the real VPP plugin is built by
# tools/product/build-host-artifact.sh against a pinned external VPP checkout.
add_library(sakamoto_product_host_fixture_abi STATIC
  tests/host/fixtures/sakamoto_product_host_fixture_abi.c
)
target_include_directories(sakamoto_product_host_fixture_abi PUBLIC
  "${PRODUCT_PUBLIC_INCLUDE_DIR}"
  PRIVATE "${PRODUCT_ROOT}/native"
)
target_compile_features(sakamoto_product_host_fixture_abi PRIVATE c_std_11)
target_compile_options(sakamoto_product_host_fixture_abi PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(sakamoto_product_host_fixture_abi PRIVATE SAKAMOTO_PRODUCT_HOST_FIXTURE=1)
set_target_properties(sakamoto_product_host_fixture_abi PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_link_libraries(sakamoto_product_host_fixture_abi PUBLIC pthread)

add_executable(sakamoto-product-runtime-topology-test
  tests/host/product_runtime_topology_test.c
  ${PRODUCT_TOPOLOGY_SOURCES} ${PRODUCT_TOPOLOGY_ENV_SOURCE})
target_include_directories(sakamoto-product-runtime-topology-test PRIVATE
  "${PRODUCT_ROOT}/runtime/topology")
target_compile_features(sakamoto-product-runtime-topology-test PRIVATE c_std_11)
target_compile_definitions(sakamoto-product-runtime-topology-test PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(sakamoto-product-runtime-topology-test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME sakamoto-product-runtime-topology-test COMMAND sakamoto-product-runtime-topology-test)
set_tests_properties(sakamoto-product-runtime-topology-test PROPERTIES
  ENVIRONMENT "SAKAMOTO_PRODUCT_OWNER_COUNT=;SAKAMOTO_PRODUCT_TUN_IO_CPU_ID=")

add_executable(sakamoto-product-dns-query-test tests/host/product_dns_query_test.c)
target_link_libraries(sakamoto-product-dns-query-test PRIVATE
  sakamoto_product_packet sakamoto_product_dns)
add_test(NAME sakamoto-product-dns-query-test COMMAND sakamoto-product-dns-query-test)
add_executable(sakamoto-product-dns-response-test tests/host/product_dns_response_test.c)
target_link_libraries(sakamoto-product-dns-response-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-response-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-response-test COMMAND sakamoto-product-dns-response-test)
add_executable(sakamoto-product-dns-tcp-test tests/host/product_dns_tcp_test.c)
target_link_libraries(sakamoto-product-dns-tcp-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-tcp-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-tcp-test COMMAND sakamoto-product-dns-tcp-test)
add_executable(sakamoto-product-dns-proxy-test tests/host/product_dns_proxy_test.c)
target_link_libraries(sakamoto-product-dns-proxy-test PRIVATE sakamoto_product_dns sakamoto_dns_wire)
target_compile_options(sakamoto-product-dns-proxy-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-hev-stage-cache-test COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/hev_stage_cache_test.py")
add_test(NAME sakamoto-product-dns-proxy-test COMMAND sakamoto-product-dns-proxy-test)
add_executable(sakamoto-product-dns-routing-test tests/host/product_dns_routing_test.c)
target_link_libraries(sakamoto-product-dns-routing-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-routing-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-routing-test COMMAND sakamoto-product-dns-routing-test)
add_executable(sakamoto-product-dns-coalescing-test tests/host/product_dns_coalescing_test.c)
target_link_libraries(sakamoto-product-dns-coalescing-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-coalescing-test PRIVATE -Wall -Wextra -Werror)
target_link_options(sakamoto-product-dns-coalescing-test PRIVATE -Wl,--wrap=malloc)
add_test(NAME sakamoto-product-dns-coalescing-test COMMAND sakamoto-product-dns-coalescing-test)
add_executable(sakamoto-product-dns-coalescing-io-test tests/host/product_dns_coalescing_io_test.c)
target_link_libraries(sakamoto-product-dns-coalescing-io-test PRIVATE sakamoto_product_root_dns_io)
target_compile_options(sakamoto-product-dns-coalescing-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-coalescing-io-test COMMAND sakamoto-product-dns-coalescing-io-test)
add_executable(sakamoto-product-dns-cache-test tests/host/product_dns_cache_test.c)
target_link_libraries(sakamoto-product-dns-cache-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-cache-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-cache-test COMMAND sakamoto-product-dns-cache-test)
add_executable(sakamoto-product-dns-cache-names-test tests/host/product_dns_cache_names_test.c)
target_link_libraries(sakamoto-product-dns-cache-names-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-cache-names-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-cache-names-test COMMAND sakamoto-product-dns-cache-names-test)
foreach(cache_case compression fallback)
  add_executable(sakamoto-product-dns-cache-${cache_case}-test tests/host/product_dns_cache_${cache_case}_test.c)
  target_link_libraries(sakamoto-product-dns-cache-${cache_case}-test PRIVATE sakamoto_product_dns sakamoto_dns_wire)
  target_compile_options(sakamoto-product-dns-cache-${cache_case}-test PRIVATE -Wall -Wextra -Werror)
  add_test(NAME sakamoto-product-dns-cache-${cache_case}-test COMMAND sakamoto-product-dns-cache-${cache_case}-test)
endforeach()
add_executable(sakamoto-product-dns-cache-allocation-test tests/host/product_dns_cache_allocation_test.c)
target_link_libraries(sakamoto-product-dns-cache-allocation-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-cache-allocation-test PRIVATE -Wall -Wextra -Werror)
target_link_options(sakamoto-product-dns-cache-allocation-test PRIVATE
  -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free)
add_test(NAME sakamoto-product-dns-cache-allocation-test COMMAND sakamoto-product-dns-cache-allocation-test)
add_executable(sakamoto-product-root-dns-io-test tests/host/product_root_dns_io_test.c)
target_link_libraries(sakamoto-product-root-dns-io-test PRIVATE sakamoto_product_root_dns_io)
target_compile_options(sakamoto-product-root-dns-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-root-dns-io-test COMMAND sakamoto-product-root-dns-io-test)
add_executable(sakamoto-product-dns-routing-io-test tests/host/product_dns_routing_io_test.c)
target_link_libraries(sakamoto-product-dns-routing-io-test PRIVATE sakamoto_product_root_dns_io)
target_compile_options(sakamoto-product-dns-routing-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-routing-io-test COMMAND sakamoto-product-dns-routing-io-test)
add_executable(sakamoto-product-dns-route-doh-test tests/host/product_dns_route_doh_test.c)
target_include_directories(sakamoto-product-dns-route-doh-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-dns-route-doh-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-route-doh-test COMMAND sakamoto-product-dns-route-doh-test)
add_executable(sakamoto-product-http-target-test tests/host/product_http_target_test.c)
target_link_libraries(sakamoto-product-http-target-test PRIVATE sakamoto_product_http_target)
add_executable(sakamoto-product-socks-target-test tests/host/product_socks_target_test.c)
target_link_libraries(sakamoto-product-socks-target-test PRIVATE
  sakamoto_product_socks_target sakamoto_product_http_target)
target_compile_options(sakamoto-product-socks-target-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-socks-target-test COMMAND sakamoto-product-socks-target-test)
target_compile_options(sakamoto-product-http-target-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-http-target-test COMMAND sakamoto-product-http-target-test)
add_executable(sakamoto-product-dns-assoc-test tests/host/product_dns_assoc_test.c)
target_link_libraries(sakamoto-product-dns-assoc-test PRIVATE sakamoto_product_dns)
target_include_directories(sakamoto-product-dns-assoc-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-dns-assoc-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-assoc-test COMMAND sakamoto-product-dns-assoc-test)
set(PHASE_A_DNS_VPP_INC "${CMAKE_CURRENT_BINARY_DIR}/generated/graph/phase_a_dns_vpp.inc")
add_custom_command(
  OUTPUT "${PHASE_A_DNS_VPP_INC}"
  COMMAND python3 -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/phase_a_vpp.py"
    dns "${PHASE_A_DNS_VPP_INC}"
  DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/phase_a_vpp.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/common.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/policy_batch.py"
    "${PRODUCT_ROOT}/vpp/dns/product_dns_datapath.c"
    "${PRODUCT_ROOT}/vpp/graph/product_graph_lifecycle.c"
  VERBATIM)
add_executable(sakamoto-product-dns-assoc-multiworker-test
  tests/host/product_dns_assoc_multiworker_test.c
  "${PHASE_A_DNS_VPP_INC}")
target_link_libraries(sakamoto-product-dns-assoc-multiworker-test PRIVATE
  sakamoto_product_dns sakamoto_product_packet sakamoto_product_flow_entry pthread)
target_include_directories(sakamoto-product-dns-assoc-multiworker-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS}
  "${PRODUCT_ROOT}/core/dns"
  "${CMAKE_CURRENT_BINARY_DIR}/generated/graph")
target_compile_definitions(sakamoto-product-dns-assoc-multiworker-test PRIVATE
  SAKAMOTO_PRODUCT_HOST_EVIDENCE=1)
target_compile_options(sakamoto-product-dns-assoc-multiworker-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-assoc-multiworker-test COMMAND sakamoto-product-dns-assoc-multiworker-test)
add_executable(sakamoto-product-dns-http-test tests/host/product_dns_http_test.c)
target_link_libraries(sakamoto-product-dns-http-test PRIVATE sakamoto_product_dns)
target_compile_options(sakamoto-product-dns-http-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-http-test COMMAND sakamoto-product-dns-http-test)
add_executable(sakamoto-product-dns-http-keepalive-test tests/host/product_dns_http_keepalive_test.c)
target_link_libraries(sakamoto-product-dns-http-keepalive-test PRIVATE sakamoto_product_root_dns_io sakamoto_product_dns)
target_include_directories(sakamoto-product-dns-http-keepalive-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-dns-http-keepalive-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-http-keepalive-test COMMAND python3
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_http_keepalive_test.py"
  $<TARGET_FILE:sakamoto-product-dns-http-keepalive-test>)
add_executable(sakamoto-product-dns-doh-io-test tests/host/product_dns_doh_io_test.c)
target_link_libraries(sakamoto-product-dns-doh-io-test PRIVATE sakamoto_product_root_dns_io)
target_compile_options(sakamoto-product-dns-doh-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-doh-io-test COMMAND python3
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_doh_io_test.py"
  $<TARGET_FILE:sakamoto-product-dns-doh-io-test>)
add_executable(sakamoto-product-dns-dot-io-test tests/host/product_dns_dot_io_test.c)
target_link_libraries(sakamoto-product-dns-dot-io-test PRIVATE sakamoto_product_root_dns_io)
target_link_options(sakamoto-product-dns-dot-io-test PRIVATE "LINKER:--wrap=getrandom")
target_compile_options(sakamoto-product-dns-dot-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-dns-dot-io-test COMMAND python3
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_dot_io_test.py"
  $<TARGET_FILE:sakamoto-product-dns-dot-io-test>)
add_executable(sakamoto-product-root-dns-tcp-io-test tests/host/product_root_dns_tcp_io_test.c
  ${PRODUCT_ROOT_DNS_TCP_IO_SOURCE})
target_include_directories(sakamoto-product-root-dns-tcp-io-test PRIVATE "${PRODUCT_ROOT}/adapters/root")
target_link_libraries(sakamoto-product-root-dns-tcp-io-test PRIVATE sakamoto_product_dns)
target_link_options(sakamoto-product-root-dns-tcp-io-test PRIVATE -Wl,--wrap=malloc)
target_compile_definitions(sakamoto-product-root-dns-tcp-io-test PRIVATE _GNU_SOURCE)
target_compile_options(sakamoto-product-root-dns-tcp-io-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-root-dns-tcp-io-test COMMAND sakamoto-product-root-dns-tcp-io-test)
add_test(NAME sakamoto-product-root-dns-tcp-partial-fin-test COMMAND sakamoto-product-root-dns-tcp-io-test 1)
add_test(NAME sakamoto-product-root-dns-tcp-backpressure-test COMMAND sakamoto-product-root-dns-tcp-io-test 2)
add_test(NAME sakamoto-product-root-dns-tcp-watch-failure-test COMMAND sakamoto-product-root-dns-tcp-io-test 3)
add_test(NAME sakamoto-product-root-dns-tcp-fin-rst-test COMMAND sakamoto-product-root-dns-tcp-io-test 5)
add_test(NAME sakamoto-product-root-dns-tcp-resume-test COMMAND sakamoto-product-root-dns-tcp-io-test 6)
add_test(NAME sakamoto-product-root-dns-tcp-resource-bounds-test COMMAND sakamoto-product-root-dns-tcp-io-test 7)
add_test(NAME sakamoto-product-root-dns-tcp-pending-bounds-test COMMAND sakamoto-product-root-dns-tcp-io-test 8)
add_test(NAME sakamoto-product-root-dns-tcp-pending-rst-test COMMAND sakamoto-product-root-dns-tcp-io-test 9)
add_test(NAME sakamoto-product-root-dns-tcp-pending-multiclient-test COMMAND sakamoto-product-root-dns-tcp-io-test 10)
add_test(NAME sakamoto-product-root-dns-tcp-pending-stop-test COMMAND sakamoto-product-root-dns-tcp-io-test 11)
add_test(NAME sakamoto-product-root-dns-tcp-output-malloc-test COMMAND sakamoto-product-root-dns-tcp-io-test 12)
add_test(NAME sakamoto-product-root-dns-tcp-output-abandon-test COMMAND sakamoto-product-root-dns-tcp-io-test 13)
add_test(NAME sakamoto-product-dns-authorization-test COMMAND sakamoto-product-root-dns-io-test authorization)
add_test(NAME sakamoto-product-dns-idle-authorization-test COMMAND sakamoto-product-root-dns-io-test idle-authorization)
add_test(NAME sakamoto-dns-wire-observation-test COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/dns_wire_observation_test.py")
add_test(NAME sakamoto-dns-peer-gate-test COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/dns_peer_gate_test.py")
add_test(NAME sakamoto-product-vpn-stopped-tcp-wire-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_device_vpn_tcp_stop_wire_test.py")
add_test(NAME sakamoto-product-dns-readiness-contract
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_readiness_test.py")
add_test(NAME sakamoto-product-dns-history-qualification-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_history_qualification_test.py")
add_test(NAME sakamoto-product-dns-dispatch-qualification-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_dispatch_qualification_test.py")
add_test(NAME sakamoto-product-root-dns-adapter-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire>)
add_test(NAME sakamoto-product-dns-cache-adapter-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case cache)
add_test(NAME sakamoto-product-root-dns-tcp-adapter-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case tcp-proxy)
add_test(NAME sakamoto-product-root-dns-tcp-unknown-caller-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case tcp-unknown)
add_test(NAME sakamoto-product-vpn-dns-authority-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case vpn-authority)
foreach(vpn_tcp_case off view)
  add_test(NAME "sakamoto-product-vpn-dns-tcp-${vpn_tcp_case}-test"
    COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
      $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case "vpn-tcp-${vpn_tcp_case}")
endforeach()
add_test(NAME sakamoto-product-dns-idle-readiness-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case idle-health)
add_test(NAME sakamoto-product-vpn-dns-return-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case vpn-return)
add_test(NAME sakamoto-product-root-dns-generation-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case generation)
foreach(dns_transition_case crossover reverse-crossover)
  add_test(NAME "sakamoto-product-root-dns-${dns_transition_case}-test"
    COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_adapter_test.py"
      $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire> --case "${dns_transition_case}")
endforeach()
add_test(NAME sakamoto-product-dns-tcp-graph-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_tcp_graph_test.py"
    $<TARGET_FILE:sakamoto_product_dns> $<TARGET_FILE:sakamoto_dns_wire>)
add_test(NAME sakamoto-product-dns-graph-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_dns_graph_test.py")
add_test(NAME sakamoto-product-vpn-uid-dns-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_vpn_uid_dns_test.py")

# The first stateful seam is a fixed-capacity, worker-private FlowEntry pool.
# It has no VPP/Android/Rust dependency so its bounded semantics stay host
# testable before graph integration.
add_library(sakamoto_product_flow_entry STATIC
  ${PRODUCT_VPP_SVI_SOURCES}
  ${PRODUCT_FLOW_RUNTIME_SOURCES} ${PRODUCT_FLOW_VMEM_SOURCE} ${PRODUCT_CT_SOURCES}
  ${PRODUCT_FLOW_RECOGNITION_UNITS} ${PRODUCT_CRYPTO_SOURCES} ${PRODUCT_LPI_SOURCES})
target_include_directories(sakamoto_product_flow_entry
  PUBLIC ${PRODUCT_PUBLIC_INCLUDE_DIRS} "${PRODUCT_ROOT}/runtime/flow" "${PRODUCT_ROOT}/core/ct" "${PRODUCT_VPP_DIR}"
  PRIVATE "${PRODUCT_ROOT}/core/recognition")
target_link_libraries(sakamoto_product_flow_entry
  PUBLIC sakamoto_svi_ffi sakamoto_quic_crypto pthread
  PRIVATE sakamoto_product_http_target sakamoto_product_socks_target)
target_compile_features(sakamoto_product_flow_entry PUBLIC c_std_11)
target_compile_options(sakamoto_product_flow_entry PRIVATE -Wall -Wextra -Werror)
if(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(sakamoto_product_flow_entry PUBLIC
    SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)

  # The prepared policy query is only available with the batch implementation.
  # Build explicitly in a Release host tree; never run as part of CTest.
  add_executable(sakamoto-v3-datapath-bench EXCLUDE_FROM_ALL
    tests/benchmark/v3_datapath_bench.c
    ${PRODUCT_PACKET_SOURCE})
  target_include_directories(sakamoto-v3-datapath-bench PRIVATE ${PRODUCT_INCLUDE_DIRS})
  set_target_properties(sakamoto-v3-datapath-bench PROPERTIES
    C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_compile_options(sakamoto-v3-datapath-bench PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(sakamoto-v3-datapath-bench PRIVATE
    sakamoto_product_flow_entry sakamoto_product_dns sakamoto_product_policy_types)
endif()

add_executable(sakamoto-product-flow-entry-test
  tests/host/product_flow_entry_test.c)
target_include_directories(sakamoto-product-flow-entry-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS}
)
target_compile_features(sakamoto-product-flow-entry-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-flow-entry-test PRIVATE
  -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-flow-entry-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)

add_executable(sakamoto-product-blocked-observation-test
  tests/host/product_blocked_observation_test.c
  ${PRODUCT_OBSERVATION_RUNTIME_SOURCES}
  ${PRODUCT_FLOW_VMEM_SOURCE})
target_include_directories(sakamoto-product-blocked-observation-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS})
target_compile_features(sakamoto-product-blocked-observation-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-blocked-observation-test PRIVATE -Wall -Wextra -Werror)

add_executable(sakamoto-product-host-fixture-abi-test
  tests/host/product_host_fixture_abi_test.c
)

add_executable(sakamoto-product-flow-udp-test
  tests/host/product_flow_udp_test.c)
target_compile_features(sakamoto-product-flow-udp-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-flow-udp-test PRIVATE
  -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-flow-udp-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)
target_include_directories(sakamoto-product-host-fixture-abi-test PRIVATE
  "${PRODUCT_PUBLIC_INCLUDE_DIR}"
)
target_compile_features(sakamoto-product-host-fixture-abi-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-host-fixture-abi-test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto-product-host-fixture-abi-test PRIVATE
  sakamoto_product_host_fixture_abi pthread)

add_test(NAME sakamoto-product-blocked-observation-test COMMAND sakamoto-product-blocked-observation-test)
add_executable(sakamoto-product-vpn-return-credit-test
  tests/host/product_vpn_return_credit_test.c)
target_include_directories(sakamoto-product-vpn-return-credit-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-vpn-return-credit-test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto-product-vpn-return-credit-test PRIVATE pthread)
add_test(NAME sakamoto-product-vpn-return-credit-test COMMAND sakamoto-product-vpn-return-credit-test)
add_executable(sakamoto-product-vpn-pending-slots-test
  tests/host/product_vpn_pending_slots_test.c)
target_include_directories(sakamoto-product-vpn-pending-slots-test PRIVATE src/product/vpp)
target_compile_features(sakamoto-product-vpn-pending-slots-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-vpn-pending-slots-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-vpn-pending-slots-test COMMAND sakamoto-product-vpn-pending-slots-test)
add_library(sakamoto_product_skimg2 STATIC
  src/product/vpp/product_platform_caps.c
  src/product/vpp/product_isa_crc32c.c
  src/product/vpp/product_skimg2.c
  src/product/vpp/product_resource_scope.c)
target_include_directories(sakamoto_product_skimg2 PUBLIC src/product/vpp)
target_compile_features(sakamoto_product_skimg2 PUBLIC c_std_11)
target_compile_options(sakamoto_product_skimg2 PRIVATE -Wall -Wextra -Werror)

add_executable(sakamoto-product-reject-packet-test
  tests/host/product_reject_packet_test.c)
target_include_directories(sakamoto-product-reject-packet-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_features(sakamoto-product-reject-packet-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-reject-packet-test PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-reject-packet-test PRIVATE sakamoto_product_reject)
add_test(NAME sakamoto-product-reject-packet-test COMMAND sakamoto-product-reject-packet-test)

add_executable(sakamoto-product-skimg2-test
  tests/host/product_skimg2_test.c
  src/product/vpp/product_platform_caps.c
  src/product/vpp/product_isa_crc32c.c
  src/product/vpp/product_skimg2.c
  src/product/vpp/product_resource_scope.c)
target_include_directories(sakamoto-product-skimg2-test PRIVATE src/product/vpp)
target_compile_definitions(sakamoto-product-skimg2-test PRIVATE SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS=1)
target_compile_features(sakamoto-product-skimg2-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-skimg2-test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto-product-skimg2-test PRIVATE pthread)
add_test(NAME sakamoto-product-skimg2-test COMMAND sakamoto-product-skimg2-test)
add_executable(sakamoto-product-linux-tun-vnet-test
  tests/host/product_linux_tun_vnet_test.c
  "${PRODUCT_VPP_DIR}/product_linux_tun_vnet.c")
target_include_directories(sakamoto-product-linux-tun-vnet-test PRIVATE "${PRODUCT_VPP_DIR}")
target_compile_features(sakamoto-product-linux-tun-vnet-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-linux-tun-vnet-test PRIVATE -Wall -Wextra -Werror -UNDEBUG)
add_test(NAME sakamoto-product-linux-tun-vnet-test COMMAND sakamoto-product-linux-tun-vnet-test)
add_executable(sakamoto-product-vpn-tun-write-test
  tests/host/product_vpn_tun_write_test.c)
target_include_directories(sakamoto-product-vpn-tun-write-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_features(sakamoto-product-vpn-tun-write-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-vpn-tun-write-test PRIVATE -Wall -Wextra -Werror)
add_test(NAME sakamoto-product-vpn-tun-write-test COMMAND sakamoto-product-vpn-tun-write-test)
add_executable(sakamoto-product-flow-quic-test tests/host/product_flow_quic_test.c)
target_link_libraries(sakamoto-product-flow-quic-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types)
target_compile_options(sakamoto-product-flow-quic-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-quic-test COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/quic_initial_vectors.py" $<TARGET_FILE:sakamoto-product-flow-quic-test>)
add_test(NAME sakamoto-product-quic-assembly-test COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/quic_crypto_sequences.py" $<TARGET_FILE:sakamoto-product-flow-quic-test>)
add_executable(sakamoto-product-ct-policy-test
  tests/host/product_ct_policy_test.c)
target_link_libraries(sakamoto-product-ct-policy-test PRIVATE
  sakamoto_product_packet sakamoto_product_policy_types sakamoto_product_flow_entry)
target_compile_options(sakamoto-product-ct-policy-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-ct-policy-test COMMAND sakamoto-product-ct-policy-test)
add_test(NAME sakamoto-vpn-packet-profile-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/vpn_packet_profile_test.py")
if((NOT "${SAKAMOTO_VPP_SOURCE_DIR}" STREQUAL "" AND EXISTS "${SAKAMOTO_VPP_SOURCE_DIR}/src/vlib/buffer.c")
   OR (NOT "$ENV{SAKAMOTO_VPP_SOURCE_DIR}" STREQUAL "" AND EXISTS "$ENV{SAKAMOTO_VPP_SOURCE_DIR}/src/vlib/buffer.c")
   OR EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/build-output/pinned-vpp-2610-clean/src/vlib/buffer.c"
   OR EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/build-output/v3-vpp2610-host-stage/source/src/vlib/buffer.c")
  add_test(NAME sakamoto-vpp-virtual-buffer-test
    COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/vpp_virtual_buffer_test.py")
endif()
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_executable(sakamoto-product-linux-network-test tests/host/product_linux_network_test.c)
  target_include_directories(sakamoto-product-linux-network-test PRIVATE "${PRODUCT_PUBLIC_INCLUDE_DIR}")
  target_compile_definitions(sakamoto-product-linux-network-test PRIVATE SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1)
  target_compile_features(sakamoto-product-linux-network-test PRIVATE c_std_11)
  target_compile_options(sakamoto-product-linux-network-test PRIVATE -Wall -Wextra -Werror)
  add_test(NAME sakamoto-product-linux-network-test COMMAND sakamoto-product-linux-network-test)

  add_executable(sakamoto-product-root-ct-netlink-test
    tests/host/product_root_ct_netlink_test.c
    src/product/adapters/root/product_root_ct_netlink.c)
  target_include_directories(sakamoto-product-root-ct-netlink-test PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src/product")
  target_compile_features(sakamoto-product-root-ct-netlink-test PRIVATE c_std_11)
  target_compile_options(sakamoto-product-root-ct-netlink-test PRIVATE -Wall -Wextra -Werror)
  add_test(NAME sakamoto-product-root-ct-netlink-test COMMAND sakamoto-product-root-ct-netlink-test)
endif()
add_executable(sakamoto-product-flow-icmp-test tests/host/product_flow_icmp_test.c)
target_link_libraries(sakamoto-product-flow-icmp-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)
target_compile_options(sakamoto-product-flow-icmp-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-icmp-test COMMAND sakamoto-product-flow-icmp-test)

add_executable(sakamoto-product-flow-timeout-test tests/host/product_flow_timeout_test.c)
target_include_directories(sakamoto-product-flow-timeout-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-flow-timeout-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-timeout-test COMMAND sakamoto-product-flow-timeout-test)

add_executable(sakamoto-product-flow-fast-aging-prod-test
  tests/host/product_flow_fast_aging_test.c
  ${PRODUCT_FAST_AGING_SOURCE}
  ${PRODUCT_OBSERVATION_RUNTIME_SOURCES}
  ${PRODUCT_FLOW_VMEM_SOURCE})
target_include_directories(sakamoto-product-flow-fast-aging-prod-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS})
target_compile_features(sakamoto-product-flow-fast-aging-prod-test PRIVATE c_std_11)
target_compile_definitions(sakamoto-product-flow-fast-aging-prod-test PRIVATE
  SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=0)
target_compile_options(sakamoto-product-flow-fast-aging-prod-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-fast-aging-prod-test COMMAND sakamoto-product-flow-fast-aging-prod-test)

add_executable(sakamoto-product-flow-fast-aging-debug-test
  tests/host/product_flow_fast_aging_test.c
  ${PRODUCT_FAST_AGING_SOURCE}
  ${PRODUCT_OBSERVATION_RUNTIME_SOURCES}
  ${PRODUCT_FLOW_VMEM_SOURCE})
target_include_directories(sakamoto-product-flow-fast-aging-debug-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS})
target_compile_features(sakamoto-product-flow-fast-aging-debug-test PRIVATE c_std_11)
target_compile_definitions(sakamoto-product-flow-fast-aging-debug-test PRIVATE
  SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1)
target_compile_options(sakamoto-product-flow-fast-aging-debug-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-fast-aging-debug-test COMMAND sakamoto-product-flow-fast-aging-debug-test)

add_executable(sakamoto-product-diagnostic-hex-test tests/host/product_diagnostic_hex_test.c)
target_include_directories(sakamoto-product-diagnostic-hex-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-diagnostic-hex-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-diagnostic-hex-test COMMAND sakamoto-product-diagnostic-hex-test)

add_executable(sakamoto-product-flow-end-test tests/host/product_flow_end_test.c)
target_link_libraries(sakamoto-product-flow-end-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)
target_compile_options(sakamoto-product-flow-end-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-end-test COMMAND sakamoto-product-flow-end-test)

add_executable(sakamoto-product-flow-expiry-test tests/host/product_flow_expiry_test.c)
target_link_libraries(sakamoto-product-flow-expiry-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)
target_compile_options(sakamoto-product-flow-expiry-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-expiry-test COMMAND sakamoto-product-flow-expiry-test)
add_test(NAME sakamoto-product-flow-expiry-coalesce-test
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1
    python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_flow_expiry_coalesce_test.py")
add_test(NAME sakamoto-product-observation-frame-test
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1
    python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_observation_frame_test.py")
add_test(NAME sakamoto-product-consumer-terminal-test
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1
    python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_consumer_terminal_test.py")
add_test(NAME sakamoto-product-flow-pools-lifecycle-test
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1
    python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_flow_pools_lifecycle_test.py")

add_executable(sakamoto-product-flow-slab-test tests/host/product_flow_slab_test.c)
target_link_libraries(sakamoto-product-flow-slab-test PRIVATE sakamoto_product_flow_entry)
target_compile_features(sakamoto-product-flow-slab-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-flow-slab-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-slab-test COMMAND sakamoto-product-flow-slab-test)

add_executable(sakamoto-product-platform-caps-test
  tests/host/product_platform_caps_test.c
  src/product/vpp/product_platform_caps.c
  src/product/vpp/product_isa_crc32c.c)
target_include_directories(sakamoto-product-platform-caps-test PRIVATE src/product/vpp)
target_compile_features(sakamoto-product-platform-caps-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-platform-caps-test PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-platform-caps-test PRIVATE pthread)
add_test(NAME sakamoto-product-platform-caps-test COMMAND sakamoto-product-platform-caps-test)
add_executable(sakamoto-product-root-receive-pool-test tests/host/product_root_receive_pool_test.c)
target_include_directories(sakamoto-product-root-receive-pool-test PRIVATE ${PRODUCT_INCLUDE_DIRS})
target_compile_options(sakamoto-product-root-receive-pool-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-root-receive-pool-test COMMAND sakamoto-product-root-receive-pool-test)
add_executable(sakamoto-product-flow-tcp-test tests/host/product_flow_tcp_test.c)
target_link_libraries(sakamoto-product-flow-tcp-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry)
target_compile_options(sakamoto-product-flow-tcp-test PRIVATE -Wall -Wextra -Werror -pedantic)
add_test(NAME sakamoto-product-flow-tcp-test COMMAND sakamoto-product-flow-tcp-test)
add_test(NAME sakamoto-product-flow-udp-test COMMAND sakamoto-product-flow-udp-test)
add_test(NAME sakamoto-product-host-fixture-abi-test
  COMMAND sakamoto-product-host-fixture-abi-test)
add_test(NAME sakamoto-product-flow-entry-test
  COMMAND sakamoto-product-flow-entry-test)
add_test(NAME sakamoto-product-flow-entry-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_flow_entry_contract.sh")
add_test(NAME sakamoto-s209-policy-snapshot-contract
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s209-policy-snapshot-contract.py")
add_test(NAME sakamoto-s210-capacity-bypass-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s210-capacity-bypass-contract.sh")
add_test(NAME sakamoto-product-vpp-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_vpp_contract.sh")
add_test(NAME sakamoto-product-external-graph-ownership-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_external_graph_ownership_contract.sh")
add_test(NAME sakamoto-product-external-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_external_batch_test.py")
add_test(NAME sakamoto-product-vpn-capture-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_vpn_capture_batch_test.py")
add_test(NAME sakamoto-product-vpn-return-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_vpn_return_batch_test.py")
add_test(NAME sakamoto-product-packet-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_packet_batch_test.py")
add_test(NAME sakamoto-product-policy-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_policy_batch_test.py")
add_test(NAME sakamoto-product-nfqueue-verdict-batch-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_nfqueue_verdict_batch_test.py")
add_test(NAME sakamoto-product-root-pending-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_pending_test.py")
add_test(NAME product_root_io
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_io_test.py")
add_test(NAME product_root_dns_admission
  COMMAND python3 -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_admission_test.py")
if(NOT DEFINED SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE)
  set(SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE "$ENV{SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE}")
endif()
if(SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE)
  # ON selects the pre-DNS-replacement C adapter (parent of f1cd4a4f).
  # Keep accepting an explicit comparison file, including in shallow clones.
  if(SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE STREQUAL "ON")
    set(admission_baseline 9fd8451c1db839f19c8313614371f92a8f2bd4ab)
    set(admission_legacy_source "${CMAKE_CURRENT_BINARY_DIR}/generated/batch/legacy-${admission_baseline}.c")
    execute_process(
      COMMAND git show "${admission_baseline}:src/product/vpp/product_root_nfqueue_adapter.c"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
      OUTPUT_VARIABLE admission_baseline_source RESULT_VARIABLE admission_status)
    if(NOT admission_status EQUAL 0)
      message(FATAL_ERROR "Missing ${admission_baseline}; set SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE to a legacy adapter file")
    endif()
    file(CONFIGURE OUTPUT "${admission_legacy_source}" CONTENT "@admission_baseline_source@" @ONLY)
  else()
    get_filename_component(admission_legacy_source "${SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE}"
      ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
  endif()
  add_test(NAME product_root_dns_admission_legacy
    COMMAND python3 -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixtures/batch/prebuilt.py")
  set_tests_properties(product_root_dns_admission_legacy PROPERTIES
    ENVIRONMENT "SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE=${admission_legacy_source}")
endif()
add_test(NAME product_root_dns_reassembly_admission
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_reassembly_admission_test.py")
add_test(NAME product_root_dns_receiver
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_dns_receiver_test.py")
add_test(NAME product_root_capacity
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_capacity_test.py")
add_test(NAME sakamoto-product-root-defaults-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_root_defaults_test.py")
add_test(NAME sakamoto-product-build-cache-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_build_cache_test.py")
add_test(NAME sakamoto-product-l4-match-evidence-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_l4_match_evidence_test.py")
add_test(NAME sakamoto-product-stop-before-start-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_stop_before_start_test.py")
add_test(NAME sakamoto-s174-product-packet-kernel-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s174-product-packet-kernel-contract.sh")
# The S192 Host-only graph CLI cannot be built on the current VPP pin. Exercise
# the installed Product RuleConfig path instead; packet decisions also have
# the separate policy-cache, CT-policy and policy-batch executable tests.
add_test(NAME sakamoto-product-unified-rule-runtime-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_unified_rule_runtime_contract.sh")
add_test(NAME sakamoto-s175-product-packet-kernel-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s175-product-packet-kernel-contract.sh")
add_test(NAME sakamoto-s175-vpp-core-patch-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s175-vpp-core-patch-contract.sh")
add_test(NAME sakamoto-s175-host-vpp-core-stage-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s175-host-vpp-core-stage-contract.sh")
add_test(NAME sakamoto-s175-android-vpp-core-profile-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/android/s175-android-vpp-core-profile-contract-test.sh")
add_test(NAME sakamoto-android-runtime-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/android/android-runtime-contract-test.sh")
add_test(NAME sakamoto-s187-worker-core-guardrails-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/android/s187-worker-core-guardrails-contract-test.sh")

add_test(NAME sakamoto-product-platform-boundary-contract
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_platform_boundary_test.py")
add_test(NAME sakamoto-vpp-runtime-mode-test
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/vpp_runtime_mode_test.py")

add_test(NAME sakamoto-android-runtime-teardown-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/android/s196-runtime-instance-teardown-contract-test.sh")
add_test(NAME sakamoto-repository-navigation-contract
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/repository_navigation_test.py")
add_test(NAME sakamoto-reference-naming-contract
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/reference_naming_test.py")
add_test(NAME sakamoto-experiment-catalog-contract
  COMMAND python3
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/experiment_catalog_test.py")
add_test(NAME sakamoto-product-host-query-identity-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_query_identity_contract.sh")
add_test(NAME sakamoto-product-host-residue-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_residue_contract.sh")
add_test(NAME sakamoto-product-vapi-callback-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_vapi_callback_contract.sh")
add_test(NAME sakamoto-s242-packet-identity-contract
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/s242_packet_identity_test.py")
add_test(NAME sakamoto-product-host-vapi-build-contract
  COMMAND bash
          "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_host_vapi_build_contract.sh")
add_test(NAME sakamoto-product-plugin-init-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_plugin_init_contract.sh")
add_test(NAME sakamoto-product-path-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_path_contract.sh")
add_test(NAME sakamoto-product-core-profile-contract
  COMMAND bash "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_core_profile_contract.sh")
set(SAKAMOTO_CARGO_HOST_TARGET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/build-output/.cache-v2/cargo/host"
  CACHE PATH "Build Cache v2 Host Cargo target directory shared by CTest Rust tests")
add_test(NAME sakamoto-control-ipc-protocol
  COMMAND bash -c
    "exec env \"CARGO_TARGET_DIR=\${CARGO_TARGET_DIR:-\$1}\" cargo test --locked --offline --manifest-path \"\$2\" -p sakamoto-control-ipc --test protocol"
    _ "${SAKAMOTO_CARGO_HOST_TARGET_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml")
add_test(NAME sakamoto-product-control-socket
  COMMAND bash -c
    "exec env \"CARGO_TARGET_DIR=\${CARGO_TARGET_DIR:-\$1}\" cargo test --locked --offline --manifest-path \"\$2\" -p sakamoto-product-host --features test-fault-hooks --test control_socket"
    _ "${SAKAMOTO_CARGO_HOST_TARGET_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/Cargo.toml")
add_test(NAME sakamoto-product-control-live
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1 PYTHONOPTIMIZE=0
    python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/control_ipc_live_test.py" --ctest)

add_custom_target(sakamoto-vpp-mainline-pending
  COMMAND "${CMAKE_COMMAND}" -E echo
          "Build the real VPP-native artifact with tools/product/build-host-artifact.sh."
  VERBATIM
)

message(STATUS "VPP-native C Product: standalone Host tests here; see docs/current/README.md for artifact builds and limits.")

add_executable(sakamoto-product-flow-lpi-test tests/host/product_flow_lpi_test.c)
target_compile_options(sakamoto-product-flow-lpi-test PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-flow-lpi-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types)
add_test(NAME sakamoto-product-flow-lpi-test COMMAND sakamoto-product-flow-lpi-test)
set(PHASE_A_SCOPE_VPP_INC "${CMAKE_CURRENT_BINARY_DIR}/generated/graph/phase_a_scope_vpp.inc")
add_custom_command(
  OUTPUT "${PHASE_A_SCOPE_VPP_INC}"
  COMMAND python3 -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/phase_a_vpp.py"
    scope "${PHASE_A_SCOPE_VPP_INC}"
  DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/phase_a_vpp.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/common.py"
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixture-build/graph/policy_batch.py"
    "${PRODUCT_ROOT}/vpp/flow/product_flow_scope.c"
  VERBATIM)
add_executable(sakamoto-product-protocol-catalog-46bit-test
  tests/host/product_protocol_catalog_46bit_test.c
  "${PHASE_A_SCOPE_VPP_INC}")
target_compile_options(sakamoto-product-protocol-catalog-46bit-test PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(sakamoto-product-protocol-catalog-46bit-test PRIVATE
  SAKAMOTO_PRODUCT_HOST_EVIDENCE=1)
target_include_directories(sakamoto-product-protocol-catalog-46bit-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS}
  "${PRODUCT_ROOT}/core/recognition"
  "${CMAKE_CURRENT_BINARY_DIR}/generated/graph")
target_link_libraries(sakamoto-product-protocol-catalog-46bit-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types sakamoto_product_skimg2)
add_test(NAME sakamoto-product-protocol-catalog-46bit-test COMMAND sakamoto-product-protocol-catalog-46bit-test)
add_executable(sakamoto-product-subject-datapath-test
  tests/host/product_subject_datapath_test.c
  src/product/vpp/product_subject_map.c
  ${PRODUCT_OBSERVATION_RUNTIME_SOURCES}
  ${PRODUCT_FLOW_VMEM_SOURCE})
target_compile_features(sakamoto-product-subject-datapath-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-subject-datapath-test PRIVATE -Wall -Wextra -Werror)
target_include_directories(sakamoto-product-subject-datapath-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS}
  src/product/vpp)
target_link_libraries(sakamoto-product-subject-datapath-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types sakamoto_product_skimg2 pthread)
add_test(NAME sakamoto-product-subject-datapath-test COMMAND sakamoto-product-subject-datapath-test)
add_executable(sakamoto-product-linux-sock-diag-test
  tests/host/product_linux_sock_diag_test.c
  src/product/adapters/linux/product_linux_sock_diag.c
  src/product/vpp/product_subject_map.c
  "${PHASE_A_SCOPE_VPP_INC}")
target_compile_features(sakamoto-product-linux-sock-diag-test PRIVATE c_std_11)
target_compile_options(sakamoto-product-linux-sock-diag-test PRIVATE -Wall -Wextra -Werror)
target_compile_definitions(sakamoto-product-linux-sock-diag-test PRIVATE
  SAKAMOTO_PRODUCT_HOST_EVIDENCE=1)
target_include_directories(sakamoto-product-linux-sock-diag-test PRIVATE
  ${PRODUCT_INCLUDE_DIRS}
  src/product/vpp
  "${PRODUCT_ROOT}/core/recognition"
  "${CMAKE_CURRENT_BINARY_DIR}/generated/graph")
target_link_libraries(sakamoto-product-linux-sock-diag-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types sakamoto_product_skimg2 pthread)
add_test(NAME sakamoto-product-linux-sock-diag-test COMMAND sakamoto-product-linux-sock-diag-test)
add_test(NAME sakamoto-linux-forward-hooks-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/linux_forward_hooks_test.py")
add_test(NAME sakamoto-product-protocol-catalog-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/catalog/application_protocol_catalog_contract_test.py")

add_executable(sakamoto-product-flow-sni-test tests/host/product_flow_sni_test.c)
target_compile_options(sakamoto-product-flow-sni-test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto-product-flow-sni-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types sakamoto_product_skimg2)
add_test(NAME sakamoto-product-flow-sni-test COMMAND sakamoto-product-flow-sni-test)
add_executable(sakamoto-product-flow-http-test tests/host/product_flow_http_test.c)
target_compile_options(sakamoto-product-flow-http-test PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto-product-flow-http-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types)
add_test(NAME sakamoto-product-flow-http-test COMMAND sakamoto-product-flow-http-test)
add_test(NAME sakamoto-product-http-policy-integration-test
  COMMAND python3 "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/product_http_policy_integration_test.py"
    --batch=$<BOOL:${SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT}>
    $<TARGET_FILE:sakamoto_product_flow_entry>
    $<TARGET_FILE:sakamoto_product_dns>
    $<TARGET_FILE:sakamoto_dns_wire>
    $<TARGET_FILE:sakamoto_svi_ffi>
    $<TARGET_FILE:sakamoto_quic_crypto>)

add_executable(sakamoto-product-flow-dtls-test tests/host/product_flow_dtls_test.c)
target_compile_options(sakamoto-product-flow-dtls-test PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto-product-flow-dtls-test PRIVATE
  sakamoto_product_packet sakamoto_product_flow_entry sakamoto_product_policy_types sakamoto_product_skimg2)
add_test(NAME sakamoto-product-flow-dtls-test COMMAND sakamoto-product-flow-dtls-test "${CMAKE_CURRENT_SOURCE_DIR}/tests/host/fixtures")

foreach(case IN ITEMS flow-tcp flow-udp flow-expiry)
  target_include_directories(sakamoto-product-${case}-test PRIVATE "${PRODUCT_ROOT}/core/ct")
endforeach()
foreach(case IN ITEMS flow-dtls flow-lpi flow-quic flow-sni)
  target_include_directories(sakamoto-product-${case}-test PRIVATE "${PRODUCT_ROOT}/core/recognition")
endforeach()

include(cmake/ProductHostFixtureRegistry.cmake)
include(cmake/ProductHostTestPolicy.cmake)

if(SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE)
  add_custom_target(sakamoto-legacy-qualification ALL)
  add_dependencies(sakamoto-legacy-qualification sakamoto-fixture-root-dns-admission-legacy)
endif()

# Collect executables in this directory only, including drivers launched by
# Python or by several differently named tests. HEV has its own build tree.
add_custom_target(sakamoto-host-gate)
add_dependencies(sakamoto-host-gate sakamoto-host-fixtures)
get_property(host_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(target IN LISTS host_targets)
  get_target_property(kind "${target}" TYPE)
  get_target_property(excluded "${target}" EXCLUDE_FROM_ALL)
  if(kind STREQUAL "EXECUTABLE" AND NOT excluded)
    add_dependencies(sakamoto-host-gate "${target}")
  endif()
endforeach()
