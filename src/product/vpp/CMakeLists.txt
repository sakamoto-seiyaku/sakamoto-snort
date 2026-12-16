# SPDX-License-Identifier: AGPL-3.0-only

cmake_minimum_required(VERSION 3.18)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../NOTICE.tcp" DESTINATION share/licenses/sakamoto)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/rax/LICENSE" DESTINATION share/licenses/sakamoto RENAME rax-LICENSE)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/cares/upstream/LICENSE.md"
  DESTINATION share/licenses/sakamoto RENAME c-ares-LICENSE)
project(sakamoto_product_core_plugin LANGUAGES C)
option(SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS
  "Compile synthetic fault and validation hooks into the Product plugin" OFF)
option(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT
  "Build the Root whole-path batch implementation" ON)
option(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT
  "Use the bounded origin window for independent NFQUEUE verdicts"
  ${SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT})
set(_product_root_sender_default "sendmmsg")
if(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT)
  set(_product_root_sender_default "packed")
endif()
set(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE "${_product_root_sender_default}" CACHE STRING
  "Origin-window verdict sender: scalar, sendmmsg or packed")
set_property(CACHE SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE PROPERTY STRINGS
  scalar sendmmsg packed)
if(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE STREQUAL "scalar")
  set(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE_VALUE 1)
elseif(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE STREQUAL "sendmmsg")
  set(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE_VALUE 2)
elseif(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE STREQUAL "packed")
  set(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE_VALUE 3)
else()
  message(FATAL_ERROR "Root verdict sender must be scalar, sendmmsg or packed")
endif()
if(NOT SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT AND
   NOT SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE STREQUAL "sendmmsg")
  message(FATAL_ERROR "Selecting a Root verdict sender requires its experiment window")
endif()
if(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT AND
   NOT SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  message(FATAL_ERROR "Root verdict batching requires the origin batch window")
endif()
option(SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS
  "Record policy completion coupled to successful Root verdicts" OFF)

include(GNUInstallDirs)

if(NOT CMAKE_LIBRARY_OUTPUT_DIRECTORY)
  set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/lib")
endif()

if(NOT DEFINED VPP_SOURCE_DIR)
  message(FATAL_ERROR "VPP_SOURCE_DIR must point at the pinned official VPP source")
endif()
get_filename_component(VPP_SOURCE_DIR "${VPP_SOURCE_DIR}" REALPATH)
if(NOT EXISTS "${VPP_SOURCE_DIR}/src/cmake/VPPConfig.cmake")
  message(FATAL_ERROR "VPP_SOURCE_DIR does not contain the official VPP CMake integration")
endif()

# VPPConfig exposes add_vpp_plugin and its generated API pipeline for an
# external plugin.  The runtime itself is never copied into this repository.
set(VPP_INCLUDE_DIR "${VPP_INCLUDE_DIR}" CACHE PATH "Pinned VPP generated/include root")
set(VPP_APIGEN "${VPP_APIGEN}" CACHE FILEPATH "Pinned VPP API generator")
set(VPP_VAPI_C_GEN "${VPP_VAPI_C_GEN}" CACHE FILEPATH "Pinned VPP VAPI C generator")
set(VPP_VAPI_CPP_GEN "${VPP_VAPI_CPP_GEN}" CACHE FILEPATH "Pinned VPP VAPI C++ generator")
if(NOT VPP_INCLUDE_DIR)
  message(FATAL_ERROR "VPP_INCLUDE_DIR must point at the built pinned VPP headers")
endif()
if(NOT EXISTS "${VPP_APIGEN}" OR NOT EXISTS "${VPP_VAPI_C_GEN}"
   OR NOT EXISTS "${VPP_VAPI_CPP_GEN}")
  message(FATAL_ERROR "VPP API generators are required; do not use a hand-written API header")
endif()

if(ANDROID)
  # Android's dynamic linker does not make the VPP runtime's TLS state
  # available to an unlisted plugin dependency. Require the exact staged
  # runtime library directory so the plugin records its VPP closure directly.
  set(VPP_LIBRARY_DIR "${VPP_LIBRARY_DIR}" CACHE PATH
    "Exact staged VPP shared-library directory")
  if(NOT VPP_LIBRARY_DIR OR NOT IS_ABSOLUTE "${VPP_LIBRARY_DIR}")
    message(FATAL_ERROR
      "Android product builds require an absolute VPP_LIBRARY_DIR")
  endif()
  if(NOT IS_DIRECTORY "${VPP_LIBRARY_DIR}")
    message(FATAL_ERROR
      "Android product VPP_LIBRARY_DIR does not exist: ${VPP_LIBRARY_DIR}")
  endif()
  set(SAKAMOTO_PRODUCT_VPP_LINK_LIBRARIES)
  foreach(vpp_library IN ITEMS
      libvlibapi.so
      libvlibmemory.so
      libvnet.so
      libvlib.so
      libvppinfra.so)
    set(vpp_library_path "${VPP_LIBRARY_DIR}/${vpp_library}")
    if(NOT EXISTS "${vpp_library_path}" OR
       IS_DIRECTORY "${vpp_library_path}")
      message(FATAL_ERROR
        "Android product VPP library is missing: ${vpp_library_path}")
    endif()
    list(APPEND SAKAMOTO_PRODUCT_VPP_LINK_LIBRARIES
      "${vpp_library_path}")
  endforeach()
endif()
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/pinned-vpp-revision.txt"
  SAKAMOTO_PRODUCT_VPP_REVISION LIMIT_COUNT 1)
string(STRIP "${SAKAMOTO_PRODUCT_VPP_REVISION}"
  SAKAMOTO_PRODUCT_VPP_REVISION)
string(LENGTH "${SAKAMOTO_PRODUCT_VPP_REVISION}" revision_length)
if(NOT revision_length EQUAL 40)
  message(FATAL_ERROR "pinned-vpp-revision.txt must contain one 40-character commit")
endif()
if(NOT SAKAMOTO_PRODUCT_VPP_REVISION MATCHES "^[0-9a-fA-F]+$")
  message(FATAL_ERROR "pinned-vpp-revision.txt must contain a hexadecimal commit")
endif()
if(NOT EXISTS "${VPP_SOURCE_DIR}/.git")
  message(FATAL_ERROR "VPP_SOURCE_DIR must be an auditable Git checkout")
endif()
execute_process(
  COMMAND git -C "${VPP_SOURCE_DIR}" rev-parse HEAD
  OUTPUT_VARIABLE VPP_SOURCE_HEAD
  OUTPUT_STRIP_TRAILING_WHITESPACE
  RESULT_VARIABLE VPP_SOURCE_HEAD_RESULT)
if(NOT VPP_SOURCE_HEAD_RESULT EQUAL 0
   OR NOT "${VPP_SOURCE_HEAD}" STREQUAL "${SAKAMOTO_PRODUCT_VPP_REVISION}")
  message(FATAL_ERROR "VPP_SOURCE_DIR is not at the pinned product revision")
endif()
execute_process(
  COMMAND git -C "${VPP_SOURCE_DIR}" status --porcelain
  OUTPUT_VARIABLE VPP_SOURCE_STATUS
  OUTPUT_STRIP_TRAILING_WHITESPACE
  RESULT_VARIABLE VPP_SOURCE_STATUS_RESULT)
if(NOT VPP_SOURCE_STATUS_RESULT EQUAL 0)
  message(FATAL_ERROR "VPP_SOURCE_DIR status cannot be inspected")
endif()
if(NOT "${VPP_SOURCE_STATUS}" STREQUAL "")
  set(SAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256
    "${SAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256}" CACHE STRING
    "Verified Product VPP patch-tree SHA-256")
  string(LENGTH "${SAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256}"
    source_tree_sha256_length)
  if(NOT source_tree_sha256_length EQUAL 64 OR
     NOT SAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256 MATCHES "^[0-9a-fA-F]+$")
    message(FATAL_ERROR
      "patched VPP_SOURCE_DIR requires its verified source-tree SHA-256")
  endif()
  set(VPP_SOURCE_DIFF_FILE
    "${CMAKE_CURRENT_BINARY_DIR}/product-vpp-source-tree.diff")
  execute_process(
    COMMAND git -C "${VPP_SOURCE_DIR}" diff --binary HEAD
    OUTPUT_FILE "${VPP_SOURCE_DIFF_FILE}"
    RESULT_VARIABLE VPP_SOURCE_DIFF_RESULT)
  if(NOT VPP_SOURCE_DIFF_RESULT EQUAL 0)
    message(FATAL_ERROR "patched VPP_SOURCE_DIR diff cannot be inspected")
  endif()
  file(SHA256 "${VPP_SOURCE_DIFF_FILE}" VPP_SOURCE_TREE_SHA256)
  file(REMOVE "${VPP_SOURCE_DIFF_FILE}")
  if(NOT "${VPP_SOURCE_TREE_SHA256}" STREQUAL
      "${SAKAMOTO_PRODUCT_VPP_SOURCE_TREE_SHA256}")
    message(FATAL_ERROR "patched VPP_SOURCE_DIR tree identity mismatch")
  endif()
endif()

set(SAKAMOTO_PRODUCT_MANIFEST
  "${CMAKE_CURRENT_SOURCE_DIR}/product-vpp-artifact.properties")
if(NOT EXISTS "${SAKAMOTO_PRODUCT_MANIFEST}")
  message(FATAL_ERROR "the product artifact source manifest is required")
endif()
file(STRINGS "${SAKAMOTO_PRODUCT_MANIFEST}" SAKAMOTO_PRODUCT_MANIFEST_LINES)
foreach(line IN LISTS SAKAMOTO_PRODUCT_MANIFEST_LINES)
  if(line MATCHES "^artifact\\.id=(.*)$")
    set(SAKAMOTO_PRODUCT_ARTIFACT_ID "${CMAKE_MATCH_1}")
  elseif(line MATCHES "^product\\.api\\.identity=(.*)$")
    set(SAKAMOTO_PRODUCT_API_IDENTITY "${CMAKE_MATCH_1}")
  elseif(line MATCHES "^vpp\\.revision=(.*)$")
    set(SAKAMOTO_PRODUCT_MANIFEST_VPP_REVISION "${CMAKE_MATCH_1}")
  elseif(line MATCHES "^product\\.abi\\.version=(.*)$")
    set(SAKAMOTO_PRODUCT_ABI_VERSION "${CMAKE_MATCH_1}")
  elseif(line MATCHES "^product\\.api\\.version=(.*)$")
    set(SAKAMOTO_PRODUCT_API_VERSION "${CMAKE_MATCH_1}")
  elseif(line MATCHES "^product\\.plugin=(.*)$")
    set(SAKAMOTO_PRODUCT_PLUGIN "${CMAKE_MATCH_1}")
endif()
endforeach()
foreach(required_value IN ITEMS
    SAKAMOTO_PRODUCT_ARTIFACT_ID
    SAKAMOTO_PRODUCT_API_IDENTITY
    SAKAMOTO_PRODUCT_MANIFEST_VPP_REVISION
    SAKAMOTO_PRODUCT_ABI_VERSION
    SAKAMOTO_PRODUCT_API_VERSION
    SAKAMOTO_PRODUCT_PLUGIN)
  if(NOT DEFINED ${required_value} OR "${${required_value}}" STREQUAL "")
    message(FATAL_ERROR "missing ${required_value} in product-vpp-artifact.properties")
  endif()
endforeach()
if(NOT "${SAKAMOTO_PRODUCT_MANIFEST_VPP_REVISION}"
   STREQUAL "${SAKAMOTO_PRODUCT_VPP_REVISION}")
  message(FATAL_ERROR
    "artifact manifest VPP revision does not match pinned-vpp-revision.txt")
endif()
if(NOT "${SAKAMOTO_PRODUCT_ABI_VERSION}" STREQUAL "8"
   OR NOT "${SAKAMOTO_PRODUCT_API_VERSION}" STREQUAL "1")
  message(FATAL_ERROR "the Host Product Core requires ABI 8 and API 1")
endif()
if(NOT "${SAKAMOTO_PRODUCT_PLUGIN}" STREQUAL "product_core_plugin.so")
  message(FATAL_ERROR "the product manifest must allow exactly product_core_plugin.so")
endif()
string(LENGTH "${SAKAMOTO_PRODUCT_ARTIFACT_ID}" artifact_id_length)
string(LENGTH "${SAKAMOTO_PRODUCT_API_IDENTITY}" api_identity_length)
if(artifact_id_length GREATER 95 OR api_identity_length GREATER 95)
  message(FATAL_ERROR "product identity text exceeds the fixed VAPI reply fields")
endif()

configure_file(
  "${CMAKE_CURRENT_SOURCE_DIR}/product_core_identity.h.in"
  "${CMAKE_CURRENT_BINARY_DIR}/product_core_identity.h"
  @ONLY)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/product-vpp-artifact.properties"
  "${CMAKE_CURRENT_SOURCE_DIR}/pinned-vpp-revision.txt")

find_package(Python3 REQUIRED COMPONENTS Interpreter)
# Run the pinned official generator unchanged. Normalize only its depfile so
# an API with no imports does not make Ninja rebuild the plugin forever.
set(VPP_APIGEN "${Python3_EXECUTABLE};${CMAKE_CURRENT_SOURCE_DIR}/../../../tools/product/vpp-apigen-cache.py;${VPP_APIGEN}")
# VPP 26.10's source VPPConfig.cmake contains @VPP_PLATFORM@/@VPP_RUNTIME_DIR@
# configure placeholders; pre-seed defaults so direct source inclusion works
# on both Linux Host and Android cross-builds.
if(NOT DEFINED VPP_PLATFORM OR VPP_PLATFORM STREQUAL "@VPP_PLATFORM@")
  set(VPP_PLATFORM "default" CACHE STRING "VPP target platform" FORCE)
endif()
if(NOT DEFINED VPP_RUNTIME_DIR OR VPP_RUNTIME_DIR STREQUAL "@VPP_RUNTIME_DIR@")
  set(VPP_RUNTIME_DIR "${CMAKE_INSTALL_BINDIR}" CACHE STRING "Relative runtime directory path" FORCE)
endif()
if(NOT DEFINED VPP_LIBRARY_DIR OR VPP_LIBRARY_DIR STREQUAL "@VPP_LIBRARY_DIR@")
  set(VPP_LIBRARY_DIR "${CMAKE_INSTALL_LIBDIR}" CACHE STRING "Relative library directory path" FORCE)
endif()
include("${VPP_SOURCE_DIR}/src/cmake/VPPConfig.cmake")
include_directories("${CMAKE_CURRENT_BINARY_DIR}")

option(SAKAMOTO_PRODUCT_ANDROID_THIN_LTO
  "Enable ThinLTO across product_core_plugin and HEV C objects on Android Release builds" ON)
set(SAKAMOTO_PRODUCT_ANDROID_PGO_MODE "OFF" CACHE STRING
  "Android Clang PGO mode for product_core_plugin and HEV C objects (OFF|GENERATE|USE)")
set(SAKAMOTO_PRODUCT_ANDROID_PGO_DIR
  "/data/user/0/com.sakamoto.snort.androidruntime/cache/pgo" CACHE STRING
  "On-device directory for Android PGO .profraw output when MODE=GENERATE")
set(SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA "" CACHE FILEPATH
  "Merged .profdata path for Android Clang PGO when MODE=USE")
if(NOT SAKAMOTO_PRODUCT_ANDROID_PGO_MODE MATCHES "^(OFF|GENERATE|USE)$")
  message(FATAL_ERROR
    "SAKAMOTO_PRODUCT_ANDROID_PGO_MODE must be OFF, GENERATE, or USE (got: ${SAKAMOTO_PRODUCT_ANDROID_PGO_MODE})")
endif()
if(ANDROID AND SAKAMOTO_PRODUCT_ANDROID_PGO_MODE STREQUAL "USE")
  if(NOT SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA OR
     NOT EXISTS "${SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA}")
    message(FATAL_ERROR
      "SAKAMOTO_PRODUCT_ANDROID_PGO_MODE=USE requires an existing SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA file")
  endif()
endif()

# Offline source-pinned HEV fork. Its public Product adapter exposes no
# dependency types, and no experiment artifact enters this link closure.
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/hev"
                 "${CMAKE_CURRENT_BINARY_DIR}/hev")

set(SAKAMOTO_SVI_FFI_LIB "${SAKAMOTO_SVI_FFI_LIB}" CACHE FILEPATH
  "Prebuilt #![no_std] SVI FFI static archive (libsvi_ffi.a)")
if(NOT SAKAMOTO_SVI_FFI_LIB OR NOT EXISTS "${SAKAMOTO_SVI_FFI_LIB}")
  message(FATAL_ERROR
    "SAKAMOTO_SVI_FFI_LIB must point to a built libsvi_ffi.a static archive")
endif()
add_library(sakamoto_svi_ffi STATIC IMPORTED)
set_target_properties(sakamoto_svi_ffi PROPERTIES
  IMPORTED_LOCATION "${SAKAMOTO_SVI_FFI_LIB}")

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/mbedtls"
                 "${CMAKE_CURRENT_BINARY_DIR}/mbedtls")
add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../../third_party/cares"
                 "${CMAKE_CURRENT_BINARY_DIR}/cares")

option(SAKAMOTO_PRODUCT_HOST_EVIDENCE
  "Build the Host-only installed Product graph evidence seam" OFF)
set(SAKAMOTO_PRODUCT_PACKET_GRAPH_SOURCE product_packet_graph.c)
if(SAKAMOTO_PRODUCT_HOST_EVIDENCE)
  if(ANDROID)
    message(FATAL_ERROR
      "SAKAMOTO_PRODUCT_HOST_EVIDENCE is forbidden for Android Product builds")
  endif()
  message(FATAL_ERROR
    "Legacy Host-only evidence is unavailable on the current VPP pin (removed reassembly interfaces). "
    "Use SAKAMOTO_PRODUCT_HOST_EVIDENCE=OFF for the Product mainline.")
else()
  file(READ "${CMAKE_CURRENT_SOURCE_DIR}/product_packet_graph.c"
    SAKAMOTO_PRODUCT_PACKET_GRAPH_TEXT)
  foreach(host_evidence_token IN ITEMS
      "s174-valid-dual-stack-v1"
      "product packet-graph run-fixture")
    string(FIND "${SAKAMOTO_PRODUCT_PACKET_GRAPH_TEXT}"
      "${host_evidence_token}" host_evidence_offset)
    if(NOT host_evidence_offset EQUAL -1)
      message(FATAL_ERROR
        "Android/default Product source closure contains Host evidence: ${host_evidence_token}")
    endif()
  endforeach()
endif()

set(SAKAMOTO_PRODUCT_LINUX_NETWORK_SOURCE)
if(NOT ANDROID)
  set(SAKAMOTO_PRODUCT_LINUX_NETWORK_SOURCE product_linux_network.c)
endif()

add_vpp_plugin(product_core
  SOURCES
    product_core_plugin.c
    product_platform_caps.c
    product_isa_crc32c.c
    product_packet.c
    product_fragment.c
    product_l4_policy.c
    product_dns.c
    product_dns_tcp.c
    product_dns_proxy.c
    product_dns_tls.c
    product_dns_bootstrap.c
    product_dns_http.c
    product_dns_assoc.c
    product_root_dns_io.c
    product_root_dns_tcp_io.c
    product_rule_config.c
    product_domains.c
    product_domains_memory.c
    product_domains_rax.c
    product_flow_entry.c
    product_flow_slab.c
    product_resource_scope.c
    product_skimg.c
    product_skimg2.c
    product_svi.c
    product_flow_lpi.c
    product_flow_sni.c
    product_flow_http.c
    product_http_target.c
    product_socks_target.c
    product_flow_quic.c
    product_flow_dtls.c
    product_flow_end.c
    product_runtime_topology.c
    product_flow_expiry.c
    product_flow_fast_aging_hook.c
    product_observation.c
    product_blocked_observation.c
    ../native/product_observation_transport.c
    product_flow_udp.c
    product_flow_icmp.c
    product_flow_tcp.c
    product_root_nfqueue_adapter.c
    product_vpn_tun_mode.c
    product_vpn_tun_adapter.c
    product_linux_tun_vnet.c
    product_vpn_uid_resolver.c
    product_vpn_flow_stack_hev.c
    product_vpn_flow_stack.c
    product_vpn_socket_broker.c
    product_network_snapshot.c
    ${SAKAMOTO_PRODUCT_LINUX_NETWORK_SOURCE}
    ${SAKAMOTO_PRODUCT_PACKET_GRAPH_SOURCE}
  API_FILES
    product_core.api
  VAT_AUTO_TEST
    OFF
  COMPONENT
    vpp-plugin-core
)
set_property(SOURCE
  "${SAKAMOTO_PRODUCT_PACKET_GRAPH_SOURCE}"
  product_flow_end.c
  product_flow_expiry.c
  product_flow_fast_aging_hook.c
  product_blocked_observation.c
  product_root_nfqueue_adapter.c
  product_vpn_tun_mode.c
  product_vpn_tun_adapter.c
  product_vpn_flow_stack.c
  product_vpn_socket_broker.c
  APPEND PROPERTY COMPILE_DEFINITIONS
    SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=$<BOOL:${SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS}>)
target_include_directories(product_core_plugin PRIVATE
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/../include")
# Keep VPP's baseline ISA. Only the runtime-selected SVI kernel targets AVX2.
target_compile_options(product_core_plugin PRIVATE "$<$<CONFIG:Release>:-O3>")
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  target_compile_options(product_core_plugin PRIVATE -march=x86-64)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$" OR
       ANDROID_ABI STREQUAL "arm64-v8a")
  # Enforce baseline ARMv8.0 across all TUs (matching x86-64 baseline), with
  # runtime-dispatched ARMv8.1 LSE atomics (-moutline-atomics) and isolated
  # target("+crc") kernels.
  target_compile_options(product_core_plugin PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:-march=armv8-a>"
    "$<$<COMPILE_LANGUAGE:C>:-moutline-atomics>")
endif()
if(ANDROID AND SAKAMOTO_PRODUCT_ANDROID_THIN_LTO AND
   CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_BUILD_TYPE STREQUAL "Release")
  target_compile_options(product_core_plugin PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:-flto=thin>")
  # Keep runtime-dispatched ISA-specific CRC32C kernel out of ThinLTO so
  # target("+crc") instructions can never be hoisted into baseline callers.
  set_source_files_properties(product_isa_crc32c.c PROPERTIES
    COMPILE_OPTIONS "-fno-lto")
  target_link_options(product_core_plugin PRIVATE -flto=thin)
endif()
if(ANDROID AND CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_BUILD_TYPE STREQUAL "Release")
  if(SAKAMOTO_PRODUCT_ANDROID_PGO_MODE STREQUAL "GENERATE")
    target_compile_definitions(product_core_plugin PRIVATE
      SAKAMOTO_PRODUCT_ANDROID_PGO_GENERATE=1)
    target_compile_options(product_core_plugin PRIVATE
      "$<$<COMPILE_LANGUAGE:C>:-fprofile-generate=${SAKAMOTO_PRODUCT_ANDROID_PGO_DIR}>")
    target_link_options(product_core_plugin PRIVATE
      "-fprofile-generate=${SAKAMOTO_PRODUCT_ANDROID_PGO_DIR}")
  elseif(SAKAMOTO_PRODUCT_ANDROID_PGO_MODE STREQUAL "USE")
    target_compile_options(product_core_plugin PRIVATE
      "$<$<COMPILE_LANGUAGE:C>:-fprofile-use=${SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA}>"
      "$<$<COMPILE_LANGUAGE:C>:-Wno-profile-instr-unprofiled>"
      "$<$<COMPILE_LANGUAGE:C>:-Wno-profile-instr-out-of-date>"
      "$<$<COMPILE_LANGUAGE:C>:-Wno-backend-plugin>")
    target_link_options(product_core_plugin PRIVATE
      "-fprofile-use=${SAKAMOTO_PRODUCT_ANDROID_PGO_PROFDATA}")
  endif()
endif()
target_compile_definitions(product_core_plugin PRIVATE
  SAKAMOTO_PRODUCT_VPP_REVISION="${SAKAMOTO_PRODUCT_VPP_REVISION}"
  PRODUCT_DOMAINS_VPP_HEAP=1
)
if(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(product_core_plugin PRIVATE
    SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
endif()
if(SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT)
  target_compile_definitions(product_core_plugin PRIVATE
    SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=1
    SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE=${SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE_VALUE})
endif()
if(SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS OR
   SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(product_core_plugin PRIVATE
    SAKAMOTO_PRODUCT_POLICY_QUALIFICATION_COUNTERS=1)
endif()
target_link_libraries(product_core_plugin sakamoto_hev_owner sakamoto_svi_ffi sakamoto_quic_crypto sakamoto_dns_wire m)
target_link_options(product_core_plugin PRIVATE -Wl,--exclude-libs,libsakamoto_dns_wire.a -Wl,--exclude-libs,libsvi_ffi.a)
if(ANDROID)
  # Inline native timer scheduling must use the same 1 ms tick as the
  # allowlisted Android VPP stage, not the upstream 10 us host default.
  target_compile_definitions(product_core_plugin PRIVATE
    SAKAMOTO_VPP_ANDROID_IDLE_PROFILE=1)
  # Keep these as direct NEEDED entries. bionic must load the VPP libraries
  # before resolving the plugin's vlibapi TLS symbol (my_api_main).
  target_link_libraries(product_core_plugin
    "-Wl,--no-as-needed"
    ${SAKAMOTO_PRODUCT_VPP_LINK_LIBRARIES})
  # VPP resolves plugin entry points from the host process at load time. The
  # Android NDK toolchain adds --no-undefined by default, which is correct for
  # app libraries but rejects this loadable VPP plugin's host-owned symbols.
  target_link_options(product_core_plugin PRIVATE
    "-Wl,--allow-shlib-undefined"
    "-Wl,--unresolved-symbols=ignore-all")
endif()

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/product_core.api"
  DESTINATION "${CMAKE_INSTALL_DATADIR}/vpp/api/plugins"
  COMPONENT vpp-plugin-core)
