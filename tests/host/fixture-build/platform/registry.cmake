# SPDX-License-Identifier: AGPL-3.0-only
# Included by the host registry. All paths are private to the platform fixtures.
function(platform_generate name script source)
  cmake_parse_arguments(PARSE_ARGV 3 gen "" "" "ARGS;DEPENDS")
  set(generator "${platform_scripts}/${script}.py")
  set(output "${platform_gen}/${name}.c")
  add_custom_command(OUTPUT "${output}"
    COMMAND python3 -B "${generator}" "${output}" "${source}" ${gen_ARGS}
    DEPENDS "${generator}" "${platform_scripts}/output.py" "${platform_scripts}/../safe_io.py" "${source}" ${gen_DEPENDS}
    VERBATIM)
endfunction()

macro(platform_fixture name)
  product_add_host_fixture(NAME sakamoto-fixture-${name} ${ARGN})
  target_compile_options(sakamoto-fixture-${name} PRIVATE -UNDEBUG)
  list(APPEND SAKAMOTO_HOST_FIXTURE_TARGETS sakamoto-fixture-${name})
endmacro()

function(platform_path variable default description)
  if(DEFINED ${variable})
    set(default "${${variable}}")
  elseif(NOT "$ENV{${variable}}" STREQUAL "")
    set(default "$ENV{${variable}}")
  endif()
  set(${variable} "${default}" CACHE PATH "${description}" FORCE)
endfunction()

macro(platform_vapi name bridge)
  platform_fixture(vapi-${name}
    SOURCES "${bridge}" $<TARGET_OBJECTS:sakamoto_vapi_plain_harness>
    COMPILE_OPTIONS ${platform_c11} -pthread LINK_OPTIONS -pthread)
  target_include_directories(sakamoto-fixture-vapi-${name} PRIVATE
    "${PRODUCT_ROOT}/native" "${platform_static}")
  if(platform_launcher)
    set_target_properties(sakamoto-fixture-vapi-${name} PROPERTIES
      C_COMPILER_LAUNCHER "${platform_launcher}" C_LINKER_LAUNCHER "${platform_launcher}")
  endif()
endmacro()

function(product_register_platform_fixtures)
  set(platform_scripts "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  set(platform_host "${CMAKE_SOURCE_DIR}/tests/host")
  set(platform_static "${platform_host}/fixtures/platform")
  set(platform_gen "${CMAKE_CURRENT_BINARY_DIR}/generated/platform")
  set(platform_warnings -Wall -Wextra -Werror)
  set(platform_c11 -std=c11 ${platform_warnings})
  set(platform_gnu11 -std=gnu11 ${platform_warnings})

  platform_fixture(runtime-exec-audit SHARED SOURCES "${platform_static}/runtime_exec_audit.c"
    COMPILE_OPTIONS ${platform_c11} LIBRARIES ${CMAKE_DL_LIBS})
  set_target_properties(sakamoto-fixture-runtime-exec-audit PROPERTIES OUTPUT_NAME runtime_exec_audit)

  # Use the actual source groups, but only compile the leaf under test.
  set(platform_mode ${PRODUCT_VPN_FAULT_UNITS})
  list(FILTER platform_mode INCLUDE REGEX "/product_vpn_tun_mode[.]c$")
  set(platform_bridge ${PRODUCT_NATIVE_SOURCES})
  list(FILTER platform_bridge INCLUDE REGEX "/sakamoto_product_vapi[.]c$")

  platform_generate(stop-before-start product_stop_before_start "${PRODUCT_VPP_DIR}/graph/product_graph_lifecycle.c")
  platform_fixture(stop-before-start SOURCES "${platform_gen}/stop-before-start.c"
    COMPILE_OPTIONS ${platform_c11})
  platform_generate(s242-packet-identity s242_packet_identity "${PRODUCT_ROOT_NFQUEUE_SOURCE}")
  platform_fixture(s242-packet-identity SOURCES "${platform_gen}/s242-packet-identity.c"
    COMPILE_OPTIONS ${platform_c11})
  platform_generate(vpp-completion-hold vpp_completion_hold "${PRODUCT_PACKET_GRAPH_SOURCE}")
  platform_fixture(vpp-completion-hold SOURCES "${platform_gen}/vpp-completion-hold.c"
    COMPILE_OPTIONS ${platform_gnu11})
  platform_fixture(vpp-runtime-mode SOURCES "${platform_static}/runtime_mode_test.c" ${platform_mode}
    DEFINITIONS _POSIX_C_SOURCE=200809L SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1
    COMPILE_OPTIONS ${platform_c11} -O2 LINK_OPTIONS -Wl,--wrap=getenv)

  # VAPI: compile the real bridge and each single-site mutation independently.
  set(SAKAMOTO_VAPI_TEST_CC "$ENV{SAKAMOTO_VAPI_TEST_CC}" CACHE STRING
    "Optional compiler driver for VAPI callback fixtures only")
  if(SAKAMOTO_VAPI_TEST_CC)
    get_filename_component(platform_vapi_driver "${SAKAMOTO_VAPI_TEST_CC}" PROGRAM)
    if(NOT platform_vapi_driver)
      message(FATAL_ERROR "Cannot find SAKAMOTO_VAPI_TEST_CC=${SAKAMOTO_VAPI_TEST_CC}")
    endif()
    if(NOT "${platform_vapi_driver}" STREQUAL "${CMAKE_C_COMPILER}")
      if(CMAKE_VERSION VERSION_LESS 3.21)
        message(FATAL_ERROR "Use CMAKE_C_COMPILER=${SAKAMOTO_VAPI_TEST_CC} or CMake >= 3.21")
      endif()
      set(platform_launcher python3 -B "${platform_scripts}/vapi_driver.py" "${platform_vapi_driver}")
    endif()
  endif()

  # Plain VAPI fixtures share one compiled stub/harness object set; the ASAN/UBSAN
  # variant keeps its own instrumented compilation units.
  add_library(sakamoto_vapi_plain_harness OBJECT
    "${platform_static}/vapi_stub.c" "${platform_static}/harness.c")
  target_compile_options(sakamoto_vapi_plain_harness PRIVATE ${platform_c11} -pthread -UNDEBUG)
  target_include_directories(sakamoto_vapi_plain_harness PRIVATE
    "${PRODUCT_ROOT}/native" "${platform_static}" ${PRODUCT_INCLUDE_DIRS})
  if(platform_launcher)
    set_target_properties(sakamoto_vapi_plain_harness PROPERTIES
      C_COMPILER_LAUNCHER "${platform_launcher}")
  endif()

  platform_vapi(callback-plain "${platform_bridge}")
  platform_fixture(vapi-callback-as
    SOURCES "${platform_bridge}" "${platform_static}/vapi_stub.c" "${platform_static}/harness.c"
    COMPILE_OPTIONS ${platform_c11} -pthread -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie
    LINK_OPTIONS -pthread -fsanitize=address,undefined -no-pie)
  target_include_directories(sakamoto-fixture-vapi-callback-as PRIVATE
    "${PRODUCT_ROOT}/native" "${platform_static}")
  if(platform_launcher)
    set_target_properties(sakamoto-fixture-vapi-callback-as PROPERTIES
      C_COMPILER_LAUNCHER "${platform_launcher}" C_LINKER_LAUNCHER "${platform_launcher}")
  endif()
  foreach(operation IN ITEMS network root-stop status rule-configuration)
    foreach(mutation IN ITEMS fence unsent)
      set(variant "${operation}-${mutation}")
      platform_generate(vapi-${variant} vapi_mutation "${platform_bridge}" ARGS ${operation} ${mutation})
      platform_vapi(${variant} "${platform_gen}/vapi-${variant}.c")
    endforeach()
  endforeach()

  # Accept either a configured checkout or the standard local staging paths.
  set(platform_stage "${CMAKE_SOURCE_DIR}/build-output/v3-vpp2610-host-stage/source")
  if(NOT EXISTS "${platform_stage}/src/vlib/buffer.c")
    set(platform_stage "${CMAKE_SOURCE_DIR}/build-output/product-vpp-host-stage-s296/source")
  endif()
  set(platform_buffers "${CMAKE_SOURCE_DIR}/build-output/pinned-vpp-2610-clean")
  if(NOT EXISTS "${platform_buffers}/src/vlib/buffer.c"
      OR NOT EXISTS "${platform_buffers}/src/vlib/buffer.h"
      OR NOT EXISTS "${platform_buffers}/src/vlib/buffer_funcs.h")
    set(platform_buffers "${platform_stage}")
  endif()
  platform_path(SAKAMOTO_VPP_SOURCE_DIR "${platform_buffers}" "Pinned VPP source for buffer tests")
  option(SAKAMOTO_VPP_BUFFER_BASELINE "Build the unpatched buffer control instead of the patched fixture" OFF)
  set(platform_vlib "${SAKAMOTO_VPP_SOURCE_DIR}/src/vlib")
  if(EXISTS "${platform_vlib}/buffer.c" AND EXISTS "${platform_vlib}/buffer.h"
      AND EXISTS "${platform_vlib}/buffer_funcs.h")
    set(platform_patch "${PRODUCT_VPP_DIR}/patches/core/0007-vlib-virtual-buffer-pool.patch")
    set(buffer_mode patched)
    if(SAKAMOTO_VPP_BUFFER_BASELINE)
      set(buffer_mode baseline)
    endif()
    file(GENERATE OUTPUT "${platform_gen}/vpp-virtual-buffer.inputs" CONTENT "${SAKAMOTO_VPP_SOURCE_DIR}\n")
    file(GENERATE OUTPUT "${platform_gen}/vpp-virtual-buffer.mode" CONTENT "${buffer_mode}\n")
    foreach(align IN ITEMS 64 128)
      platform_generate(vpp-virtual-buffer-${align} vpp_virtual_buffer "${platform_vlib}/buffer.c"
        ARGS "${platform_patch}" "${buffer_mode}"
        DEPENDS "${platform_patch}" "${platform_vlib}/buffer.h" "${platform_vlib}/buffer_funcs.h"
          "${platform_gen}/vpp-virtual-buffer.mode" "${platform_gen}/vpp-virtual-buffer.inputs")
      platform_fixture(vpp-virtual-buffer-${align} SOURCES "${platform_gen}/vpp-virtual-buffer-${align}.c"
        DEFINITIONS TEST_BUFFER_ALIGN=${align}
        COMPILE_OPTIONS ${platform_gnu11} -O1 -g -Wno-unused-function -Wno-sign-compare -fsanitize=undefined
        LINK_OPTIONS -fsanitize=undefined)
    endforeach()
  endif()

  # Qualification: no OVS or Android checkout is needed to configure a Host build.
  platform_path(SAKAMOTO_OVS_SOURCE_DIR "$ENV{OVS_SOURCE_DIR}" "Pinned Open vSwitch source")
  set(platform_ovs "${SAKAMOTO_OVS_SOURCE_DIR}/lib/conntrack-tcp.c")
  if(SAKAMOTO_OVS_SOURCE_DIR AND EXISTS "${platform_ovs}")
    foreach(variant IN ITEMS oracle diff)
      platform_generate(flow-tcp-ovs-${variant} product_flow_tcp_ovs "${platform_ovs}"
        ARGS ${variant} DEPENDS "${platform_static}/prebuilt.py")
    endforeach()
    platform_fixture(flow-tcp-ovs-oracle SHARED QUALIFICATION SOURCES "${platform_gen}/flow-tcp-ovs-oracle.c"
      COMPILE_OPTIONS ${platform_c11} -O2 -fPIC)
    # The independent replay library has no Product headers or implementation.
    set_target_properties(sakamoto-fixture-flow-tcp-ovs-oracle PROPERTIES
      INCLUDE_DIRECTORIES "" PREFIX "" SUFFIX "")
    set(platform_tcp ${PRODUCT_CT_SOURCES})
    list(FILTER platform_tcp INCLUDE REGEX "/product_flow_tcp[.]c$")
    platform_fixture(flow-tcp-ovs-diff QUALIFICATION SOURCES "${platform_gen}/flow-tcp-ovs-diff.c" ${platform_tcp}
      COMPILE_OPTIONS ${platform_c11} -fsanitize=address,undefined
      LINK_OPTIONS -fsanitize=address,undefined -no-pie)
    target_include_directories(sakamoto-fixture-flow-tcp-ovs-diff PRIVATE "${PRODUCT_ROOT}")
  endif()

  set(platform_android "$ENV{ANDROID_VPP_SOURCE_DIR}")
  if(NOT platform_android)
    set(platform_android "${CMAKE_SOURCE_DIR}/build-output/v3-vpp2610-android-stage/source")
    if(NOT EXISTS "${platform_android}/src/vlib/file.c")
      set(platform_android "${CMAKE_SOURCE_DIR}/build-output/android-vpp-runtime/source-git/vpp")
    endif()
  endif()
  platform_path(SAKAMOTO_ANDROID_VPP_SOURCE_DIR "${platform_android}" "Android-patched VPP source")
  set(android_vlib "${SAKAMOTO_ANDROID_VPP_SOURCE_DIR}/src/vlib")
  if(EXISTS "${android_vlib}/file.c")
    file(STRINGS "${android_vlib}/file.c" android_notify REGEX "^vlib_worker_wake_ack " LIMIT_COUNT 1)
  endif()
  if(android_notify)
    platform_generate(vpp-worker-notify vpp_worker_notify "${android_vlib}/file.c")
    file(GENERATE OUTPUT "${platform_gen}/vpp-worker-notify.inputs" CONTENT "${android_vlib}/file.c\n")
    platform_fixture(vpp-worker-notify QUALIFICATION SOURCES "${platform_gen}/vpp-worker-notify.c"
      COMPILE_OPTIONS ${platform_gnu11} -pthread LINK_OPTIONS -pthread)
    if(EXISTS "${android_vlib}/handoff.c")
      platform_generate(vpp-worker-sleep-gate vpp_worker_sleep_gate "${android_vlib}/file.c"
        DEPENDS "${android_vlib}/handoff.c")
      file(GENERATE OUTPUT "${platform_gen}/vpp-worker-sleep-gate.inputs" CONTENT "${android_vlib}/file.c\n")
      platform_fixture(vpp-worker-sleep-gate QUALIFICATION SOURCES "${platform_gen}/vpp-worker-sleep-gate.c"
        COMPILE_OPTIONS ${platform_gnu11})
    endif()
    if(EXISTS "${android_vlib}/threads.c")
      platform_generate(vpp-initial-barrier vpp_initial_barrier "${android_vlib}/threads.c"
        DEPENDS "${android_vlib}/file.c")
      file(GENERATE OUTPUT "${platform_gen}/vpp-initial-barrier.inputs" CONTENT "${android_vlib}/threads.c\n")
      platform_fixture(vpp-initial-barrier QUALIFICATION SOURCES "${platform_gen}/vpp-initial-barrier.c"
        COMPILE_OPTIONS ${platform_gnu11} -pthread LINK_OPTIONS -pthread)
    endif()
  endif()

  set(platform_artifact "$ENV{PRODUCT_ARTIFACT_DIR}")
  if(NOT platform_artifact)
    set(platform_artifact "${CMAKE_SOURCE_DIR}/build-output/product-vpp-host")
  endif()
  platform_path(SAKAMOTO_CORE_HOST_ARTIFACT "${platform_artifact}" "Installed Host VPP artifact")
  platform_path(SAKAMOTO_VPP_PREFIX "${platform_stage}/build-root/install-vpp-native/vpp" "Host VPP install prefix")
  set(platform_lib "${SAKAMOTO_CORE_HOST_ARTIFACT}/lib")
  set(platform_include "${SAKAMOTO_VPP_PREFIX}/include")
  set(platform_client_heap_abi_ok FALSE)
  if(EXISTS "${SAKAMOTO_CORE_HOST_ARTIFACT}/include/vapi/product_core.api.vapi.h")
    file(STRINGS "${SAKAMOTO_CORE_HOST_ARTIFACT}/include/vapi/product_core.api.vapi.h"
      platform_vapi_diag REGEX "vapi_msg_id_product_core_diagnostics_reply")
    if(platform_vapi_diag)
      set(platform_client_heap_abi_ok TRUE)
    endif()
  endif()
  if(platform_client_heap_abi_ok AND EXISTS "${platform_include}/vapi/vapi.h"
      AND EXISTS "${platform_include}/svm/message_queue.h"
      AND EXISTS "${platform_include}/vppinfra/mem.h"
      AND EXISTS "${platform_include}/vapi/memclnt.api.vapi.h"
      AND EXISTS "${platform_include}/vapi/vlib.api.vapi.h"
      AND EXISTS "${SAKAMOTO_CORE_HOST_ARTIFACT}/include/vapi/product_core.api.vapi.h"
      AND EXISTS "${platform_lib}/libvapiclient.so" AND EXISTS "${platform_lib}/libvlibmemoryclient.so"
      AND EXISTS "${platform_lib}/libvlibapi.so" AND EXISTS "${platform_lib}/libsvm.so"
      AND EXISTS "${platform_lib}/libvppinfra.so")
    file(GENERATE OUTPUT "${platform_gen}/client-heap.inputs"
      CONTENT "${SAKAMOTO_CORE_HOST_ARTIFACT}\n${SAKAMOTO_VPP_PREFIX}\n")
    platform_fixture(client-heap-consumer SOURCES "${platform_host}/product_client_heap_test.c"
      ${PRODUCT_NATIVE_SOURCES}
      COMPILE_OPTIONS -std=gnu11 -O0 -g
      LINK_OPTIONS "-Wl,-rpath,${platform_lib}" "-Wl,-rpath-link,${platform_lib}"
      LIBRARIES vapiclient vlibmemoryclient vlibapi svm vppinfra pthread m rt)
    target_include_directories(sakamoto-fixture-client-heap-consumer PRIVATE
      "${platform_include}" "${SAKAMOTO_CORE_HOST_ARTIFACT}/include")
    platform_fixture(client-heap-producer SOURCES "${platform_host}/product_observation_producer.c"
      "${PRODUCT_TRANSPORT_SOURCE}" COMPILE_OPTIONS -std=gnu11 -O0 -g
      LIBRARIES svm vppinfra pthread dl m)
    target_include_directories(sakamoto-fixture-client-heap-producer PRIVATE "${platform_include}")
    foreach(variant IN ITEMS consumer producer)
      target_link_directories(sakamoto-fixture-client-heap-${variant} PRIVATE "${platform_lib}")
      set_property(TARGET sakamoto-fixture-client-heap-${variant} APPEND PROPERTY LINK_DEPENDS
        "${platform_gen}/client-heap.inputs" "${platform_lib}/libsvm.so" "${platform_lib}/libvppinfra.so")
    endforeach()
    set_property(TARGET sakamoto-fixture-client-heap-consumer APPEND PROPERTY LINK_DEPENDS
      "${platform_lib}/libvapiclient.so" "${platform_lib}/libvlibmemoryclient.so" "${platform_lib}/libvlibapi.so")
  endif()

  set(SAKAMOTO_HOST_FIXTURE_TARGETS "${SAKAMOTO_HOST_FIXTURE_TARGETS}" PARENT_SCOPE)
endfunction()

product_register_platform_fixtures()
