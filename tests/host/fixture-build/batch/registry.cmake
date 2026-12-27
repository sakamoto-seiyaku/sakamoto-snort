# SPDX-License-Identifier: AGPL-3.0-only
# A projection is shared by the variants that differ only in compiler flags.
# Give it a single producer even under parallel Makefile builds.
function(product_batch_generate module)
  cmake_parse_arguments(PARSE_ARGV 1 gen "" "INPUT;VARIANT" "DEPENDS")
  set(script "${scripts}/${module}.py")
  set(variant_arg "")
  if(gen_VARIANT)
    set(module "${module}_${gen_VARIANT}")
    set(variant_arg "--${gen_VARIANT}")
  endif()
  set(output "${out}/${module}.c")
  add_custom_command(OUTPUT "${output}"
    COMMAND python3 -B "${script}" "${output}" ${variant_arg} ${gen_INPUT}
    DEPENDS "${script}" "${scripts}/batch_common.py" "${scripts}/../safe_io.py" "${scripts}/registry.cmake"
            ${gen_INPUT} ${gen_DEPENDS}
    VERBATIM)
  add_custom_target(sakamoto-batch-source-${module} DEPENDS "${output}")
endfunction()

function(product_batch_fixture name standard module)
  set(target "sakamoto-fixture-${name}")
  if(module)
    product_add_host_fixture(NAME ${target} SOURCES "${out}/${module}.c" ${ARGN})
    add_dependencies(${target} sakamoto-batch-source-${module})
    target_compile_definitions(${target} PRIVATE "SAKAMOTO_FIXTURE_NAME=\"${target}\"")
  else()
    product_add_host_fixture(NAME ${target} SOURCES ${ARGN})
  endif()
  target_include_directories(${target} PRIVATE "${PRODUCT_ROOT}" ${PRODUCT_INCLUDE_DIRS})
  target_compile_options(${target} PRIVATE -std=${standard} -Wall -Wextra -Werror -UNDEBUG)
  get_target_property(excluded ${target} EXCLUDE_FROM_ALL)
  if(excluded)
    return()
  endif()
  list(APPEND SAKAMOTO_HOST_FIXTURE_TARGETS ${target})
  set(SAKAMOTO_HOST_FIXTURE_TARGETS "${SAKAMOTO_HOST_FIXTURE_TARGETS}" PARENT_SCOPE)
endfunction()

function(product_register_batch_fixtures)
  set(scripts "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
  get_filename_component(host "${scripts}/../.." ABSOLUTE)
  set(out "${CMAKE_CURRENT_BINARY_DIR}/generated/batch")
  set(graph_header "${PRODUCT_VPP_DIR}/product_packet_graph.h")
  set(graph_all
    "${PRODUCT_VPP_DIR}/product_packet_graph_internal.h"
    ${PRODUCT_PACKET_GRAPH_SOURCE}
    "${PRODUCT_VPP_DIR}/graph/product_graph_lifecycle.c"
    "${PRODUCT_VPP_DIR}/flow/product_flow_evaluate.c"
    "${PRODUCT_VPP_DIR}/flow/product_flow_scope.c"
    "${PRODUCT_VPP_DIR}/dns/product_dns_datapath.c"
    "${PRODUCT_VPP_DIR}/diagnostics/product_graph_status.c")
  set(mark "${host}/product_root_dns_mark_fixture.py"
           "${PRODUCT_ROOT}/adapters/root/product_root_dns_tcp_mark.h")
  set(root ${PRODUCT_ROOT_NFQUEUE_SOURCE} ${mark})
  set(topology_env ${PRODUCT_TOPOLOGY_ENV_SOURCE})
  set(validate ${PRODUCT_GRAPH_SOURCES})
  list(FILTER validate INCLUDE REGEX "/product_batch_validate[.]c$")
  set(tun ${PRODUCT_VPN_FAULT_UNITS})
  list(FILTER tun INCLUDE REGEX "/product_vpn_tun_adapter[.]c$")

  set(asan -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie)
  set(asan_link -fsanitize=address,undefined -no-pie)
  set(ubsan -fsanitize=undefined -fno-sanitize-recover=all)
  set(faults SAKAMOTO_PRODUCT_ENABLE_TEST_FAULTS=1)
  set(verdict SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT=1)

  # P09: only the environment adapter may redirect getenv. The topology
  # parser and the harness itself use the ordinary libc definition.
  set(native "${SAKAMOTO_TEST_VPP_BUFFER_FUNCS}")
  if(NOT native)
    set(native "$ENV{SAKAMOTO_TEST_VPP_BUFFER_FUNCS}")
  endif()
  if(NOT native)
    set(native "${CMAKE_SOURCE_DIR}/build-output/v3-vpp2610-host-stage/source/src/vlib/buffer_funcs.c")
    if(NOT EXISTS "${native}")
      set(native "${CMAKE_SOURCE_DIR}/build-output/pinned-vpp-2610-clean/src/vlib/buffer_funcs.c")
    endif()
  endif()
  get_filename_component(native "${native}" ABSOLUTE BASE_DIR "${CMAKE_SOURCE_DIR}")
  product_batch_generate(external_batch INPUT "${native}"
    DEPENDS ${graph_all} "${graph_header}" "${PRODUCT_VPP_DIR}/pinned-vpp-revision.txt")
  add_library(sakamoto-external-batch-env OBJECT ${topology_env})
  target_compile_definitions(sakamoto-external-batch-env PRIVATE getenv=topology_getenv)
  target_compile_options(sakamoto-external-batch-env PRIVATE -std=gnu11 -Wall -Wextra -Werror -UNDEBUG)
  foreach(batch IN ITEMS 0 1)
    foreach(tcp IN ITEMS 0 1)
      product_batch_fixture(external-batch-${batch}${tcp} gnu11 external_batch
        ${PRODUCT_TOPOLOGY_SOURCES} $<TARGET_OBJECTS:sakamoto-external-batch-env>
        DEFINITIONS TEST_BATCH=${batch} TEST_TCP_BATCH=${tcp} TEST_NATIVE_ENQUEUE=1)
    endforeach()
  endforeach()

  # P10 off has neither verdict macro. P11 default enables verdict batching
  # but leaves the mode selection to the production preprocessor block.
  product_batch_generate(packet_batch DEPENDS ${graph_all}
    "${PRODUCT_VPP_DIR}/graph/product_packet_batch_admit.inc"
    "${PRODUCT_VPP_DIR}/graph/product_packet_batch_completion.inc" ${PRODUCT_PACKET_SOURCE}
    ${tun} "${PRODUCT_ROOT}/adapters/vpn/product_vpn_tun_adapter.h")
  product_batch_generate(nfqueue_verdict DEPENDS ${root})
  product_batch_fixture(packet-batch-off gnu11 packet_batch
    ${PRODUCT_PACKET_SOURCE} ${topology_env} ${PRODUCT_TOPOLOGY_SOURCES} ${PRODUCT_FRAGMENT_SOURCE} ${PRODUCT_FLOW_VMEM_SOURCE} ${validate}
    COMPILE_OPTIONS ${ubsan} LINK_OPTIONS ${ubsan})
  product_batch_fixture(nfqueue-verdict-default gnu11 nfqueue_verdict
    ${PRODUCT_REJECT_PACKET_SOURCE}
    DEFINITIONS ${verdict} ${faults} COMPILE_OPTIONS -O1 -g ${ubsan} LINK_OPTIONS ${ubsan})
  foreach(mode IN ITEMS 1 2 3)
    set(selection ${verdict} SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE=${mode})
    product_batch_fixture(packet-batch-${mode} gnu11 packet_batch
      ${PRODUCT_PACKET_SOURCE} ${topology_env} ${PRODUCT_TOPOLOGY_SOURCES} ${PRODUCT_FRAGMENT_SOURCE} ${PRODUCT_FLOW_VMEM_SOURCE} ${validate}
      DEFINITIONS ${selection} COMPILE_OPTIONS ${ubsan} LINK_OPTIONS ${ubsan})
    product_batch_fixture(nfqueue-verdict-${mode} gnu11 nfqueue_verdict
      ${PRODUCT_REJECT_PACKET_SOURCE}
      DEFINITIONS ${selection} ${faults} COMPILE_OPTIONS -O1 -g ${ubsan} LINK_OPTIONS ${ubsan})
  endforeach()

  # P12/P18 and P13/P17 share projection helpers, not executable tests.
  product_batch_generate(root_capacity DEPENDS ${root} "${scripts}/root_pending.py")
  product_batch_fixture(root-capacity-as gnu11 root_capacity
    ${PRODUCT_REJECT_PACKET_SOURCE}
    COMPILE_OPTIONS ${asan} -Wno-unused-function LINK_OPTIONS ${asan_link})
  product_batch_generate(root_defaults_startup DEPENDS ${root} "${scripts}/root_io.py")
  product_batch_fixture(root-defaults-startup-as gnu11 root_defaults_startup
    COMPILE_OPTIONS ${asan} -Wno-unused-parameter LINK_OPTIONS ${asan_link})
  product_batch_generate(root_defaults_graph DEPENDS ${graph_all}
    "${PRODUCT_ROOT}/adapters/root/product_root_defaults.h")
  product_batch_fixture(root-defaults-graph c11 root_defaults_graph ${topology_env} ${PRODUCT_TOPOLOGY_SOURCES})

  # P14: the gate always projects the production adapter with all assertions.
  product_batch_generate(root_dns_admission DEPENDS ${PRODUCT_ROOT_NFQUEUE_SOURCE})
  product_batch_fixture(root-dns-admission-as c11 root_dns_admission
    COMPILE_OPTIONS ${asan} LINK_OPTIONS ${asan_link})
  if(SAKAMOTO_ROOT_ADMISSION_LEGACY_SOURCE)
    product_batch_generate(root_dns_admission VARIANT legacy INPUT "${admission_legacy_source}")
    product_batch_fixture(root-dns-admission-legacy c11 root_dns_admission_legacy QUALIFICATION
      COMPILE_OPTIONS ${asan} LINK_OPTIONS ${asan_link})
  endif()
  product_batch_generate(root_dns_reassembly DEPENDS ${root}
    "${PRODUCT_VPP_DIR}/graph/product_packet_reassembly_graph.inc")
  product_batch_fixture(root-dns-reassembly-ub gnu11 root_dns_reassembly
    ${PRODUCT_REJECT_PACKET_SOURCE} ${PRODUCT_PACKET_SOURCE}
    ${PRODUCT_FRAGMENT_SOURCE} ${PRODUCT_FLOW_VMEM_SOURCE}
    COMPILE_OPTIONS -O1 -g ${ubsan} LINK_OPTIONS ${ubsan})
  product_batch_generate(root_dns_receiver DEPENDS ${root} "${host}/product_root_gso_test.inc")
  product_batch_fixture(root-dns-receiver-as gnu11 root_dns_receiver
    ${PRODUCT_PACKET_SOURCE} "${PRODUCT_ROOT}/core/ct/product_flow_tcp.c"
    COMPILE_OPTIONS ${asan} LINK_OPTIONS ${asan_link})
  target_include_directories(sakamoto-fixture-root-dns-receiver-as PRIVATE "${host}")
  product_batch_generate(root_io DEPENDS ${root})
  product_batch_fixture(root-io-as c11 root_io DEFINITIONS ${faults}
    COMPILE_OPTIONS ${asan} -Wno-unused-parameter LINK_OPTIONS ${asan_link})
  product_batch_generate(root_pending DEPENDS ${root})
  product_batch_fixture(root-pending-as gnu11 root_pending
    ${PRODUCT_REJECT_PACKET_SOURCE}
    COMPILE_OPTIONS ${asan} LINK_OPTIONS ${asan_link})

  product_batch_generate(vpn_capture DEPENDS ${tun}
    "${PRODUCT_ROOT}/adapters/vpn/product_vpn_tun_adapter.h"
    "${PRODUCT_ROOT}/adapters/vpn/product_vpn_flow_stack.c"
    "${graph_header}" ${graph_all})
  product_batch_generate(vpn_return DEPENDS ${tun}
    "${PRODUCT_ROOT}/adapters/vpn/product_vpn_tun_adapter.h"
    "${PRODUCT_ROOT}/bridge/product_dns_bridge.h"
    "${graph_header}" ${graph_all})
  foreach(tcp IN ITEMS 0 1)
    product_batch_fixture(vpn-capture-${tcp} gnu11 vpn_capture
      ${topology_env} ${PRODUCT_TOPOLOGY_SOURCES} "${PRODUCT_VPP_DIR}/product_linux_tun_vnet.c"
      DEFINITIONS ${faults} TEST_TCP_BATCH=${tcp} SAKAMOTO_PRODUCT_VPN_TUN_MTU=1500)
    product_batch_fixture(vpn-return-${tcp} gnu11 vpn_return
      "${PRODUCT_VPP_DIR}/product_linux_tun_vnet.c" ${PRODUCT_REJECT_PACKET_SOURCE}
      DEFINITIONS ${faults} TEST_TCP_BATCH=${tcp})
  endforeach()
  product_batch_generate(root_error_progress DEPENDS ${PRODUCT_ROOT_NFQUEUE_SOURCE})
  product_batch_fixture(root-error-progress c11 root_error_progress)

  # These C11 tests use neither the configured Host batch ABI nor sanitizers.
  # Propagate the evidence definition to both matching harnesses only.
  foreach(variant IN ITEMS plain evidence)
    set(packet sakamoto-fixture-packet-${variant})
    add_library(${packet} OBJECT ${PRODUCT_PACKET_SOURCE})
    target_compile_options(${packet} PRIVATE -pedantic -std=c11 -Wall -Wextra -Werror -UNDEBUG)
  endforeach()
  target_compile_definitions(sakamoto-fixture-packet-evidence PUBLIC SAKAMOTO_PRODUCT_HOST_EVIDENCE=1)
  foreach(id IN ITEMS s174 s175)
    product_batch_fixture(${id}-packet-kernel c11 "" "${host}/${id}_product_packet_kernel_test.c"
      LIBRARIES sakamoto-fixture-packet-evidence COMPILE_OPTIONS -pedantic)
  endforeach()
  product_batch_fixture(s210-capacity-bypass c11 "" "${host}/s210_capacity_bypass_test.c"
    LIBRARIES sakamoto-fixture-packet-plain COMPILE_OPTIONS -pedantic)
  product_batch_fixture(s207-owner-assignment c11 "" "${host}/s207_owner_assignment_test.c"
    LIBRARIES sakamoto-fixture-packet-plain COMPILE_OPTIONS -pedantic)
  product_batch_fixture(fragment c11 "" "${host}/product_fragment_contract.c"
    ${PRODUCT_FRAGMENT_SOURCE} ${PRODUCT_FLOW_VMEM_SOURCE} LIBRARIES sakamoto-fixture-packet-plain COMPILE_OPTIONS -pedantic)
  set(SAKAMOTO_HOST_FIXTURE_TARGETS "${SAKAMOTO_HOST_FIXTURE_TARGETS}" PARENT_SCOPE)
endfunction()

product_register_batch_fixtures()
