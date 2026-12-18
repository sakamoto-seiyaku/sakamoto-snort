# SPDX-License-Identifier: AGPL-3.0-only
# Apply after registration. Use names rather than ordinals: Linux and
# pinned-source tests are conditional, and several drivers have multiple cases.
get_property(host_tests DIRECTORY PROPERTY TESTS)
get_property(host_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)

set(sanitizer_tests
  sakamoto-vpp-virtual-buffer-test
  sakamoto-product-packet-batch-test
  sakamoto-product-nfqueue-verdict-batch-test
  sakamoto-product-root-pending-test
  product_root_io
  product_root_dns_admission
  product_root_dns_reassembly_admission
  product_root_dns_receiver
  product_root_capacity
  sakamoto-product-root-defaults-test
  sakamoto-product-l4-match-evidence-test
  sakamoto-product-vapi-callback-contract)

set(semantic_fixtures
  sakamoto-product-root-dns-adapter-test
  sakamoto-product-dns-cache-adapter-test
  sakamoto-product-root-dns-tcp-adapter-test
  sakamoto-product-root-dns-tcp-unknown-caller-test
  sakamoto-product-vpn-dns-authority-test
  sakamoto-product-vpn-dns-tcp-off-test
  sakamoto-product-vpn-dns-tcp-view-test
  sakamoto-product-dns-idle-readiness-test
  sakamoto-product-vpn-dns-return-test
  sakamoto-product-root-dns-generation-test
  sakamoto-product-root-dns-crossover-test
  sakamoto-product-root-dns-reverse-crossover-test
  sakamoto-product-dns-tcp-graph-test
  sakamoto-product-dns-graph-test
  sakamoto-product-vpn-uid-dns-test
  sakamoto-product-external-batch-test
  sakamoto-product-vpn-capture-batch-test
  sakamoto-product-vpn-return-batch-test
  sakamoto-product-policy-batch-test
  sakamoto-product-stop-before-start-test
  sakamoto-product-http-policy-integration-test
  sakamoto-product-flow-expiry-coalesce-test
  sakamoto-product-observation-frame-test
  sakamoto-product-consumer-terminal-test
  sakamoto-product-flow-pools-lifecycle-test
  sakamoto-product-flow-entry-contract
  sakamoto-s210-capacity-bypass-contract
  sakamoto-product-l4-policy-contract
  sakamoto-s174-product-packet-kernel-contract
  sakamoto-s175-product-packet-kernel-contract
  sakamoto-s242-packet-identity-contract
  sakamoto-product-plugin-init-contract)

set(android_tests
  sakamoto-vpn-packet-profile-test
  sakamoto-s175-android-vpp-core-profile-contract
  sakamoto-android-runtime-contract
  sakamoto-s187-worker-core-guardrails-contract
  sakamoto-android-runtime-teardown-contract)
set(rust_tests
  sakamoto-product-core-profile-contract
  sakamoto-control-ipc-protocol
  sakamoto-product-control-socket)
set(live_tests
  sakamoto-product-unified-rule-runtime-contract
  sakamoto-product-control-live)

foreach(test IN LISTS host_tests)
  set(labels contract)
  set(timeout 20)
  set(cost 2)
  set(processors 1)

  if(test STREQUAL "sakamoto-product-static-reference-test")
    set(labels semantic fixture slow)
    set(timeout 90)
    set(cost 100)
    set(processors 6)
  elseif(test IN_LIST live_tests)
    set(labels contract platform host-live slow)
    set(timeout 60)
    set(cost 25)
  elseif(test IN_LIST rust_tests)
    set(labels contract rust-delegated)
    set(timeout 35)
    set(cost 10)
  elseif(test STREQUAL "sakamoto-product-host-vapi-build-contract")
    set(labels contract cargo-exclusive slow)
    set(timeout 35)
    set(cost 30)
  elseif(test MATCHES "(^|[-_])s(359|360)[-_]")
    # Standalone gate checks today; do not register duplicate executions.
    set(labels contract slow)
    set(timeout 40)
    set(cost 20)
  elseif(test MATCHES "^sakamoto-product-dns-(dot|doh)-io-test$")
    set(labels native semantic platform kernel-required slow)
    set(timeout 25)
    set(cost 12)
  elseif(test MATCHES "^sakamoto-product-(flow-quic|quic-assembly)-test$")
    # Python supplies the vectors to the native QUIC driver.
    set(labels native semantic fixture)
  elseif(test STREQUAL "sakamoto-vpp-runtime-mode-test")
    set(labels contract platform semantic fixture)
    set(cost 4)
  elseif(test STREQUAL "product_root_dns_admission_legacy")
    set(labels legacy-comparison fixture sanitizer)
    set(timeout 35)
    set(cost 8)
  elseif(test IN_LIST sanitizer_tests)
    set(labels contract semantic fixture sanitizer)
    set(timeout 35)
    set(cost 8)
  elseif(test IN_LIST semantic_fixtures)
    set(labels contract semantic fixture)
    set(cost 4)
    if(test MATCHES "(flow-entry-contract|http-policy-integration-test)$")
      list(APPEND labels slow)
      set(timeout 35)
      set(cost 12)
    endif()
  elseif(test IN_LIST android_tests)
    set(labels contract platform android-static)
    if(test STREQUAL "sakamoto-vpn-packet-profile-test")
      list(APPEND labels slow)
      set(timeout 35)
      set(cost 15)
      set(processors 2)
    endif()
  elseif(test IN_LIST host_targets OR test MATCHES "^sakamoto-product-root-dns-tcp-"
      OR test MATCHES "^sakamoto-product-dns-(idle-)?authorization-test$")
    set(labels native semantic)
    set(timeout 10)
    set(cost 1)
    if(test MATCHES "^sakamoto-product-(root-dns-|dns-(coalescing-io|routing-io|(idle-)?authorization)-)")
      list(APPEND labels platform kernel-required)
    elseif(test STREQUAL "sakamoto-product-linux-network-test" OR
           test STREQUAL "sakamoto-product-runtime-topology-test")
      list(APPEND labels platform)
    elseif(test STREQUAL "sakamoto-product-host-fixture-abi-test")
      list(APPEND labels fixture)
    endif()
  elseif(test MATCHES "(platform-boundary|host-query-identity|host-residue|vpn-stopped-tcp)")
    list(APPEND labels platform)
  endif()

  if(test MATCHES "^sakamoto-(vpp-virtual-buffer|product-external-batch|s175-(android-|host-)?vpp-core-)")
    list(APPEND labels pinned-source)
  endif()
  if(test MATCHES "^sakamoto-product-(packet-batch|l4-match-evidence|dns-(tcp-)?graph|policy-batch|http-policy-integration)-test$")
    list(APPEND labels graph-kernel)
  endif()
  set_tests_properties("${test}" PROPERTIES
    LABELS "${labels}" TIMEOUT "${timeout}" COST "${cost}" PROCESSORS "${processors}")
endforeach()

# The gate must use the current build, never the standalone compiler fallback.
set_tests_properties(sakamoto-product-static-reference-test PROPERTIES
  REQUIRED_FILES "$<TARGET_FILE:sakamoto-policy-reference-base>;$<TARGET_FILE:sakamoto-policy-reference-prepared>"
  ENVIRONMENT "SAKAMOTO_POLICY_REF_BASE_SO=$<TARGET_FILE:sakamoto-policy-reference-base>;SAKAMOTO_POLICY_REF_PREPARED_SO=$<TARGET_FILE:sakamoto-policy-reference-prepared>")
set_tests_properties(${rust_tests} sakamoto-product-host-vapi-build-contract PROPERTIES
  RESOURCE_LOCK cargo-host)

# Append last so per-test environment settings (including the reference
# libraries above) cannot replace the standalone CTest defaults.
set_property(TEST ${host_tests} APPEND PROPERTY ENVIRONMENT
  "PYTHONDONTWRITEBYTECODE=1" "SAKAMOTO_HOST_FIXTURES_DIR=${SAKAMOTO_HOST_FIXTURES_DIR}")
