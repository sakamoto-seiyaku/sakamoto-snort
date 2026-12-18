# SPDX-License-Identifier: AGPL-3.0-only
# Aggregates the disjoint host fixture build registries after host libraries are defined.
set(SAKAMOTO_HOST_FIXTURE_TARGETS)
include(tests/host/fixture-build/graph/registry.cmake)
include(tests/host/fixture-build/batch/registry.cmake)
include(tests/host/fixture-build/platform/registry.cmake)

# Emit a generator-agnostic fixture manifest (works identically for Ninja and Makefiles).
function(_product_format_fixture_entries prop out_var)
  get_property(targets GLOBAL PROPERTY ${prop})
  set(entries "")
  foreach(target IN LISTS targets)
    get_target_property(ttype ${target} TYPE)
    if(ttype STREQUAL "SHARED_LIBRARY")
      set(kind "shared")
    else()
      set(kind "executable")
    endif()
    list(APPEND entries "    \"$<TARGET_FILE_NAME:${target}>\": \"${kind}\"")
  endforeach()
  string(JOIN ",\n" joined ${entries})
  set(${out_var} "${joined}" PARENT_SCOPE)
endfunction()

_product_format_fixture_entries(SAKAMOTO_GATE_FIXTURE_TARGETS _gate_entries)
_product_format_fixture_entries(SAKAMOTO_QUALIFICATION_FIXTURE_TARGETS _qual_entries)
file(GENERATE
  OUTPUT "${SAKAMOTO_HOST_FIXTURES_DIR}/manifest.json"
  CONTENT "{\n  \"audit\": \"$<TARGET_FILE_NAME:sakamoto-fixture-runtime-exec-audit>\",\n  \"gate\": {\n${_gate_entries}\n  },\n  \"qualification\": {\n${_qual_entries}\n  }\n}\n")
