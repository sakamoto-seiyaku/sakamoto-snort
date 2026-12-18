# SPDX-License-Identifier: AGPL-3.0-only
add_custom_target(sakamoto-host-fixtures)
add_custom_target(sakamoto-host-qualification-fixtures)
set(SAKAMOTO_HOST_FIXTURES_DIR "${CMAKE_BINARY_DIR}/fixtures")
set_property(GLOBAL PROPERTY SAKAMOTO_GATE_FIXTURE_TARGETS "")
set_property(GLOBAL PROPERTY SAKAMOTO_QUALIFICATION_FIXTURE_TARGETS "")

# One target per variant. Put generated translation units in SOURCES and
# generated headers / data in GENERATED_INPUTS (add_custom_command outputs).
# Keep flags local: instrumented variants must compile their own affected TUs.
function(product_add_host_fixture)
  cmake_parse_arguments(PARSE_ARGV 0 fixture "SHARED;EXCLUDE_FROM_ALL;QUALIFICATION" "NAME"
    "SOURCES;LIBRARIES;DEFINITIONS;COMPILE_OPTIONS;LINK_OPTIONS;GENERATED_INPUTS")
  if(NOT fixture_NAME OR NOT fixture_SOURCES OR fixture_UNPARSED_ARGUMENTS
      OR fixture_KEYWORDS_MISSING_VALUES)
    message(FATAL_ERROR "Invalid host fixture arguments: ${ARGV}")
  endif()

  set(target "${fixture_NAME}")
  if(fixture_SHARED)
    add_library(${target} SHARED ${fixture_SOURCES})
  else()
    add_executable(${target} ${fixture_SOURCES})
  endif()
  if(fixture_GENERATED_INPUTS)
    add_custom_target(${target}-inputs DEPENDS ${fixture_GENERATED_INPUTS})
    add_dependencies(${target} ${target}-inputs)
  endif()
  target_include_directories(${target} PRIVATE "${PRODUCT_PUBLIC_INCLUDE_DIR}" "${PRODUCT_VPP_DIR}")
  target_link_libraries(${target} PRIVATE ${fixture_LIBRARIES})
  target_compile_definitions(${target} PRIVATE ${fixture_DEFINITIONS})
  target_compile_options(${target} PRIVATE ${fixture_COMPILE_OPTIONS})
  target_link_options(${target} PRIVATE ${fixture_LINK_OPTIONS})
  # A generator expression keeps multi-config generators from appending a
  # configuration subdirectory to the paths consumed by standalone scripts.
  set_target_properties(${target} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "$<1:${SAKAMOTO_HOST_FIXTURES_DIR}>"
    LIBRARY_OUTPUT_DIRECTORY "$<1:${SAKAMOTO_HOST_FIXTURES_DIR}>")
  if(fixture_QUALIFICATION)
    set_property(TARGET ${target} PROPERTY EXCLUDE_FROM_ALL TRUE)
    add_dependencies(sakamoto-host-qualification-fixtures ${target})
    set_property(GLOBAL APPEND PROPERTY SAKAMOTO_QUALIFICATION_FIXTURE_TARGETS "${target}")
  elseif(fixture_EXCLUDE_FROM_ALL)
    set_property(TARGET ${target} PROPERTY EXCLUDE_FROM_ALL TRUE)
  else()
    add_dependencies(sakamoto-host-fixtures ${target})
    set_property(GLOBAL APPEND PROPERTY SAKAMOTO_GATE_FIXTURE_TARGETS "${target}")
  endif()
endfunction()
