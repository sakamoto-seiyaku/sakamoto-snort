# SPDX-License-Identifier: AGPL-3.0-only
set(product_domain_units ${PRODUCT_DOMAIN_SOURCES} ${PRODUCT_MEMORY_SOURCES})
add_library(sakamoto_product_domains STATIC ${product_domain_units})
target_include_directories(sakamoto_product_domains PUBLIC
  ${PRODUCT_PUBLIC_INCLUDE_DIRS} "${PRODUCT_ROOT}/core/domain")
target_compile_features(sakamoto_product_domains PRIVATE c_std_11)
target_compile_options(sakamoto_product_domains PRIVATE -Wall -Wextra -Werror)
target_link_libraries(sakamoto_product_domains PUBLIC m)

add_library(sakamoto_product_l4_policy STATIC ${PRODUCT_POLICY_SOURCES})
target_include_directories(sakamoto_product_l4_policy PUBLIC
  ${PRODUCT_PUBLIC_INCLUDE_DIRS} "${PRODUCT_ROOT}/core/policy")
target_compile_features(sakamoto_product_l4_policy PRIVATE c_std_11)
target_compile_options(sakamoto_product_l4_policy PRIVATE -Wall -Wextra -Werror)
if(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(sakamoto_product_l4_policy PUBLIC
    SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
endif()

add_library(sakamoto_product_dns STATIC
  ${PRODUCT_DNS_CORE_SOURCES} ${PRODUCT_DNS_RUNTIME_SOURCES} ${PRODUCT_RESOLVER_SOURCES}
  ${PRODUCT_DNS_RANDOM_SOURCE} ${PRODUCT_BRIDGE_SOURCES})
target_include_directories(sakamoto_product_dns PUBLIC "${PRODUCT_ROOT}/core/dns")
target_link_libraries(sakamoto_product_dns PUBLIC
  sakamoto_product_l4_policy sakamoto_product_domains PRIVATE sakamoto_dns_wire sakamoto_quic_crypto)
target_compile_features(sakamoto_product_dns PRIVATE c_std_11)
target_compile_options(sakamoto_product_dns PRIVATE -Wall -Wextra -Werror)

# Ordinary Host objects only. Root DNS I/O inherits the selected batch ABI
# from DNS -> policy, just as when it was compiled in each executable.
add_library(sakamoto_product_root_dns_io OBJECT ${PRODUCT_ROOT_DNS_IO_SOURCE})
target_include_directories(sakamoto_product_root_dns_io PUBLIC "${PRODUCT_ROOT}/adapters/root")
target_link_libraries(sakamoto_product_root_dns_io PUBLIC sakamoto_product_dns)
target_compile_options(sakamoto_product_root_dns_io PRIVATE -Wall -Wextra -Werror)

add_library(sakamoto_product_packet OBJECT ${PRODUCT_PACKET_SOURCE})
target_include_directories(sakamoto_product_packet PUBLIC "${PRODUCT_ROOT}/core/packet")

# Compile every extracted kernel on the ordinary Host path, without VPP.
add_library(sakamoto_product_graph STATIC ${PRODUCT_GRAPH_SOURCES})
target_include_directories(sakamoto_product_graph PRIVATE "${PRODUCT_ROOT}/core/graph")
target_compile_features(sakamoto_product_graph PRIVATE c_std_11)
target_compile_options(sakamoto_product_graph PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto_product_graph PUBLIC sakamoto_product_l4_policy)
target_compile_features(sakamoto_product_packet PRIVATE c_std_11)
target_compile_options(sakamoto_product_packet PRIVATE -Wall -Wextra -Werror -pedantic)
if(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(sakamoto_product_packet PRIVATE SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
endif()

# The parsers use only target value types, not Flow's batch or crypto ABI.
# Link the objects directly into both the parser tests and the Flow archive:
# the Python integration driver consumes that archive by filename.
add_library(sakamoto_product_http_target OBJECT ${PRODUCT_HTTP_TARGET_SOURCE})
add_library(sakamoto_product_socks_target OBJECT ${PRODUCT_SOCKS_TARGET_SOURCE})
foreach(parser IN ITEMS sakamoto_product_http_target sakamoto_product_socks_target)
  target_include_directories(${parser} PUBLIC "${PRODUCT_ROOT}/core/recognition")
  target_compile_options(${parser} PRIVATE -Wall -Wextra -Werror)
endforeach()

# The reference matrix always exercises both variants, independently of
# the Host batch option. Neither may inherit flags from the ordinary archives.
foreach(variant IN ITEMS base prepared)
  set(reference sakamoto-policy-reference-${variant})
  product_add_host_fixture(
    NAME ${reference} SHARED
    SOURCES ${PRODUCT_POLICY_SOURCES} ${product_domain_units}
    COMPILE_OPTIONS -Wall -Wextra -Werror
    LIBRARIES m)
  target_include_directories(${reference} PRIVATE "${PRODUCT_ROOT}/core/domain")
  set_target_properties(${reference} PROPERTIES
    OUTPUT_NAME "policy_reference_${variant}"
    POSITION_INDEPENDENT_CODE ON
    C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
endforeach()
target_compile_definitions(sakamoto-policy-reference-prepared PRIVATE
  SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
