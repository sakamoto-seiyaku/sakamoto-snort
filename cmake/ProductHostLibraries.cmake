# SPDX-License-Identifier: AGPL-3.0-only
add_library(sakamoto_product_policy_types INTERFACE)
target_include_directories(sakamoto_product_policy_types INTERFACE
  ${PRODUCT_PUBLIC_INCLUDE_DIRS} "${PRODUCT_ROOT}/core/policy")
if(SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT)
  target_compile_definitions(sakamoto_product_policy_types INTERFACE
    SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=1)
endif()

add_library(sakamoto_product_dns STATIC
  ${PRODUCT_DNS_CORE_SOURCES} ${PRODUCT_DNS_RUNTIME_SOURCES} ${PRODUCT_RESOLVER_SOURCES}
  ${PRODUCT_DNS_RANDOM_SOURCE} ${PRODUCT_BRIDGE_SOURCES} ${PRODUCT_MEMORY_SOURCES})
target_include_directories(sakamoto_product_dns PUBLIC "${PRODUCT_ROOT}/core/dns")
target_link_libraries(sakamoto_product_dns PUBLIC
  sakamoto_product_policy_types PRIVATE sakamoto_dns_wire sakamoto_quic_crypto)
target_compile_features(sakamoto_product_dns PRIVATE c_std_11)
target_compile_options(sakamoto_product_dns PRIVATE -Wall -Wextra -Werror)

# Ordinary Host objects only. Root DNS I/O inherits the selected batch ABI
# from DNS -> policy types, just as when it was compiled in each executable.
add_library(sakamoto_product_root_dns_io OBJECT ${PRODUCT_ROOT_DNS_IO_SOURCE})
target_include_directories(sakamoto_product_root_dns_io PUBLIC "${PRODUCT_ROOT}/adapters/root")
target_link_libraries(sakamoto_product_root_dns_io PUBLIC sakamoto_product_dns)
target_compile_options(sakamoto_product_root_dns_io PRIVATE -Wall -Wextra -Werror)

add_library(sakamoto_product_packet OBJECT ${PRODUCT_PACKET_SOURCE})
target_include_directories(sakamoto_product_packet PUBLIC "${PRODUCT_ROOT}/core/packet")

add_library(sakamoto_product_reject OBJECT ${PRODUCT_REJECT_PACKET_SOURCE})
target_include_directories(sakamoto_product_reject PUBLIC "${PRODUCT_ROOT}/core/reject")
target_compile_features(sakamoto_product_reject PRIVATE c_std_11)
target_compile_options(sakamoto_product_reject PRIVATE -Wall -Wextra -Werror -pedantic)

# Compile every extracted kernel on the ordinary Host path, without VPP.
add_library(sakamoto_product_graph STATIC ${PRODUCT_GRAPH_SOURCES})
target_include_directories(sakamoto_product_graph PRIVATE "${PRODUCT_ROOT}/core/graph")
target_compile_features(sakamoto_product_graph PRIVATE c_std_11)
target_compile_options(sakamoto_product_graph PRIVATE -Wall -Wextra -Werror -pedantic)
target_link_libraries(sakamoto_product_graph PUBLIC sakamoto_product_policy_types)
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
