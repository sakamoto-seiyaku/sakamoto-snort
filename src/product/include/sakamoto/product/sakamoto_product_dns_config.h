/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_DNS_CONFIG_H
#define SAKAMOTO_PRODUCT_DNS_CONFIG_H
#include <stdint.h>

#define SAKAMOTO_DNS_MAX_ENDPOINTS 8U
#define SAKAMOTO_DNS_MAX_ROUTES 8U
#define SAKAMOTO_DNS_MAX_EXCEPTIONS 32U

/* Runtime flags carried in sakamoto_product_dns_config_t.reserved2 (offset 44).
 * Unknown bits are rejected Fail-Closed; default is 0 (disabled). */
#define SAKAMOTO_DNS_CONFIG_FLAG_ASSOC_ENFORCEMENT UINT32_C(0x1)
#define SAKAMOTO_DNS_CONFIG_KNOWN_FLAGS_MASK UINT32_C(0x1)

typedef struct {
    uint32_t transport, family, port, reserved;
    uint8_t address[16], identity[256];
} sakamoto_product_dns_endpoint_t;

typedef struct {
    uint32_t count, reserved;
    uint32_t candidates[SAKAMOTO_DNS_MAX_ENDPOINTS];
} sakamoto_product_dns_route_t;

typedef struct {
    uint32_t match, target, route, length; /* target: 0 original, 1 route */
    uint8_t name[256];
} sakamoto_product_dns_exception_t;

/* Bounded ordinary DNS resolution program published to the VPP dns_route_slot.
 * The prefix remains the single-upstream representation and projects the default
 * route's first endpoint for simple readers. Endpoint identity and connection IP
 * are carried independently. */
typedef struct {
    uint32_t enabled, family, port, reserved;
    uint8_t address[16];
    uint32_t endpoint_count, route_count, exception_count, reserved2;
    sakamoto_product_dns_endpoint_t endpoints[SAKAMOTO_DNS_MAX_ENDPOINTS];
    sakamoto_product_dns_route_t routes[SAKAMOTO_DNS_MAX_ROUTES];
    sakamoto_product_dns_exception_t exceptions[SAKAMOTO_DNS_MAX_EXCEPTIONS];
} sakamoto_product_dns_config_t;

typedef enum {
    SAKAMOTO_DNS_CONFIG_OP_QUERY = 0,
    SAKAMOTO_DNS_CONFIG_OP_APPLY = 1
} sakamoto_product_dns_config_op_t;

typedef struct {
    uint64_t generation;
    uint64_t revision;
    uint32_t op;
    uint32_t reserved;
    sakamoto_product_dns_config_t dns;
} sakamoto_product_dns_config_request_t;

typedef struct {
    uint64_t generation;
    uint64_t active_revision;
    uint32_t error_code;
    uint32_t reserved;
    sakamoto_product_dns_config_t dns;
} sakamoto_product_dns_config_status_t;

#endif
