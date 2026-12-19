/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_SKIMG_H
#define SAKAMOTO_PRODUCT_SKIMG_H

#include <stddef.h>
#include <stdint.h>

/* SKIMG001: little-endian scalars; network-order address octets. The
 * directory follows the header. Each section starts on an 8-byte boundary.
 * Flags are opaque; reserved bytes are zero. No pointers on disk. */
enum {
    SKIMG_DOMAIN_SUFFIX_TABLE = 1,
    SKIMG_IPV4_CIDR_TABLE,
    SKIMG_IPV6_CIDR_TABLE,
    SKIMG_PROTOCOL_SERVICE_TABLE,
    SKIMG_RESOURCE_SCOPE_TABLE,
    SKIMG_RULE_PLAN_TABLE /* opaque fixed-width records in v1 */
};

typedef struct {
    uint8_t magic[8];
    uint32_t format_version, flags;
    uint64_t generation, revision, total_bytes;
    uint32_t section_count, header_crc32c, payload_crc32c;
    uint8_t reserved[12];
} skimg_header_t;

typedef struct {
    uint32_t kind, flags;
    uint64_t offset, length;
    uint32_t entry_count, entry_stride;
} skimg_section_desc_t;

/* Offsets from section start into the string pool following the index.
 * Keys are unique lowercase reversed labels, e.g. "org.example". */
typedef struct {
    uint32_t offset;
    uint16_t len, flags;
    uint32_t rule_action, service_id;
} skimg_domain_entry_t;

/* Unique CIDRs sorted by (prefix_len, network octets), ascending. */
typedef struct {
    uint32_t net_be;
    uint8_t prefix_len, flags;
    uint16_t action;
    uint32_t scope_or_geo, tag;
} skimg_ipv4_entry_t;

/* All fields inline would require 28 bytes. The 24-byte rows are
 * immediately followed by entry_count little-endian u32 tags in row order. */
typedef struct {
    uint8_t net[16];
    uint8_t prefix_len, flags;
    uint16_t action;
    uint32_t scope_or_geo;
} skimg_ipv6_entry_t;

typedef struct {
    uint16_t protocol_id, service_id, flags;
    uint8_t default_tier, reserved;
} skimg_proto_entry_t;

typedef struct {
    uint32_t scope_id;
    uint8_t mode, reserved[3];
    uint64_t rate_bps, burst_bytes, quota_bytes;
    uint32_t max_conns, flags;
} skimg_scope_entry_t;

_Static_assert(sizeof(skimg_header_t) == 64, "skimg header");
_Static_assert(offsetof(skimg_header_t, header_crc32c) == 44, "skimg crc offset");
_Static_assert(sizeof(skimg_section_desc_t) == 32, "skimg directory");
_Static_assert(sizeof(skimg_domain_entry_t) == 16, "skimg domain");
_Static_assert(sizeof(skimg_ipv4_entry_t) == 16, "skimg ipv4");
_Static_assert(sizeof(skimg_ipv6_entry_t) == 24, "skimg ipv6");
_Static_assert(sizeof(skimg_proto_entry_t) == 8, "skimg protocol");
_Static_assert(sizeof(skimg_scope_entry_t) == 40, "skimg scope");

typedef enum {
    PRODUCT_SKIMG_OK = 0,
    PRODUCT_SKIMG_MAGIC,
    PRODUCT_SKIMG_VERSION,
    PRODUCT_SKIMG_HEADER_CRC,
    PRODUCT_SKIMG_PAYLOAD_CRC,
    PRODUCT_SKIMG_TRUNCATED,
    PRODUCT_SKIMG_OVERSIZED,
    PRODUCT_SKIMG_DIRECTORY,
    PRODUCT_SKIMG_BOUNDS,
    PRODUCT_SKIMG_ALIGNMENT,
    PRODUCT_SKIMG_OVERLAP,
    PRODUCT_SKIMG_KIND,
    PRODUCT_SKIMG_STRIDE,
    PRODUCT_SKIMG_RESERVED,
    PRODUCT_SKIMG_DOMAIN,
    PRODUCT_SKIMG_PREFIX,
    PRODUCT_SKIMG_ORDER,
    PRODUCT_SKIMG_ARGUMENT,
    PRODUCT_SKIMG_IO,
    PRODUCT_SKIMG_NOT_READ_ONLY,
    PRODUCT_SKIMG_MEMORY,
    PRODUCT_SKIMG_STALE
} product_skimg_error_t;

#endif
