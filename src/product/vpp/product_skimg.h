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
    uint64_t rate_bps, burst_bytes;
    uint32_t max_conns, flags;
} skimg_scope_entry_t;

_Static_assert(sizeof(skimg_header_t) == 64, "skimg header");
_Static_assert(offsetof(skimg_header_t, header_crc32c) == 44, "skimg crc offset");
_Static_assert(sizeof(skimg_section_desc_t) == 32, "skimg directory");
_Static_assert(sizeof(skimg_domain_entry_t) == 16, "skimg domain");
_Static_assert(sizeof(skimg_ipv4_entry_t) == 16, "skimg ipv4");
_Static_assert(sizeof(skimg_ipv6_entry_t) == 24, "skimg ipv6");
_Static_assert(sizeof(skimg_proto_entry_t) == 8, "skimg protocol");
_Static_assert(sizeof(skimg_scope_entry_t) == 32, "skimg scope");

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

typedef struct product_skimg_handle product_skimg_handle_t;
typedef struct {
    uint16_t len, flags;
    uint32_t rule_action, service_id;
} product_skimg_domain_match_t;
typedef struct {
    uint8_t prefix_len, flags;
    uint16_t action;
    uint32_t scope_or_geo, tag;
} product_skimg_ip_match_t;
typedef skimg_proto_entry_t product_skimg_proto_match_t;

/* Mapping returns 1 and one owned reference, or 0 and a NULL output.
 * fd is borrowed and must be O_RDONLY. The publisher must never modify or
 * truncate mapped inodes; use atomic replacement in a trusted directory. */
int product_skimg_map_fd(int fd, product_skimg_handle_t **out, product_skimg_error_t *err);
int product_skimg_map_path(const char *path, product_skimg_handle_t **out, product_skimg_error_t *err);
void product_skimg_release(product_skimg_handle_t *h);
uint64_t product_skimg_generation(const product_skimg_handle_t *h);
uint64_t product_skimg_revision(const product_skimg_handle_t *h);

/* Zero-initialize. One control writer, concurrent workers. publish consumes
 * the map reference only on success. Generation must strictly increase.
 * Each non-NULL acquire needs one release. collect on control ticks to drop
 * slot references deferred by a concurrent acquire; publish also collects.
 * Destroy after stopping new acquires and joining in-flight acquire calls.
 * Already acquired handles remain valid independently of slot lifetime. */
typedef struct {
    product_skimg_handle_t *current, *retired;
    uint64_t acquiring;
} product_skimg_slot_t;

product_skimg_error_t product_skimg_slot_publish(product_skimg_slot_t *slot,
                                                product_skimg_handle_t *next);
product_skimg_handle_t *product_skimg_slot_acquire(product_skimg_slot_t *slot);
void product_skimg_slot_collect(product_skimg_slot_t *slot);
void product_skimg_slot_destroy(product_skimg_slot_t *slot);

/* Return 1 on match, 0 on miss or invalid input. Results are copies.
 * Domain and CIDR lookups select the longest matching suffix/prefix. */
int product_skimg_lookup_domain(const product_skimg_handle_t *h, const char *domain,
                                size_t len, product_skimg_domain_match_t *out);
int product_skimg_lookup_ipv4(const product_skimg_handle_t *h, uint32_t ip_be,
                              product_skimg_ip_match_t *out);
int product_skimg_lookup_ipv6(const product_skimg_handle_t *h, const uint8_t ip[16],
                              product_skimg_ip_match_t *out);
int product_skimg_lookup_protocol(const product_skimg_handle_t *h, uint16_t protocol_id,
                                  product_skimg_proto_match_t *out);
int product_skimg_lookup_scope(const product_skimg_handle_t *h, uint32_t scope_id,
                               skimg_scope_entry_t *out);

#endif
