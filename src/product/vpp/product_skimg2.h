/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_SKIMG2_H
#define SAKAMOTO_PRODUCT_SKIMG2_H

#include <stddef.h>
#include <stdint.h>
#include "product_skimg.h"
#include "product_resource_scope.h"

/* SKIMG002: executable immutable policy image. Little-endian scalars;
 * IPv4/IPv6 network octets in network byte order. Parent-child tables are
 * packed in strict monotonic row order so VPP can verify every section via
 * at most two 256 KiB sequential pread windows (<= 1 MiB scratch) before mmap. */

#define SKIMG2_MAGIC "SKIMG002"
#define SKIMG2_VERSION 2U
#define SKIMG2_DEFAULT_MAX_BYTES (20ULL * 1024ULL * 1024ULL)
#define SKIMG2_MAX_PRED_DEPTH 8U
#define SKIMG2_MAX_PRED_BYTES 512U
#define SKIMG2_MAX_SUBJECTS 8U
#define SKIMG2_MAX_ACCUM_SETS 64U
#define SKIMG2_MAX_WORKERS 64U
#define SKIMG2_MAX_SCOPES 1024U
#define SKIMG2_NO_SET_VEC UINT32_MAX
#define SKIMG2_NO_DEFAULT_ACTION UINT32_MAX
#define SKIMG2_NO_SCOPE UINT32_MAX
#define SKIMG2_INVALID_SCOPE (UINT32_MAX - 1U)

enum {
    SKIMG2_SEC_BIND = 1,
    SKIMG2_SEC_RULE_REF = 2,
    SKIMG2_SEC_RULE = 3,
    SKIMG2_SEC_ACTION = 4,
    SKIMG2_SEC_PRED_BYTES = 5,
    SKIMG2_SEC_DOMAIN = 6,
    SKIMG2_SEC_STRINGS = 7,
    SKIMG2_SEC_IP4 = 8,
    SKIMG2_SEC_IP6 = 9,
    SKIMG2_SEC_SET_VEC = 10,
    SKIMG2_SEC_SET_IDS = 11,
    SKIMG2_SEC_SCOPE = 12,
    SKIMG2_SEC_RULE_NAMES = 13,
    SKIMG2_MAX_SEC = SKIMG2_SEC_RULE_NAMES
};

enum {
    SKIMG2_SUBJECT_ANY = 0,
    SKIMG2_SUBJECT_UID = 1,
    SKIMG2_SUBJECT_APP = 1,
    SKIMG2_SUBJECT_GROUP = 2,
    SKIMG2_SUBJECT_DEVICE = 3,
    SKIMG2_SUBJECT_SUBNET = 4
};

enum {
    SKIMG2_POS_ALL = 0,
    SKIMG2_POS_PRE = 1,
    SKIMG2_POS_POST = 2
};

enum {
    SKIMG2_MODE_ENFORCE = 0,
    SKIMG2_MODE_SHADOW = 1
};

enum {
    SKIMG2_ACCESS_NONE = 0,
    SKIMG2_ACCESS_ALLOW = 1,
    SKIMG2_ACCESS_DROP = 2,
    SKIMG2_ACCESS_REJECT = 3
};

#define SKIMG2_DOMAIN_FLAG_EXACT (1U << 0)

enum {
    SKIMG2_OP_TRUE = 0,
    SKIMG2_OP_AND = 1,
    SKIMG2_OP_OR = 2,
    SKIMG2_OP_NOT = 3,
    SKIMG2_OP_FAMILY = 4,
    SKIMG2_OP_PROTOCOL = 5,
    SKIMG2_OP_DIRECTION = 6,
    SKIMG2_OP_NETWORK_CTX = 7,
    SKIMG2_OP_IFINDEX = 8,
    SKIMG2_OP_SRC_CIDR4 = 9,
    SKIMG2_OP_DST_CIDR4 = 10,
    SKIMG2_OP_SRC_CIDR6 = 11,
    SKIMG2_OP_DST_CIDR6 = 12,
    SKIMG2_OP_SRC_PORT_RANGE = 13,
    SKIMG2_OP_DST_PORT_RANGE = 14,
    SKIMG2_OP_CT_STATE = 15,
    SKIMG2_OP_FLOW_DIRECTION = 16,
    SKIMG2_OP_APP_PROTOCOL = 17,
    SKIMG2_OP_SNI_ABSENT = 18,
    SKIMG2_OP_DOMAIN_SET = 19,
    SKIMG2_OP_SRC_IP_SET = 20,
    SKIMG2_OP_DST_IP_SET = 21
};

typedef struct {
    uint8_t magic[8];
    uint32_t format_version, flags;
    uint64_t generation, revision, total_bytes;
    uint32_t section_count, header_crc32c, payload_crc32c;
    uint32_t default_action_idx;
    uint32_t default_visibility_mask;
    uint32_t reserved;
} skimg2_header_t;

typedef struct {
    uint32_t subject_kind, flags;
    uint64_t subject_id;
    uint32_t first_ref, ref_count;
} skimg2_bind_t;

typedef struct {
    uint64_t rule_id;
    uint32_t winner_rank, action_idx;
    uint32_t pred_off;
    uint16_t pred_len;
    uint8_t position, mode;
    uint32_t reason_id;
    uint16_t flags, name_len;
    uint32_t name_off, reserved;
} skimg2_rule_t;

typedef struct {
    uint8_t access, inspect_tier;
    uint16_t flags;
    uint32_t observe_tags;
    uint32_t scope_id;
    uint32_t route_or_reject;
    uint32_t visibility_mask;
    uint32_t reserved;
} skimg2_action_t;

typedef struct {
    uint32_t name_off;
    uint16_t name_len, flags;
    uint32_t set_vec_idx, service_id;
} skimg2_domain_t;

typedef struct {
    uint8_t net[4];
    uint8_t prefix_len, flags;
    uint16_t geo_or_tag;
    uint32_t set_vec_idx;
} skimg2_ip4_t;

typedef struct {
    uint8_t net[16];
    uint8_t prefix_len, flags;
    uint16_t geo_or_tag;
    uint32_t set_vec_idx;
} skimg2_ip6_t;

typedef struct {
    uint32_t first_id, id_count;
} skimg2_set_vec_t;

_Static_assert(sizeof(skimg2_header_t) == 64, "skimg2 header");
_Static_assert(offsetof(skimg2_header_t, header_crc32c) == 44, "skimg2 crc offset");
_Static_assert(offsetof(skimg2_header_t, default_action_idx) == 52, "skimg2 default_action");
_Static_assert(sizeof(skimg2_bind_t) == 24, "skimg2 bind");
_Static_assert(sizeof(skimg2_rule_t) == 40, "skimg2 rule");
_Static_assert(sizeof(skimg2_action_t) == 24, "skimg2 action");
_Static_assert(sizeof(skimg2_domain_t) == 16, "skimg2 domain");
_Static_assert(sizeof(skimg2_ip4_t) == 12, "skimg2 ip4");
_Static_assert(sizeof(skimg2_ip6_t) == 24, "skimg2 ip6");
_Static_assert(sizeof(skimg2_set_vec_t) == 8, "skimg2 set_vec");

typedef enum {
    PRODUCT_SKIMG2_OK = 0,
    PRODUCT_SKIMG2_BUSY = 100
} product_skimg2_extra_error_t;

typedef struct product_skimg2_handle product_skimg2_handle_t;

/* Verification reads through at most two 256 KiB sequential pread windows
 * (<= 1 MiB scratch) and maps the backing fd only after 100% pass.
 * Accepted backing files:
 *  - an O_RDONLY full-sealed memfd (F_SEAL_SEAL|SHRINK|GROW|WRITE), which gives
 *    kernel-enforced immutability and anti-SIGBUS protection; or
 *  - an O_RDONLY single-link regular file with no write bits ((st_mode & 0222) == 0)
 *    owned by euid or root. */
int product_skimg2_map_fd(int fd, uint64_t max_bytes,
                          product_skimg2_handle_t **out,
                          product_skimg_error_t *err);
int product_skimg2_map_path(const char *path, uint64_t max_bytes,
                            product_skimg2_handle_t **out,
                            product_skimg_error_t *err);
/* Enforces a service-owned publish directory boundary: every ancestor
 * component of `trusted_dir` is traversed with O_DIRECTORY|O_NOFOLLOW
 * (without enforcing ancestor owner/mode), `trusted_dir` itself must be owned
 * by euid/root with no group/other write bits ((st_mode & 0022) == 0), and
 * `path` must be an immediate regular single-link child with no write bits
 * ((st_mode & 0222) == 0) owned by euid/root (no symlinks, no traversal).
 * Note: on ordinary filesystems (including read-only bind mounts writable
 * elsewhere), mode bits do not revoke a pre-existing write FD held by the same
 * UID; kernel-enforced anti-SIGBUS immutability requires product_skimg2_map_fd()
 * on an O_RDONLY full-sealed memfd (F_SEAL_WRITE|SHRINK|GROW|SEAL). */
int product_skimg2_map_trusted_path(const char *trusted_dir, const char *path,
                                    uint64_t max_bytes,
                                    product_skimg2_handle_t **out,
                                    product_skimg_error_t *err);
int product_skimg2_open_trusted_ro_file(const char *trusted_dir,
                                        const char *filename,
                                        uint64_t max_bytes,
                                        int *fd_out,
                                        uint64_t *size_out,
                                        product_skimg_error_t *err);
uint32_t product_skimg2_crc32c_bytes(const uint8_t *data, size_t len);
void product_skimg2_release(product_skimg2_handle_t *h);

#define PRODUCT_SKIMG2_DEFAULT_MAX_BYTES (20ULL * 1024ULL * 1024ULL)
#define PRODUCT_SKIMG2_SUPPORTED_SUBJECT_MASK \
    ((1U << SKIMG2_SUBJECT_ANY) | (1U << SKIMG2_SUBJECT_APP) | \
     (1U << SKIMG2_SUBJECT_DEVICE) | (1U << SKIMG2_SUBJECT_SUBNET))

uint64_t product_skimg2_generation(const product_skimg2_handle_t *h);
uint64_t product_skimg2_revision(const product_skimg2_handle_t *h);
uint64_t product_skimg2_epoch(const product_skimg2_handle_t *h);
uint32_t product_skimg2_file_crc32(const product_skimg2_handle_t *h);
uint64_t product_skimg2_snapshot_hash(const product_skimg2_handle_t *h);
uint32_t product_skimg2_subject_kind_mask(const product_skimg2_handle_t *h);
uint64_t product_skimg2_mapped_bytes(const product_skimg2_handle_t *h);
uint32_t product_skimg2_rule_count(const product_skimg2_handle_t *h);
int product_skimg2_has_forward_subjects(const product_skimg2_handle_t *h);
int product_skimg2_has_domain_or_sni_rules(const product_skimg2_handle_t *h);
int product_skimg2_has_l4_evasion_rules(const product_skimg2_handle_t *h);
uint32_t product_skimg2_bind_count(const product_skimg2_handle_t *h);
uint32_t product_skimg2_domain_count(const product_skimg2_handle_t *h);
uint32_t product_skimg2_ip4_count(const product_skimg2_handle_t *h);
uint32_t product_skimg2_ip6_count(const product_skimg2_handle_t *h);
uint32_t product_skimg2_default_visibility_mask(const product_skimg2_handle_t *h);
uint8_t product_skimg2_default_action(const product_skimg2_handle_t *h);
int product_skimg2_rule_name(const product_skimg2_handle_t *h, uint32_t rule_idx,
                             const char **name_out, uint16_t *len_out);
/* Returns 1 iff rule `rule_idx` references SKIMG2_OP_DOMAIN_SET in its predicate. */
int product_skimg2_rule_uses_domain(const product_skimg2_handle_t *h, uint32_t rule_idx);
/* Subject-scoped fastpath gate: returns 1 if a packet with the given identity
 * could match any scoped rule or scoped default action (Fail-Closed when a
 * relevant subject kind has scoped rules and the packet's identity is unknown). */
int product_skimg2_packet_may_touch_scope(const product_skimg2_handle_t *h,
                                          int uid_known, uint32_t uid,
                                          int net_ctx_known, uint32_t net_ctx,
                                          int ifindex_known, uint32_t ifindex);
/* Generalized 64-bit subject-list fastpath gate (APP / DEVICE / SUBNET). */
int product_skimg2_subjects_may_touch_scope(const product_skimg2_handle_t *h,
                                            const uint32_t *kinds,
                                            const uint64_t *ids,
                                            uint32_t count,
                                            int local_uid_unknown);

/* Window-pinned epoch reclamation slot: at most 2 resident images (active +
 * at most 1 retired).
 * Concurrency contract:
 * - Single control writer (serialized by caller/VPP main thread) calls
 *   init/can_publish/publish/clear/collect/destroy.
 * - Each worker in [0, worker_count) owns its exclusive cache-line pin slot
 *   and must not nest pin() calls.
 * - Caller must quiesce all workers (e.g. VPP worker barrier) before destroy().
 * Publish accepts strictly increasing (generation, revision) — including
 * same-generation higher revision. */
typedef struct __attribute__((aligned(64))) {
    uint64_t pinned_epoch; /* 0 = unpinned */
} product_skimg2_worker_pin_t;

typedef struct {
    product_skimg2_handle_t *current;
    product_skimg2_handle_t *retired;
    uint64_t slot_id; /* process-unique monotonic instance ID */
    uint64_t published_epoch;
    uint64_t retired_epoch;
    uint64_t high_generation;
    uint64_t high_revision;
    uint32_t worker_count;
    uint8_t has_published;
    /* 0 = force exact SK_SCOPE_MODE_CAS (Root NFQUEUE); 1 = allow LEASE scopes (VPN). */
    uint8_t allow_scope_lease;
    product_skimg2_worker_pin_t pins[SKIMG2_MAX_WORKERS];
} product_skimg2_slot_t;

/* One-shot flow-owned connection-limit binding token. Never stores raw
 * pointers into a handle; product_skimg2_scope_close() consumes `active`
 * exactly once so duplicate or stale closes can never decrement another flow. */
typedef struct {
    uint64_t slot_id;
    uint64_t epoch;
    uint32_t scope_idx;
    uint32_t active;
} product_skimg2_scope_binding_t;

void product_skimg2_slot_init(product_skimg2_slot_t *slot, uint32_t worker_count);
int product_skimg2_slot_sync_worker_count(product_skimg2_slot_t *slot,
                                          uint32_t worker_count);
/* Transactionally updates Root CAS (0) vs VPN LEASE (1) mode for future
 * publications AND reconfigures any surviving current handle when mode changes.
 * Requires exclusive writer ownership and full worker pin quiescence
 * (returns PRODUCT_SKIMG2_BUSY if any worker holds a pin, PRODUCT_SKIMG_MEMORY
 * on allocation failure, leaving previous mode & ledger completely unchanged).
 * Switching VPN LEASE (1) -> Root CAS (0) resets scopes in place with ZERO
 * fallible allocations. */
int product_skimg2_slot_set_allow_lease(product_skimg2_slot_t *slot, int allow_lease);
/* Resets runtime scope ledgers on any surviving current handle (clearing all
 * connection counters and worker leases under a fresh epoch) at adapter stop/restart.
 * Requires exclusive writer ownership and full worker pin quiescence. */
int product_skimg2_slot_reset_scopes(product_skimg2_slot_t *slot);
/* Monotonic nanoseconds matching the clock used by product_skimg2_slot_publish(). */
uint64_t product_skimg2_monotonic_ns(void);
/* Admission check before mmap: reclaims retired if safe and returns 1 iff
 * slot can accept a new image without exceeding 2 resident mappings. */
int product_skimg2_slot_can_publish(product_skimg2_slot_t *slot);
/* Reclaims retired if safe and returns 1 if an active or retired image exists. */
int product_skimg2_slot_is_active(product_skimg2_slot_t *slot);
/* Returns PRODUCT_SKIMG_OK, PRODUCT_SKIMG_STALE, PRODUCT_SKIMG_ARGUMENT,
 * PRODUCT_SKIMG_MEMORY, or (product_skimg_error_t)PRODUCT_SKIMG2_BUSY if a
 * retired image is still pinned. */
int product_skimg2_slot_publish(product_skimg2_slot_t *slot,
                                product_skimg2_handle_t *next);
int product_skimg2_slot_publish_at(product_skimg2_slot_t *slot,
                                   product_skimg2_handle_t *next,
                                   uint64_t now_ns);
int product_skimg2_slot_clear(product_skimg2_slot_t *slot);
void product_skimg2_slot_collect(product_skimg2_slot_t *slot);
void product_skimg2_slot_destroy(product_skimg2_slot_t *slot);

/* Hot-path per-window pin/unpin (called once per VPP frame/batch). */
const product_skimg2_handle_t *product_skimg2_window_pin(
    product_skimg2_slot_t *slot, uint32_t worker_index);
void product_skimg2_window_unpin(product_skimg2_slot_t *slot,
                                 uint32_t worker_index);

/* Runtime Resource Scope ledger bound to each published SKIMG002 handle epoch.
 * Caller contract:
 *  - `h` MUST remain pinned by `product_skimg2_window_pin()` for the full call;
 *  - `scope_idx` MUST come from `product_skimg2_scope_find(h, ...)` on that same `h`;
 *  - `SKIMG2_NO_SCOPE` (explicit scope_id == 0) is an intentional fast-path
 *    exemption returning SK_SCOPE_ALLOW before worker/retirement checks;
 *  - LEASE `admit()` accesses worker-private local state for `worker_index` and
 *    MUST only be invoked by that worker; `release_worker_leases()` MUST only
 *    be called by `worker_index` itself or by the control thread after workers
 *    are quiesced;
 *  - `product_skimg2_scope_binding_t` MUST be zero-initialized, never copied,
 *    and operated on serially by a single flow owner.
 * Publishing a replacement or clearing a slot retires the previous handle and
 * drains all in-flight scope authorizations before starting the next epoch's
 * clock, so two epochs can never simultaneously authorize traffic. */
uint64_t product_skimg2_slot_id(const product_skimg2_handle_t *h);
uint32_t product_skimg2_scope_count(const product_skimg2_handle_t *h);
/* Returns SKIMG2_NO_SCOPE for scope_id == 0, [0, scope_count) on match, or
 * SKIMG2_INVALID_SCOPE when a non-zero scope_id cannot be resolved (fail closed). */
uint32_t product_skimg2_scope_find(const product_skimg2_handle_t *h, uint32_t scope_id);
uint32_t product_skimg2_scope_id_at(const product_skimg2_handle_t *h, uint32_t scope_idx);
uint32_t product_skimg2_scope_max_conns(const product_skimg2_handle_t *h, uint32_t scope_idx);
uint64_t product_skimg2_scope_quota_bytes(const product_skimg2_handle_t *h, uint32_t scope_idx);
int product_skimg2_scope_handle_allow_lease(const product_skimg2_handle_t *h);
sk_scope_result_t product_skimg2_scope_admit(const product_skimg2_handle_t *h,
                                             uint32_t scope_idx,
                                             uint32_t worker_index,
                                             uint64_t now_ns,
                                             uint32_t bytes);
sk_scope_result_t product_skimg2_scope_open(const product_skimg2_handle_t *h,
                                            uint32_t scope_idx,
                                            product_skimg2_scope_binding_t *binding);
void product_skimg2_scope_close(const product_skimg2_handle_t *h,
                                product_skimg2_scope_binding_t *binding);
void product_skimg2_scope_release_worker_leases(const product_skimg2_handle_t *h,
                                                uint32_t worker_index,
                                                uint64_t now_ns);
#ifdef SAKAMOTO_PRODUCT_SKIMG2_TEST_HOOKS
typedef void (*product_skimg2_inflight_hook_t)(const product_skimg2_handle_t *h, void *ctx);
void product_skimg2_set_test_inflight_hook(product_skimg2_inflight_hook_t hook, void *ctx);
void product_skimg2_set_test_retire_hook(product_skimg2_inflight_hook_t hook, void *ctx);
void product_skimg2_set_test_fail_lease_alloc(int fail);
#endif

typedef struct {
    uint32_t kind;
    uint64_t id;
} product_skimg2_subject_t;

typedef struct {
    product_skimg2_subject_t subjects[SKIMG2_MAX_SUBJECTS];
    uint32_t subject_count;
    uint8_t family;
    uint8_t protocol;
    uint8_t direction;
    uint8_t position; /* SKIMG2_POS_ALL / PRE / POST */
    uint32_t network_ctx;
    uint8_t network_ctx_known;
    uint32_t ifindex;
    uint8_t ifindex_known;
    uint16_t src_port, dst_port;
    uint8_t ports_available;
    uint8_t src_addr[16];
    uint8_t dst_addr[16];
    uint8_t ct_state, ct_state_known;
    uint8_t flow_direction, flow_direction_known;
    uint64_t protocol_set;
    uint8_t protocol_set_known;
    uint8_t sni_result;
    const char *domain;
    size_t domain_len;
    uint8_t domain_available;
    /* When non-zero, omit optional service_id/geo_or_tag metadata unless an
     * evaluated rule predicate actually requires domain/IP set lookups. */
    uint8_t skip_metadata;
} product_skimg2_packet_t;

typedef struct {
    uint8_t matched;
    uint8_t deferred_to_post;
    uint8_t shadow_deferred;
    /* 1 iff at least one ENFORCE rule evaluated before the final winner
     * (or before default fallback) returned TRI_UNKNOWN due to unavailable
     * domain / SNI (SKIMG2_OP_DOMAIN_SET or SKIMG2_OP_SNI_ABSENT). */
    uint8_t domain_unknown_before_winner;
    uint64_t rule_id;
    uint32_t rule_idx;
    uint32_t winner_rank;
    uint32_t reason_id;
    skimg2_action_t action;
    uint32_t shadow_count;
    uint64_t shadow_rule_id;
    uint32_t shadow_rule_idx;
    uint32_t shadow_winner_rank;
    uint32_t shadow_reason_id;
    uint32_t shadow_observe_tags;
    uint8_t shadow_declared_action;
    uint32_t service_id;
    uint16_t src_geo_or_tag;
    uint16_t dst_geo_or_tag;
    uint32_t evaluated_rules;
} product_skimg2_eval_result_t;

void product_skimg2_eval(const product_skimg2_handle_t *h,
                         const product_skimg2_packet_t *pkt,
                         product_skimg2_eval_result_t *out);
/* Unindexed full-semantics scalar evaluator (for differential oracle testing). */
void product_skimg2_eval_scalar(const product_skimg2_handle_t *h,
                                const product_skimg2_packet_t *pkt,
                                product_skimg2_eval_result_t *out);

uint32_t product_skimg2_collect_domain_sets(const product_skimg2_handle_t *h,
                                            const char *domain, size_t len,
                                            uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                            uint32_t *service_id_out);
uint32_t product_skimg2_collect_ip4_sets(const product_skimg2_handle_t *h,
                                         const uint8_t addr[4],
                                         uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                         uint16_t *geo_out);
uint32_t product_skimg2_collect_ip6_sets(const product_skimg2_handle_t *h,
                                         const uint8_t addr[16],
                                         uint32_t sets[SKIMG2_MAX_ACCUM_SETS],
                                         uint16_t *geo_out);

#endif
