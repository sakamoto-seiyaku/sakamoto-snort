/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_LINUX_SOCK_DIAG_H
#define SAKAMOTO_PRODUCT_LINUX_SOCK_DIAG_H

/*
 * Linux zero-eBPF asynchronous socket-to-application attribution engine.
 *
 * Hot path (VPP FlowOwner workers):
 *   - Wait-free O(1) lookup against a fixed-size seqlock tuple cache using
 *     C11 same-width per-field atomic operations (zero blocking syscalls,
 *     zero /proc scans, zero memcpy data races).
 *   - Bounded lock-free MPSC request ring with per-tuple pending deduplication
 *     so SYN/UDP floods never stall workers or saturate the background thread.
 *
 * Background worker (Linux non-Android only):
 *   - Reusable AF_NETLINK (NETLINK_SOCK_DIAG) socket querying exact 5-tuples
 *     (plus local-bound / wildcard fallbacks for unconnected UDP sockets).
 *   - Tier-1 (socket cookie / inode -> pid, starttime, subject_id) and
 *     Tier-2 ((pid, starttime_ticks) -> subject_id) bounded caches.
 *   - /proc/<pid>/{fd,stat,cgroup,exe} resolver covering Flatpak, Snap,
 *     systemd XDG app scopes, catalog exe-path mappings, systemd system
 *     services (strictly excluding user@<uid>.service & session-*.scope),
 *     and executable-basename fallback (linux.app:<exe>), excluding self PID.
 *
 * On Android and non-Linux targets, compiles to zero-overhead inline/no-op stubs.
 */

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum
{
  PRODUCT_LINUX_SOCK_DIAG_MISS = 0,
  PRODUCT_LINUX_SOCK_DIAG_PENDING = 1,
  PRODUCT_LINUX_SOCK_DIAG_RESOLVED = 2,
  PRODUCT_LINUX_SOCK_DIAG_NEGATIVE = 3,
} product_linux_sock_diag_state_t;

/* Local/remote socket 5-tuple plus kernel UID hint.
 * For IPv4 (ip_family == 4), bytes [0..3] store the IPv4 address in network
 * byte order and [4..15] must be zero. For IPv6 (ip_family == 6), bytes
 * [0..15] store the IPv6 address in network byte order.
 * Ports are in host byte order. */
typedef struct
{
  uint8_t ip_family;
  uint8_t protocol;
  uint16_t local_port;
  uint16_t remote_port;
  uint16_t reserved;
  uint32_t uid;
  uint32_t pad;
  uint8_t local_ip[16];
  uint8_t remote_ip[16];
} product_linux_sock_diag_key_t;

#define PRODUCT_LINUX_EXE_PATH_MAX 256U
#define PRODUCT_LINUX_SUBJECT_STR_MAX 192U

typedef struct
{
  char exe_path[PRODUCT_LINUX_EXE_PATH_MAX];
  char canonical_subject[PRODUCT_LINUX_SUBJECT_STR_MAX];
  uint64_t subject_id;
} product_linux_exe_map_entry_t;

typedef struct
{
  uint64_t subject_id;
  char canonical_subject[PRODUCT_LINUX_SUBJECT_STR_MAX];
} product_linux_discovered_subject_t;

/* Optional test/hermetic backend hooks (Linux non-Android). */
typedef struct
{
  /* Return 0 on socket match (populating out_uid, out_cookie, out_inode),
   * negative errno (e.g. -ENOENT) on miss. */
  int (*query_socket) (void *ctx,
                       const product_linux_sock_diag_key_t *key,
                       uint32_t *out_uid,
                       uint64_t *out_cookie,
                       uint32_t *out_inode);
  void *ctx;
  const char *proc_root;       /* NULL -> "/proc" */
  pid_t self_pid;              /* <= 0 -> getpid() */
  const char *exe_map_path;    /* NULL -> env SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP */
  const char *discovered_path; /* NULL -> env SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED */
} product_linux_sock_diag_test_config_t;

/* Lifecycle: called on VPP graph start/stop (main thread). */
void product_linux_sock_diag_start (uint64_t generation);
void product_linux_sock_diag_stop (void);
int product_linux_sock_diag_active (void);

/* Wait-free hot-path lookup (FlowOwner workers). */
product_linux_sock_diag_state_t product_linux_sock_diag_lookup (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us,
  uint64_t *out_subject_id);

/* Non-blocking hot-path async resolve enqueue (FlowOwner workers). */
void product_linux_sock_diag_enqueue (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us);

/* Publish known catalog exe_path -> canonical subject mappings (replaces active set). */
int product_linux_sock_diag_set_exe_map (
  const product_linux_exe_map_entry_t *entries,
  uint32_t count);

/* Register an optional datapath invalidation callback invoked whenever exe_map
 * is updated (used by the packet graph to invalidate/swap Root ct-fastpath). */
typedef void (*product_linux_sock_diag_exe_map_hook_fn) (void *ctx);
void product_linux_sock_diag_set_exe_map_hook (
  product_linux_sock_diag_exe_map_hook_fn fn,
  void *ctx);

/* Reload exe_path -> canonical subject mappings from an atomic TSV file. */
int product_linux_sock_diag_load_exe_map_file (const char *path);

/* Drain dynamically discovered (subject_id, canonical_subject) entries since *io_cursor.
 * Returns number of entries copied into out[0..max_out). */
uint32_t product_linux_sock_diag_drain_discovered (
  product_linux_discovered_subject_t *out,
  uint32_t max_out,
  uint64_t *io_cursor);

/* Canonicalize an executable / desktop / unit identifier into `prefix:norm`
 * using the exact same rules as Rust `CanonicalSubject::parse`.
 * Returns 1 on success (writing NUL-terminated string + FNV-1a64 subject_id), 0 on invalid. */
int product_linux_sock_diag_format_subject (
  const char *prefix,
  const char *raw_id,
  char *out_canonical,
  size_t out_cap,
  uint64_t *out_subject_id);

/* Test helpers (compiled on Linux non-Android; no-op stubs elsewhere). */
void product_linux_sock_diag_configure_for_test (
  const product_linux_sock_diag_test_config_t *cfg);
void product_linux_sock_diag_reset_for_test (void);
int product_linux_sock_diag_parse_stat_starttime_for_test (
  const char *stat_line,
  uint64_t *out_starttime);
int product_linux_sock_diag_attribute_proc_for_test (
  const char *proc_root,
  pid_t pid,
  char *out_canonical,
  size_t out_cap,
  uint64_t *out_subject_id);
int product_linux_sock_diag_resolve_sync_for_test (
  const product_linux_sock_diag_key_t *key,
  uint64_t now_us,
  uint64_t *out_subject_id,
  char *out_canonical,
  size_t out_canonical_cap);
uint32_t product_linux_sock_diag_tcp_exact_states_mask_for_test (void);

#ifdef __cplusplus
}
#endif

#endif /* SAKAMOTO_PRODUCT_LINUX_SOCK_DIAG_H */
