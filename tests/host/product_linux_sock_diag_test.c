/* SPDX-License-Identifier: AGPL-3.0-only */
/* Phase C C unit & datapath integration test:
 * 1. product_linux_sock_diag mock /proc tree attribution:
 *    - Flatpak cgroup (app-flatpak-org.mozilla.firefox-*.scope)
 *    - Snap cgroup (snap.chromium.chromium-*.scope)
 *    - Systemd XDG app scope with \x2d escape
 *    - Systemd system daemon (/system.slice/systemd-resolved.service)
 *    - Desktop session container (user@1000.service / session-2.scope) anti-misclassification
 *      + /proc/<pid>/exe " (deleted)" suffix stripping -> linux.app:curl
 *    - /proc/<pid>/stat with process name containing ") " -> exact field 22 starttime_ticks
 *    - Catalog exe_path mapping override (/opt/vendor/bin/launcher -> linux.app:vendor.suite)
 *    - Self-PID exclusion (getpid() socket ignored)
 *    - Tier-1 cookie/inode & Tier-2 (pid, starttime_ticks) caches + PID reuse invalidation
 *    - Concurrent reader/writer stress test (zero tearing on C11 seqlock)
 *    - Dynamic discovered subject drain + TSV flush
 *    - Background worker thread start / async enqueue / clean stop join
 * 2. Flow one-way upgrade (linux.uid:1000 -> linux.app:firefox), locked immutability,
 *    dual-subject policy matching (linux.app + linux.uid), and ct-fastpath first-packet
 *    escape suppression while sock_diag is PENDING.
 * 3. FORWARD hotspot/gateway end-to-end datapath test for device.ip & subnet covering:
 *    - Domain List block
 *    - 46-bit SVI L7 protocol block (BitTorrent, MQTT, ECH_SEEN)
 *    - Resource Scope enforcement (max_conns, quota_bytes, rate_bps) + scope_drop_reason. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "product_flow_entry.h"
#include "product_linux_sock_diag.h"
#include "product_lpi.h"
#include "product_packet.h"
#include "product_policy_types.h"
#include "product_protocol_catalog.h"
#include "product_resource_scope.h"
#include "product_skimg2.h"
#include "product_subject_map.h"
#include "sakamoto/product/sakamoto_product_observation.h"
#include "sakamoto/product/sakamoto_product_subject.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* ---- Minimal VPP-compat scaffolding for real extracted scope drop function ---- */
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#define clib_atomic_fetch_add_relax(p, v) __atomic_fetch_add((p), (v), __ATOMIC_RELAXED)

typedef enum {
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_PASS_NEXT = 0,
  PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP = 1,
} product_packet_graph_policy_verdict_t;

typedef struct {
  u64 skimg2_scope_errors;
  u64 skimg2_scope_conn_limited;
  u64 skimg2_scope_quota_exceeded;
  u64 skimg2_scope_rate_limited;
  u64 policy_stage_drops;
} product_packet_graph_main_t;

typedef struct {
  u8 matched;
  u8 terminal_preserved;
  u8 scope_drop_reason;
  product_packet_graph_policy_verdict_t verdict;
  u8 declared_action;
  u8 actual_action;
  u32 scope_id;
} product_packet_graph_policy_evaluation_t;

#include "phase_a_scope_vpp.inc"

/* ---- Filesystem helpers for mock /proc ---- */
static void write_text_file(const char *path, const char *content) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  assert(fd >= 0);
  size_t len = strlen(content);
  ssize_t n = write(fd, content, len);
  assert(n == (ssize_t)len);
  close(fd);
}

static void make_mock_proc_entry(const char *proc_root, uint32_t pid,
                                 const char *comm, uint64_t starttime,
                                 const char *cgroup_text, const char *exe_target,
                                 uint64_t socket_inode) {
  char dir[512];
  char fd_dir[544];
  char path[576];
  char stat_buf[512];
  snprintf(dir, sizeof(dir), "%s/%u", proc_root, pid);
  assert(mkdir(dir, 0755) == 0 || errno == EEXIST);
  snprintf(fd_dir, sizeof(fd_dir), "%s/fd", dir);
  assert(mkdir(fd_dir, 0755) == 0 || errno == EEXIST);

  /* /proc/<pid>/stat: pid (comm) S ppid pgrp session tty tpgid flags minflt cminflt
   * majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime */
  snprintf(stat_buf, sizeof(stat_buf),
           "%u (%s) S 1 1 1 0 -1 4194304 10 0 0 0 5 2 0 0 20 0 1 0 %llu 12345 100\n",
           pid, comm, (unsigned long long)starttime);
  snprintf(path, sizeof(path), "%s/stat", dir);
  write_text_file(path, stat_buf);

  snprintf(path, sizeof(path), "%s/cgroup", dir);
  write_text_file(path, cgroup_text ? cgroup_text : "0::/\n");

  snprintf(path, sizeof(path), "%s/exe", dir);
  unlink(path);
  if (exe_target != NULL) {
    assert(symlink(exe_target, path) == 0);
  }

  snprintf(path, sizeof(path), "%s/3", fd_dir);
  unlink(path);
  if (socket_inode != 0ULL) {
    char sock_target[64];
    snprintf(sock_target, sizeof(sock_target), "socket:[%llu]",
             (unsigned long long)socket_inode);
    assert(symlink(sock_target, path) == 0);
  }
}

/* ---- Mock sock_diag netlink query hook ---- */
typedef struct {
  int should_hit;
  uint64_t cookie;
  uint64_t inode;
  uint32_t uid;
  int calls;
} mock_diag_state_t;

static mock_diag_state_t g_mock_diag;

static int mock_netlink_query(void *ctx,
                              const product_linux_sock_diag_key_t *key,
                              uint32_t *out_uid, uint64_t *out_cookie,
                              uint32_t *out_inode) {
  (void)ctx;
  (void)key;
  g_mock_diag.calls++;
  if (!g_mock_diag.should_hit) {
    return -ENOENT;
  }
  *out_uid = g_mock_diag.uid;
  *out_cookie = g_mock_diag.cookie;
  *out_inode = (uint32_t)g_mock_diag.inode;
  return 0;
}

static void test_mock_proc_and_sock_diag_engine(void) {
  char tmp_dir[] = "/tmp/sakamoto-sock-diag-XXXXXX";
  assert(mkdtemp(tmp_dir) != NULL);
  char proc_dir[512];
  char disc_path[512];
  snprintf(proc_dir, sizeof(proc_dir), "%s/proc", tmp_dir);
  snprintf(disc_path, sizeof(disc_path), "%s/discovered.tsv", tmp_dir);
  assert(mkdir(proc_dir, 0755) == 0);

  uint32_t my_uid = (uint32_t)getuid();
  uint32_t self_pid = (uint32_t)getpid();

  product_linux_sock_diag_reset_for_test();
  product_linux_sock_diag_test_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.query_socket = mock_netlink_query;
  cfg.proc_root = proc_dir;
  cfg.discovered_path = disc_path;
  product_linux_sock_diag_configure_for_test(&cfg);

  /* 1. /proc/<pid>/stat with spaces and ") " inside process name */
  {
    uint64_t st = 0;
    const char *tricky =
        "4242 (Web Content) ) S 1 1 1 0 -1 4194304 0 0 0 0 1 1 0 0 20 0 1 0 987654321 0 0\n";
    assert(product_linux_sock_diag_parse_stat_starttime_for_test(tricky, &st) == 1);
    assert(st == 987654321ULL);
  }

  /* 2. Flatpak cgroup -> linux.app:org.mozilla.firefox (with genuine mountinfo + root/.flatpak-info) */
  make_mock_proc_entry(proc_dir, 2001U, "firefox", 11111ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-12345.scope\n",
                       "/app/lib/firefox/firefox", 50001ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/2001/mountinfo", proc_dir);
    write_text_file(p,
                    "25 1 0:25 / / ro,nosuid,nodev - tmpfs tmpfs rw\n"
                    "42 25 0:55 / /.flatpak-info ro,nosuid,nodev - tmpfs tmpfs rw\n");
    snprintf(p, sizeof(p), "%s/2001/root", proc_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/2001/root/.flatpak-info", proc_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\nruntime=org.freedesktop.Platform/x86_64/23.08\n");
  }

  /* 3. Snap cgroup -> linux.app:chromium */
  make_mock_proc_entry(proc_dir, 2002U, "chrome", 22222ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "snap.chromium.chromium-abcdef.scope\n",
                       "/snap/chromium/current/usr/lib/chromium-browser/chrome", 50002ULL);

  /* 4. Systemd XDG app scope with \x2d escape -> linux.app:org.gnome.text-editor */
  make_mock_proc_entry(proc_dir, 2003U, "gnome-text-editor", 33333ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-gnome-org.gnome.Text\\x2dEditor-9999.scope\n",
                       "/usr/bin/gnome-text-editor", 50003ULL);

  /* 5. Systemd system daemon -> linux.svc:systemd-resolved.service */
  make_mock_proc_entry(proc_dir, 2004U, "systemd-resolve", 44444ULL,
                       "0::/system.slice/systemd-resolved.service\n",
                       "/usr/lib/systemd/systemd-resolved", 50004ULL);

  /* 6. Desktop session container user@1000.service + deleted exe -> MUST NOT be linux.svc:user@1000.service! */
  make_mock_proc_entry(proc_dir, 2005U, "curl", 55555ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/session-2.scope\n",
                       "/usr/bin/curl (deleted)", 50005ULL);

  /* 7. Catalog exe_path mapping override */
  make_mock_proc_entry(proc_dir, 2006U, "launcher", 66666ULL,
                       "0::/user.slice/user-1000.slice/session-2.scope\n",
                       "/opt/vendor/bin/launcher", 50006ULL);

  /* 8. Self-PID socket (daemon's own upstream socket) -> MUST be excluded! */
  make_mock_proc_entry(proc_dir, self_pid, "sakamoto-test", 77777ULL,
                       "0::/system.slice/sakamoto-control.service\n",
                       "/usr/bin/sakamoto-control", 50099ULL);

  product_linux_exe_map_entry_t exe_map[2];
  memset(exe_map, 0, sizeof(exe_map));
  snprintf(exe_map[0].exe_path, sizeof(exe_map[0].exe_path), "/opt/vendor/bin/launcher");
  snprintf(exe_map[0].canonical_subject, sizeof(exe_map[0].canonical_subject), "linux.app:vendor.suite");
  exe_map[0].subject_id = sakamoto_subject_id_str("linux.app:vendor.suite");
  snprintf(exe_map[1].exe_path, sizeof(exe_map[1].exe_path), "/usr/bin/gnome-text-editor");
  snprintf(exe_map[1].canonical_subject, sizeof(exe_map[1].canonical_subject), "linux.app:org.gnome.text-editor");
  exe_map[1].subject_id = sakamoto_subject_id_str("linux.app:org.gnome.text-editor");
  assert(product_linux_sock_diag_set_exe_map(exe_map, 2U) == 0);

  char sub[192];
  uint64_t sid = 0;

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2001, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:org.mozilla.firefox") == 0);
  assert(sid == sakamoto_subject_id_str("linux.app:org.mozilla.firefox"));

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2002, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:chromium") == 0);
  assert(sid == sakamoto_subject_id_str("linux.app:chromium"));

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2003, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:org.gnome.text-editor") == 0);
  assert(sid == sakamoto_subject_id_str("linux.app:org.gnome.text-editor"));

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2004, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.svc:systemd-resolved.service") == 0);
  assert(sid == sakamoto_subject_id_str("linux.svc:systemd-resolved.service"));

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2005, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:curl") == 0);
  assert(sid == sakamoto_subject_id_str("linux.app:curl"));

  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 2006, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:vendor.suite") == 0);
  assert(sid == sakamoto_subject_id_str("linux.app:vendor.suite"));

  /* End-to-end synchronous resolution via mock netlink + mock /proc:
   * Check Tier-1/Tier-2 cache hits, PID reuse invalidation, self-PID exclusion, and discovered drain. */
  product_linux_sock_diag_key_t key;
  memset(&key, 0, sizeof(key));
  key.ip_family = 4U;
  key.protocol = IPPROTO_TCP;
  key.local_ip[0] = 10; key.local_ip[3] = 2;
  key.remote_ip[0] = 1; key.remote_ip[3] = 1;
  key.local_port = 45001U;
  key.remote_port = 443U;
  key.uid = my_uid;

  /* Lookup before resolve -> MISS */
  uint64_t out_sid = 0;
  assert(product_linux_sock_diag_lookup(&key, 1000000ULL, &out_sid) ==
         PRODUCT_LINUX_SOCK_DIAG_MISS);

  /* Resolve curl socket (inode 50005 -> pid 2005 -> linux.app:curl) */
  memset(&g_mock_diag, 0, sizeof(g_mock_diag));
  g_mock_diag.should_hit = 1;
  g_mock_diag.cookie = 0x1122334455667788ULL;
  g_mock_diag.inode = 50005ULL;
  g_mock_diag.uid = my_uid;
  assert(product_linux_sock_diag_resolve_sync_for_test(&key, 1000000ULL, &out_sid, sub, sizeof(sub)) == 1);
  assert(out_sid == sakamoto_subject_id_str("linux.app:curl"));
  assert(strcmp(sub, "linux.app:curl") == 0);

  /* Hot-path wait-free cache lookup now hits immediately */
  uint64_t cached_sid = 0;
  assert(product_linux_sock_diag_lookup(&key, 1005000ULL, &cached_sid) ==
         PRODUCT_LINUX_SOCK_DIAG_RESOLVED);
  assert(cached_sid == sakamoto_subject_id_str("linux.app:curl"));

  /* Dynamic discovered table captured linux.app:curl and flushed TSV file */
  product_linux_discovered_subject_t disc[16];
  uint64_t cursor = 0;
  uint32_t n_disc = product_linux_sock_diag_drain_discovered(disc, 16U, &cursor);
  int saw_curl = 0;
  for (uint32_t i = 0; i < n_disc; ++i) {
    if (strcmp(disc[i].canonical_subject, "linux.app:curl") == 0 &&
        disc[i].subject_id == sakamoto_subject_id_str("linux.app:curl")) {
      saw_curl = 1;
    }
  }
  assert(saw_curl == 1);
  {
    FILE *fp = fopen(disc_path, "r");
    assert(fp != NULL);
    char line[256];
    int saw_file = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
      if (strstr(line, "linux.app:curl") != NULL) saw_file = 1;
    }
    fclose(fp);
    assert(saw_file == 1);
  }

  /* PID reuse test: same pid 2005 now has NEW starttime_ticks=88888 & new exe /usr/bin/wget
   * with a new socket inode 50088 -> Tier-2 cache MUST invalidate and resolve linux.app:wget! */
  make_mock_proc_entry(proc_dir, 2005U, "wget", 88888ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/session-2.scope\n",
                       "/usr/bin/wget", 50088ULL);
  product_linux_sock_diag_key_t key2 = key;
  key2.local_port = 45002U;
  g_mock_diag.cookie = 0x2233445566778899ULL;
  g_mock_diag.inode = 50088ULL;
  assert(product_linux_sock_diag_resolve_sync_for_test(&key2, 2000000ULL, &out_sid, sub, sizeof(sub)) == 1);
  assert(out_sid == sakamoto_subject_id_str("linux.app:wget"));

  /* Self-PID exclusion: socket owned by getpid() (inode 50099) MUST resolve NEGATIVE (0) */
  product_linux_sock_diag_key_t key_self = key;
  key_self.local_port = 45099U;
  g_mock_diag.cookie = 0x9999999999999999ULL;
  g_mock_diag.inode = 50099ULL;
  assert(product_linux_sock_diag_resolve_sync_for_test(&key_self, 3000000ULL, &out_sid, sub, sizeof(sub)) == 0);
  assert(out_sid == SAKAMOTO_SUBJECT_ID_UNRESOLVED);

  /* Background worker lifecycle: start -> async enqueue -> wait -> clean stop join */
  product_linux_sock_diag_key_t key_async = key;
  key_async.local_port = 45123U;
  g_mock_diag.cookie = 0x5566778899aabbccULL;
  g_mock_diag.inode = 50001ULL; /* firefox */
  product_linux_sock_diag_start(1ULL);
  assert(product_linux_sock_diag_active() == 1);
  product_linux_sock_diag_enqueue(&key_async, 4000000ULL);
  int resolved_async = 0;
  for (int i = 0; i < 200; ++i) {
    uint64_t got = 0;
    if (product_linux_sock_diag_lookup(&key_async, 4000000ULL + (uint64_t)i * 1000ULL, &got) ==
        PRODUCT_LINUX_SOCK_DIAG_RESOLVED) {
      assert(got == sakamoto_subject_id_str("linux.app:org.mozilla.firefox"));
      resolved_async = 1;
      break;
    }
    struct timespec ts = { 0, 5000000L };
    nanosleep(&ts, NULL);
  }
  assert(resolved_async == 1);
  product_linux_sock_diag_stop();
  assert(product_linux_sock_diag_active() == 0);

  /* Cleanup temp dir */
  char rm_cmd[600];
  snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", tmp_dir);
  assert(system(rm_cmd) == 0);
}

/* ---- Concurrent seqlock reader/writer zero-tearing stress test ---- */
static _Atomic int g_stress_stop = 0;
static uint64_t g_stress_sid_a;
static uint64_t g_stress_sid_b;

static void *stress_reader(void *arg) {
  (void)arg;
  product_linux_sock_diag_key_t k;
  memset(&k, 0, sizeof(k));
  k.ip_family = 4U;
  k.protocol = IPPROTO_TCP;
  k.local_ip[0] = 10; k.local_ip[3] = 7;
  k.remote_ip[0] = 8; k.remote_ip[3] = 8;
  k.remote_port = 443U;
  while (!__atomic_load_n(&g_stress_stop, __ATOMIC_ACQUIRE)) {
    for (uint16_t p = 10000U; p < 10032U; ++p) {
      k.local_port = p;
      uint64_t sid = 0;
      product_linux_sock_diag_state_t st =
          product_linux_sock_diag_lookup(&k, 5000000ULL, &sid);
      if (st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED) {
        assert(sid == g_stress_sid_a || sid == g_stress_sid_b);
      }
    }
  }
  return NULL;
}

static void test_concurrent_seqlock_zero_tearing(void) {
  char tmp_dir[] = "/tmp/sakamoto-sock-stress-XXXXXX";
  assert(mkdtemp(tmp_dir) != NULL);
  uint32_t my_uid = (uint32_t)getuid();
  make_mock_proc_entry(tmp_dir, 3001U, "firefox", 1000ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1.scope\n",
                       "/usr/bin/firefox", 60001ULL);
  make_mock_proc_entry(tmp_dir, 3002U, "curl", 2000ULL,
                       "0::/user.slice/user-1000.slice/session-1.scope\n",
                       "/usr/bin/curl", 60002ULL);
  g_stress_sid_a = sakamoto_subject_id_str("linux.app:org.mozilla.firefox");
  g_stress_sid_b = sakamoto_subject_id_str("linux.app:curl");

  product_linux_sock_diag_reset_for_test();
  product_linux_sock_diag_test_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.query_socket = mock_netlink_query;
  cfg.proc_root = tmp_dir;
  product_linux_sock_diag_configure_for_test(&cfg);
  __atomic_store_n(&g_stress_stop, 0, __ATOMIC_RELEASE);

  pthread_t readers[4];
  for (int i = 0; i < 4; ++i) {
    assert(pthread_create(&readers[i], NULL, stress_reader, NULL) == 0);
  }

  product_linux_sock_diag_key_t k;
  memset(&k, 0, sizeof(k));
  k.ip_family = 4U;
  k.protocol = IPPROTO_TCP;
  k.local_ip[0] = 10; k.local_ip[3] = 7;
  k.remote_ip[0] = 8; k.remote_ip[3] = 8;
  k.remote_port = 443U;
  k.uid = my_uid;
  for (int iter = 0; iter < 500; ++iter) {
    k.local_port = (uint16_t)(10000U + (iter & 31));
    g_mock_diag.should_hit = 1;
    g_mock_diag.uid = my_uid;
    if ((iter & 1) == 0) {
      g_mock_diag.cookie = 0xaaaa0000ULL + (uint64_t)iter;
      g_mock_diag.inode = 60001ULL;
    } else {
      g_mock_diag.cookie = 0xbbbb0000ULL + (uint64_t)iter;
      g_mock_diag.inode = 60002ULL;
    }
    uint64_t sid = 0;
    assert(product_linux_sock_diag_resolve_sync_for_test(&k, 5000000ULL, &sid, NULL, 0U) == 1);
  }

  __atomic_store_n(&g_stress_stop, 1, __ATOMIC_RELEASE);
  for (int i = 0; i < 4; ++i) {
    pthread_join(readers[i], NULL);
  }
  char rm_cmd[600];
  snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", tmp_dir);
  assert(system(rm_cmd) == 0);
}

/* ---- SKIMG002 binary builder helper ---- */
static uint32_t crc32c_buf(const uint8_t *b, size_t n) {
  uint32_t table[256];
  for (unsigned i = 0; i < 256; ++i) {
    uint32_t x = i;
    for (unsigned j = 0; j < 8; ++j)
      x = (x >> 1) ^ ((x & 1) ? 0x82f63b78u : 0);
    table[i] = x;
  }
  uint32_t crc = UINT32_MAX;
  for (size_t i = 0; i < n; ++i)
    crc = (crc >> 8) ^ table[(crc ^ b[i]) & 255U];
  return ~crc;
}

static void reseal_skimg2(uint8_t *buf, size_t n) {
  memset(buf + 44, 0, 8);
  uint32_t pcrc = crc32c_buf(buf + 64, n - 64);
  memcpy(buf + 48, &pcrc, 4);
  uint32_t hcrc = crc32c_buf(buf, 64);
  memcpy(buf + 44, &hcrc, 4);
}

static product_skimg2_handle_t *map_temp_skimg2(uint8_t *buf, size_t len, const char *tag) {
  reseal_skimg2(buf, len);
  char path[160];
  snprintf(path, sizeof(path), "/tmp/sakamoto-phasec-%s-%ld.bin", tag, (long)getpid());
  unlink(path);
  int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0444);
  assert(fd >= 0);
  assert(write(fd, buf, len) == (ssize_t)len);
  close(fd);
  product_skimg2_handle_t *handle = NULL;
  product_skimg_error_t err = PRODUCT_SKIMG_OK;
  int rc = product_skimg2_map_path(path, SKIMG2_DEFAULT_MAX_BYTES, &handle, &err);
  unlink(path);
  if (rc != 1 || err != PRODUCT_SKIMG_OK || handle == NULL) {
    fprintf(stderr, "map_temp_skimg2(%s) failed: rc=%d err=%d\n", tag, rc, (int)err);
  }
  assert(rc == 1 && err == PRODUCT_SKIMG_OK && handle != NULL);
  return handle;
}

/* ---- Test 2: Flow one-way upgrade + dual-subject matching + ct-fastpath deferral ---- */
static void test_flow_upgrade_dual_subject_and_ct_fastpath_deferral(void) {
  uint64_t uid1000_id = sakamoto_subject_id_uid(SAKAMOTO_SUBJECT_PLATFORM_LINUX, 1000U);
  uint64_t firefox_id = sakamoto_subject_id_str("linux.app:org.mozilla.firefox");
  uint64_t curl_id = sakamoto_subject_id_str("linux.app:curl");

  /* Build SKIMG002 with 2 rules:
   *   winner_rank 1 (rule 100): subject=linux.app:org.mozilla.firefox -> DROP
   *   winner_rank 2 (rule 200): subject=linux.uid:1000 -> ALLOW */
  const uint32_t hdr_sz = 64U, dir_sz = 5U * 32U;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 2U * 24U;
  uint32_t off_rref = off; off += 8U;
  uint32_t off_rule = off; off += 2U * 40U;
  uint32_t off_act  = off; off += 2U * 24U;
  uint32_t off_pred = off; off += 8U;

  uint8_t *b = calloc(1, off);
  assert(b != NULL);
  skimg2_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  memcpy(hdr.magic, "SKIMG002", 8);
  hdr.format_version = 2;
  hdr.section_count = 5;
  hdr.generation = 1;
  hdr.revision = 1;
  hdr.total_bytes = off;
  hdr.default_action_idx = SKIMG2_NO_DEFAULT_ACTION;
  hdr.default_visibility_mask = 0x7;
  memcpy(b, &hdr, sizeof(hdr));

  skimg_section_desc_t d[5] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 2U * 24U, 2U, 24U },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, 2U * 4U,  2U,  4U },
    { SKIMG2_SEC_RULE,       0, off_rule, 2U * 40U, 2U, 40U },
    { SKIMG2_SEC_ACTION,     0, off_act,  2U * 24U, 2U, 24U },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, 2U,       2U,  1U },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  /* Bindings must be sorted by (subject_kind, subject_id) */
  int firefox_first = firefox_id < uid1000_id;
  skimg2_bind_t binds[2];
  binds[0] = (skimg2_bind_t){ SKIMG2_SUBJECT_APP, 0, firefox_first ? firefox_id : uid1000_id, 0U, 1U };
  binds[1] = (skimg2_bind_t){ SKIMG2_SUBJECT_APP, 0, firefox_first ? uid1000_id : firefox_id, 1U, 1U };
  memcpy(b + off_bind, binds, sizeof(binds));

  uint32_t rrefs[2] = { firefox_first ? 0U : 1U, firefox_first ? 1U : 0U };
  memcpy(b + off_rref, rrefs, sizeof(rrefs));

  skimg2_rule_t rules[2];
  memset(rules, 0, sizeof(rules));
  rules[0].rule_id = 100ULL; rules[0].winner_rank = 1U; rules[0].action_idx = 0U;
  rules[0].pred_off = 0U; rules[0].pred_len = 1U;
  rules[0].position = SKIMG2_POS_PRE; rules[0].mode = SKIMG2_MODE_ENFORCE; rules[0].reason_id = 100U;
  rules[1].rule_id = 200ULL; rules[1].winner_rank = 2U; rules[1].action_idx = 1U;
  rules[1].pred_off = 1U; rules[1].pred_len = 1U;
  rules[1].position = SKIMG2_POS_PRE; rules[1].mode = SKIMG2_MODE_ENFORCE; rules[1].reason_id = 200U;
  memcpy(b + off_rule, rules, sizeof(rules));

  skimg2_action_t acts[2];
  memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_ALLOW;
  memcpy(b + off_act, acts, sizeof(acts));

  b[off_pred + 0] = (uint8_t)SKIMG2_OP_TRUE;
  b[off_pred + 1] = (uint8_t)SKIMG2_OP_TRUE;

  product_skimg2_handle_t *h = map_temp_skimg2(b, off, "dual");
  free(b);

  /* Verify SKIMG002 reports SKIMG2_SUBJECT_APP in subject_kind_mask (triggers ct-fastpath deferral) */
  assert((product_skimg2_subject_kind_mask(h) & (1U << SKIMG2_SUBJECT_APP)) != 0U);

  /* Test flow one-way upgrade in real product_flow_entry_observe */
  product_flow_runtime_t *pool = NULL;
  assert(product_flow_runtime_create(&pool, 0U, 1U, 1ULL, 16U) == 0);
  product_worker_layout_t layout = { 1U, 1U };

  product_packet_facts_t facts;
  memset(&facts, 0, sizeof(facts));
  facts.l3_status = PRODUCT_PACKET_L3_COMPLETE;
  facts.l4_status = PRODUCT_PACKET_L4_COMPLETE;
  facts.ip_family = 4U;
  facts.protocol = IPPROTO_TCP;
  facts.source_address[12] = 10; facts.source_address[15] = 2;
  facts.destination_address[12] = 1; facts.destination_address[15] = 1;
  facts.source_port = 51000U;
  facts.destination_port = 443U;
  facts.packet_length = 60U;
  facts.transport_length = 20U;
  facts.l4_header_length = 20U;
  facts.tcp_flags = 0x02U; /* SYN */

  product_owner_assignment_t assign;
  assert(product_owner_assign(&layout, &facts, &assign) == 0);

  /* Packet 1 (SYN): sock_diag MISS/PENDING -> fallback linux.uid:1000, unlocked */
  product_flow_entry_packet_t pkt1 = {
    .facts = &facts,
    .policy = { 1ULL, 1U, 1U },
    .uid = 1000U,
    .subject_id = uid1000_id,
    .subject_kind = SKIMG2_SUBJECT_APP,
    .subject_flags = 0U, /* NOT locked (UID fallback) */
    .timestamp = 1000ULL,
  };

  product_flow_entry_observation_t obs1;
  assert(product_flow_entry_observe(pool, &assign, &pkt1, 0U, &obs1) == 0);
  assert(obs1.entry->subject_id == uid1000_id);
  assert((obs1.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U);
  assert(obs1.subject_upgraded == 0U);

  /* On packet 1 with only uid1000_id, ALLOW rule 200 matches, AND because flow is unlocked
   * and policy has SKIMG2_SUBJECT_APP rules, ct-fastpath MUST be deferred! */
  {
    product_skimg2_packet_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    sp.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, uid1000_id };
    sp.subject_count = 2U;
    sp.family = 4U; sp.protocol = 6U; sp.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    sp.position = SKIMG2_POS_ALL;
    product_skimg2_eval_result_t ev;
    product_skimg2_eval(h, &sp, &ev);
    assert(ev.matched && ev.rule_id == 200ULL && ev.action.access == SKIMG2_ACCESS_ALLOW);

    int defer_ct = ((obs1.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) == 0U) &&
                   ((product_skimg2_subject_kind_mask(h) & (1U << SKIMG2_SUBJECT_APP)) != 0U);
    assert(defer_ct == 1);
  }
  /* Simulate decision & ct_fastpath_promoted being set prior to upgrade to verify reset */
  {
    product_flow_entry_t *mut_entry = (product_flow_entry_t *)obs1.entry;
    mut_entry->decision = PRODUCT_L4_POLICY_ACTION_ALLOW;
    mut_entry->winner_rule_id = 200ULL;
    mut_entry->http.ct_fastpath_promoted = 1U;
  }

  /* Packet 2: sock_diag resolves linux.app:org.mozilla.firefox -> one-way locked upgrade! */
  product_flow_entry_packet_t pkt2 = pkt1;
  pkt2.subject_id = firefox_id;
  pkt2.subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
  pkt2.timestamp = 2000ULL;
  product_flow_entry_observation_t obs2;
  assert(product_flow_entry_observe(pool, &assign, &pkt2, 0U, &obs2) == 0);
  assert(obs2.subject_upgraded == 1U);
  assert(obs2.entry->subject_id == firefox_id);
  assert((obs2.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U);
  assert(obs2.entry->decision == 0U);
  assert(obs2.entry->winner_rule_id == 0ULL);
  assert(obs2.entry->http.ct_fastpath_promoted == 0U);

  /* Dual-subject evaluation: BOTH linux.app:org.mozilla.firefox AND linux.uid:1000 present;
   * higher-priority DROP rule 100 for firefox wins over ALLOW rule 200 for uid:1000! */
  {
    product_skimg2_packet_t sp;
    memset(&sp, 0, sizeof(sp));
    sp.subjects[0] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_ANY, 0ULL };
    sp.subjects[1] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, firefox_id };
    sp.subjects[2] = (product_skimg2_subject_t){ SKIMG2_SUBJECT_APP, uid1000_id };
    sp.subject_count = 3U;
    sp.family = 4U; sp.protocol = 6U; sp.direction = PRODUCT_L4_POLICY_DIRECTION_OUTPUT;
    sp.position = SKIMG2_POS_ALL;
    product_skimg2_eval_result_t ev;
    product_skimg2_eval(h, &sp, &ev);
    assert(ev.matched && ev.rule_id == 100ULL && ev.action.access == SKIMG2_ACCESS_DROP);
  }

  /* Packet 3: locked subject MUST NOT be overwritten by a different app subject */
  product_flow_entry_packet_t pkt3 = pkt2;
  pkt3.subject_id = curl_id;
  pkt3.timestamp = 3000ULL;
  product_flow_entry_observation_t obs3;
  assert(product_flow_entry_observe(pool, &assign, &pkt3, 0U, &obs3) == 0);
  assert(obs3.subject_upgraded == 0U);
  assert(obs3.entry->subject_id == firefox_id);

  /* Packet 4 (long-lived flow after sock_diag TTL expiry): even when sock_diag cache returns
   * MISS (0), pre-existing LOCKED entry->subject_id MUST remain firefox_id and never regress! */
  product_flow_entry_packet_t pkt4 = pkt1;
  pkt4.subject_id = uid1000_id;
  pkt4.subject_flags = 0U;
  pkt4.timestamp = 120000000ULL; /* +120s past 60s TTL */
  product_flow_entry_observation_t obs4;
  assert(product_flow_entry_observe(pool, &assign, &pkt4, 0U, &obs4) == 0);
  assert(obs4.entry->subject_id == firefox_id);
  assert((obs4.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U);

  /* Inbound INPUT flow starting with subject_id == 0 (no NFQA_UID) -> upgrades to locked
   * non-zero subject_id MUST also reset decision/winner/ct_fastpath and set subject_upgraded=1! */
  product_packet_facts_t in_facts = facts;
  in_facts.source_port = 52000U;
  in_facts.destination_port = 8443U;
  product_owner_assignment_t in_assign;
  assert(product_owner_assign(&layout, &in_facts, &in_assign) == 0);

  product_flow_entry_packet_t in1 = {
    .facts = &in_facts,
    .policy = { 1ULL, 1U, 1U },
    .uid = UINT32_MAX,
    .subject_id = 0ULL,
    .subject_kind = SKIMG2_SUBJECT_APP,
    .subject_flags = 0U,
    .timestamp = 5000ULL,
  };
  product_flow_entry_observation_t in_obs1;
  assert(product_flow_entry_observe(pool, &in_assign, &in1, 0U, &in_obs1) == 0);
  assert(in_obs1.entry->subject_id == 0ULL);
  ((product_flow_entry_t *)in_obs1.entry)->decision = PRODUCT_L4_POLICY_ACTION_ALLOW;
  ((product_flow_entry_t *)in_obs1.entry)->winner_rule_id = 999ULL;
  ((product_flow_entry_t *)in_obs1.entry)->http.ct_fastpath_promoted = 1U;

  product_flow_entry_packet_t in2 = in1;
  in2.subject_id = firefox_id;
  in2.subject_flags = PRODUCT_FLOW_SUBJECT_FLAG_LOCKED;
  in2.timestamp = 6000ULL;
  product_flow_entry_observation_t in_obs2;
  assert(product_flow_entry_observe(pool, &in_assign, &in2, 0U, &in_obs2) == 0);
  assert(in_obs2.subject_upgraded == 1U);
  assert(in_obs2.entry->subject_id == firefox_id);
  assert((in_obs2.entry->subject_flags & PRODUCT_FLOW_SUBJECT_FLAG_LOCKED) != 0U);
  assert(in_obs2.entry->decision == 0U);
  assert(in_obs2.entry->winner_rule_id == 0ULL);
  assert(in_obs2.entry->http.ct_fastpath_promoted == 0U);

  product_flow_runtime_destroy(pool);
  product_skimg2_release(h);
}

/* ---- Test 4: R1 production env vars, hex TSV, multi-segment cgroup, golden vectors,
 *              uid-independent tuple cache, and TCP_LISTEN / AF_INET6 ::ffff: fallbacks ---- */
typedef struct {
  int mode; /* 0 = ipv4 TCP_LISTEN only, 1 = AF_INET6 ::ffff: exact, 2 = AF_INET6 [::] TCP_LISTEN */
  uint32_t uid;
  uint64_t cookie;
  uint32_t inode;
  int probes_seen;
} dual_stack_mock_t;

static int dual_stack_mock_query(void *ctx,
                                 const product_linux_sock_diag_key_t *probe,
                                 uint32_t *out_uid, uint64_t *out_cookie,
                                 uint32_t *out_inode) {
  dual_stack_mock_t *st = (dual_stack_mock_t *)ctx;
  st->probes_seen++;
  static const uint8_t zero16[16] = { 0 };

  if (st->mode == 0) {
    /* Match ONLY IPv4 TCP_LISTEN probe (reserved == 1, remote_port == 0). */
    if (probe->ip_family == 4U && probe->protocol == IPPROTO_TCP &&
        probe->reserved == 1U && probe->remote_port == 0U) {
      *out_uid = st->uid;
      *out_cookie = st->cookie;
      *out_inode = st->inode;
      return 0;
    }
    return -ENOENT;
  }
  if (st->mode == 1) {
    /* Match ONLY dual-stack AF_INET6 ::ffff:<local_v4> / ::ffff:<remote_v4> exact probe. */
    if (probe->ip_family == 6U && probe->protocol == IPPROTO_TCP &&
        probe->reserved == 0U &&
        probe->local_ip[10] == 0xffU && probe->local_ip[11] == 0xffU &&
        probe->remote_ip[10] == 0xffU && probe->remote_ip[11] == 0xffU &&
        probe->remote_port == 443U) {
      *out_uid = st->uid;
      *out_cookie = st->cookie;
      *out_inode = st->inode;
      return 0;
    }
    return -ENOENT;
  }
  if (st->mode == 2) {
    /* Match ONLY dual-stack AF_INET6 [::]:local_port TCP_LISTEN wildcard probe. */
    if (probe->ip_family == 6U && probe->protocol == IPPROTO_TCP &&
        probe->reserved == 1U && probe->remote_port == 0U &&
        memcmp(probe->local_ip, zero16, 16U) == 0) {
      *out_uid = st->uid;
      *out_cookie = st->cookie;
      *out_inode = st->inode;
      return 0;
    }
    return -ENOENT;
  }
  return -ENOENT;
}

static void test_r1_env_tsv_cgroup_and_dual_stack_fallbacks(void) {
  /* 4.1 Golden canonicalization vectors matching Rust control-ipc::subject & app_catalog */
  {
    const struct { const char *prefix; const char *raw; const char *expected; } vecs[] = {
      { "linux.svc", "openvpn-client@home.service", "linux.svc:openvpn-client@home.service" },
      { "linux.svc", "Systemd-Resolved.Service", "linux.svc:systemd-resolved.service" },
      { "linux.app", "org.mozilla.Firefox", "linux.app:org.mozilla.firefox" },
      { "linux.app", "org.gnome.Text-Editor", "linux.app:org.gnome.text-editor" },
      { "linux.app", "com.ValveSoftware.Steam", "linux.app:com.valvesoftware.steam" },
      { "linux.app", "foo-bed", "linux.app:foo-bed" },
      { "linux.app", "...--weird/name:1+2", "linux.app:weird-name:1+2" },
    };
    for (size_t i = 0; i < sizeof(vecs) / sizeof(vecs[0]); ++i) {
      char out[192];
      uint64_t sid = 0;
      assert(product_linux_sock_diag_format_subject(
                 vecs[i].prefix, vecs[i].raw, out, sizeof(out), &sid) == 1);
      assert(strcmp(out, vecs[i].expected) == 0);
      assert(sid == sakamoto_subject_id_str(vecs[i].expected));
    }
    /* Cross-language golden 64-bit FNV-1a IDs verified identically in Rust subject.rs */
    {
      char out[192];
      uint64_t sid = 0;
      assert(product_linux_sock_diag_format_subject(
                 "linux.app", "Org.Mozilla.Firefox", out, sizeof(out), &sid) == 1);
      assert(strcmp(out, "linux.app:org.mozilla.firefox") == 0);
      assert(sid == UINT64_C(0x27f94506ad33e711));
      assert(product_linux_sock_diag_format_subject(
                 "linux.svc", "Systemd-Resolved.Service", out, sizeof(out), &sid) == 1);
      assert(strcmp(out, "linux.svc:systemd-resolved.service") == 0);
      assert(sid == UINT64_C(0xb0a562f42a35e202));
      /* Empty / all-delimiter identifiers MUST be rejected consistently across C and Rust */
      assert(product_linux_sock_diag_format_subject(
                 "linux.app", "...---///", out, sizeof(out), &sid) == 0);
      assert(product_linux_sock_diag_format_subject(
                 "linux.svc", "", out, sizeof(out), &sid) == 0);
    }
  }

  /* 4.2 Production env vars (SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP / DISCOVERED) + 16-hex TSV +
   *     multi-segment cgroups + unescape-after-suffix-strip + container exe_map non-override */
  char tmp_dir[] = "/tmp/sakamoto-sock-diag-r1-XXXXXX";
  assert(mkdtemp(tmp_dir) != NULL);
  char proc_dir[512], exe_tsv[512], disc_tsv[512];
  snprintf(proc_dir, sizeof(proc_dir), "%s/proc", tmp_dir);
  snprintf(exe_tsv, sizeof(exe_tsv), "%s/exe-map.tsv", tmp_dir);
  snprintf(disc_tsv, sizeof(disc_tsv), "%s/discovered.tsv", tmp_dir);
  assert(mkdir(proc_dir, 0755) == 0);

  uint64_t suite_sid = sakamoto_subject_id_str("linux.app:acme.suite");
  uint64_t poison_sid = sakamoto_subject_id_str("linux.app:evil.override");
  char exe_tsv_body[512];
  snprintf(exe_tsv_body, sizeof(exe_tsv_body),
           "/opt/acme/bin/client\tlinux.app:acme.suite\t%016llx\n"
           "/app/lib/firefox/firefox\tlinux.app:evil.override\t%016llx\n",
           (unsigned long long)suite_sid, (unsigned long long)poison_sid);
  write_text_file(exe_tsv, exe_tsv_body);

  assert(setenv("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP", exe_tsv, 1) == 0);
  assert(setenv("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED", disc_tsv, 1) == 0);

  uint32_t my_uid = (uint32_t)getuid();
  make_mock_proc_entry(
      proc_dir, 3001U, "firefox", 1111ULL,
      "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
      "app-flatpak-org.mozilla.firefox-12345.scope/app\n",
      "/app/lib/firefox/firefox", 60001ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/3001/mountinfo", proc_dir);
    write_text_file(p,
                    "25 1 0:25 / / ro,nosuid,nodev - tmpfs tmpfs rw\n"
                    "42 25 0:55 / /.flatpak-info ro,nosuid,nodev - tmpfs tmpfs rw\n");
    snprintf(p, sizeof(p), "%s/3001/root", proc_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/3001/root/.flatpak-info", proc_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\n");
  }
  make_mock_proc_entry(
      proc_dir, 3002U, "nginx", 2222ULL,
      "0::/system.slice/nginx.service/worker\n",
      "/usr/sbin/nginx", 60002ULL);
  make_mock_proc_entry(
      proc_dir, 3003U, "foo-bed", 3333ULL,
      "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
      "app-gnome-foo\\x2dbed-9999.scope\n",
      "/usr/bin/foo-bed", 60003ULL);
  make_mock_proc_entry(
      proc_dir, 3004U, "client", 4444ULL,
      "0::/user.slice/user-1000.slice/session-2.scope\n",
      "/opt/acme/bin/client", 60004ULL);
  make_mock_proc_entry(
      proc_dir, 3005U, "curl", 5555ULL,
      "0::/user.slice/user-1000.slice/session-2.scope\n",
      "/usr/bin/curl", 60005ULL);

  product_linux_sock_diag_reset_for_test();
  /* Leave exe_map_path and discovered_path NULL so production env vars are exercised! */
  product_linux_sock_diag_test_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.query_socket = mock_netlink_query;
  cfg.proc_root = proc_dir;
  product_linux_sock_diag_configure_for_test(&cfg);
  /* Load exe_map via start (same path as production VPP startup). */
  product_linux_sock_diag_start(1ULL);
  product_linux_sock_diag_stop();

  char sub[192];
  uint64_t sid = 0;

  /* Flatpak multi-segment `/app` MUST attribute to Flatpak app AND NOT be overridden by exe_map */
  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 3001, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:org.mozilla.firefox") == 0);

  /* Systemd Delegate=yes `/system.slice/nginx.service/worker` MUST resolve linux.svc:nginx.service */
  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 3002, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.svc:nginx.service") == 0);

  /* XDG scope `app-gnome-foo\x2dbed-9999.scope` MUST keep `-bed` after stripping raw `-9999`! */
  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 3003, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:foo-bed") == 0);

  /* Production SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP loaded /opt/acme/bin/client -> linux.app:acme.suite */
  assert(product_linux_sock_diag_attribute_proc_for_test(proc_dir, 3004, sub, sizeof(sub), &sid) == 1);
  assert(strcmp(sub, "linux.app:acme.suite") == 0);
  assert(sid == suite_sid);

  /* Dynamic CLI resolve writes 16-hex TSV to SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED with mode 0600 */
  product_linux_sock_diag_key_t k;
  memset(&k, 0, sizeof(k));
  k.ip_family = 4U;
  k.protocol = IPPROTO_TCP;
  k.local_ip[0] = 10; k.local_ip[3] = 9;
  k.remote_ip[0] = 93; k.remote_ip[3] = 1;
  k.local_port = 49100U;
  k.remote_port = 443U;
  k.uid = my_uid;
  memset(&g_mock_diag, 0, sizeof(g_mock_diag));
  g_mock_diag.should_hit = 1;
  g_mock_diag.cookie = 0xabcdef0123456789ULL;
  g_mock_diag.inode = 60005ULL;
  g_mock_diag.uid = my_uid;
  assert(product_linux_sock_diag_resolve_sync_for_test(&k, 0ULL, &sid, sub, sizeof(sub)) == 1);
  assert(strcmp(sub, "linux.app:curl") == 0);

  struct stat dst;
  assert(stat(disc_tsv, &dst) == 0);
  assert((dst.st_mode & 0777) == 0600);
  {
    FILE *fp = fopen(disc_tsv, "r");
    assert(fp != NULL);
    char line[256];
    char expected_line[256];
    snprintf(expected_line, sizeof(expected_line), "%016llx\tlinux.app:curl\n",
             (unsigned long long)sakamoto_subject_id_str("linux.app:curl"));
    int matched = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
      if (strcmp(line, expected_line) == 0) matched = 1;
    }
    fclose(fp);
    assert(matched == 1);
  }

  /* UID-independent tuple key: lookup with UINT32_MAX (inbound INPUT) hits same cache entry! */
  product_linux_sock_diag_key_t k_in = k;
  k_in.uid = UINT32_MAX;
  uint64_t in_sid = 0;
  assert(product_linux_sock_diag_lookup(&k_in, 0ULL, &in_sid) == PRODUCT_LINUX_SOCK_DIAG_RESOLVED);
  assert(in_sid == sakamoto_subject_id_str("linux.app:curl"));

  /* 4.3 TCP_LISTEN inbound server fallback + AF_INET6 ::ffff: & [::] dual-stack fallbacks */
  for (int mode = 0; mode < 3; ++mode) {
    dual_stack_mock_t ds;
    memset(&ds, 0, sizeof(ds));
    ds.mode = mode;
    ds.uid = my_uid;
    ds.cookie = 0x7000000000000000ULL + (uint64_t)mode;
    ds.inode = (mode == 1) ? 60005ULL : 60002ULL;

    product_linux_sock_diag_reset_for_test();
    memset(&cfg, 0, sizeof(cfg));
    cfg.query_socket = dual_stack_mock_query;
    cfg.ctx = &ds;
    cfg.proc_root = proc_dir;
    product_linux_sock_diag_configure_for_test(&cfg);

    product_linux_sock_diag_key_t dkey = k;
    dkey.local_port = (uint16_t)(8080 + mode);
    dkey.uid = UINT32_MAX;
    assert(product_linux_sock_diag_resolve_sync_for_test(&dkey, 0ULL, &sid, sub, sizeof(sub)) == 1);
    assert(ds.probes_seen >= 2);
    if (mode == 1) {
      assert(strcmp(sub, "linux.app:curl") == 0);
    } else {
      assert(strcmp(sub, "linux.svc:nginx.service") == 0);
    }
  }

  unsetenv("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP");
  unsetenv("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED");
  product_linux_sock_diag_reset_for_test();
}

/* ---- Test 3: FORWARD hotspot/gateway end-to-end (Domain List + 46-bit SVI L7 + Resource Scope) ---- */
static void test_forward_gateway_domain_l7_and_scope(void) {
  uint8_t lan_ip[4] = { 192, 168, 50, 10 };
  uint8_t wan_ip[4] = { 1, 1, 1, 1 };
  uint64_t dev_id = sakamoto_subject_id_device_ip(4U, lan_ip);
  assert(dev_id == sakamoto_subject_id_str("device.ip:192.168.50.10"));

  /* Build real SKIMG002 with 5 POS_POST rules for FORWARD:
   *   Rule 501 (DEVICE 192.168.50.10): DOMAIN_SET(set_id=1: "ads.tracker.example") -> DROP
   *   Rule 502 (DEVICE 192.168.50.10): APP_PROTOCOL(BitTorrent = bit 29) -> REJECT
   *   Rule 503 (DEVICE 192.168.50.10): APP_PROTOCOL(MQTT = bit 25) -> REJECT
   *   Rule 504 (DEVICE 192.168.50.10): APP_PROTOCOL(ECH_SEEN = bit 43) -> DROP
   *   Rule 505 (SUBNET 0):             SRC_CIDR4(192.168.50.0/24) -> ALLOW + scope_id=901 */
  /* Reversed domain key for "ads.tracker.example" is "example.tracker.ads" */
  const char *dom = "example.tracker.ads";
  const uint16_t dom_len = (uint16_t)strlen(dom);
  const uint32_t nrules = 5U;
  const uint32_t hdr_sz = 64U, dir_sz = 10U * 32U;
  uint32_t off = hdr_sz + dir_sz;
  uint32_t off_bind = off; off += 2U * 24U;
  uint32_t off_rref = off; off += 24U; /* 5 * 4 = 20 -> pad 24 */
  uint32_t off_rule = off; off += nrules * 40U;
  uint32_t off_act  = off; off += 3U * 24U;
  /* Preds: 5B (DOMAIN_SET) + 3B (BT) + 3B (MQTT) + 3B (ECH) + 6B (SRC_CIDR4) = 20B -> pad 24 */
  uint32_t off_pred = off; off += 24U;
  uint32_t off_dom  = off; off += 16U;
  uint32_t off_str  = off; off += ((uint32_t)dom_len + 7U) & ~7U;
  uint32_t off_svec = off; off += 8U;
  uint32_t off_sid  = off; off += 8U; /* 4B padded to 8B */
  uint32_t off_scp  = off; off += 40U;

  uint8_t *b = calloc(1, off);
  assert(b != NULL);
  skimg2_header_t hdr;
  memset(&hdr, 0, sizeof(hdr));
  memcpy(hdr.magic, "SKIMG002", 8);
  hdr.format_version = 2;
  hdr.section_count = 10;
  hdr.generation = 2;
  hdr.revision = 1;
  hdr.total_bytes = off;
  hdr.default_action_idx = SKIMG2_NO_DEFAULT_ACTION;
  hdr.default_visibility_mask = 0x7;
  memcpy(b, &hdr, sizeof(hdr));

  skimg_section_desc_t d[10] = {
    { SKIMG2_SEC_BIND,       0, off_bind, 2U * 24U,    2U,      24U },
    { SKIMG2_SEC_RULE_REF,   0, off_rref, nrules * 4U, nrules,   4U },
    { SKIMG2_SEC_RULE,       0, off_rule, nrules * 40U, nrules, 40U },
    { SKIMG2_SEC_ACTION,     0, off_act,  3U * 24U,    3U,      24U },
    { SKIMG2_SEC_PRED_BYTES, 0, off_pred, 20U,         20U,      1U },
    { SKIMG2_SEC_DOMAIN,     0, off_dom,  16U,         1U,      16U },
    { SKIMG2_SEC_STRINGS,    0, off_str,  dom_len,     dom_len,  1U },
    { SKIMG2_SEC_SET_VEC,    0, off_svec, 8U,          1U,       8U },
    { SKIMG2_SEC_SET_IDS,    0, off_sid,  4U,          1U,       4U },
    { SKIMG2_SEC_SCOPE,      0, off_scp,  40U,         1U,      40U },
  };
  memcpy(b + hdr_sz, d, sizeof(d));

  skimg2_bind_t binds[2] = {
    { SKIMG2_SUBJECT_DEVICE, 0, dev_id, 0U, 4U },
    { SKIMG2_SUBJECT_SUBNET, 0, 0ULL,   4U, 1U },
  };
  memcpy(b + off_bind, binds, sizeof(binds));

  uint32_t rrefs[5] = { 0, 1, 2, 3, 4 };
  memcpy(b + off_rref, rrefs, sizeof(rrefs));

  skimg2_action_t acts[3];
  memset(acts, 0, sizeof(acts));
  acts[0].access = SKIMG2_ACCESS_DROP;
  acts[1].access = SKIMG2_ACCESS_REJECT;
  acts[2].access = SKIMG2_ACCESS_ALLOW;
  acts[2].scope_id = 901U;
  memcpy(b + off_act, acts, sizeof(acts));

  /* Predicates */
  uint8_t *p = b + off_pred;
  uint32_t set1 = 1U;
  p[0] = (uint8_t)SKIMG2_OP_DOMAIN_SET; memcpy(p + 1, &set1, 4); /* off 0, len 5 */
  uint16_t bit_bt = 29U;   /* 2010 BitTorrent */
  uint16_t bit_mqtt = 25U; /* 2006 MQTT */
  uint16_t bit_ech = PRODUCT_PROTOCOL_BIT_ECH_SEEN;
  p[5]  = (uint8_t)SKIMG2_OP_APP_PROTOCOL; memcpy(p + 6,  &bit_bt,   2); /* off 5, len 3 */
  p[8]  = (uint8_t)SKIMG2_OP_APP_PROTOCOL; memcpy(p + 9,  &bit_mqtt, 2); /* off 8, len 3 */
  p[11] = (uint8_t)SKIMG2_OP_APP_PROTOCOL; memcpy(p + 12, &bit_ech,  2); /* off 11, len 3 */
  p[14] = (uint8_t)SKIMG2_OP_SRC_CIDR4;
  p[15] = 192; p[16] = 168; p[17] = 50; p[18] = 0; p[19] = 24; /* off 14, len 6 */

  skimg2_rule_t rules[5];
  memset(rules, 0, sizeof(rules));
  const struct { uint64_t id; uint32_t act; uint32_t poff; uint16_t plen; } rs[5] = {
    { 501ULL, 0U, 0U,  5U },
    { 502ULL, 1U, 5U,  3U },
    { 503ULL, 1U, 8U,  3U },
    { 504ULL, 0U, 11U, 3U },
    { 505ULL, 2U, 14U, 6U },
  };
  for (uint32_t i = 0; i < nrules; ++i) {
    rules[i].rule_id = rs[i].id;
    rules[i].winner_rank = i + 1U;
    rules[i].action_idx = rs[i].act;
    rules[i].pred_off = rs[i].poff;
    rules[i].pred_len = rs[i].plen;
    rules[i].position = SKIMG2_POS_POST;
    rules[i].mode = SKIMG2_MODE_ENFORCE;
    rules[i].reason_id = (uint32_t)rs[i].id;
  }
  memcpy(b + off_rule, rules, sizeof(rules));

  skimg2_domain_t dm = { 0U, dom_len, 0U, 0U, 0U }; /* suffix match */
  memcpy(b + off_dom, &dm, sizeof(dm));
  skimg2_set_vec_t sv = { 0U, 1U };
  memcpy(b + off_svec, &sv, sizeof(sv));
  memcpy(b + off_sid, &set1, sizeof(set1));
  memcpy(b + off_str, dom, dom_len);
  skimg_scope_entry_t scp;
  memset(&scp, 0, sizeof(scp));
  scp.scope_id = 901U;
  scp.mode = (uint8_t)SK_SCOPE_MODE_CAS;
  scp.rate_bps = 1000ULL;
  scp.burst_bytes = 500ULL;
  scp.quota_bytes = 1000ULL;
  scp.max_conns = 1U;
  memcpy(b + off_scp, &scp, sizeof(scp));

  product_skimg2_handle_t *h = map_temp_skimg2(b, off, "forward");
  free(b);
  assert(product_skimg2_has_forward_subjects(h) == 1);

  product_subject_map_t *map = calloc(1, sizeof(*map));
  assert(map != NULL);
  product_subject_map_init(map, SAKAMOTO_SUBJECT_PLATFORM_LINUX);
  product_resolved_subjects_t resolved;
  product_subject_resolve_packet(
      map, PRODUCT_L4_POLICY_DIRECTION_FORWARD, 0U, UINT32_MAX, 4U,
      lan_ip, wan_ip, 1U, 1U, &resolved);
  assert(resolved.subject_count == 3U);
  assert(resolved.subjects[1].kind == SKIMG2_SUBJECT_DEVICE && resolved.subjects[1].id == dev_id);
  assert(resolved.subjects[2].kind == SKIMG2_SUBJECT_SUBNET && resolved.subjects[2].id == 0ULL);

  /* Helper base packet for FORWARD POST evaluation */
  product_skimg2_packet_t pkt;
  memset(&pkt, 0, sizeof(pkt));
  memcpy(pkt.subjects, resolved.subjects, sizeof(pkt.subjects));
  pkt.subject_count = resolved.subject_count;
  pkt.family = 4U;
  pkt.protocol = 6U;
  pkt.direction = PRODUCT_L4_POLICY_DIRECTION_FORWARD;
  pkt.flow_direction = 1U;
  pkt.flow_direction_known = 1U;
  memcpy(pkt.src_addr, lan_ip, 4U);
  memcpy(pkt.dst_addr, wan_ip, 4U);
  pkt.position = SKIMG2_POS_POST;

  /* 3.1 Domain List block on FORWARD device.ip */
  {
    product_skimg2_packet_t pdom = pkt;
    pdom.domain = "sub.ads.tracker.example";
    pdom.domain_len = (uint16_t)strlen(pdom.domain);
    pdom.domain_available = 1U;
    product_skimg2_eval_result_t ev;
    product_skimg2_eval(h, &pdom, &ev);
    assert(ev.matched && ev.rule_id == 501ULL && ev.action.access == SKIMG2_ACCESS_DROP);
  }

  /* 3.2 46-bit SVI L7 protocol blocks on FORWARD device.ip (BitTorrent, MQTT, ECH_SEEN) */
  {
    const struct { uint64_t mask; uint64_t rule_id; uint8_t access; } cases[3] = {
      { product_protocol_bit(2010U), 502ULL, SKIMG2_ACCESS_REJECT }, /* BitTorrent */
      { product_protocol_bit(2006U), 503ULL, SKIMG2_ACCESS_REJECT }, /* MQTT */
      { PRODUCT_PROTOCOL_FLAG_ECH_SEEN, 504ULL, SKIMG2_ACCESS_DROP }, /* ECH */
    };
    for (int i = 0; i < 3; ++i) {
      product_skimg2_packet_t pl7 = pkt;
      pl7.protocol_set = cases[i].mask;
      pl7.protocol_set_known = 1U;
      product_skimg2_eval_result_t ev;
      product_skimg2_eval(h, &pl7, &ev);
      assert(ev.matched && ev.rule_id == cases[i].rule_id && ev.action.access == cases[i].access);
    }
  }

  /* 3.3 FORWARD subnet:192.168.50.0/24 hits ALLOW + scope_id=901, then enforces Resource Scope */
  {
    product_skimg2_eval_result_t ev;
    product_skimg2_eval(h, &pkt, &ev);
    assert(ev.matched && ev.rule_id == 505ULL && ev.action.access == SKIMG2_ACCESS_ALLOW);
    assert(ev.action.scope_id == 901U);

    product_packet_graph_main_t graph;
    memset(&graph, 0, sizeof(graph));

    /* max_conns -> PRODUCT_SCOPE_DROP_MAX_CONNS */
    sk_resource_scope_t conn_scope;
    sk_scope_profile_t conn_prof = {
      .max_connections = 1U, .worker_count = 1U, .mode = SK_SCOPE_MODE_CAS,
    };
    assert(sk_resource_scope_init(&conn_scope, &conn_prof, 1000000ULL, 1ULL) == 1);
    assert(sk_resource_scope_open(&conn_scope, 1ULL) == SK_SCOPE_ALLOW);
    sk_scope_result_t r_conn = sk_resource_scope_open(&conn_scope, 1ULL);
    assert(r_conn == SK_SCOPE_QUOTA_EXCEEDED);
    product_packet_lease_t lease;
    product_packet_graph_policy_evaluation_t pev;
    memset(&lease, 0, sizeof(lease)); memset(&pev, 0, sizeof(pev));
    lease.policy_owner_ready = 1U;
    product_packet_graph_skimg2_record_scope_drop(&graph, &lease, &pev, r_conn, 1, ev.action.scope_id);
    assert(pev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(pev.scope_id == 901U);
    assert(pev.scope_drop_reason == PRODUCT_SCOPE_DROP_MAX_CONNS);
    assert(graph.skimg2_scope_conn_limited == 1ULL);

    /* quota_bytes -> PRODUCT_SCOPE_DROP_QUOTA_BYTES */
    sk_resource_scope_t quota_scope;
    sk_scope_profile_t quota_prof = {
      .quota_bytes = 1000ULL, .worker_count = 1U, .mode = SK_SCOPE_MODE_CAS,
    };
    assert(sk_resource_scope_init(&quota_scope, &quota_prof, 1000000ULL, 1ULL) == 1);
    assert(sk_resource_scope_admit(&quota_scope, NULL, 1000000ULL, 600U, 1ULL) == SK_SCOPE_ALLOW);
    sk_scope_result_t r_quota = sk_resource_scope_admit(&quota_scope, NULL, 1001000ULL, 600U, 1ULL);
    assert(r_quota == SK_SCOPE_QUOTA_EXCEEDED);
    memset(&lease, 0, sizeof(lease)); memset(&pev, 0, sizeof(pev));
    lease.policy_owner_ready = 1U;
    product_packet_graph_skimg2_record_scope_drop(&graph, &lease, &pev, r_quota, 0, ev.action.scope_id);
    assert(pev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(pev.scope_drop_reason == PRODUCT_SCOPE_DROP_QUOTA_EXCEEDED);
    assert(graph.skimg2_scope_quota_exceeded == 1ULL);

    /* rate_bps -> PRODUCT_SCOPE_DROP_RATE_LIMIT */
    sk_resource_scope_t rate_scope;
    sk_scope_profile_t rate_prof = {
      .bytes_per_second = 1000ULL, .burst_bytes = 500U, .worker_count = 1U, .mode = SK_SCOPE_MODE_CAS,
    };
    assert(sk_resource_scope_init(&rate_scope, &rate_prof, 1000000ULL, 1ULL) == 1);
    assert(sk_resource_scope_admit(&rate_scope, NULL, 1000000ULL, 400U, 1ULL) == SK_SCOPE_ALLOW);
    sk_scope_result_t r_rate = sk_resource_scope_admit(&rate_scope, NULL, 1000000ULL, 400U, 1ULL);
    assert(r_rate == SK_SCOPE_RATE_LIMITED);
    memset(&lease, 0, sizeof(lease)); memset(&pev, 0, sizeof(pev));
    lease.policy_owner_ready = 1U;
    product_packet_graph_skimg2_record_scope_drop(&graph, &lease, &pev, r_rate, 0, ev.action.scope_id);
    assert(pev.verdict == PRODUCT_PACKET_GRAPH_POLICY_VERDICT_DROP);
    assert(pev.scope_drop_reason == PRODUCT_SCOPE_DROP_RATE_LIMITED);
    assert(graph.skimg2_scope_rate_limited == 1ULL);
  }

  free(map);
  product_skimg2_release(h);
}

/* ---- Test 4: Real Linux kernel zero-mock AF_NETLINK NETLINK_SOCK_DIAG + /proc integration ---- */
typedef struct {
  uint16_t tcp4_listen_port;
  uint16_t tcp4_cli_port;
  uint16_t tcp6_dual_listen_port;
  uint16_t tcp6_dual_cli_port;
  uint16_t udp4_conn_port;
  uint16_t udp4_peer_port;
  uint16_t udp4_unconn_port;
  uint16_t udp6_conn_port;
  uint16_t udp6_peer_port;
  uint16_t udp6_dual_port;
  int has_ipv6;
} real_kernel_ports_t;

static uint16_t bind_v4_port(int fd, uint32_t host_addr) {
  struct sockaddr_in sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin_family = AF_INET;
  sa.sin_addr.s_addr = htonl(host_addr);
  sa.sin_port = 0;
  assert(bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
  socklen_t len = sizeof(sa);
  assert(getsockname(fd, (struct sockaddr *)&sa, &len) == 0);
  return ntohs(sa.sin_port);
}

static uint16_t bind_v6_port(int fd, const struct in6_addr *addr, int v6only) {
  int opt = v6only;
  (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt));
  struct sockaddr_in6 sa;
  memset(&sa, 0, sizeof(sa));
  sa.sin6_family = AF_INET6;
  sa.sin6_addr = *addr;
  sa.sin6_port = 0;
  if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0)
    return 0;
  socklen_t len = sizeof(sa);
  if (getsockname(fd, (struct sockaddr *)&sa, &len) != 0)
    return 0;
  return ntohs(sa.sin6_port);
}

static void assert_real_kernel_resolves(const product_linux_sock_diag_key_t *key,
                                        uint64_t expected_sid,
                                        const char *label) {
  product_linux_sock_diag_enqueue(key, 0ULL);
  uint64_t got_sid = 0ULL;
  product_linux_sock_diag_state_t st = PRODUCT_LINUX_SOCK_DIAG_MISS;
  for (int i = 0; i < 400; ++i) {
    st = product_linux_sock_diag_lookup(key, 0ULL, &got_sid);
    if (st == PRODUCT_LINUX_SOCK_DIAG_RESOLVED)
      break;
    if (st == PRODUCT_LINUX_SOCK_DIAG_MISS)
      product_linux_sock_diag_enqueue(key, 0ULL);
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 5000000L };
    nanosleep(&ts, NULL);
  }
  if (st != PRODUCT_LINUX_SOCK_DIAG_RESOLVED || got_sid != expected_sid) {
    fprintf(stderr, "real kernel sock_diag FAILED for %s: state=%d got=0x%016llx expected=0x%016llx\n",
            label, (int)st, (unsigned long long)got_sid, (unsigned long long)expected_sid);
    assert(0);
  }
}

static void test_real_kernel_netlink_sock_diag_zero_mock(void) {
  /* Confirm kernel supports AF_NETLINK NETLINK_SOCK_DIAG in this environment. */
  int probe_nl = socket(AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
  if (probe_nl < 0) {
    fprintf(stderr, "skip real kernel netlink test: socket(NETLINK_SOCK_DIAG) errno=%d\n", errno);
    return;
  }
  close(probe_nl);

  char self_exe[PRODUCT_LINUX_EXE_PATH_MAX];
  ssize_t exe_len = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1U);
  assert(exe_len > 0 && (size_t)exe_len < sizeof(self_exe));
  self_exe[exe_len] = '\0';

  char root_dir[] = "/tmp/sakamoto-real-sd-XXXXXX";
  assert(mkdtemp(root_dir) != NULL);
  char exe_map_file[512], disc_file[512];
  snprintf(exe_map_file, sizeof(exe_map_file), "%s/exe-map.tsv", root_dir);
  snprintf(disc_file, sizeof(disc_file), "%s/discovered.tsv", root_dir);

  uint64_t expected_sid = sakamoto_subject_id_str("linux.app:real-kernel-probe");
  {
    char line[768];
    snprintf(line, sizeof(line), "%s\tlinux.app:real-kernel-probe\t%016llx\n",
             self_exe, (unsigned long long)expected_sid);
    write_text_file(exe_map_file, line);
  }

  /* Fork a real child process (distinct PID != parent getpid()) to own loopback sockets. */
  int c2p[2], p2c[2];
  assert(pipe(c2p) == 0 && pipe(p2c) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    close(c2p[0]);
    close(p2c[1]);
    real_kernel_ports_t ports;
    memset(&ports, 0, sizeof(ports));

    /* 1. TCP4 listener + established client */
    int tcp4_srv = socket(AF_INET, SOCK_STREAM, 0);
    assert(tcp4_srv >= 0);
    ports.tcp4_listen_port = bind_v4_port(tcp4_srv, INADDR_LOOPBACK);
    assert(listen(tcp4_srv, 8) == 0);

    int tcp4_cli = socket(AF_INET, SOCK_STREAM, 0);
    assert(tcp4_cli >= 0);
    struct sockaddr_in dst4;
    memset(&dst4, 0, sizeof(dst4));
    dst4.sin_family = AF_INET;
    dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst4.sin_port = htons(ports.tcp4_listen_port);
    assert(connect(tcp4_cli, (struct sockaddr *)&dst4, sizeof(dst4)) == 0);
    socklen_t dlen = sizeof(dst4);
    assert(getsockname(tcp4_cli, (struct sockaddr *)&dst4, &dlen) == 0);
    ports.tcp4_cli_port = ntohs(dst4.sin_port);
    int tcp4_acc = accept(tcp4_srv, NULL, NULL);
    assert(tcp4_acc >= 0);

    /* 2. UDP4 connected */
    int udp4_peer = socket(AF_INET, SOCK_DGRAM, 0);
    int udp4_conn = socket(AF_INET, SOCK_DGRAM, 0);
    assert(udp4_peer >= 0 && udp4_conn >= 0);
    ports.udp4_peer_port = bind_v4_port(udp4_peer, INADDR_LOOPBACK);
    ports.udp4_conn_port = bind_v4_port(udp4_conn, INADDR_LOOPBACK);
    memset(&dst4, 0, sizeof(dst4));
    dst4.sin_family = AF_INET;
    dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst4.sin_port = htons(ports.udp4_peer_port);
    assert(connect(udp4_conn, (struct sockaddr *)&dst4, sizeof(dst4)) == 0);

    /* 3. UDP4 unconnected wildcard 0.0.0.0 */
    int udp4_unconn = socket(AF_INET, SOCK_DGRAM, 0);
    assert(udp4_unconn >= 0);
    ports.udp4_unconn_port = bind_v4_port(udp4_unconn, INADDR_ANY);

    /* 4. IPv6 sockets (dual-stack TCP6 [::], connected UDP6 ::1, dual-stack UDP6 [::]) */
    int tcp6_srv = socket(AF_INET6, SOCK_STREAM, 0);
    int tcp6_cli = -1, tcp6_acc = -1, udp6_peer = -1, udp6_conn = -1, udp6_dual = -1;
    if (tcp6_srv >= 0) {
      ports.tcp6_dual_listen_port = bind_v6_port(tcp6_srv, &in6addr_any, 0);
      if (ports.tcp6_dual_listen_port != 0 && listen(tcp6_srv, 8) == 0) {
        tcp6_cli = socket(AF_INET, SOCK_STREAM, 0);
        memset(&dst4, 0, sizeof(dst4));
        dst4.sin_family = AF_INET;
        dst4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        dst4.sin_port = htons(ports.tcp6_dual_listen_port);
        if (tcp6_cli >= 0 && connect(tcp6_cli, (struct sockaddr *)&dst4, sizeof(dst4)) == 0) {
          dlen = sizeof(dst4);
          if (getsockname(tcp6_cli, (struct sockaddr *)&dst4, &dlen) == 0)
            ports.tcp6_dual_cli_port = ntohs(dst4.sin_port);
          tcp6_acc = accept(tcp6_srv, NULL, NULL);
        }
        udp6_peer = socket(AF_INET6, SOCK_DGRAM, 0);
        udp6_conn = socket(AF_INET6, SOCK_DGRAM, 0);
        udp6_dual = socket(AF_INET6, SOCK_DGRAM, 0);
        if (udp6_peer >= 0 && udp6_conn >= 0 && udp6_dual >= 0) {
          ports.udp6_peer_port = bind_v6_port(udp6_peer, &in6addr_loopback, 1);
          ports.udp6_conn_port = bind_v6_port(udp6_conn, &in6addr_loopback, 1);
          ports.udp6_dual_port = bind_v6_port(udp6_dual, &in6addr_any, 0);
          if (ports.udp6_peer_port != 0 && ports.udp6_conn_port != 0 && ports.udp6_dual_port != 0) {
            struct sockaddr_in6 dst6;
            memset(&dst6, 0, sizeof(dst6));
            dst6.sin6_family = AF_INET6;
            dst6.sin6_addr = in6addr_loopback;
            dst6.sin6_port = htons(ports.udp6_peer_port);
            if (connect(udp6_conn, (struct sockaddr *)&dst6, sizeof(dst6)) == 0)
              ports.has_ipv6 = 1;
          }
        }
      }
    }

    ssize_t wr = write(c2p[1], &ports, sizeof(ports));
    assert(wr == (ssize_t)sizeof(ports));
    char done_byte = 0;
    ssize_t rd = read(p2c[0], &done_byte, 1);
    (void)rd;
    if (tcp6_acc >= 0) close(tcp6_acc);
    if (tcp6_cli >= 0) close(tcp6_cli);
    if (tcp6_srv >= 0) close(tcp6_srv);
    if (udp6_peer >= 0) close(udp6_peer);
    if (udp6_conn >= 0) close(udp6_conn);
    if (udp6_dual >= 0) close(udp6_dual);
    close(tcp4_acc); close(tcp4_cli); close(tcp4_srv);
    close(udp4_peer); close(udp4_conn); close(udp4_unconn);
    _exit(0);
  }

  close(c2p[1]);
  close(p2c[0]);
  real_kernel_ports_t ports;
  memset(&ports, 0, sizeof(ports));
  assert(read(c2p[0], &ports, sizeof(ports)) == (ssize_t)sizeof(ports));
  close(c2p[0]);

  /* ZERO-MOCK start: reset clears any prior test config; NEVER call configure_for_test! */
  product_linux_sock_diag_reset_for_test();
  assert(setenv("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP", exe_map_file, 1) == 0);
  assert(setenv("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED", disc_file, 1) == 0);
  product_linux_sock_diag_start(42ULL);
  assert(product_linux_sock_diag_active() == 1);

  const uint32_t my_uid = (uint32_t)getuid();
  const uint8_t lo4[4] = { 127, 0, 0, 1 };
  const uint8_t lo6[16] = { 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1 };

  /* Case A: TCP4 connected */
  product_linux_sock_diag_key_t k_tcp4;
  memset(&k_tcp4, 0, sizeof(k_tcp4));
  k_tcp4.ip_family = 4U; k_tcp4.protocol = IPPROTO_TCP; k_tcp4.uid = my_uid;
  memcpy(k_tcp4.local_ip, lo4, 4U); memcpy(k_tcp4.remote_ip, lo4, 4U);
  k_tcp4.local_port = ports.tcp4_cli_port; k_tcp4.remote_port = ports.tcp4_listen_port;
  assert_real_kernel_resolves(&k_tcp4, expected_sid, "TCP4 connected");

  /* Cross-UID port reuse protection: different UID must MISS; INPUT (UINT32_MAX) must HIT! */
  {
    product_linux_sock_diag_key_t k_other = k_tcp4;
    k_other.uid = my_uid + 1U;
    uint64_t sid_tmp = 0ULL;
    assert(product_linux_sock_diag_lookup(&k_other, 0ULL, &sid_tmp) == PRODUCT_LINUX_SOCK_DIAG_MISS);
    k_other.uid = UINT32_MAX;
    assert(product_linux_sock_diag_lookup(&k_other, 0ULL, &sid_tmp) == PRODUCT_LINUX_SOCK_DIAG_RESOLVED);
    assert(sid_tmp == expected_sid);
  }

  /* Case B: TCP4 TCP_LISTEN (inbound SYN with unknown remote port & UINT32_MAX uid) */
  product_linux_sock_diag_key_t k_tcp4_lis = k_tcp4;
  k_tcp4_lis.local_port = ports.tcp4_listen_port;
  k_tcp4_lis.remote_port = 59991U;
  k_tcp4_lis.uid = UINT32_MAX;
  assert_real_kernel_resolves(&k_tcp4_lis, expected_sid, "TCP4 TCP_LISTEN");

  /* Case C: UDP4 connected (exercises real kernel udp_diag src=remote, dst=local!) */
  product_linux_sock_diag_key_t k_udp4;
  memset(&k_udp4, 0, sizeof(k_udp4));
  k_udp4.ip_family = 4U; k_udp4.protocol = IPPROTO_UDP; k_udp4.uid = my_uid;
  memcpy(k_udp4.local_ip, lo4, 4U); memcpy(k_udp4.remote_ip, lo4, 4U);
  k_udp4.local_port = ports.udp4_conn_port; k_udp4.remote_port = ports.udp4_peer_port;
  assert_real_kernel_resolves(&k_udp4, expected_sid, "UDP4 connected");

  /* Case D: UDP4 unconnected wildcard 0.0.0.0 */
  product_linux_sock_diag_key_t k_udp4_u = k_udp4;
  k_udp4_u.local_port = ports.udp4_unconn_port;
  k_udp4_u.remote_port = 5353U;
  assert_real_kernel_resolves(&k_udp4_u, expected_sid, "UDP4 unconnected 0.0.0.0");

  if (ports.has_ipv6) {
    /* Case E: TCP6 [::] dual-stack TCP_LISTEN queried via IPv4 */
    product_linux_sock_diag_key_t k_tcp6_lis = k_tcp4;
    k_tcp6_lis.local_port = ports.tcp6_dual_listen_port;
    k_tcp6_lis.remote_port = 59992U;
    k_tcp6_lis.uid = UINT32_MAX;
    assert_real_kernel_resolves(&k_tcp6_lis, expected_sid, "TCP6 [::] dual-stack TCP_LISTEN");

    /* Case F: TCP6 [::] dual-stack ESTABLISHED queried via IPv4 */
    if (ports.tcp6_dual_cli_port != 0U) {
      product_linux_sock_diag_key_t k_tcp6_est = k_tcp4;
      k_tcp6_est.local_port = ports.tcp6_dual_listen_port;
      k_tcp6_est.remote_port = ports.tcp6_dual_cli_port;
      k_tcp6_est.uid = UINT32_MAX;
      assert_real_kernel_resolves(&k_tcp6_est, expected_sid, "TCP6 [::] dual-stack ESTABLISHED");
    }

    /* Case G: UDP6 connected ::1 */
    product_linux_sock_diag_key_t k_udp6;
    memset(&k_udp6, 0, sizeof(k_udp6));
    k_udp6.ip_family = 6U; k_udp6.protocol = IPPROTO_UDP; k_udp6.uid = my_uid;
    memcpy(k_udp6.local_ip, lo6, 16U); memcpy(k_udp6.remote_ip, lo6, 16U);
    k_udp6.local_port = ports.udp6_conn_port; k_udp6.remote_port = ports.udp6_peer_port;
    assert_real_kernel_resolves(&k_udp6, expected_sid, "UDP6 connected ::1");

    /* Case H: UDP6 [::] dual-stack unconnected queried via IPv4 */
    product_linux_sock_diag_key_t k_udp6_dual = k_udp4;
    k_udp6_dual.local_port = ports.udp6_dual_port;
    k_udp6_dual.remote_port = 5353U;
    assert_real_kernel_resolves(&k_udp6_dual, expected_sid, "UDP6 [::] dual-stack unconnected");
  }

  /* Verify exe_map update invalidates cached tuple + Tier-1/Tier-2 and re-resolves cleanly. */
  {
    uint64_t reloaded_sid = sakamoto_subject_id_str("linux.app:real-kernel-reloaded");
    product_linux_exe_map_entry_t entry;
    memset(&entry, 0, sizeof(entry));
    snprintf(entry.exe_path, sizeof(entry.exe_path), "%s", self_exe);
    snprintf(entry.canonical_subject, sizeof(entry.canonical_subject), "linux.app:real-kernel-reloaded");
    entry.subject_id = reloaded_sid;
    assert(product_linux_sock_diag_set_exe_map(&entry, 1U) == 0);
    /* Immediately after set_exe_map, cached tuple must be invalidated (MISS). */
    uint64_t sid_after = 0ULL;
    assert(product_linux_sock_diag_lookup(&k_udp4, 0ULL, &sid_after) == PRODUCT_LINUX_SOCK_DIAG_MISS);
    /* Re-enqueueing resolves against the updated exe_map! */
    assert_real_kernel_resolves(&k_udp4, reloaded_sid, "UDP4 after exe_map reload invalidation");
  }

  product_linux_sock_diag_stop();
  assert(product_linux_sock_diag_active() == 0);

  /* Verify discovered TSV was flushed with 16-hex SID + canonical subject. */
  {
    FILE *df = fopen(disc_file, "r");
    assert(df != NULL);
    char dbuf[4096];
    size_t dn = fread(dbuf, 1, sizeof(dbuf) - 1U, df);
    fclose(df);
    dbuf[dn] = '\0';
    char expected_line[256];
    snprintf(expected_line, sizeof(expected_line), "%016llx\tlinux.app:real-kernel-probe\n",
             (unsigned long long)expected_sid);
    assert(strstr(dbuf, expected_line) != NULL);
  }

  char stop_byte = 1;
  ssize_t sw = write(p2c[1], &stop_byte, 1);
  (void)sw;
  close(p2c[1]);
  int wstatus = 0;
  assert(waitpid(child, &wstatus, 0) == child);
  assert(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);

  unsetenv("SAKAMOTO_LINUX_SOCK_DIAG_EXE_MAP");
  unsetenv("SAKAMOTO_LINUX_SOCK_DIAG_DISCOVERED");
  product_linux_sock_diag_reset_for_test();
}

static unsigned g_skm34_exe_map_hook_calls = 0U;
static void test_skm34_exe_map_hook(void *ctx) {
  unsigned *cnt = (unsigned *)ctx;
  if (cnt) (*cnt)++;
}

static void test_skm34_hardening_spoof_kernel_threads_and_exe_map_hook(void) {
  char tmp_dir[] = "/tmp/sakamoto-sock-skm34-XXXXXX";
  assert(mkdtemp(tmp_dir) != NULL);

  /* 1. C-P0-09 Priority 4: untrusted exe path (/tmp/firefox, /home/user/curl)
   * MUST NOT mint linux.app:<basename>; trusted /usr/bin/curl MUST succeed. */
  make_mock_proc_entry(tmp_dir, 4001U, "firefox", 100ULL,
                       "0::/user.slice/user-1000.slice/session-1.scope\n",
                       "/tmp/firefox", 81001ULL);
  make_mock_proc_entry(tmp_dir, 4002U, "curl", 200ULL,
                       "0::/user.slice/user-1000.slice/session-1.scope\n",
                       "/home/user/curl", 81002ULL);
  make_mock_proc_entry(tmp_dir, 4003U, "curl", 300ULL,
                       "0::/user.slice/user-1000.slice/session-1.scope\n",
                       "/usr/bin/curl", 81003ULL);

  /* 2. C-P0-09 Priority 1: spoofed /user.slice app-flatpak-* cgroup with
   * untrusted exe=/tmp/evil and no .flatpak-info MUST be rejected. */
  make_mock_proc_entry(tmp_dir, 4004U, "evil", 400ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-999.scope\n",
                       "/tmp/evil", 81004ULL);
  make_mock_proc_entry(tmp_dir, 4005U, "evil2", 500ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-org.gnome.Terminal-42.scope\n",
                       "/tmp/evil2", 81005ULL);

  /* 2. M-P0-4 Priority 1 spoofing via trusted system binary (/usr/bin/curl):
   * - /user.slice app-org.mozilla.firefox-1.scope MUST NOT mint firefox (falls back to curl)
   * - /user.slice snap.firefox.firefox-1.scope with /usr/bin/curl MUST NOT mint firefox (falls back to curl)
   * - /user.slice app-flatpak-org.mozilla.firefox-1.scope with fake substring mountinfo MUST NOT mint firefox
   * - Genuine Flatpak with >10 KiB mountinfo (beyond 8192B buffer) + matching root/.flatpak-info MUST succeed
   * - Flatpak whose root/.flatpak-info names a DIFFERENT app MUST be rejected! */
  make_mock_proc_entry(tmp_dir, 4006U, "curl", 600ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-org.mozilla.firefox-1.scope\n",
                       "/usr/bin/curl", 81006ULL);
  make_mock_proc_entry(tmp_dir, 4007U, "curl", 700ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "snap.firefox.firefox-1.scope\n",
                       "/usr/bin/curl", 81007ULL);
  make_mock_proc_entry(tmp_dir, 4008U, "curl", 800ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1.scope\n",
                       "/usr/bin/curl", 81008ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4008/mountinfo", tmp_dir);
    /* Substring trick: /tmp/evil/.flatpak-info is NOT mountpoint "/.flatpak-info". */
    write_text_file(p, "42 25 0:55 / /tmp/evil/.flatpak-info ro - tmpfs tmpfs rw\n");
  }
  make_mock_proc_entry(tmp_dir, 4009U, "firefox", 900ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-900.scope\n",
                       "/app/lib/firefox/firefox", 81009ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4009/mountinfo", tmp_dir);
    FILE *fp = fopen(p, "w");
    assert(fp != NULL);
    fprintf(fp, "25 1 0:25 / / ro,nosuid,nodev - tmpfs tmpfs rw\n");
    /* Write >10 KiB of padding mountinfo entries before the real /.flatpak-info mount. */
    for (unsigned i = 0; i < 180U; ++i) {
      fprintf(fp, "%u 1 0:%u / /mnt/pad-%03u rw,nosuid,nodev - tmpfs tmpfs rw\n",
              100U + i, 200U + i, i);
    }
    fprintf(fp, "999 25 0:99 / /.flatpak-info ro,nosuid,nodev - tmpfs tmpfs rw\n");
    fclose(fp);
    snprintf(p, sizeof(p), "%s/4009/root", tmp_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/4009/root/.flatpak-info", tmp_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\n");
  }
  make_mock_proc_entry(tmp_dir, 4010U, "evil", 1000ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1000.scope\n",
                       "/app/lib/evil/evil", 81010ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4010/mountinfo", tmp_dir);
    write_text_file(p,
                    "25 1 0:25 / / ro - tmpfs tmpfs rw\n"
                    "42 25 0:55 / /.flatpak-info ro - tmpfs tmpfs rw\n");
    snprintf(p, sizeof(p), "%s/4010/root", tmp_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/4010/root/.flatpak-info", tmp_dir);
    write_text_file(p, "[Application]\nname=org.evil.other\n");
  }
  /* R2-P0-3 (a): tmpfs mounted first at /.flatpak-info then shadowed by fuse.evil overmount -> MUST reject! */
  make_mock_proc_entry(tmp_dir, 4011U, "firefox", 1001ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1001.scope\n",
                       "/app/lib/firefox/firefox", 81011ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4011/mountinfo", tmp_dir);
    write_text_file(p,
                    "25 1 0:25 / / ro - tmpfs tmpfs rw\n"
                    "42 25 0:55 / /.flatpak-info ro - tmpfs tmpfs rw\n"
                    "43 42 0:56 / /.flatpak-info ro - fuse.evil evil rw\n");
    snprintf(p, sizeof(p), "%s/4011/root", tmp_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/4011/root/.flatpak-info", tmp_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\n");
  }
  /* R2-P0-3 (b): top-of-stack '/' mount is fuse.evil -> MUST reject! */
  make_mock_proc_entry(tmp_dir, 4012U, "firefox", 1002ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1002.scope\n",
                       "/app/lib/firefox/firefox", 81012ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4012/mountinfo", tmp_dir);
    write_text_file(p,
                    "25 1 0:25 / / ro - tmpfs tmpfs rw\n"
                    "26 25 0:26 / / rw - fuse.evil evil rw\n"
                    "42 26 0:55 / /.flatpak-info ro - tmpfs tmpfs rw\n");
    snprintf(p, sizeof(p), "%s/4012/root", tmp_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/4012/root/.flatpak-info", tmp_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\n");
  }
  /* R2-P0-3 (c): overlong mountinfo line (>1024B) pushing "- fuse.evil" past line buffer -> MUST fail closed! */
  make_mock_proc_entry(tmp_dir, 4013U, "firefox", 1003ULL,
                       "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
                       "app-flatpak-org.mozilla.firefox-1003.scope\n",
                       "/app/lib/firefox/firefox", 81013ULL);
  {
    char p[576];
    snprintf(p, sizeof(p), "%s/4013/mountinfo", tmp_dir);
    FILE *fp = fopen(p, "w");
    assert(fp != NULL);
    fprintf(fp, "25 1 0:25 / / ro - tmpfs tmpfs rw\n");
    fprintf(fp, "42 25 0:55 / /.flatpak-info ro,");
    for (unsigned i = 0; i < 1100U; ++i) fputc('x', fp);
    fprintf(fp, " - fuse.evil evil rw\n");
    fclose(fp);
    snprintf(p, sizeof(p), "%s/4013/root", tmp_dir);
    assert(mkdir(p, 0755) == 0);
    snprintf(p, sizeof(p), "%s/4013/root/.flatpak-info", tmp_dir);
    write_text_file(p, "[Application]\nname=org.mozilla.firefox\n");
  }

  /* 3. C-P0-09 Kernel-thread flood (>300 kernel threads without /proc/<pid>/exe)
   * MUST NOT exhaust the /proc scan budget before finding PID 4003. */
  for (uint32_t kpid = 10U; kpid < 340U; ++kpid) {
    char pdir[512];
    snprintf(pdir, sizeof(pdir), "%s/%u", tmp_dir, kpid);
    mkdir(pdir, 0755);
  }

  product_linux_sock_diag_reset_for_test();
  product_linux_sock_diag_test_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.query_socket = mock_netlink_query;
  cfg.proc_root = tmp_dir;
  product_linux_sock_diag_configure_for_test(&cfg);

  uint64_t sid = 0ULL;
  char canon[128] = {0};
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4001, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4002, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4004, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4005, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4003, canon, sizeof(canon), &sid) == 1);
  assert(strcmp(canon, "linux.app:curl") == 0);
  /* M-P0-4 assertions: /usr/bin/curl in forged scopes MUST NOT mint firefox! */
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4006, canon, sizeof(canon), &sid) == 1);
  assert(strcmp(canon, "linux.app:curl") == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4007, canon, sizeof(canon), &sid) == 1);
  assert(strcmp(canon, "linux.app:curl") == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4008, canon, sizeof(canon), &sid) == 1);
  assert(strcmp(canon, "linux.app:curl") == 0);
  /* Genuine Flatpak with >10 KiB mountinfo + matching .flatpak-info MUST succeed. */
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4009, canon, sizeof(canon), &sid) == 1);
  assert(strcmp(canon, "linux.app:org.mozilla.firefox") == 0);
  /* Flatpak with mismatched .flatpak-info app name MUST be rejected. */
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4010, canon, sizeof(canon), &sid) == 0);
  /* R2-P0-3: FUSE overmount on /.flatpak-info, FUSE on '/', and overlong mountinfo line MUST all be rejected! */
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4011, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4012, canon, sizeof(canon), &sid) == 0);
  assert(product_linux_sock_diag_attribute_proc_for_test(tmp_dir, 4013, canon, sizeof(canon), &sid) == 0);

  /* Resolve socket owned by PID 4003 past 330 kernel threads. */
  product_linux_sock_diag_key_t k;
  memset(&k, 0, sizeof(k));
  k.ip_family = 4U; k.protocol = IPPROTO_TCP;
  k.local_ip[0] = 10; k.local_ip[3] = 2; k.local_port = 55001U;
  k.remote_ip[0] = 93; k.remote_ip[3] = 184; k.remote_port = 443U;
  k.uid = (uint32_t)getuid();
  g_mock_diag.should_hit = 1;
  g_mock_diag.uid = k.uid;
  g_mock_diag.cookie = 0xfeedfaceULL;
  g_mock_diag.inode = 81003ULL;
  sid = 0ULL;
  assert(product_linux_sock_diag_resolve_sync_for_test(&k, 9000000ULL, &sid, canon, sizeof(canon)) == 1);
  assert(sid == sakamoto_subject_id_str("linux.app:curl"));

  /* 4. C-P1-05: exe_map refresh MUST invoke registered ct-fastpath swap hook. */
  g_skm34_exe_map_hook_calls = 0U;
  product_linux_sock_diag_set_exe_map_hook(test_skm34_exe_map_hook, &g_skm34_exe_map_hook_calls);
  product_linux_exe_map_entry_t ent;
  memset(&ent, 0, sizeof(ent));
  snprintf(ent.exe_path, sizeof(ent.exe_path), "/usr/bin/custom-app");
  snprintf(ent.canonical_subject, sizeof(ent.canonical_subject), "linux.app:custom-app");
  ent.subject_id = sakamoto_subject_id_str(ent.canonical_subject);
  assert(product_linux_sock_diag_set_exe_map(&ent, 1U) == 0);
  assert(g_skm34_exe_map_hook_calls == 1U);
  product_linux_sock_diag_set_exe_map_hook(NULL, NULL);

  /* 5. C-P1-03 (Spec P2-1): TCP exact 5-tuple mask excludes TCP_TIME_WAIT (6)
   *    and TCP_NEW_SYN_RECV (12), and includes TCP_ESTABLISHED (1). */
  {
    uint32_t tcp_mask = product_linux_sock_diag_tcp_exact_states_mask_for_test();
    assert((tcp_mask & (1U << 6)) == 0U);  /* TCP_TIME_WAIT excluded */
    assert((tcp_mask & (1U << 12)) == 0U); /* TCP_NEW_SYN_RECV excluded */
    assert((tcp_mask & (1U << 1)) != 0U);  /* TCP_ESTABLISHED included */
  }

  char rm_cmd[600];
  snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", tmp_dir);
  assert(system(rm_cmd) == 0);
  product_linux_sock_diag_reset_for_test();
}

typedef struct {
  int exact_calls;
  int listen_calls;
  uint32_t uid;
  uint32_t listen_inode;
} minisock_fallback_ctx_t;

static int mock_minisock_zero_inode_fallback_query(
    void *ctx, const product_linux_sock_diag_key_t *key,
    uint32_t *out_uid, uint64_t *out_cookie, uint32_t *out_inode) {
  minisock_fallback_ctx_t *m = (minisock_fallback_ctx_t *)ctx;
  if (key->reserved == 0U) {
    /* Exact 5-tuple probe: simulate minisock returning rc==0 with inode==0! */
    m->exact_calls++;
    *out_uid = m->uid;
    *out_cookie = 0x1111222233334444ULL;
    *out_inode = 0U;
    return 0;
  }
  /* TCP_LISTEN fallback probe: remote_ip/remote_port must be zeroed. */
  m->listen_calls++;
  assert(key->remote_port == 0U);
  static const uint8_t zero16[16] = {0};
  assert(memcmp(key->remote_ip, zero16, 16U) == 0);
  *out_uid = m->uid;
  *out_cookie = 0x5555666677778888ULL;
  *out_inode = m->listen_inode;
  return 0;
}

static void test_c_p1_03_minisock_zero_inode_falls_back_to_tcp_listen(void) {
  char tmp_dir[] = "/tmp/sakamoto-sock-minisock-XXXXXX";
  assert(mkdtemp(tmp_dir) != NULL);
  uint32_t my_uid = (uint32_t)getuid();
  make_mock_proc_entry(tmp_dir, 5001U, "nginx", 5555ULL,
                       "0::/system.slice/nginx.service\n",
                       "/usr/sbin/nginx", 91001ULL);

  minisock_fallback_ctx_t mctx = {
    .exact_calls = 0, .listen_calls = 0, .uid = my_uid, .listen_inode = 91001U
  };
  product_linux_sock_diag_reset_for_test();
  product_linux_sock_diag_test_config_t cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.query_socket = mock_minisock_zero_inode_fallback_query;
  cfg.ctx = &mctx;
  cfg.proc_root = tmp_dir;
  product_linux_sock_diag_configure_for_test(&cfg);

  product_linux_sock_diag_key_t k;
  memset(&k, 0, sizeof(k));
  k.ip_family = 4U; k.protocol = IPPROTO_TCP;
  k.local_ip[0] = 10; k.local_ip[3] = 2; k.local_port = 8080U;
  k.remote_ip[0] = 198; k.remote_ip[1] = 51; k.remote_ip[2] = 100; k.remote_ip[3] = 9;
  k.remote_port = 51234U;
  k.uid = UINT32_MAX; /* Inbound SYN has unknown UID */

  uint64_t sid = 0ULL;
  char canon[128] = {0};
  assert(product_linux_sock_diag_resolve_sync_for_test(&k, 1000000ULL, &sid, canon, sizeof(canon)) == 1);
  assert(mctx.exact_calls == 1 && mctx.listen_calls == 1);
  assert(strcmp(canon, "linux.svc:nginx.service") == 0);
  assert(sid == sakamoto_subject_id_str("linux.svc:nginx.service"));

  char rm_cmd[600];
  snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", tmp_dir);
  assert(system(rm_cmd) == 0);
  product_linux_sock_diag_reset_for_test();
}

int main(void) {
  test_mock_proc_and_sock_diag_engine();
  test_concurrent_seqlock_zero_tearing();
  test_flow_upgrade_dual_subject_and_ct_fastpath_deferral();
  test_r1_env_tsv_cgroup_and_dual_stack_fallbacks();
  test_forward_gateway_domain_l7_and_scope();
  test_skm34_hardening_spoof_kernel_threads_and_exe_map_hook();
  test_c_p1_03_minisock_zero_inode_falls_back_to_tcp_listen();
  test_real_kernel_netlink_sock_diag_zero_mock();
  puts("product_linux_sock_diag_test: PASS");
  return 0;
}
