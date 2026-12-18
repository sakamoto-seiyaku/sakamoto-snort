/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include "product_runtime_topology.h"

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
protocol_maps (void)
{
  const uint32_t pixel[] = {160, 160, 160, 498};
  const char *split = "SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT";
  const char *weights = "SAKAMOTO_PRODUCT_OWNER_WEIGHTS";
  const char *udp_cap = "SAKAMOTO_PRODUCT_UDP_LUT_CAP";
  product_runtime_owner_map_t map, unified;
  assert (!unsetenv (weights) && !unsetenv (split) && !unsetenv (udp_cap));
  product_runtime_topology_map_capacities (&map, 4, pixel, PRODUCT_TOPOLOGY_VPN);
  assert (map.weighted && !map.tcp_weighted && map.weight[3] == 480);
  unsigned tcp[4] = {0}, udp[4] = {0};
  for (unsigned slot = 0; slot < PRODUCT_OWNER_LUT_SIZE; ++slot)
    {
      assert (map.tcp_lut[slot] == slot % 4 && map.default_lut[slot] < 4);
      ++tcp[map.tcp_lut[slot]];
      ++udp[map.default_lut[slot]];
    }
  const unsigned expected_udp[4] = {11, 11, 10, 32};
  for (unsigned i = 0; i < 4; ++i)
    assert (tcp[i] == 16 && udp[i] == expected_udp[i] && udp[i] == map.slots[i]);

  assert (!setenv (udp_cap, "2", 1));
  product_runtime_topology_map_capacities (&map, 4, pixel, PRODUCT_TOPOLOGY_VPN);
  assert (map.weighted && !map.tcp_weighted && map.weight[3] == 320);
  for (unsigned i = 0; i < 4; ++i)
    assert (map.slots[i] == (i == 3 ? 25U : 13U));
  assert (!unsetenv (udp_cap));

  product_runtime_topology_map_capacities (&unified, 4, pixel, PRODUCT_TOPOLOGY_ROOT);
  assert (unified.weight[3] == 200 && unified.slots[3] == 19);
  assert (!setenv (split, "0", 1));
  product_runtime_topology_map_capacities (&map, 4, pixel, PRODUCT_TOPOLOGY_VPN);
  assert (!memcmp (&map, &unified, sizeof (map)));
  assert (map.tcp_weighted && !memcmp (map.tcp_lut, map.default_lut, PRODUCT_OWNER_LUT_SIZE));
  for (unsigned i = 0; i < 3; ++i) assert (map.slots[i] == 15);

  assert (!setenv (split, "1", 1) && !setenv (weights, "1,1,1,5", 1));
  product_runtime_topology_map_capacities (&map, 4, pixel, PRODUCT_TOPOLOGY_VPN);
  assert (map.tcp_weighted && map.slots[3] == 40 && map.weight[3] == 5);
  assert (!memcmp (map.tcp_lut, map.default_lut, PRODUCT_OWNER_LUT_SIZE));
  assert (!unsetenv (split) && !unsetenv (weights));
}

typedef struct {
  int has_cap;
  uint32_t cap[8];
  uint32_t freq[8];
} fake_soc_t;

static int
fake_soc_reader (uint32_t cpu, const char *attr, uint32_t *out, void *ctx)
{
  const fake_soc_t *s = (const fake_soc_t *) ctx;
  if (cpu >= 8) return 0;
  if (!strcmp (attr, "cpu_capacity"))
    {
      if (!s->has_cap) return 0;
      *out = s->cap[cpu];
      return 1;
    }
  if (!strcmp (attr, "cpufreq/cpuinfo_max_freq"))
    {
      *out = s->freq[cpu];
      return 1;
    }
  return 0;
}

int main (void)
{
  protocol_maps ();
  product_runtime_owner_map_t map;
  assert (!setenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS", "4,4,4,5", 1));
  product_runtime_topology_owner_map (&map, 4, NULL, PRODUCT_TOPOLOGY_VPN);
  assert (map.weighted && map.slots[0] == 15 && map.slots[1] == 15 &&
          map.slots[2] == 15 && map.slots[3] == 19);
  const char *arms[] = { "14,14,14,22", "13,13,13,25" };
  for (unsigned i = 0; i < 2; ++i)
    {
      assert (!setenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS", arms[i], 1));
      product_runtime_topology_owner_map (&map, 4, NULL, PRODUCT_TOPOLOGY_VPN);
      assert (map.tcp_weighted && !memcmp (map.tcp_lut, map.default_lut, PRODUCT_OWNER_LUT_SIZE));
      assert (map.weighted && map.slots[3] == 22 + 3 * i);
      for (unsigned j = 0; j < 3; ++j) assert (map.slots[j] == 14 - i);
    }
  assert (!setenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS", "1,1,1,1", 1));
  product_runtime_topology_owner_map (&map, 4, NULL, PRODUCT_TOPOLOGY_VPN);
  assert (!map.weighted);
  for (unsigned i = 0; i < 4; ++i) assert (map.slots[i] == 16);
  assert (!unsetenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS"));
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN).owner_count);
  assert (setenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID", "3", 1) == 0);
  product_runtime_topology_t root =
    product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT);
  product_runtime_topology_t vpn =
    product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN);
  assert (root.owner_count == 2 && root.vpp_worker_count == 2);
  assert (root.tun_io_worker == UINT32_MAX);
  assert (vpn.owner_count == 2 && vpn.vpp_worker_count == 3);
  assert (vpn.tun_io_worker == 2);
  assert (!product_runtime_topology_is_owner (vpn, vpn.tun_io_worker));
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 2));
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, 3));
  assert (!product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 3));
  assert (!product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, 1));

  product_runtime_topology_t dedicated_one = { 1, 2, 1 };
  product_runtime_topology_t dedicated_three = { 3, 4, 3 };
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN,
                                          dedicated_one, 2));
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN,
                                          dedicated_three, 4));
  assert (!product_runtime_topology_is_owner (dedicated_three,
                                               dedicated_three.tun_io_worker));
  assert (!product_runtime_topology_valid (
    PRODUCT_TOPOLOGY_VPN, (product_runtime_topology_t) { 3, 3, 0 }, 3));
  assert (!product_runtime_topology_valid (
    PRODUCT_TOPOLOGY_VPN, (product_runtime_topology_t) { 3, 4, 2 }, 4));
  assert (!product_runtime_topology_valid (
    PRODUCT_TOPOLOGY_VPN, (product_runtime_topology_t) { 3, 4, UINT32_MAX },
    4));
  assert (!product_runtime_topology_valid (
    PRODUCT_TOPOLOGY_ROOT, (product_runtime_topology_t) { 3, 4, UINT32_MAX },
    4));
  assert (!product_runtime_topology_valid (
    (product_runtime_topology_profile_t) 99,
    product_runtime_topology_current ((product_runtime_topology_profile_t) 99),
    2));
  assert (product_runtime_topology_current (PRODUCT_TOPOLOGY_INVALID)
            .tun_io_worker == UINT32_MAX);
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "1", 1) == 0);
  root = product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT);
  assert (root.owner_count == 1 && root.vpp_worker_count == 1);
  assert (root.tun_io_worker == UINT32_MAX);
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 1));
  assert (!product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 2));
  vpn = product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN);
  assert (vpn.owner_count == 1 && vpn.vpp_worker_count == 2
          && vpn.tun_io_worker == 1);
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, 2));
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "3", 1) == 0);
  root = product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT);
  assert (root.owner_count == 3 && root.vpp_worker_count == 3);
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 3));
  vpn = product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN);
  assert (vpn.owner_count == 3 && vpn.vpp_worker_count == 4 && vpn.tun_io_worker == 3);
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, 4));
  assert (!product_runtime_topology_valid (PRODUCT_TOPOLOGY_ROOT, root, 2));
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "61", 1) == 0);
  vpn = product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN);
  assert (vpn.owner_count == 61 && vpn.vpp_worker_count == 62);
  assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, 62));
  assert (!product_runtime_topology_valid (
    PRODUCT_TOPOLOGY_VPN, (product_runtime_topology_t) { 62, 63, 62 }, 63));
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "62", 1) == 0);
  assert (product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT).owner_count == 62);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN).owner_count);
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "63", 1) == 0);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT).owner_count);
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "01", 1) == 0);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT).owner_count);
  assert (setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", "+3", 1) == 0);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT).owner_count);
  assert (unsetenv ("SAKAMOTO_PRODUCT_OWNER_COUNT") == 0);
  assert (unsetenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID") == 0);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN).owner_count);
  assert (setenv ("SAKAMOTO_PRODUCT_TUN_IO_CPU_ID", "03", 1) == 0);
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN).owner_count);
  assert (!setenv ("SAKAMOTO_PRODUCT_LINUX_TUN_MULTI_QUEUE", "1", 1));
  assert (!product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, dedicated_one, 2));
  for (int i = 1; i <= 5; ++i) {
    char count[] = {(char) ('0' + i), 0};
    assert (!setenv ("SAKAMOTO_PRODUCT_OWNER_COUNT", count, 1));
    vpn = product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN);
    assert (vpn.tun_io_worker == UINT32_MAX);
    assert (product_runtime_topology_valid (PRODUCT_TOPOLOGY_VPN, vpn, i) == (i <= 4));
    assert (product_runtime_topology_current (PRODUCT_TOPOLOGY_ROOT).owner_count == (unsigned)i);
  }
  assert (!setenv ("SAKAMOTO_PRODUCT_LINUX_TUN_MULTI_QUEUE", "yes", 1));
  assert (!product_runtime_topology_current (PRODUCT_TOPOLOGY_VPN).owner_count);
  {
    int32_t self = (int32_t) getpid ();
    int32_t owners[2] = { self, self };
    uint64_t mask = product_runtime_topology_owner_local_return_mask (2, owners, self);
    assert (mask == 0x3ULL);
    assert (product_runtime_topology_owner_local_return_mask (0, owners, self) == 0ULL);
    assert (product_runtime_topology_owner_local_return_mask (2, NULL, self) == 0x3ULL);
  }
  {
    /* Non-tautological cluster mask tests (P2-3 + P2-4):
     * CPUs 0..3 = LITTLE (cap 300, max_freq 2000000),
     * CPUs 4..5 = MID    (cap 650, max_freq 2000000 — same max_freq to prove no fallback!),
     * CPUs 6..7 = BIG    (cap 1024, max_freq 2800000). */
    fake_soc_t soc = {
      .has_cap = 1,
      .cap  = { 300, 300, 300, 300, 650, 650, 1024, 1024 },
      .freq = { 2000000, 2000000, 2000000, 2000000, 2000000, 2000000, 2800000, 2800000 },
    };
    uint64_t homo_owners[3] = { (1ULL<<0)|(1ULL<<1), (1ULL<<4)|(1ULL<<5), (1ULL<<6)|(1ULL<<7) };
    uint64_t m1 = product_runtime_topology_owner_local_return_mask_eval (
      3, homo_owners, (1ULL<<4)|(1ULL<<5), fake_soc_reader, &soc);
    assert (m1 == 0x6ULL);
    uint64_t hetero_owners[3] = { (1ULL<<0)|(1ULL<<4), (1ULL<<4)|(1ULL<<5), (1ULL<<6)|(1ULL<<7) };
    uint64_t m2 = product_runtime_topology_owner_local_return_mask_eval (
      3, hetero_owners, (1ULL<<6)|(1ULL<<7), fake_soc_reader, &soc);
    assert (m2 == 0x7ULL);
    soc.has_cap = 0;
    uint64_t fb_owners[2] = { (1ULL<<0)|(1ULL<<1), (1ULL<<6)|(1ULL<<7) };
    uint64_t m3 = product_runtime_topology_owner_local_return_mask_eval (
      2, fb_owners, (1ULL<<6)|(1ULL<<7), fake_soc_reader, &soc);
    assert (m3 == 0x2ULL);
  }
  {
    /* Stateless capacity-weighted TCP LUT opt-in (SAKAMOTO_PRODUCT_TCP_LUT_CAP). */
    assert (unsetenv ("SAKAMOTO_PRODUCT_OWNER_WEIGHTS") == 0);
    assert (unsetenv ("SAKAMOTO_PRODUCT_PROTO_SPLIT_LUT") == 0);
    assert (unsetenv ("SAKAMOTO_PRODUCT_UDP_LUT_CAP") == 0);
    uint32_t pixel6a_caps[4] = { 150, 150, 150, 512 };
    product_runtime_owner_map_t map;

    /* Default (unset): UDP weighted 3x, TCP uniform 16/16/16/16. */
    assert (unsetenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP") == 0);
    product_runtime_topology_map_capacities (&map, 4, pixel6a_caps, PRODUCT_TOPOLOGY_VPN);
    assert (map.weighted == 1 && map.tcp_weighted == 0);
    uint32_t tcp_counts[4] = { 0 };
    for (uint32_t s = 0; s < PRODUCT_OWNER_LUT_SIZE; ++s) ++tcp_counts[map.tcp_lut[s]];
    assert (tcp_counts[0] == 16 && tcp_counts[1] == 16 && tcp_counts[2] == 16 && tcp_counts[3] == 16);

    /* Opt-in CAP=2: UDP stays 3x (11/11/10/32), TCP shifts deterministically to 2x (13/13/13/25). */
    assert (setenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP", "2", 1) == 0);
    product_runtime_topology_map_capacities (&map, 4, pixel6a_caps, PRODUCT_TOPOLOGY_VPN);
    assert (map.weighted == 1 && map.tcp_weighted == 1);
    uint32_t tcp2[4] = { 0 }, udp2[4] = { 0 };
    for (uint32_t s = 0; s < PRODUCT_OWNER_LUT_SIZE; ++s) {
      ++tcp2[map.tcp_lut[s]];
      ++udp2[map.default_lut[s]];
    }
    assert (udp2[0] == 11 && udp2[1] == 11 && udp2[2] == 10 && udp2[3] == 32);
    assert (tcp2[0] == 13 && tcp2[1] == 13 && tcp2[2] == 13 && tcp2[3] == 25);

    /* Opt-in CAP=3: TCP matches 3x capacity distribution (11/11/10/32). */
    assert (setenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP", "3", 1) == 0);
    product_runtime_topology_map_capacities (&map, 4, pixel6a_caps, PRODUCT_TOPOLOGY_VPN);
    assert (map.tcp_weighted == 1);
    uint32_t tcp3[4] = { 0 };
    for (uint32_t s = 0; s < PRODUCT_OWNER_LUT_SIZE; ++s) ++tcp3[map.tcp_lut[s]];
    assert (tcp3[0] == 11 && tcp3[1] == 11 && tcp3[2] == 10 && tcp3[3] == 32);

    /* Invalid value falls back safely to uniform TCP LUT. */
    assert (setenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP", "9", 1) == 0);
    product_runtime_topology_map_capacities (&map, 4, pixel6a_caps, PRODUCT_TOPOLOGY_VPN);
    assert (map.tcp_weighted == 0);
    assert (unsetenv ("SAKAMOTO_PRODUCT_TCP_LUT_CAP") == 0);
  }
  return 0;
}
