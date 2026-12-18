/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L

#include "product_platform_caps.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__linux__) || defined(__ANDROID__)
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/utsname.h>
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
#endif

#if defined(__aarch64__) && (defined(__linux__) || defined(__ANDROID__))
#include <sys/auxv.h>
#ifndef HWCAP_AES
#define HWCAP_AES (1UL << 3)
#endif
#ifndef HWCAP_PMULL
#define HWCAP_PMULL (1UL << 4)
#endif
#ifndef HWCAP_SHA2
#define HWCAP_SHA2 (1UL << 6)
#endif
#ifndef HWCAP_CRC32
#define HWCAP_CRC32 (1UL << 7)
#endif
#ifndef HWCAP_ATOMICS
#define HWCAP_ATOMICS (1UL << 8)
#endif
#ifndef HWCAP2_SVE2
#define HWCAP2_SVE2 (1UL << 1)
#endif
#endif

#if defined(__x86_64__)
#include <cpuid.h>
#endif

static pthread_once_t product_platform_caps_once = PTHREAD_ONCE_INIT;
static product_platform_caps_t product_platform_caps_cached;

static uint64_t
probe_isa_mask (uint8_t *arch_out)
{
  uint64_t mask = 0;
  *arch_out = 0;

#if defined(__aarch64__)
  *arch_out = 1;
  mask |= PRODUCT_CAP_ISA_NEON;
#if defined(__linux__) || defined(__ANDROID__)
  unsigned long hwcap = getauxval (AT_HWCAP);
  unsigned long hwcap2 = getauxval (AT_HWCAP2);
  if (hwcap & HWCAP_CRC32)
    mask |= PRODUCT_CAP_ISA_CRC32;
  if (hwcap & HWCAP_PMULL)
    mask |= PRODUCT_CAP_ISA_PMULL;
  if (hwcap & HWCAP_AES)
    mask |= PRODUCT_CAP_ISA_AES;
  if (hwcap & HWCAP_SHA2)
    mask |= PRODUCT_CAP_ISA_SHA2;
  if (hwcap & HWCAP_ATOMICS)
    mask |= PRODUCT_CAP_ISA_ATOMICS;
  if (hwcap2 & HWCAP2_SVE2)
    mask |= PRODUCT_CAP_ISA_SVE2;
#endif
#elif defined(__x86_64__)
  *arch_out = 2;
  mask |= PRODUCT_CAP_ISA_SSE2;
  unsigned int max_leaf = __get_cpuid_max (0, NULL);
  unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
  if (max_leaf >= 1 && __get_cpuid (1, &eax, &ebx, &ecx, &edx))
    {
      if (ecx & (1U << 20))
        mask |= PRODUCT_CAP_ISA_SSE42;
      if (ecx & (1U << 1))
        mask |= PRODUCT_CAP_ISA_PCLMUL;
      if (ecx & (1U << 25))
        mask |= PRODUCT_CAP_ISA_AESNI;
      int osxsave = (ecx & (1U << 27)) != 0;
      int avx = (ecx & (1U << 28)) != 0;
      int avx_ok = 0;
      if (osxsave && avx)
        {
          unsigned int xcr0_lo = 0, xcr0_hi = 0;
          __asm__ __volatile__ (".byte 0x0f, 0x01, 0xd0"
                                : "=a" (xcr0_lo), "=d" (xcr0_hi)
                                : "c" (0U));
          (void) xcr0_hi;
          avx_ok = (xcr0_lo & 0x6U) == 0x6U;
        }
      if (max_leaf >= 7 && __get_cpuid_count (7, 0, &eax, &ebx, &ecx, &edx))
        {
          if (avx_ok && (ebx & (1U << 5)))
            mask |= PRODUCT_CAP_ISA_AVX2;
          if (ebx & (1U << 8))
            mask |= PRODUCT_CAP_ISA_BMI2;
          if (ebx & (1U << 19))
            mask |= PRODUCT_CAP_ISA_ADX;
        }
    }
#endif
  return mask;
}

static int
probe_nf_tables_kernel (void)
{
#if defined(__linux__) || defined(__ANDROID__)
  if (access ("/sys/module/nf_tables", F_OK) == 0)
    return 1;
  int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
  if (fd < 0)
    return 0;
  struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
  (void) setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof (tv));
  struct sockaddr_nl dst;
  memset (&dst, 0, sizeof (dst));
  dst.nl_family = AF_NETLINK;
  struct
  {
    struct nlmsghdr nlh;
    struct nfgenmsg nfg;
  } req;
  memset (&req, 0, sizeof (req));
  req.nlh.nlmsg_len = sizeof (req);
  req.nlh.nlmsg_type = (uint16_t) ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETGEN);
  req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  req.nlh.nlmsg_seq = 1U;
  req.nfg.nfgen_family = AF_UNSPEC;
  req.nfg.version = NFNETLINK_V0;

  int present = 0;
  ssize_t sent;
  do
    {
      sent = sendto (fd, &req, sizeof (req), 0,
                     (const struct sockaddr *) &dst, sizeof (dst));
    }
  while (sent < 0 && errno == EINTR);
  if (sent == (ssize_t) sizeof (req))
    {
      char reply[256];
      ssize_t n;
      do
        {
          n = recv (fd, reply, sizeof (reply), 0);
        }
      while (n < 0 && errno == EINTR);
      if (n >= (ssize_t) sizeof (struct nlmsghdr))
        {
          const struct nlmsghdr *nlh = (const struct nlmsghdr *) (const void *) reply;
          const uint16_t expected_newgen =
            (uint16_t) ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN);
          if (nlh->nlmsg_type == NLMSG_ERROR &&
              n >= (ssize_t) (sizeof (struct nlmsghdr) + sizeof (struct nlmsgerr)))
            {
              const struct nlmsgerr *err =
                (const struct nlmsgerr *) (const void *) (reply + sizeof (struct nlmsghdr));
              int code = err->error < 0 ? -err->error : err->error;
              /* 0 = ACK, EPERM/EACCES = subsystem exists but unprivileged. */
              if (code == 0 || code == EPERM || code == EACCES)
                present = 1;
            }
          else if (nlh->nlmsg_type == expected_newgen)
            {
              present = 1;
            }
        }
    }
  close (fd);
  return present;
#else
  return 0;
#endif
}

static int
probe_uclamp_kernel (void)
{
#if defined(__linux__) || defined(__ANDROID__)
  return access ("/proc/sys/kernel/sched_util_clamp_min", F_OK) == 0;
#else
  return 0;
#endif
}

static int
probe_conntrack_acct (void)
{
#if defined(__linux__) || defined(__ANDROID__)
  FILE *fp = fopen ("/proc/sys/net/netfilter/nf_conntrack_acct", "r");
  if (!fp)
    return 0;
  char ch = 0;
  int enabled = (fread (&ch, 1, 1, fp) == 1 && ch == '1');
  fclose (fp);
  return enabled;
#else
  return 0;
#endif
}

static void
probe_kernel_version (uint32_t *major_out, uint32_t *minor_out)
{
  *major_out = 0;
  *minor_out = 0;
#if defined(__linux__) || defined(__ANDROID__)
  struct utsname uts;
  if (uname (&uts) != 0)
    return;
  char *end = NULL;
  unsigned long maj = strtoul (uts.release, &end, 10);
  if (end && end != uts.release)
    {
      *major_out = (uint32_t) maj;
      if (*end == '.')
        {
          char *end2 = NULL;
          unsigned long min = strtoul (end + 1, &end2, 10);
          if (end2 && end2 != end + 1)
            *minor_out = (uint32_t) min;
        }
    }
#endif
}

static int
kernel_at_least (uint32_t major, uint32_t minor, uint32_t req_major, uint32_t req_minor)
{
  return major > req_major || (major == req_major && minor >= req_minor);
}

void
product_platform_caps_probe (product_platform_caps_t *out,
                             const char *force_mask_env)
{
  if (!out)
    return;
  memset (out, 0, sizeof (*out));

#ifdef __ANDROID__
  out->is_android = 1;
#endif
  long ps = sysconf (_SC_PAGESIZE);
  out->page_size = (ps >= 4096L && ps <= 1048576L) ? (uint32_t) ps : 4096U;

  out->raw_isa_mask = probe_isa_mask (&out->arch_id);
  out->isa_mask = out->raw_isa_mask;

  if (force_mask_env && *force_mask_env
      && (unsigned char) force_mask_env[0] >= '0'
      && (unsigned char) force_mask_env[0] <= '9')
    {
      char *end = NULL;
      errno = 0;
      unsigned long long parsed = strtoull (force_mask_env, &end, 0);
      if (errno == 0 && end && end != force_mask_env && *end == '\0')
        {
          out->forced_mask_applied = 1;
          out->forced_mask = (uint64_t) parsed;
          out->isa_mask &= out->forced_mask;
        }
    }

  probe_kernel_version (&out->kernel_major, &out->kernel_minor);
  if (probe_nf_tables_kernel ())
    out->kernel_mask |= PRODUCT_CAP_KERN_NF_TABLES;
  if (probe_conntrack_acct ())
    out->kernel_mask |= PRODUCT_CAP_KERN_CONNTRACK_ACCT;
  /* Diagnostic pre-flight hints for Linux TUN offload; actual TX offload
   * enablement is always governed by live ioctl(TUNSETOFFLOAD) negotiation. */
  if (!out->is_android && access ("/dev/net/tun", F_OK) == 0)
    {
      if (kernel_at_least (out->kernel_major, out->kernel_minor, 4, 19))
        out->kernel_mask |= PRODUCT_CAP_KERN_TUN_VNET_HDR;
      if (kernel_at_least (out->kernel_major, out->kernel_minor, 6, 2))
        out->kernel_mask |= PRODUCT_CAP_KERN_TUN_USO;
    }
  if (probe_uclamp_kernel ())
    out->kernel_mask |= PRODUCT_CAP_KERN_UCLAMP;
}

static void
caps_once_init (void)
{
  product_platform_caps_probe (&product_platform_caps_cached,
                               getenv ("SAKAMOTO_FORCE_CAP_MASK"));
}

void
product_platform_caps_init (void)
{
  (void) pthread_once (&product_platform_caps_once, caps_once_init);
}

const product_platform_caps_t *
product_platform_caps_get (void)
{
  product_platform_caps_init ();
  return &product_platform_caps_cached;
}

static void
append_flag (char *buf, size_t cap, size_t *pos, const char *name)
{
  if (!buf || cap == 0 || *pos + 1 >= cap)
    return;
  if (*pos > 0 && buf[*pos - 1] != '=')
    {
      buf[(*pos)++] = ',';
      if (*pos + 1 >= cap)
        {
          buf[*pos] = '\0';
          return;
        }
    }
  int n = snprintf (buf + *pos, cap - *pos, "%s", name);
  if (n > 0)
    *pos += (size_t) n < (cap - *pos) ? (size_t) n : (cap - *pos - 1);
}

size_t
product_platform_caps_format (const product_platform_caps_t *caps,
                              char *buf, size_t cap)
{
  if (!caps || !buf || cap == 0)
    return 0;
  const char *arch = caps->arch_id == 1 ? "aarch64"
                   : caps->arch_id == 2 ? "x86_64"
                   : "other";
  int n = snprintf (buf, cap,
                    "arch=%s android=%u kernel=%u.%u page_size=%u "
                    "isa_mask=0x%llx raw_isa_mask=0x%llx forced=%u "
                    "kernel_mask=0x%llx isa=",
                    arch, (unsigned) caps->is_android,
                    (unsigned) caps->kernel_major,
                    (unsigned) caps->kernel_minor,
                    (unsigned) caps->page_size,
                    (unsigned long long) caps->isa_mask,
                    (unsigned long long) caps->raw_isa_mask,
                    (unsigned) caps->forced_mask_applied,
                    (unsigned long long) caps->kernel_mask);
  if (n < 0)
    {
      buf[0] = '\0';
      return 0;
    }
  size_t pos = (size_t) n < cap ? (size_t) n : (cap - 1);
  if (caps->isa_mask == 0)
    {
      append_flag (buf, cap, &pos, "scalar");
    }
  else
    {
      if (caps->isa_mask & PRODUCT_CAP_ISA_NEON) append_flag (buf, cap, &pos, "neon");
      if (caps->isa_mask & PRODUCT_CAP_ISA_CRC32) append_flag (buf, cap, &pos, "crc32");
      if (caps->isa_mask & PRODUCT_CAP_ISA_PMULL) append_flag (buf, cap, &pos, "pmull");
      if (caps->isa_mask & PRODUCT_CAP_ISA_AES) append_flag (buf, cap, &pos, "aes");
      if (caps->isa_mask & PRODUCT_CAP_ISA_SHA2) append_flag (buf, cap, &pos, "sha2");
      if (caps->isa_mask & PRODUCT_CAP_ISA_ATOMICS) append_flag (buf, cap, &pos, "atomics");
      if (caps->isa_mask & PRODUCT_CAP_ISA_SVE2) append_flag (buf, cap, &pos, "sve2");
      if (caps->isa_mask & PRODUCT_CAP_ISA_SSE2) append_flag (buf, cap, &pos, "sse2");
      if (caps->isa_mask & PRODUCT_CAP_ISA_SSE42) append_flag (buf, cap, &pos, "sse42");
      if (caps->isa_mask & PRODUCT_CAP_ISA_PCLMUL) append_flag (buf, cap, &pos, "pclmul");
      if (caps->isa_mask & PRODUCT_CAP_ISA_AVX2) append_flag (buf, cap, &pos, "avx2");
      if (caps->isa_mask & PRODUCT_CAP_ISA_BMI2) append_flag (buf, cap, &pos, "bmi2");
      if (caps->isa_mask & PRODUCT_CAP_ISA_ADX) append_flag (buf, cap, &pos, "adx");
      if (caps->isa_mask & PRODUCT_CAP_ISA_AESNI) append_flag (buf, cap, &pos, "aesni");
    }
  return pos;
}
