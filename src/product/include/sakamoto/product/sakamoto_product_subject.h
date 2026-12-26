/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_SUBJECT_H
#define SAKAMOTO_PRODUCT_SUBJECT_H

#include <arpa/inet.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Cross-platform deterministic 64-bit Application Subject identity (ADR-0014).
 *
 * Canonical namespaces:
 *   - Android: android.app:<package>, android.uid:<uid>
 *   - Linux:   linux.app:<id>, linux.svc:<unit>, linux.uid:<uid>
 *   - LAN:     device.ip:<canonical_ip>, subnet:<canonical_cidr>
 *   - Windows: win.pkg:<pfn>, win.svc:<name>, win.exe:<path>, win.sys:system
 *
 * Encoding: standard 64-bit FNV-1a over UTF-8 canonical string; 0 is strictly
 * reserved for SAKAMOTO_SUBJECT_ID_UNRESOLVED and a raw hash of 0 folds to 1.
 */

#define SAKAMOTO_SUBJECT_ID_UNRESOLVED UINT64_C (0)
#define SAKAMOTO_SUBJECT_FNV1A64_OFFSET_BASIS UINT64_C (0xcbf29ce484222325)
#define SAKAMOTO_SUBJECT_FNV1A64_PRIME UINT64_C (0x100000001b3)

typedef enum
{
  SAKAMOTO_SUBJECT_PLATFORM_LINUX = 0,
  SAKAMOTO_SUBJECT_PLATFORM_ANDROID = 1,
} sakamoto_subject_platform_t;

#if defined(__ANDROID__)
#define SAKAMOTO_SUBJECT_PLATFORM_DEFAULT SAKAMOTO_SUBJECT_PLATFORM_ANDROID
#else
#define SAKAMOTO_SUBJECT_PLATFORM_DEFAULT SAKAMOTO_SUBJECT_PLATFORM_LINUX
#endif

static inline uint64_t
sakamoto_subject_fnv1a64_raw (const uint8_t *bytes, size_t len)
{
  uint64_t h = SAKAMOTO_SUBJECT_FNV1A64_OFFSET_BASIS;
  if (!bytes)
    return h;
  for (size_t i = 0; i < len; ++i)
    {
      h ^= (uint64_t) bytes[i];
      h *= SAKAMOTO_SUBJECT_FNV1A64_PRIME;
    }
  return h;
}

static inline uint64_t
sakamoto_subject_fnv1a64_fold (uint64_t raw)
{
  return raw == SAKAMOTO_SUBJECT_ID_UNRESOLVED ? UINT64_C (1) : raw;
}

static inline uint64_t
sakamoto_subject_id_bytes (const uint8_t *bytes, size_t len)
{
  if (!bytes || len == 0)
    return SAKAMOTO_SUBJECT_ID_UNRESOLVED;
  return sakamoto_subject_fnv1a64_fold (sakamoto_subject_fnv1a64_raw (bytes, len));
}

static inline uint64_t
sakamoto_subject_id_str (const char *canonical_subject)
{
  if (!canonical_subject || canonical_subject[0] == '\0')
    return SAKAMOTO_SUBJECT_ID_UNRESOLVED;
  return sakamoto_subject_id_bytes (
    (const uint8_t *) canonical_subject, strlen (canonical_subject));
}

static inline uint64_t
sakamoto_subject_id_uid (sakamoto_subject_platform_t platform, uint32_t uid)
{
  char buf[32];
  if (uid == UINT32_MAX)
    return SAKAMOTO_SUBJECT_ID_UNRESOLVED;
  const char *prefix = (platform == SAKAMOTO_SUBJECT_PLATFORM_ANDROID)
                         ? "android.uid:"
                         : "linux.uid:";
  int n = snprintf (buf, sizeof (buf), "%s%u", prefix, uid);
  if (n <= 0 || (size_t) n >= sizeof (buf))
    return SAKAMOTO_SUBJECT_ID_UNRESOLVED;
  return sakamoto_subject_id_bytes ((const uint8_t *) buf, (size_t) n);
}

/* Format canonical "device.ip:<ip>" string for IPv4 (4 bytes) or IPv6 (16 bytes).
 * Returns written byte count (excluding NUL), or 0 on error. */
static inline size_t
sakamoto_subject_format_device_ip (uint8_t family, const uint8_t *addr,
                                   char *out, size_t out_cap)
{
  char ip_str[INET6_ADDRSTRLEN];
  if (!addr || !out || out_cap == 0)
    return 0;
  int af = 0;
  if (family == 4)
    af = AF_INET;
  else if (family == 6)
    af = AF_INET6;
  else
    return 0;
  if (!inet_ntop (af, addr, ip_str, sizeof (ip_str)))
    return 0;
  int n = snprintf (out, out_cap, "device.ip:%s", ip_str);
  if (n <= 0 || (size_t) n >= out_cap)
    return 0;
  return (size_t) n;
}

static inline uint64_t
sakamoto_subject_id_device_ip (uint8_t family, const uint8_t *addr)
{
  char buf[64];
  size_t len = sakamoto_subject_format_device_ip (family, addr, buf, sizeof (buf));
  if (len == 0)
    return SAKAMOTO_SUBJECT_ID_UNRESOLVED;
  return sakamoto_subject_id_bytes ((const uint8_t *) buf, len);
}

static inline sakamoto_subject_platform_t
sakamoto_subject_default_platform (void)
{
#ifdef __ANDROID__
  return SAKAMOTO_SUBJECT_PLATFORM_ANDROID;
#else
  return SAKAMOTO_SUBJECT_PLATFORM_LINUX;
#endif
}

#ifdef __cplusplus
}
#endif

#endif /* SAKAMOTO_PRODUCT_SUBJECT_H */
