/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_TEXT_H
#define SAKAMOTO_PRODUCT_TEXT_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Protocol tokens are ASCII, independent of the process locale. */
static inline size_t product_text_length (const char *s, size_t limit)
{
  size_t n = 0;
  while (n < limit && s[n]) ++n;
  return n;
}

static inline unsigned product_ascii_lower (unsigned c)
{ return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c; }

static inline int product_ascii_compare_n (const char *a, const char *b, size_t n)
{
  while (n--)
    {
      int delta = (int) product_ascii_lower ((unsigned char) *a) -
                  (int) product_ascii_lower ((unsigned char) *b);
      if (delta || !*a) return delta;
      ++a;
      ++b;
    }
  return 0;
}

static inline int product_ascii_compare (const char *a, const char *b)
{ return product_ascii_compare_n (a, b, SIZE_MAX); }

/* Parse strict decimal dotted quads. Never accept octal or short forms. */
static inline int product_ipv4_literal (const char *s, uint8_t *out)
{
  uint8_t bytes[4];
  for (unsigned i = 0; i < 4; ++i)
    {
      const char *start = s;
      unsigned value = 0;
      while (*s >= '0' && *s <= '9')
        {
          value = 10 * value + (*s++ - '0');
          if (value > 255 || (s - start > 1 && *start == '0')) return 0;
        }
      if (s == start || *s != (i == 3 ? 0 : '.')) return 0;
      bytes[i] = (uint8_t) value;
      ++s;
    }
  memcpy (out, bytes, 4);
  return 1;
}

static inline int product_ipv6_literal (const char *s, uint8_t *out)
{
  uint8_t bytes[16];
  unsigned used = 0, gap = 16;
  if (*s == ':')
    {
      if (s[1] != ':') return 0;
      gap = 0;
      s += 2;
    }
  while (*s)
    {
      if (used == 16) return 0;
      const char *start = s;
      unsigned value = 0;
      while (*s && *s != ':' && *s != '.')
        {
          unsigned c = product_ascii_lower ((unsigned char) *s++);
          if (s - start > 4) return 0;
          if (c >= '0' && c <= '9') value = value * 16 + c - '0';
          else if (c >= 'a' && c <= 'f') value = value * 16 + c - 'a' + 10;
          else return 0;
        }
      if (*s == '.')
        {
          if (used > 12 || !product_ipv4_literal (start, bytes + used)) return 0;
          used += 4;
          break;
        }
      if (s == start) return 0;
      bytes[used++] = (uint8_t) (value >> 8);
      bytes[used++] = (uint8_t) value;
      if (!*s) break;
      if (!*++s) return 0;
      if (*s == ':')
        {
          if (gap != 16 || used == 16) return 0;
          gap = used;
          ++s;
        }
    }
  if (gap != 16)
    {
      if (used == 16) return 0;
      memmove (bytes + gap + (16 - used), bytes + gap, used - gap);
      memset (bytes + gap, 0, 16 - used);
    }
  else if (used != 16) return 0;
  memcpy (out, bytes, 16);
  return 1;
}
#endif
