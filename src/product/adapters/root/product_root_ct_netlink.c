/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "product_root_ct_netlink.h"

#if defined(__linux__)

#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/netfilter/nfnetlink.h>)
#include <linux/netfilter/nfnetlink.h>
#define PRODUCT_HAVE_NFNETLINK_H 1
#endif
#if __has_include(<linux/netfilter/nfnetlink_conntrack.h>)
#include <linux/netfilter/nfnetlink_conntrack.h>
#define PRODUCT_HAVE_NFNETLINK_CONNTRACK_H 1
#endif
#endif

/* Stable Linux UAPI ctnetlink constants (portable to Android NDK sysroot). */
#define PRODUCT_NFNL_SUBSYS_CTNETLINK 1U
#define PRODUCT_NFNETLINK_V0 0U
#define PRODUCT_IPCTNL_MSG_CT_NEW 0U
#define PRODUCT_IPCTNL_MSG_CT_GET 1U
#define PRODUCT_CTA_TUPLE_ORIG 1U
#define PRODUCT_CTA_MARK 8U
#define PRODUCT_CTA_ZONE 18U
#define PRODUCT_CTA_MARK_MASK 21U

#ifdef PRODUCT_HAVE_NFNETLINK_H
_Static_assert (NFNL_SUBSYS_CTNETLINK == PRODUCT_NFNL_SUBSYS_CTNETLINK,
                "ctnetlink subsys ABI");
_Static_assert (NFNETLINK_V0 == PRODUCT_NFNETLINK_V0, "nfnetlink v0 ABI");
#endif
#ifdef PRODUCT_HAVE_NFNETLINK_CONNTRACK_H
_Static_assert (IPCTNL_MSG_CT_NEW == PRODUCT_IPCTNL_MSG_CT_NEW,
                "ctnetlink CT_NEW ABI");
_Static_assert (IPCTNL_MSG_CT_GET == PRODUCT_IPCTNL_MSG_CT_GET,
                "ctnetlink CT_GET ABI");
_Static_assert (CTA_TUPLE_ORIG == PRODUCT_CTA_TUPLE_ORIG,
                "ctnetlink CTA_TUPLE_ORIG ABI");
_Static_assert (CTA_MARK == PRODUCT_CTA_MARK, "ctnetlink CTA_MARK ABI");
_Static_assert (CTA_ZONE == PRODUCT_CTA_ZONE, "ctnetlink CTA_ZONE ABI");
_Static_assert (CTA_MARK_MASK == PRODUCT_CTA_MARK_MASK,
                "ctnetlink CTA_MARK_MASK ABI");
#endif

#ifndef NETLINK_NETFILTER
#define NETLINK_NETFILTER 12
#endif
#ifndef NLA_F_NESTED
#define NLA_F_NESTED (1 << 15)
#endif
#ifndef NLA_TYPE_MASK
#define NLA_TYPE_MASK (~(NLA_F_NESTED | (1 << 14)))
#endif
#ifndef NLA_ALIGNTO
#define NLA_ALIGNTO 4U
#endif
#ifndef NLA_ALIGN
#define NLA_ALIGN(len) (((len) + NLA_ALIGNTO - 1U) & ~(NLA_ALIGNTO - 1U))
#endif

typedef struct
{
  uint8_t nfgen_family;
  uint8_t version;
  uint16_t res_id;
} product_nfgenmsg_t;

_Static_assert (sizeof (product_nfgenmsg_t) == 4U, "nfgenmsg ABI size");

typedef struct
{
  uint16_t nla_len;
  uint16_t nla_type;
} product_nlattr_t;

_Static_assert (sizeof (product_nlattr_t) == 4U, "nlattr ABI size");

#define PRODUCT_CTNL_MAX_DUMP_RETRIES 3U
#define PRODUCT_CTNL_DUMP_BUF_BYTES (64U * 1024U)
#define PRODUCT_CTNL_UPD_BUF_BYTES 2048U
#define PRODUCT_CTNL_RCVBUF_BYTES (4 * 1024 * 1024)

static int
ctnl_open_socket (int rcvbuf_bytes)
{
  int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
  if (fd < 0)
    return -errno;

  struct timeval tv;
  tv.tv_sec = 2;
  tv.tv_usec = 0;
  (void) setsockopt (fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof (tv));
  (void) setsockopt (fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof (tv));

  if (rcvbuf_bytes > 0)
    {
      int sz = rcvbuf_bytes;
#ifdef SO_RCVBUFFORCE
      if (setsockopt (fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof (sz)) != 0)
#endif
        (void) setsockopt (fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof (sz));
    }

  struct sockaddr_nl local;
  memset (&local, 0, sizeof (local));
  local.nl_family = AF_NETLINK;
  if (bind (fd, (struct sockaddr *) &local, sizeof (local)) < 0)
    {
      int err = -errno;
      close (fd);
      return err;
    }
  return fd;
}

static int
ctnl_send_all (int fd, const void *buf, size_t len)
{
  struct sockaddr_nl dst;
  memset (&dst, 0, sizeof (dst));
  dst.nl_family = AF_NETLINK;
  for (;;)
    {
      ssize_t n = sendto (fd, buf, len, 0, (struct sockaddr *) &dst,
                          sizeof (dst));
      if (n < 0 && (errno == EISCONN || errno == EAFNOSUPPORT
                    || errno == EOPNOTSUPP || errno == EINVAL))
        n = send (fd, buf, len, 0);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          return -errno;
        }
      if ((size_t) n != len)
        return -EIO;
      return 0;
    }
}

static ssize_t
ctnl_recv_msg (int fd, void *buf, size_t cap)
{
  struct sockaddr_storage local_sa;
  socklen_t local_len = sizeof (local_sa);
  int is_netlink =
    (getsockname (fd, (struct sockaddr *) &local_sa, &local_len) == 0
     && local_len >= (socklen_t) sizeof (sa_family_t)
     && local_sa.ss_family == AF_NETLINK);
  unsigned ignored = 0U;

  for (;;)
    {
      struct sockaddr_nl sender;
      memset (&sender, 0, sizeof (sender));
      struct iovec iov = { .iov_base = buf, .iov_len = cap };
      struct msghdr msg;
      memset (&msg, 0, sizeof (msg));
      msg.msg_iov = &iov;
      msg.msg_iovlen = 1U;
      if (is_netlink)
        {
          msg.msg_name = &sender;
          msg.msg_namelen = sizeof (sender);
        }
      ssize_t n = recvmsg (fd, &msg, 0);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          return -errno;
        }
      if (n == 0)
        return -EPROTO;
      if (is_netlink
          && (msg.msg_namelen != sizeof (sender)
              || sender.nl_family != AF_NETLINK
              || sender.nl_pid != 0U))
        {
          if (++ignored >= 64U)
            return -EPROTO;
          continue;
        }
      if ((msg.msg_flags & MSG_TRUNC) != 0)
        return -EPROTO;
      return n;
    }
}

static int
ctnl_append_raw_attr (uint8_t *buf, size_t cap, size_t *offset,
                      const product_nlattr_t *attr)
{
  size_t raw_len = (size_t) attr->nla_len;
  size_t aligned = NLA_ALIGN (raw_len);
  if (raw_len < sizeof (product_nlattr_t) || aligned > cap - *offset)
    return -EMSGSIZE;
  memcpy (buf + *offset, attr, raw_len);
  if (aligned > raw_len)
    memset (buf + *offset + raw_len, 0, aligned - raw_len);
  *offset += aligned;
  return 0;
}

static int
ctnl_append_u32_be_attr (uint8_t *buf, size_t cap, size_t *offset,
                         uint16_t type, uint32_t value_host)
{
  size_t raw_len = sizeof (product_nlattr_t) + sizeof (uint32_t);
  size_t aligned = NLA_ALIGN (raw_len);
  if (aligned > cap - *offset)
    return -EMSGSIZE;
  product_nlattr_t hdr;
  hdr.nla_len = (uint16_t) raw_len;
  hdr.nla_type = type;
  uint32_t val_be = htonl (value_host);
  memcpy (buf + *offset, &hdr, sizeof (hdr));
  memcpy (buf + *offset + sizeof (hdr), &val_be, sizeof (val_be));
  if (aligned > raw_len)
    memset (buf + *offset + raw_len, 0, aligned - raw_len);
  *offset += aligned;
  return 0;
}

static int
ctnl_clear_single_entry (int upd_fd, uint32_t *seq_io, uint8_t family,
                         const product_nlattr_t *tuple_orig,
                         const product_nlattr_t *zone_attr,
                         uint32_t slot_mask, int *cleared_out)
{
  uint8_t req[PRODUCT_CTNL_UPD_BUF_BYTES];
  size_t off = NLMSG_HDRLEN;
  if (off + sizeof (product_nfgenmsg_t) > sizeof (req))
    return -EMSGSIZE;

  memset (req, 0, off + sizeof (product_nfgenmsg_t));
  product_nfgenmsg_t nfg;
  nfg.nfgen_family = family;
  nfg.version = PRODUCT_NFNETLINK_V0;
  nfg.res_id = 0;
  memcpy (req + off, &nfg, sizeof (nfg));
  off += NLMSG_ALIGN (sizeof (nfg));

  int rc = ctnl_append_raw_attr (req, sizeof (req), &off, tuple_orig);
  if (rc < 0)
    return rc;
  if (zone_attr)
    {
      rc = ctnl_append_raw_attr (req, sizeof (req), &off, zone_attr);
      if (rc < 0)
        return rc;
    }
  /* Kernel ctnetlink_change_mark computes:
   *   newmark = (ct->mark & ~mask) ^ mark
   * Passing CTA_MARK=0 and CTA_MARK_MASK=slot_mask atomically clears ONLY
   * slot_mask while preserving every other conntrack mark bit untouched. */
  rc = ctnl_append_u32_be_attr (req, sizeof (req), &off, PRODUCT_CTA_MARK, 0U);
  if (rc < 0)
    return rc;
  rc = ctnl_append_u32_be_attr (req, sizeof (req), &off, PRODUCT_CTA_MARK_MASK,
                                slot_mask);
  if (rc < 0)
    return rc;

  uint32_t seq = ++(*seq_io);
  struct nlmsghdr nlh;
  memset (&nlh, 0, sizeof (nlh));
  nlh.nlmsg_len = (uint32_t) off;
  nlh.nlmsg_type = (uint16_t) ((PRODUCT_NFNL_SUBSYS_CTNETLINK << 8)
                               | PRODUCT_IPCTNL_MSG_CT_NEW);
  /* Deliberately NO NLM_F_CREATE so expired entries are never resurrected. */
  nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  nlh.nlmsg_seq = seq;
  memcpy (req, &nlh, sizeof (nlh));

  rc = ctnl_send_all (upd_fd, req, off);
  if (rc < 0)
    return rc;

  _Alignas (struct nlmsghdr) uint8_t ack_buf[1024];
  for (;;)
    {
      ssize_t n = ctnl_recv_msg (upd_fd, ack_buf, sizeof (ack_buf));
      if (n < 0)
        return (int) n;
      if (n < (ssize_t) sizeof (struct nlmsghdr))
        return -EPROTO;
      ssize_t rem = n;
      const uint8_t *cur = ack_buf;
      while (rem >= (ssize_t) sizeof (struct nlmsghdr))
        {
          const struct nlmsghdr *h = (const struct nlmsghdr *) cur;
          unsigned int urem = (unsigned int) rem;
          if (!NLMSG_OK (h, urem))
            return -EPROTO;
          size_t step = NLMSG_ALIGN (h->nlmsg_len);
          if (step == 0U || (ssize_t) step > rem)
            return -EPROTO;
          if (h->nlmsg_seq == seq && h->nlmsg_type == NLMSG_ERROR)
            {
              if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct nlmsgerr)))
                return -EPROTO;
              const struct nlmsgerr *err =
                (const struct nlmsgerr *) NLMSG_DATA (h);
              if (err->error == 0 || err->error == -ENOENT)
                {
                  cur += step;
                  rem -= (ssize_t) step;
                  if (rem != 0)
                    return -EPROTO;
                  /* Entry naturally expired between dump and update -> already gone. */
                  if (cleared_out)
                    *cleared_out = (err->error == 0) ? 1 : 0;
                  return 0;
                }
              return err->error < 0 ? err->error : -err->error;
            }
          cur += step;
          rem -= (ssize_t) step;
        }
      if (rem != 0)
        return -EPROTO;
    }
}

static int
ctnl_clear_family (int dump_fd, int upd_fd, uint32_t *dump_seq_io,
                   uint32_t *upd_seq_io, uint8_t family, uint32_t slot_mask,
                   uint8_t *dump_buf, size_t dump_buf_cap,
                   uint32_t *flushed_io)
{
  for (unsigned attempt = 0; attempt < PRODUCT_CTNL_MAX_DUMP_RETRIES; ++attempt)
    {
      _Alignas (struct nlmsghdr)
        uint8_t req[NLMSG_HDRLEN + NLMSG_ALIGN (sizeof (product_nfgenmsg_t))];
      memset (req, 0, sizeof (req));
      uint32_t seq = ++(*dump_seq_io);
      struct nlmsghdr *nlh = (struct nlmsghdr *) req;
      nlh->nlmsg_len = (uint32_t) sizeof (req);
      nlh->nlmsg_type = (uint16_t) ((PRODUCT_NFNL_SUBSYS_CTNETLINK << 8)
                                    | PRODUCT_IPCTNL_MSG_CT_GET);
      nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
      nlh->nlmsg_seq = seq;

      product_nfgenmsg_t *nfg = (product_nfgenmsg_t *) NLMSG_DATA (nlh);
      nfg->nfgen_family = family;
      nfg->version = PRODUCT_NFNETLINK_V0;
      nfg->res_id = 0;

      int rc = ctnl_send_all (dump_fd, req, sizeof (req));
      if (rc < 0)
        return rc;

      int done = 0;
      int interrupted = 0;
      while (!done)
        {
          ssize_t n = ctnl_recv_msg (dump_fd, dump_buf, dump_buf_cap);
          if (n < 0)
            return (int) n;
          if (n < (ssize_t) sizeof (struct nlmsghdr))
            return -EPROTO;
          ssize_t rem = n;
          const uint8_t *cur = dump_buf;
          while (rem >= (ssize_t) sizeof (struct nlmsghdr))
            {
              const struct nlmsghdr *h = (const struct nlmsghdr *) cur;
              unsigned int urem = (unsigned int) rem;
              if (!NLMSG_OK (h, urem))
                return -EPROTO;
              size_t msg_step = NLMSG_ALIGN (h->nlmsg_len);
              if (h->nlmsg_seq == seq)
                {
                  if ((h->nlmsg_flags & NLM_F_DUMP_INTR) != 0U)
                    interrupted = 1;
                  if (h->nlmsg_type == NLMSG_DONE)
                    {
                      if (h->nlmsg_len < NLMSG_LENGTH (sizeof (int)))
                        return -EPROTO;
                      if (msg_step == 0U || (ssize_t) msg_step > rem)
                        return -EPROTO;
                      int done_err = 0;
                      memcpy (&done_err, NLMSG_DATA (h), sizeof (done_err));
                      if (done_err < 0)
                        return done_err;
                      cur += msg_step;
                      rem -= (ssize_t) msg_step;
                      done = 1;
                      break;
                    }
                  if (h->nlmsg_type == NLMSG_ERROR)
                    {
                      if (h->nlmsg_len < NLMSG_LENGTH (sizeof (struct nlmsgerr)))
                        return -EPROTO;
                      if (msg_step == 0U || (ssize_t) msg_step > rem)
                        return -EPROTO;
                      const struct nlmsgerr *err =
                        (const struct nlmsgerr *) NLMSG_DATA (h);
                      if (err->error == 0)
                        {
                          cur += msg_step;
                          rem -= (ssize_t) msg_step;
                          done = 1;
                          break;
                        }
                      return err->error < 0 ? err->error : -err->error;
                    }
                  uint16_t expected_type =
                    (uint16_t) ((PRODUCT_NFNL_SUBSYS_CTNETLINK << 8)
                                | PRODUCT_IPCTNL_MSG_CT_NEW);
                  if (h->nlmsg_type == expected_type
                      && h->nlmsg_len >= NLMSG_LENGTH (sizeof (product_nfgenmsg_t)))
                    {
                      const uint8_t *payload = (const uint8_t *) NLMSG_DATA (h);
                      size_t payload_len = h->nlmsg_len - NLMSG_HDRLEN;
                      size_t attr_off = NLMSG_ALIGN (sizeof (product_nfgenmsg_t));
                      if (attr_off <= payload_len)
                        {
                          const product_nlattr_t *tuple_orig = NULL;
                          const product_nlattr_t *zone_attr = NULL;
                          int has_mark = 0;
                          uint32_t mark_host = 0U;

                          while (attr_off + sizeof (product_nlattr_t) <= payload_len)
                            {
                              const product_nlattr_t *a =
                                (const product_nlattr_t *) (payload + attr_off);
                              if (a->nla_len < sizeof (product_nlattr_t)
                                  || attr_off + a->nla_len > payload_len)
                                break;
                              uint16_t atype = (uint16_t) (a->nla_type & NLA_TYPE_MASK);
                              if (atype == PRODUCT_CTA_TUPLE_ORIG)
                                {
                                  tuple_orig = a;
                                }
                              else if (atype == PRODUCT_CTA_ZONE)
                                {
                                  zone_attr = a;
                                }
                              else if (atype == PRODUCT_CTA_MARK
                                       && a->nla_len
                                            >= sizeof (product_nlattr_t) + sizeof (uint32_t))
                                {
                                  uint32_t mark_be = 0U;
                                  memcpy (&mark_be, (const uint8_t *) a + sizeof (*a),
                                          sizeof (mark_be));
                                  mark_host = ntohl (mark_be);
                                  has_mark = 1;
                                }
                              size_t step = NLA_ALIGN (a->nla_len);
                              if (step == 0U || step > payload_len - attr_off)
                                break;
                              attr_off += step;
                            }

                          if (has_mark && (mark_host & slot_mask) != 0U && tuple_orig)
                            {
                              int cleared = 0;
                              int urc = ctnl_clear_single_entry (
                                upd_fd, upd_seq_io, family, tuple_orig, zone_attr,
                                slot_mask, &cleared);
                              if (urc < 0)
                                return urc;
                              if (cleared && flushed_io)
                                (*flushed_io)++;
                            }
                        }
                    }
                }
              if (msg_step == 0U || (ssize_t) msg_step > rem)
                return -EPROTO;
              cur += msg_step;
              rem -= (ssize_t) msg_step;
            }
          if (rem != 0)
            return -EPROTO;
        }

      if (!interrupted)
        return 0;
    }

  return -EAGAIN;
}

int
product_root_ct_netlink_clear_family_on_fds (int dump_fd, int upd_fd,
                                             uint8_t family,
                                             uint32_t slot_mask,
                                             uint32_t *flushed_entries_out)
{
  if (flushed_entries_out)
    *flushed_entries_out = 0U;
  if (slot_mask == 0U)
    return 0;
  if (dump_fd < 0 || upd_fd < 0)
    return -EBADF;
  uint8_t *dump_buf = (uint8_t *) malloc (PRODUCT_CTNL_DUMP_BUF_BYTES);
  if (!dump_buf)
    return -ENOMEM;
  uint32_t dump_seq = 1U;
  uint32_t upd_seq = 1U;
  uint32_t flushed = 0U;
  int rc = ctnl_clear_family (dump_fd, upd_fd, &dump_seq, &upd_seq, family,
                              slot_mask, dump_buf, PRODUCT_CTNL_DUMP_BUF_BYTES,
                              &flushed);
  free (dump_buf);
  if (flushed_entries_out)
    *flushed_entries_out = flushed;
  return rc;
}

int
product_root_ct_netlink_clear_slot_mask (uint32_t slot_mask,
                                         uint32_t *flushed_entries_out)
{
  if (flushed_entries_out)
    *flushed_entries_out = 0U;
  if (slot_mask == 0U)
    return 0;

  int dump_fd = ctnl_open_socket (PRODUCT_CTNL_RCVBUF_BYTES);
  if (dump_fd < 0)
    return dump_fd;
  int upd_fd = ctnl_open_socket (64 * 1024);
  if (upd_fd < 0)
    {
      close (dump_fd);
      return upd_fd;
    }

  uint8_t *dump_buf = (uint8_t *) malloc (PRODUCT_CTNL_DUMP_BUF_BYTES);
  if (!dump_buf)
    {
      close (upd_fd);
      close (dump_fd);
      return -ENOMEM;
    }

  uint32_t dump_seq = 1U;
  uint32_t upd_seq = 1U;
  uint32_t flushed = 0U;

  int rc = ctnl_clear_family (dump_fd, upd_fd, &dump_seq, &upd_seq, AF_INET,
                              slot_mask, dump_buf, PRODUCT_CTNL_DUMP_BUF_BYTES,
                              &flushed);
  if (rc == 0)
    {
      int rc6 = ctnl_clear_family (dump_fd, upd_fd, &dump_seq, &upd_seq,
                                   AF_INET6, slot_mask, dump_buf,
                                   PRODUCT_CTNL_DUMP_BUF_BYTES, &flushed);
      /* Tolerate kernels where IPv6 conntrack module is not loaded, while
       * still failing closed on permission/protocol/timeout errors. */
      if (rc6 < 0 && rc6 != -EAFNOSUPPORT && rc6 != -EPROTONOSUPPORT)
        rc = rc6;
    }

  free (dump_buf);
  close (upd_fd);
  close (dump_fd);

  if (flushed_entries_out)
    *flushed_entries_out = flushed;
  return rc;
}

#else

#include <errno.h>

int
product_root_ct_netlink_clear_family_on_fds (int dump_fd, int upd_fd,
                                             uint8_t family,
                                             uint32_t slot_mask,
                                             uint32_t *flushed_entries_out)
{
  (void) dump_fd;
  (void) upd_fd;
  (void) family;
  (void) slot_mask;
  if (flushed_entries_out)
    *flushed_entries_out = 0U;
  return -EOPNOTSUPP;
}

int
product_root_ct_netlink_clear_slot_mask (uint32_t slot_mask,
                                         uint32_t *flushed_entries_out)
{
  (void) slot_mask;
  if (flushed_entries_out)
    *flushed_entries_out = 0U;
  return -EOPNOTSUPP;
}

#endif
