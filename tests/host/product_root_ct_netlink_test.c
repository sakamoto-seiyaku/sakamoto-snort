/* SPDX-License-Identifier: AGPL-3.0-only */
/* C-P0-07: verify product_root_ct_netlink signed rem bounds, recv()==0 EOF exit,
 * and NLMSG_DONE negative error propagation without silent swallowing. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "adapters/root/product_root_ct_netlink.h"

static void
send_and_shutdown_wr (int fd, const void *buf, size_t len)
{
  if (len > 0U)
    {
      ssize_t w = send (fd, buf, len, 0);
      assert (w == (ssize_t) len);
    }
  assert (shutdown (fd, SHUT_WR) == 0);
}

static void
test_eof_returns_eproto_without_spin (void)
{
  int sv[2] = { -1, -1 };
  assert (socketpair (AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  /* Half-close peer write end so dump send() succeeds and recv() immediately hits EOF (0). */
  assert (shutdown (sv[1], SHUT_WR) == 0);
  uint32_t flushed = 99U;
  int rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                        0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);
  assert (flushed == 0U);
}

static void
test_nlmsg_done_negative_error_propagates (void)
{
  int sv[2] = { -1, -1 };
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  struct
  {
    struct nlmsghdr h;
    int err;
  } msg;
  memset (&msg, 0, sizeof (msg));
  msg.h.nlmsg_len = NLMSG_LENGTH (sizeof (int));
  msg.h.nlmsg_type = NLMSG_DONE;
  msg.h.nlmsg_seq = 2U;
  msg.err = -ENOMEM;
  send_and_shutdown_wr (sv[1], &msg, sizeof (msg));

  uint32_t flushed = 0U;
  int rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                        0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -ENOMEM);
}

static void
test_nlmsg_done_zero_succeeds (void)
{
  int sv[2] = { -1, -1 };
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  struct
  {
    struct nlmsghdr h;
    int err;
  } msg;
  memset (&msg, 0, sizeof (msg));
  msg.h.nlmsg_len = NLMSG_LENGTH (sizeof (int));
  msg.h.nlmsg_type = NLMSG_DONE;
  msg.h.nlmsg_seq = 2U;
  msg.err = 0;
  send_and_shutdown_wr (sv[1], &msg, sizeof (msg));

  uint32_t flushed = 7U;
  int rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                        0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == 0);
  assert (flushed == 0U);
}

static void
test_truncated_nlmsg_does_not_underflow_rem (void)
{
  /* 1. Packet smaller than sizeof(struct nlmsghdr) */
  int sv[2] = { -1, -1 };
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  uint8_t tiny[8] = { 0 };
  send_and_shutdown_wr (sv[1], tiny, sizeof (tiny));
  uint32_t flushed = 0U;
  int rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                        0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);

  /* 2. Header declares nlmsg_len larger than received bytes (would underflow size_t rem) */
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  struct nlmsghdr bad;
  memset (&bad, 0, sizeof (bad));
  bad.nlmsg_len = 4096U;
  bad.nlmsg_type = NLMSG_NOOP;
  bad.nlmsg_seq = 2U;
  send_and_shutdown_wr (sv[1], &bad, sizeof (bad));
  rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                    0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);
  /* 3. P2-14: Short packet (< sizeof(struct nlmsghdr)) WITHOUT closing peer
   * MUST immediately return -EPROTO (not block waiting for another recv). */
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  assert (send (sv[1], tiny, sizeof (tiny), 0) == (ssize_t) sizeof (tiny));
  rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                    0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);

  /* 4. P2-14: Valid NLMSG_NOOP followed by 4 trailing truncated bytes WITHOUT
   * closing peer MUST immediately return -EPROTO. */
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  uint8_t trail[sizeof (struct nlmsghdr) + 4U];
  memset (trail, 0, sizeof (trail));
  struct nlmsghdr noop;
  memset (&noop, 0, sizeof (noop));
  noop.nlmsg_len = sizeof (struct nlmsghdr);
  noop.nlmsg_type = NLMSG_NOOP;
  noop.nlmsg_seq = 2U;
  memcpy (trail, &noop, sizeof (noop));
  assert (send (sv[1], trail, sizeof (trail), 0) == (ssize_t) sizeof (trail));
  rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                    0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);

  /* 5. P2-14: Short NLMSG_DONE lacking 4-byte error payload MUST return -EPROTO. */
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  struct nlmsghdr short_done;
  memset (&short_done, 0, sizeof (short_done));
  short_done.nlmsg_len = sizeof (struct nlmsghdr);
  short_done.nlmsg_type = NLMSG_DONE;
  short_done.nlmsg_seq = 2U;
  assert (send (sv[1], &short_done, sizeof (short_done), 0)
          == (ssize_t) sizeof (short_done));
  rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                    0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);

  /* 6. R2-P2-10: Valid NLMSG_DONE(0) followed by 4 trailing truncated bytes
   * MUST fail-closed with -EPROTO rather than silently breaking early. */
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, sv) == 0);
  uint8_t done_trail[NLMSG_SPACE (sizeof (int)) + 4U];
  memset (done_trail, 0, sizeof (done_trail));
  struct nlmsghdr *dh = (struct nlmsghdr *) done_trail;
  dh->nlmsg_len = NLMSG_LENGTH (sizeof (int));
  dh->nlmsg_type = NLMSG_DONE;
  dh->nlmsg_seq = 2U;
  int zero_err = 0;
  memcpy (NLMSG_DATA (dh), &zero_err, sizeof (zero_err));
  done_trail[NLMSG_SPACE (sizeof (int))] = 0xaa;
  assert (send (sv[1], done_trail, sizeof (done_trail), 0)
          == (ssize_t) sizeof (done_trail));
  rc = product_root_ct_netlink_clear_family_on_fds (sv[0], sv[0], AF_INET,
                                                    0x10000000U, &flushed);
  close (sv[0]);
  close (sv[1]);
  assert (rc == -EPROTO);
}

static size_t
build_marked_ct_new_msg (uint8_t *buf, size_t cap, uint32_t seq, uint32_t mark_be)
{
  /* Build a minimal CT_NEW dump message carrying CTA_TUPLE_ORIG (dummy nested
   * payload) + CTA_MARK so ctnl_clear_family invokes ctnl_clear_single_entry. */
  memset (buf, 0, cap);
  size_t off = NLMSG_HDRLEN;
  /* nfgenmsg (4 bytes) */
  buf[off + 0] = AF_INET;
  buf[off + 1] = 0; /* NFNETLINK_V0 */
  off += 4U;
  /* CTA_TUPLE_ORIG (type = 1, 8-byte nlattr) */
  uint16_t nla_len = 8U;
  uint16_t nla_type = 1U;
  memcpy (buf + off, &nla_len, 2);
  memcpy (buf + off + 2, &nla_type, 2);
  off += 8U;
  /* CTA_MARK (type = 8, 4-byte BE mark -> 8-byte nlattr) */
  nla_len = 8U;
  nla_type = 8U;
  memcpy (buf + off, &nla_len, 2);
  memcpy (buf + off + 2, &nla_type, 2);
  memcpy (buf + off + 4, &mark_be, 4);
  off += 8U;

  struct nlmsghdr h;
  memset (&h, 0, sizeof (h));
  h.nlmsg_len = (uint32_t) off;
  h.nlmsg_type = (uint16_t) ((1U << 8) | 0U); /* NFNL_SUBSYS_CTNETLINK | IPCTNL_MSG_CT_NEW */
  h.nlmsg_seq = seq;
  memcpy (buf, &h, sizeof (h));
  return off;
}

static void
test_ctnl_single_entry_ack_trailing_bytes_fail_closed (void)
{
  /* R3: ctnl_clear_single_entry MUST reject NLMSG_ERROR(0) and NLMSG_ERROR(-ENOENT)
   * when followed by 4 trailing truncated bytes on upd_fd, and succeed on clean ACK. */
  const int ack_errs[2] = { 0, -ENOENT };
  for (unsigned i = 0; i < 2U; ++i)
    {
      int dump_sv[2] = { -1, -1 };
      int upd_sv[2] = { -1, -1 };
      assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, dump_sv) == 0);
      assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, upd_sv) == 0);

      uint8_t ct_msg[128];
      size_t ct_len = build_marked_ct_new_msg (ct_msg, sizeof (ct_msg), 2U,
                                               __builtin_bswap32 (0x10000000U));
      assert (send (dump_sv[1], ct_msg, ct_len, 0) == (ssize_t) ct_len);

      uint8_t ack_trail[NLMSG_SPACE (sizeof (struct nlmsgerr)) + 4U];
      memset (ack_trail, 0, sizeof (ack_trail));
      struct nlmsghdr *ah = (struct nlmsghdr *) ack_trail;
      ah->nlmsg_len = NLMSG_LENGTH (sizeof (struct nlmsgerr));
      ah->nlmsg_type = NLMSG_ERROR;
      ah->nlmsg_seq = 2U; /* clear_family_on_fds initializes upd_seq=1, increments to 2 */
      struct nlmsgerr *err = (struct nlmsgerr *) NLMSG_DATA (ah);
      err->error = ack_errs[i];
      ack_trail[NLMSG_SPACE (sizeof (struct nlmsgerr))] = 0xde;
      assert (send (upd_sv[1], ack_trail, sizeof (ack_trail), 0)
              == (ssize_t) sizeof (ack_trail));

      uint32_t flushed = 99U;
      int rc = product_root_ct_netlink_clear_family_on_fds (
        dump_sv[0], upd_sv[0], AF_INET, 0x10000000U, &flushed);
      close (dump_sv[0]);
      close (dump_sv[1]);
      close (upd_sv[0]);
      close (upd_sv[1]);
      assert (rc == -EPROTO);
    }

  /* Positive control: clean NLMSG_ERROR(0) + clean NLMSG_DONE(0) -> rc == 0, flushed == 1. */
  {
    int dump_sv[2] = { -1, -1 };
    int upd_sv[2] = { -1, -1 };
    assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, dump_sv) == 0);
    assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, upd_sv) == 0);

    uint8_t ct_msg[128];
    size_t ct_len = build_marked_ct_new_msg (ct_msg, sizeof (ct_msg), 2U,
                                             __builtin_bswap32 (0x10000000U));
    assert (send (dump_sv[1], ct_msg, ct_len, 0) == (ssize_t) ct_len);
    struct
    {
      struct nlmsghdr h;
      int err;
    } done_msg;
    memset (&done_msg, 0, sizeof (done_msg));
    done_msg.h.nlmsg_len = NLMSG_LENGTH (sizeof (int));
    done_msg.h.nlmsg_type = NLMSG_DONE;
    done_msg.h.nlmsg_seq = 2U;
    done_msg.err = 0;
    assert (send (dump_sv[1], &done_msg, sizeof (done_msg), 0)
            == (ssize_t) sizeof (done_msg));

    uint8_t ack_ok[NLMSG_SPACE (sizeof (struct nlmsgerr))];
    memset (ack_ok, 0, sizeof (ack_ok));
    struct nlmsghdr *ah = (struct nlmsghdr *) ack_ok;
    ah->nlmsg_len = NLMSG_LENGTH (sizeof (struct nlmsgerr));
    ah->nlmsg_type = NLMSG_ERROR;
    ah->nlmsg_seq = 2U;
    assert (send (upd_sv[1], ack_ok, sizeof (ack_ok), 0)
            == (ssize_t) sizeof (ack_ok));

    uint32_t flushed = 0U;
    int rc = product_root_ct_netlink_clear_family_on_fds (
      dump_sv[0], upd_sv[0], AF_INET, 0x10000000U, &flushed);
    close (dump_sv[0]);
    close (dump_sv[1]);
    close (upd_sv[0]);
    close (upd_sv[1]);
    assert (rc == 0);
    assert (flushed == 1U);
  }
}

static void
test_ctnl_msg_trunc_returns_eproto (void)
{
  /* Standards R7 P1-1: Oversized datagram truncated by recvmsg (MSG_TRUNC)
   * on upd_fd (>1024B ack_buf) MUST fail closed with -EPROTO. */
  int dump_sv[2] = { -1, -1 };
  int upd_sv[2] = { -1, -1 };
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, dump_sv) == 0);
  assert (socketpair (AF_UNIX, SOCK_SEQPACKET, 0, upd_sv) == 0);

  uint8_t ct_msg[128];
  size_t ct_len = build_marked_ct_new_msg (ct_msg, sizeof (ct_msg), 2U,
                                           __builtin_bswap32 (0x10000000U));
  assert (send (dump_sv[1], ct_msg, ct_len, 0) == (ssize_t) ct_len);

  uint8_t oversized_ack[1200];
  memset (oversized_ack, 0, sizeof (oversized_ack));
  struct nlmsghdr *ah = (struct nlmsghdr *) oversized_ack;
  ah->nlmsg_len = NLMSG_LENGTH (sizeof (struct nlmsgerr));
  ah->nlmsg_type = NLMSG_ERROR;
  ah->nlmsg_seq = 2U;
  assert (send (upd_sv[1], oversized_ack, sizeof (oversized_ack), 0)
          == (ssize_t) sizeof (oversized_ack));

  uint32_t flushed = 77U;
  int rc = product_root_ct_netlink_clear_family_on_fds (
    dump_sv[0], upd_sv[0], AF_INET, 0x10000000U, &flushed);
  close (dump_sv[0]);
  close (dump_sv[1]);
  close (upd_sv[0]);
  close (upd_sv[1]);
  assert (rc == -EPROTO);
}

int
main (void)
{
  test_eof_returns_eproto_without_spin ();
  test_nlmsg_done_negative_error_propagates ();
  test_nlmsg_done_zero_succeeds ();
  test_truncated_nlmsg_does_not_underflow_rem ();
  test_ctnl_single_entry_ack_trailing_bytes_fail_closed ();
  test_ctnl_msg_trunc_returns_eproto ();
  puts ("product_root_ct_netlink_test: PASS");
  return 0;
}
