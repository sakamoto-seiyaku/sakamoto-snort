/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef SAKAMOTO_PRODUCT_ROOT_CT_NETLINK_H
#define SAKAMOTO_PRODUCT_ROOT_CT_NETLINK_H

#include <stdint.h>

/*
 * Native NETLINK_NETFILTER (ctnetlink) conntrack mark slot clearer.
 *
 * Dumps AF_INET and AF_INET6 conntrack entries via IPCTNL_MSG_CT_GET and, for
 * every entry with (ct->mark & slot_mask) != 0, atomically clears ONLY
 * `slot_mask` via IPCTNL_MSG_CT_NEW (without NLM_F_CREATE) carrying the entry's
 * original CTA_TUPLE_ORIG, optional CTA_ZONE, CTA_MARK = 0, and
 * CTA_MARK_MASK = slot_mask. Other conntrack mark bits are strictly preserved.
 *
 * Returns 0 on success (with *flushed_entries_out updated), or a negative errno
 * on failure (caller must treat failure as Fail-Closed for ct-fastpath).
 */
int product_root_ct_netlink_clear_slot_mask (uint32_t slot_mask,
                                             uint32_t *flushed_entries_out);

/* Testable fd-based helper for clearing one family's conntrack marks over
 * caller-provided sockets (e.g. AF_UNIX SOCK_DGRAM socketpairs in host tests). */
int product_root_ct_netlink_clear_family_on_fds (int dump_fd, int upd_fd,
                                                 uint8_t family,
                                                 uint32_t slot_mask,
                                                 uint32_t *flushed_entries_out);

#endif
