/* SPDX-License-Identifier: MIT */
/* Included by hev-owner.c. All links, descriptors and credits are mutated
 * synchronously by the bound owner, never by the broker or TUN worker. */

static int udp_fast_init(udp_fast_t *udp)
{
  udp->payload = mmap(NULL, UDP_BLOCKS * UDP_BYTES, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (udp->payload == MAP_FAILED) return -1;
  /* Only touch metadata. The first payload copy faults in its own page. */
  for (unsigned i = 0; i < UDP_BLOCKS; ++i) udp->free_slots[i] = i;
  udp->ready_tail = &udp->ready;
  return 0;
}

static void udp_fast_destroy(hev_owner_t *owner)
{
  if (owner->stats.udp_fast_pending || owner->stats.udp_fast_ready ||
      owner->udp.ready_packets || owner->udp.ready || owner->udp.ready_tail != &owner->udp.ready) abort();
  for (unsigned i = 0; i < UDP_BUCKETS; ++i)
    if (owner->udp.index[i]) abort();
  if (munmap(owner->udp.payload, UDP_BLOCKS * UDP_BYTES)) abort();
}

static void udp_admitted(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  select_input_context(s);
  if (++owner->stats.input_packets > owner->stats.input_peak)
    owner->stats.input_peak = owner->stats.input_packets;
  owner->input_result = HEV_OWNER_INPUT_ACCEPTED;
}

static const char *udp_conflict(const owner_session_t *s, const hev_owner_facts_t *facts)
{
  if ((s->facts.availability & facts->availability & HEV_OWNER_UID_KNOWN) &&
      s->facts.uid != facts->uid) return "uid_conflict";
  if (s->facts.flow_incarnation && facts->flow_incarnation &&
      s->facts.flow_incarnation != facts->flow_incarnation) return "flow_incarnation_conflict";
  /* An input observation can never authorize or rebind a socket. */
  if (s->broker_state == 2 && facts->underlay_epoch &&
      s->facts.underlay_epoch != facts->underlay_epoch) return "underlay_invalidated";
  return NULL;
}

static void udp_learn_identity(owner_session_t *s, const hev_owner_facts_t *facts)
{
  if (!s->facts.flow_incarnation && facts->flow_incarnation) {
    s->facts.flow_incarnation = facts->flow_incarnation;
    s->fast.incarnation = facts->flow_incarnation;
  }
  if (!(s->facts.availability & HEV_OWNER_UID_KNOWN) &&
      (facts->availability & HEV_OWNER_UID_KNOWN)) {
    s->facts.uid = facts->uid;
    s->facts.availability |= HEV_OWNER_UID_KNOWN;
  }
}

static uint16_t udp_u16(const uint8_t *p)
{ return ((uint16_t)p[0] << 8) | p[1]; }

/* Enforce UDP length and mandatory IPv6 nonzero checksum even on the first
 * packet and legacy extension-header path; L4 RX checksum verification is
 * controlled at runtime via trusted_rx_checksum / NETIF_SET_CHECKSUM_CTRL(). */
static int udp_header_valid(hev_owner_t *owner, const uint8_t *udp, size_t length, int v6)
{
  if (length < 8 || udp_u16(udp + 4) != length) {
    ++owner->stats.udp_bad_length;
    return 0;
  }
  if (v6 && !udp_u16(udp + 6)) {
    ++owner->stats.udp_bad_checksum;
    return 0;
  }
  return 1;
}

static const uint8_t *udp_ip_bytes(const ip_addr_t *ip)
{
  return IP_IS_V6(ip) ? (const uint8_t *)ip_2_ip6(ip)->addr
                      : (const uint8_t *)&ip_2_ip4(ip)->addr;
}

/* The sole indexed route is connected Direct. Pretend PCBs name the
 * application 'remote' (wire source) and the destination 'local'. */
static unsigned udp_bucket(const uint8_t *src, const uint8_t *dst, unsigned width,
                           uint16_t remote, uint16_t local)
{
  uint32_t hash = ((uint32_t)remote << 16 | local) ^ width;
  hash ^= ((uint32_t)udp_u16(src + width - 2) << 16) | udp_u16(dst + width - 2);
  hash ^= hash >> 16;
  return (hash * UINT32_C(2654435761)) >> 23;
}

static void udp_fast_index(owner_session_t *s)
{
  hev_owner_t *owner = s->owner;
  const struct udp_pcb *pcb = s->transport->pcb;
  if (pcb->local_port == 5353 || pcb->remote_port == 5353 ||
      ip_addr_ismulticast(&pcb->local_ip) || ip_addr_ismulticast(&pcb->remote_ip) ||
      ip_addr_isany_val(pcb->local_ip) || ip_addr_isany_val(pcb->remote_ip) ||
      ip_addr_isbroadcast(&pcb->local_ip, &owner->interface) ||
      ip_addr_isbroadcast(&pcb->remote_ip, &owner->interface)) return;
  unsigned bucket = udp_bucket(udp_ip_bytes(&pcb->remote_ip), udp_ip_bytes(&pcb->local_ip),
                               IP_IS_V6_VAL(pcb->local_ip) ? 16 : 4,
                               pcb->remote_port, pcb->local_port);
  s->fast.generation = owner->config.generation;
  s->fast.incarnation = s->facts.flow_incarnation;
  s->fast.epoch = s->facts.underlay_epoch;
  s->fast.link = &owner->udp.index[bucket];
  s->fast.next = *s->fast.link;
  if (s->fast.next) s->fast.next->fast.link = &s->fast.next;
  *s->fast.link = s;
}

static owner_session_t *udp_fast_lookup(hev_owner_t *owner, const uint8_t *src,
                                        unsigned width, const uint8_t *udp)
{
  uint16_t remote = udp_u16(udp), local = udp_u16(udp + 2);
  const uint8_t *dst = src + width;
  unsigned bucket = udp_bucket(src, dst, width, remote, local);
  for (owner_session_t *s = owner->udp.index[bucket]; s; s = s->fast.next) {
    const struct udp_pcb *pcb = s->transport->pcb;
    if (pcb->remote_port == remote && pcb->local_port == local &&
        IP_IS_V6_VAL(pcb->local_ip) == (width == 16) &&
        !memcmp(udp_ip_bytes(&pcb->remote_ip), src, width) &&
        !memcmp(udp_ip_bytes(&pcb->local_ip), dst, width)) return s;
  }
  return NULL;
}

static void udp_ready(owner_session_t *s)
{
  if (!s->fast.count || s->fast.ready_link || s->fast.waiting_write) return;
  udp_fast_t *udp = &s->owner->udp;
  s->fast.ready_link = udp->ready_tail;
  *udp->ready_tail = s;
  udp->ready_tail = &s->fast.ready_next;
  udp->ready_packets += s->fast.count;
  ++s->owner->stats.udp_fast_ready;
}

static void udp_unready(owner_session_t *s)
{
  if (!s->fast.ready_link) return;
  *s->fast.ready_link = s->fast.ready_next;
  if (s->fast.ready_next) s->fast.ready_next->fast.ready_link = s->fast.ready_link;
  else s->owner->udp.ready_tail = s->fast.ready_link;
  s->fast.ready_link = NULL;
  s->fast.ready_next = NULL;
  s->owner->udp.ready_packets -= s->fast.count;
  --s->owner->stats.udp_fast_ready;
}

static void udp_release_prefix(owner_session_t *s, unsigned count)
{
  hev_owner_t *owner = s->owner;
  udp_fast_t *udp = &owner->udp;
  uint32_t zc_handles[64];
  unsigned zc_count = 0;
  s->fast.count -= count;
  owner->stats.input_packets -= count;
  while (count--) {
    uint16_t slot = s->fast.head;
    udp_fast_slot_t *entry = &udp->slots[slot];
    s->fast.head = entry->next;
    if (entry->is_zc) {
      zc_handles[zc_count++] = entry->zc_handle;
      entry->is_zc = 0;
      entry->zc_handle = 0;
      entry->zc_data = NULL;
      if (zc_count == 64U) {
        owner->config.release_input_bufs(owner->config.opaque, zc_handles, zc_count);
        owner->vpp_rx_borrowed -= zc_count;
        owner->stats.vpp_rx_borrowed = owner->vpp_rx_borrowed;
        zc_count = 0;
      }
    }
    udp->free_slots[--owner->stats.udp_fast_pending] = slot;
  }
  if (zc_count) {
    owner->config.release_input_bufs(owner->config.opaque, zc_handles, zc_count);
    owner->vpp_rx_borrowed -= zc_count;
    owner->stats.vpp_rx_borrowed = owner->vpp_rx_borrowed;
  }
}

static void udp_fast_remove(owner_session_t *s)
{
  if (!s->fast.link) return;
  *s->fast.link = s->fast.next;
  if (s->fast.next) s->fast.next->fast.link = s->fast.link;
  s->fast.link = NULL;
  s->fast.next = NULL;
  udp_unready(s);
  s->owner->stats.udp_fast_discarded += s->fast.count;
  udp_release_prefix(s, s->fast.count);
}

static unsigned udp_flush_ready(owner_session_t *s, unsigned count, uint64_t current_ms);

static inline int udp_fast_ip4_hdr_bad(const uint8_t *ip)
{
  uint32_t w[5];
  memcpy(w, ip, 20);
  uint64_t sum = (uint64_t)w[0] + w[1] + w[2] + w[3] + w[4];
  sum = (sum >> 32) + (uint32_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  return (uint16_t)~sum != 0;
}

#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
/* Single-pass UDP pseudo-header + 8-byte UDP header + read-only or fused copy/chksum.
 * Wire bytes of src/dst IPs at ip + (v6 ? 8 : 12) match PCB addresses already
 * verified by udp_fast_lookup(). */
static inline int udp_fast_chksum_copy_bad(uint8_t *dst, const uint8_t *ip,
                                           const uint8_t *udp, uint16_t datagram,
                                           size_t payload, int v6)
{
  uint64_t sum = 0;
  if (v6) {
    uint32_t a[8];
    memcpy(a, ip + 8, 32);
    sum += (uint64_t)a[0] + a[1] + a[2] + a[3] + a[4] + a[5] + a[6] + a[7];
  } else {
    uint32_t a[2];
    memcpy(a, ip + 12, 8);
    sum += (uint64_t)a[0] + a[1];
  }
  uint32_t uh[2];
  memcpy(uh, udp, 8);
  sum += (uint64_t)uh[0] + uh[1];
  sum += (uint64_t)htons(17) + htons(datagram);
  if (payload) {
    sum += dst ? sakamoto_lwip_chksum_copy(dst, udp + 8, (uint16_t)payload)
               : sakamoto_lwip_chksum(udp + 8, (int)payload);
  }
  sum = (sum >> 32) + (uint32_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  return (uint16_t)~sum != 0;
}
#endif

/* Zero delegates to lwIP, including route changes and identity retirement.
 * Nonzero finishes the input synchronously, with no raw pointer retained
 * unless refcounted via retain_input_buf/release_input_bufs. */
static int udp_fast_input(hev_owner_t *owner, const uint8_t *ip, size_t length,
                          uint32_t handle, int has_handle,
                          const hev_owner_facts_t *facts)
{
  int v6 = (ip[0] >> 4) == 6;
  unsigned header = v6 ? 40 : 20;
  if (v6) {
    if (ip[6] != 17) return 0;
  } else if (ip[0] != 0x45 || ip[9] != 17 || (udp_u16(ip + 6) & 0xbfff)) return 0;
  if (udp_u16(ip + (v6 ? 4 : 2)) != length - (v6 ? 40 : 0)) {
    ++owner->stats.udp_bad_length;
    return 1;
  }
  if (facts->availability & (HEV_OWNER_LOCAL_UDP | HEV_OWNER_LOCAL_TCP)) return 0;
  const uint8_t *udp = ip + header;
  uint16_t datagram = (uint16_t)(length - header);
  size_t payload = datagram - 8;
  if (payload > UDP_BYTES) return 0;

  owner_session_t *s = udp_fast_lookup(owner, ip + (v6 ? 8 : 12), v6 ? 16 : 4, udp);
  if (!s || s->closing || s->broker_state != 2 || s->transport->frames ||
      s->fast.generation != owner->config.generation || s->id != s->facts.transport_session ||
      s->fast.incarnation != s->facts.flow_incarnation || !s->fast.epoch ||
      s->fast.epoch != s->facts.underlay_epoch || udp_conflict(s, facts)) return 0;

  if (!udp_header_valid(owner, udp, datagram, v6)) return 1;
  if (!v6 && udp_fast_ip4_hdr_bad(ip)) {
    ++owner->stats.udp_bad_checksum;
    return 1;
  }
  udp_fast_t *pool = &owner->udp;
  int has_udp_csum = !owner->config.trusted_rx_checksum && udp_u16(udp + 6) != 0;
  int want_zc = has_handle && payload > 0 && owner->config.retain_input_buf &&
                owner->config.release_input_bufs && owner->config.rx_zc_borrow_cap > 0;
  int copied = 0;
  int zc_retained = 0;
  uint16_t slot = 0;
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
  int pressure_reclaim = owner->stats.pressure_drain && owner->stats.pressure_active &&
    owner->udp.ready && (owner->udp.ready_packets >= UDP_BATCH ||
                         owner->stats.udp_fast_pending >= UDP_BLOCKS / 2);
  if (!want_zc && has_udp_csum && owner->stats.fast_chksum && !pressure_reclaim &&
      owner->stats.udp_fast_pending < UDP_BLOCKS / 2 &&
      input_credits_used(owner) < owner->config.max_input_packets) {
    slot = pool->free_slots[owner->stats.udp_fast_pending];
    if (udp_fast_chksum_copy_bad(pool->payload[slot], ip, udp, datagram, payload, v6)) {
      ++owner->stats.udp_bad_checksum;
      return 1;
    }
    copied = 1;
  }
#endif
  if (has_udp_csum && !copied) {
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
    if (owner->stats.fast_chksum) {
      if (udp_fast_chksum_copy_bad(NULL, ip, udp, datagram, payload, v6)) {
        ++owner->stats.udp_bad_checksum;
        return 1;
      }
    } else
#endif
    {
      /* A read-only stack view reuses lwIP's unaligned/odd-tail checksum code.
       * The exact PCB comparison above verified both pseudo-header addresses. */
      struct pbuf view = {.payload = (void *)udp, .len = datagram, .tot_len = datagram};
      const struct udp_pcb *pcb = s->transport->pcb;
      if (ip_chksum_pseudo(&view, 17, datagram, &pcb->remote_ip, &pcb->local_ip)) {
        ++owner->stats.udp_bad_checksum;
        return 1;
      }
    }
  }
  udp_learn_identity(s, facts);
  if (!copied) {
    /* Reclaim before charging this packet, even if the slab is already full.
     * Only a runnable Direct prefix is eligible; POLLOUT owns blocked queues. */
    if ((owner->stats.pressure_drain && owner->stats.pressure_active &&
         owner->udp.ready && (owner->udp.ready_packets >= UDP_BATCH ||
                              owner->stats.udp_fast_pending >= UDP_BLOCKS / 2)) ||
        (want_zc && owner->vpp_rx_borrowed >= owner->config.rx_zc_borrow_cap &&
         owner->udp.ready && owner->udp.ready_packets >= UDP_BATCH)) {
      /* Fan-out can fill the slab without *any* flow having a full batch.
       * Spend at most one FIFO prefix on this validated input. A short
       * request rotates to the tail; never retry a blocked fd inline. */
      owner_session_t *head = owner->udp.ready;
      unsigned count = head->fast.count < UDP_BATCH ? head->fast.count : UDP_BATCH;
      udp_flush_ready(head, count, owner_now_ms(owner));
      if (s->closing) return 1;
    } else if (owner->stats.udp_fast_pending >= UDP_BLOCKS / 2 &&
               s->fast.ready_link && s->fast.count >= UDP_BATCH) {
      udp_flush_ready(s, UDP_BATCH, owner_now_ms(owner));
      if (s->closing) return 1;
    }
    if (input_credits_used(owner) >= owner->config.max_input_packets ||
        owner->stats.udp_fast_pending == UDP_BLOCKS) {
      owner->input_result = HEV_OWNER_INPUT_NO_CAPACITY;
      failure(owner, HEV_OWNER_FAULT_PACKET_CREDIT, s->id, ENOBUFS);
      return 1;
    }
    slot = pool->free_slots[owner->stats.udp_fast_pending];
    if (want_zc) {
      if (owner->vpp_rx_borrowed < owner->config.rx_zc_borrow_cap &&
          owner->config.retain_input_buf(owner->config.opaque, handle)) {
        zc_retained = 1;
      } else {
        ++owner->stats.udp_ingress_zc_fallbacks;
      }
    }
  }
  ++owner->stats.udp_fast_pending;
  pool->slots[slot].length = (uint16_t)payload;
  if (zc_retained) {
    pool->slots[slot].is_zc = 1;
    pool->slots[slot].zc_handle = handle;
    pool->slots[slot].zc_data = udp + 8;
    if (++owner->vpp_rx_borrowed > owner->stats.vpp_rx_borrowed_peak)
      owner->stats.vpp_rx_borrowed_peak = owner->vpp_rx_borrowed;
    owner->stats.vpp_rx_borrowed = owner->vpp_rx_borrowed;
    ++owner->stats.udp_ingress_zc_packets;
    owner->stats.udp_ingress_zc_bytes += payload;
  } else {
    pool->slots[slot].is_zc = 0;
    pool->slots[slot].zc_handle = 0;
    pool->slots[slot].zc_data = NULL;
    if (payload) {
      if (!copied) memcpy(pool->payload[slot], udp + 8, payload);
      ++owner->stats.input_copy_calls;
      owner->stats.input_copy_bytes += payload;
    }
  }
  if (s->fast.count) pool->slots[s->fast.tail].next = slot;
  else s->fast.head = slot;
  s->fast.tail = slot;
  ++s->fast.count;
  ++owner->stats.udp_fast_enqueued;
  udp_admitted(s);
  if (s->fast.ready_link) ++pool->ready_packets;
  else udp_ready(s);
  return 1;
}

static void udp_send_stats(hev_owner_t *owner, unsigned requested, int sent)
{
  hev_owner_snapshot_t *stats = &owner->stats;
  if (!requested) return;
  ++stats->udp_send_calls;
  stats->udp_send_requested += requested;
  if (requested > stats->udp_send_max) stats->udp_send_max = requested;
  if (!sent) ++stats->udp_send_blocked;
  if (sent > 0) {
    if ((unsigned)sent < requested) ++stats->udp_send_partial;
    stats->direct_sent += (unsigned)sent;
    stats->udp_send_datagrams += (unsigned)sent;
  }
}

/* Both queues share the same connected socket and edge-triggered task.
 * MOD after EAGAIN also reports a transition that raced the failed call. */
static int udp_write_interest(owner_session_t *s, int enable)
{
  if (hev_task_mod_fd(s->task, s->transport->base.fd, POLLIN | (enable ? POLLOUT : 0)))
    return -1;
  s->fast.waiting_write = enable;
  return 0;
}

/* Return the error separately: a scalar fallback may hit EAGAIN after
 * successfully sending a prefix. A positive sendmmsg ignores stale errno. */
static int udp_plain_send(owner_session_t *s, unsigned count, unsigned *completed)
{
  hev_owner_t *owner = s->owner;
  udp_fast_t *udp = &owner->udp;
  int fd = s->transport->base.fd;
  uint16_t slot = s->fast.head;
#if defined(__linux__) && defined(SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT)
  if (count > 1) {
    struct iovec spans[UDP_BATCH];
    struct mmsghdr messages[UDP_BATCH];
    _Static_assert(UDP_BATCH == 16 || UDP_BATCH == 32, "unsupported UDP batch size");
    _Static_assert(sizeof(spans) + sizeof(messages) <= 4096, "UDP batch exceeds stack budget");
    memset(messages, 0, count * sizeof(*messages));
    for (unsigned i = 0; i < count; ++i) {
      const uint8_t *ptr = udp->slots[slot].is_zc ? udp->slots[slot].zc_data : udp->payload[slot];
      spans[i] = (struct iovec){(void *)ptr, udp->slots[slot].length};
      messages[i].msg_hdr.msg_iov = &spans[i];
      messages[i].msg_hdr.msg_iovlen = 1;
      slot = udp->slots[slot].next;
    }
    int sent = sendmmsg(fd, messages, count, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (sent > 0) {
      if ((unsigned)sent > count) { udp_send_stats(owner, count, -1); return EIO; }
      for (int i = 0; i < sent; ++i) {
        if (messages[i].msg_len != spans[i].iov_len) {
          udp_send_stats(owner, count, -1);
          return EIO;
        }
      }
      *completed = (unsigned)sent;
      udp_send_stats(owner, count, sent);
      return 0;
    }
    int error = sent < 0 ? errno : EIO;
    if (error != ENOSYS) {
      int blocked = error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
      udp_send_stats(owner, count, blocked ? 0 : -1);
      return error;
    }
    slot = s->fast.head;
  }
#endif
  /* Scalar builds retain per-syscall diagnostics. A successful empty
   * datagram consumes a slot even though send returns zero bytes. */
  for (unsigned i = 0; i < count; ++i) {
    uint16_t length = udp->slots[slot].length;
    const uint8_t *ptr = udp->slots[slot].is_zc ? udp->slots[slot].zc_data : udp->payload[slot];
    ssize_t n = send(fd, ptr, length, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n != length) {
      int scalar_error = n < 0 ? errno : EIO;
      int blocked = scalar_error == EAGAIN || scalar_error == EWOULDBLOCK || scalar_error == EINTR;
      udp_send_stats(owner, 1, blocked ? 0 : -1);
      return scalar_error;
    }
    ++*completed;
    udp_send_stats(owner, 1, 1);
    slot = udp->slots[slot].next;
  }
  return 0;
}

#ifdef __linux__
#ifndef SOL_UDP
#define SOL_UDP 17
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_MAX_SEGMENTS
#define UDP_MAX_SEGMENTS 64
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif

static void udp_enable_gro(owner_session_t *s)
{
  int one = 1;
  if (!setsockopt(s->transport->base.fd, SOL_UDP, UDP_GRO, &one, sizeof(one)))
    s->udp_gro = 1;
  else if (errno == ENOPROTOOPT || errno == EOPNOTSUPP || errno == EINVAL)
    ++s->owner->stats.udp_gro_unsupported;
  else
    trace(s->owner, "udp_gro_unavailable", s->id, s->transport, 0, errno, 17);
}

/* Linux emits a native int, unlike UDP_SEGMENT's u16. Also accept
 * a u16 ancillary value without assuming little-endian padding. */
static int udp_gro_size(struct msghdr *msg)
{
  for (struct cmsghdr *c = CMSG_FIRSTHDR(msg); c; c = CMSG_NXTHDR(msg, c)) {
    if (c->cmsg_level != SOL_UDP || c->cmsg_type != UDP_GRO) continue;
    if (c->cmsg_len == CMSG_LEN(sizeof(int))) {
      int size;
      memcpy(&size, CMSG_DATA(c), sizeof(size));
      return size > 0 && size <= UINT16_MAX ? size : -1;
    }
    if (c->cmsg_len == CMSG_LEN(sizeof(uint16_t))) {
      uint16_t size;
      memcpy(&size, CMSG_DATA(c), sizeof(size));
      return size ? size : -1;
    }
    return -1;
  }
  return 0;
}

enum { UDP_GSO_V4_BYTES = 1500 - 20 - 8, UDP_GSO_V6_BYTES = 1500 - 40 - 8 };

/* Batch ordinary messages up to the first legal pair. An empty datagram
 * must travel separately: a zero-byte tail has no GSO boundary. */
static unsigned udp_plain_prefix(const owner_session_t *s, unsigned count)
{
  const udp_fast_t *udp = &s->owner->udp;
  unsigned cap = IP_IS_V6_VAL(s->transport->pcb->local_ip) ? UDP_GSO_V6_BYTES : UDP_GSO_V4_BYTES;
  uint16_t slot = s->fast.head;
  uint16_t seg_len = udp->slots[slot].length;
  for (unsigned i = 0; i + 1 < count; ++i) {
    slot = udp->slots[slot].next;
    uint16_t len = udp->slots[slot].length;
    if (seg_len && seg_len <= cap && len && len <= seg_len) return i;
    seg_len = len;
  }
  return count;
}

/* Only the indexed, connected Direct queue reaches here. */
static int udp_gso_send(owner_session_t *s, unsigned *count, unsigned *completed)
{
  hev_owner_t *owner = s->owner;
  udp_fast_t *udp = &owner->udp;
  uint16_t slot = s->fast.head;
  uint16_t seg_len = udp->slots[slot].length;
  enum { MAX_SEGS = UDP_BATCH < UDP_MAX_SEGMENTS ? UDP_BATCH : UDP_MAX_SEGMENTS };
  struct iovec spans[MAX_SEGS];
  _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(seg_len))] = {0};
  struct msghdr msg = {.msg_iov = spans, .msg_control = control,
                       .msg_controllen = sizeof(control)};
  _Static_assert(sizeof(spans) + sizeof(control) + sizeof(msg) <= 4096,
                 "UDP GSO exceeds stack budget");
  /* IPv4 allows 65507 payload bytes, IPv6 65527. With at most 32 slots,
   * even the larger segment size fits with room to spare. */
  _Static_assert(MAX_SEGS * UDP_GSO_V4_BYTES <= 65507 - 8, "UDP GSO payload too large");
  unsigned total = 0, n = 0;
  while (n < *count && n < MAX_SEGS) {
    uint16_t len = udp->slots[slot].length;
    if (!len || len > seg_len) break;
    const uint8_t *ptr = udp->slots[slot].is_zc ? udp->slots[slot].zc_data : udp->payload[slot];
    spans[n++] = (struct iovec){(void *)ptr, len};
    total += len;
    if (len < seg_len) break;
    slot = udp->slots[slot].next;
  }
  *count = n;
  msg.msg_iovlen = n;
  struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
  cmsg->cmsg_level = SOL_UDP;
  cmsg->cmsg_type = UDP_SEGMENT;
  cmsg->cmsg_len = CMSG_LEN(sizeof(seg_len));
  memcpy(CMSG_DATA(cmsg), &seg_len, sizeof(seg_len));
  ssize_t sent = sendmsg(s->transport->base.fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
  hev_owner_snapshot_t *stats = &owner->stats;
  if (sent == total) {
    *completed = n;
    udp_send_stats(owner, n, n);
    ++stats->udp_gso_calls;
    stats->udp_gso_segments += n;
    stats->udp_gso_bytes += total;
    if (n > stats->udp_gso_max_segments) stats->udp_gso_max_segments = n;
    return 0;
  }
  int error = sent < 0 ? errno : EIO;
  int blocked = error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
  udp_send_stats(owner, n, blocked ? 0 : -1);
  /* Only a rejected request is safe to replay. A short positive return
   * is not a datagram count and must take the terminal socket path. */
  if (sent >= 0) return EIO;
  if (error == ENOPROTOOPT || error == EOPNOTSUPP || error == ENOSYS) {
    owner->udp_gso_unsupported = 1;
    ++stats->udp_gso_unsupported;
  } else if (error == EINVAL || error == EMSGSIZE || error == EIO) {
    s->udp_gso_disabled = 1;
    ++stats->udp_gso_fallback;
  } else return error;
  return udp_plain_send(s, n, completed);
}
#endif

static void udp_received(owner_session_t *s, int result)
{
  ++s->owner->stats.direct_received;
  trace(s->owner, "direct_receive", s->id, s->transport, 0, result, 0);
}

enum { UDP_RECV_BATCH = 8 };

static inline uint16_t udp_fold_csum(uint64_t sum)
{
  sum = (sum >> 32) + (uint32_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  sum = (sum >> 16) + (uint16_t)sum;
  return (uint16_t)~sum;
}

static inline unsigned udp_build_hdr_and_csum(const struct udp_pcb *pcb,
                                              uint8_t *hdr,
                                              uint8_t *copy_dst,
                                              const uint8_t *payload,
                                              uint16_t length,
                                              uint32_t fast_chksum)
{
  int v6 = IP_IS_V6_VAL(pcb->local_ip);
  unsigned ip_len = v6 ? 40U : 20U;
  unsigned hdr_len = ip_len + 8U;
  size_t total = (size_t)hdr_len + (size_t)length;
  uint16_t udp_len = (uint16_t)(8U + length);
  uint16_t udp_len_be = htons(udp_len);
  uint64_t psum = (uint64_t)htons(17U) + udp_len_be;
  if (v6) {
    uint32_t ver_tc_fl = htonl(0x60000000U | ((uint32_t)pcb->tos << 20));
    memcpy(hdr, &ver_tc_fl, 4);
    memcpy(hdr + 4, &udp_len_be, 2);
    hdr[6] = 17U;
    hdr[7] = pcb->ttl;
    memcpy(hdr + 8, ip_2_ip6(&pcb->local_ip)->addr, 16);
    memcpy(hdr + 24, ip_2_ip6(&pcb->remote_ip)->addr, 16);
    uint32_t a[8];
    memcpy(a, hdr + 8, 32);
    psum += (uint64_t)a[0] + a[1] + a[2] + a[3] + a[4] + a[5] + a[6] + a[7];
  } else {
    uint16_t tot_be = htons((uint16_t)total);
    uint16_t ip_id_be = htons((*hev_lwip_ip_id())++);
    hdr[0] = 0x45U;
    hdr[1] = pcb->tos;
    memcpy(hdr + 2, &tot_be, 2);
    memcpy(hdr + 4, &ip_id_be, 2);
    hdr[6] = 0U;
    hdr[7] = 0U;
    hdr[8] = pcb->ttl;
    hdr[9] = 17U;
    hdr[10] = 0U;
    hdr[11] = 0U;
    memcpy(hdr + 12, &ip_2_ip4(&pcb->local_ip)->addr, 4);
    memcpy(hdr + 16, &ip_2_ip4(&pcb->remote_ip)->addr, 4);
    uint32_t w[5];
    memcpy(w, hdr, 20);
    uint64_t isum = (uint64_t)w[0] + w[1] + w[2] + w[3] + w[4];
    uint16_t icsum = udp_fold_csum(isum);
    memcpy(hdr + 10, &icsum, 2);
    psum += (uint64_t)w[3] + w[4];
  }
  uint8_t *uh = hdr + ip_len;
  uint16_t sport_be = htons(pcb->local_port);
  uint16_t dport_be = htons(pcb->remote_port);
  memcpy(uh, &sport_be, 2);
  memcpy(uh + 2, &dport_be, 2);
  memcpy(uh + 4, &udp_len_be, 2);
  uh[6] = 0U;
  uh[7] = 0U;
  uint32_t uw[2];
  memcpy(uw, uh, 8);
  psum += (uint64_t)uw[0] + uw[1];
  if (length) {
#if SAKAMOTO_PRODUCT_HEV_FAST_CHKSUM
    if (copy_dst) {
      if (fast_chksum) {
        psum += sakamoto_lwip_chksum_copy(copy_dst, payload, (int)length);
      } else {
        memcpy(copy_dst, payload, length);
        psum += lwip_standard_chksum(payload, (int)length);
      }
    } else {
      psum += fast_chksum
        ? sakamoto_lwip_chksum(payload, (int)length)
        : lwip_standard_chksum(payload, (int)length);
    }
#else
    if (copy_dst) memcpy(copy_dst, payload, length);
    psum += lwip_standard_chksum(payload, (int)length);
#endif
  }
  uint16_t ucsum = udp_fold_csum(psum);
  if (!ucsum) ucsum = 0xffffU;
  memcpy(uh + 6, &ucsum, 2);
  return hdr_len;
}

/* Zero-pbuf direct UDP return output for connected Direct sessions.
 * Builds exact RFC 791/8200 + RFC 768 IP+UDP headers on the stack and invokes
 * owner->config.output() directly, eliminating 2 pbuf malloc/free cycles and
 * lwIP routing/output layers per returned UDP datagram. */
static int udp_direct_output_fast(owner_session_t *s, const uint8_t *payload,
                                  uint16_t length)
{
  hev_owner_t *owner = s->owner;
  HevSocks5SessionUDP *transport = s->transport;
  if (!owner->stats.running || s->closing || !transport || !transport->pcb)
    return ERR_IF;
  const struct udp_pcb *pcb = transport->pcb;
  int v6 = IP_IS_V6_VAL(pcb->local_ip);
  unsigned hdr_len = (v6 ? 40U : 20U) + 8U;
  size_t total = (size_t)hdr_len + (size_t)length;
  uint64_t id = s->facts.transport_session;
  ++owner->stats.output_calls;
  if (total > owner->config.max_packet_bytes) {
    ++owner->stats.output_rejected;
    failure(owner, HEV_OWNER_FAULT_OUTPUT_REJECTED, id, ERR_BUF);
    return ERR_IF;
  }
  uint8_t hdr[48];
  (void)udp_build_hdr_and_csum(pcb, hdr, NULL, payload, length, owner->stats.fast_chksum);

  hev_owner_span_t spans[2];
  unsigned count = 1U;
  spans[0] = (hev_owner_span_t){hdr, hdr_len};
  if (length) {
    spans[1] = (hev_owner_span_t){payload, length};
    count = 2U;
  }
  hev_owner_output_result_t result = owner->config.output(owner->config.opaque,
      spans, count, total, &s->facts, owner->config.generation,
      ++owner->output_serial);
  trace(owner, "output", id, NULL, total, result, count);
  if (result == HEV_OWNER_OUTPUT_ACCEPTED) {
    ++owner->stats.output_accepted;
    return ERR_OK;
  }
  ++owner->stats.output_rejected;
  failure(owner, result == HEV_OWNER_OUTPUT_NO_MEMORY
    ? HEV_OWNER_FAULT_OUTPUT_CAPACITY : HEV_OWNER_FAULT_OUTPUT_REJECTED,
    id, result);
  return result == HEV_OWNER_OUTPUT_NO_MEMORY ? ERR_MEM : ERR_IF;
}

/* Zero-copy direct UDP return output: payload is either already seated at
 * buf->base + buf->headroom (copy_src == NULL, recvmmsg zero-copy) or fused
 * copied+checksummed from copy_src (GRO multi-segment). Always consumes
 * ownership of buf->handle. */
static int udp_direct_output_zerocopy(owner_session_t *s,
                                      const hev_owner_return_buf_t *buf,
                                      const uint8_t *copy_src,
                                      uint16_t length)
{
  hev_owner_t *owner = s->owner;
  HevSocks5SessionUDP *transport = s->transport;
  if (!owner->stats.running || s->closing || !transport || !transport->pcb) {
    owner->config.release_return_bufs(owner->config.opaque, &buf->handle, 1U);
    return ERR_IF;
  }
  const struct udp_pcb *pcb = transport->pcb;
  int v6 = IP_IS_V6_VAL(pcb->local_ip);
  unsigned hdr_len = (v6 ? 40U : 20U) + 8U;
  size_t total = (size_t)hdr_len + (size_t)length;
  uint64_t id = s->facts.transport_session;
  ++owner->stats.output_calls;
  if (total > owner->config.max_packet_bytes || buf->headroom < hdr_len ||
      length > buf->max_payload) {
    owner->config.release_return_bufs(owner->config.opaque, &buf->handle, 1U);
    ++owner->stats.output_rejected;
    failure(owner, HEV_OWNER_FAULT_OUTPUT_REJECTED, id, ERR_BUF);
    return ERR_IF;
  }
  uint16_t data_offset = (uint16_t)(buf->headroom - hdr_len);
  uint8_t *payload_dst = buf->base + buf->headroom;
  (void)udp_build_hdr_and_csum(pcb, buf->base + data_offset,
                               copy_src ? payload_dst : NULL,
                               copy_src ? copy_src : payload_dst,
                               length, owner->stats.fast_chksum);
  hev_owner_output_result_t result = owner->config.output_zerocopy(
      owner->config.opaque, buf->handle, data_offset, (uint16_t)total,
      &s->facts, owner->config.generation, ++owner->output_serial);
  trace(owner, "output", id, NULL, total, result, 1);
  if (result == HEV_OWNER_OUTPUT_ACCEPTED) {
    ++owner->stats.output_accepted;
    ++owner->stats.udp_return_zc_packets;
    owner->stats.udp_return_zc_bytes += length;
    return ERR_OK;
  }
  ++owner->stats.output_rejected;
  failure(owner, result == HEV_OWNER_OUTPUT_NO_MEMORY
    ? HEV_OWNER_FAULT_OUTPUT_CAPACITY : HEV_OWNER_FAULT_OUTPUT_REJECTED,
    id, result);
  return result == HEV_OWNER_OUTPUT_NO_MEMORY ? ERR_MEM : ERR_IF;
}

/* One recvmsg (GRO) or batched recvmmsg (plain connected Direct) per task turn.
 * All segments borrow the owner scratch area synchronously with zero retained
 * pointers and independent policy/graph decisions per datagram. */
static int udp_receive(owner_session_t *s, unsigned capacity)
{
  hev_owner_t *owner = s->owner;
  HevSocks5SessionUDP *transport = s->transport;
  int fast_out = !transport->direct_destination_length && !s->local_udp &&
                 s->broker_state == 2 && transport->pcb != NULL;
#ifdef __linux__
  if (s->udp_gro) {
    _Alignas(struct cmsghdr) unsigned char control[CMSG_SPACE(sizeof(int))];
    struct iovec span = {owner->scratch, UINT16_MAX};
    struct msghdr msg = {.msg_iov = &span, .msg_iovlen = 1,
                         .msg_control = control, .msg_controllen = sizeof(control)};
    ssize_t n = recvmsg(transport->base.fd, &msg, MSG_DONTWAIT | MSG_TRUNC);
    if (n < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
    int size = (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ? -1 : udp_gro_size(&msg);
    if (size < 0 || n > UINT16_MAX) {
      udp_received(s, ERR_BUF);
      return 1;
    }
    unsigned remaining = (unsigned)n;
    unsigned segment = size && n > size ? (unsigned)size : remaining;
    if (remaining > segment) {
      unsigned count = (remaining + segment - 1) / segment;
      ++owner->stats.udp_gro_calls;
      owner->stats.udp_gro_segments += count;
      owner->stats.udp_gro_bytes += remaining;
      if (count > owner->stats.udp_gro_max_segments) owner->stats.udp_gro_max_segments = count;
    }
    /* A zero-length UDP datagram is data, not EOF. An oversized logical
     * datagram consumes only itself, never a valid short final segment. */
    unsigned char *payload = owner->scratch;
    do {
      unsigned length = remaining < segment ? remaining : segment;
      int result;
      if (length > capacity) result = ERR_BUF;
      else if (fast_out) {
        hev_owner_return_buf_t zbuf;
        if (owner->config.acquire_return_bufs &&
            owner->config.acquire_return_bufs(owner->config.opaque, 1U, &zbuf) == 1U) {
          if (zbuf.headroom >= 48U && zbuf.max_payload >= length) {
            result = udp_direct_output_zerocopy(s, &zbuf, payload, (uint16_t)length);
          } else {
            owner->config.release_return_bufs(owner->config.opaque, &zbuf.handle, 1U);
            ++owner->stats.udp_return_zc_fallbacks;
            result = udp_direct_output_fast(s, payload, (uint16_t)length);
          }
        } else {
          if (owner->config.acquire_return_bufs) ++owner->stats.udp_return_zc_fallbacks;
          result = udp_direct_output_fast(s, payload, (uint16_t)length);
        }
      }
      else result = hev_socks5_session_udp_direct_output(
          transport, payload, (uint16_t)length, &transport->pcb->local_ip);
      udp_received(s, result);
      remaining -= length;
      payload += length;
    } while (remaining && owner->stats.running && !s->closing);
    return 1;
  }
  if (fast_out && !owner->udp_recvmmsg_unsupported && capacity > 0 &&
      owner->config.acquire_return_bufs) {
    unsigned batch = UDP_RECV_BATCH;
    if (owner->config.return_available) {
      uint32_t avail = owner->config.return_available(
          owner->config.owner_index, owner->config.generation);
      if (avail < batch) batch = avail;
    }
    hev_owner_return_buf_t zbufs[UDP_RECV_BATCH];
    unsigned got = batch ? owner->config.acquire_return_bufs(owner->config.opaque, batch, zbufs) : 0U;
    if (got > batch) got = batch;
    if (got > 0) {
      int usable = 1;
      for (unsigned i = 0; i < got; ++i) {
        if (zbufs[i].headroom < 48U || zbufs[i].max_payload < capacity) {
          usable = 0;
          break;
        }
      }
      if (!usable) {
        uint32_t unused[UDP_RECV_BATCH];
        for (unsigned i = 0; i < got; ++i) unused[i] = zbufs[i].handle;
        owner->config.release_return_bufs(owner->config.opaque, unused, got);
        ++owner->stats.udp_return_zc_fallbacks;
      } else {
        struct iovec spans[UDP_RECV_BATCH];
        struct mmsghdr msgs[UDP_RECV_BATCH];
        memset(msgs, 0, got * sizeof(msgs[0]));
        for (unsigned i = 0; i < got; ++i) {
          spans[i].iov_base = zbufs[i].base + zbufs[i].headroom;
          spans[i].iov_len = capacity;
          msgs[i].msg_hdr.msg_iov = &spans[i];
          msgs[i].msg_hdr.msg_iovlen = 1;
        }
        int n = recvmmsg(transport->base.fd, msgs, got, MSG_DONTWAIT | MSG_TRUNC, NULL);
        if (n <= 0) {
          uint32_t unused[UDP_RECV_BATCH];
          for (unsigned i = 0; i < got; ++i) unused[i] = zbufs[i].handle;
          owner->config.release_return_bufs(owner->config.opaque, unused, got);
          if (n == 0) return 0;
          int err = errno;
          if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) return 0;
          if (err == ENOSYS || err == EOPNOTSUPP) {
            owner->udp_recvmmsg_unsupported = 1;
          } else {
            return -1;
          }
        } else {
          unsigned received = (unsigned)n <= got ? (unsigned)n : got;
          if (received < got) {
            uint32_t unused[UDP_RECV_BATCH];
            unsigned nu = got - received;
            for (unsigned i = 0; i < nu; ++i) unused[i] = zbufs[received + i].handle;
            owner->config.release_return_bufs(owner->config.opaque, unused, nu);
          }
          for (unsigned i = 0; i < received; ++i) {
            unsigned len = msgs[i].msg_len;
            if (!owner->stats.running || s->closing) {
              owner->config.release_return_bufs(owner->config.opaque, &zbufs[i].handle, 1U);
              continue;
            }
            if ((msgs[i].msg_hdr.msg_flags & MSG_TRUNC) || len > capacity) {
              owner->config.release_return_bufs(owner->config.opaque, &zbufs[i].handle, 1U);
              udp_received(s, ERR_BUF);
            } else {
              int result = udp_direct_output_zerocopy(s, &zbufs[i], NULL, (uint16_t)len);
              udp_received(s, result);
            }
          }
          return 1;
        }
      }
    } else {
      ++owner->stats.udp_return_zc_fallbacks;
    }
  }
  if (fast_out && !owner->udp_recvmmsg_unsupported && capacity > 0 &&
      owner->scratch_size >= capacity) {
    unsigned max_slots = (unsigned)(owner->scratch_size / capacity);
    unsigned batch = max_slots < UDP_RECV_BATCH ? max_slots : UDP_RECV_BATCH;
    if (owner->config.return_available) {
      uint32_t avail = owner->config.return_available(
          owner->config.owner_index, owner->config.generation);
      if (avail < batch) batch = avail ? avail : 1U;
    }
    struct iovec spans[UDP_RECV_BATCH];
    struct mmsghdr msgs[UDP_RECV_BATCH];
    memset(msgs, 0, batch * sizeof(msgs[0]));
    for (unsigned i = 0; i < batch; ++i) {
      spans[i].iov_base = owner->scratch + (size_t)i * capacity;
      spans[i].iov_len = capacity;
      msgs[i].msg_hdr.msg_iov = &spans[i];
      msgs[i].msg_hdr.msg_iovlen = 1;
    }
    int n = recvmmsg(transport->base.fd, msgs, batch, MSG_DONTWAIT | MSG_TRUNC, NULL);
    if (n < 0) {
      int err = errno;
      if (err == EAGAIN || err == EWOULDBLOCK || err == EINTR) return 0;
      if (err == ENOSYS || err == EOPNOTSUPP) {
        owner->udp_recvmmsg_unsupported = 1;
      } else {
        return -1;
      }
    } else if (n > 0) {
      for (int i = 0; i < n && owner->stats.running && !s->closing; ++i) {
        unsigned len = msgs[i].msg_len;
        int result = ((msgs[i].msg_hdr.msg_flags & MSG_TRUNC) || len > capacity)
          ? ERR_BUF
          : udp_direct_output_fast(s, spans[i].iov_base, (uint16_t)len);
        udp_received(s, result);
      }
      return 1;
    } else {
      return 0;
    }
  }
#endif
  int result = ERR_OK;
  int received = hev_socks5_session_udp_direct_receive(transport, owner->scratch, capacity, &result);
  if (received > 0) udp_received(s, result);
  return received;
}

/* Narrow the request at a run boundary, independently of any short send. */
static int udp_fast_send(owner_session_t *s, unsigned *count, unsigned *completed)
{
#ifdef __linux__
  if (*count > 1 && s->owner->config.udp_segment && !s->owner->udp_gso_unsupported &&
      !s->udp_gso_disabled) {
    unsigned plain = udp_plain_prefix(s, *count);
    if (!plain) return udp_gso_send(s, count, completed);
    *count = plain;
  }
#endif
  return udp_plain_send(s, *count, completed);
}

/* Detach with the original count, then publish only the unsent suffix.
 * Return the size of a fully sent request, or zero on a stall/partial. */
static unsigned udp_flush_ready(owner_session_t *s, unsigned count, uint64_t current_ms)
{
  hev_owner_t *owner = s->owner;
  udp_unready(s);
  if (current_ms >= s->deadline) {
    close_session(s, "udp_expired");
    return 0;
  }
  unsigned sent = 0;
  int error = udp_fast_send(s, &count, &sent);
  if (sent) {
    if (owner->stats.pressure_drain && owner->stats.pressure_active)
      ++owner->stats.pressure_drains;
    udp_release_prefix(s, sent);
    s->deadline = current_ms + owner->config.udp_idle_timeout_ms;
  }
  if (error == EAGAIN || error == EWOULDBLOCK)
    error = udp_write_interest(s, 1) ? errno : 0;
  if (error && error != EINTR) {
    failure(owner, HEV_OWNER_FAULT_SOCKET_IO, s->id, error);
    close_session(s, "udp_send_failed");
    return 0;
  }
  /* Only the last fast completion opens the legacy send gate. */
  if (!s->fast.count && s->transport->frames) hev_task_wakeup(s->task);
  else udp_ready(s);
  return sent == count ? sent : 0;
}

static uint32_t step_remaining_us(uint64_t start, uint32_t max_us)
{
  uint64_t elapsed = (now_ns() - start + 999) / 1000;
  return elapsed >= max_us ? 0 : max_us - (uint32_t)elapsed;
}

/* Sparse bursts get the whole slice without waiting for a batch. Only a
 * full, successful request earns extra attempts. A short send cancels
 * the bonus and any further FIFO sweeps. */
static void udp_fast_drain(hev_owner_t *owner, uint32_t max_us)
{
  enum { NORMAL_LIMIT = 128, BULK_LIMIT = 256, MAX_SLICE_NS = 200000 };
  unsigned turns = owner->stats.udp_fast_ready;
  unsigned pending = owner->udp.ready_packets;
  int sparse = pending <= 16 || (turns <= 16 && pending <= 2 * turns);
  unsigned attempted = 0, limit = NORMAL_LIMIT;
  uint64_t start = now_ns(), now = start;
  uint64_t available = (uint64_t)max_us * 1000;
  uint64_t normal = available / 2 < MAX_SLICE_NS ? available / 2 : MAX_SLICE_NS;
  /* Under pressure even fan-out without one full batch gets the bulk
   * slice up front. Reserve a fifth of the turn for other work. */
  uint64_t bulk = available * 4 / 5;
  if (bulk > MAX_SLICE_NS) bulk = MAX_SLICE_NS;
  int pressure = owner->stats.pressure_drain && owner->stats.pressure_active;
  uint64_t slice_ns = sparse ? available : pressure ? bulk : normal;
  if (sparse) ++owner->stats.udp_fast_sparse_drains;
  else ++owner->stats.udp_fast_bulk_drains;
  int efficient = 1;
  while (turns && attempted < limit && now - start < slice_ns) {
    owner_session_t *s = owner->udp.ready;
    --turns;
    unsigned count = s->fast.count < UDP_BATCH ? s->fast.count : UDP_BATCH;
    if (count > limit - attempted) count = limit - attempted;
    unsigned flushed = udp_flush_ready(s, count, now / 1000000);
    attempted += flushed ? flushed : count;
    if (!flushed) {
      efficient = 0;
      limit = NORMAL_LIMIT;
      if (!sparse) slice_ns = normal;
    } else if (flushed < count) {
      /* A run boundary is not backpressure. Rotate through the ready FIFO
       * and check the same time and packet budgets before its suffix. */
      if (efficient) ++turns;
    } else if (efficient && limit == NORMAL_LIMIT && pending >= 64 && count == UDP_BATCH) {
      limit = BULK_LIMIT;
      slice_ns = bulk;
    }
    if (!turns && efficient && !sparse) turns = owner->stats.udp_fast_ready;
    now = now_ns();
  }
  if (now - start > slice_ns)
    trace(owner, "udp_drain_overrun_ns", 0, NULL, now - start - slice_ns,
          now - start > available, sparse);
}
