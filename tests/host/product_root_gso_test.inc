/* SPDX-License-Identifier: AGPL-3.0-only */
/* Included by the source-linked Root receiver fixture, under ASan/UBSan. */
static void
enqueue_capture(int fd, unsigned family, unsigned length, unsigned id,
             unsigned seq, int zero, int gap)
{
  static u8 wire[PRODUCT_ROOT_NFQUEUE_SLOT_BYTES + 4];
  static u8 ip[65212];
  memset(ip, 0, length);
  unsigned at = family == 4 ? 20 : 40;
  ip[0] = family == 4 ? 0x45 : 0x60;
  ip[family == 4 ? 9 : 6] = 6;
  u16 declared = htons(zero ? 0 : length - (family == 4 ? 0 : 40));
  memcpy(ip + (family == 4 ? 2 : 4), &declared, 2);
  ip[at] = 0x9c; ip[at+1] = 0x40; ip[at+2] = 1; ip[at+3] = 187;
  ip[at+12] = 0x50; ip[at+13] = 16;
  ip[at+14] = ip[at+15] = 255;
  u32 value = htonl(seq);
  memcpy(ip + at + 4, &value, 4);
  value = htonl(501);
  memcpy(ip + at + 8, &value, 4);
  memset(ip + at + 20, id, length - at - 20);
  struct nlmsghdr *nlh = (void *)wire;
  nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
  struct nfgenmsg *nfgen = NLMSG_DATA(nlh);
  nfgen->res_id = htons(176);
  u32 offset = NLMSG_LENGTH(sizeof(*nfgen));
  struct nfqnl_msg_packet_hdr hdr = {.packet_id=htonl(id), .hook=NF_INET_LOCAL_OUT};
  offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
  value = htonl(NFQA_SKB_CSUMNOTREADY | (length > 2048 ? NFQA_SKB_GSO : 0));
  offset = add_attr(wire,offset,NFQA_SKB_INFO,&value,4,4);
  value = htonl(length + gap);
  offset = add_attr(wire,offset,NFQA_CAP_LEN,&value,4,4);
  offset = add_attr(wire,offset,NFQA_PAYLOAD,ip,length,length);
  nlh->nlmsg_len = gap == 2 ? sizeof(wire) : offset;
  assert(send(fd,wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
}

static void
send_capture(int fd, unsigned family, unsigned length, unsigned id,
             unsigned seq, int zero, int gap)
{
  enqueue_capture(fd,family,length,id,seq,zero,gap);
  assert(!product_root_nfqueue_read_ready(&file));
}

static void
adaptive_receive(int sender, int receiver)
{
  reset(8,0,0,0);
  lane->fd = file.file_descriptor = receiver;
  lane->read_budget = 16;
  unsigned prepared=0, used=0, sent=0;
  /* Queue real datagrams before the first nonblocking call. A full read must not consume beyond its target. */
  const unsigned sizes[] = {2,4,8,16,16,8,4,2,2};
  const unsigned available[] = {30,0,0,0,1,1,1,1,0};
  for (unsigned i=0;i<sizeof(sizes)/sizeof(sizes[0]);i++) {
    for (unsigned j=0;j<available[i];j++)
      enqueue_capture(sender,4,128,++sent,101,0,0);
    assert(!product_root_nfqueue_read_ready(&file));
    prepared+=sizes[i];
    used+=i<4?sizes[i]:available[i];
    assert(lane->recv_calls==i+1 && lane->loan_prepares==prepared);
    assert(lane->receive_datagrams==used && lane->unused_loans==prepared-used);
    assert(queued==used && lane->receive_pool.outstanding==prepared-lane->receive_returns);
    release_queued();
    assert(lane->receive_returns==prepared && !lane->receive_pool.outstanding);
    assert(lane->receive_pool.normal_free==64 && lane->receive_pool.reserve_free==8);
  }
  assert(lane->receive_batches[16]==1 && lane->receive_batches[1]==4);
  assert(lane->recv_eagain==1 && lane->read_budget_exits==1);
  puts("Root adaptive recvmmsg: 2/4/8/16, sparse decay, EAGAIN, exact conservation PASS");
}

static void
gso_receive(void)
{
  int fd[2];
  assert(!socketpair(AF_UNIX,SOCK_DGRAM,0,fd));
  adaptive_receive(fd[0],fd[1]);
  for (unsigned family=4;family<=6;family+=2)
    for (unsigned zero=0;zero<=1;zero++)
      {
        reset(8,0,0,0);
        lane->fd = file.file_descriptor = fd[1];
        lane->read_budget = 4;
        lane->staging = mmap(NULL,PRODUCT_ROOT_NFQUEUE_ARENA_BYTES,
          PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        assert(lane->staging != MAP_FAILED);
        unsigned header = family == 4 ? 40 : 60;
        unsigned lengths[] = {1500,16384,65212,65212};
        u32 seq = 101;
        /* Hold all four loans over separate callbacks; no later batch may
         * overwrite bytes still borrowed by a remote owner. */
        for (unsigned i=0;i<4;i++) {
          send_capture(fd[0],family,lengths[i],73+i,seq,zero && i,0);
          seq += lengths[i]-header;
        }
        assert(queued==4 && !verdict_count && lane->gso_packets==3);
        assert(lane->gso_bounded_prefix==3 && lane->csum_not_ready==4);
        assert(lane->gso_bytes==16384+2*65212 && lane->gso_max_payload==65212);
        product_tcp_state_t state={0};
        product_packet_facts_t tcp={.ip_family=family,.protocol=6,.l3_status=1,
          .l4_status=1,.l4_header_length=20,.transport_length=20,.tcp_window=65535,
          .tcp_sequence=100,.tcp_flags=2};
        assert(product_tcp_update(&state,&tcp,1).update==PRODUCT_CT_UPDATE_VALID_NEW);
        tcp.tcp_sequence=500;tcp.tcp_acknowledgment=101;tcp.tcp_flags=18;
        assert(product_tcp_update(&state,&tcp,2).update==PRODUCT_CT_UPDATE_VALID);
        tcp.tcp_sequence=101;tcp.tcp_acknowledgment=501;tcp.tcp_flags=16;
        assert(product_tcp_update(&state,&tcp,1).timeout==PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);
        seq=101;
        for (unsigned i=0;i<4;i++) {
          const product_platform_packet_facts_t *platform=&captured[i].platform;
          assert(platform->availability & PRODUCT_PLATFORM_ROOT_CSUM_NOT_READY);
          assert(!!(platform->availability & PRODUCT_PLATFORM_ROOT_GSO)==!!i);
          vlib_buffer_t *b=&buffers[captured[i].buffer_index];
          product_packet_view_t view=product_packet_view(b,platform);
          assert(!b->current_data && b->current_length==128);
          assert(platform->availability & PRODUCT_PLATFORM_ROOT_STAGED);
          assert(view.length==lengths[i] && view.wire_length==lengths[i] && !memcmp(b->data,view.data,b->current_length));
          const u8 *payload=product_packet_slice(b,platform,header,view.length-header);
          assert(payload && payload[view.length-header-1]==73+i);
          assert(!product_packet_slice(b,platform,header,view.length-header+1));
          product_packet_ingress_t in={.data=view.data,.length=view.length,.wire_length=view.wire_length,
            .platform=*platform,.origin_obligation_id=captured[i].obligation.token};
          product_worker_layout_t layout={.worker_count=1};
          product_packet_lease_t lease;
          assert(product_packet_admit(&layout,&in,&lease)==PRODUCT_PACKET_OK);
          assert(lease.facts.packet_length==lengths[i] && lease.facts.destination_port==443);
          assert(lease.facts.transport_length==lengths[i]-header+20 && lease.facts.is_gso==!!i);
          assert(product_tcp_update(&state,&lease.facts,1).timeout==PRODUCT_CT_TIMEOUT_TCP_ESTABLISHED);
          seq+=lengths[i]-header;
          assert(state.peer[0].seqlo==seq);
          tcp.tcp_sequence=501;tcp.tcp_acknowledgment=seq;
          assert(product_tcp_update(&state,&tcp,2).update==PRODUCT_CT_UPDATE_VALID);
          if(i && !zero) {
            in.data=b->data;in.length=b->current_length;in.wire_length=b->current_length;
            assert(product_packet_admit(&layout,&in,&lease)==PRODUCT_PACKET_TRUNCATED_ENVELOPE);
          }
        }
        tcp.tcp_sequence=seq;tcp.tcp_acknowledgment=501;tcp.tcp_flags=17;
        assert(product_tcp_update(&state,&tcp,1).timeout==PRODUCT_CT_TIMEOUT_TCP_CLOSING);
        tcp.tcp_sequence=501;tcp.tcp_acknowledgment=seq+1;tcp.tcp_flags=16;
        assert(product_tcp_update(&state,&tcp,2).update==PRODUCT_CT_UPDATE_VALID);
        assert(state.peer[0].phase==PRODUCT_TCP_FIN_WAIT_2);
        release_queued();
        for(int gap=-1;gap<=2;gap++) if(gap) {
          send_capture(fd[0],family,65212,73,seq,0,gap);
          assert(last_verdict==NF_DROP && !lane->receive_pool.outstanding);
        }
        assert(verdict_count==3 && lane->ingress_envelope_rejected==3);
        assert(!product_root_nfqueue_main.graph_submit_fail_opens);
        assert(!munmap(lane->staging,PRODUCT_ROOT_NFQUEUE_ARENA_BYTES));
      }
  /* Bounded GSO copy_range=4096 with 8 KiB L2-resident slots: full wire_length
   * preserved via NFQA_CAP_LEN while readable bytes stay strictly <= 4096, and
   * non-GSO or DNS port-53 truncation remains fail-closed. */
  for (unsigned family=4;family<=6;family+=2)
    {
      reset(8,0,0,0);
      lane->fd = file.file_descriptor = fd[1];
      lane->read_budget = 4;
      lane->copy_range = PRODUCT_ROOT_NFQUEUE_DEFAULT_COPY_RANGE;
      lane->staging_slot_bytes = PRODUCT_ROOT_NFQUEUE_BOUNDED_SLOT_BYTES;
      lane->staging_arena_bytes = (size_t)PRODUCT_ROOT_RECEIVE_MAX_TOTAL * lane->staging_slot_bytes;
      lane->staging = mmap(NULL,lane->staging_arena_bytes,
        PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
      assert(lane->staging != MAP_FAILED);
      unsigned header = family == 4 ? 40 : 60;
      u32 wire_len = 65212;
      /* Send bounded 4096B GSO capture with NFQA_CAP_LEN=65212, IP length=0 (GSO). */
      static u8 wire[PRODUCT_ROOT_NFQUEUE_BOUNDED_SLOT_BYTES];
      static u8 ip[4096];
      memset(ip, 0, sizeof(ip));
      unsigned at = family == 4 ? 20 : 40;
      ip[0] = family == 4 ? 0x45 : 0x60;
      ip[family == 4 ? 9 : 6] = 6;
      ip[at] = 0x9c; ip[at+1] = 0x40; ip[at+2] = 1; ip[at+3] = 187;
      ip[at+12] = 0x50; ip[at+13] = 16; ip[at+14] = ip[at+15] = 255;
      u32 vseq = htonl(101), vack = htonl(501);
      memcpy(ip + at + 4, &vseq, 4); memcpy(ip + at + 8, &vack, 4);
      memset(ip + at + 20, 0x5a, sizeof(ip) - at - 20);
      struct nlmsghdr *nlh = (void *)wire;
      nlh->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET;
      struct nfgenmsg *nfgen = NLMSG_DATA(nlh);
      nfgen->res_id = htons(176);
      u32 offset = NLMSG_LENGTH(sizeof(*nfgen));
      struct nfqnl_msg_packet_hdr hdr = {.packet_id=htonl(201), .hook=NF_INET_LOCAL_OUT};
      offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
      u32 val = htonl(NFQA_SKB_CSUMNOTREADY | NFQA_SKB_GSO);
      offset = add_attr(wire,offset,NFQA_SKB_INFO,&val,4,4);
      val = htonl(wire_len);
      offset = add_attr(wire,offset,NFQA_CAP_LEN,&val,4,4);
      offset = add_attr(wire,offset,NFQA_PAYLOAD,ip,sizeof(ip),sizeof(ip));
      nlh->nlmsg_len = offset;
      assert(send(fd[0],wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
      assert(!product_root_nfqueue_read_ready(&file));
      assert(queued == 1 && !verdict_count && lane->gso_packets == 1);
      assert(lane->gso_bytes == wire_len && lane->gso_max_payload == wire_len);
      assert(lane->gso_bounded_prefix == 1);
      const product_platform_packet_facts_t *platform = &captured[0].platform;
      vlib_buffer_t *b = &buffers[captured[0].buffer_index];
      product_packet_view_t view = product_packet_view(b, platform);
      assert(b->current_length == 128);
      assert(view.length == 4096 && view.wire_length == wire_len);
      assert(product_packet_slice(b, platform, header, 4096 - header) != NULL);
      assert(product_packet_slice(b, platform, header, 4096 - header + 1) == NULL);
      product_packet_ingress_t in = {.data=view.data,.length=view.length,.wire_length=view.wire_length,
        .platform=*platform,.origin_obligation_id=captured[0].obligation.token};
      product_worker_layout_t layout = {.worker_count=1};
      product_packet_lease_t lease;
      assert(product_packet_admit(&layout, &in, &lease) == PRODUCT_PACKET_OK);
      assert(lease.facts.packet_length == wire_len && lease.facts.destination_port == 443);
      assert(lease.facts.transport_length == wire_len - header + 20 && lease.facts.is_gso == 1);
      release_queued();
      /* GSO truncated port-53 DNS MUST be rejected fail-closed. */
      ip[at+2] = 0; ip[at+3] = 53;
      hdr.packet_id = htonl(73);
      offset = NLMSG_LENGTH(sizeof(*nfgen));
      offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
      val = htonl(NFQA_SKB_CSUMNOTREADY | NFQA_SKB_GSO);
      offset = add_attr(wire,offset,NFQA_SKB_INFO,&val,4,4);
      val = htonl(wire_len);
      offset = add_attr(wire,offset,NFQA_CAP_LEN,&val,4,4);
      offset = add_attr(wire,offset,NFQA_PAYLOAD,ip,sizeof(ip),sizeof(ip));
      nlh->nlmsg_len = offset;
      assert(send(fd[0],wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
      assert(!product_root_nfqueue_read_ready(&file));
      assert(verdict_count == 1 && last_verdict == NF_DROP && lane->ingress_envelope_rejected == 1);
      /* Non-GSO truncated capture MUST still be rejected fail-closed. */
      ip[at+2] = 1; ip[at+3] = 187;
      hdr.packet_id = htonl(73);
      offset = NLMSG_LENGTH(sizeof(*nfgen));
      offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
      val = htonl(NFQA_SKB_CSUMNOTREADY);
      offset = add_attr(wire,offset,NFQA_SKB_INFO,&val,4,4);
      val = htonl(wire_len);
      offset = add_attr(wire,offset,NFQA_CAP_LEN,&val,4,4);
      offset = add_attr(wire,offset,NFQA_PAYLOAD,ip,sizeof(ip),sizeof(ip));
      nlh->nlmsg_len = offset;
      assert(send(fd[0],wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
      assert(!product_root_nfqueue_read_ready(&file));
      assert(verdict_count == 2 && last_verdict == NF_DROP && lane->ingress_envelope_rejected == 2);
      if (family == 6) {
        /* Truncated IPv6+extension-header GSO (even if inner L4 is DNS/53) MUST fail-closed DROP. */
        ip[6] = 0; /* Hop-by-Hop ext hdr */
        ip[40] = 17; ip[41] = 0; /* next=UDP, len=8B */
        ip[48] = 0x9c; ip[49] = 0x40; ip[50] = 0; ip[51] = 53;
        hdr.packet_id = htonl(73);
        offset = NLMSG_LENGTH(sizeof(*nfgen));
        offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
        val = htonl(NFQA_SKB_CSUMNOTREADY | NFQA_SKB_GSO);
        offset = add_attr(wire,offset,NFQA_SKB_INFO,&val,4,4);
        val = htonl(wire_len);
        offset = add_attr(wire,offset,NFQA_CAP_LEN,&val,4,4);
        offset = add_attr(wire,offset,NFQA_PAYLOAD,ip,sizeof(ip),sizeof(ip));
        nlh->nlmsg_len = offset;
        assert(send(fd[0],wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
        assert(!product_root_nfqueue_read_ready(&file));
        assert(verdict_count == 3 && last_verdict == NF_DROP && lane->ingress_envelope_rejected == 3);
      } else {
        /* Staged IPv4 fragment > 128 B MUST copy full fragment bytes (not truncated to 128 B). */
        u8 frag[1480]; memset(frag, 0x33, sizeof(frag));
        frag[0] = 0x45; frag[2] = (u8)(sizeof(frag) >> 8); frag[3] = (u8)(sizeof(frag) & 0xff);
        frag[6] = 0x20; frag[7] = 0; /* MF=1, offset=0 */
        frag[9] = 17;
        hdr.packet_id = htonl(202);
        offset = NLMSG_LENGTH(sizeof(*nfgen));
        offset = add_attr(wire,offset,NFQA_PACKET_HDR,&hdr,sizeof(hdr),sizeof(hdr));
        offset = add_attr(wire,offset,NFQA_PAYLOAD,frag,sizeof(frag),sizeof(frag));
        nlh->nlmsg_len = offset;
        assert(send(fd[0],wire,nlh->nlmsg_len,0) == nlh->nlmsg_len);
        assert(!product_root_nfqueue_read_ready(&file));
        assert(queued == 2);
        vlib_buffer_t *fb = &buffers[captured[1].buffer_index];
        assert(fb->current_length == sizeof(frag));
        release_queued();
      }
      assert(!munmap(lane->staging,lane->staging_arena_bytes));
    }
  close(fd[0]);close(fd[1]);
  puts("Root recvmmsg: GSO4/6, bounded copy_range=4096, checksum offload, zero lengths, delayed loans, CT/FIN, truncation PASS");
}
