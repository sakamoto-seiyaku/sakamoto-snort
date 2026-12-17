# Runtime Packet Ownership, Completion, and Quiesce Contract

Authoritative runtime invariants for the VPP-native C dataplane ([ADR-0005](../adr/0005-datapath-per-worker-flow-and-conntrack.md), [ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md)).

## Packet Materialization and Zero-Copy Handoff

- Normal Root NFQUEUE and Android VPN TUN ingress materialize each packet directly into VPP-owned buffer storage once; parsing runs once on the shared packet graph.
- Cross-worker handoff between a Platform I/O Lane and a FlowOwner moves VPP buffer indexes and metadata only, never copying full packet bytes.
- Only explicitly designated packet-graph nodes may mutate packet bytes; Rust and platform control layers never hold live VPP packet buffers.
- The owner-local HEV/lwIP VPN Flow Stack boundary uses bounded-quota VPP native `ref_count` zero-copy sharing (with immutable ingress payloads and explicit copy fallback when borrow quotas or segment sizes require it), keeping VPP and lwIP lifetimes strictly balanced and zero-debt on quiesce.

## Exactly-Once Origin Completion and Wake Ordering

- Every admitted packet obligation is settled exactly once using its original queue/descriptor generation and packet identity, freeing the native buffer on settlement. Root NFQUEUE verdicts settle on their originating Platform I/O Lane; Android VPN ingress runs single-threaded on `tun_io` (with owner-local SPSC slot release when enabled), while Android VPN return packets default to `tun_io` on low-concurrency traffic and may settle locally via nonblocking `write(tun_fd)` on their generating `FlowOwner` when topology-permitted or congestion-spillover-active (per amended [ADR-0006](../adr/0006-datapath-vpn-lwip-direct-egress.md)).
- When settlement performs an actual platform I/O attempt—such as a Root NFQUEUE verdict or an allowed Android VPN return packet's single nonblocking TUN `write`—the lane records that immediate syscall result (short writes and `EAGAIN` settle as failed completion attempts without unbounded retry). Obligations that do not write back to the platform interface (such as Android VPN original outbound packets settled as `ADMITTED`, `INPUT_REJECTED`, or drop/fault outcomes) complete settlement directly without issuing a TUN write syscall. In every case, completion settlement never implies downstream delivery.
- Under capacity or handoff rejection, the originating lane retains and settles the original buffer under bounded capacity-fault policy rather than rerouting to another owner or running owner-local state on an I/O worker.
- Cross-worker notification and TUN completion wakes use ordered coalesced eventfd/epoll signaling; waking runnable work must never depend on a later unrelated packet, CLI barrier, or periodic timeout rescue.

## Generation Isolation and Quiesce Drain

- Per-owner pools, return credits, expiry, and handoff state are capacity-checked and provisioned for the configured owner count `N` before packet admission; partial startup rolls back without silently reducing `N`.
- Shutdown quiesce stops new platform ingress first, maintains completion and transport progress through a bounded drain, and closes the lane only after all original and return-buffer obligations settle.
- No live packet buffer, completion token, or flow identity may cross a runtime generation.
