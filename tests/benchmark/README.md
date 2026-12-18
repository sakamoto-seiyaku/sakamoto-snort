# Pixel 6a quick baseline

This is test traffic tooling, not a Product packet-domain implementation.
All main scores come from the actual Pixel 6a, serial `28201JEGR0XPAJ`.
The LAN peer's Linux numbers are only delivery and generator-headroom witnesses.

Each daily run has a **120-second global deadline**, including identity reads,
runtime starts, warmup, diagnostics, mode switches, normal teardown and JSON output.
The fixed measurement window is **5 seconds × 8 cells = 40 seconds**. No repeats,
rate sweeps, TLS, SNI or QUIC are included. Profiling is concurrent with the same
cells; pulling and rendering raw perf is a separate offline operation.

## One-time preparation

Use a unique output directory. Preparation builds C host/NDK helpers and uploads
only the test helper; it preserves the installed APK and rule source. It requires
an initially stopped runtime, existing KernelSU app authorization, existing
ordinary VPN consent, and a phone-reachable IPv4 LAN peer.

```sh
rtk proxy python3 tests/benchmark/pixel_quick.py prepare \
  --peer 192.168.4.5 --port 41020 \
  --output /tmp/pixel-baseline-prepared
rtk proxy /tmp/pixel-baseline-prepared/socket-load-host server 192.168.4.5 41020
```

Keep that peer running in its own terminal. TCP uses the selected port; UDP uses
that port through port+63. The phone helper sends actual sockets through Root
with the recorded app UID (KernelSU `su <uid>`, since `run-as` cannot execute
`/data/local/tmp` binaries), and through ordinary Product VPN with shell UID 2000.
The warmup requires a matching UID-attributed VPP FlowEntry at the real peer.
No controlled/validation VPN extras, worker resizing, flow-capacity changes or
rule writes are used. Android operations always use repo-local `./dev/adb`.

The manifest freezes APK/rule/helper identity, concurrency (4 I/O threads,
16 fixed TCP/UDP sockets or TCP-new window slots per thread), peer and profiling.
`--no-profile` is a distinct collection configuration; do not compare it with
profiled B0 as if the collection cost were identical. `--cell-ms 10000` is available
for an independently frozen configuration, but it must also pass the whole-run
deadline before becoming a baseline.

## Daily entry

```sh
rtk proxy python3 tests/benchmark/pixel_quick.py run \
  --manifest /tmp/pixel-baseline-prepared/manifest.json \
  --output build-output/pixel-quick-B0
```

For a separate ordinary VPN baseline, prepare with
`--suite ordinary-vpn-v1`. This freezes four VPN cells with the same workload
order, two lifetimes and 120-second deadline. It is a distinct series from the
eight-cell Root+VPN B0. The default suite still requires all eight cells.

```sh
rtk proxy python3 tests/benchmark/pixel_quick.py prepare \
  --suite ordinary-vpn-v1 --peer <reachable-LAN-peer> --port 41720 \
  --output build-output/vpn-prepared-<unique-id>
rtk proxy python3 tests/benchmark/pixel_quick.py run \
  --manifest build-output/vpn-prepared-<unique-id>/manifest.json \
  --output build-output/vpn-baseline-<unique-id>
```

Start the manifest's host peer separately before running. The VPN suite requires
ordinary `protectionRunning=true`, same-generation TUN progress, both ready
owners and the existing warmup UID/Flow checks. Before/after CLI records also
include `show product flow-stack`: per-owner limits, sessions, sockets, input
packets, copy counts, broker facts and rejection reasons. Capacity and rejection
counters remain explicit even when endpoint delivery succeeds.

After each lifetime's last measured window, the collector opens the native log
and holds its inode through normal stop and profile deletion. Only after VPP
exit does it copy the log, requiring this generation's two settled owners and
TUN stop record. This avoids borrowing historical validation/Root archives and
adds no reader polling during performance samples. Missing native evidence
makes the run `INCOMPLETE`; it does not change the ordinary startup path.

`--suite ordinary-vpn-fresh-v1` separately freezes a normal start/warmup/stop
for **each** of the four cells. Use it when isolating workloads from retained
Flow/session occupancy matters. It keeps the same initial occupancy guard,
capacity, four workloads and 120-second deadline, and requires native stop
evidence for all four generations. It is a distinct configuration from both
the two-lifetime VPN suite and the original eight-cell B0.

`--suite ordinary-vpn-tcp-fixed-v1` freezes **only ordinary VPN fixed TCP
download**, with one normal start/warmup/load/stop lifetime (default5 seconds;
`--cell-ms 20000` selects the long-download window). It retains
the same concurrency, UID/Flow/occupancy checks, 120-second total deadline and
generation-matched native stop audit. It is a distinct suite; it does not run
UDP, new-connection pressure or Root. Its manifest records a 15-second control
transport timeout and its CLI snapshots additionally retain `show runtime`,
`show buffers`, startup.conf and read-only interface facts. An optional frozen
`minimum_native_buffers` rejects insufficient actual pool size before pressure.
Its native log reader holds an inode before load and blocks on a FIFO until
stop or failure cleanup; it does not poll during performance measurement.
`report.py compare` requires exactly that one cell for this suite.

Freeze diagnostic controls in the manifest before collection:

- `trace_offcpu: true` adds scheduler tracing to the existing CPU-clock record.
  Report on-CPU and off-CPU modes separately. `vpn_waits.py` clips retained
  scheduler intervals to the actual client window and records loss explicitly;
  a lossy profile does not provide a complete wait-time budget. The helper
  reports `worker_tids` from each real TCP/UDP worker. The analyzer uses these
  identities to count switches to the receive threads, including switches in
  `tun_rx_batched`; a matching process name alone does not establish identity.
- `profiler_callgraph: "fp"`, `profiler_mmap_pages: 4096` and
  `profiler_await_exit: true` select lighter stack recording, a larger kernel
  buffer and completed-log collection. Verify frame pointers in the actual
  ELF, final record loss and exact symbols; these options do not prove loss
  absence by themselves. Keep the settings identical within a CPU comparison.
- `client_cpu_mask: "8"` limits only the measured VPN load client to CPU3.
  Its exec wrapper retains the actual inherited `Cpus_allowed` status and the
  collector verifies that mask; warmup and Product CPU placement stay fixed.
  A placement diagnosis is a separate cohort, not a Product optimization.
  Keep receiver placement equal within implementation comparisons. On the
  Pixel single-flow test, sharing the TUN worker's core with the receiver
  caused frequent preemption and changed automatic frequency selection.
  Record native direct controls and actual flow ownership as well as affinity;
  a 64-flow aggregate can hide this single-flow problem.
- `primary_handoff_credits: 32` or `48` uses the existing diagnostic CLI once
  before warmup, with primary64/completion128 queue slots unchanged. The graph
  must be active and empty; failed configuration makes the run incomplete.
  Both arms must freeze this operation, and no capacity retry is performed.

`vpn_progress.py` reads retained per-owner CLI deltas and generation-matched
stop evidence. `flow_stack.driver.ready_delay_ns` spans any pending schedule
request to node entry, including input-triggered work; it is not socket-ready
latency. `primary.rejection` separates credit exhaustion from enqueue failure.
`tun.capture_io` and `flow_stack.step_timing` report wall-clock spans, which
can include preemption. Keep round counts distinct from time occupancy.
`vpn_task_waits.py --run <result.json> --output <summary.json>` reconciles TCP
round/idle totals against first wake origins, with repeated `--run` for a cohort.
It reads `flow_stack.tcp_wait` and `flow_stack.tcp_wake` from the opt-in TCP
progress diagnostics: waiting before a wake and ready time after it are sums
of session wall intervals, distinct from the worker's off-CPU intervals.
See the [bounded progression and placement diagnosis](../../docs/testing/2026-10-21_VPN_LONG_TCP_SEGMENTS_AND_PROGRESS.md).

The default-OFF `SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT` combines at most eight
existing one-MSS TCP commits per receive round, native return next-frame
aggregation and at most64 ready TUN capture graph submissions per batch. It
does not change MTU/MSS, pool counts, ring/sndbuf size or TUN packet boundaries.
`flow_stack.tcp_receive` exposes rounds/read calls/commits/bytes/blocked/output
calls; `max_commits` is a lifetime maximum, not a delta. `tun.capture_batch`
measures graph publication, not fewer TUN read syscalls; `show runtime` gives
actual vectors/call. See the [fixed TCP experiment](../../docs/testing/2026-10-21_VPN_FIXED_TCP_BATCH.md).

`SAKAMOTO_PRODUCT_VPN_LARGE_SEGMENT_EXPERIMENT` retains its legacy option name
and now defaultsON with inner MTU10000/MSS9940. Set
`SAKAMOTO_PRODUCT_VPN_TUN_MTU=3000` for the earlier large-segment control, or
set the legacy optionOFF for MTU1500/MSS1360. The buffer-data override accepts
2048/3072/10240 and must exceed MTU. Data10240 selects the explicit VPP
`virtual-only` software pool on ordinary pages, with2048 actual buffers by
default; it does not permit buffer DMA. Use data10240 and the same actual pool
in both MTU3000/10000 comparison arms. The legacy physical-page allocator still
has its original page/stride geometry. `flow_stack.tcp_progress` reports
round-entry observations, `flow_stack.driver` reports ready delay/empty steps,
and `tun.return_detail`/`tun.write_size` distinguish return rejection and actual
packet sizes. The TCP collector retains `show physmem` and can enforce frozen
`expected_native_buffer_count`/`expected_native_buffer_data_bytes` before load.
See [long TCP evidence](../../docs/testing/2026-10-21_VPN_LONG_TCP_SEGMENTS_AND_PROGRESS.md).

`SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT` defaultsOFF. It gates socket
readiness by writable ring space and queued upload data, without changing owner
or budgets. Existing ACK wakeups proactively consume queued kernel data even
when read interest was paused. `interest_changes`, `read_pauses` and
`read_resumes` show actual mask transitions; the real `hold-ack` fixture checks
queued socket data resumes before a periodic timer could rescue it.

`SAKAMOTO_PRODUCT_VPN_TCP_BUFFER_EXPERIMENT` defaultsON from October 22,
selecting a 65,528-byte TCP send buffer and owner-local Direct ring (approximately
64 KiB); explicit OFF restores 32,768 bytes. `TCP_WND` stays 32,768 bytes and
window scaling stays disabled. The exact send capacity fits the existing
16-bit lwIP window type; 65,536 does not. The existing low-water threshold and
MSS 9,940 sanity checks remain enabled. Native `buffer_bytes` and ring/flight
peaks show actual capacity; RSS samples refer to one process and must not be
summed across threads. This is a user-selected capacity change; the earlier
fixed-download evidence records increased return-credit rejection and establishes
no performance gain for the new default. Historical artifacts retain their
original flags and identities. See the
[capacity decision](../../docs/archived/adr-legacy/adr-v1/0007-owner-local-lwip-direct-egress.md#2026-10-22-user-selected-tcp-send-buffer-capacity).

It runs Root, then ordinary VPN. Each mode uses this fixed order:

1. Start normally; warm the actual LAN/trace path; TCP fixed multi-flow download.
2. UDP fixed multi-flow, 1200-byte datagrams sent as fast as possible.
3. TCP new: bounded concurrency, connect → 24-byte echo → close.
4. Stop normally and start a fresh lifetime; UDP new: new source-port/destination-
   port combinations, four 1200-byte datagrams per tuple, then close.

The two churn cases never share a full Flow table. The first lifetime contains
both fixed groups before TCP churn; initial occupancy is recorded and must stay
below 10% of capacity before each measured group. This avoids eight costly
whole-runtime restarts. After normal native teardown and VPP process exit, the
test app is force-stopped before the next lifetime, preventing delayed Android
Service callbacks from racing with the next start. Natural background VPN traffic remains part of the actual
device environment and is visible in the counters; initial occupancy is not
claimed to be literally zero. Each Root stop checks native zero debts and the
product's hook/queue residue audit. Any deadline, transport, identity or lifecycle
failure produces `INCOMPLETE`; cells are never shortened or omitted for a PASS.

Each cell retains client/peer JSON, sampled per-thread VPP CPU/RSS, actual runtime
generation/PID, before/after CLI counters and sampler logs. UDP loss uses received
unique packets rather than send success; duplicates are separate. UDP input tuple
counts differ from peer underlay tuples, especially through VPN. TCP completed CPS
differs from VPP Flow creates. Flow creates and capacity misses are counter deltas,
including any simultaneous background traffic. Endpoint delivery is not asserted
to be fully admitted policy-path goodput; Root unadmitted accepts, queue/lane facts,
Flow-capacity bypass and TUN counters must accompany interpretation.

Busy Root windows must show capture-counter progress in the same generation;
new-connection windows must show actual VPP Flow creation. Endpoint success with
no native progress is `INCOMPLETE`. The comparison also revalidates older raw
CLI records, so a historical `COMPLETE` label alone cannot qualify such a run.
These checks establish some native progress, not full policy-path coverage.

Fixed TCP latency uses separate persistent echo probes. UDP latency uses separate
echo probes; TCP-new latency includes connect through the matching response.
Histogram upper bounds have 100 µs resolution up to one second; p99 is `null` if
the selected percentile overflows. Timeouts, errors and deadline cancellations
remain separate from successful latency samples. The fast run describes trends,
not thermal steady state, formal p99 qualification or electrical energy.

## Offline graphs and comparisons

```sh
rtk proxy python3 tests/benchmark/report.py collect \
  --run build-output/pixel-quick-B0/result.json \
  --output build-output/pixel-quick-B0-graphs \
  --symfs /path/to/matching-binary-cache
rtk proxy python3 tests/benchmark/report.py compare \
  --runs build-output/pixel-quick-B0/result.json build-output/pixel-quick-B1/result.json \
  --output build-output/pixel-quick-comparison
```

Collection uses the SDK's offline Inferno renderer (`--skip_collection`) and the
phone helper's actual monotonic start/end to exclude setup/teardown samples. It
checks Pixel metadata and reports unknown symbols. Use a cache with matching ELF
build IDs; a cache from another APK is not a symbol identity proof. The comparison
rejects incomplete or over-budget runs and changed benchmark parameters. APK
identity may differ across optimizations; device, rules, helper, load and collection
parameters must stay fixed. It produces standalone HTML and machine-readable JSON.
Graphs explicitly select on-CPU samples. Comparisons require the same suite,
all its cells in their frozen order, and the VPN suite's native stop evidence.

## Tool correctness

```sh
rtk proxy python3 tests/benchmark/check_socket_load.py
rtk proxy python3 tests/benchmark/check_capture.py
rtk proxy python3 tests/benchmark/check_vpn_baseline.py
rtk proxy python3 tests/benchmark/check_root_batch.py
rtk proxy python3 tests/benchmark/check_udp_burst.py
rtk proxy python3 tests/host/product_nfqueue_verdict_batch_test.py
rtk proxy python3 tests/host/product_root_pending_test.py
```

These local loopback checks verify socket workloads, connection/tuple ledgers,
duplicate accounting and peer reset between repeated runs. Their rates are never
used as Android performance results. Peer sequence/tuple sets are bounded and
report overflow explicitly. Failed calibration artifacts should be retained in
their own directories, not relabeled or overwritten as B0.

For a separately frozen mechanism experiment, the helper accepts optional
`UDP_FIXED_SOURCE_PORT_BASE [UDP_FIXED_SOURCE_PORT_STRIDE]` after the existing
`udp-fixed` client arguments. It binds all data sockets and four thread probes
before connecting; an occupied port fails explicitly. Without these arguments,
the four original workloads retain their existing socket behavior. The stride
defaults to 1; stride 2 avoids synchronized source/destination port low bits
putting this controlled cohort on one canonical owner. Freeze the new helper
hash and actual owner distribution before comparison; these runs are distinct
from historical B0. See the [withdrawn admit/owner experiment](../../docs/testing/2026-10-11_PIXEL6A_VPP_ADMIT_OWNER_BATCH.md)
for the qualified fixed-tuple setup and failed effectiveness gate.

The socket helper accepts client windows up to 60 seconds and monitor windows
up to 61 seconds. Its bounded duplicate bitmap covers 2^27 sequence values and
still reports overflow explicitly. These limits support separately frozen longer
experiments; the daily quick runner retains its existing window choices and
120-second deadline. See the [30-second repeated comparison](../../docs/testing/2026-10-11_PIXEL6A_VPP_ADMIT_OWNER_LONG.md).

## Frozen Root whole-path cells

`root_batch.py` collects one ordinary Root cell with nonempty applicable rules.
It requires the prepared Pixel manifest plus `rules_count`, `rules_revision`,
`applicable_rule_versions`, and optional frozen `resource_identity`. Both compared
artifacts must enable qualification instrumentation; only the candidate enables
`SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT`. The collector verifies installed APK,
helper, rules, generation, effective policy, app UID/peer/protocol progress, matched
ALLOW success and independent native-zero/capture-residue cleanup. It does not
install artifacts or mutate rules.

```sh
rtk proxy python3 tests/benchmark/root_batch.py \
  --manifest /path/to/frozen-manifest.json \
  --output build-output/root-batch-cell \
  --expect-batch on --case udp-fixed
```

Freeze duration, warmup, rate, flows and ports in the manifest before sampling.
The optional helper argument after source-port base/stride is a global offered
rate: payload packets/s for `udp-fixed`, connection attempts/s for `tcp-new`.
Other paced cases fail explicitly. Workers finish socket initialization before
the shared start; scheduled/offered/missed and capacity misses remain visible.
Separate UDP latency probes are outside that payload rate and also contribute
to policy traffic. Legacy calls without the rate retain their original behavior.

An optional `UDP_BURST_SIZE` after the offered rate groups global payload tickets
at one deadline. For example,4000pps with burst32 emits32 packets every8ms;
the total scheduled work and deadline stay fixed. Bursts require paced
`udp-fixed` and are bounded by16 messages per sender thread. The default burst1
retains the prior uniform schedule. `check_udp_burst.py` observes timing and
identities at independent receivers, including a partial final train.
In a Root manifest, set `udp_burst_size` together with `offered_rate`.

The primary VPP process CPU and Policy-Qualified SUCCEEDED deltas share before/
after batch CLI boundaries; delivery and p99 use the actual client boundaries.
TCP churn additionally requires real Flow create/end progress. Collector
`COMPLETE` does not imply the separately frozen coverage, capacity, delivery and
paired-p99 guards passed. Retain failed windows and do not retry until favorable.
See the [whole-path experiment record](../../docs/testing/2026-10-11_ROOT_WHOLE_PATH_BATCH_EXPERIMENT.md)
for the completed 18-window protocol, raw identities, all failures and offline
paired statistics. Its manifests are historical after the original rules were
restored; prepare a new frozen manifest for a new campaign.

For batch/prefetch experiments, verify actual density across admit, per-target
primary publication, policy protection windows, completion publication and
origin frames before comparing CPU. A configured window size is not evidence
that the runtime filled it. Full-speed input can establish mechanism coverage
while saturating receive/pending capacity; retain these failures separately.
Pair exact-APK flamegraphs with the batch counters: a flamegraph locates CPU
costs, while counters show where work became singleton. Current profiles and
symbols verified against the stripped APK payload are linked from the record.

Root 独立 verdict 的发送实验使用 `SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_EXPERIMENT`，
默认 OFF，并要求现有 `SAKAMOTO_PRODUCT_ROOT_BATCH_EXPERIMENT=ON`。对照双方都打开
图内批处理；`SAKAMOTO_PRODUCT_ROOT_VERDICT_BATCH_MODE=scalar|sendmmsg|packed`
在同一 origin window 内选择逐包 sendto、多数据报 sendmmsg 或单数据报的多个独立
verdict。窗口最多 16 条现成 completion，不增加等待或 packet-ID 范围判决。
`show product root lanes` 的 `root.verdict_io` 行分别记录 graph sendto calls、sendmmsg
calls/requested/sent/partial、windows/messages 和 packed calls/messages/bytes/mixed/max；
ingress bypass 和配置发送不进入这些 graph syscall 计数。syscall、datagram 和独立消息
是三个计量单位；`root.control` 单独记录错误回包，不建立 ACK 等待或确认每条 callback。
这些计数须与成功 verdict、有效策略 Q、实际 graph density 和旁路一起读取，不能把
requested messages 当作已发送成功。部分发送的未知边界不重发，未尝试尾部各发送一次。
packed 的异常短返回按整组 unknown，不使用 sendmmsg 的 positive-count prefix 规则。
Root 测量前使用 `product packet-trace limit 0`，要求收到明确的
`packet.trace_limit=0`；0 在 CLI barrier 下关闭未来包的 trace，保留 ordinal 和既有包的
trace flag，正数 cap 仍只允许在首包后增大。healthy 边界的 kernel packet-ID invariant
须经过零 pending/queue 和稳定 native 计数核查，未评估的边界不能算旁路为零；它不覆盖
ID 分配之前的 queue-full FAIL_OPEN。
`root.receive` 另记录 `pending_collisions/full/duplicate_ids` 和
`ingress_normal/envelope/completion/graph`，区分物理槽冲突、真实满池与直接旁路原因。
completion ledger 保持 64 个记录；home 冲突时使用空闲物理槽，按原 ID/token/generation
完成查找和结算。碰撞计数本身不是 bypass；须同时读取拒绝原因和资源守恒。
2026-10-13 的独立计时 helper 与 off-CPU 诊断保留在实验记录的各自证据目录；CPU 分析
明确选择 on-cpu 模式。新增计时和 profiling 不与历史 helper 的 CPU 值直接配对。
精确 unstripped companion 可通过 `SAKAMOTO_ANDROID_PRODUCT_SYMBOLS_DIR` 保存；重新
strip 后必须匹配 APK payload 才用于离线火焰图。实现、原始身份和当前结论继续记录在
[整链实验](../../docs/testing/2026-10-11_ROOT_WHOLE_PATH_BATCH_EXPERIMENT.md)。


Root 通用 I/O 诊断入口为 `product root io-tuning <lane> <read-budget 1..64>
<RCVBUF-request-bytes>`。命令在标准 worker barrier 内要求活动 lane 和空的全局
packet graph，设置只属于当前 generation；正常重启恢复 budget64 和默认 socket
容量。request0保留当前容量，正值只使用普通 SO_RCVBUF（最多1 MiB）；每次读取
实际 getsockopt 值。set 后 get 失败时 requested 已更新、effective=0、budget 不提交，
调用方必须将其视作失败。Linux 返回容量与请求值不可混用，且容量上限不是实际 RSS。

`show product root receive` 追加 `root.io`：read_budget、rcvbuf_requested/effective、
callbacks、empty_callbacks、budget_exits、callback_datagrams/max、recv_calls 和
recv_eagain/eintr/enobufs。callback_max 是本代最大值，不能用两次最大值相减；其余
累计计数取同代差值。读取预算统计实际 callback 内 recv 次数（控制数据报也占预算），
不会增加 receive buffers、completion slots、credits 或等待未来包。普通 socket
buffer 控制不修改 maxlen、flags、sysctl、SO_RCVBUFFORCE 或 GSO。

```sh
rtk proxy python3 tests/host/product_root_io_test.py
```

该 Host fixture运行实际接收 callback、receive pool、reserve 和 deactivate，覆盖
预算64/32/1、部分 batch flush、错误路径与 socket capping/读回失败可见性。
2026-10-13 的通用 I/O 真机比较执行7个流量窗口后因 owner-live 启动护栏中止；
全部窗口均未通过交付资格，剩余轻载/空闲/压力探针未执行，不能声称缓冲扩容收益。
原 APK/规则和 Stopped 已恢复，详情与 exact-APK 火焰图见
[本轮记录](../../docs/testing/2026-10-11_ROOT_WHOLE_PATH_BATCH_EXPERIMENT.md#通用-io-配置与预算对照--2026-10-13)。

Root容量诊断另有 `product root capacity-tuning <lane> <normal slots64|128>`
和 `product root maxlen-tuning <lane> <1..65536>`，要求空packet graph，后者还要求
空socket并验证匹配的Netlink ACK，不消费意外packet消息。正常重启回到normal/pending64、
maxlen1024；128槽接收池和身份账本配套调整，reserve仍8。原64记录说明适用于默认档。
`root.capacity`记录实际normal/pending容量及generation内loan/pending高水位（含预热），
不能对最大值取差值。`tests/host/product_root_capacity_test.py`覆盖实际128个碰撞身份、
重复/历史排除、逆序UNKNOWN drain、事务式扩容和ACK异常的不消费行为。

2026-10-13独立容量对照保留37个固定窗口与全部精确符号CPU-only火焰图：一个组合16k UDP
窗口完整通过，但未证明整体CPU效率收益；32k/64k及TCP不合格，TCP名义双lane实际只一lane。
扩容档不作为原固定预算batch规格的默认采用验收。原APK/配置/Stopped已恢复，
见[全部结果与界限](../../docs/testing/2026-10-13_ROOT_NFQUEUE_CAPACITY_TUNING.md)。

## MAX6v2 / MAX7 · ordinary VPN scaling on Pixel 6a

Start with a stopped, consented debug APK, the selected benchmark network and
the same rules on both arms. The fixture uses root for veth/netns, diagnostics
and profiling through `./dev/adb`; the product uses ordinary VpnService. The
traffic client is shell UID 2000 on CPU6; the peer runs on CPU7. Prepare once
per installed APK **after** updating the helper. The collector does not install
APKs. Use fresh output directories.

```sh
rtk proxy python3 -B tests/benchmark/pixel_quick.py prepare \
  --suite ordinary-vpn-v1 --peer 10.251.99.2 --port 40720 --no-profile \
  --output build-output/max7/prepared-A
rtk proxy python3 -B tests/benchmark/max7_vpn_scaling.py \
  --manifest build-output/max7/prepared-A/manifest.json --label M6 \
  --mode quick --port-base 8000 --out-dir build-output/max7/A1
rtk proxy python3 -B tests/benchmark/max7_vpn_scaling.py \
  --manifest build-output/max7/prepared-A/manifest.json --label M6 \
  --mode tcp1-causal --cpu-placement 1,2,3,4:5 --owner 0 --client-port 23000 \
  --port-base 19000 --out-dir build-output/max7/causal-A
rtk proxy python3 -B tests/benchmark/max7_vpn_limits.py \
  --candidate build-output/max7/causal-A --out-dir build-output/max7/causal-report
```

### Choose the experiment

- Default placements: `1:2`, `4:5`, `1,2:4`, `4,5:2`, `1,2,3,4:5`. Add
  `--extended` for `1:4`, `1:5`, `4:2`, `1,2,3:4`, `1,2,3:5` or repeat
  `--cpu-placement` to select individual cells. Reserve 2048 consecutive
  destination ports per placement per arm (DIRECT first, VPN second).
  Use disjoint A/B ranges, e.g. 8000 and 32000. TCP uses cold ports verified
  in both TCP socket tables. Each UDP stage starts at its own aligned
  64-port base from `max6_vpn_report.port_plan()`. The ready message must
  cover the whole block. A 61-tuple result is INVALID, never rescaled.
- `quick`: fresh TCP1, TCP64 → TCP1 → TCP64 → TCP-new → UDP 12k, independent
  ordinary single- and eight-destination TCP-new, UDP 12k/24k/unpaced,
  5 s idle and a cold/warm 16-packet burst pair. Each group uses a fresh
  generation. There is no VPN idle cell in the stopped DIRECT arm.
- `full`: longer windows plus TCP-new 100/200 attempts/s, the independent
  100/s EOF diagnostic, 60/180 s eight-port churn, UDP 8/16/32/48/64k,
  60 s idle and 1/3/10/30 s silence. At 30 s the ordinary HEV session has
  expired: measure cold only. Use `--burst-samples 20` per round for 100
  independent bursts per silence over five pairs. Warm requires zero new
  Broker requests and cold requires at least 16. Both require 16/16 echoes.
- `tcp1-causal`: F0 fresh TCP1, F1 immediately after TCP64 (no deliberate
  sleep), F2 after TCP64 and confirmed empty transport. Replay reports
  actual inter-window gaps. Drain timeout after 180 s invalidates F2.
  The Pixel IPv4 hash selects destinations for the same download owner and
  a stable probe owner. Actual CT UID, ports, worker, reply progress and
  owner commit bytes are authoritative. Change `--owner` to isolate a
  different core. Keep interest/cadence build switches fixed for F0–F2.
- `--broker-timing` temporarily sets the timing log property and restores
  its prior value. Use it in a separate diagnostic round. Java distributions
  (including queue, lock, dup, protect, bind, close and reply) and native
  enqueue/receive/round-trip distributions belong to the generation in
  `broker_by_generation`. Receive wait includes blocking. Never subtract
  percentiles or attribute a generation total to one sequential window.

### Endpoint and replay contracts

`socket-load server IP BASE [TCP_PORT_COUNT [UDP_PORT_COUNT]]` keeps the
1/64 defaults. Append `--client-port P` to `client IP PORT ID tcp-fixed MS 1 1`
to bind P and P+1 (probe). `timeseries_100ms` counts delivered bytes per
bin, including the last partial bin. `zero_progress_ms_per_second` sums
empty bins; `max_stall_ms` measures inter-read gaps including the edges.
`tcp_info` samples at close or peer query (client inner leg, peer outer sender);
null means unavailable. TCP-new accepts `--dst-port-span N` (1–64). Keep
the plain 24-byte echo → close result separate from `tcp-new-eof` or
`tcp-new --mode close-eof` (append the option after positional arguments).
Per-port attempts, connect errors, EOF debt and oldest deadline cancellation
remain visible. Only completed echoes backed by CT creates without capacity
misses qualify for tracked CPS.

```sh
rtk proxy python3 -B tests/benchmark/max7_vpn_limits.py \
  --baseline build-output/max7/A1 --candidate build-output/max7/B1 \
  --out-dir build-output/max7/AB1
rtk proxy python3 -B tests/benchmark/test_max6_vpn_report.py
rtk proxy python3 -B tests/benchmark/test_max7_vpn_limits.py
```

Repeat baseline/candidate arguments in acquisition order within each arm.
For the burst reference use a matched MAX5v2 arm labelled \`MAX5v2\`.
Qualification requires at least five alternating pairs (ABBA or BAAB
blocks), the same device, Android build, helper, rules, MTU and topology,
and ≥1000 TCP probes per arm. `summary.md` lists median/worst rates and
paired changes. `limits.json` retains per-window checks, costs, pressure,
owner attribution and the attained coverage of the paired median interval
(only 93.75% for five independent pairs). Exit codes: PASS 0, FAIL 1,
OPEN 2. Invalid captures cannot pass. Missing bypass, energy, thermal or
long-term evidence remains OPEN; instant battery current is not energy.

Replay reads raw evidence, not cached metrics. Each VPN window brackets
the client with CLI (the registered flow command is `show product flows`),
task identity, affinity, user/system ticks, scheduler, frequency, RSS/PSS
and environment snapshots. Rates use client monotonic elapsed time. The
UDP ledger reports signed differences and total VPP CPU per unit at each
stage. TUN, primary, policy and HEV include concurrent traffic and probes;
without an explicit policy counter, publications less policy drops is only
a bound. Negative gaps expose mixed scope. Only peer-deduplicated payload
counts toward goodput. DIRECT (P0) and full-core projections are separate
from product measurements (P1 TUN, P2 graph, P3 transport, P4 Broker/socket,
P5 end-to-end). Lost WSL replies retry reads, never the load. Check
`campaign.json`, `peer-cleanup.txt`, `placement-before.json` and native
stop logs before resuming after interrupted teardown.

### Profile against an unprofiled round

```sh
rtk proxy python3 -B tests/benchmark/max7_vpn_profile.py capture \
  --manifest build-output/max7/prepared-A/manifest.json --label M6-profile \
  --mode quick --port-base 32000 --out-dir build-output/max7/profile-A
rtk proxy python3 -B tests/benchmark/max7_vpn_profile.py report \
  --round build-output/max7/profile-A --control build-output/max7/A1 \
  --symbolizer "$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-symbolizer" \
  --object "$RECORDED_DSO=$MATCHING_UNSTRIPPED_ELF" --out-dir build-output/max7/hotspots
```

Use NDK r29's simpleperf directory with `--sdk` if it differs from the
repository default. Repeat `--object` for exact recorded DSO paths. The
reports retain every sampled leaf, split VPP workers and RuntimeService
threads by TID and user/kernel domain, and compare CPU-clock shares with
independently bracketed /proc ticks. PMU counts are in-window sample-period
estimates. No off-CPU duration is added to CPU service. Unsupported events,
unresolved syscall attribution and missing denominators yield absent/null
costs. Compare `profiled_over_control` before using hotspot evidence.

## MAX5 ordinary VPN · Pixel 6a

Use a stopped, consented **debug** build on Pixel `28201JEGR0XPAJ`. The test
fixture needs a root shell for its private network namespace and /proc reads.
The traffic client runs as Android shell UID 2000 on CPU6, the peer on CPU7;
the app itself uses ordinary VPN protection. No external peer is required.
Keep the same rules, DNS, observation settings, network, charging and thermal
conditions across both arms.

### Build one variable at a time

UDP batch, TCP progress and TCP batch default to **OFF**. For each arm use
the same setting for the Host artifact, Android native stage and APK assembly.
For example, with the normal VPP inputs and explicit Android stage directory
already exported:

```sh
export SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=ON
export SAKAMOTO_PRODUCT_VPN_TCP_PROGRESS_EXPERIMENT=OFF
export SAKAMOTO_PRODUCT_VPN_TCP_BATCH_EXPERIMENT=OFF
rtk proxy tools/product/build-host-artifact.sh
rtk proxy app/android-runtime/scripts/build-debug-apk.sh --stage-only
rtk proxy app/android-runtime/scripts/build-debug-apk.sh --apk-only
```

Both builders also accept the corresponding
`-DSAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=ON` form (CLI overrides environment).
For the progress arm, set UDP batch OFF and TCP progress ON; use all OFF for
scalar. The named cache slots stay bounded. The flags enter the flavor record
and CMake arguments; builders check the effective CMake cache before publication.
An APK-only stage missing any of these fields, duplicating it or disagreeing
with the request must be restaged.

The broker samples log settings at startup. For per-session S237 evidence set
`log.tag.SakamotoSocketBroker` to `DEBUG` before starting the VPN; for cumulative
timings set `log.tag.SakamotoBrokerTiming` to `DEBUG`. Use `./dev/adb shell setprop`
and restore the prior values after diagnosis. `broker_summary` is per owner and
generation, every 1024 replies and at exit for the remainder. Receive includes
blocking wait; reply includes received-FD release. Keep both diagnostics off
for timed A/B runs.

### Collect and compare

Prepare after installing each APK. Use a fresh output directory per run;
the campaign does not install or switch APKs. Example for one A window set:

```sh
rtk proxy python3 -B tests/benchmark/pixel_quick.py prepare \
  --suite ordinary-vpn-v1 --peer 10.251.99.2 --port 40720 --no-profile \
  --output build-output/max5/prepared-A1
rtk proxy python3 -B tests/benchmark/max5_vpn_campaign.py \
  --manifest build-output/max5/prepared-A1/manifest.json --label MAX4v2 \
  --mode quick --cpu-placement 1,2 --out-dir build-output/max5/A1
```

Repeat for B1 with the MAX5 APK, then run offline:

```sh
rtk proxy python3 -B tests/benchmark/max5_vpn_report.py \
  --baseline build-output/max5/A1 --candidate build-output/max5/B1 \
  --out-dir build-output/max5/comparison
rtk proxy python3 -B tests/benchmark/test_max5_vpn_report.py
```

The offline tests read `../v3-perfmax/vpn-baseline` relative to the repo root
or `MAX5_VPN_BASELINE` if supplied. Only the archive-specific cases skip when
those original files are absent.

- **quick**: fresh TCP64, TCP1, TCP-new, UDP 12 kpps and unpaced windows
  (6 s each), then TCP64 → TCP-new → UDP 12 kpps in one generation, idle,
  and a cold/warm pair of 16-datagram bursts. **full** uses 20 s main windows,
  adds paced TCP-new at 100/200 attempts/s, UDP at 8/16/24/32/48/64 kpps,
  60 s idle, and 3/10/30 s silent bursts. The 30 s case is cold only: the
  ordinary UDP session expires earlier. A warm window rejects reauthorization.
- Owner/I/O defaults to `1,2`; use `4,2`, `1,4` or `4,5` only in matched arms.
  Each lifetime verifies normal stop and the native debt log. The campaign
  restores the original worker-placement XML (including absence). It refuses
  preexisting fixture links/routes, owns `mx4host` ↔ `mx4peer`, and places
  `pref 14000 to 10.251.99.2/32 lookup main` **after** VPN priority 13000.
  Peer reset/query run inside the namespace. A valid window needs matching
  UID/tuple progress, TUN and HEV deltas, and independent peer receipts.
- Run **ABBA + BAAB** for formal comparisons. Repeat `--baseline` and
  `--candidate` in acquisition order within each arm. `report.md` and
  `report.json` use paired ratios, per-window limits and nearest-rank burst
  p99 across repetitions. Probe latencies are histogram upper bounds; null
  means no successful sample or overflow. UDP delivery divides distinct
  receipts by offered payloads; goodput uses distinct peer bytes and actual
  client elapsed time. Pacing misses above 1% fail the rate comparison.
  Capacity misses disqualify tracked CPS. CPU uses same-task tick deltas;
  TCP64 RSS peak is sampled during client time, never a lifetime maximum.
- The campaign exits nonzero for invalid windows and retains raw evidence.
  Report exit 1 means a failed gate; 2 means open evidence (including power,
  scheduler wakeups and thermal/long-run checks that require separate
  measurements). The measured-window verdict is shown separately. A lost ADB
  response is recovered from the same remote result, not by replaying load.
  On interrupted cleanup inspect `campaign.json`, `placement-before.json`,
  `peer-supervisor.log` and `peer-cleanup.txt` before restarting.

### Helper compatibility

`tcp-new` still sends a 24-byte echo and has one 1 s timeout from the attempt
start. `tcp_{connect,send,echo}_timeouts` partition that total by outstanding
stage. Connect timing ends at SO_ERROR success; echo timing starts after
the full write. Both add p50/p95/p99 upper bounds in µs. The per-interval
arrays use 1 s bins (last possibly partial); inflight at deadline equals
cancelled, not timed out.

Only `udp-burst` takes `[FIXED_SOURCE_PORT_BASE [SILENCE_MS]]` after the
original required arguments. Silence is inside MS and defaults to 300 ms.
Example: `client 10.251.99.2 40720 7 udp-burst 4600 1 16 24000 3000`.
The existing paced UDP shape remains
`client 10.251.99.2 40720 7 udp-fixed 20000 4 16 25000 1 12000 1`.

## Ordinary VPN UDP ready-send experiment

`SAKAMOTO_PRODUCT_VPN_UDP_BATCH_EXPERIMENT=ON` selects bounded `sendmmsg`
inside an existing owner-local HEV Direct UDP session; the default is OFF.
Android and Host builders pass and record the switch. APK assembly rejects a
stage built with a different setting. There is no delay to collect a batch:
one task turn sends at most eight already queued datagrams, with at most 64
pbuf spans across the call, then returns to receive/scheduling. All messages
use the same successfully bound/protected connected socket. Packet, session,
PCB, Flow and return-credit capacities are unchanged.

`show product flow-stack` includes `flow_stack.udp_send` per owner: actual
`calls`, `requested`, successfully consumed `datagrams`, positive-prefix
`partial`, transient `blocked`, and lifetime request `max`. Use same-generation
counter deltas; `max` is a lifetime maximum and must not be subtracted. Configured
batch size alone does not prove runtime density. A positive prefix frees only
its own queued pbufs; unsent messages retain ownership for later scheduling.
EAGAIN/EINTR retains the queue; terminal failure closes the session and drains
remaining input ownership without replay. The tests exercise actual sockets,
partial send capacity, zero-length/chained datagrams, and descriptor limits.

The October 21 independent baseline, failed two-lifetime campaign and separate
four-lifetime comparison are recorded in
[`2026-10-21_ORDINARY_VPN_BASELINE_AND_UDP_SEND.md`](../../docs/testing/2026-10-21_ORDINARY_VPN_BASELINE_AND_UDP_SEND.md).

## S304 local-owner versus dedicated-I/O Product VPN comparison

[`s304_vpn_topology.py`](s304_vpn_topology.py) runs six independent ordinary
Product windows: old N=2, new N=2 twice, old N=2, then new N=1 and N=3.
It verifies installed APK/native bytes, actual worker affinity, TUN capture,
FlowOwner count, endpoint progress and zero native stop debt, and restores the
specified original APK even after an incomplete attempt. Run from the repo root
with the Pixel stopped, saved benchmark LAN selected, and the Host peer running:

```sh
rtk proxy python3 tests/benchmark/pixel_quick.py prepare \
  --suite ordinary-vpn-tcp-fixed-v1 --peer 192.168.4.5 --port 41723 \
  --cell-ms 20000 --no-profile --output build-output/<unique-tcp-prepared>
rtk proxy build-output/<unique-tcp-prepared>/socket-load-host server 192.168.4.5 41723
rtk proxy python3 tests/benchmark/s304_vpn_topology.py \
  --prepared build-output/<unique-tcp-prepared>/manifest.json \
  --old-apk build-output/vpn-diagnosis-default-20261021/default/apk/sakamoto-runtime-debug.apk \
  --new-apk build-output/s303-apk-a/sakamoto-runtime-debug.apk \
  --restore-apk build-output/s300-apk-g/sakamoto-runtime-debug.apk \
  --output build-output/<unique-tcp-campaign>
```

For fixed UDP, prepare `--suite ordinary-vpn-udp-fixed-v1 --cell-ms 5000`
with the other arguments unchanged. That runs unpaced saturation. For the
separate paced cohort, set `udp_fixed_source_port_base: 25000`,
`udp_offered_rate: 8000` and `udp_burst_size: 1` in a copied frozen UDP
manifest before invoking the campaign. The fixed port range is below the
Pixel's observed ephemeral range; the campaign logs any bind failure as an
incomplete attempt. Use a new output directory for every attempt. The
[S304 evidence record](../../docs/testing/2026-10-22_S304_VPN_IO_PERFORMANCE.md)
links the exact three frozen manifests, source snapshots, raw runs, failure
attempts and cache proofs. After all three cohorts, run
[`s304_summary.py`](s304_summary.py) with `--tcp`, `--udp-stress`, `--udp-paced`,
`--snapshots` and `--output` to recheck identities and calculate descriptive
N=2 means. The [portable raw archive](../../docs/testing/evidence/s304-vpn-product-20261022-34f277b4962b563d.zip)
and [SHA index](../../docs/testing/evidence/s304-vpn-product-20261022-index.json)
can be checked from a clean checkout with:

```sh
rtk proxy python3 tests/benchmark/s304_archive.py verify \
  --index docs/testing/evidence/s304-vpn-product-20261022-index.json
```

Select the original Wi-Fi again and verify the final device audit.

## S307 bounded VPN handoff tuning

[`s307_vpn_tuning.py`](s307_vpn_tuning.py) consumes a JSON array of explicit
cells with `label`, `apk`, `credits`32/48, optional `capture_batch`1..64,
`rate`4000/8000/12000/16000, `owners`1/2/3 and `case`udp-fixed/tcp-fixed.
An omitted capture setting requests the APK's native default and removes any
prepared override; older experimental APKs predate the capture CLI. Current
capture comparisons specify every arm. The prepared manifest must retain the
original S304 base25000 tuples,4×16 sockets,burst1 and current collector hash.
Plan bytes are retained exactly. Each cell gets a fresh runtime generation;
the runner restores the supplied original APK even after a collector exception.
Select the saved controlled Wi-Fi first and restore the original Wi-Fi last.

`product tun capture-batch <1..64>` changes only grouping of already-ready
capture indexes/metadata within one callback. It requires an attached active
VPN graph, worker barrier and zero origin/buffer/handoff/completion debt.
Default1 preserves scalar capture when the TCP experiment isOFF. A callback
flushes its final partial batch on every exit; no timer, polling, extra payload
copy or persistent queue is introduced. `vpn_capture_batch_size` in a collector
manifest applies this setting and verifies its generation/limit response.

[`s307_summary.py`](s307_summary.py) verifies completed raw campaigns, installed
APK/native/helper identities, exact collector/runner snapshots, CPU sample
coverage, endpoint measures, probe denominators, topology and native stop.
It reports instrumented hold evidence separately from uninstrumented CPU cost.
See the [S307 measurement and capacity audit](../../docs/testing/2026-10-22_S307_VPN_HANDOFF_TUNING.md)
for exact commands/inputs, measured alternatives, unexercised fault attempts and
the local evidence portability limit.
