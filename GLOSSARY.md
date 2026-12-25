# Sakamoto Snort

Sakamoto Snort is a local-endpoint personal firewall for Linux, Android, and Windows providing application-first packet and protocol policy, DNS control, and bounded observability.

## Language

### Product & Runtime Architecture

**Product Protection Mode**:
The user-selected protection tier—Standard, Enhanced, or Custom—governing preset filtering versus full rule authoring.
_Avoid_: privilege mode, Runtime Profile, Policy Binding Mode

**Runtime Profile**:
The mutually exclusive platform capture choice (Android `root` or `vpn`; Windows `wintun` or `windivert`) over the shared packet runtime.
_Avoid_: VPN/root mode, Network Context VPN, parallel dataplanes

**Linux Host Firewall**:
The Linux endpoint deployment delivering host traffic to the shared packet runtime.
_Avoid_: gateway mode, outbound-only firewall, Android Runtime Profile

**VPP Packet Runtime**:
The single supervised packet dataplane owning packet processing, per-owner flow state, authoritative rule configuration, and active compiled snapshots.
_Avoid_: native daemon, sucre-snortd, compatibility runtime

**Packet Capture Adapter**:
A platform-specific ingress and completion module feeding packets into the shared packet runtime and settling terminal verdicts on the originating capture channel.
_Avoid_: policy engine, cross-language packet bridge

**VPN Flow Stack**:
The flow-owner-local userspace transport in tunnel-based profiles (Android `vpn` and Windows `wintun`) that forwards allowed traffic directly over protected or interface-bound underlay sockets without an external proxy.
_Avoid_: second dataplane, direct tunnel writer, built-in SOCKS5 proxy

**Local Product Backend**:
The local control and observation-query layer mediating between the Product UI and the persistent privileged runtime service.
_Avoid_: editable rule database, per-packet bridge, UI-owned lifecycle

**Local Control Endpoint**:
An OS-authenticated local IPC channel (per-UID Unix socket or SDDL-protected Named Pipe) granting an authorized local user access to the shared single-host firewall control plane and Activity Store, not a per-user isolated tenant.
_Avoid_: per-user tenant isolation, multi-user control plane

**Product UI**:
The user-facing native interface for Linux, Android, and Windows, strictly decoupled from background protection service lifecycle.
_Avoid_: WebView shell, Product Activity, Android Runtime Supervisor

### Subjects & Network Contexts

**Application Subject**:
The logical application targeted by policy—a platform-resolved application identity or Unknown Application—determined without holding packets.
_Avoid_: untagged appId, package name alone, owner UID, app selector, packet hold

**Network Context**:
The platform-classified category of the actual interface carrying a packet (`Wi-Fi`, `Mobile`, `Wired`, or `VPN`).
_Avoid_: VPN Runtime Profile, default-route guess, raw interface index

**Application Protocol**:
A canonical protocol identity in Sakamoto's catalog normalized from recognizers; authoring categories expand when applied.
_Avoid_: transport port number, recognizer enum, vendor-private protocol ID

### Unified Policy & Configuration

**Policy Rule**:
A versioned boolean condition with explicit precedence and a declared action (`ALLOW`, `DROP`, or `REJECT`) in a per-application total order.
_Avoid_: IPRULES, Basic/Stateful IPRULES, DomainPolicy, DomainRules, stage-owned priority

**Network Gate**:
An application-by-Network-Context block toggle represented as a highest-priority DROP Policy Rule in the unified order.
_Avoid_: Component gate, block.enabled, CT gate, release gate

**Rule Group**:
A reusable, nestable collection of Policy Rules sharing structure and effect views without an independent group winner.
_Avoid_: Application Group, Domain List, independent group verdict

**Application Group**:
A named set of Application Subjects bound together as the shared target of Policy Rules or Rule Groups.
_Avoid_: Rule Group, merged Application Subject

**Domain List**:
A reusable named domain collection—user-edited, imported, or subscribed—referenced by DNS filtering or Policy Rules.
_Avoid_: DomainPolicy, treating every list as a blocklist

**Policy Binding Mode**:
The `enforce` or `observe` mode on a binding controlling whether a match enforces its action or only records attribution.
_Avoid_: Rule execution mode, wouldDrop/wouldRuleId

**RuleConfiguration**:
The VPP-owned source of truth for saved rules, groups, domain lists, and bindings, managed through the unified control interface in [ADR-0003](docs/adr/0003-control-unified-rule-priority-and-ownership.md).
_Avoid_: Runtime Snapshot, frontend database

**Runtime Snapshot**:
An immutable compiled policy image atomically published by VPP from RuleConfiguration.
_Avoid_: RuleConfiguration, Network Context snapshot, Checkpoint

**Policy Verdict**:
The `ALLOW` or `DROP` decision from the active Runtime Snapshot, distinct from capacity bypasses or transport failures.
_Avoid_: capture syscall result, delivery guarantee, Infrastructure Fault

### Flows, Direction & DNS

**FlowOwner**:
The private execution owner holding and updating state for a bidirectional flow.
_Avoid_: owner UID, lifecycle owner, Platform I/O Lane, queue ID as owner

**Platform I/O Lane**:
An event-driven capture context exclusively owning platform receive and terminal completion on its capture queue or descriptor.
_Avoid_: FlowOwner, shared socket/queue handle

**FlowEntry**:
The bounded, FlowOwner-private record holding counters, protocol state, domain/protocol facts, and policy revision for a flow.
_Avoid_: global shared conntrack table, Unified CT entry, accepted-flow ledger

**Device Packet Direction**:
The packet-local `INPUT` or `OUTPUT` direction relative to the endpoint.
_Avoid_: Flow Direction, canonical endpoint order

**Flow Direction**:
The `ORIG` or `REPLY` orientation relative to a FlowEntry's creating packet.
_Avoid_: Device Packet Direction, client/server rewrite

**Application DNS Filtering**:
Unified policy evaluation over attributed application DNS queries, CNAME answers, and connection domain facts across Root and VPN.
_Avoid_: legacy DomainPolicy, mandatory DNS proxy

**DNS Proxy**:
The optional product-managed DNS path across Root and VPN using configured plain or encrypted upstreams without cleartext downgrade, honoring Local DNS Resolution Exceptions.
_Avoid_: VPN DNS Relay, automatic system-resolver replacement, domain allowlist

**Domain-IP Association**:
Bounded, network-scoped evidence linking a DNS-resolved domain to returned IPs for unambiguous connection fallback attribution.
_Avoid_: ip-leak, Resolved-IP Policy, reverse DNS enforcement

### Observability & Diagnostics

**Flow & DNS Observation**:
Bounded asynchronous records emitted by the packet runtime for admitted flows, DNS queries, and pre-flow Blocked Observations without backpressuring packets.
_Avoid_: Flow Telemetry ring, ActivityAccumulator, vNext stream

**Activity Store**:
The bounded local observation store in the Local Product Backend holding connection history, DNS observations, and traffic windows.
_Avoid_: dataplane-written analytics database, Product Activity

**Runtime Health**:
Low-cardinality status and fault reasons reporting whether active adapters, policy readiness, and upstreams are healthy.
_Avoid_: HELLO capabilities list, high-cardinality telemetry

**Packet Diagnostics**:
Session-scoped diagnostic evidence explaining packet-level evaluation without altering normal Activity Store history.
_Avoid_: Debug Stream, tracked app flag, Diagnostic Focus
