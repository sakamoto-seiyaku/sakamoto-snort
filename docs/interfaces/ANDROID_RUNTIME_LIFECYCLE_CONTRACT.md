# Android Runtime Lifecycle, Initialization, and Permission Contract

Authoritative Android supervision contract linked from [ADR-0002](../adr/0002-arch-nsh-ui-and-service-boundary.md), enforced by `RuntimeService`, `RuntimeProfileInitializationPlan`, `RuntimeControlBackend`, and `RuntimeRecoveryPolicy`.

## Single-Active Profile Initialization and Switching

- **Runtime Profile Initialization**: Android supervises at most one active Root or VPN runtime at a time over the shared policy store. Capability detection recommends Root when available and VPN otherwise (推荐 Root，否则推荐 VPN), while keeping initialization strictly explicit (`shouldAutoAuthorize = false`, `shouldAutoStart = false`, `shouldAutoSwitchProfile = false`).
- **Visible Runtime Notification gate**:
  - **Initialization plan order (`RuntimeProfileInitializationPlan`)**: plans `PROFILE_CONFIRMATION` → `VISIBLE_NOTIFICATION` → `PROFILE_AUTHORIZATION` → `RUNTIME_READINESS`, treating visible notification readiness as a gate before authorization and launch (请求并验证 Visible Runtime Notification).
  - **Current debug launch entrypoint (`DebugControlActivity` → `RuntimeControlBackend` → `RuntimeService`)**: ordinary VPN Start in `DebugControlActivity.startProfile()` first calls `ensureVpnPreparedForStart()` for VPN consent, then `RuntimeControlBackend.start()` checks `RuntimeService.notificationsReady(context)` (returning `StartResult.NOTIFICATION_REQUIRED` without starting the service if disabled), and `RuntimeService` launches in a legal foreground context and publishes the ongoing notification (failing with `notification_permission_required` if unavailable). Any future formal `NSH` UI entrypoint enforcing notification strictly ahead of VPN consent must align both the entrypoint sequence and dual-ungranted verification.
- **Adapter readiness and failure rollback**: Launch starts and verifies the selected Adapter, dual-stack IPv4/IPv6 packet runtime, and Runtime health (启动并验证对应 Adapter、双栈 packet runtime 与 Runtime health); startup failure rolls back cleanly without leaving an orphaned runtime.
- **Exclusive profile switch and pause**: Switching profiles must first stop the currently active runtime and release its NFQUEUE or TUN resources before starting the target profile, while preserving the same Authoring Policy Bundle across switches (切换 Profile 必须先停止当前 runtime；切换过程保留同一 Authoring Policy Bundle). Explicit user pause cleanly stops VPP and releases capture resources while preserving persisted configuration; it is not an in-process pass-through mode.

## Root Permission Revocation and Recovery Boundary

- **Start/recovery authorization unavailable**: Missing or revoked Root grant maps to `root_authorization_required`, which is explicitly non-recoverable (`RuntimeRecoveryPolicy.recoverable("root_authorization_required") == false`). Permission failures are surfaced to the user instead of auto-restarted.
- **Ownership safety on failure**: Cleanup and recovery must never terminate or clear processes, hooks, or queues whose ownership by the current runtime instance is unverified.
- **KernelSU platform boundary**: KernelSU live revocation is a known platform boundary; verification covers clean refusal and fresh manual recovery without requiring destructive live allowlist mutation (不再要求破坏性 live allowlist mutation 真机脚本). After APK uninstall/reinstall, restore the KernelSU Superuser grant before treating `root_authorization_required` as a product defect.
