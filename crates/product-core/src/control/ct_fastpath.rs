// SPDX-License-Identifier: AGPL-3.0-only
//! Cross-vendor Root `ct-fastpath` dynamic `ct mark` slot selection and
//! three-phase zero-escape policy hot-swap coordinator.

use crate::ProductCore;
use sakamoto_control_ipc::CtFastpathStatus;

/// Transient `skb->mark` bit used by VPP `NF_ACCEPT` to instruct the kernel
/// `CT_LATCH` filter chain to latch the current `ct-fastpath` epoch into
/// `ct->mark` and immediately clear this `skb->mark` bit.
pub const CT_FASTPATH_SKB_MARK_BIT: u32 = 0x1000_0000;

/// Transient `skb->mark` bit used by VPP `NF_REPEAT` to delegate local `REJECT`
/// generation to the kernel `xt_REJECT` / `nft reject` chain.
pub const REJECT_SKB_MARK_BIT: u32 = 0x2000_0000;

/// Every transient `skb->mark` bit Sakamoto owns for `ct-fastpath` / local
/// `REJECT`; any external rule that reads or writes one of them is a conflict.
pub const SAKAMOTO_TRANSIENT_SKB_MARK_BITS: u32 = CT_FASTPATH_SKB_MARK_BIT | REJECT_SKB_MARK_BIT;

/// Narrow VPP `ct_fastpath_config` surface used by the coordinator so the state
/// machine can be exercised against a mock port. `Err` carries the native code.
pub trait CtFastpathVpp {
    fn ct_fastpath_config(&mut self, enable: bool, flush_slot_mask: u32) -> Result<(), u32>;
}

impl CtFastpathVpp for ProductCore {
    fn ct_fastpath_config(&mut self, enable: bool, flush_slot_mask: u32) -> Result<(), u32> {
        ProductCore::ct_fastpath_config(self, enable, flush_slot_mask)
            .map(|_| ())
            .map_err(|err| err.raw())
    }
}

/// Kernel epoch callback (`0` = suspend `RETURN`, `1..=max_epoch` = active epoch).
pub type KernelEpochFn<'a> = dyn FnMut(u32) -> Result<(), String> + 'a;

/// Android hard-forbidden `ct->mark` bits (ADR-0012):
/// - `0x000fffff`: Android `netd` / vendor network & permission mark bits
/// - `0x00100000`: reserved separator bit between `netd` and DNS owner bits
/// - `0x07e00000`: Sakamoto Android Root DNS TCP owner mark bits
/// - `0x08000000`: Sakamoto Android Root exempt-flow connmark bit (reused from retired orphan TCP mark)
pub const ANDROID_FORBIDDEN_CT_MASK: u32 = 0x0fff_ffff;

/// Preferred 4-bit high-nibble slot (`shift = 28, width = 4, max_epoch = 15`).
pub const PREFERRED_CT_SLOT_MASK: u32 = 0xf000_0000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtFastpathSlotSelection {
    pub enabled: bool,
    pub slot_mask: u32,
    pub shift: u8,
    pub width: u8,
    pub max_epoch: u32,
    pub degraded_reason: Option<String>,
}

impl CtFastpathSlotSelection {
    pub fn disabled(reason: impl Into<String>) -> Self {
        Self {
            enabled: false,
            slot_mask: 0,
            shift: 0,
            width: 0,
            max_epoch: 0,
            degraded_reason: Some(reason.into()),
        }
    }
}

/// Select the best contiguous `ct->mark` bit slot (`2 <= width <= 4`) that does
/// not overlap any external rule mask or platform-forbidden bit range.
pub fn select_ct_fastpath_slot(
    external_ct_mask: u32,
    external_skb_mask: u32,
    android_mode: bool,
) -> CtFastpathSlotSelection {
    if (external_skb_mask & SAKAMOTO_TRANSIENT_SKB_MARK_BITS) != 0 {
        return CtFastpathSlotSelection::disabled("external_skb_mark_conflict");
    }
    let forbidden = if android_mode {
        ANDROID_FORBIDDEN_CT_MASK | external_ct_mask
    } else {
        external_ct_mask
    };
    let available = !forbidden;
    if (available & PREFERRED_CT_SLOT_MASK) == PREFERRED_CT_SLOT_MASK {
        return CtFastpathSlotSelection {
            enabled: true,
            slot_mask: PREFERRED_CT_SLOT_MASK,
            shift: 28,
            width: 4,
            max_epoch: 15,
            degraded_reason: None,
        };
    }

    // Scan from MSB (31) down to LSB (0) for the widest contiguous run of free
    // bits, capped at width = 4 (preferring higher bit positions on ties).
    let mut best_width: u8 = 0;
    let mut best_shift: u8 = 0;
    let mut run_len: u8 = 0;
    for bit in (0..32u8).rev() {
        if ((available >> bit) & 1) != 0 {
            run_len = run_len.saturating_add(1).min(4);
            if run_len > best_width {
                best_width = run_len;
                best_shift = bit;
                if best_width == 4 {
                    break;
                }
            }
        } else {
            run_len = 0;
        }
    }

    if best_width < 2 {
        return CtFastpathSlotSelection::disabled("insufficient_ct_mark_bits");
    }
    let max_epoch = (1u32 << best_width) - 1;
    let slot_mask = max_epoch << best_shift;
    CtFastpathSlotSelection {
        enabled: true,
        slot_mask,
        shift: best_shift,
        width: best_width,
        max_epoch,
        degraded_reason: None,
    }
}

fn parse_u32_token(raw: &str) -> Option<u32> {
    let token = raw.trim().trim_end_matches([',', ';', ')', '}', ']']);
    let token = token.trim_start_matches(['(', '{', '[']);
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        token.parse::<u32>().ok()
    }
}

fn parse_value_mask(token: &str) -> u32 {
    if let Some((val, mask)) = token.split_once('/') {
        match (parse_u32_token(val), parse_u32_token(mask)) {
            (Some(v), Some(m)) => v | m,
            _ => u32::MAX,
        }
    } else {
        // Conservative Fail-Closed: an unmasked mark/connmark match or set
        // touches or depends on all 32 bits.
        u32::MAX
    }
}

fn is_sakamoto_iptables_chain(chain: &str) -> bool {
    chain.starts_with("SAKAMOTO_")
}

/// Parse `iptables-save` / `ip6tables-save` output and return
/// `(external_ct_mask, external_skb_mask)`, ignoring Sakamoto's own chains.
pub fn parse_external_iptables_masks(text: &str) -> (u32, u32) {
    let mut ct_mask = 0u32;
    let mut skb_mask = 0u32;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('*') || line.starts_with(':')
        {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 3 {
            continue;
        }
        if (tokens[0] == "-A" || tokens[0] == "-I") && is_sakamoto_iptables_chain(tokens[1]) {
            continue;
        }
        // Skip jump rules targeting Sakamoto chains only.
        if tokens
            .windows(2)
            .any(|w| (w[0] == "-j" || w[0] == "-g") && is_sakamoto_iptables_chain(w[1]))
        {
            continue;
        }

        let mut in_connmark_match = false;
        let mut in_mark_match = false;
        let mut in_connmark_target = false;
        let mut in_mark_target = false;

        let mut i = 0;
        while i < tokens.len() {
            match tokens[i] {
                "-m" => {
                    in_connmark_match = false;
                    in_mark_match = false;
                    if let Some(&module) = tokens.get(i + 1) {
                        if module == "connmark" {
                            in_connmark_match = true;
                        } else if module == "mark" {
                            in_mark_match = true;
                        }
                        i += 1;
                    }
                }
                "-j" | "-g" => {
                    in_connmark_match = false;
                    in_mark_match = false;
                    in_connmark_target = false;
                    in_mark_target = false;
                    if let Some(&target) = tokens.get(i + 1) {
                        if target == "CONNMARK" {
                            in_connmark_target = true;
                        } else if target == "MARK" {
                            in_mark_target = true;
                        }
                        i += 1;
                    }
                }
                "--mark" => {
                    if let Some(&arg) = tokens.get(i + 1) {
                        let m = parse_value_mask(arg);
                        if in_connmark_match {
                            ct_mask |= m;
                        } else if in_mark_match {
                            skb_mask |= m;
                        }
                        i += 1;
                    }
                }
                "--set-xmark" | "--set-mark" => {
                    if let Some(&arg) = tokens.get(i + 1) {
                        let m = parse_value_mask(arg);
                        if in_connmark_target {
                            ct_mask |= m;
                        } else if in_mark_target {
                            skb_mask |= m;
                        }
                        i += 1;
                    }
                }
                "--and-mark" => {
                    if let Some(&arg) = tokens.get(i + 1) {
                        let cleared = !parse_u32_token(arg).unwrap_or(0);
                        if in_connmark_target {
                            ct_mask |= cleared;
                        } else if in_mark_target {
                            skb_mask |= cleared;
                        }
                        i += 1;
                    }
                }
                "--or-mark" | "--xor-mark" => {
                    if let Some(&arg) = tokens.get(i + 1) {
                        let bits = parse_u32_token(arg).unwrap_or(u32::MAX);
                        if in_connmark_target {
                            ct_mask |= bits;
                        } else if in_mark_target {
                            skb_mask |= bits;
                        }
                        i += 1;
                    }
                }
                "--save-mark" | "--restore-mark" => {
                    // `xt_CONNMARK` defaults both `--ctmask` and `--nfmask` to
                    // `0xffffffff` when omitted; `--mask X` sets both. Track them
                    // independently so e.g. `--restore-mark --nfmask 0x10000000 --ctmask 0xff`
                    // accurately reports each register's touched bits.
                    let mut ct_m: Option<u32> = None;
                    let mut nf_m: Option<u32> = None;
                    let mut j = i + 1;
                    while j < tokens.len() {
                        match tokens[j] {
                            "--mask" if j + 1 < tokens.len() => {
                                let v = parse_u32_token(tokens[j + 1]).unwrap_or(u32::MAX);
                                ct_m = Some(v);
                                nf_m = Some(v);
                                j += 2;
                            }
                            "--ctmask" if j + 1 < tokens.len() => {
                                ct_m = Some(parse_u32_token(tokens[j + 1]).unwrap_or(u32::MAX));
                                j += 2;
                            }
                            "--nfmask" if j + 1 < tokens.len() => {
                                nf_m = Some(parse_u32_token(tokens[j + 1]).unwrap_or(u32::MAX));
                                j += 2;
                            }
                            t if t.starts_with('-') => break,
                            _ => j += 1,
                        }
                    }
                    if in_connmark_target {
                        ct_mask |= ct_m.unwrap_or(u32::MAX);
                        skb_mask |= nf_m.unwrap_or(u32::MAX);
                    }
                }
                _ => {}
            }
            i += 1;
        }
    }

    (ct_mask, skb_mask)
}

/// Parse `nft list ruleset` output and return `(external_ct_mask, external_skb_mask)`,
/// ignoring Sakamoto's own tables (`sakamoto`, `sakamoto_fw`, `sakamoto_*`).
pub fn parse_external_nft_masks(text: &str) -> (u32, u32) {
    let mut ct_mask = 0u32;
    let mut skb_mask = 0u32;
    let mut brace_depth: i32 = 0;
    let mut skip_table_depth: Option<i32> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        let opens = line.chars().filter(|&c| c == '{').count() as i32;
        let closes = line.chars().filter(|&c| c == '}').count() as i32;

        if skip_table_depth.is_none() && line.starts_with("table ") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let table_name = parts.get(2).copied().unwrap_or("");
            if table_name == "sakamoto" || table_name.starts_with("sakamoto_") {
                skip_table_depth = Some(brace_depth);
            }
        }

        if skip_table_depth.is_none() && !line.is_empty() && !line.starts_with('#') {
            let tokens: Vec<&str> = line.split_whitespace().collect();
            let mut i = 0;
            while i < tokens.len() {
                if tokens[i] == "ct" && tokens.get(i + 1) == Some(&"mark") {
                    let (mask, consumed) = extract_nft_mark_expr_mask("ct", &tokens[i + 2..]);
                    ct_mask |= mask;
                    i += 2 + consumed;
                    continue;
                }
                if tokens[i] == "meta" && tokens.get(i + 1) == Some(&"mark") {
                    let (mask, consumed) = extract_nft_mark_expr_mask("meta", &tokens[i + 2..]);
                    skb_mask |= mask;
                    i += 2 + consumed;
                    continue;
                }
                i += 1;
            }
        }

        brace_depth += opens - closes;
        if let Some(depth) = skip_table_depth {
            if brace_depth <= depth {
                skip_table_depth = None;
            }
        }
    }

    (ct_mask, skb_mask)
}

fn extract_nft_mark_expr_mask(lhs_kind: &str, rest: &[&str]) -> (u32, usize) {
    if rest.is_empty() {
        return (u32::MAX, 0);
    }
    if rest[0] == "&" {
        let mask = rest
            .get(1)
            .and_then(|t| parse_u32_token(t))
            .unwrap_or(u32::MAX);
        return (mask, rest.len().min(2));
    }
    // `nft list ruleset` prints contiguous-MSB masked matches in prefix notation,
    // e.g. `ct mark 0xc0000000/2` (top 2 bits = 0xc0000000).
    if let Some((_, rhs)) = rest[0].split_once('/') {
        let mask = if rhs.starts_with("0x") || rhs.starts_with("0X") {
            parse_u32_token(rhs).unwrap_or(u32::MAX)
        } else if let Ok(prefix_len) = rhs.parse::<u32>() {
            if prefix_len == 0 {
                0
            } else if prefix_len >= 32 {
                u32::MAX
            } else {
                u32::MAX << (32 - prefix_len)
            }
        } else {
            u32::MAX
        };
        return (mask, 1);
    }
    if rest[0] == "set" {
        // Only same-register masked RMW forms preserve untouched bits:
        //   ct mark set ct mark & 0x0fffffff | 0x10000000
        //   meta mark set meta mark & 0xefffffff
        // Cross-register assignments (e.g. `meta mark set ct mark | 0x1`) overwrite
        // every bit of the LHS register AND also read the RHS register, so return
        // `u32::MAX` and consume only `"set"` so the outer loop still scans the RHS.
        if !(rest.len() >= 3 && rest[1] == lhs_kind && rest[2] == "mark") {
            return (u32::MAX, 1);
        }
        let mut idx = 3usize;
        let mut mask = 0u32;
        let mut found_masked_op = false;
        while idx < rest.len() {
            match rest[idx] {
                "&" => {
                    if let Some(keep_mask) = rest.get(idx + 1).and_then(|t| parse_u32_token(t)) {
                        mask |= !keep_mask;
                        found_masked_op = true;
                        idx += 2;
                        continue;
                    }
                    return (u32::MAX, idx + 1);
                }
                "|" | "^" => {
                    if let Some(bits) = rest.get(idx + 1).and_then(|t| parse_u32_token(t)) {
                        mask |= bits;
                        found_masked_op = true;
                        idx += 2;
                        continue;
                    }
                    return (u32::MAX, idx + 1);
                }
                _ => break,
            }
        }
        if found_masked_op {
            return (mask, idx);
        }
        return (u32::MAX, 1);
    }
    // Unmasked comparison (`ct mark 0x1`, `ct mark == 0x2`, `ct mark != 0`):
    (u32::MAX, 0)
}

/// Live coordinator for Root `ct-fastpath` slot state and zero-escape three-phase
/// policy hot-swap (Phase A freeze/epoch -> Phase B publish -> Phase C resume).
#[derive(Clone, Debug)]
pub struct CtFastpathCoordinator {
    pub enabled: bool,
    pub slot_mask: u32,
    pub shift: u8,
    pub width: u8,
    pub epoch: u32,
    pub max_epoch: u32,
    pub degraded_reason: Option<String>,
    pub kernel_suspend_pending: bool,
}

impl CtFastpathCoordinator {
    pub fn disabled(reason: impl Into<String>) -> Self {
        Self {
            enabled: false,
            slot_mask: 0,
            shift: 0,
            width: 0,
            epoch: 0,
            max_epoch: 0,
            degraded_reason: Some(reason.into()),
            kernel_suspend_pending: false,
        }
    }

    pub fn from_selection(sel: CtFastpathSlotSelection, initial_epoch: u32) -> Self {
        if !sel.enabled || sel.slot_mask == 0 || sel.max_epoch < 3 {
            return Self::disabled(
                sel.degraded_reason
                    .unwrap_or_else(|| "ct_fastpath_disabled".to_owned()),
            );
        }
        let clamped_epoch = initial_epoch.min(sel.max_epoch);
        Self {
            enabled: true,
            slot_mask: sel.slot_mask,
            shift: sel.shift,
            width: sel.width,
            epoch: clamped_epoch,
            max_epoch: sel.max_epoch,
            degraded_reason: None,
            kernel_suspend_pending: false,
        }
    }

    /// Parse key=value state emitted by `sakamoto-nfqueue-hooks`.
    pub fn from_state_text(text: &str) -> Self {
        let mut enabled = false;
        let mut slot_mask = 0u32;
        let mut shift = 0u8;
        let mut width = 0u8;
        let mut epoch = 0u32;
        let mut max_epoch = 0u32;
        let mut degraded_reason: Option<String> = None;

        for line in text.lines() {
            let Some((k, v)) = line.trim().split_once('=') else {
                continue;
            };
            let v = v.trim();
            match k.trim() {
                "enabled" => enabled = v == "1" || v.eq_ignore_ascii_case("true"),
                "slot_mask" => slot_mask = parse_u32_token(v).unwrap_or(0),
                "shift" | "slot_shift" => shift = v.parse().unwrap_or(0),
                "width" | "slot_width" => width = v.parse().unwrap_or(0),
                "epoch" => epoch = v.parse().unwrap_or(0),
                "max_epoch" => max_epoch = v.parse().unwrap_or(0),
                "degraded_reason" if !v.is_empty() => degraded_reason = Some(v.to_owned()),
                _ => {}
            }
        }

        if !enabled || slot_mask == 0 || width < 2 || max_epoch < 3 {
            return Self {
                enabled: false,
                slot_mask: 0,
                shift: 0,
                width: 0,
                epoch: 0,
                max_epoch: 0,
                degraded_reason: degraded_reason.or_else(|| Some("disabled_by_hook".to_owned())),
                kernel_suspend_pending: false,
            };
        }

        Self {
            enabled: true,
            slot_mask,
            shift,
            width,
            // `epoch = 0` is the freshly installed, not-yet-armed hook state.
            epoch: epoch.min(max_epoch),
            max_epoch,
            degraded_reason: None,
            kernel_suspend_pending: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.enabled && self.slot_mask != 0 && self.max_epoch >= 3 && self.degraded_reason.is_none()
    }

    pub fn status(&self) -> CtFastpathStatus {
        CtFastpathStatus {
            enabled: self.is_active(),
            slot_mask: self.slot_mask,
            epoch: self.epoch,
            max_epoch: self.max_epoch,
            degraded_reason: self.degraded_reason.clone(),
        }
    }

    /// `true` once the kernel `RETURN` epoch is armed (`epoch >= 1`). A freshly
    /// installed hook starts at `epoch = 0` (no CT `RETURN` rule at all) and only
    /// becomes armed through [`Self::activate_after_sync`].
    pub fn is_armed(&self) -> bool {
        self.is_active() && self.epoch >= 1
    }

    /// `true` when a Fail-Closed degradation could not confirm the kernel `epoch = 0`
    /// suspension; the reason carries `kernel_suspend_failed:<error>` for status/UI.
    pub fn kernel_suspend_failed(&self) -> bool {
        self.kernel_suspend_pending
    }

    pub fn degrade(&mut self, reason: impl Into<String>) {
        self.enabled = false;
        self.epoch = 0;
        self.degraded_reason = Some(reason.into());
        self.kernel_suspend_pending = false;
    }

    fn record_suspend_failure(&mut self, reason: String, last_epoch: u32) {
        self.enabled = false;
        self.epoch = last_epoch;
        self.degraded_reason = Some(reason);
        self.kernel_suspend_pending = true;
    }

    /// Fail-Closed degradation that also suspends the kernel `RETURN` epoch.
    /// A failed suspension is never swallowed: it is appended to `degraded_reason`
    /// (`;kernel_suspend_failed:<error>`), logged, and the last known kernel epoch is
    /// kept in `epoch` instead of pretending the kernel is suspended.
    fn fail_closed(&mut self, reason: String, apply_kernel_epoch: &mut KernelEpochFn<'_>) {
        let last_epoch = self.epoch;
        match apply_kernel_epoch(0) {
            Ok(()) => self.degrade(reason),
            Err(err) => {
                eprintln!(
                    "ct-fastpath: kernel epoch=0 suspend failed ({reason}): {err}; \
                     kernel RETURN may remain armed at epoch {last_epoch}"
                );
                self.record_suspend_failure(
                    format!("{reason};{KERNEL_SUSPEND_FAILED}:{err}"),
                    last_epoch,
                );
            }
        }
    }

    /// Retry a previously failed kernel suspension (called before the next policy
    /// mutation). Returns `true` when the kernel is confirmed suspended.
    pub fn retry_kernel_suspend(&mut self, apply_kernel_epoch: &mut KernelEpochFn<'_>) -> bool {
        if !self.kernel_suspend_pending {
            return true;
        }
        match apply_kernel_epoch(0) {
            Ok(()) => {
                let prefix = self
                    .degraded_reason
                    .as_deref()
                    .map(|r| {
                        if let Some((head, _)) = r.split_once(&format!(";{KERNEL_SUSPEND_FAILED}")) {
                            head
                        } else if r.starts_with(KERNEL_SUSPEND_FAILED) {
                            "ct_fastpath_degraded"
                        } else {
                            r
                        }
                    })
                    .filter(|s| !s.is_empty())
                    .unwrap_or("ct_fastpath_degraded")
                    .to_owned();
                self.degrade(format!("{prefix};kernel_suspend_retried_ok"));
                true
            }
            Err(err) => {
                eprintln!("ct-fastpath: kernel epoch=0 suspend retry failed: {err}");
                false
            }
        }
    }

    /// Arm `ct-fastpath` after the initial policy sync. The hook installs with
    /// `epoch = 0` (no CT `RETURN` rule), so the order here is:
    /// 1. If a stale kernel epoch is recorded, suspend it first (`epoch = 0`).
    /// 2. `ct_fastpath_config(true, slot_mask)`: natively clear stale conntrack
    ///    slot bits left by a crashed run and make VPP ready.
    /// 3. Only then `apply_kernel_epoch(1)` opens the kernel fastpath.
    /// Any failure in 1..=3 Fail-Closed degrades and (re)suspends the kernel.
    pub fn activate_after_sync<V: CtFastpathVpp + ?Sized>(
        &mut self,
        core: &mut V,
        apply_kernel_epoch: &mut KernelEpochFn<'_>,
    ) {
        if !self.is_active() {
            let _ = core.ct_fastpath_config(false, 0);
            return;
        }
        if self.epoch != 0 {
            if let Err(err) = apply_kernel_epoch(0) {
                let _ = core.ct_fastpath_config(false, 0);
                let last_epoch = self.epoch;
                eprintln!("ct-fastpath: stale kernel epoch suspend failed: {err}");
                self.record_suspend_failure(
                    format!("stale_epoch_suspend;{KERNEL_SUSPEND_FAILED}:{err}"),
                    last_epoch,
                );
                return;
            }
            self.epoch = 0;
        }
        if let Err(code) = core.ct_fastpath_config(true, self.slot_mask) {
            let _ = core.ct_fastpath_config(false, 0);
            self.fail_closed(format!("vpp_activate_failed:{code}"), apply_kernel_epoch);
            return;
        }
        if let Err(err) = apply_kernel_epoch(1) {
            let _ = core.ct_fastpath_config(false, 0);
            self.fail_closed(format!("kernel_activate_failed:{err}"), apply_kernel_epoch);
            return;
        }
        self.epoch = 1;
    }

    /// Phase A of the zero-escape policy hot-swap:
    /// 1. Freeze VPP promotion emission (`enable=false, flush=0`).
    /// 2. If `epoch < max_epoch`, advance kernel `RETURN` & `CT_LATCH` to `epoch + 1`.
    /// 3. If `epoch == max_epoch` (epoch wrap), suspend kernel `RETURN` (`epoch = 0`),
    ///    clear `slot_mask` in kernel conntrack via native `NETLINK_NETFILTER`,
    ///    then install kernel `epoch = 1`.
    /// Any failure Fail-Closed degrades `ct-fastpath` without aborting policy publish.
    pub fn begin_policy_swap<V: CtFastpathVpp + ?Sized>(
        &mut self,
        core: &mut V,
        apply_kernel_epoch: &mut KernelEpochFn<'_>,
    ) {
        if self.kernel_suspend_failed() {
            self.retry_kernel_suspend(apply_kernel_epoch);
        }
        if !self.is_armed() {
            return;
        }
        if let Err(code) = core.ct_fastpath_config(false, 0) {
            self.fail_closed(format!("vpp_freeze_failed:{code}"), apply_kernel_epoch);
            return;
        }

        if self.epoch < self.max_epoch {
            let next_epoch = self.epoch + 1;
            if let Err(err) = apply_kernel_epoch(next_epoch) {
                self.fail_closed(format!("kernel_epoch_failed:{err}"), apply_kernel_epoch);
                return;
            }
            self.epoch = next_epoch;
        } else {
            // Epoch wrap: suspend kernel RETURN -> netlink clear slot_mask -> install epoch=1.
            if let Err(err) = apply_kernel_epoch(0) {
                let last_epoch = self.epoch;
                eprintln!(
                    "ct-fastpath: epoch wrap kernel epoch=0 suspend failed: {err}; \
                     kernel RETURN may remain armed at epoch {last_epoch}"
                );
                self.record_suspend_failure(
                    format!("epoch_wrap_suspend;{KERNEL_SUSPEND_FAILED}:{err}"),
                    last_epoch,
                );
                return;
            }
            self.epoch = 0;
            if let Err(code) = core.ct_fastpath_config(false, self.slot_mask) {
                // Kernel is already suspended; the clear failed, so stay closed.
                self.fail_closed(format!("netlink_ct_flush_failed:{code}"), apply_kernel_epoch);
                return;
            }
            if let Err(err) = apply_kernel_epoch(1) {
                self.fail_closed(format!("kernel_wrap_epoch_failed:{err}"), apply_kernel_epoch);
                return;
            }
            self.epoch = 1;
        }
    }

    /// Phase C of the zero-escape policy hot-swap: re-enable VPP promotion if
    /// `ct-fastpath` remained healthy through Phase A and Phase B.
    pub fn finish_policy_swap<V: CtFastpathVpp + ?Sized>(
        &mut self,
        core: &mut V,
        apply_kernel_epoch: &mut KernelEpochFn<'_>,
    ) {
        if !self.is_armed() {
            return;
        }
        if let Err(code) = core.ct_fastpath_config(true, 0) {
            self.fail_closed(format!("vpp_resume_failed:{code}"), apply_kernel_epoch);
        }
    }

    /// Run `body` (Phase B: publish) between [`Self::begin_policy_swap`] and
    /// [`Self::finish_policy_swap`]; Phase C always runs, even when `body` reports an error.
    pub fn with_policy_swap<V: CtFastpathVpp + ?Sized, R>(
        &mut self,
        core: &mut V,
        apply_kernel_epoch: &mut KernelEpochFn<'_>,
        body: impl FnOnce(&mut V) -> R,
    ) -> R {
        self.begin_policy_swap(core, apply_kernel_epoch);
        let result = body(core);
        self.finish_policy_swap(core, apply_kernel_epoch);
        result
    }
}

const KERNEL_SUSPEND_FAILED: &str = "kernel_suspend_failed";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_environment_selects_high_four_bits() {
        for android in [false, true] {
            let sel = select_ct_fastpath_slot(0, 0, android);
            assert!(sel.enabled);
            assert_eq!(sel.slot_mask, 0xf000_0000);
            assert_eq!(sel.shift, 28);
            assert_eq!(sel.width, 4);
            assert_eq!(sel.max_epoch, 15);
            assert_eq!(sel.degraded_reason, None);
        }
    }

    #[test]
    fn partial_high_nibble_conflict_dynamically_shrinks_slot() {
        let sel_linux = select_ct_fastpath_slot(0xc000_0000, 0, false);
        assert!(sel_linux.enabled);
        // Linux can find a clean 4-bit slot in 0x0f00_0000 (width 4 > width 2 in 0x3000_0000).
        assert_eq!(sel_linux.width, 4);
        assert_eq!(sel_linux.slot_mask & 0xc000_0000, 0);

        let sel_android = select_ct_fastpath_slot(0xc000_0000, 0, true);
        assert!(sel_android.enabled);
        assert_eq!(sel_android.slot_mask, 0x3000_0000);
        assert_eq!(sel_android.shift, 28);
        assert_eq!(sel_android.width, 2);
        assert_eq!(sel_android.max_epoch, 3);
        assert_eq!(sel_android.slot_mask & ANDROID_FORBIDDEN_CT_MASK, 0);
    }

    #[test]
    fn android_never_touches_low_20_bits_and_fails_closed_when_under_two_bits() {
        // External occupies 0xe000_0000 leaving only bit 28 (1 bit) in high nibble,
        // while low 20 bits 0x000f_ffff are completely unused by external rules.
        let sel = select_ct_fastpath_slot(0xe000_0000, 0, true);
        assert!(!sel.enabled);
        assert_eq!(sel.slot_mask, 0);
        assert_eq!(sel.max_epoch, 0);
        assert_eq!(
            sel.degraded_reason.as_deref(),
            Some("insufficient_ct_mark_bits")
        );
    }

    #[test]
    fn external_skb_mark_handshake_conflict_fails_closed() {
        let sel = select_ct_fastpath_slot(0, CT_FASTPATH_SKB_MARK_BIT, false);
        assert!(!sel.enabled);
        assert_eq!(
            sel.degraded_reason.as_deref(),
            Some("external_skb_mark_conflict")
        );
    }

    #[test]
    fn iptables_parser_skips_sakamoto_and_detects_external_masks() {
        let sample = r#"
*mangle
:PREROUTING ACCEPT [0:0]
:SAKAMOTO_OUTPUT - [0:0]
-A OUTPUT -j SAKAMOTO_OUTPUT
-A SAKAMOTO_OUTPUT -m connmark --mark 0x10000000/0xf0000000 -j RETURN
-A OUTPUT -m connmark --mark 0xc0000000/0xc0000000 -j ACCEPT
-A POSTROUTING -j MARK --set-xmark 0x40/0xff
COMMIT
*filter
:SAKAMOTO_CT_LATCH - [0:0]
-A SAKAMOTO_CT_LATCH -m mark --mark 0x10000000/0x10000000 -j CONNMARK --set-xmark 0x10000000/0xf0000000
COMMIT
"#;
        let (ct, skb) = parse_external_iptables_masks(sample);
        assert_eq!(ct, 0xc000_0000);
        assert_eq!(skb, 0x0000_00ff);
        let sel = select_ct_fastpath_slot(ct, skb, true);
        assert!(sel.enabled);
        assert_eq!(sel.slot_mask, 0x3000_0000);
        assert_eq!(sel.max_epoch, 3);
    }

    #[test]
    fn nft_parser_skips_sakamoto_table_and_detects_external_ct_and_meta_marks() {
        let sample = r#"
table inet sakamoto_fw {
    chain output_mangle {
        ct mark & 0xf0000000 == 0x10000000 return
        meta mark & 0x10000000 == 0x10000000 drop
    }
}
table inet vendor_qos {
    chain mangle_out {
        ct mark & 0xc0000000 == 0x40000000 accept
        meta mark set meta mark & 0xffffff00 | 0x00000005
    }
}
"#;
        let (ct, skb) = parse_external_nft_masks(sample);
        assert_eq!(ct, 0xc000_0000);
        assert_eq!(skb, 0x0000_00ff);
    }

    #[test]
    fn unmasked_external_ct_mark_triggers_conservative_fail_closed() {
        let sample = r#"
table inet external_fw {
    chain fwd {
        ct mark 0x1 accept
    }
}
"#;
        let (ct, skb) = parse_external_nft_masks(sample);
        assert_eq!(ct, u32::MAX);
        assert_eq!(skb, 0);
        let sel = select_ct_fastpath_slot(ct, skb, false);
        assert!(!sel.enabled);
    }

    #[test]
    fn state_text_roundtrip_and_disabled_parse() {
        let c = CtFastpathCoordinator::from_state_text(
            "enabled=1\nslot_mask=0xf0000000\nshift=28\nwidth=4\nepoch=3\nmax_epoch=15\ndegraded_reason=\n",
        );
        assert!(c.is_active());
        assert_eq!(c.status().slot_mask, 0xf000_0000);
        assert_eq!(c.status().epoch, 3);
        assert_eq!(c.status().max_epoch, 15);

        let d = CtFastpathCoordinator::from_state_text(
            "enabled=0\nslot_mask=0x0\nshift=0\nwidth=0\nepoch=0\nmax_epoch=0\ndegraded_reason=insufficient_ct_mark_bits\n",
        );
        assert!(!d.is_active());
        assert_eq!(
            d.status().degraded_reason.as_deref(),
            Some("insufficient_ct_mark_bits")
        );
    }

    #[test]
    fn external_reject_mark_bit_conflict_fails_closed() {
        for bits in [REJECT_SKB_MARK_BIT, CT_FASTPATH_SKB_MARK_BIT, 0xf000_0000] {
            let sel = select_ct_fastpath_slot(0, bits, false);
            assert!(!sel.enabled, "bits {bits:#x}");
            assert_eq!(
                sel.degraded_reason.as_deref(),
                Some("external_skb_mark_conflict")
            );
        }
        assert!(select_ct_fastpath_slot(0, 0x0000_ffff, false).enabled);
    }

    #[test]
    fn pending_state_text_keeps_epoch_zero() {
        let c = CtFastpathCoordinator::from_state_text(
            "enabled=1\nslot_mask=0xf0000000\nshift=28\nwidth=4\nepoch=0\nmax_epoch=15\ndegraded_reason=\n",
        );
        assert!(c.is_active());
        assert!(!c.is_armed());
        assert_eq!(c.status().epoch, 0);
    }

    // ---- coordinator state machine against mock VPP + kernel callbacks ----

    use sakamoto_control_ipc::ControlError;
    use std::cell::RefCell;
    use std::rc::Rc;

    type Log = Rc<RefCell<Vec<String>>>;

    struct MockVpp {
        log: Log,
        fail_freeze: bool,
        fail_resume: bool,
        fail_activate: bool,
        fail_flush: bool,
    }

    impl MockVpp {
        fn new(log: &Log) -> Self {
            Self {
                log: Rc::clone(log),
                fail_freeze: false,
                fail_resume: false,
                fail_activate: false,
                fail_flush: false,
            }
        }
    }

    impl CtFastpathVpp for MockVpp {
        fn ct_fastpath_config(&mut self, enable: bool, flush_slot_mask: u32) -> Result<(), u32> {
            self.log
                .borrow_mut()
                .push(format!("vpp({enable},{flush_slot_mask:#x})"));
            let fail = match (enable, flush_slot_mask) {
                (true, 0) => self.fail_resume,
                (true, _) => self.fail_activate,
                (false, 0) => self.fail_freeze,
                (false, _) => self.fail_flush,
            };
            if fail { Err(7) } else { Ok(()) }
        }
    }

    /// Kernel callback recording `kernel(<epoch>)`; epochs listed in `fail` return `Err`.
    fn kernel<'a>(log: &Log, fail: &'a [u32]) -> impl FnMut(u32) -> Result<(), String> + 'a {
        let log = Rc::clone(log);
        move |epoch| {
            log.borrow_mut().push(format!("kernel({epoch})"));
            if fail.contains(&epoch) {
                Err(format!("hook_failed_{epoch}"))
            } else {
                Ok(())
            }
        }
    }

    fn coordinator(epoch: u32, max_epoch: u32) -> CtFastpathCoordinator {
        CtFastpathCoordinator {
            enabled: true,
            slot_mask: 0xf000_0000,
            shift: 28,
            width: 4,
            epoch,
            max_epoch,
            degraded_reason: None,
            kernel_suspend_pending: false,
        }
    }

    fn events(log: &Log) -> Vec<String> {
        std::mem::take(&mut log.borrow_mut())
    }

    #[test]
    fn activate_flushes_and_readies_vpp_before_kernel_epoch_one() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(0, 15);
        c.activate_after_sync(&mut vpp, &mut apply);
        assert_eq!(events(&log), ["vpp(true,0xf0000000)", "kernel(1)"]);
        assert!(c.is_armed());
        assert_eq!(c.status().epoch, 1);
        assert_eq!(c.status().degraded_reason, None);
    }

    #[test]
    fn activate_flush_failure_never_raises_epoch_and_degrades_closed() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        vpp.fail_activate = true;
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(0, 15);
        c.activate_after_sync(&mut vpp, &mut apply);
        let ev = events(&log);
        assert!(!ev.contains(&"kernel(1)".to_owned()), "{ev:?}");
        assert_eq!(ev.last().map(String::as_str), Some("kernel(0)"));
        assert!(!c.is_active());
        assert_eq!(c.status().epoch, 0);
        assert_eq!(
            c.status().degraded_reason.as_deref(),
            Some("vpp_activate_failed:7")
        );
    }

    #[test]
    fn activate_kernel_enable_failure_disables_vpp_and_suspends_kernel() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[1]);
        let mut c = coordinator(0, 15);
        c.activate_after_sync(&mut vpp, &mut apply);
        assert_eq!(
            events(&log),
            ["vpp(true,0xf0000000)", "kernel(1)", "vpp(false,0x0)", "kernel(0)"]
        );
        assert!(!c.is_active());
        assert!(!c.kernel_suspend_failed());
        assert_eq!(
            c.status().degraded_reason.as_deref(),
            Some("kernel_activate_failed:hook_failed_1")
        );
    }

    #[test]
    fn activate_suspends_stale_kernel_epoch_before_flush() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(9, 15);
        c.activate_after_sync(&mut vpp, &mut apply);
        assert_eq!(
            events(&log),
            ["kernel(0)", "vpp(true,0xf0000000)", "kernel(1)"]
        );
        assert_eq!(c.status().epoch, 1);
    }

    #[test]
    fn activate_inactive_coordinator_only_keeps_vpp_disabled() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = CtFastpathCoordinator::disabled("insufficient_ct_mark_bits");
        c.activate_after_sync(&mut vpp, &mut apply);
        assert_eq!(events(&log), ["vpp(false,0x0)"]);
    }

    #[test]
    fn policy_swap_orders_vpp_freeze_then_kernel_epoch_then_publish_then_resume() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(4, 15);
        let publish_log = Rc::clone(&log);
        c.with_policy_swap(&mut vpp, &mut apply, move |_| {
            publish_log.borrow_mut().push("publish".to_owned());
        });
        // Kernel RETURN moves to the new epoch strictly before the new policy is
        // published and before VPP promotion is resumed.
        assert_eq!(
            events(&log),
            ["vpp(false,0x0)", "kernel(5)", "publish", "vpp(true,0x0)"]
        );
        assert_eq!(c.status().epoch, 5);
        assert!(c.is_armed());
    }

    #[test]
    fn policy_swap_kernel_epoch_failure_degrades_without_resuming_vpp() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[5]);
        let mut c = coordinator(4, 15);
        c.with_policy_swap(&mut vpp, &mut apply, |_| ());
        assert_eq!(
            events(&log),
            ["vpp(false,0x0)", "kernel(5)", "kernel(0)"]
        );
        assert!(!c.is_active());
        assert_eq!(
            c.status().degraded_reason.as_deref(),
            Some("kernel_epoch_failed:hook_failed_5")
        );
    }

    #[test]
    fn policy_swap_vpp_resume_failure_suspends_kernel() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        vpp.fail_resume = true;
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(1, 15);
        c.with_policy_swap(&mut vpp, &mut apply, |_| ());
        assert_eq!(
            events(&log),
            ["vpp(false,0x0)", "kernel(2)", "vpp(true,0x0)", "kernel(0)"]
        );
        assert_eq!(
            c.status().degraded_reason.as_deref(),
            Some("vpp_resume_failed:7")
        );
    }

    #[test]
    fn epoch_wrap_suspends_kernel_then_netlink_clears_then_installs_epoch_one() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(15, 15);
        c.with_policy_swap(&mut vpp, &mut apply, |_| ());
        assert_eq!(
            events(&log),
            [
                "vpp(false,0x0)",
                "kernel(0)",
                "vpp(false,0xf0000000)",
                "kernel(1)",
                "vpp(true,0x0)"
            ]
        );
        assert_eq!(c.status().epoch, 1);
        assert!(c.is_armed());
    }

    #[test]
    fn epoch_wrap_netlink_clear_failure_stays_fail_closed_at_epoch_zero() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        vpp.fail_flush = true;
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(15, 15);
        c.with_policy_swap(&mut vpp, &mut apply, |_| ());
        let ev = events(&log);
        assert!(!ev.contains(&"kernel(1)".to_owned()), "{ev:?}");
        assert!(!ev.contains(&"vpp(true,0x0)".to_owned()), "{ev:?}");
        assert_eq!(ev.last().map(String::as_str), Some("kernel(0)"));
        assert!(!c.is_active());
        assert_eq!(c.status().epoch, 0);
        assert_eq!(
            c.status().degraded_reason.as_deref(),
            Some("netlink_ct_flush_failed:7")
        );
    }

    #[test]
    fn kernel_suspend_failure_is_reported_and_keeps_last_known_epoch() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        vpp.fail_freeze = true;
        let mut apply = kernel(&log, &[0]);
        let mut c = coordinator(6, 15);
        c.begin_policy_swap(&mut vpp, &mut apply);
        assert_eq!(events(&log), ["vpp(false,0x0)", "kernel(0)"]);
        assert!(c.kernel_suspend_failed());
        let status = c.status();
        assert!(!status.enabled);
        assert_eq!(status.epoch, 6, "kernel may still be armed at epoch 6");
        let reason = status.degraded_reason.unwrap();
        assert!(reason.starts_with("vpp_freeze_failed:7"), "{reason}");
        assert!(
            reason.ends_with("kernel_suspend_failed:hook_failed_0"),
            "{reason}"
        );
    }

    #[test]
    fn failed_kernel_suspend_is_retried_at_next_swap() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        vpp.fail_freeze = true;
        let mut c = coordinator(6, 15);
        {
            let mut failing = kernel(&log, &[0]);
            c.begin_policy_swap(&mut vpp, &mut failing);
        }
        events(&log);
        let mut apply = kernel(&log, &[]);
        c.begin_policy_swap(&mut vpp, &mut apply);
        assert_eq!(events(&log), ["kernel(0)"]);
        assert!(!c.kernel_suspend_failed());
        assert_eq!(c.status().epoch, 0);
        assert!(!c.is_active());
    }

    #[test]
    fn activate_stale_epoch_suspend_failure_is_reported_and_retry_converges() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[0]);
        let mut c = coordinator(3, 15);
        c.activate_after_sync(&mut vpp, &mut apply);
        assert_eq!(events(&log), ["kernel(0)", "vpp(false,0x0)"]);
        assert!(c.kernel_suspend_failed());
        assert_eq!(c.status().epoch, 3);
        let mut ok_apply = kernel(&log, &[]);
        assert!(c.retry_kernel_suspend(&mut ok_apply));
        assert_eq!(events(&log), ["kernel(0)"]);
        assert!(!c.kernel_suspend_failed());
        assert_eq!(c.status().epoch, 0);
        // Second call is a no-op once converged.
        assert!(c.retry_kernel_suspend(&mut ok_apply));
        assert!(events(&log).is_empty());
    }

    #[test]
    fn epoch_wrap_suspend_failure_calls_kernel_zero_once_and_retries_cleanly() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut failing = kernel(&log, &[0]);
        let mut c = coordinator(15, 15);
        c.begin_policy_swap(&mut vpp, &mut failing);
        assert_eq!(events(&log), ["vpp(false,0x0)", "kernel(0)"]);
        assert!(c.kernel_suspend_failed());
        assert_eq!(c.status().epoch, 15);
        let mut ok_apply = kernel(&log, &[]);
        c.begin_policy_swap(&mut vpp, &mut ok_apply);
        assert_eq!(events(&log), ["kernel(0)"]);
        assert!(!c.kernel_suspend_failed());
        assert_eq!(c.status().epoch, 0);
        c.begin_policy_swap(&mut vpp, &mut ok_apply);
        assert!(events(&log).is_empty());
    }

    #[test]
    fn connmark_restore_mark_tracks_ctmask_and_nfmask_independently() {
        let rules = "-A PREROUTING -j CONNMARK --restore-mark --nfmask 0x10000000 --ctmask 0x000000ff\n";
        let (ct, skb) = parse_external_iptables_masks(rules);
        assert_eq!(ct, 0x0000_00ff);
        assert_eq!(skb, 0x1000_0000);
        let sel = select_ct_fastpath_slot(ct, skb, false);
        assert!(!sel.enabled);
        assert_eq!(
            sel.degraded_reason.as_deref(),
            Some("external_skb_mark_conflict")
        );

        let rules_default_nf = "-A POSTROUTING -j CONNMARK --save-mark --ctmask 0x000000ff\n";
        let (ct2, skb2) = parse_external_iptables_masks(rules_default_nf);
        assert_eq!(ct2, 0x0000_00ff);
        assert_eq!(skb2, u32::MAX);
    }

    #[test]
    fn swap_is_noop_while_pending_or_degraded() {
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut pending = coordinator(0, 15);
        pending.with_policy_swap(&mut vpp, &mut apply, |_| ());
        let mut degraded = CtFastpathCoordinator::disabled("x");
        degraded.with_policy_swap(&mut vpp, &mut apply, |_| ());
        assert!(events(&log).is_empty());
    }

    #[test]
    fn nft_cross_register_set_fails_closed_on_both_registers() {
        let rules = "\
table inet ext {
    chain c {
        meta mark set ct mark | 0x1
    }
}
";
        let (ct, skb) = parse_external_nft_masks(rules);
        assert_eq!(skb, u32::MAX, "cross-register meta mark set must fail closed");
        assert_eq!(ct, u32::MAX, "RHS ct mark must still be scanned");

        let rules_rev = "\
table inet ext {
    chain c {
        ct mark set meta mark & 0x0000ffff
    }
}
";
        let (ct2, skb2) = parse_external_nft_masks(rules_rev);
        assert_eq!(ct2, u32::MAX, "cross-register ct mark set must fail closed");
        assert_eq!(skb2, 0x0000_ffff, "RHS meta mark & mask must still be scanned");
    }

    #[test]
    fn iptables_set_xmark_and_set_mark_include_value_bits() {
        // iptables-save normalizes `--xor-mark X` into `--set-xmark X/0x0`.
        let rules = "\
-A OUTPUT -j MARK --set-xmark 0x10000000/0x0
-A OUTPUT -j CONNMARK --set-xmark 0xf0000000/0x0
-A INPUT -j MARK --set-mark 0x20000000/0x0
";
        let (ct, skb) = parse_external_iptables_masks(rules);
        assert_eq!(ct, 0xf000_0000);
        assert_eq!(skb, 0x3000_0000);

        let bad = "-A OUTPUT -j CONNMARK --set-xmark notanumber/0x000000ff\n";
        let (ct_bad, _) = parse_external_iptables_masks(bad);
        assert_eq!(ct_bad, u32::MAX);
    }

    #[test]
    fn request_error_inside_swap_still_resumes_vpp() {
        // `dispatch_management_with_ct_fastpath` routes every mutating SKIMG2 request
        // through `with_policy_swap`; an error result from the request must not skip Phase C.
        let log: Log = Rc::default();
        let mut vpp = MockVpp::new(&log);
        let mut apply = kernel(&log, &[]);
        let mut c = coordinator(2, 15);
        let result: Result<(), ControlError> = c.with_policy_swap(&mut vpp, &mut apply, |_| {
            Err(ControlError::new("invalid_argument", "bad rules"))
        });
        assert!(result.is_err());
        assert_eq!(
            events(&log),
            ["vpp(false,0x0)", "kernel(3)", "vpp(true,0x0)"]
        );
        assert!(c.is_armed());
    }
}
