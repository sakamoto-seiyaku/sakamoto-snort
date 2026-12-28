use super::active_session::ActiveSessionSlot;
use super::handle::{ProductCoreHandle, socket_path};
use product_core::control::ct_fastpath::CtFastpathCoordinator;
use product_core::{
    ErrorCode, PolicyAuthority, ProductBytes, ProductCore, RequestDispatcher, Status, ipc,
};
use std::os::raw::c_uint;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::sync::Condvar;

// Control IPC keeps this callback owner for lifecycle/status calls only
// (`status`, `runtime.start`, `runtime.stop`, `runtime.pause`, `runtime.resume`).
// All management requests (`rules.*`, `observations.*`, `health.ping`) execute
// directly on the Rust control-server worker thread via `ActiveSessionSlot`.
type ControlReplySink = unsafe extern "C" fn(*mut std::ffi::c_void, ProductBytes);
type ControlCall = unsafe extern "C" fn(
    *mut std::ffi::c_void,
    u32,
    u32,
    ProductBytes,
    ControlReplySink,
    *mut std::ffi::c_void,
);

/// Cached Android application catalog state with explicit failure/invalidation
/// tracking so empty/failed/stale catalogs automatically trigger refetch before
/// publishing `subject_map` to VPP (C-P0-04).
#[derive(Clone, Debug)]
struct CatalogCache {
    items: Vec<ipc::AppCatalogItem>,
    dirty: bool,
    last_error: Option<String>,
}

impl CatalogCache {
    fn new() -> Self {
        Self {
            items: Vec::new(),
            dirty: true,
            last_error: None,
        }
    }

    fn needs_refetch(&self) -> bool {
        self.dirty || self.items.is_empty() || self.last_error.is_some()
    }

    fn mark_loaded(&mut self, items: Vec<ipc::AppCatalogItem>) {
        let empty = items.is_empty();
        self.items = items;
        self.dirty = empty;
        self.last_error = None;
    }

    fn mark_failed(&mut self, err: String) {
        self.dirty = true;
        self.last_error = Some(err);
    }

    fn invalidate(&mut self) {
        self.dirty = true;
    }
}

pub struct ProductControlServer {
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    server: ipc::transport::unix::ControlServer,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
    policy: Arc<Mutex<PolicyAuthority>>,
    ct_fastpath: Arc<Mutex<Option<CtFastpathCoordinator>>>,
    cached_catalog: Arc<Mutex<CatalogCache>>,
    forward_hook_state: Arc<Mutex<String>>,
    forward_hook_lock: Arc<Mutex<()>>,
}

struct ForeignControl {
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
    policy: Arc<Mutex<PolicyAuthority>>,
    ct_fastpath: Arc<Mutex<Option<CtFastpathCoordinator>>>,
    cached_catalog: Arc<Mutex<CatalogCache>>,
    forward_hook_state: Arc<Mutex<String>>,
    forward_hook_lock: Arc<Mutex<()>>,
}

// The host guarantees concurrent callback safety. The host owns the context
// until shutdown has joined all socket workers.
unsafe impl Send for ForeignControl {}
unsafe impl Sync for ForeignControl {}

unsafe fn control_bytes<'a>(bytes: ProductBytes) -> Option<&'a [u8]> {
    if bytes.length == 0 {
        return Some(&[]);
    }
    if bytes.data.is_null() || bytes.length as usize > ipc::MAX_FRAME_BYTES {
        return None;
    }
    // Callers of the C ABI retain the buffers through the synchronous call.
    Some(unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) })
}

fn control_argument(message: impl Into<String>) -> ipc::ControlError {
    ipc::ControlError::new("invalid_argument", message)
}

#[derive(serde::Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum ControlReplyRef<'a, T: serde::Serialize> {
    Ok { result: &'a T },
    Error { error: &'a ipc::ControlError },
}

#[derive(serde::Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum StatusControlReply {
    Ok { result: ipc::ControlRuntimeStatus },
    Error { error: ipc::ControlError },
}

enum DecodedAndroidReply {
    Status(ipc::ControlRuntimeStatus),
    Raw(serde_json::Value),
    Error(ipc::ControlError),
}

fn clear_android_status_core_fields(status: &mut ipc::ControlRuntimeStatus) {
    status.core_ready = false;
    status.adapter_available = false;
    status.protection_running = false;
    status.policy_active_revision = None;
    status.policy_effective_rules = None;
    status.logical_hits = None;
    status.actual_drops = None;
}

fn enrich_android_status_with_slot(
    status: &mut ipc::ControlRuntimeStatus,
    slot: &Arc<ActiveSessionSlot<ProductCore>>,
    ct_fastpath: &Arc<Mutex<Option<CtFastpathCoordinator>>>,
) {
    use ipc::RuntimeState;
    use product_core::control::update_core_status;
    if status.state != RuntimeState::Running || status.generation == 0 {
        return;
    }
    match ct_fastpath.lock() {
        Ok(guard) => {
            status.ct_fastpath = guard.as_ref().map(CtFastpathCoordinator::status);
        }
        Err(_) => {
            status.ct_fastpath = None;
            status.error_code = Some("internal_error".into());
            status.error_message = Some("ct-fastpath coordinator lock poisoned".into());
            return;
        }
    }
    let lease = slot.acquire();
    if lease.generation() != Some(status.generation) {
        return;
    }
    let Some(core) = lease.core() else {
        return;
    };
    let mut guard = match core.lock() {
        Ok(guard) => guard,
        Err(_) => {
            clear_android_status_core_fields(status);
            status.error_code = Some("internal_error".into());
            status.error_message = Some("Product Core session lock poisoned".into());
            return;
        }
    };
    match guard.query() {
        Ok(live) => update_core_status(status, &live),
        Err(_) => {
            clear_android_status_core_fields(status);
            status.error_code = Some("product_core_query_failed".into());
            status.error_message = Some("Product Core health query failed".into());
        }
    }
    drop(guard);
    drop(lease);
}

fn enrich_android_status_forward(
    status: &mut ipc::ControlRuntimeStatus,
    policy: &Arc<Mutex<PolicyAuthority>>,
    forward_hook_state: &Arc<Mutex<String>>,
) {
    use ipc::{RuntimeProfile, RuntimeState};
    let (enabled, fail_closed) = policy
        .lock()
        .ok()
        .map(|guard| {
            (
                Some(guard.forward_protection_enabled()),
                Some(guard.over_budget_fail_closed()),
            )
        })
        .unwrap_or((None, None));
    status.forward_protection_enabled = enabled;
    if status.over_budget_fail_closed.is_none() {
        status.over_budget_fail_closed = fail_closed;
    }
    if status.profile == RuntimeProfile::Vpn {
        status.forward_hook_state = Some("not_applicable_in_vpn_mode".into());
    } else if status.state != RuntimeState::Running || status.generation == 0 {
        status.forward_hook_state = Some("inactive".into());
    } else if let Ok(guard) = forward_hook_state.lock() {
        status.forward_hook_state = Some(guard.clone());
        ipc::recompute_protection_degraded(status, false);
    }
}

/// Sync Android Root `FORWARD` hook state (`IPC_SET_FORWARD_PROTECTION = 8`)
/// directly through `RuntimeService.dispatchControl`. Callers MUST drop all
/// Rust locks (`policy`, `ct_fastpath`, `core`, `ActiveSessionSlot`) before
/// acquiring `forward_hook_lock` and invoking this callback to prevent
/// re-entrant lock ordering deadlocks while serializing concurrent toggles.
fn android_forward_protection_callback(
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    enabled: bool,
) -> Result<String, (String, String)> {
    use ipc::ControlResponse;
    unsafe extern "C" fn receive_forward(out: *mut std::ffi::c_void, bytes: ProductBytes) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let out = unsafe { &mut *out.cast::<Option<ControlResponse>>() };
            *out = unsafe { control_bytes(bytes) }
                .and_then(|bytes| serde_json::from_slice(bytes).ok());
        }));
    }
    let mut reply: Option<ControlResponse> = None;
    unsafe {
        call(
            owner,
            8u32,
            u32::from(enabled),
            ProductBytes {
                data: std::ptr::null(),
                length: 0,
            },
            receive_forward,
            (&mut reply as *mut Option<ControlResponse>).cast(),
        );
    }
    match reply {
        Some(ControlResponse::Ok { result }) => Ok(result
            .get("forward_hook_state")
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| if enabled { "active" } else { "disabled" }.into())),
        Some(ControlResponse::Error { error }) => Err((error.code, error.message)),
        None => Err((
            "forward_hook_update_failed".into(),
            "Android FORWARD hook callback returned no response".into(),
        )),
    }
}

/// Kernel `ct-fastpath` epoch callback into the Android host (`IPC_SET_CT_FASTPATH_EPOCH`),
/// handled directly by `RuntimeService.dispatchControl` without the lifecycle queue.
fn android_epoch_callback(
    owner: *mut std::ffi::c_void,
    call: ControlCall,
) -> impl FnMut(u32) -> Result<(), String> {
    move |epoch: u32| -> Result<(), String> {
        use ipc::ControlResponse;
        unsafe extern "C" fn receive_epoch(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let out =
                    unsafe { &mut *out.cast::<Option<ipc::ControlResponse>>() };
                *out = unsafe { control_bytes(bytes) }
                    .and_then(|bytes| serde_json::from_slice(bytes).ok());
            }));
        }
        let mut reply: Option<ControlResponse> = None;
        unsafe {
            call(
                owner,
                6u32,
                epoch,
                ProductBytes {
                    data: std::ptr::null(),
                    length: 0,
                },
                receive_epoch,
                (&mut reply as *mut Option<ControlResponse>).cast(),
            );
        }
        match reply {
            Some(ControlResponse::Ok { .. }) => Ok(()),
            Some(ControlResponse::Error { error }) => {
                Err(format!("{}: {}", error.code, error.message))
            }
            None => Err("android ct-fastpath epoch callback failed".into()),
        }
    }
}

fn fetch_android_catalog(
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    refresh: bool,
) -> Result<ipc::AppsCatalogReply, ipc::ControlError> {
    use ipc::{ControlError, ControlResponse};
    unsafe extern "C" fn receive_catalog(out: *mut std::ffi::c_void, bytes: ProductBytes) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let out = unsafe { &mut *out.cast::<Option<ControlResponse>>() };
            *out = unsafe { control_bytes(bytes) }
                .and_then(|bytes| serde_json::from_slice(bytes).ok());
        }));
    }
    let mut reply: Option<ControlResponse> = None;
    unsafe {
        call(
            owner,
            7u32,
            u32::from(refresh),
            ProductBytes {
                data: std::ptr::null(),
                length: 0,
            },
            receive_catalog,
            (&mut reply as *mut Option<ControlResponse>).cast(),
        );
    }
    match reply {
        Some(ControlResponse::Ok { result }) => {
            let mut snapshot: ipc::AppsCatalogReply = serde_json::from_value(result)
                .map_err(|err| ControlError::new("internal_error", err.to_string()))?;
            for item in &mut snapshot.items {
                if item.subject.is_empty() {
                    if let Some(pkg) = item.package.as_deref().filter(|p| !p.trim().is_empty()) {
                        item.subject = format!("android.app:{}", pkg.trim());
                    } else {
                        item.subject = format!("android.uid:{}", item.uid);
                    }
                }
                if item.subject_id == 0 {
                    item.subject_id = ipc::subject::subject_id(&item.subject);
                }
            }
            if refresh && snapshot.stale {
                return Err(ControlError::new(
                    "catalog_stale",
                    "Android application catalog returned a stale snapshot during forced refresh",
                ));
            }
            Ok(snapshot)
        }
        Some(ControlResponse::Error { error }) => Err(error),
        None => Err(ControlError::new(
            "catalog_unavailable",
            "Android application catalog callback returned no response",
        )),
    }
}

impl ForeignControl {
    fn prefetch_catalog_outside_locks(&self) -> Result<Vec<ipc::AppCatalogItem>, ipc::ControlError> {
        let (needs_refetch, existing_items) = self
            .cached_catalog
            .lock()
            .map(|g| (g.needs_refetch(), g.items.clone()))
            .unwrap_or((true, Vec::new()));
        if !needs_refetch {
            return Ok(existing_items);
        }
        match fetch_android_catalog(self.owner, self.call, true) {
            Ok(snapshot) => {
                if let Ok(mut cached) = self.cached_catalog.lock() {
                    cached.mark_loaded(snapshot.items.clone());
                }
                Ok(snapshot.items)
            }
            Err(err) => {
                let msg = format!(
                    "Android catalog refetch failed before policy commit ({}): {}",
                    err.code, err.message
                );
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = self.cached_catalog.lock() {
                    cached.mark_failed(msg.clone());
                }
                Err(ipc::ControlError::new("catalog_sync_failed", msg))
            }
        }
    }

    fn acquire_slot_with_catalog_sync(
        &self,
        mut cached_items: Option<Vec<ipc::AppCatalogItem>>,
        needs_subject_map_sync: bool,
    ) -> Result<(crate::active_session::SessionLease<ProductCore>, Option<Vec<ipc::AppCatalogItem>>), ipc::ControlError> {
        const MAX_ATTACH_RACE_RETRIES: usize = 2;
        let mut attach_race_attempts: usize = 0;
        loop {
            let lease = self.slot.acquire();
            if needs_subject_map_sync && lease.core().is_some() && cached_items.is_none() {
                let cached_fresh = self
                    .cached_catalog
                    .lock()
                    .ok()
                    .and_then(|g| (!g.needs_refetch()).then(|| g.items.clone()));
                if let Some(items) = cached_fresh {
                    cached_items = Some(items);
                } else {
                    drop(lease);
                    if attach_race_attempts >= MAX_ATTACH_RACE_RETRIES {
                        let msg = "Android catalog could not be synchronized across concurrent session attach".to_string();
                        eprintln!("control IPC: {msg}");
                        return Err(ipc::ControlError::new("catalog_sync_failed", msg));
                    }
                    attach_race_attempts += 1;
                    cached_items = Some(self.prefetch_catalog_outside_locks()?);
                    continue;
                }
            }
            return Ok((lease, cached_items));
        }
    }
}

impl RequestDispatcher for &ForeignControl {
    fn dispatch(&mut self, request: ipc::ControlRequest) -> product_core::control::ControlResult {
        use ipc::{ControlError, ControlRequest, ControlResponse, RuntimeProfile};
        use product_core::control::{dispatch_management, dispatch_management_with_ct_fastpath};
        let (action, profile) = match &request {
            ControlRequest::Status => (1u32, 0u32),
            ControlRequest::Start(params) => {
                let profile = match params.profile {
                    None => 0,
                    Some(RuntimeProfile::Root) => 1,
                    Some(RuntimeProfile::Vpn) => 2,
                    Some(RuntimeProfile::LinuxHost) => {
                        return Err(ControlError::new(
                            "unsupported",
                            "Android supports only root and vpn",
                        ));
                    }
                };
                (2u32, profile)
            }
            ControlRequest::Stop => (3u32, 0u32),
            ControlRequest::Pause => (4u32, 0u32),
            ControlRequest::Resume => (5u32, 0u32),
            ControlRequest::AppsCatalog(params) => {
                if let Some(kw) = params.keyword.as_deref() {
                    if kw.trim().len() > ipc::MAX_APPS_CATALOG_KEYWORD_BYTES {
                        return Err(ControlError::new(
                            "invalid_request",
                            format!(
                                "apps.catalog keyword exceeds {} bytes",
                                ipc::MAX_APPS_CATALOG_KEYWORD_BYTES
                            ),
                        ));
                    }
                }
                let force_refresh = params.refresh
                    || self
                        .cached_catalog
                        .lock()
                        .map(|c| c.needs_refetch())
                        .unwrap_or(true);
                let snapshot = match fetch_android_catalog(self.owner, self.call, force_refresh) {
                    Ok(snapshot) => {
                        if snapshot.stale {
                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                cached.invalidate();
                            }
                        } else if let Ok(mut cached) = self.cached_catalog.lock() {
                            cached.mark_loaded(snapshot.items.clone());
                        }
                        snapshot
                    }
                    Err(err) => {
                        if let Ok(mut cached) = self.cached_catalog.lock() {
                            cached.mark_failed(format!("{}: {}", err.code, err.message));
                        }
                        return Err(err);
                    }
                };
                if !snapshot.stale {
                    let lease = self.slot.acquire();
                    if let Some(core) = lease.core() {
                        // Canonical lock order: policy -> ct_fastpath -> core.
                        // Hold `policy` lock across `publish_subject_map_entries` so concurrent
                        // policy mutations cannot reorder priority sets (no TOCTOU overwrite).
                        // Poisoned locks MUST fail loudly instead of silently bypassing
                        // `coord.with_policy_swap` or publishing with an empty priority set.
                        let policy_guard = self.policy.lock().map_err(|_| {
                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                cached.mark_failed("policy authority lock poisoned".into());
                            }
                            ControlError::new("internal_error", "Policy authority lock poisoned")
                        })?;
                        let policy_subjects: std::collections::HashSet<u64> =
                            policy_guard.known_subject_map().into_keys().collect();
                        let (entries, subjects, uid_subjects, digest) =
                            product_core::vapi::build_subject_map_entries(
                                &snapshot.items,
                                &policy_subjects,
                            );
                        let mut ct_guard = self.ct_fastpath.lock().map_err(|_| {
                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                cached.mark_failed("CT fastpath coordinator lock poisoned".into());
                            }
                            ControlError::new(
                                "internal_error",
                                "CT fastpath coordinator lock poisoned",
                            )
                        })?;
                        let mut guard = core.lock().map_err(|_| {
                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                cached.mark_failed("Product Core session lock poisoned".into());
                            }
                            ControlError::new(
                                "internal_error",
                                "Product Core session lock poisoned",
                            )
                        })?;
                        guard.register_observation_subjects(subjects, uid_subjects);
                        let publish_err = if guard.subject_map_digest_changed(digest) {
                            let res = if let Some(coord) = ct_guard.as_mut() {
                                let mut apply_epoch =
                                    android_epoch_callback(self.owner, self.call);
                                coord.with_policy_swap(
                                    &mut *guard,
                                    &mut apply_epoch,
                                    |vpp| vpp.publish_subject_map_entries(&entries, digest),
                                )
                            } else {
                                guard.publish_subject_map_entries(&entries, digest)
                            };
                            res.err()
                        } else {
                            None
                        };
                        drop(guard);
                        drop(ct_guard);
                        drop(policy_guard);
                        if let Some(err) = publish_err {
                            let msg = format!("AppsCatalog subject_map publish failed: {err:?}");
                            eprintln!("control IPC: {msg}");
                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                cached.mark_failed(msg.clone());
                            }
                            return Err(ControlError::new("subject_map_publish_failed", msg));
                        }
                    }
                }
                let filtered = ipc::filter_and_page_catalog(snapshot, &params)?;
                return serde_json::to_value(filtered)
                    .map_err(|err| ControlError::new("internal_error", err.to_string()));
            }
            // All management methods execute directly on the Rust control-server
            // worker thread via the lock-protected active session slot (never crossing
            // into Java or the Android lifecycle queue).
            _ => {
                let policy_mutating = matches!(
                    request,
                    ControlRequest::RulesImport { .. }
                        | ControlRequest::RulesClear { .. }
                        | ControlRequest::RulesSetNetworkGate { .. }
                        | ControlRequest::RulesSetForwardProtection { .. }
                        | ControlRequest::RulesSetOverBudgetFailClosed { .. }
                );
                let needs_subject_map_sync = matches!(
                    request,
                    ControlRequest::RulesImport { .. }
                        | ControlRequest::RulesClear { .. }
                        | ControlRequest::RulesSetNetworkGate { .. }
                );
                let live_attached = self.slot.acquire().core().is_some();
                // For mutations that depend on subject_map, refetch the Android catalog
                // BEFORE committing the policy to disk/VPP so a catalog fetch failure
                // rejects cleanly without splitting disk, VPP, subject_map, and FORWARD hooks.
                // Represent prefetched catalog as `Option` so a concurrent `detached -> attached`
                // transition between the initial probe and `self.slot.acquire()` NEVER publishes
                // an empty `Vec` over a live VPP `subject_map`.
                let cached_items: Option<Vec<ipc::AppCatalogItem>> =
                    if needs_subject_map_sync && live_attached {
                        Some(self.prefetch_catalog_outside_locks()?)
                    } else {
                        None
                    };
                let is_explicit_forward_toggle =
                    matches!(request, ControlRequest::RulesSetForwardProtection { .. });
                let (lease, cached_items) = self
                    .acquire_slot_with_catalog_sync(cached_items, needs_subject_map_sync)?;
                let (res, forward_sync) = {
                    let store = lease.observation_store().to_path_buf();
                    let mut policy = self.policy.lock().map_err(|_| {
                        ControlError::new("internal_error", "Policy authority lock poisoned")
                    })?;
                    let prev_forward = policy.forward_protection_enabled();
                    let prev_saved_revision = policy.saved_revision();
                    let mut ct_guard = self.ct_fastpath.lock().map_err(|_| {
                        ControlError::new(
                            "internal_error",
                            "CT fastpath coordinator lock poisoned",
                        )
                    })?;
                    let is_committed = |reply: &Result<serde_json::Value, ControlError>,
                                        saved_rev: u64| {
                        reply.as_ref().ok().is_some_and(|v| {
                            !matches!(
                                v.get("stage").and_then(|s| s.as_str()),
                                Some("prepare" | "transport")
                            ) && v.get("result").and_then(|r| r.as_i64()) == Some(0)
                                && v.get("save_error")
                                    .and_then(|e| e.as_i64())
                                    .unwrap_or(0)
                                    == 0
                                && v.get("compile_error")
                                    .and_then(|e| e.as_i64())
                                    .unwrap_or(0)
                                    == 0
                                && saved_rev != prev_saved_revision
                        })
                    };
                    let (res, policy_committed) = match lease.core() {
                        Some(core) => {
                            let mut guard = core.lock().map_err(|_| {
                                ControlError::new(
                                    "internal_error",
                                    "Product Core session lock poisoned",
                                )
                            })?;
                            let mut apply_android_epoch =
                                android_epoch_callback(self.owner, self.call);
                            let mut res = {
                                let apply_android_epoch_dyn: &mut dyn FnMut(u32) -> Result<(), String> =
                                    &mut apply_android_epoch;
                                dispatch_management_with_ct_fastpath(
                                    request,
                                    Some(&mut guard),
                                    &mut policy,
                                    &store,
                                    ct_guard
                                        .as_mut()
                                        .map(|coord| (coord, apply_android_epoch_dyn)),
                                )
                            };
                            let committed = is_committed(&res, policy.saved_revision());
                            if needs_subject_map_sync && committed {
                                let items = match cached_items.as_deref() {
                                    Some(items) => items,
                                    None => {
                                        let msg = "refusing to publish empty subject_map without synchronized Android catalog".to_string();
                                        eprintln!("control IPC: {msg}");
                                        if let Ok(mut cached) = self.cached_catalog.lock() {
                                            cached.mark_failed(msg.clone());
                                        }
                                        res = Err(ControlError::new("catalog_sync_failed", msg));
                                        &[]
                                    }
                                };
                                if res.is_ok() {
                                    let policy_known = policy.known_subject_map();
                                    let prioritized: std::collections::HashSet<u64> =
                                        policy_known.keys().copied().collect();
                                    let (entries, mut subjects, uid_subjects, digest) =
                                        product_core::vapi::build_subject_map_entries(
                                            items,
                                            &prioritized,
                                        );
                                    subjects.extend(policy_known);
                                    guard.register_observation_subjects(subjects, uid_subjects);
                                    if guard.subject_map_digest_changed(digest) {
                                        let pub_res = if let Some(coord) = ct_guard.as_mut() {
                                            coord.with_policy_swap(
                                                &mut *guard,
                                                &mut apply_android_epoch,
                                                |vpp| {
                                                    vpp.publish_subject_map_entries(&entries, digest)
                                                },
                                            )
                                        } else {
                                            guard.publish_subject_map_entries(&entries, digest)
                                        };
                                        if let Err(err) = pub_res {
                                            let msg = format!(
                                                "policy-mutation subject_map republish failed: {err:?}"
                                            );
                                            eprintln!("control IPC: {msg}");
                                            if let Ok(mut cached) = self.cached_catalog.lock() {
                                                cached.mark_failed(msg.clone());
                                            }
                                            res = Err(ControlError::new(
                                                "subject_map_publish_failed",
                                                msg,
                                            ));
                                        }
                                    }
                                }
                            }
                            (res, committed)
                        }
                        None => {
                            let res = dispatch_management(request, None, &mut policy, &store);
                            let committed = is_committed(&res, policy.saved_revision());
                            (res, committed)
                        }
                    };
                    let new_forward = policy.forward_protection_enabled();
                    let committed_rev = policy.saved_revision();
                    let cur_hook_state = self
                        .forward_hook_state
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    let expected_state = if new_forward { "active" } else { "disabled" };
                    let needs_sync = policy_committed
                        && (new_forward != prev_forward
                            || is_explicit_forward_toggle
                            || (policy_mutating
                                && cur_hook_state != expected_state
                                && cur_hook_state != "not_applicable_in_vpn_mode"));
                    let sync_target = if needs_sync {
                        Some((prev_forward, new_forward, committed_rev))
                    } else {
                        None
                    };
                    (res, sync_target)
                };
                drop(lease);
                // All Rust locks (`policy`, `ct_fastpath`, `core`, `ActiveSessionSlot`) are
                // released before acquiring `forward_hook_lock` and calling into Java
                // `RuntimeService.dispatchControl`. Inside `forward_hook_lock`, always drive
                // the hook toward the latest persisted `forward_protection_enabled` so an
                // older thread can never revert a newer concurrent commit.
                if let Some((prev_forward, enabled, committed_rev)) = forward_sync {
                    let callback_res = {
                        let _hook_guard = self.forward_hook_lock.lock().map_err(|_| {
                            ControlError::new("internal_error", "FORWARD hook lock poisoned")
                        })?;
                        let target_forward = self
                            .policy
                            .lock()
                            .map(|p| p.forward_protection_enabled())
                            .unwrap_or(enabled);
                        let attached_before = self.slot.acquire().core().is_some();
                        let outcome = android_forward_protection_callback(
                            self.owner,
                            self.call,
                            target_forward,
                        );
                        let still_attached = self.slot.acquire().core().is_some();
                        if !attached_before || still_attached {
                            match &outcome {
                                Ok(state) => {
                                    if let Ok(mut guard) = self.forward_hook_state.lock() {
                                        *guard = state.clone();
                                    }
                                }
                                Err((code, msg)) => {
                                    if let Ok(mut guard) = self.forward_hook_state.lock() {
                                        *guard = format!("degraded:{code}:{msg}");
                                    }
                                }
                            }
                        }
                        outcome
                    };
                    if let Err((code, msg)) = callback_res {
                        if is_explicit_forward_toggle {
                            if enabled != prev_forward {
                                let lease = self.slot.acquire();
                                if let Ok(mut policy) = self.policy.lock() {
                                    if policy.saved_revision() == committed_rev {
                                        let mut ct_guard = self.ct_fastpath.lock().ok();
                                        let mut apply_android_epoch =
                                            android_epoch_callback(self.owner, self.call);
                                        match lease.core() {
                                            Some(core) => {
                                                if let Ok(mut guard) = core.lock() {
                                                    if let Some(coord) =
                                                        ct_guard.as_mut().and_then(|g| g.as_mut())
                                                    {
                                                        let _ = coord.with_policy_swap(
                                                            &mut *guard,
                                                            &mut apply_android_epoch,
                                                            |vpp| {
                                                                policy.set_forward_protection(
                                                                    committed_rev,
                                                                    prev_forward,
                                                                    Some(vpp),
                                                                )
                                                            },
                                                        );
                                                    } else {
                                                        let _ = policy.set_forward_protection(
                                                            committed_rev,
                                                            prev_forward,
                                                            Some(&mut guard),
                                                        );
                                                    }
                                                } else {
                                                    let _ = policy.set_forward_protection(
                                                        committed_rev,
                                                        prev_forward,
                                                        None,
                                                    );
                                                }
                                            }
                                            None => {
                                                let _ = policy.set_forward_protection(
                                                    committed_rev,
                                                    prev_forward,
                                                    None,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            return Err(ControlError::new(code, msg));
                        }
                    }
                }
                return res;
            }
        };

        if matches!(action, 1 | 2 | 5) {
            unsafe extern "C" fn receive_status(out: *mut std::ffi::c_void, bytes: ProductBytes) {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    let out = unsafe { &mut *out.cast::<Option<DecodedAndroidReply>>() };
                    *out = unsafe { control_bytes(bytes) }.and_then(|bytes| {
                        if let Ok(typed) = serde_json::from_slice::<StatusControlReply>(bytes) {
                            Some(match typed {
                                StatusControlReply::Ok { result } => {
                                    DecodedAndroidReply::Status(result)
                                }
                                StatusControlReply::Error { error } => {
                                    DecodedAndroidReply::Error(error)
                                }
                            })
                        } else {
                            serde_json::from_slice::<ControlResponse>(bytes)
                                .ok()
                                .map(|response| match response {
                                    ControlResponse::Ok { result } => {
                                        DecodedAndroidReply::Raw(result)
                                    }
                                    ControlResponse::Error { error } => {
                                        DecodedAndroidReply::Error(error)
                                    }
                                })
                        }
                    });
                }));
            }
            let mut reply: Option<DecodedAndroidReply> = None;
            unsafe {
                (self.call)(
                    self.owner,
                    action,
                    profile,
                    ProductBytes {
                        data: std::ptr::null(),
                        length: 0,
                    },
                    receive_status,
                    (&mut reply as *mut Option<DecodedAndroidReply>).cast(),
                );
            }
            return match reply {
                Some(DecodedAndroidReply::Status(mut status)) => {
                    enrich_android_status_with_slot(&mut status, &self.slot, &self.ct_fastpath);
                    enrich_android_status_forward(
                        &mut status,
                        &self.policy,
                        &self.forward_hook_state,
                    );
                    product_core::control::status_value(status)
                }
                Some(DecodedAndroidReply::Raw(result)) => Ok(result),
                Some(DecodedAndroidReply::Error(error)) => Err(error),
                None => Err(ControlError::new(
                    "android_dispatch_failed",
                    "RuntimeService returned no valid control result",
                )),
            };
        }

        unsafe extern "C" fn receive(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let out = unsafe { &mut *out.cast::<Option<ControlResponse>>() };
                *out = unsafe { control_bytes(bytes) }
                    .and_then(|bytes| serde_json::from_slice(bytes).ok());
            }));
        }
        let mut reply: Option<ControlResponse> = None;
        unsafe {
            (self.call)(
                self.owner,
                action,
                profile,
                ProductBytes {
                    data: std::ptr::null(),
                    length: 0,
                },
                receive,
                (&mut reply as *mut Option<ControlResponse>).cast(),
            );
        }
        match reply {
            Some(ControlResponse::Ok { result }) => Ok(result),
            Some(ControlResponse::Error { error }) => Err(error),
            None => Err(ControlError::new(
                "android_dispatch_failed",
                "RuntimeService returned no valid control result",
            )),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_start(
    path: ProductBytes,
    observation_store: ProductBytes,
    owner: *mut std::ffi::c_void,
    call: ControlCall,
) -> *mut ProductControlServer {
    match catch_unwind(AssertUnwindSafe(move || {
        let path = socket_path(path).ok()?;
        let store = socket_path(observation_store).ok()?;
        let store_path = PathBuf::from(&store);
        let (policy_path, skimg2_dir) = PolicyAuthority::default_paths_near_store(&store_path);
        let policy = match PolicyAuthority::open(policy_path, skimg2_dir) {
            Ok(authority) => Arc::new(Mutex::new(authority)),
            Err(error) => {
                eprintln!("control IPC: failed to initialize canonical policy authority: {error}");
                return None;
            }
        };
        let slot = ActiveSessionSlot::new(store_path);
        let ct_fastpath = Arc::new(Mutex::new(None));
        let cached_catalog = Arc::new(Mutex::new(CatalogCache::new()));
        let forward_hook_state = Arc::new(Mutex::new("inactive".to_string()));
        let forward_hook_lock = Arc::new(Mutex::new(()));
        let foreign = ForeignControl {
            owner,
            call,
            slot: Arc::clone(&slot),
            policy: Arc::clone(&policy),
            ct_fastpath: Arc::clone(&ct_fastpath),
            cached_catalog: Arc::clone(&cached_catalog),
            forward_hook_state: Arc::clone(&forward_hook_state),
            forward_hook_lock: Arc::clone(&forward_hook_lock),
        };
        match ipc::transport::unix::ControlServer::bind(
            Path::new(&path),
            "android",
            &[],
            move |request| (&foreign).dispatch(request),
        ) {
            Ok(server) => Some(Box::into_raw(Box::new(ProductControlServer {
                owner,
                call,
                server,
                slot,
                policy,
                ct_fastpath,
                cached_catalog,
                forward_hook_state,
                forward_hook_lock,
            }))),
            Err(error) => {
                eprintln!("control IPC: cannot listen at {path}: {error}");
                None
            }
        }
    })) {
        Ok(Some(server)) => server,
        _ => std::ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_server_prepare_session(
    server: *mut ProductControlServer,
    handle: *mut ProductCoreHandle,
    generation: u64,
) -> c_uint {
    if server.is_null() || handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        let handle = unsafe { &*handle };
        if handle.generation != generation {
            return ErrorCode::StaleHandle.raw();
        }
        // Fetch installed Android app catalog BEFORE packet capture or
        // ObservationStore start so the very first packet has full subject_id
        // resolution in both VPP and ObservationStore. Never swallow fetch
        // or subject_map publish errors (C-P0-04).
        let force_refresh = server
            .cached_catalog
            .lock()
            .map(|c| c.needs_refetch())
            .unwrap_or(true);
        let initial_catalog = match fetch_android_catalog(server.owner, server.call, force_refresh) {
            Ok(snapshot) if !snapshot.stale => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_loaded(snapshot.items.clone());
                }
                snapshot
            }
            Ok(_stale_snapshot) => {
                let msg = "android app catalog returned stale snapshot".to_string();
                eprintln!("control IPC: pre-capture prepare_session: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return ErrorCode::PolicyApplyFailed.raw();
            }
            Err(err) => {
                let msg = format!(
                    "pre-capture Android catalog fetch failed ({}): {}",
                    err.code, err.message
                );
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return ErrorCode::PolicyApplyFailed.raw();
            }
        };
        let forward_enabled = {
            // Lock order matches `dispatch`: policy -> core.
            let mut policy = match server.policy.lock() {
                Ok(guard) => guard,
                Err(_) => return ErrorCode::InternalError.raw(),
            };
            let mut core = match handle.lock_for_generation(generation) {
                Ok(guard) => guard,
                Err(code) => return code.raw(),
            };
            if let Err(err) = policy.sync_to_live(&mut core) {
                eprintln!("control IPC: policy sync on prepare failed: {err}");
                return ErrorCode::InternalError.raw();
            }
            let policy_known = policy.known_subject_map();
            let prioritized: std::collections::HashSet<u64> =
                policy_known.keys().copied().collect();
            core.register_observation_subjects(policy_known.into_iter().collect(), Vec::new());
            if let Err(err) = core.publish_subject_map_from_catalog_with_priority(
                &initial_catalog.items,
                &prioritized,
            ) {
                let msg = format!("pre-capture subject_map publish failed: {err:?}");
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return err.raw();
            }
            policy.forward_protection_enabled()
        };
        // Propagate persisted `forward_protection_enabled` to Android firewall
        // controller BEFORE Root NFQUEUE hooks are installed (all locks dropped).
        if let Ok(_hook_guard) = server.forward_hook_lock.lock() {
            let latest_forward = server
                .policy
                .lock()
                .map(|p| p.forward_protection_enabled())
                .unwrap_or(forward_enabled);
            let hook_state = match android_forward_protection_callback(
                server.owner,
                server.call,
                latest_forward,
            ) {
                Ok(state) => state,
                Err((code, msg)) => format!("degraded:{code}:{msg}"),
            };
            if let Ok(mut guard) = server.forward_hook_state.lock() {
                *guard = hook_state;
            }
        }
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_server_attach_session(
    server: *mut ProductControlServer,
    handle: *mut ProductCoreHandle,
    generation: u64,
    observation_store: ProductBytes,
) -> c_uint {
    if server.is_null() || handle.is_null() || generation == 0 {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        let handle = unsafe { &*handle };
        if handle.generation != generation {
            return ErrorCode::StaleHandle.raw();
        }
        let store = if observation_store.length == 0 {
            None
        } else {
            match socket_path(observation_store) {
                Ok(path) => Some(PathBuf::from(path)),
                Err(_) => return ErrorCode::InvalidArgument.raw(),
            }
        };
        // Refresh cached installed Android catalog before acquiring server locks
        // (no-op publish if pre-capture prepare_session already published identical digest).
        // Never swallow catalog fetch or subject_map publish failures (C-P0-04).
        let force_refresh = server
            .cached_catalog
            .lock()
            .map(|c| c.needs_refetch())
            .unwrap_or(true);
        let initial_catalog = match fetch_android_catalog(server.owner, server.call, force_refresh) {
            Ok(snapshot) if !snapshot.stale => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_loaded(snapshot.items.clone());
                }
                snapshot
            }
            Ok(_stale_snapshot) => {
                let msg = "android app catalog returned stale snapshot".to_string();
                eprintln!("control IPC: attach_session: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return ErrorCode::PolicyApplyFailed.raw();
            }
            Err(err) => {
                let msg = format!(
                    "initial Android catalog fetch on attach failed ({}): {}",
                    err.code, err.message
                );
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return ErrorCode::PolicyApplyFailed.raw();
            }
        };
        // Synchronize canonical SKIMG002, subject_map, and DNS route config to
        // the live VPP generation before exposing the session to UDS callers.
        let forward_enabled = {
            // Lock order matches `dispatch`: policy -> ct_fastpath -> core.
            let mut policy = match server.policy.lock() {
                Ok(guard) => guard,
                Err(_) => return ErrorCode::InternalError.raw(),
            };
            let mut ct_guard = match server.ct_fastpath.lock() {
                Ok(guard) => guard,
                Err(_) => return ErrorCode::InternalError.raw(),
            };
            let mut core = match handle.lock_for_generation(generation) {
                Ok(guard) => guard,
                Err(code) => return code.raw(),
            };
            if let Err(err) = policy.sync_to_live(&mut core) {
                eprintln!("control IPC: policy sync on attach failed: {err}");
                return ErrorCode::InternalError.raw();
            }
            let policy_known = policy.known_subject_map();
            let prioritized: std::collections::HashSet<u64> =
                policy_known.keys().copied().collect();
            core.register_observation_subjects(policy_known.into_iter().collect(), Vec::new());
            let (entries, subjects, uid_subjects, digest) =
                product_core::vapi::build_subject_map_entries(
                    &initial_catalog.items,
                    &prioritized,
                );
            core.register_observation_subjects(subjects, uid_subjects);
            if core.subject_map_digest_changed(digest) {
                if let Err(err) = core.publish_subject_map_entries(&entries, digest) {
                    let msg = format!("initial subject_map publish on attach failed: {err:?}");
                    eprintln!("control IPC: {msg}");
                    if let Ok(mut cached) = server.cached_catalog.lock() {
                        cached.mark_failed(msg);
                    }
                    return err.raw();
                }
            }
            if let Some(coord) = ct_guard.as_mut() {
                // Hook installed at epoch 0 (no CT RETURN rule); clear stale slot
                // bits + ready VPP first, then open kernel epoch 1 via the host.
                let mut apply_epoch = android_epoch_callback(server.owner, server.call);
                coord.activate_after_sync(&mut *core, &mut apply_epoch);
            } else {
                let _ = core.ct_fastpath_config(false, 0);
            }
            policy.forward_protection_enabled()
        };
        server
            .slot
            .attach(Arc::clone(&handle.core), generation, store);
        // Hooks are now installed in RuntimeService; reconcile live forward_hook_state
        // under forward_hook_lock (transitions from pre-install "inactive" to true
        // "active"/"disabled"/"not_applicable_in_vpn_mode"), re-checking attachment so a
        // concurrent detach_session can never be overwritten.
        if let Ok(_hook_guard) = server.forward_hook_lock.lock() {
            if server.slot.acquire().core().is_some() {
                let latest_forward = server
                    .policy
                    .lock()
                    .map(|p| p.forward_protection_enabled())
                    .unwrap_or(forward_enabled);
                let hook_state = match android_forward_protection_callback(
                    server.owner,
                    server.call,
                    latest_forward,
                ) {
                    Ok(state) => state,
                    Err((code, msg)) => format!("degraded:{code}:{msg}"),
                };
                if server.slot.acquire().core().is_some() {
                    if let Ok(mut guard) = server.forward_hook_state.lock() {
                        *guard = hook_state;
                    }
                }
            }
        }
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_server_detach_session(
    server: *mut ProductControlServer,
) {
    if server.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        server.slot.detach();
        match server.ct_fastpath.lock() {
            Ok(mut ct_guard) => *ct_guard = None,
            Err(poisoned) => {
                eprintln!("control IPC: ct_fastpath lock poisoned during detach; clearing");
                *poisoned.into_inner() = None;
            }
        }
        let _hook_guard = server
            .forward_hook_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        match server.forward_hook_state.lock() {
            Ok(mut state) => *state = "inactive".to_string(),
            Err(poisoned) => {
                *poisoned.into_inner() = "inactive".to_string();
            }
        }
    }));
}

/// Mark the cached Android application catalog stale (e.g. on
/// `ACTION_PACKAGE_ADDED`/`REMOVED`/`REPLACED` broadcasts from SKM-36 Java
/// `RuntimeService`). When `refresh_now != 0` and a live session is attached,
/// synchronously refetches the catalog and republishes `subject_map` via
/// `with_policy_swap`, returning any fetch or publish error instead of swallowing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_server_invalidate_app_catalog(
    server: *mut ProductControlServer,
    refresh_now: u8,
) -> c_uint {
    if server.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        if let Ok(mut cached) = server.cached_catalog.lock() {
            cached.invalidate();
        } else {
            return ErrorCode::InternalError.raw();
        }
        if refresh_now == 0 || server.slot.acquire().core().is_none() {
            return ErrorCode::Ok.raw();
        }
        let snapshot = match fetch_android_catalog(server.owner, server.call, true) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                let msg = format!(
                    "package-change Android catalog refetch failed ({}): {}",
                    err.code, err.message
                );
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return ErrorCode::PolicyApplyFailed.raw();
            }
        };
        let lease = server.slot.acquire();
        let Some(core) = lease.core() else {
            return ErrorCode::Ok.raw();
        };
        // Canonical lock order: policy -> ct_fastpath -> core.
        // Mark cache loaded ONLY after all locks are acquired and subject_map is
        // published (or digest confirmed unchanged); mark failed on any lock poison.
        let policy_guard = match server.policy.lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed("policy authority lock poisoned".into());
                }
                return ErrorCode::InternalError.raw();
            }
        };
        let policy_known = policy_guard.known_subject_map();
        let prioritized: std::collections::HashSet<u64> = policy_known.keys().copied().collect();
        let (entries, mut subjects, uid_subjects, digest) =
            product_core::vapi::build_subject_map_entries(&snapshot.items, &prioritized);
        subjects.extend(policy_known);
        let mut ct_guard = match server.ct_fastpath.lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed("CT fastpath coordinator lock poisoned".into());
                }
                return ErrorCode::InternalError.raw();
            }
        };
        let mut guard = match core.lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed("Product Core session lock poisoned".into());
                }
                return ErrorCode::InternalError.raw();
            }
        };
        guard.register_observation_subjects(subjects, uid_subjects);
        if guard.subject_map_digest_changed(digest) {
            let res = if let Some(coord) = ct_guard.as_mut() {
                let mut apply_epoch = android_epoch_callback(server.owner, server.call);
                coord.with_policy_swap(&mut *guard, &mut apply_epoch, |vpp| {
                    vpp.publish_subject_map_entries(&entries, digest)
                })
            } else {
                guard.publish_subject_map_entries(&entries, digest)
            };
            if let Err(err) = res {
                let msg = format!("package-change subject_map publish failed: {err:?}");
                eprintln!("control IPC: {msg}");
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    cached.mark_failed(msg);
                }
                return err.raw();
            }
        }
        drop(guard);
        drop(ct_guard);
        drop(policy_guard);
        if let Ok(mut cached) = server.cached_catalog.lock() {
            cached.mark_loaded(snapshot.items);
        }
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_server_set_ct_fastpath(
    server: *mut ProductControlServer,
    configured: u8,
    enabled: u8,
    slot_mask: u32,
    shift: u8,
    width: u8,
    epoch: u32,
    max_epoch: u32,
    degraded_reason: ProductBytes,
) -> c_uint {
    if server.is_null() {
        return ErrorCode::InvalidArgument.raw();
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        let reason = match parse_control_optional_utf8(degraded_reason, "degraded_reason") {
            Ok(value) => value,
            Err(_) => return ErrorCode::InvalidArgument.raw(),
        };
        let mut ct_guard = match server.ct_fastpath.lock() {
            Ok(guard) => guard,
            Err(_) => return ErrorCode::InternalError.raw(),
        };
        if configured == 0 {
            *ct_guard = None;
        } else if enabled != 0 && slot_mask != 0 && width >= 2 && max_epoch >= 3 {
            *ct_guard = Some(CtFastpathCoordinator {
                enabled: true,
                slot_mask,
                shift,
                width,
                // `epoch = 0` is the freshly installed hook awaiting activation.
                epoch: epoch.min(max_epoch),
                max_epoch,
                degraded_reason: None,
                kernel_suspend_pending: false,
            });
        } else {
            *ct_guard = Some(CtFastpathCoordinator {
                enabled: false,
                slot_mask: 0,
                shift: 0,
                width: 0,
                epoch: 0,
                max_epoch: 0,
                degraded_reason: reason.or_else(|| Some("disabled_by_android_hook".to_owned())),
                kernel_suspend_pending: false,
            });
        }
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_policy_boot_paths(
    server: *mut ProductControlServer,
    out_dir: *mut u8,
    dir_capacity: u32,
    out_dir_length: *mut u32,
    out_boot: *mut u8,
    boot_capacity: u32,
    out_boot_length: *mut u32,
) -> c_uint {
    if server.is_null()
        || out_dir.is_null()
        || out_dir_length.is_null()
        || out_boot.is_null()
        || out_boot_length.is_null()
    {
        return ErrorCode::InvalidArgument.raw();
    }
    unsafe {
        *out_dir_length = 0;
        *out_boot_length = 0;
    }
    match catch_unwind(AssertUnwindSafe(|| {
        let server = unsafe { &*server };
        let policy = match server.policy.lock() {
            Ok(guard) => guard,
            Err(_) => return ErrorCode::InternalError.raw(),
        };
        let dir_str = match policy.skimg2_dir().to_str() {
            Some(s) => s,
            None => return ErrorCode::InternalError.raw(),
        };
        let boot_str = policy.current_skimg_filename();
        if dir_str.len() > dir_capacity as usize || boot_str.len() > boot_capacity as usize {
            return ErrorCode::InvalidArgument.raw();
        }
        unsafe {
            std::ptr::copy_nonoverlapping(dir_str.as_ptr(), out_dir, dir_str.len());
            *out_dir_length = dir_str.len() as u32;
            std::ptr::copy_nonoverlapping(boot_str.as_ptr(), out_boot, boot_str.len());
            *out_boot_length = boot_str.len() as u32;
        }
        ErrorCode::Ok.raw()
    })) {
        Ok(code) => code,
        Err(_) => ErrorCode::InternalError.raw(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_shutdown(server: *mut ProductControlServer) {
    if server.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let mut server = unsafe { Box::from_raw(server) };
        server.slot.detach();
        if !server.server.shutdown() {
            eprintln!("control IPC: listener panicked; all callback workers joined");
        }
    }));
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProductControlStatusMeta {
    pub profile: ProductBytes,
    pub state: ProductBytes,
    pub generation: u64,
    pub health: ProductBytes,
    pub protection_running: u8,
    pub reserved: [u8; 7],
    pub error_code: ProductBytes,
    pub error_message: ProductBytes,
}

fn parse_control_utf8(bytes: ProductBytes, field: &str) -> Result<String, ipc::ControlError> {
    let slice = unsafe { control_bytes(bytes) }
        .ok_or_else(|| control_argument(format!("invalid {field} bytes")))?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| control_argument(format!("{field} is not UTF-8")))
}

fn parse_control_optional_utf8(
    bytes: ProductBytes,
    field: &str,
) -> Result<Option<String>, ipc::ControlError> {
    let text = parse_control_utf8(bytes, field)?;
    Ok((!text.is_empty()).then_some(text))
}

fn project_android_status(
    profile: &str,
    state: &str,
    generation: u64,
    health: String,
    protection_running: bool,
    error_code: Option<String>,
    error_message: Option<String>,
    core_status: Option<&Status>,
) -> Result<ipc::ControlRuntimeStatus, ipc::ControlError> {
    use ipc::{ControlRuntimeStatus, Platform, RuntimeProfile, RuntimeState};
    let profile = match profile {
        "root" => RuntimeProfile::Root,
        "vpn" => RuntimeProfile::Vpn,
        "linux_host" => RuntimeProfile::LinuxHost,
        other => return Err(control_argument(format!("unknown profile: {other}"))),
    };
    let state = match state {
        "stopped" => RuntimeState::Stopped,
        "starting" => RuntimeState::Starting,
        "running" => RuntimeState::Running,
        "stopping" => RuntimeState::Stopping,
        "error" => RuntimeState::Error,
        other => return Err(control_argument(format!("unknown state: {other}"))),
    };
    let mut target = ControlRuntimeStatus {
        platform: Platform::Android,
        state,
        profile,
        generation,
        protection_running,
        core_ready: false,
        adapter_available: false,
        health,
        error_code,
        error_message,
        policy_active_revision: None,
        policy_effective_rules: None,
        logical_hits: None,
        actual_drops: None,
        ct_fastpath: None,
        forward_protection_enabled: None,
        forward_hook_state: None,
        over_budget_fail_closed: None,
        protection_degraded: None,
        protection_degraded_summary: None,
        queue_overflow_observed: None,
        queue_overflow_count: None,
        ct_fastpath_degraded: None,
        reassembly_fail_closed_drops: None,
    };
    if let Some(live) = core_status {
        product_core::control::update_core_status(&mut target, live);
    }
    Ok(target)
}

fn emit_control_reply(
    encoded: std::thread::Result<Result<Vec<u8>, serde_json::Error>>,
    sink: ControlReplySink,
    sink_context: *mut std::ffi::c_void,
) {
    use ipc::MAX_FRAME_BYTES;
    let reply: &[u8] = match &encoded {
        Ok(Ok(reply)) if reply.len() <= MAX_FRAME_BYTES => reply,
        Ok(Ok(_)) => br#"{"outcome":"error","error":{"code":"frame_too_large","message":"control reply exceeds the frame limit"}}"#,
        _ => br#"{"outcome":"error","error":{"code":"internal_error","message":"Product Core dispatch failed"}}"#,
    };
    unsafe {
        sink(
            sink_context,
            ProductBytes {
                data: reply.as_ptr(),
                length: reply.len() as u32,
            },
        )
    };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sakamoto_product_control_status(
    handle: *mut ProductCoreHandle,
    generation: u64,
    meta: *const ProductControlStatusMeta,
    sink: ControlReplySink,
    sink_context: *mut std::ffi::c_void,
) {
    use ipc::ControlError;
    let encoded = catch_unwind(AssertUnwindSafe(|| {
        let project = || -> Result<ipc::ControlRuntimeStatus, ControlError> {
            if meta.is_null() {
                return Err(control_argument("missing status metadata"));
            }
            let meta = unsafe { &*meta };
            let profile = parse_control_utf8(meta.profile, "profile")?;
            let state = parse_control_utf8(meta.state, "state")?;
            let health = parse_control_utf8(meta.health, "health")?;
            let error_code = parse_control_optional_utf8(meta.error_code, "error_code")?;
            let error_message = parse_control_optional_utf8(meta.error_message, "error_message")?;
            let core_status = if handle.is_null() {
                None
            } else {
                let mut core = match unsafe { (*handle).lock_for_generation(generation) } {
                    Ok(core) => core,
                    Err(ErrorCode::StaleHandle) => {
                        return Err(ControlError::new(
                            "stale_session",
                            "Product Core generation changed",
                        ));
                    }
                    Err(_) => {
                        return Err(ControlError::new(
                            "internal_error",
                            "Product Core session lock poisoned",
                        ));
                    }
                };
                core.query().ok()
            };
            project_android_status(
                &profile,
                &state,
                meta.generation,
                health,
                meta.protection_running != 0,
                error_code,
                error_message,
                core_status.as_ref(),
            )
        };
        match project() {
            Ok(status) => serde_json::to_vec(&ControlReplyRef::Ok { result: &status }),
            Err(error) => serde_json::to_vec(&ControlReplyRef::<()>::Error { error: &error }),
        }
    }));
    emit_control_reply(encoded, sink, sink_context);
}

#[cfg(test)]
mod control_status_tests {
    use super::*;
    use ipc::{ControlResponse, ControlRuntimeStatus, Platform, RuntimeProfile, RuntimeState};

    #[test]
    fn android_status_projection_uses_shared_update_core_status() {
        let mut live = Status::empty(42);
        live.code = ErrorCode::Ok;
        live.core_ready = true;
        live.adapter_available = true;
        live.protection_running = true;
        live.policy_active_revision = 9;
        live.policy_l4_rule_count = 12;
        live.policy_l4_match_records = 345;
        live.policy_drop_records = 67;

        let projected = project_android_status(
            "root",
            "running",
            42,
            "running".into(),
            false,
            None,
            None,
            Some(&live),
        )
        .expect("live android status");
        assert_eq!(projected.platform, Platform::Android);
        assert_eq!(projected.profile, RuntimeProfile::Root);
        assert_eq!(projected.state, RuntimeState::Running);
        assert_eq!(projected.generation, 42);
        assert!(projected.core_ready);
        assert!(projected.adapter_available);
        assert!(projected.protection_running);
        assert_eq!(projected.policy_active_revision, Some(9));
        assert_eq!(projected.policy_effective_rules, Some(12));
        assert_eq!(projected.logical_hits, Some(345));
        assert_eq!(projected.actual_drops, Some(67));

        let offline = project_android_status(
            "vpn",
            "stopped",
            42,
            "paused".into(),
            false,
            Some("runtime_paused".into()),
            Some("paused by user".into()),
            None,
        )
        .expect("offline android status");
        assert_eq!(offline.platform, Platform::Android);
        assert_eq!(offline.profile, RuntimeProfile::Vpn);
        assert_eq!(offline.state, RuntimeState::Stopped);
        assert_eq!(offline.health, "paused");
        assert!(!offline.core_ready);
        assert!(!offline.adapter_available);
        assert!(!offline.protection_running);
        assert_eq!(offline.error_code.as_deref(), Some("runtime_paused"));
        assert_eq!(offline.error_message.as_deref(), Some("paused by user"));
        assert_eq!(offline.policy_active_revision, None);
        assert_eq!(offline.policy_effective_rules, None);
        assert_eq!(offline.logical_hits, None);
        assert_eq!(offline.actual_drops, None);
    }

    #[test]
    fn control_status_ffi_emits_v1_wire_response_for_offline_metadata() {
        unsafe extern "C" fn capture(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let slot = unsafe { &mut *out.cast::<Vec<u8>>() };
            let slice = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
            slot.extend_from_slice(slice);
        }
        let pb = |s: &str| ProductBytes {
            data: s.as_ptr(),
            length: s.len() as u32,
        };
        let meta = ProductControlStatusMeta {
            profile: pb("vpn"),
            state: pb("stopped"),
            generation: 7,
            health: pb("unknown"),
            protection_running: 0,
            reserved: [0; 7],
            error_code: pb(""),
            error_message: pb(""),
        };
        let mut raw = Vec::new();
        unsafe {
            sakamoto_product_control_status(
                std::ptr::null_mut(),
                0,
                &meta,
                capture,
                (&mut raw as *mut Vec<u8>).cast(),
            );
        }
        let response: ControlResponse =
            serde_json::from_slice(&raw).expect("valid v1 ControlResponse JSON");
        let ControlResponse::Ok { result } = response else {
            panic!("expected ok response, got {response:?}");
        };
        let decoded: ControlRuntimeStatus =
            serde_json::from_value(result).expect("v1 ControlRuntimeStatus wire shape");
        assert_eq!(decoded.platform, Platform::Android);
        assert_eq!(decoded.profile, RuntimeProfile::Vpn);
        assert_eq!(decoded.state, RuntimeState::Stopped);
        assert_eq!(decoded.generation, 7);
        assert_eq!(decoded.error_code, None);
        assert_eq!(decoded.error_message, None);
        assert_eq!(decoded.policy_active_revision, None);
    }

    #[test]
    fn active_session_slot_detach_blocks_new_calls_and_drains_in_flight() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;

        struct MockSession {
            generation: u64,
            destroyed: Arc<AtomicBool>,
        }

        let slot = ActiveSessionSlot::<MockSession>::new(PathBuf::from("/tmp/unused.json"));
        let destroyed = Arc::new(AtomicBool::new(false));
        let session = Arc::new(Mutex::new(MockSession {
            generation: 11,
            destroyed: Arc::clone(&destroyed),
        }));
        slot.attach(Arc::clone(&session), 11, None);

        let entered = Arc::new(AtomicBool::new(false));
        let release = Arc::new((Mutex::new(false), Condvar::new()));

        let worker = {
            let slot = Arc::clone(&slot);
            let entered = Arc::clone(&entered);
            let release = Arc::clone(&release);
            std::thread::spawn(move || {
                let lease = slot.acquire();
                assert_eq!(lease.generation(), Some(11));
                let core = lease.core().expect("attached session");
                {
                    let guard = core.lock().unwrap();
                    assert_eq!(guard.generation, 11);
                    assert!(!guard.destroyed.load(Ordering::Acquire));
                }
                entered.store(true, Ordering::Release);
                let (lock, cv) = &*release;
                let mut ready = lock.lock().unwrap();
                while !*ready {
                    ready = cv.wait(ready).unwrap();
                }
                // Still safe to access while holding the lease before drop!
                let guard = core.lock().unwrap();
                assert!(!guard.destroyed.load(Ordering::Acquire));
                guard.generation
            })
        };

        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }

        let detach_done = Arc::new(AtomicBool::new(false));
        let detacher = {
            let slot = Arc::clone(&slot);
            let detach_done = Arc::clone(&detach_done);
            std::thread::spawn(move || {
                slot.detach();
                detach_done.store(true, Ordering::Release);
            })
        };

        // Wait until detach has cleared the active slot so new callers see None.
        let mut saw_detached = false;
        for _ in 0..200 {
            let probe = slot.acquire();
            if probe.core().is_none() {
                saw_detached = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(saw_detached, "detach must atomically clear active session");
        assert!(
            !detach_done.load(Ordering::Acquire),
            "detach must wait for in-flight call to drain"
        );

        {
            let (lock, cv) = &*release;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        assert_eq!(worker.join().unwrap(), 11);
        detacher.join().unwrap();
        assert!(detach_done.load(Ordering::Acquire));
        assert_eq!(
            Arc::strong_count(&session),
            1,
            "every lease Arc clone must be dropped before detach returns"
        );
        destroyed.store(true, Ordering::Release);
        drop(session);
    }

    #[test]
    fn active_session_slot_high_concurrency_attach_detach_reattach_destroy_race() {
        use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

        struct MockSession {
            generation: u64,
            alive: Arc<AtomicBool>,
            calls: u64,
        }

        impl Drop for MockSession {
            fn drop(&mut self) {
                self.alive.store(false, Ordering::Release);
            }
        }

        let slot = ActiveSessionSlot::<MockSession>::new(PathBuf::from("/tmp/obs.json"));
        let stop = Arc::new(AtomicBool::new(false));
        let attached_hits = Arc::new(AtomicUsize::new(0));
        let detached_hits = Arc::new(AtomicUsize::new(0));
        let max_seen_gen = Arc::new(AtomicU64::new(0));

        let mut workers = Vec::new();
        for _ in 0..12 {
            let slot = Arc::clone(&slot);
            let stop = Arc::clone(&stop);
            let attached_hits = Arc::clone(&attached_hits);
            let detached_hits = Arc::clone(&detached_hits);
            let max_seen_gen = Arc::clone(&max_seen_gen);
            workers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let lease = slot.acquire();
                    if let (Some(generation_id), Some(core)) = (lease.generation(), lease.core()) {
                        let mut guard = core.lock().unwrap();
                        // Never see a destroyed session or mismatched generation.
                        assert!(guard.alive.load(Ordering::Acquire));
                        assert_eq!(guard.generation, generation_id);
                        guard.calls += 1;
                        attached_hits.fetch_add(1, Ordering::Relaxed);
                        max_seen_gen.fetch_max(generation_id, Ordering::Relaxed);
                    } else {
                        detached_hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }));
        }

        for generation_id in 1..=200u64 {
            let alive = Arc::new(AtomicBool::new(true));
            let session = Arc::new(Mutex::new(MockSession {
                generation: generation_id,
                alive: Arc::clone(&alive),
                calls: 0,
            }));
            slot.attach(
                Arc::clone(&session),
                generation_id,
                Some(PathBuf::from(format!("/tmp/obs-{generation_id}.json"))),
            );
            std::thread::yield_now();
            if generation_id % 3 == 0 {
                // Also exercise direct reattach draining the prior generation before detach.
                let next_alive = Arc::new(AtomicBool::new(true));
                let next = Arc::new(Mutex::new(MockSession {
                    generation: generation_id + 10_000,
                    alive: Arc::clone(&next_alive),
                    calls: 0,
                }));
                slot.attach(Arc::clone(&next), generation_id + 10_000, None);
                assert_eq!(Arc::strong_count(&session), 1);
                drop(session);
                assert!(!alive.load(Ordering::Acquire));
                slot.detach();
                assert_eq!(Arc::strong_count(&next), 1);
                drop(next);
                assert!(!next_alive.load(Ordering::Acquire));
            } else {
                slot.detach();
                assert_eq!(Arc::strong_count(&session), 1);
                drop(session);
                assert!(!alive.load(Ordering::Acquire));
            }
        }

        stop.store(true, Ordering::Release);
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(attached_hits.load(Ordering::Relaxed) > 0);
        assert!(detached_hits.load(Ordering::Relaxed) > 0);
        assert!(max_seen_gen.load(Ordering::Relaxed) > 0);
    }

    #[test]
    fn android_control_server_dispatches_management_directly_in_rust_when_detached() {
        use ipc::{ActivityPageParams, ControlClient};
        use std::os::unix::fs::PermissionsExt;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!("s374-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("control.sock");
        let store = dir.join("overall.json");
        {
            use product_core::observation::{Attribution, FlowRecord};
            use product_core::observation_store::ObservationStore;
            use std::time::{SystemTime, UNIX_EPOCH};
            let at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_micros() as u64;
            let mut db = ObservationStore::open(&store).expect("open sqlite store");
            db.consume(
                &[FlowRecord {
                    generation: 5,
                    slot: 1,
                    incarnation: 1,
                    sequence: 1,
                    activity_utc_us: at,
                    first_seen: 1,
                    last_seen: 1,
                    packets: [2, 0],
                    bytes: [128, 0],
                    ended: true,
                    attribution: [
                        Attribution {
                            valid: true,
                            segment: 1,
                            activity_utc_us: at,
                            policy_generation: 5,
                            policy_revision: 1,
                            policy_hash: 9,
                            uid: 10123,
                            winner: 65537,
                            name: "s374-offline".into(),
                            declared_action: 1,
                            actual_action: 1,
                            ..Default::default()
                        },
                        Attribution::default(),
                    ],
                    ..Default::default()
                }],
                at,
            )
            .expect("consume flow");
            db.flush().expect("flush sqlite");
        }
        let calls = Box::into_raw(Box::new(AtomicUsize::new(0)));

        unsafe extern "C" fn lifecycle_cb(
            owner: *mut std::ffi::c_void,
            action: u32,
            _profile: u32,
            _request: ProductBytes,
            sink: ControlReplySink,
            sink_ctx: *mut std::ffi::c_void,
        ) {
            let counter = unsafe { &*owner.cast::<AtomicUsize>() };
            counter.fetch_add(1, Ordering::SeqCst);
            let pb = |s: &str| ProductBytes {
                data: s.as_ptr(),
                length: s.len() as u32,
            };
            assert_eq!(
                action, 1,
                "only status/lifecycle should invoke Java callback"
            );
            let meta = ProductControlStatusMeta {
                profile: pb("root"),
                state: pb("stopped"),
                generation: 0,
                health: pb("stopped"),
                protection_running: 0,
                reserved: [0; 7],
                error_code: pb(""),
                error_message: pb(""),
            };
            unsafe {
                sakamoto_product_control_status(std::ptr::null_mut(), 0, &meta, sink, sink_ctx);
            }
        }

        let sock_str = sock.to_str().unwrap();
        let store_str = store.to_str().unwrap();
        let server = unsafe {
            sakamoto_product_control_start(
                ProductBytes {
                    data: sock_str.as_ptr(),
                    length: sock_str.len() as u32,
                },
                ProductBytes {
                    data: store_str.as_ptr(),
                    length: store_str.len() as u32,
                },
                calls.cast(),
                lifecycle_cb,
            )
        };
        assert!(!server.is_null(), "control server should bind");

        let client = ControlClient::new(&sock);
        // 1. health.ping runs in Rust without calling Java callback.
        let ping = client.ping().expect("ping succeeds detached");
        assert_eq!(ping.backend, "android");
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 2. observations.query & observations.activity_page run directly in Rust offline.
        let obs = client
            .observations(0)
            .expect("offline observations succeeds");
        assert_eq!(obs["capture_state"], "stopped");
        assert_eq!(obs["consumer"]["persistent"]["storage"], "sqlite");
        assert_eq!(
            obs["consumer"]["persistent"]["packets"],
            serde_json::json!([2, 0])
        );
        let page = client
            .activity_page(ActivityPageParams::default())
            .expect("offline activity_page succeeds");
        assert!(page.total >= 1);
        assert!(!page.items.is_empty());
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 3. Offline rules.export & rules.import succeed directly in Rust (0 Java calls!)
        // and precompile a bootable .skimg image.
        let exported_raw = client.rules_export().expect("offline rules.export succeeds");
        let exported: ipc::RulesDocumentReply =
            serde_json::from_value(exported_raw).expect("decode rules.export reply");
        match exported {
            ipc::RulesDocumentReply::Vpp(vpp) => {
                assert_eq!(vpp.saved_revision, 1);
                assert_eq!(vpp.active_revision, 0);
                assert_eq!(vpp.result, 0);
            }
            other => panic!("unexpected offline rules.export reply: {other:?}"),
        }
        let mut dir_buf = [0u8; 512];
        let mut boot_buf = [0u8; 256];
        let mut dir_len = 0u32;
        let mut boot_len = 0u32;
        let rc = unsafe {
            sakamoto_product_control_policy_boot_paths(
                server,
                dir_buf.as_mut_ptr(),
                dir_buf.len() as u32,
                &mut dir_len,
                boot_buf.as_mut_ptr(),
                boot_buf.len() as u32,
                &mut boot_len,
            )
        };
        assert_eq!(rc, 0);
        let skimg_dir = std::str::from_utf8(&dir_buf[..dir_len as usize]).unwrap();
        let boot_file = std::str::from_utf8(&boot_buf[..boot_len as usize]).unwrap();
        assert!(Path::new(skimg_dir).join(boot_file).is_file());
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 0);

        // 4. status crosses into the lifecycle callback exactly once.
        let status = client.status().expect("status succeeds");
        assert_eq!(status.platform, Platform::Android);
        assert_eq!(status.state, RuntimeState::Stopped);
        assert_eq!(unsafe { (*calls).load(Ordering::SeqCst) }, 1);

        unsafe {
            sakamoto_product_control_server_detach_session(server);
            sakamoto_product_control_shutdown(server);
            drop(Box::from_raw(calls));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrich_android_status_with_slot_handles_edge_cases_in_place() {
        let base_running = |generation: u64| ControlRuntimeStatus {
            platform: Platform::Android,
            profile: RuntimeProfile::Root,
            state: RuntimeState::Running,
            generation,
            health: "running".into(),
            core_ready: true,
            adapter_available: true,
            protection_running: true,
            policy_active_revision: Some(5),
            policy_effective_rules: Some(8),
            logical_hits: Some(10),
            actual_drops: Some(2),
            ct_fastpath: None,
            forward_protection_enabled: None,
            forward_hook_state: None,
            over_budget_fail_closed: None,
            protection_degraded: None,
            protection_degraded_summary: None,
            queue_overflow_observed: None,
            queue_overflow_count: None,
            ct_fastpath_degraded: None,
            reassembly_fail_closed_drops: None,
            error_code: None,
            error_message: None,
        };

        let slot = ActiveSessionSlot::<ProductCore>::new(PathBuf::from("/tmp/unused.json"));
        let ct_fastpath = Arc::new(Mutex::new(None));

        // 1. Detached slot leaves running status untouched.
        let mut s = base_running(7);
        enrich_android_status_with_slot(&mut s, &slot, &ct_fastpath);
        assert_eq!(s, base_running(7));

        // 2. Non-running state or generation == 0 skips slot lookup.
        let core = Arc::new(Mutex::new(ProductCore::disconnected_for_test(7)));
        slot.attach(Arc::clone(&core), 7, None);

        let mut stopped = base_running(7);
        stopped.state = RuntimeState::Stopped;
        let expected_stopped = stopped.clone();
        enrich_android_status_with_slot(&mut stopped, &slot, &ct_fastpath);
        assert_eq!(stopped, expected_stopped);

        let mut zero_gen = base_running(0);
        let expected_zero = zero_gen.clone();
        enrich_android_status_with_slot(&mut zero_gen, &slot, &ct_fastpath);
        assert_eq!(zero_gen, expected_zero);

        // 3. Cross-generation mismatch leaves status untouched.
        let mut stale = base_running(8);
        enrich_android_status_with_slot(&mut stale, &slot, &ct_fastpath);
        assert_eq!(stale, base_running(8));

        // 4. Matching generation with failing live query clears core fields & sets product_core_query_failed.
        let mut live_err = base_running(7);
        enrich_android_status_with_slot(&mut live_err, &slot, &ct_fastpath);
        assert!(!live_err.core_ready);
        assert!(!live_err.adapter_available);
        assert!(!live_err.protection_running);
        assert_eq!(live_err.policy_active_revision, None);
        assert_eq!(live_err.policy_effective_rules, None);
        assert_eq!(live_err.logical_hits, None);
        assert_eq!(live_err.actual_drops, None);
        assert_eq!(
            live_err.error_code.as_deref(),
            Some("product_core_query_failed")
        );

        // 5. Poisoned session lock clears core fields & sets internal_error.
        let poisoned = Arc::new(Mutex::new(ProductCore::disconnected_for_test(9)));
        let poisoned_clone = Arc::clone(&poisoned);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned_clone.lock().unwrap();
            panic!("poison test mutex");
        })
        .join();
        slot.attach(poisoned, 9, None);

        let mut poisoned_status = base_running(9);
        enrich_android_status_with_slot(&mut poisoned_status, &slot, &ct_fastpath);
        assert!(!poisoned_status.core_ready);
        assert!(!poisoned_status.protection_running);
        assert_eq!(poisoned_status.policy_active_revision, None);
        assert_eq!(
            poisoned_status.error_code.as_deref(),
            Some("internal_error")
        );

        slot.detach();
    }

    #[test]
    fn control_status_ffi_and_foreign_dispatch_preserve_wire_format_and_raw_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        unsafe extern "C" fn capture(out: *mut std::ffi::c_void, bytes: ProductBytes) {
            let slot = unsafe { &mut *out.cast::<Vec<u8>>() };
            let slice = unsafe { std::slice::from_raw_parts(bytes.data, bytes.length as usize) };
            slot.extend_from_slice(slice);
        }

        // 1. Direct error serialization via ControlReplyRef when meta is null.
        let mut raw = Vec::new();
        unsafe {
            sakamoto_product_control_status(
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
                capture,
                (&mut raw as *mut Vec<u8>).cast(),
            );
        }
        let resp: ControlResponse = serde_json::from_slice(&raw).expect("valid error reply");
        assert!(
            matches!(resp, ControlResponse::Error { ref error } if error.code == "invalid_argument")
        );

        // 2. ForeignControl::dispatch handles typed status enrichment AND raw non-status JSON fallback.
        struct MockState {
            calls: AtomicUsize,
            payload: String,
        }

        unsafe extern "C" fn mock_cb(
            owner: *mut std::ffi::c_void,
            _action: u32,
            _profile: u32,
            _request: ProductBytes,
            sink: ControlReplySink,
            sink_ctx: *mut std::ffi::c_void,
        ) {
            let state = unsafe { &*owner.cast::<MockState>() };
            state.calls.fetch_add(1, Ordering::SeqCst);
            let bytes = state.payload.as_bytes();
            unsafe {
                sink(
                    sink_ctx,
                    ProductBytes {
                        data: bytes.as_ptr(),
                        length: bytes.len() as u32,
                    },
                );
            }
        }

        let slot = ActiveSessionSlot::<ProductCore>::new(PathBuf::from("/tmp/unused.json"));
        slot.attach(
            Arc::new(Mutex::new(ProductCore::disconnected_for_test(12))),
            12,
            None,
        );

        // Typed status reply -> enriched in place (live query fails on disconnected core)
        let running_status = ControlRuntimeStatus {
            platform: Platform::Android,
            profile: RuntimeProfile::Root,
            state: RuntimeState::Running,
            generation: 12,
            health: "running".into(),
            core_ready: true,
            adapter_available: true,
            protection_running: true,
            policy_active_revision: Some(3),
            policy_effective_rules: Some(4),
            logical_hits: Some(5),
            actual_drops: Some(1),
            ct_fastpath: None,
            forward_protection_enabled: None,
            forward_hook_state: None,
            over_budget_fail_closed: None,
            protection_degraded: None,
            protection_degraded_summary: None,
            queue_overflow_observed: None,
            queue_overflow_count: None,
            ct_fastpath_degraded: None,
            reassembly_fail_closed_drops: None,
            error_code: None,
            error_message: None,
        };
        let typed_state = Box::new(MockState {
            calls: AtomicUsize::new(0),
            payload: serde_json::to_string(&ControlReplyRef::Ok {
                result: &running_status,
            })
            .unwrap(),
        });
        let policy_root =
            std::env::temp_dir().join(format!("s374-foreign-raw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&policy_root);
        let policy = Arc::new(Mutex::new(
            PolicyAuthority::open(
                policy_root.join("canonical-policy.json"),
                policy_root.join("skimg2"),
            )
            .expect("open test policy authority"),
        ));
        let foreign = ForeignControl {
            owner: (&*typed_state as *const MockState as *mut MockState).cast(),
            call: mock_cb,
            slot: Arc::clone(&slot),
            policy: Arc::clone(&policy),
            ct_fastpath: Arc::new(Mutex::new(None)),
            cached_catalog: Arc::new(Mutex::new(CatalogCache::new())),
            forward_hook_state: Arc::new(Mutex::new("inactive".into())),
            forward_hook_lock: Arc::new(Mutex::new(())),
        };
        let enriched = (&foreign)
            .dispatch(ipc::ControlRequest::Status)
            .expect("status dispatch succeeds");
        assert_eq!(typed_state.calls.load(Ordering::SeqCst), 1);
        assert_eq!(enriched["error_code"], "product_core_query_failed");
        assert_eq!(enriched["core_ready"], false);

        // Non-status raw JSON payload on action=1 falls back to Value cleanly
        let raw_state = Box::new(MockState {
            calls: AtomicUsize::new(0),
            payload: r#"{"outcome":"ok","result":{"custom":"passthrough"}}"#.into(),
        });
        let foreign_raw = ForeignControl {
            owner: (&*raw_state as *const MockState as *mut MockState).cast(),
            call: mock_cb,
            slot: Arc::clone(&slot),
            policy: Arc::clone(&policy),
            ct_fastpath: Arc::new(Mutex::new(None)),
            cached_catalog: Arc::new(Mutex::new(CatalogCache::new())),
            forward_hook_state: Arc::new(Mutex::new("inactive".into())),
            forward_hook_lock: Arc::new(Mutex::new(())),
        };
        let passthrough = (&foreign_raw)
            .dispatch(ipc::ControlRequest::Status)
            .expect("raw fallback succeeds");
        assert_eq!(raw_state.calls.load(Ordering::SeqCst), 1);
        assert_eq!(passthrough, serde_json::json!({"custom": "passthrough"}));

        slot.detach();
        let _ = std::fs::remove_dir_all(&policy_root);
    }

    #[test]
    fn android_forward_protection_toggle_invokes_action_8_after_unlock_and_vpn_is_noop() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct MockFwd {
            calls: AtomicUsize,
            last_enabled: AtomicBool,
            vpn_mode: AtomicBool,
            fail_next: AtomicBool,
            status_payload: Mutex<String>,
        }
        unsafe extern "C" fn mock_cb(
            owner: *mut std::ffi::c_void,
            action: u32,
            arg: u32,
            _payload: ProductBytes,
            reply: ControlReplySink,
            sink_context: *mut std::ffi::c_void,
        ) {
            let st = unsafe { &*(owner as *const MockFwd) };
            let body = if action == 8 {
                st.calls.fetch_add(1, Ordering::SeqCst);
                st.last_enabled.store(arg != 0, Ordering::SeqCst);
                if st.fail_next.load(Ordering::SeqCst) {
                    r#"{"outcome":"error","error":{"code":"forward_hook_update_failed","message":"simulated ip6tables failure"}}"#
                        .to_string()
                } else if st.vpn_mode.load(Ordering::SeqCst) {
                    r#"{"outcome":"ok","result":{"forward_hook_state":"not_applicable_in_vpn_mode"}}"#
                        .to_string()
                } else if arg != 0 {
                    r#"{"outcome":"ok","result":{"forward_hook_state":"active"}}"#.to_string()
                } else {
                    r#"{"outcome":"ok","result":{"forward_hook_state":"disabled"}}"#.to_string()
                }
            } else {
                st.status_payload.lock().unwrap().clone()
            };
            unsafe {
                reply(
                    sink_context,
                    ProductBytes {
                        data: body.as_ptr(),
                        length: body.len() as u32,
                    },
                );
            }
        }

        let root = std::env::temp_dir().join(format!("s378-android-fwd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let policy = Arc::new(Mutex::new(
            PolicyAuthority::open(root.join("canonical-policy.json"), root.join("skimg2"))
                .expect("open policy"),
        ));
        let slot = Arc::new(ActiveSessionSlot::<ProductCore>::new(root.join("obs.json")));
        let root_status = ipc::ControlRuntimeStatus {
            platform: ipc::Platform::Android,
            profile: ipc::RuntimeProfile::Root,
            state: ipc::RuntimeState::Running,
            generation: 9,
            health: "running".into(),
            core_ready: true,
            adapter_available: true,
            protection_running: true,
            policy_active_revision: Some(1),
            policy_effective_rules: Some(0),
            logical_hits: Some(0),
            actual_drops: Some(0),
            ct_fastpath: None,
            forward_protection_enabled: None,
            forward_hook_state: None,
            over_budget_fail_closed: None,
            protection_degraded: None,
            protection_degraded_summary: None,
            queue_overflow_observed: None,
            queue_overflow_count: None,
            ct_fastpath_degraded: None,
            reassembly_fail_closed_drops: None,
            error_code: None,
            error_message: None,
        };
        let state = Box::new(MockFwd {
            calls: AtomicUsize::new(0),
            last_enabled: AtomicBool::new(false),
            vpn_mode: AtomicBool::new(false),
            fail_next: AtomicBool::new(false),
            status_payload: Mutex::new(
                serde_json::to_string(&ControlReplyRef::Ok {
                    result: &root_status,
                })
                .unwrap(),
            ),
        });
        let foreign = ForeignControl {
            owner: (&*state as *const MockFwd as *mut MockFwd).cast(),
            call: mock_cb,
            slot: Arc::clone(&slot),
            policy: Arc::clone(&policy),
            ct_fastpath: Arc::new(Mutex::new(None)),
            cached_catalog: Arc::new(Mutex::new(CatalogCache::new())),
            forward_hook_state: Arc::new(Mutex::new("inactive".into())),
            forward_hook_lock: Arc::new(Mutex::new(())),
        };

        // Default OFF, truthful pre-attach hook state is "inactive".
        let st0 = (&foreign).dispatch(ipc::ControlRequest::Status).unwrap();
        assert_eq!(st0["forward_protection_enabled"], false);
        assert_eq!(st0["forward_hook_state"], "inactive");

        let export0 = (&foreign).dispatch(ipc::ControlRequest::RulesExport).unwrap();
        let rev0 = export0["saved_revision"].as_u64().unwrap();

        // Hook failure on explicit toggle MUST roll back persisted forward_protection_enabled
        // and return an error (no split-brain).
        state.fail_next.store(true, Ordering::SeqCst);
        let err_rep = (&foreign)
            .dispatch(ipc::ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev0,
                enabled: true,
            })
            .expect_err("hook failure must fail explicit toggle");
        assert_eq!(err_rep.code, "forward_hook_update_failed");
        let st_degraded = (&foreign).dispatch(ipc::ControlRequest::Status).unwrap();
        assert_eq!(st_degraded["forward_protection_enabled"], false);
        assert!(
            st_degraded["forward_hook_state"]
                .as_str()
                .unwrap_or("")
                .starts_with("degraded:forward_hook_update_failed"),
            "degraded state must surface: {st_degraded:?}"
        );

        // Retry after recovery succeeds even when target equals rolled-back state or flips to true.
        state.fail_next.store(false, Ordering::SeqCst);
        let rev_after_rb = (&foreign)
            .dispatch(ipc::ControlRequest::RulesExport)
            .unwrap()["saved_revision"]
            .as_u64()
            .unwrap();
        let rep1 = (&foreign)
            .dispatch(ipc::ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev_after_rb,
                enabled: true,
            })
            .unwrap();
        assert_eq!(rep1["result"], 0);
        assert_eq!(state.calls.load(Ordering::SeqCst), 2);
        assert!(state.last_enabled.load(Ordering::SeqCst));
        let st1 = (&foreign).dispatch(ipc::ControlRequest::Status).unwrap();
        assert_eq!(st1["forward_protection_enabled"], true);
        assert_eq!(st1["forward_hook_state"], "active");

        // Disable -> invokes action=8 with arg=0
        let rev1 = rep1["saved_revision"].as_u64().unwrap();
        let rep2 = (&foreign)
            .dispatch(ipc::ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev1,
                enabled: false,
            })
            .unwrap();
        assert_eq!(rep2["result"], 0);
        assert_eq!(state.calls.load(Ordering::SeqCst), 3);
        assert!(!state.last_enabled.load(Ordering::SeqCst));

        // VPN mode status reports not_applicable_in_vpn_mode cleanly
        let mut vpn_status = root_status;
        vpn_status.profile = ipc::RuntimeProfile::Vpn;
        *state.status_payload.lock().unwrap() = serde_json::to_string(&ControlReplyRef::Ok {
            result: &vpn_status,
        })
        .unwrap();
        state.vpn_mode.store(true, Ordering::SeqCst);
        let rev2 = rep2["saved_revision"].as_u64().unwrap();
        let rep3 = (&foreign)
            .dispatch(ipc::ControlRequest::RulesSetForwardProtection {
                expected_saved_revision: rev2,
                enabled: true,
            })
            .unwrap();
        assert_eq!(rep3["result"], 0);
        let st_vpn = (&foreign).dispatch(ipc::ControlRequest::Status).unwrap();
        assert_eq!(st_vpn["forward_protection_enabled"], true);
        assert_eq!(st_vpn["forward_hook_state"], "not_applicable_in_vpn_mode");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn prepare_session_seeds_catalog_and_policy_mutation_reprioritizes_subject_map() {
        // 1. Null handle guard on sakamoto_product_control_server_prepare_session
        let rc = unsafe {
            sakamoto_product_control_server_prepare_session(
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                1,
            )
        };
        assert_eq!(rc, 1);

        // 2. Build an 8-package sharedUserId catalog (exceeds 6-slot per-UID cap)
        let mut catalog = Vec::new();
        for name in [
            "a.pkg", "b.pkg", "c.pkg", "d.pkg", "e.pkg", "f.pkg", "g.pkg", "z.target",
        ] {
            let subject = format!("android.app:{name}");
            catalog.push(ipc::AppCatalogItem {
                uid: 10150,
                subject: subject.clone(),
                subject_id: ipc::subject_id(&subject),
                label: name.into(),
                package: Some(name.into()),
                kind: ipc::AppCatalogKind::App,
                user_id: Some(0),
                profile: None,
                available: true,
            });
        }
        let target_subject = "android.app:z.target".to_string();
        let target_sid = ipc::subject_id(&target_subject);

        // Before any policy references z.target, z.target is truncated outside the 6 slots
        let policy_root = std::env::temp_dir().join(format!(
            "r2-reprioritize-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&policy_root);
        let policy = Arc::new(Mutex::new(
            PolicyAuthority::open(
                policy_root.join("canonical-policy.json"),
                policy_root.join("skimg2"),
            )
            .expect("open policy"),
        ));
        let prio_before: std::collections::HashSet<u64> =
            policy.lock().unwrap().known_subject_map().keys().copied().collect();
        let (entries_before, _, _, digest_before) =
            product_core::vapi::build_subject_map_entries(&catalog, &prio_before);
        assert_eq!(entries_before.len(), 1);
        assert!(!entries_before[0].subject_ids[..entries_before[0].subject_count as usize]
            .contains(&target_sid));

        // After importing a policy referencing android.app:z.target, known_subject_map
        // includes target_sid, shifting build_subject_map_entries digest and promoting z.target into slot 0!
        let mut doc = ipc::rule_model::RuleDocumentV2::empty();
        let mut rule = ipc::rule_model::PolicyRuleV2::new("block-z", "user");
        rule.subject = Some(target_subject.clone());
        rule.action = ipc::rule_model::RuleActionV2::Block;
        doc.rules.push(rule);
        {
            let mut auth = policy.lock().unwrap();
            let rev = auth.saved_revision();
            let _ = auth.import_document(&serde_json::to_string(&doc).unwrap(), rev, None);
        }
        let prio_after: std::collections::HashSet<u64> =
            policy.lock().unwrap().known_subject_map().keys().copied().collect();
        assert!(prio_after.contains(&target_sid));
        let (entries_after, _, _, digest_after) =
            product_core::vapi::build_subject_map_entries(&catalog, &prio_after);
        assert_ne!(
            digest_before, digest_after,
            "policy mutation adding referenced sharedUserId package must change subject_map digest"
        );
        assert_eq!(entries_after[0].subject_ids[0], target_sid);

        let _ = std::fs::remove_dir_all(&policy_root);
    }

    #[test]
    fn android_catalog_timeout_invalidation_and_subject_map_errors_never_swallowed() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct MockCat {
            catalog_calls: AtomicUsize,
            last_refresh: AtomicBool,
            fail_catalog: AtomicBool,
            stale_catalog: AtomicBool,
        }

        unsafe extern "C" fn mock_cat_cb(
            owner: *mut std::ffi::c_void,
            action: u32,
            arg: u32,
            _payload: ProductBytes,
            reply: ControlReplySink,
            sink_context: *mut std::ffi::c_void,
        ) {
            let st = unsafe { &*(owner as *const MockCat) };
            let body = if action == 7 {
                st.catalog_calls.fetch_add(1, Ordering::SeqCst);
                st.last_refresh.store(arg != 0, Ordering::SeqCst);
                if st.fail_catalog.load(Ordering::SeqCst) {
                    r#"{"outcome":"error","error":{"code":"catalog_timeout","message":"PackageManager timed out"}}"#
                        .to_string()
                } else {
                    let reply_obj = ipc::AppsCatalogReply {
                        platform: ipc::Platform::Android,
                        source: ipc::AppCatalogSource::PackageManager,
                        revision: 1,
                        generated_at_us: 1,
                        stale: st.stale_catalog.load(Ordering::SeqCst),
                        truncated: false,
                        total: 1,
                        items: vec![ipc::AppCatalogItem {
                            subject: "android.app:com.example.chat".into(),
                            subject_id: ipc::subject_id("android.app:com.example.chat"),
                            kind: ipc::AppCatalogKind::App,
                            label: "Chat".into(),
                            package: Some("com.example.chat".into()),
                            uid: 10123,
                            user_id: Some(0),
                            profile: None,
                            available: true,
                        }],
                    };
                    serde_json::json!({
                        "outcome": "ok",
                        "result": reply_obj,
                    })
                    .to_string()
                }
            } else {
                r#"{"outcome":"ok","result":{"forward_hook_state":"disabled"}}"#.to_string()
            };
            unsafe {
                reply(
                    sink_context,
                    ProductBytes {
                        data: body.as_ptr(),
                        length: body.len() as u32,
                    },
                );
            }
        }

        // 1. Null-handle guard on invalidate_app_catalog FFI
        let null_rc = unsafe {
            sakamoto_product_control_server_invalidate_app_catalog(std::ptr::null_mut(), 1)
        };
        assert_eq!(null_rc, ErrorCode::InvalidArgument.raw());

        // 2. Real ProductControlServer + disconnected ProductCoreHandle
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("skm35-cat-err-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sock_path = root.join("control.sock");
        let obs_path = root.join("obs.json");

        let mock = Box::new(MockCat {
            catalog_calls: AtomicUsize::new(0),
            last_refresh: AtomicBool::new(false),
            fail_catalog: AtomicBool::new(true),
            stale_catalog: AtomicBool::new(false),
        });
        let sock_str = sock_path.to_string_lossy().into_owned();
        let obs_str = obs_path.to_string_lossy().into_owned();
        let server_ptr = unsafe {
            sakamoto_product_control_start(
                ProductBytes {
                    data: sock_str.as_ptr(),
                    length: sock_str.len() as u32,
                },
                ProductBytes {
                    data: obs_str.as_ptr(),
                    length: obs_str.len() as u32,
                },
                (&*mock as *const MockCat as *mut MockCat).cast(),
                mock_cat_cb,
            )
        };
        assert!(!server_ptr.is_null(), "control server must start");

        let handle = Box::into_raw(Box::new(ProductCoreHandle {
            generation: 5,
            core: Arc::new(Mutex::new(ProductCore::disconnected_for_test(5))),
        }));

        // 2a. prepare_session MUST NOT swallow catalog timeout -> PolicyApplyFailed
        let prep_rc = unsafe {
            sakamoto_product_control_server_prepare_session(server_ptr, handle, 5)
        };
        assert_eq!(prep_rc, ErrorCode::PolicyApplyFailed.raw());
        assert_eq!(mock.catalog_calls.load(Ordering::SeqCst), 1);

        // 2b. attach_session MUST NOT swallow catalog timeout -> PolicyApplyFailed
        let attach_rc = unsafe {
            sakamoto_product_control_server_attach_session(
                server_ptr,
                handle,
                5,
                ProductBytes {
                    data: std::ptr::null(),
                    length: 0,
                },
            )
        };
        assert_eq!(attach_rc, ErrorCode::PolicyApplyFailed.raw());
        assert_eq!(mock.catalog_calls.load(Ordering::SeqCst), 2);
        assert!(
            mock.last_refresh.load(Ordering::SeqCst),
            "retry after failed catalog fetch must pass refresh=true"
        );

        // 2c. invalidate_app_catalog(refresh_now=0) marks dirty & returns Ok
        let inv_rc = unsafe {
            sakamoto_product_control_server_invalidate_app_catalog(server_ptr, 0)
        };
        assert_eq!(inv_rc, ErrorCode::Ok.raw());

        // 2d. Attach disconnected live core into slot and verify:
        //     - invalidate_app_catalog(refresh_now=1) refetches catalog & fails on publish (never swallows!)
        {
            let srv = unsafe { &*server_ptr };
            let h = unsafe { &*handle };
            srv.slot.attach(Arc::clone(&h.core), 5, None);
        }
        mock.fail_catalog.store(false, Ordering::SeqCst);
        let refresh_rc = unsafe {
            sakamoto_product_control_server_invalidate_app_catalog(server_ptr, 1)
        };
        assert_eq!(
            refresh_rc,
            ErrorCode::StaleHandle.raw(),
            "subject_map publish failure on disconnected core MUST propagate"
        );
        assert_eq!(mock.catalog_calls.load(Ordering::SeqCst), 3);

        // 2e. ForeignControl::dispatch(AppsCatalog) propagates subject_map_publish_failed
        //     and leaves cache dirty so subsequent calls retry.
        {
            let srv = unsafe { &*server_ptr };
            let foreign = ForeignControl {
                owner: srv.owner,
                call: srv.call,
                slot: Arc::clone(&srv.slot),
                policy: Arc::clone(&srv.policy),
                ct_fastpath: Arc::clone(&srv.ct_fastpath),
                cached_catalog: Arc::clone(&srv.cached_catalog),
                forward_hook_state: Arc::clone(&srv.forward_hook_state),
                forward_hook_lock: Arc::clone(&srv.forward_hook_lock),
            };
            let err = (&foreign)
                .dispatch(ipc::ControlRequest::AppsCatalog(
                    ipc::AppsCatalogParams::default(),
                ))
                .expect_err("AppsCatalog must propagate subject_map_publish_failed");
            assert_eq!(err.code, "subject_map_publish_failed");
            assert!(
                srv.cached_catalog.lock().unwrap().needs_refetch(),
                "failed subject_map publish must keep catalog cache dirty for self-healing retry"
            );

            // 2f. Policy mutation needing subject_map (RulesClear) with failing catalog
            //     refetch MUST reject BEFORE committing policy to disk (no split state!).
            mock.fail_catalog.store(true, Ordering::SeqCst);
            let rev_before = srv.policy.lock().unwrap().saved_revision();
            let calls_before = mock.catalog_calls.load(Ordering::SeqCst);
            let err_sync = (&foreign)
                .dispatch(ipc::ControlRequest::RulesClear {
                    expected_saved_revision: rev_before,
                })
                .expect_err("RulesClear must fail before commit when catalog refetch fails");
            assert_eq!(err_sync.code, "catalog_sync_failed");
            assert_eq!(mock.catalog_calls.load(Ordering::SeqCst), calls_before + 1);
            assert_eq!(
                srv.policy.lock().unwrap().saved_revision(),
                rev_before,
                "failed pre-commit catalog refetch MUST NOT advance saved_revision on disk"
            );

            // 2g. Pure switch toggle (RulesSetOverBudgetFailClosed) MUST NOT trigger
            //     an unnecessary Android catalog refetch even while catalog is dirty.
            let calls_before_toggle = mock.catalog_calls.load(Ordering::SeqCst);
            let _ = (&foreign).dispatch(ipc::ControlRequest::RulesSetOverBudgetFailClosed {
                expected_saved_revision: rev_before,
                enabled: false,
            });
            assert_eq!(
                mock.catalog_calls.load(Ordering::SeqCst),
                calls_before_toggle,
                "pure switch toggle must not require Android catalog refetch"
            );

            // 2g-bis. Detached -> attached TOCTOU race guard: when initial pre-lock probe
            //         observed detached (`cached_items == None`) and a live session attached
            //         before `self.slot.acquire()`:
            //         (a) if catalog is dirty and refetch fails, reject with catalog_sync_failed
            //             (never returning Some(vec![]) to overwrite live VPP subject_map);
            //         (b) if refetch succeeds, return the live fetched catalog items;
            //         (c) if cache is already fresh, reuse cached items without extra Java IPC.
            mock.fail_catalog.store(true, Ordering::SeqCst);
            let race_calls_before = mock.catalog_calls.load(Ordering::SeqCst);
            let race_err = foreign
                .acquire_slot_with_catalog_sync(None, true)
                .err()
                .expect("detached->attached race with failing catalog must return catalog_sync_failed");
            assert_eq!(race_err.code, "catalog_sync_failed");
            assert_eq!(mock.catalog_calls.load(Ordering::SeqCst), race_calls_before + 1);

            mock.fail_catalog.store(false, Ordering::SeqCst);
            let (race_lease, race_items) = foreign
                .acquire_slot_with_catalog_sync(None, true)
                .expect("detached->attached race must refetch live catalog before commit");
            assert!(race_lease.core().is_some());
            let items = race_items.expect("synced catalog must be Some");
            assert_eq!(items.len(), 1, "must carry real fetched Android app, never empty Vec");
            assert_eq!(items[0].subject, "android.app:com.example.chat");
            drop(race_lease);

            let calls_after_sync = mock.catalog_calls.load(Ordering::SeqCst);
            let (fresh_lease, fresh_items) = foreign
                .acquire_slot_with_catalog_sync(None, true)
                .expect("fresh catalog cache should be reused across attach race");
            assert!(fresh_lease.core().is_some());
            assert_eq!(fresh_items.unwrap().len(), 1);
            assert_eq!(
                mock.catalog_calls.load(Ordering::SeqCst),
                calls_after_sync,
                "fresh cache reuse must avoid redundant Java catalog call"
            );
            drop(fresh_lease);

            // 2g-ter. Force-refresh returning stale:true MUST fail with catalog_stale
            //         and MUST NOT clear cached_catalog.dirty (Spec P1-5).
            let _ = unsafe {
                sakamoto_product_control_server_invalidate_app_catalog(server_ptr, 0)
            };
            assert!(srv.cached_catalog.lock().unwrap().needs_refetch());
            mock.fail_catalog.store(false, Ordering::SeqCst);
            mock.stale_catalog.store(true, Ordering::SeqCst);
            let stale_err = (&foreign)
                .dispatch(ipc::ControlRequest::AppsCatalog(ipc::AppsCatalogParams {
                    refresh: true,
                    ..Default::default()
                }))
                .expect_err("force refresh with stale:true MUST NOT succeed silently");
            assert_eq!(stale_err.code, "catalog_stale");
            assert!(
                srv.cached_catalog.lock().unwrap().needs_refetch(),
                "stale force-refresh MUST keep cached_catalog dirty for retry"
            );

            // 2g-quater. Even when cached_catalog is already clean & non-empty
            //            (needs_refetch() == false), Java returning stale:true MUST NOT
            //            be swallowed by prepare_session, attach_session, or AppsCatalog:
            //            - prepare_session -> PolicyApplyFailed + needs_refetch() == true
            //            - attach_session  -> PolicyApplyFailed + needs_refetch() == true
            //            - AppsCatalog { refresh: false } -> passes stale response to caller,
            //              marks cached_catalog dirty (needs_refetch() == true), and SKIPS
            //              publishing stale entries into live VPP subject_map.
            let seed_item = ipc::AppCatalogItem {
                subject: "android.app:com.example.chat".into(),
                subject_id: ipc::subject::subject_id("android.app:com.example.chat"),
                uid: 10150,
                package: Some("com.example.chat".into()),
                label: "Chat".into(),
                kind: ipc::AppCatalogKind::App,
                user_id: Some(0),
                profile: None,
                available: true,
            };
            srv.cached_catalog
                .lock()
                .unwrap()
                .mark_loaded(vec![seed_item.clone()]);
            assert!(
                !srv.cached_catalog.lock().unwrap().needs_refetch(),
                "seed cache must be clean & non-empty"
            );
            let stale_prep_rc = unsafe {
                sakamoto_product_control_server_prepare_session(server_ptr, handle, 5)
            };
            assert_eq!(
                stale_prep_rc,
                ErrorCode::PolicyApplyFailed.raw(),
                "prepare_session MUST reject stale:true even when cache was clean"
            );
            assert!(
                srv.cached_catalog.lock().unwrap().needs_refetch(),
                "stale prepare_session MUST leave cached_catalog dirty"
            );

            srv.cached_catalog
                .lock()
                .unwrap()
                .mark_loaded(vec![seed_item.clone()]);
            assert!(!srv.cached_catalog.lock().unwrap().needs_refetch());
            let stale_attach_rc = unsafe {
                sakamoto_product_control_server_attach_session(
                    server_ptr,
                    handle,
                    5,
                    ProductBytes {
                        data: std::ptr::null(),
                        length: 0,
                    },
                )
            };
            assert_eq!(
                stale_attach_rc,
                ErrorCode::PolicyApplyFailed.raw(),
                "attach_session MUST reject stale:true even when cache was clean"
            );
            assert!(
                srv.cached_catalog.lock().unwrap().needs_refetch(),
                "stale attach_session MUST leave cached_catalog dirty"
            );

            // AppsCatalog { refresh: false } with clean cache + disconnected live core:
            // if it attempted to publish stale entries to live VPP, it would fail with
            // subject_map_publish_failed; succeeding with stale=true AND dirtying cache
            // proves both skip-publish and invalidate().
            srv.cached_catalog
                .lock()
                .unwrap()
                .mark_loaded(vec![seed_item]);
            assert!(!srv.cached_catalog.lock().unwrap().needs_refetch());
            let stale_ro = (&foreign)
                .dispatch(ipc::ControlRequest::AppsCatalog(ipc::AppsCatalogParams {
                    refresh: false,
                    ..Default::default()
                }))
                .expect("read-only AppsCatalog(refresh=false) may return stale response without overwriting VPP subject_map");
            assert_eq!(
                stale_ro.get("stale").and_then(|v| v.as_bool()),
                Some(true),
                "stale AppsCatalog response must preserve stale=true for caller"
            );
            assert!(
                srv.cached_catalog.lock().unwrap().needs_refetch(),
                "AppsCatalog(refresh=false) receiving stale:true MUST invalidate cached_catalog"
            );
            mock.stale_catalog.store(false, Ordering::SeqCst);

            // 2h. overlay_policy_runtime_fields preserves datapath_degraded and folds in
            //     host ct_fastpath.degraded_reason alongside forward_hook_state="degraded:..."
            *srv.forward_hook_state.lock().unwrap() = "degraded:rc_1".into();
            let mut st = ipc::ControlRuntimeStatus::stopped(
                ipc::Platform::Android,
                ipc::RuntimeProfile::Root,
                5,
            );
            st.state = ipc::RuntimeState::Running;
            st.protection_degraded = Some(true);
            st.protection_degraded_summary = Some("datapath_degraded".into());
            st.ct_fastpath = Some(ipc::CtFastpathStatus {
                enabled: false,
                slot_mask: 0,
                epoch: 0,
                max_epoch: 0,
                degraded_reason: Some("slot_exhausted".into()),
            });
            enrich_android_status_forward(&mut st, &srv.policy, &srv.forward_hook_state);
            assert_eq!(st.protection_degraded, Some(true));
            assert_eq!(st.ct_fastpath_degraded, Some(true));
            let sum = st.protection_degraded_summary.as_deref().unwrap_or("");
            assert!(sum.contains("datapath_degraded"), "must preserve datapath_degraded: {sum}");
            assert!(sum.contains("forward_hook_degraded"), "must report forward_hook_degraded: {sum}");
            assert!(sum.contains("ct_fastpath_degraded"), "must fold host ct_fastpath_degraded: {sum}");
        }

        unsafe {
            sakamoto_product_control_server_detach_session(server_ptr);
            sakamoto_product_control_shutdown(server_ptr);
            drop(Box::from_raw(handle));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
