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

pub struct ProductControlServer {
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    server: ipc::transport::unix::ControlServer,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
    policy: Arc<Mutex<PolicyAuthority>>,
    ct_fastpath: Arc<Mutex<Option<CtFastpathCoordinator>>>,
    cached_catalog: Arc<Mutex<Vec<ipc::AppCatalogItem>>>,
}

struct ForeignControl {
    owner: *mut std::ffi::c_void,
    call: ControlCall,
    slot: Arc<ActiveSessionSlot<ProductCore>>,
    policy: Arc<Mutex<PolicyAuthority>>,
    ct_fastpath: Arc<Mutex<Option<CtFastpathCoordinator>>>,
    cached_catalog: Arc<Mutex<Vec<ipc::AppCatalogItem>>>,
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
            Ok(snapshot)
        }
        Some(ControlResponse::Error { error }) => Err(error),
        None => Err(ControlError::new(
            "catalog_unavailable",
            "Android application catalog callback returned no response",
        )),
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
                let snapshot = fetch_android_catalog(self.owner, self.call, params.refresh)?;
                if let Ok(mut cached) = self.cached_catalog.lock() {
                    *cached = snapshot.items.clone();
                }
                let lease = self.slot.acquire();
                if let Some(core) = lease.core() {
                    // Canonical lock order: policy -> ct_fastpath -> core.
                    // Hold `policy` lock across `publish_subject_map_entries` so concurrent
                    // policy mutations cannot reorder priority sets (no TOCTOU overwrite).
                    let policy_guard = self.policy.lock().ok();
                    let policy_subjects: std::collections::HashSet<u64> = policy_guard
                        .as_ref()
                        .map(|p| p.known_subject_map().into_keys().collect())
                        .unwrap_or_default();
                    let (entries, subjects, uid_subjects, digest) =
                        product_core::vapi::build_subject_map_entries(
                            &snapshot.items,
                            &policy_subjects,
                        );
                    let mut ct_guard = self.ct_fastpath.lock().ok();
                    if let Ok(mut guard) = core.lock() {
                        guard.register_observation_subjects(subjects, uid_subjects);
                        if guard.subject_map_digest_changed(digest) {
                            let res = if let Some(coord) =
                                ct_guard.as_mut().and_then(|g| g.as_mut())
                            {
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
                            if let Err(err) = res {
                                eprintln!(
                                    "control IPC: AppsCatalog subject_map publish failed: {err:?}"
                                );
                            }
                        }
                    }
                    drop(ct_guard);
                    drop(policy_guard);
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
                    ControlRequest::RulesImport { .. } | ControlRequest::RulesSetNetworkGate { .. }
                );
                let cached_items = if policy_mutating {
                    self.cached_catalog
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let lease = self.slot.acquire();
                let store = lease.observation_store().to_path_buf();
                let mut policy = self.policy.lock().map_err(|_| {
                    ControlError::new("internal_error", "Policy authority lock poisoned")
                })?;
                let mut ct_guard = self.ct_fastpath.lock().map_err(|_| {
                    ControlError::new("internal_error", "CT fastpath coordinator lock poisoned")
                })?;
                return match lease.core() {
                    Some(core) => {
                        let mut guard = core.lock().map_err(|_| {
                            ControlError::new(
                                "internal_error",
                                "Product Core session lock poisoned",
                            )
                        })?;
                        let mut apply_android_epoch = android_epoch_callback(self.owner, self.call);
                        let res = {
                            let apply_android_epoch_dyn: &mut dyn FnMut(u32) -> Result<(), String> =
                                &mut apply_android_epoch;
                            dispatch_management_with_ct_fastpath(
                                request,
                                Some(&mut guard),
                                &mut policy,
                                &store,
                                ct_guard.as_mut().map(|coord| (coord, apply_android_epoch_dyn)),
                            )
                        };
                        if policy_mutating && res.is_ok() {
                            let policy_known = policy.known_subject_map();
                            let prioritized: std::collections::HashSet<u64> =
                                policy_known.keys().copied().collect();
                            let (entries, mut subjects, uid_subjects, digest) =
                                product_core::vapi::build_subject_map_entries(
                                    &cached_items,
                                    &prioritized,
                                );
                            subjects.extend(policy_known);
                            guard.register_observation_subjects(subjects, uid_subjects);
                            if !cached_items.is_empty() && guard.subject_map_digest_changed(digest) {
                                let pub_res = if let Some(coord) = ct_guard.as_mut() {
                                    coord.with_policy_swap(
                                        &mut *guard,
                                        &mut apply_android_epoch,
                                        |vpp| vpp.publish_subject_map_entries(&entries, digest),
                                    )
                                } else {
                                    guard.publish_subject_map_entries(&entries, digest)
                                };
                                if let Err(err) = pub_res {
                                    eprintln!(
                                        "control IPC: policy-mutation subject_map republish failed: {err:?}"
                                    );
                                }
                            }
                        }
                        res
                    }
                    None => dispatch_management(request, None, &mut policy, &store),
                };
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
        let cached_catalog = Arc::new(Mutex::new(Vec::new()));
        let foreign = ForeignControl {
            owner,
            call,
            slot: Arc::clone(&slot),
            policy: Arc::clone(&policy),
            ct_fastpath: Arc::clone(&ct_fastpath),
            cached_catalog: Arc::clone(&cached_catalog),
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
        // resolution in both VPP and ObservationStore.
        let initial_catalog = match fetch_android_catalog(server.owner, server.call, false) {
            Ok(snapshot) => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    *cached = snapshot.items.clone();
                }
                Some(snapshot)
            }
            Err(err) => {
                eprintln!(
                    "control IPC: pre-capture Android catalog fetch failed ({}): {}",
                    err.code, err.message
                );
                None
            }
        };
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
        if let Some(snapshot) = initial_catalog.as_ref() {
            if let Err(err) = core.publish_subject_map_from_catalog_with_priority(
                &snapshot.items,
                &prioritized,
            ) {
                eprintln!(
                    "control IPC: pre-capture subject_map publish failed: {err:?}"
                );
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
        let initial_catalog = match fetch_android_catalog(server.owner, server.call, false) {
            Ok(snapshot) => {
                if let Ok(mut cached) = server.cached_catalog.lock() {
                    *cached = snapshot.items.clone();
                }
                Some(snapshot)
            }
            Err(err) => {
                eprintln!(
                    "control IPC: initial Android catalog fetch on attach failed ({}): {}",
                    err.code, err.message
                );
                None
            }
        };
        // Synchronize canonical SKIMG002, subject_map, and DNS route config to
        // the live VPP generation before exposing the session to UDS callers.
        {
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
            if let Some(snapshot) = initial_catalog.as_ref() {
                let (entries, subjects, uid_subjects, digest) =
                    product_core::vapi::build_subject_map_entries(&snapshot.items, &prioritized);
                core.register_observation_subjects(subjects, uid_subjects);
                if core.subject_map_digest_changed(digest) {
                    if let Err(err) = core.publish_subject_map_entries(&entries, digest) {
                        eprintln!(
                            "control IPC: initial subject_map publish on attach failed: {err:?}"
                        );
                    }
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
        }
        server
            .slot
            .attach(Arc::clone(&handle.core), generation, store);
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
    }));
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
            cached_catalog: Arc::new(Mutex::new(Vec::new())),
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
            cached_catalog: Arc::new(Mutex::new(Vec::new())),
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
}
