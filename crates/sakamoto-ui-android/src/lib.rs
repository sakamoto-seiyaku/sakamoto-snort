//! Sakamoto Android NSH native UI library (`libnsh.so`).
//!
//! Pure Rust mode (`default-features = false`): links zero QuickJS/WebView
//! runtime and exposes the NSH `Native.runRust` entrypoint plus a minimal
//! configuration bridge for `MainActivity` to hand over the Unix Domain Socket
//! path and Android Activity-only OS permission callbacks.

#![cfg(target_os = "android")]

use nsh::jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::jlong,
};
use sakamoto_ui::{App, PlatformMode, UiConfig, configure};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

nsh::ui_sets!(vec![nsh_base::registry(), sakamoto_ui::registry()]);
nsh::main!(nsh::Root::of::<App>());

struct HostBridgeState {
    vm: JavaVM,
    callback: GlobalRef,
}

struct ActiveHostBridge {
    token: u64,
    state: Arc<HostBridgeState>,
}

static HOST_BRIDGE: OnceLock<RwLock<Option<ActiveHostBridge>>> = OnceLock::new();
static NEXT_BRIDGE_TOKEN: AtomicU64 = AtomicU64::new(1);

fn host_bridge_slot() -> &'static RwLock<Option<ActiveHostBridge>> {
    HOST_BRIDGE.get_or_init(|| RwLock::new(None))
}

fn dispatch_android_host_action(action: &str) -> Result<String, String> {
    // Clone Arc and release the RwLock BEFORE invoking JNI so UI-thread
    // onDestroy -> nativeClearHostBridge can never deadlock on the write lock.
    let state = {
        let guard = host_bridge_slot()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        guard.as_ref().map(|active| Arc::clone(&active.state))
    };
    let Some(state) = state else {
        return Ok(String::new());
    };
    let mut env = state
        .vm
        .attach_current_thread()
        .map_err(|e| format!("JNI attach failed: {e}"))?;
    let jaction = env
        .new_string(action)
        .map_err(|e| format!("JNI string allocation failed: {e}"))?;
    let call_res = env.call_method(
        state.callback.as_obj(),
        "onHostAction",
        "(Ljava/lang/String;)Ljava/lang/String;",
        &[JValue::Object(&JObject::from(jaction))],
    );
    match call_res {
        Ok(val) => {
            if let Ok(obj) = val.l() {
                if !obj.is_null() {
                    let jstr = JString::from(obj);
                    if let Ok(err_msg) = env.get_string(&jstr) {
                        let msg: String = err_msg.into();
                        if !msg.is_empty() {
                            return Err(msg);
                        }
                    }
                }
            }
            Ok(String::new())
        }
        Err(err) => {
            let _ = env.exception_clear();
            Err(format!("Android host action failed: {err}"))
        }
    }
}

/// Called by `MainActivity` before `NshView.runRustApp("nsh")` to supply the
/// canonical Unix Domain Socket path and a thin Activity permission bridge.
/// Returns an instance token to pass back to `nativeClearHostBridge`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_sakamoto_snort_androidruntime_MainActivity_nativeConfigure(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    socket_path: JString<'_>,
    host_bridge: JObject<'_>,
) -> jlong {
    let result = catch_unwind(AssertUnwindSafe(move || {
        let path_str: String = match env.get_string(&socket_path) {
            Ok(s) => s.into(),
            Err(_) => {
                let _ = env.exception_clear();
                return 0_i64;
            }
        };

        let mut token = 0_u64;
        if !host_bridge.is_null() {
            if let (Ok(vm), Ok(global)) = (env.get_java_vm(), env.new_global_ref(host_bridge)) {
                token = NEXT_BRIDGE_TOKEN.fetch_add(1, Ordering::Relaxed);
                let active = ActiveHostBridge {
                    token,
                    state: Arc::new(HostBridgeState {
                        vm,
                        callback: global,
                    }),
                };
                *host_bridge_slot()
                    .write()
                    .unwrap_or_else(|e| e.into_inner()) = Some(active);
            } else {
                let _ = env.exception_clear();
            }
        }

        configure(UiConfig {
            socket_path: PathBuf::from(path_str),
            platform: PlatformMode::Android,
            refresh_interval_ms: Some(4_000),
            ipc_timeout_ms: 8_000,
            host_action: Some(Arc::new(dispatch_android_host_action)),
        });
        token as jlong
    }));
    result.unwrap_or(0)
}

/// Clears the `MainActivity` GlobalRef when the matching Activity instance is destroyed.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_sakamoto_snort_androidruntime_MainActivity_nativeClearHostBridge(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
    token: jlong,
) {
    let _ = catch_unwind(AssertUnwindSafe(move || {
        if token <= 0 {
            return;
        }
        let target = token as u64;
        let mut guard = host_bridge_slot()
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if guard.as_ref().is_some_and(|active| active.token == target) {
            *guard = None;
        }
    }));
}
