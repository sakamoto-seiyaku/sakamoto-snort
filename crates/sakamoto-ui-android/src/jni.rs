use crate::host_bridge;
use nsh::jni::{
    JNIEnv,
    objects::{JClass, JObject, JString},
    sys::jlong,
};
use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};

// MainActivity.onCreate calls nativeConfigure and Native.runRust synchronously
// on the same thread. Move the inputs into that root exactly once.
thread_local! {
    static PENDING: Cell<Option<(String,u64)>> = const { Cell::new(None) };
}

pub(crate) fn take_launch() -> Option<(String, u64)> {
    PENDING.with(Cell::take)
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
        PENDING.with(|slot| slot.set(None));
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
                token = host_bridge::install(vm, global);
            } else {
                let _ = env.exception_clear();
            }
        }

        PENDING.with(|slot| slot.set(Some((path_str, token))));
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
        host_bridge::clear(token as u64);
    }));
}
