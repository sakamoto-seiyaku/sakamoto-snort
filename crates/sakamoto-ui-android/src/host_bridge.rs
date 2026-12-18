use std::sync::{Arc, RwLock};

#[cfg(target_os = "android")]
pub(crate) use android::{AndroidHost, clear, install};

struct ActiveHostBridge<T> {
    token: u64,
    state: Arc<T>,
}

struct HostBridge<T>(RwLock<Option<ActiveHostBridge<T>>>);

impl<T> HostBridge<T> {
    const fn new() -> Self {
        Self(RwLock::new(None))
    }

    fn install(&self, token: u64, state: T) {
        let active = ActiveHostBridge {
            token,
            state: Arc::new(state),
        };
        let previous = self
            .0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .replace(active);
        // Dropping the last GlobalRef can itself enter the VM.
        drop(previous);
    }

    fn clear(&self, token: u64) {
        let removed = {
            let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
            guard.take_if(|active| active.token == token)
        };
        drop(removed);
    }

    fn dispatch(
        &self,
        token: u64,
        invoke: impl FnOnce(&T) -> Result<(), String>,
    ) -> Result<(), String> {
        let state = {
            let guard = self.0.read().unwrap_or_else(|e| e.into_inner());
            let Some(active) = guard.as_ref() else {
                return Ok(());
            };
            // Zero is unbound. A stale Activity must not drive its replacement.
            if token != 0 && active.token != token {
                return Ok(());
            }
            Arc::clone(&active.state)
        };
        // onDestroy may clear the slot during JNI without changing this result.
        invoke(&state)
    }
}

#[cfg(target_os = "android")]
mod android {
    use super::HostBridge;
    use nsh::jni::{
        JavaVM,
        objects::{GlobalRef, JObject, JString, JValue},
    };
    use sakamoto_ui::{HostAction, HostActionError, HostActionResult, HostActions};
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(crate) struct AndroidHost(pub(crate) u64);

    impl HostActions for AndroidHost {
        fn execute(&self, action: HostAction) -> Result<HostActionResult, HostActionError> {
            HOST_BRIDGE
                .dispatch(self.0, |state| invoke(state, action.0))
                .map(|()| HostActionResult::Completed)
                .map_err(HostActionError)
        }
    }

    struct HostBridgeState {
        vm: JavaVM,
        callback: GlobalRef,
    }

    static HOST_BRIDGE: HostBridge<HostBridgeState> = HostBridge::new();
    static NEXT_BRIDGE_TOKEN: AtomicU64 = AtomicU64::new(1);

    pub(crate) fn install(vm: JavaVM, callback: GlobalRef) -> u64 {
        let token = NEXT_BRIDGE_TOKEN.fetch_add(1, Ordering::Relaxed);
        HOST_BRIDGE.install(token, HostBridgeState { vm, callback });
        token
    }

    pub(crate) fn clear(token: u64) {
        HOST_BRIDGE.clear(token);
    }

    fn invoke(state: &HostBridgeState, action: &str) -> Result<(), String> {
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
                Ok(())
            }
            Err(err) => {
                let _ = env.exception_clear();
                Err(format!("Android host action failed: {err}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HostBridge;

    #[test]
    fn current_instance_receives_actions_and_reports_real_errors() {
        let bridge = HostBridge::new();
        bridge.install(1, "first");
        bridge.install(2, "second");
        bridge.clear(1);
        let mut calls = Vec::new();
        bridge
            .dispatch(2, |host| {
                calls.push(*host);
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, ["second"]);
        assert_eq!(
            bridge.dispatch(2, |_| Err("denied".into())).unwrap_err(),
            "denied"
        );
    }

    #[test]
    fn absent_and_cleared_bridges_are_no_ops() {
        let bridge = HostBridge::new();
        for token in [0, 1] {
            bridge.dispatch(token, |_| panic!("no host")).unwrap();
        }
        bridge.install(1, ());
        bridge.clear(1);
        for token in [0, 1] {
            bridge.dispatch(token, |_| panic!("cleared host")).unwrap();
        }
    }

    #[test]
    fn replacement_ignores_stale_tokens_but_accepts_unbound_actions() {
        let bridge = HostBridge::new();
        bridge.install(1, "first");
        bridge.install(2, "second");
        bridge.dispatch(1, |_| panic!("stale activity")).unwrap();
        assert_eq!(
            bridge.dispatch(0, |host| Err(host.to_string())),
            Err("second".into())
        );
    }

    #[test]
    fn clearing_during_dispatch_preserves_the_callback_result() {
        let bridge = HostBridge::new();
        for expected in [Ok(()), Err("denied".into())] {
            bridge.install(1, ());
            let result = bridge.dispatch(1, |_| {
                bridge.clear(1);
                expected.clone()
            });
            assert_eq!(result, expected);
            bridge.dispatch(1, |_| panic!("still installed")).unwrap();
        }
    }
}
