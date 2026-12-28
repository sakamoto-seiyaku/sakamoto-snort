//! NSH desktop shell wrapper and non-blocking Session D-Bus
//! `StatusNotifierWatcher` probe for the Linux GTK4 host (ADR-0002).

use crate::tray_policy::{
    LinuxTrayStateMachine, WindowAction, STATUS_NOTIFIER_WATCHER_BUS_NAME,
};
use gio::prelude::*;
use nsh_core::desktop::{TrayTitleRun, WindowAttributes};
use nsh_core::element::desktop::{main_window, quit, set_tray, tray, MenuItem};
use nsh_core::element::Root;
use nsh_core::prelude::spawn;
use sakamoto_ui::{app_root_with_setup, UiContext};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

/// Hard upper bound for any Session D-Bus watcher probe so an unresponsive
/// session bus or StatusNotifier host can never hang the desktop UI.
pub const DEFAULT_DBUS_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// Embedded pre-rasterized 32×32 RGBA PNG shield icon for the Linux
/// StatusNotifierItem system tray. `nsh-platform-linux` decodes this PNG
/// `data:` URI natively via `gdk::Texture::from_bytes` without requiring the
/// optional `resvg`/`svg` feature.
pub const SAKAMOTO_TRAY_ICON_DATA_URI: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAlUlEQVR42u2XywnAIBAFrcIO0kSasZ60l4aS0x4iIft7u0HYB15EnVHBT2sVQ/o+rrfyCzRcRguGiFBnVFQyaLhaghpux/kolLle2s4kIIVKZEqgBEpgTQEaxCPgOog8qzD3M90HKAH1zYjYBvPsEdvgWn6vBARulYDCtRIhcKlEKJyTSIFzz7UUOCeRAv/6L9R/cdnc5nk34IivALoAAAAASUVORK5CYII=";

const WATCHER_BIT_SUBSCRIBED: u8 = 1 << 0;
const WATCHER_BIT_INITIAL_DONE: u8 = 1 << 1;
const WATCHER_BIT_SIGNAL_SEEN: u8 = 1 << 2;
const WATCHER_BIT_AVAILABLE: u8 = 1 << 3;

/// Single-atomic lock-free cache of `org.kde.StatusNotifierWatcher` availability
/// on the Session D-Bus, exclusively owned/written by the GTK main-context async
/// watcher subscription (`start_async_watcher_monitor`).
///
/// Packing all four flags into one `AtomicU8` updated via CAS (`fetch_update`)
/// eliminates multi-atomic TOCTOU races between initial `NameHasOwner` replies
/// and live `NameOwnerChanged` signals.
#[derive(Debug, Default)]
struct WatcherProbeCache {
    state: AtomicU8,
}

impl WatcherProbeCache {
    fn new() -> Self {
        Self::default()
    }

    fn mark_initial_probe_done(&self, available: bool) {
        // Atomically set INITIAL_DONE and, only if no live NameOwnerChanged
        // signal has arrived yet, update AVAILABLE.
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let mut next = cur | WATCHER_BIT_INITIAL_DONE;
                if (cur & WATCHER_BIT_SIGNAL_SEEN) == 0 {
                    if available {
                        next |= WATCHER_BIT_AVAILABLE;
                    } else {
                        next &= !WATCHER_BIT_AVAILABLE;
                    }
                }
                Some(next)
            });
    }

    fn mark_subscribed(&self, subscribed: bool) {
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = if subscribed {
                    cur | WATCHER_BIT_SUBSCRIBED
                } else {
                    cur & !WATCHER_BIT_SUBSCRIBED
                };
                Some(next)
            });
    }

    /// Returns `Some(available)` when a live `NameOwnerChanged` subscription has
    /// completed its initial query, allowing the window close handler to decide
    /// with a single `Acquire` load and zero blocking on the GTK main thread.
    fn live_cached_availability(&self) -> Option<bool> {
        let snapshot = self.state.load(Ordering::Acquire);
        let ready = WATCHER_BIT_SUBSCRIBED | WATCHER_BIT_INITIAL_DONE;
        if (snapshot & ready) == ready {
            Some((snapshot & WATCHER_BIT_AVAILABLE) != 0)
        } else {
            None
        }
    }

    fn apply_name_owner_changed(&self, new_owner: &str) {
        let has_owner = !new_owner.trim().is_empty();
        let _ = self
            .state
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let mut next = cur | WATCHER_BIT_SIGNAL_SEEN | WATCHER_BIT_INITIAL_DONE;
                if has_owner {
                    next |= WATCHER_BIT_AVAILABLE;
                } else {
                    next &= !WATCHER_BIT_AVAILABLE;
                }
                Some(next)
            });
    }
}

/// Run an asynchronous GLib/GIO probe inside an isolated thread-private
/// `MainContext` + `MainLoop` on a dedicated `"sakamoto-close-probe"` worker
/// thread, bounded by a strict wall-clock `timeout`.
///
/// Completely decoupled from `MainContext::default()` and never invokes any
/// synchronous D-Bus APIs (`bus_get_sync` / `call_sync`): even if the default
/// GTK loop is not pumping or the session bus stalls, `timeout` cancels the
/// `gio::Cancellable`, a hard backstop timer quits the private `MainLoop`, and
/// the returned `OneshotBoolFuture` resolves conservatively to `false`.
fn spawn_private_context_async_probe<F>(timeout: Duration, start_probe: F) -> OneshotBoolFuture
where
    F: FnOnce(gio::Cancellable, Arc<dyn Fn(bool) + Send + Sync>) + Send + 'static,
{
    let state: Arc<Mutex<(Option<bool>, Option<Waker>)>> = Arc::new(Mutex::new((None, None)));
    let state_bg = state.clone();
    let spawn_res = std::thread::Builder::new()
        .name("sakamoto-close-probe".into())
        .spawn(move || {
            let ctx = gio::glib::MainContext::new();
            let main_loop = gio::glib::MainLoop::new(Some(&ctx), false);
            let completed = Arc::new(AtomicBool::new(false));
            let cancellable = gio::Cancellable::new();

            let complete_state = state_bg.clone();
            let complete_loop = main_loop.clone();
            let complete_ctx = ctx.clone();
            let complete_flag = completed.clone();
            let finish: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |val: bool| {
                if complete_flag.swap(true, Ordering::AcqRel) {
                    return;
                }
                let waker = {
                    let mut guard = complete_state.lock().unwrap_or_else(|e| e.into_inner());
                    guard.0 = Some(val);
                    guard.1.take()
                };
                if let Some(w) = waker {
                    w.wake();
                }
                let loop_to_quit = complete_loop.clone();
                complete_ctx.invoke(move || {
                    loop_to_quit.quit();
                });
            });

            let run_res = ctx.with_thread_default(|| {
                let cancel_source = schedule_cancellable_timeout(timeout, cancellable.clone());
                // Hard backstop slightly after `timeout` guarantees `main_loop.run()`
                // exits cleanly even if an underlying GIO operation ignores cancellation.
                let finish_on_backstop = finish.clone();
                let backstop_delay = timeout.saturating_add(Duration::from_millis(50));
                let backstop_source = gio::glib::timeout_source_new(
                    backstop_delay,
                    None,
                    gio::glib::Priority::DEFAULT,
                    move || {
                        finish_on_backstop(false);
                        gio::glib::ControlFlow::Break
                    },
                );
                backstop_source.attach(Some(&ctx));

                let cancel_for_finish = cancel_source.clone();
                let backstop_for_finish = backstop_source.clone();
                let ctx_for_finish = ctx.clone();
                let finish_inner = finish.clone();
                let wrapped_finish: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |val: bool| {
                    let c_src = cancel_for_finish.clone();
                    let b_src = backstop_for_finish.clone();
                    ctx_for_finish.invoke(move || {
                        disarm_timeout_source(&c_src);
                        disarm_timeout_source(&b_src);
                    });
                    finish_inner(val);
                });

                // Schedule `start_probe` onto the private MainContext before entering
                // `main_loop.run()` so even an immediate or cross-thread `finish(...)`
                // cannot race ahead of loop entry and leave `main_loop.run()` stranded.
                let probe_cancel = cancellable.clone();
                ctx.invoke_local(move || {
                    start_probe(probe_cancel, wrapped_finish);
                });
                main_loop.run();
                disarm_timeout_source(&cancel_source);
                disarm_timeout_source(&backstop_source);
            });

            if run_res.is_err() || !completed.load(Ordering::Acquire) {
                finish(false);
            }
        });
    if spawn_res.is_err() {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.0 = Some(false);
    }
    OneshotBoolFuture { state }
}

/// Start a pure-async Session D-Bus `NameHasOwner` probe on the caller's
/// thread-default `MainContext`, resolving through `finish` (and never mutating
/// `WatcherProbeCache`).
fn start_async_session_watcher_query(
    timeout: Duration,
    cancellable: gio::Cancellable,
    finish: Arc<dyn Fn(bool) + Send + Sync>,
) {
    let timeout_ms = i32::try_from(timeout.as_millis().clamp(1, i32::MAX as u128)).unwrap_or(500);
    let cancel_for_call = cancellable.clone();
    let finish_on_connect = finish.clone();
    gio::bus_get(
        gio::BusType::Session,
        Some(&cancellable),
        move |bus_result| {
            let Ok(bus) = bus_result else {
                finish_on_connect(false);
                return;
            };
            let finish_on_reply = finish_on_connect.clone();
            bus.call(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                Some(&(STATUS_NOTIFIER_WATCHER_BUS_NAME,).to_variant()),
                Some(gio::glib::VariantTy::new("(b)").expect("valid dbus signature")),
                gio::DBusCallFlags::NONE,
                timeout_ms,
                Some(&cancel_for_call),
                move |reply| {
                    let has_owner = match reply {
                        Ok(variant) => variant
                            .get::<(bool,)>()
                            .map(|(has_owner,)| has_owner)
                            .unwrap_or(false),
                        Err(_) => false,
                    };
                    finish_on_reply(has_owner);
                },
            );
        },
    );
}

/// Probe whether an active `org.kde.StatusNotifierWatcher` tray host owns its
/// well-known name on the current session D-Bus within a bounded wall-clock
/// `timeout`.
///
/// Uses pure async GIO D-Bus calls inside an isolated worker `MainContext`
/// (zero `bus_get_sync` / `call_sync`, zero dependency on `MainContext::default()`).
/// Any D-Bus connection, timeout, or reply decoding failure conservatively
/// returns `false` so clicking the window close button never strands the user
/// with an unreachable hidden window.
pub fn probe_status_notifier_watcher_with_timeout(timeout: Duration) -> bool {
    let (tx, rx) = mpsc::sync_channel::<bool>(1);
    let _fut = spawn_private_context_async_probe(timeout, move |cancellable, finish| {
        let tx_finish: Arc<dyn Fn(bool) + Send + Sync> = Arc::new(move |val: bool| {
            let _ = tx.send(val);
            finish(val);
        });
        start_async_session_watcher_query(timeout, cancellable, tx_finish);
    });
    rx.recv_timeout(timeout.saturating_add(Duration::from_millis(150)))
        .unwrap_or(false)
}

/// Probe `org.kde.StatusNotifierWatcher` availability with the default 500 ms
/// hard timeout.
pub fn probe_status_notifier_watcher() -> bool {
    probe_status_notifier_watcher_with_timeout(DEFAULT_DBUS_PROBE_TIMEOUT)
}

/// Schedule a one-shot GLib timeout attached to the current thread-default
/// `MainContext` that cancels `cancel` after `timeout`, returning the owned
/// `gio::glib::Source` handle.
///
/// Returning `glib::Source` and disarming via `source.destroy()` (`g_source_destroy`)
/// is strictly safer than `SourceId::remove()` (`g_source_remove`) in `glib 0.22`:
/// `source.destroy()` is idempotent after the one-shot source has already fired,
/// works on any `MainContext` (not only the global default), never panics, and
/// can never accidentally remove an unrelated source that reused a numeric ID.
fn schedule_cancellable_timeout(
    timeout: Duration,
    cancel: gio::Cancellable,
) -> gio::glib::Source {
    let source = gio::glib::timeout_source_new(timeout, None, gio::glib::Priority::DEFAULT, move || {
        cancel.cancel();
        gio::glib::ControlFlow::Break
    });
    let ctx = gio::glib::MainContext::ref_thread_default();
    source.attach(Some(&ctx));
    source
}

/// Safely and idempotently disarm a `schedule_cancellable_timeout` source
/// whether or not it has already fired.
fn disarm_timeout_source(source: &gio::glib::Source) {
    source.destroy();
}

thread_local! {
    /// Holds the active Session D-Bus connection and `NameOwnerChanged`
    /// subscription on the GTK default `MainContext` thread so the live
    /// watcher subscription stays registered for the process lifetime.
    static WATCHER_BUS_GUARD: RefCell<Option<(gio::DBusConnection, gio::SignalSubscription)>> =
        const { RefCell::new(None) };
}

/// Start a fully non-blocking GLib/GIO Session D-Bus probe and
/// `NameOwnerChanged` subscription on the GTK default `MainContext` thread.
///
/// Safe to call from any thread (including NSH's `nsh-engine` thread while GTK
/// owns the default `MainContext`): dispatches via
/// `MainContext::default().invoke(...)` so `schedule_cancellable_timeout` and
/// `gio::bus_get` always execute on the main context owner thread without ever
/// acquiring it from a foreign thread or blocking either thread.
fn start_async_watcher_monitor(cache: Arc<WatcherProbeCache>) {
    gio::glib::MainContext::default().invoke(move || {
        let connect_cancel = gio::Cancellable::new();
        let timeout_slot =
            schedule_cancellable_timeout(DEFAULT_DBUS_PROBE_TIMEOUT, connect_cancel.clone());

        gio::bus_get(
            gio::BusType::Session,
            Some(&connect_cancel),
            move |bus_result| {
                disarm_timeout_source(&timeout_slot);
                let Ok(bus) = bus_result else {
                    cache.mark_subscribed(false);
                    cache.mark_initial_probe_done(false);
                    return;
                };

                let signal_cache = cache.clone();
                let sub = bus.subscribe_to_signal(
                    Some("org.freedesktop.DBus"),
                    Some("org.freedesktop.DBus"),
                    Some("NameOwnerChanged"),
                    Some("/org/freedesktop/DBus"),
                    Some(STATUS_NOTIFIER_WATCHER_BUS_NAME),
                    gio::DBusSignalFlags::NONE,
                    move |signal| {
                        let Some((_name, _old_owner, new_owner)) =
                            signal.parameters.get::<(String, String, String)>()
                        else {
                            return;
                        };
                        signal_cache.apply_name_owner_changed(&new_owner);
                    },
                );
                cache.mark_subscribed(true);
                WATCHER_BUS_GUARD.with(|slot| {
                    *slot.borrow_mut() = Some((bus.clone(), sub));
                });

                let call_cancel = gio::Cancellable::new();
                let call_timeout_slot =
                    schedule_cancellable_timeout(DEFAULT_DBUS_PROBE_TIMEOUT, call_cancel.clone());
                let call_cache = cache.clone();
                let timeout_ms =
                    i32::try_from(DEFAULT_DBUS_PROBE_TIMEOUT.as_millis()).unwrap_or(500);

                bus.call(
                    Some("org.freedesktop.DBus"),
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    Some(&(STATUS_NOTIFIER_WATCHER_BUS_NAME,).to_variant()),
                    Some(gio::glib::VariantTy::new("(b)").expect("valid dbus signature")),
                    gio::DBusCallFlags::NONE,
                    timeout_ms,
                    Some(&call_cancel),
                    move |reply| {
                        disarm_timeout_source(&call_timeout_slot);
                        let has_owner = match reply {
                            Ok(variant) => variant
                                .get::<(bool,)>()
                                .map(|(has_owner,)| has_owner)
                                .unwrap_or(false),
                            Err(_) => false,
                        };
                        call_cache.mark_initial_probe_done(has_owner);
                    },
                );
            },
        );
    });
}

/// One-shot future awakened directly by a background probe thread so NSH's
/// `nsh-engine` thread can await a bounded D-Bus probe without ever touching
/// GLib's default `MainContext` from a non-main thread.
struct OneshotBoolFuture {
    state: Arc<Mutex<(Option<bool>, Option<Waker>)>>,
}

impl Future for OneshotBoolFuture {
    type Output = bool;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(val) = guard.0.take() {
            Poll::Ready(val)
        } else {
            guard.1 = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

fn spawn_bounded_watcher_probe(timeout: Duration) -> OneshotBoolFuture {
    // Fallback probe NEVER mutates `WatcherProbeCache` (which is exclusively owned
    // by the GTK main-context async watcher monitor), preventing stale/timed-out
    // close probes from clobbering live `NameOwnerChanged` state.
    spawn_private_context_async_probe(timeout, move |cancellable, finish| {
        start_async_session_watcher_query(timeout, cancellable, finish);
    })
}

fn apply_window_action(action: WindowAction) {
    let win = main_window();
    match action {
        WindowAction::HideToTray => {
            win.hide();
        }
        WindowAction::ShowAndFocus => {
            win.show();
            win.focus();
        }
        WindowAction::QuitProcess => {
            set_tray(None);
            quit();
        }
    }
}

fn install_linux_tray_and_close_handler() {
    let tray_sm = Rc::new(RefCell::new(LinuxTrayStateMachine::new()));
    let watcher_cache = Arc::new(WatcherProbeCache::new());

    // Kick off non-blocking Session D-Bus probe & live NameOwnerChanged monitor
    // on the GTK default MainContext so neither GTK nor nsh-engine stalls.
    start_async_watcher_monitor(watcher_cache.clone());

    let open_sm = tray_sm.clone();
    let click_sm = tray_sm.clone();
    let quit_sm = tray_sm.clone();
    set_tray(
        tray()
            .icon(SAKAMOTO_TRAY_ICON_DATA_URI)
            .title([TrayTitleRun::new("Sakamoto")])
            .tooltip("Sakamoto 防火墙（后台防护运行中）")
            .menu([
                MenuItem::new("打开主界面").on_select(move || {
                    let action = open_sm.borrow_mut().on_tray_open_main();
                    apply_window_action(action);
                }),
                MenuItem::separator(),
                MenuItem::new("退出界面（后台防护继续运行）").on_select(move || {
                    let action = quit_sm.borrow_mut().on_tray_quit();
                    apply_window_action(action);
                }),
            ])
            .on_click(move |_| {
                let action = click_sm.borrow_mut().on_tray_open_main();
                apply_window_action(action);
            }),
    );
    tray_sm.borrow_mut().mark_tray_registered(true);

    let win = main_window();
    let mut attrs = WindowAttributes::default();
    attrs.close_on_press = Some(false);
    win.set(attrs);

    let close_sm = tray_sm.clone();
    let close_cache = watcher_cache.clone();
    let close_probe_in_flight = Rc::new(Cell::new(false));
    win.on_close_press(move |_reason| {
        // Fast path: live NameOwnerChanged subscription is active -> O(1) zero-block decision.
        if let Some(has_watcher) = close_cache.live_cached_availability() {
            let action = close_sm.borrow_mut().on_close_requested(has_watcher);
            apply_window_action(action);
            return;
        }

        // Fallback path (startup race or session D-Bus previously unreachable):
        // run the bounded D-Bus probe on a background worker thread and resume
        // on the NSH engine task executor so neither GTK nor nsh-engine blocks.
        if close_probe_in_flight.replace(true) {
            return;
        }
        let sm_for_engine = close_sm.clone();
        let in_flight_for_engine = close_probe_in_flight.clone();
        let probe_fut = spawn_bounded_watcher_probe(DEFAULT_DBUS_PROBE_TIMEOUT);
        spawn(async move {
            let has_watcher = probe_fut.await;
            in_flight_for_engine.set(false);
            let action = sm_for_engine.borrow_mut().on_close_requested(has_watcher);
            apply_window_action(action);
        });
    });

    // Keep state machine synchronized when D-Bus single-instance re-activation
    // surfaces a previously hidden window directly through GTK.
    let focus_sm = tray_sm.clone();
    win.on_focus_change(move |focused| {
        if focused {
            let mut sm = focus_sm.borrow_mut();
            if !sm.is_window_visible() {
                let _ = sm.on_single_instance_activate();
            }
        }
    });
}

/// Build the NSH `Root` for Linux desktop with system-tray registration and
/// smart close-to-tray interception installed on the NSH engine thread.
pub fn linux_desktop_shell(context: UiContext) -> Root {
    app_root_with_setup(context, Arc::new(install_linux_tray_and_close_handler))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn probe_without_session_bus_does_not_panic_and_is_bounded() {
        let start = Instant::now();
        // In headless CI / sandbox without a tray watcher, probing must never
        // panic and must complete within a bounded timeout.
        let _ = probe_status_notifier_watcher_with_timeout(Duration::from_millis(200));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "bounded D-Bus probe must never hang indefinitely"
        );
    }

    /// Minimal synchronous poll helper for testing `OneshotBoolFuture` without
    /// pulling in an async runtime or pumping `MainContext::default()`.
    fn block_on_oneshot(mut fut: OneshotBoolFuture, max_wait: Duration) -> bool {
        use std::task::Wake;
        struct ThreadUnparker(std::thread::Thread);
        impl Wake for ThreadUnparker {
            fn wake(self: Arc<Self>) {
                self.0.unpark();
            }
        }
        let waker = Waker::from(Arc::new(ThreadUnparker(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        let deadline = Instant::now() + max_wait;
        loop {
            match Pin::new(&mut fut).poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => {
                    let now = Instant::now();
                    assert!(
                        now < deadline,
                        "OneshotBoolFuture did not resolve within {max_wait:?}"
                    );
                    std::thread::park_timeout(deadline - now);
                }
            }
        }
    }

    #[test]
    fn bounded_async_probe_returns_result_without_default_main_context() {
        // Verify both `true` and `false` async completions resolve cleanly on the
        // worker's private MainContext without pumping `MainContext::default()`.
        for expected in [true, false] {
            let fut = spawn_private_context_async_probe(
                Duration::from_millis(200),
                move |_cancel, finish| {
                    let ctx = gio::glib::MainContext::ref_thread_default();
                    let src = gio::glib::timeout_source_new(
                        Duration::from_millis(10),
                        None,
                        gio::glib::Priority::DEFAULT,
                        move || {
                            finish(expected);
                            gio::glib::ControlFlow::Break
                        },
                    );
                    src.attach(Some(&ctx));
                },
            );
            let actual = block_on_oneshot(fut, Duration::from_secs(1));
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn hung_probe_is_cancelled_at_timeout_and_returns_false() {
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_cb = cancelled.clone();
        let start = Instant::now();
        let fut = spawn_private_context_async_probe(
            Duration::from_millis(80),
            move |cancel, finish| {
                // Simulate a hung async D-Bus operation that only resolves when
                // its Cancellable fires (never relies on `MainContext::default()`).
                let finish_on_cancel = finish.clone();
                cancel.connect_cancelled(move |_| {
                    cancelled_cb.store(true, Ordering::Release);
                    finish_on_cancel(false);
                });
            },
        );
        let result = block_on_oneshot(fut, Duration::from_secs(1));
        let elapsed = start.elapsed();
        assert!(!result, "timed-out probe must conservatively return false");
        assert!(
            elapsed < Duration::from_millis(500),
            "timed-out probe took too long: {elapsed:?}"
        );
        assert!(
            cancelled.load(Ordering::Acquire),
            "timeout must cancel the gio::Cancellable passed to the async probe"
        );
    }

    #[test]
    fn fallback_probe_never_mutates_watcher_probe_cache() {
        let cache = WatcherProbeCache::new();
        cache.mark_subscribed(true);
        cache.apply_name_owner_changed(":1.77");
        assert_eq!(cache.live_cached_availability(), Some(true));

        // Even when a bounded fallback close probe runs and times out (returning false),
        // it cannot touch or clobber the main-context-owned WatcherProbeCache.
        let fut = spawn_private_context_async_probe(
            Duration::from_millis(50),
            move |_cancel, _finish| {
                // Intentionally never resolves so backstop forces false.
            },
        );
        assert!(!block_on_oneshot(fut, Duration::from_secs(1)));
        assert_eq!(
            cache.live_cached_availability(),
            Some(true),
            "fallback probe timeout must never overwrite live WatcherProbeCache state"
        );
    }

    #[test]
    fn watcher_cache_tracks_subscription_and_name_owner_changed() {
        let cache = WatcherProbeCache::new();
        assert_eq!(cache.live_cached_availability(), None);

        // Before initial probe completes, even subscribed cache returns None.
        cache.mark_subscribed(true);
        assert_eq!(cache.live_cached_availability(), None);

        // Initial probe completes with watcher present.
        cache.mark_initial_probe_done(true);
        assert_eq!(cache.live_cached_availability(), Some(true));

        // Tray host exits (empty new_owner) -> cache updates to false.
        cache.apply_name_owner_changed("");
        assert_eq!(cache.live_cached_availability(), Some(false));

        // Tray host restarts (non-empty new_owner) -> cache updates to true.
        cache.apply_name_owner_changed(":1.42");
        assert_eq!(cache.live_cached_availability(), Some(true));
    }

    fn crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            }
        }
        !crc
    }

    #[test]
    fn embedded_tray_icon_decodes_as_valid_32x32_rgba_png() {
        let (mime, bytes) = nsh_core::image::decode_data_uri(SAKAMOTO_TRAY_ICON_DATA_URI)
            .expect("tray icon data URI must decode cleanly");
        assert_eq!(mime, "image/png");
        assert!(bytes.len() > 33, "PNG payload too short");
        assert_eq!(
            &bytes[..8],
            b"\x89PNG\r\n\x1a\n",
            "PNG magic signature must match"
        );

        let mut pos = 8usize;
        let mut saw_ihdr = false;
        let mut saw_iend = false;
        let mut idat = Vec::new();
        while pos < bytes.len() {
            assert!(pos + 12 <= bytes.len(), "truncated PNG chunk header");
            let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            let tag = &bytes[pos + 4..pos + 8];
            let data_start = pos + 8;
            let data_end = data_start + len;
            assert!(data_end + 4 <= bytes.len(), "truncated PNG chunk data");
            let expected_crc =
                u32::from_be_bytes(bytes[data_end..data_end + 4].try_into().unwrap());
            let actual_crc = crc32_ieee(&bytes[pos + 4..data_end]);
            assert_eq!(
                actual_crc,
                expected_crc,
                "invalid CRC32 in PNG chunk {:?}",
                std::str::from_utf8(tag)
            );
            let data = &bytes[data_start..data_end];
            match tag {
                b"IHDR" => {
                    assert_eq!(data.len(), 13);
                    let width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                    let height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                    let bit_depth = data[8];
                    let color_type = data[9];
                    assert_eq!((width, height), (32, 32));
                    assert_eq!(bit_depth, 8);
                    assert_eq!(color_type, 6, "color_type must be 6 (RGBA)");
                    saw_ihdr = true;
                }
                b"IDAT" => idat.extend_from_slice(data),
                b"IEND" => {
                    assert!(data.is_empty());
                    saw_iend = true;
                }
                _ => {}
            }
            pos = data_end + 4;
        }
        assert!(saw_ihdr && saw_iend && !idat.is_empty());

        // Decompress IDAT zlib stream using gio::ZlibDecompressor and verify
        // exact 32x32 RGBA scanlines with both opaque foreground and transparent background.
        let decompressor = gio::ZlibDecompressor::new(gio::ZlibCompressorFormat::Zlib);
        let mem = gio::MemoryInputStream::from_bytes(&gio::glib::Bytes::from(&idat));
        let stream = gio::ConverterInputStream::new(&mem, &decompressor);
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream
                .read(&mut buf, gio::Cancellable::NONE)
                .expect("zlib decompress IDAT");
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
        }
        assert_eq!(raw.len(), 32 * (1 + 32 * 4));

        let mut opaque_pixels = 0usize;
        let mut transparent_pixels = 0usize;
        for row in 0..32 {
            let row_start = row * (1 + 32 * 4);
            assert_eq!(raw[row_start], 0, "expected PNG filter type 0");
            for col in 0..32 {
                let alpha = raw[row_start + 1 + col * 4 + 3];
                if alpha == 255 {
                    opaque_pixels += 1;
                } else if alpha == 0 {
                    transparent_pixels += 1;
                }
            }
        }
        assert!(
            opaque_pixels >= 200,
            "shield icon must contain visible opaque foreground (got {opaque_pixels})"
        );
        assert!(
            transparent_pixels >= 200,
            "shield icon must preserve transparent background (got {transparent_pixels})"
        );
    }

    #[test]
    fn start_async_watcher_monitor_from_non_main_thread_never_panics_when_default_context_is_acquired(
    ) {
        // Simulate GTK owning glib::MainContext::default() on the main thread while
        // NSH's `nsh-engine` background thread calls start_async_watcher_monitor().
        let main_ctx = gio::glib::MainContext::default();
        let _guard = main_ctx.acquire().expect("acquire default main context");
        let cache = Arc::new(WatcherProbeCache::new());
        let cache_bg = cache.clone();
        let handle = std::thread::spawn(move || {
            start_async_watcher_monitor(cache_bg);
        });
        handle
            .join()
            .expect("calling start_async_watcher_monitor from nsh-engine must not panic");
    }

    #[test]
    fn cancellable_timeout_fired_before_completion_disarm_does_not_panic() {
        // Regression test for Standards P1-1:
        // When the timeout GSource fires first and cancels the D-Bus operation,
        // the subsequent async completion callback calling `disarm_timeout_source`
        // must be idempotent and NEVER panic (and never risk removing a reused ID).
        let ctx = gio::glib::MainContext::new();
        ctx.with_thread_default(|| {
            let cancel = gio::Cancellable::new();
            let source = schedule_cancellable_timeout(Duration::from_millis(10), cancel.clone());

            // Drive the isolated MainContext using non-blocking iterations with a
            // short bounded sleep so the test can never deadlock.
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            while !cancel.is_cancelled() && std::time::Instant::now() < deadline {
                while ctx.iteration(false) {}
                if !cancel.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            assert!(
                cancel.is_cancelled(),
                "timeout callback must fire and cancel the operation"
            );
            assert!(
                source.is_destroyed(),
                "one-shot timeout source must be destroyed after firing"
            );
            // Simulate late async completion callback disarming the already-fired source: zero panic.
            disarm_timeout_source(&source);
            assert!(source.is_destroyed());

            // Also verify the normal path where completion wins before timeout fires.
            let cancel_fast = gio::Cancellable::new();
            let source_fast =
                schedule_cancellable_timeout(Duration::from_secs(60), cancel_fast.clone());
            assert!(!source_fast.is_destroyed());
            disarm_timeout_source(&source_fast);
            assert!(source_fast.is_destroyed());
            assert!(!cancel_fast.is_cancelled());
        })
        .expect("run inside thread-default MainContext");
    }

    #[test]
    fn late_initial_probe_reply_does_not_overwrite_live_name_owner_signal() {
        let cache = WatcherProbeCache::new();
        cache.mark_subscribed(true);
        // Live NameOwnerChanged signal arrives before initial NameHasOwner reply.
        cache.apply_name_owner_changed(":1.99");
        assert_eq!(cache.live_cached_availability(), Some(true));

        // Stale initial NameHasOwner(false) reply arrives late: must NOT clobber live state.
        cache.mark_initial_probe_done(false);
        assert_eq!(cache.live_cached_availability(), Some(true));

        // Subsequent live owner loss still takes effect immediately.
        cache.apply_name_owner_changed("");
        assert_eq!(cache.live_cached_availability(), Some(false));
    }
}
