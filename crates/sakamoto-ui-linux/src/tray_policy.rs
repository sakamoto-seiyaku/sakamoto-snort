//! Linux desktop system-tray presence and window-close decision policy (ADR-0002).
//!
//! Pure state machine kept free of GTK dependencies so it is unit-tested in the
//! default offline workspace test suite and shared by the GTK4 desktop binary.

/// Well-known Session D-Bus service name for the StatusNotifierItem tray host
/// (KDE Plasma, Waybar, Quickshell, GNOME AppIndicator extension, etc.).
pub const STATUS_NOTIFIER_WATCHER_BUS_NAME: &str = "org.kde.StatusNotifierWatcher";

/// Action taken by the Linux desktop shell in response to window/tray events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowAction {
    /// Hide the main window to the system tray without terminating the UI process.
    HideToTray,
    /// Show and focus the main window (e.g., tray click, tray menu, single-instance re-launch).
    ShowAndFocus,
    /// Terminate the UI process cleanly (leaving `sakamoto-control.service` running).
    QuitProcess,
}

/// Lifecycle state machine coordinating system-tray availability, window
/// visibility, close-button interception, and single-instance re-activation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LinuxTrayStateMachine {
    window_visible: bool,
    tray_registered: bool,
    explicit_quit_requested: bool,
}

impl Default for LinuxTrayStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxTrayStateMachine {
    pub const fn new() -> Self {
        Self {
            window_visible: true,
            tray_registered: false,
            explicit_quit_requested: false,
        }
    }

    pub fn mark_tray_registered(&mut self, registered: bool) {
        self.tray_registered = registered;
    }

    pub const fn is_window_visible(&self) -> bool {
        self.window_visible
    }

    pub const fn is_tray_registered(&self) -> bool {
        self.tray_registered
    }

    pub const fn is_explicit_quit_requested(&self) -> bool {
        self.explicit_quit_requested
    }

    /// Decide what to do when the user clicks the window close (`X`) button.
    ///
    /// - If an explicit quit was already triggered (e.g. from the tray menu),
    ///   always allow the process to quit.
    /// - If the tray icon is registered AND a live `org.kde.StatusNotifierWatcher`
    ///   host is currently present on the session D-Bus, hide the window to the
    ///   tray so the UI remains quickly reachable.
    /// - Otherwise (no tray host on vanilla GNOME, headless CI/test session, or
    ///   missing session bus), quit the UI process cleanly so the user is never
    ///   stranded with an unreachable hidden window.
    pub fn on_close_requested(&mut self, watcher_available: bool) -> WindowAction {
        if self.explicit_quit_requested {
            return WindowAction::QuitProcess;
        }
        if self.tray_registered && watcher_available {
            self.window_visible = false;
            WindowAction::HideToTray
        } else {
            self.explicit_quit_requested = true;
            WindowAction::QuitProcess
        }
    }

    /// User clicked the tray icon or chose "打开主界面" from the tray menu.
    pub fn on_tray_open_main(&mut self) -> WindowAction {
        self.window_visible = true;
        WindowAction::ShowAndFocus
    }

    /// Secondary launch arrived via `io.sakamoto.firewall` D-Bus single-instance
    /// activation while the main window may be hidden in the tray.
    pub fn on_single_instance_activate(&mut self) -> WindowAction {
        self.window_visible = true;
        WindowAction::ShowAndFocus
    }

    /// User chose "退出界面（后台防护继续运行）" from the tray menu.
    pub fn on_tray_quit(&mut self) -> WindowAction {
        self.explicit_quit_requested = true;
        WindowAction::QuitProcess
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_with_active_tray_host_hides_to_tray() {
        let mut sm = LinuxTrayStateMachine::new();
        sm.mark_tray_registered(true);
        assert!(sm.is_window_visible());

        assert_eq!(sm.on_close_requested(true), WindowAction::HideToTray);
        assert!(!sm.is_window_visible());
        assert!(!sm.is_explicit_quit_requested());
    }

    #[test]
    fn close_without_tray_host_quits_safely_preventing_ghost_process() {
        let mut sm = LinuxTrayStateMachine::new();
        sm.mark_tray_registered(true);

        // No StatusNotifierWatcher on vanilla GNOME or headless session -> quit.
        assert_eq!(sm.on_close_requested(false), WindowAction::QuitProcess);
        assert!(sm.is_explicit_quit_requested());
    }

    #[test]
    fn close_when_tray_not_registered_quits_safely() {
        let mut sm = LinuxTrayStateMachine::new();
        assert!(!sm.is_tray_registered());
        assert_eq!(sm.on_close_requested(true), WindowAction::QuitProcess);
    }

    #[test]
    fn tray_menu_quit_always_quits_even_with_active_tray_host() {
        let mut sm = LinuxTrayStateMachine::new();
        sm.mark_tray_registered(true);
        assert_eq!(sm.on_close_requested(true), WindowAction::HideToTray);

        assert_eq!(sm.on_tray_quit(), WindowAction::QuitProcess);
        assert!(sm.is_explicit_quit_requested());
        assert_eq!(sm.on_close_requested(true), WindowAction::QuitProcess);
    }

    #[test]
    fn tray_open_and_single_instance_reactivation_restore_hidden_window() {
        let mut sm = LinuxTrayStateMachine::new();
        sm.mark_tray_registered(true);
        assert_eq!(sm.on_close_requested(true), WindowAction::HideToTray);
        assert!(!sm.is_window_visible());

        assert_eq!(
            sm.on_single_instance_activate(),
            WindowAction::ShowAndFocus
        );
        assert!(sm.is_window_visible());

        // Hide again, then restore via tray click/menu.
        assert_eq!(sm.on_close_requested(true), WindowAction::HideToTray);
        assert!(!sm.is_window_visible());
        assert_eq!(sm.on_tray_open_main(), WindowAction::ShowAndFocus);
        assert!(sm.is_window_visible());
    }
}
