//! NSH desktop shell wrapper and Session D-Bus `StatusNotifierWatcher` probe
//! for the Linux GTK4 host (ADR-0002).

use crate::tray_policy::{
    LinuxTrayStateMachine, WindowAction, STATUS_NOTIFIER_WATCHER_BUS_NAME,
};
use gio::prelude::*;
use nsh_core::desktop::{TrayTitleRun, WindowAttributes};
use nsh_core::element::desktop::{main_window, quit, set_tray, tray, MenuItem};
use nsh_core::element::Root;
use sakamoto_ui::{app_root_with_setup, UiContext};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

/// Embedded pre-rasterized 32×32 RGBA PNG shield icon for the Linux
/// StatusNotifierItem system tray. `nsh-platform-linux` decodes this PNG
/// `data:` URI natively via `gdk::Texture::from_bytes` without requiring the
/// optional `resvg`/`svg` feature.
pub const SAKAMOTO_TRAY_ICON_DATA_URI: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAAlUlEQVR42u2XywnAIBAFrcIO0kSasZ60l4aS0x4iIft7u0HYB15EnVHBT2sVQ/o+rrfyCzRcRguGiFBnVFQyaLhaghpux/kolLle2s4kIIVKZEqgBEpgTQEaxCPgOog8qzD3M90HKAH1zYjYBvPsEdvgWn6vBARulYDCtRIhcKlEKJyTSIFzz7UUOCeRAv/6L9R/cdnc5nk34IivALoAAAAASUVORK5CYII=";

/// Probe whether an active `org.kde.StatusNotifierWatcher` tray host owns its
/// well-known name on the current session D-Bus.
///
/// Any D-Bus connection, timeout, or reply decoding failure conservatively
/// returns `false` so clicking the window close button never strands the user
/// with an unreachable hidden window.
pub fn probe_status_notifier_watcher() -> bool {
    let Ok(bus) = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE) else {
        return false;
    };
    let reply = bus.call_sync(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "NameHasOwner",
        Some(&(STATUS_NOTIFIER_WATCHER_BUS_NAME,).to_variant()),
        Some(gio::glib::VariantTy::new("(b)").expect("valid dbus signature")),
        gio::DBusCallFlags::NONE,
        500,
        gio::Cancellable::NONE,
    );
    match reply {
        Ok(variant) => variant.child_value(0).get::<bool>().unwrap_or(false),
        Err(_) => false,
    }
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
    win.on_close_press(move |_reason| {
        let has_watcher = probe_status_notifier_watcher();
        let action = close_sm.borrow_mut().on_close_requested(has_watcher);
        apply_window_action(action);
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

    #[test]
    fn probe_without_session_bus_does_not_panic() {
        // In headless CI / sandbox without a tray watcher, probing must never
        // panic and returns a clean bool.
        let _ = probe_status_notifier_watcher();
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
}
