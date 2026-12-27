//! Overlay smoke tests.
//!
//! Pure tests always run. The real-window test creates a Win32 overlay window
//! and validates the live extended styles, layered alpha, click-through bit,
//! visibility and `SetWindowDisplayAffinity` result. If no interactive desktop
//! is available (e.g. headless service session), it reports `skipped` and
//! passes, so CI without a display does not fail.

#[cfg(test)]
mod tests {
    use overlay_win32::ffi::{
        GetWindowLongPtrW, GWL_EXSTYLE, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WS_EX_LAYERED,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
    };
    use overlay_win32::window;
    use overlay_win32::{
        apply_overlay_styles, check_wda_supported, current_capture_affinity, current_opacity,
        current_os_build, default_hotkeys, is_click_through, is_visible, next_alpha,
        register_hotkeys, set_click_through, step_opacity, toggle_visibility, unregister_hotkeys,
        Hwnd, OverlayConfig, HOTKEY_ID_OPACITY_DOWN, HOTKEY_ID_OPACITY_UP,
        HOTKEY_ID_TOGGLE_CLICK_THROUGH, HOTKEY_ID_TOGGLE_OPACITY, HOTKEY_ID_TOGGLE_VISIBILITY,
        OPACITY_STEP,
    };

    const CLASS: &str = "DeskOmegaOverlaySmokeTestWindow";

    fn ex_style(hwnd: Hwnd) -> isize {
        unsafe { GetWindowLongPtrW(hwnd as *mut core::ffi::c_void, GWL_EXSTYLE) }
    }

    #[test]
    fn alpha_stepping_clamps_to_byte_range() {
        assert_eq!(OPACITY_STEP, 15);
        assert_eq!(next_alpha(160, OPACITY_STEP), 175);
        assert_eq!(next_alpha(160, -OPACITY_STEP), 145);
        assert_eq!(next_alpha(0, -OPACITY_STEP), 0);
        assert_eq!(next_alpha(250, OPACITY_STEP), 255);
        assert_eq!(next_alpha(255, 100), 255);
        assert_eq!(next_alpha(0, -100), 0);
    }

    #[test]
    fn default_config_and_hotkeys_match_spec() {
        let cfg = OverlayConfig::default();
        assert!(cfg.topmost);
        assert!(cfg.tool_window);
        assert!(cfg.exclude_from_capture);
        assert!(!cfg.click_through);
        assert_eq!(cfg.initial_alpha, 160);

        let hotkeys = default_hotkeys();
        assert_eq!(hotkeys.len(), 5);
        let ids: Vec<i32> = hotkeys.iter().map(|h| h.id).collect();
        assert_eq!(
            ids,
            vec![
                HOTKEY_ID_OPACITY_UP,
                HOTKEY_ID_OPACITY_DOWN,
                HOTKEY_ID_TOGGLE_OPACITY,
                HOTKEY_ID_TOGGLE_CLICK_THROUGH,
                HOTKEY_ID_TOGGLE_VISIBILITY,
            ]
        );
        for hk in &hotkeys {
            assert_ne!(hk.modifiers & 0x0001, 0, "MOD_ALT required");
            assert_ne!(hk.modifiers & 0x0002, 0, "MOD_CONTROL required");
        }
        assert_eq!(
            WDA_EXCLUDEFROMCAPTURE, 0x11,
            "WDA_EXCLUDEFROMCAPTURE must stay 0x11"
        );
    }

    #[test]
    fn real_window_applies_stealth_styles_alpha_clickthrough_and_capture_exclusion() {
        if let Err(e) = window::register_window_class(CLASS, window::default_wndproc) {
            eprintln!("[overlay_smoke] SKIPPED (register window class failed: {e})");
            return;
        }
        let hwnd = match window::create_window(CLASS, "DeskOmega Overlay Smoke", 320, 120, true) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[overlay_smoke] SKIPPED (no interactive desktop: {e})");
                window::unregister_window_class(CLASS);
                return;
            }
        };

        // Apply the exact default overlay: TOPMOST | TOOLWINDOW | LAYERED,
        // alpha 160, WDA_EXCLUDEFROMCAPTURE (or WDA_MONITOR on old builds).
        let cfg = OverlayConfig::default();
        apply_overlay_styles(hwnd, &cfg).expect("apply_overlay_styles");

        let ex = ex_style(hwnd);
        let required = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED;
        assert_eq!(
            ex & required,
            required,
            "exstyle 0x{ex:X} missing required overlay bits 0x{required:X}"
        );
        assert_eq!(
            ex & WS_EX_TRANSPARENT,
            0,
            "click-through must be off by default"
        );
        // 0x8 TOPMOST, 0x80 TOOLWINDOW, 0x80000 LAYERED
        assert_eq!(required, 0x0008_0088);

        // Layered alpha via LWA_ALPHA.
        assert_eq!(current_opacity(hwnd), Ok(160));

        // Hotkey-style stepping: 160 -> 175 -> 160.
        assert_eq!(step_opacity(hwnd, OPACITY_STEP), Ok(175));
        assert_eq!(current_opacity(hwnd), Ok(175));
        assert_eq!(step_opacity(hwnd, -OPACITY_STEP), Ok(160));
        assert_eq!(current_opacity(hwnd), Ok(160));

        // WS_EX_TRANSPARENT click-through toggle.
        set_click_through(hwnd, true).expect("click-through on");
        assert!(is_click_through(hwnd).unwrap());
        assert_ne!(ex_style(hwnd) & WS_EX_TRANSPARENT, 0);
        // Other overlay bits must survive the toggle.
        assert_eq!(ex_style(hwnd) & required, required);
        set_click_through(hwnd, false).expect("click-through off");
        assert!(!is_click_through(hwnd).unwrap());
        assert_eq!(ex_style(hwnd) & WS_EX_TRANSPARENT, 0);

        // Window display affinity: WDA_EXCLUDEFROMCAPTURE (0x11) on build >= 19041,
        // WDA_MONITOR fallback on older builds.
        let expected_affinity = if check_wda_supported() {
            WDA_EXCLUDEFROMCAPTURE
        } else {
            WDA_MONITOR
        };
        let affinity = current_capture_affinity(hwnd).expect("GetWindowDisplayAffinity");
        assert_eq!(
            affinity,
            expected_affinity,
            "OS build {:?}: affinity 0x{affinity:X}, expected 0x{expected_affinity:X}",
            current_os_build()
        );
        if check_wda_supported() {
            assert_eq!(affinity, 0x11);
        }

        // Hide / show roundtrip.
        assert!(is_visible(hwnd));
        assert_eq!(toggle_visibility(hwnd), Ok(false));
        assert!(!is_visible(hwnd));
        assert_eq!(toggle_visibility(hwnd), Ok(true));
        assert!(is_visible(hwnd));

        // Hotkey registration is a global resource; best-effort in tests.
        let hotkeys = default_hotkeys();
        match register_hotkeys(hwnd, &hotkeys) {
            Ok(()) => {
                unregister_hotkeys(hwnd, &hotkeys);
            }
            Err(e) => {
                eprintln!("[overlay_smoke] INFO hotkeys already in use, registration skipped: {e}")
            }
        }

        window::destroy_window(hwnd);
        window::unregister_window_class(CLASS);
    }
}
