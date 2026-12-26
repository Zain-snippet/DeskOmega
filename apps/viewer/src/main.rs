//! DeskOmega viewer (overlay host).
//!
//! Creates the Win32 overlay window, applies the stealth overlay styles
//! (`WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED`, alpha via
//! `SetLayeredWindowAttributes(..., LWA_ALPHA)`, optional `WS_EX_TRANSPARENT`,
//! `SetWindowDisplayAffinity(..., WDA_EXCLUDEFROMCAPTURE)`) and serves the
//! runtime hotkeys:
//!
//! * `Ctrl+Alt+Up` / `Ctrl+Alt+Down` — opacity +-15 (clamped 0..=255)
//! * `Ctrl+Alt+O` — toggle opacity preset (160 <-> 255)
//! * `Ctrl+Alt+T` — toggle mouse click-through
//! * `Ctrl+Alt+H` — hide / show overlay
//!
//! Run `viewer --smoke` for an automated self-test that validates styles,
//! opacity stepping, click-through, visibility and capture affinity.

use core::ffi::c_void;
use overlay_win32::ffi::*;
use overlay_win32::window;
use overlay_win32::{
    apply_overlay_styles, check_wda_supported, current_capture_affinity, current_opacity,
    current_os_build, default_hotkeys, is_click_through, register_hotkeys, set_click_through,
    set_opacity, step_opacity, toggle_visibility, unregister_hotkeys, Hwnd, OPACITY_STEP,
    OverlayConfig, OS_BUILD_WDA_EXCLUDEFROMCAPTURE,
};

const CLASS_NAME: &str = "DeskOmegaViewerOverlayWindow";
const PRESET_LOW: u8 = 160;
const PRESET_HIGH: u8 = 255;

unsafe extern "system" fn overlay_wndproc(
    hwnd: Hwnd,
    msg: u32,
    wparam: Wparam,
    lparam: Lparam,
) -> Lresult {
    match msg {
        WM_HOTKEY => {
            handle_hotkey(hwnd, wparam as i32);
            0
        }
        WM_DESTROY => {
            unregister_hotkeys(hwnd, &default_hotkeys());
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd as *mut c_void, msg, wparam, lparam),
    }
}

fn handle_hotkey(hwnd: Hwnd, id: i32) {
    match id {
        overlay_win32::HOTKEY_ID_OPACITY_UP => match step_opacity(hwnd, OPACITY_STEP) {
            Ok(a) => println!("[viewer] opacity -> {a}"),
            Err(e) => eprintln!("[viewer] opacity up failed: {e}"),
        },
        overlay_win32::HOTKEY_ID_OPACITY_DOWN => match step_opacity(hwnd, -OPACITY_STEP) {
            Ok(a) => println!("[viewer] opacity -> {a}"),
            Err(e) => eprintln!("[viewer] opacity down failed: {e}"),
        },
        overlay_win32::HOTKEY_ID_TOGGLE_OPACITY => {
            let current = current_opacity(hwnd).unwrap_or(PRESET_LOW);
            let next = if current == PRESET_LOW {
                PRESET_HIGH
            } else {
                PRESET_LOW
            };
            match set_opacity(hwnd, next) {
                Ok(()) => println!("[viewer] opacity preset -> {next}"),
                Err(e) => eprintln!("[viewer] opacity preset failed: {e}"),
            }
        }
        overlay_win32::HOTKEY_ID_TOGGLE_CLICK_THROUGH => {
            let current = is_click_through(hwnd).unwrap_or(false);
            match set_click_through(hwnd, !current) {
                Ok(()) => println!(
                    "[viewer] click-through {}",
                    if current { "disabled" } else { "enabled" }
                ),
                Err(e) => eprintln!("[viewer] click-through toggle failed: {e}"),
            }
        }
        overlay_win32::HOTKEY_ID_TOGGLE_VISIBILITY => match toggle_visibility(hwnd) {
            Ok(v) => println!("[viewer] overlay {}", if v { "visible" } else { "hidden" }),
            Err(e) => eprintln!("[viewer] visibility toggle failed: {e}"),
        },
        other => eprintln!("[viewer] unknown hotkey id {other}"),
    }
}

fn print_banner(hwnd: Hwnd, hotkeys_registered: bool) {
    let build = current_os_build();
    let wda = check_wda_supported();
    println!("[viewer] DeskOmega overlay host running (hwnd=0x{hwnd:X})");
    println!(
        "[viewer] Windows build: {:?} | WDA_EXCLUDEFROMCAPTURE supported: {wda} (requires >= {})",
        build, OS_BUILD_WDA_EXCLUDEFROMCAPTURE
    );
    match current_capture_affinity(hwnd) {
        Ok(a) => println!("[viewer] display affinity: 0x{a:X}"),
        Err(e) => eprintln!("[viewer] display affinity query failed: {e}"),
    }
    match current_opacity(hwnd) {
        Ok(a) => println!("[viewer] opacity: {a}/255"),
        Err(e) => eprintln!("[viewer] opacity query failed: {e}"),
    }
    println!(
        "[viewer] hotkeys {}: Ctrl+Alt+Up/Down opacity +-{}, Ctrl+Alt+O preset, Ctrl+Alt+T click-through, Ctrl+Alt+H hide/show",
        if hotkeys_registered {
            "registered"
        } else {
            "NOT registered (already in use?); controls unavailable"
        },
        OPACITY_STEP
    );
    println!("[viewer] press Ctrl+C in this console to exit");
}

fn run_overlay() -> i32 {
    let _ = telemetry::init_tracing("info");
    window::register_window_class(CLASS_NAME, overlay_wndproc).expect("register window class");
    let hwnd = window::create_window(
        CLASS_NAME,
        "DeskOmega Overlay",
        640,
        200,
        true,
    )
    .expect("create overlay window");

    let config = OverlayConfig::default();
    if let Err(e) = apply_overlay_styles(hwnd, &config) {
        eprintln!("[viewer] failed to apply overlay styles: {e}");
        window::destroy_window(hwnd);
        window::unregister_window_class(CLASS_NAME);
        return 1;
    }

    let hotkeys = default_hotkeys();
    let hotkeys_registered = match register_hotkeys(hwnd, &hotkeys) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("[viewer] warning: could not register hotkeys: {e}");
            false
        }
    };

    print_banner(hwnd, hotkeys_registered);

    let quit_code = window::run_message_loop();
    unregister_hotkeys(hwnd, &hotkeys);
    window::destroy_window(hwnd);
    window::unregister_window_class(CLASS_NAME);
    quit_code
}

fn run_smoke() -> i32 {
    let class = "DeskOmegaViewerSmokeWindow";
    if let Err(e) = window::register_window_class(class, overlay_wndproc) {
        eprintln!("[viewer] smoke: register_window_class failed: {e}");
        return 1;
    }
    let hwnd = match window::create_window(class, "DeskOmega Smoke Overlay", 360, 120, true) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[viewer] smoke: create_window failed (no interactive desktop?): {e}");
            window::unregister_window_class(class);
            return 1;
        }
    };

    let mut passed = 0u32;
    let mut failed = 0u32;
    let mut check = |name: &str, ok: bool, detail: String| {
        if ok {
            passed += 1;
            println!("[viewer] smoke PASS {name}: {detail}");
        } else {
            failed += 1;
            println!("[viewer] smoke FAIL {name}: {detail}");
        }
    };

    let config = OverlayConfig::default();
    let style_result = apply_overlay_styles(hwnd, &config);
    let ex = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    let required = WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED;
    check(
        "apply_overlay_styles",
        style_result.is_ok(),
        format!("result={style_result:?}"),
    );
    check(
        "exstyle_topmost_toolwindow_layered",
        (ex & required) == required,
        format!("exstyle=0x{ex:X} required=0x{required:X}"),
    );
    check(
        "not_click_through_by_default",
        (ex & WS_EX_TRANSPARENT) == 0,
        format!("WS_EX_TRANSPARENT bit set = {}", (ex & WS_EX_TRANSPARENT) != 0),
    );

    let alpha = current_opacity(hwnd);
    check(
        "initial_opacity_160",
        alpha == Ok(PRESET_LOW),
        format!("alpha={alpha:?}"),
    );

    let up = step_opacity(hwnd, OPACITY_STEP);
    let after_up = current_opacity(hwnd);
    check(
        "opacity_up_step_15",
        up == Ok(PRESET_LOW + 15) && after_up == Ok(PRESET_LOW + 15),
        format!("step returned {up:?}, current {after_up:?}"),
    );

    let down = step_opacity(hwnd, -OPACITY_STEP);
    check(
        "opacity_down_step_15",
        down == Ok(PRESET_LOW) && current_opacity(hwnd) == Ok(PRESET_LOW),
        format!("step returned {down:?}"),
    );

    let ct_on = set_click_through(hwnd, true);
    let ex_ct = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    check(
        "click_through_enable_sets_WS_EX_TRANSPARENT",
        ct_on.is_ok() && is_click_through(hwnd) == Ok(true) && (ex_ct & WS_EX_TRANSPARENT) != 0,
        format!("result={ct_on:?} exstyle=0x{ex_ct:X}"),
    );
    let ct_off = set_click_through(hwnd, false);
    check(
        "click_through_disable_clears_WS_EX_TRANSPARENT",
        ct_off.is_ok() && is_click_through(hwnd) == Ok(false),
        format!("result={ct_off:?}"),
    );

    let build = current_os_build();
    let os_supported = check_wda_supported();
    let expected_affinity = if os_supported {
        WDA_EXCLUDEFROMCAPTURE
    } else {
        WDA_MONITOR
    };
    let affinity = current_capture_affinity(hwnd);
    check(
        "capture_exclusion_affinity",
        affinity == Ok(expected_affinity),
        format!(
            "build={build:?} os_supported={os_supported} affinity={:?} expected=0x{expected_affinity:X}",
            affinity.as_ref().map(|a| format!("0x{a:X}")).unwrap_or_else(|e| format!("err({e})"))
        ),
    );

    let visible_before = overlay_win32::is_visible(hwnd);
    let hidden = toggle_visibility(hwnd);
    let visible_after_hide = overlay_win32::is_visible(hwnd);
    let shown = toggle_visibility(hwnd);
    let visible_after_show = overlay_win32::is_visible(hwnd);
    check(
        "visibility_toggle_hide_show",
        visible_before
            && hidden == Ok(false)
            && !visible_after_hide
            && shown == Ok(true)
            && visible_after_show,
        format!(
            "before={visible_before} hidden={hidden:?} after_hide={visible_after_hide} shown={shown:?} after_show={visible_after_show}"
        ),
    );

    // Hotkeys are a global resource: registering them is best-effort in smoke.
    let hotkeys = default_hotkeys();
    match register_hotkeys(hwnd, &hotkeys) {
        Ok(()) => {
            println!("[viewer] smoke INFO hotkeys: registered all 5 default hotkeys, then unregistered");
            unregister_hotkeys(hwnd, &hotkeys);
        }
        Err(e) => {
            println!("[viewer] smoke INFO hotkeys: could not register ({e}); likely already in use by another app");
        }
    }

    window::destroy_window(hwnd);
    window::unregister_window_class(class);
    println!("[viewer] smoke summary: {passed} passed, {failed} failed");
    if failed == 0 {
        0
    } else {
        1
    }
}

fn print_help() {
    println!("DeskOmega viewer");
    println!("USAGE:");
    println!("  viewer            Host the stealth overlay window and serve global hotkeys");
    println!("  viewer --smoke    Run automated overlay self-test and exit");
    println!("  viewer --help     Show this help");
    println!("  viewer --version  Show version");
    println!();
    println!("Hotkeys (when running interactively):");
    println!("  Ctrl+Alt+Up/Down  opacity +-15 (clamped 0..=255)");
    println!("  Ctrl+Alt+O        toggle opacity preset 160 <-> 255");
    println!("  Ctrl+Alt+T        toggle mouse click-through (WS_EX_TRANSPARENT)");
    println!("  Ctrl+Alt+H        hide / show overlay (SW_HIDE / SW_SHOWNOACTIVATE)");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("--smoke") => run_smoke(),
        Some("--help") | Some("-h") => {
            print_help();
            0
        }
        Some("--version") | Some("-V") => {
            println!("viewer {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Some(other) => {
            eprintln!("viewer: unknown argument '{other}'\n");
            print_help();
            2
        }
        None => run_overlay(),
    };
    std::process::exit(code);
}
