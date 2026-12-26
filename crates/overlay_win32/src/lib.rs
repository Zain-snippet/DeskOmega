//! Win32 stealth overlay layer.
//!
//! Uses only documented Win32 extended window styles and display-affinity
//! APIs. No kernel drivers, no process-hiding hooks, no obfuscation.
//!
//! * `WS_EX_TOPMOST` — keeps the overlay above normal windows.
//! * `WS_EX_TOOLWINDOW` — hides from taskbar and Alt+Tab (not Task Manager).
//! * `WS_EX_LAYERED` + `SetLayeredWindowAttributes(..., LWA_ALPHA)` — alpha.
//! * `WS_EX_TRANSPARENT` — click-through toggle.
//! * `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)` — omitted from
//!   DWM captures on Windows 10 2004+ (build >= 19041). On older builds a
//!   warning is logged and the call falls back to `WDA_MONITOR`.

pub mod ffi;
pub mod window;

use core::ffi::c_void;
use ffi::*;

pub use ffi::OS_BUILD_WDA_EXCLUDEFROMCAPTURE;

pub type Hwnd = ffi::Hwnd;

/// Configuration for [`apply_overlay_styles`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayConfig {
    /// Layered-window alpha, `0` (invisible) ..= `255` (solid).
    pub initial_alpha: u8,
    /// Start in click-through mode (`WS_EX_TRANSPARENT`).
    pub click_through: bool,
    /// Exclude the window from screen captures (`WDA_EXCLUDEFROMCAPTURE`).
    pub exclude_from_capture: bool,
    /// Apply `WS_EX_TOPMOST`.
    pub topmost: bool,
    /// Apply `WS_EX_TOOLWINDOW` (hidden from taskbar / Alt+Tab).
    pub tool_window: bool,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            initial_alpha: 160,
            click_through: false,
            exclude_from_capture: true,
            topmost: true,
            tool_window: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayError {
    pub code: u32,
    pub context: &'static str,
}

impl OverlayError {
    pub fn last(context: &'static str) -> Self {
        let code = unsafe { GetLastError() };
        Self { code, context }
    }

    pub fn invalid(context: &'static str) -> Self {
        Self {
            code: 0,
            context,
        }
    }
}

impl core::fmt::Display for OverlayError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "overlay error in {} (Win32 error {})",
            self.context, self.code
        )
    }
}

impl std::error::Error for OverlayError {}

/// Clamp current alpha plus delta into `0..=255`.
pub fn next_alpha(current: u8, delta: i16) -> u8 {
    (current as i32 + delta as i32).clamp(0, 255) as u8
}

/// Current Windows build number (via `RtlGetVersion`), if available.
pub fn current_os_build() -> Option<u32> {
    let mut info = OsVersionInfoW::zeroed();
    let status = unsafe { RtlGetVersion(&mut info) };
    if status == 0 {
        Some(info.dwBuildNumber)
    } else {
        None
    }
}

/// Whether `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` is supported
/// (Windows build >= 19041).
pub fn check_wda_supported() -> bool {
    match current_os_build() {
        Some(build) => build >= OS_BUILD_WDA_EXCLUDEFROMCAPTURE,
        None => false,
    }
}

fn ensure_window(hwnd: Hwnd) -> Result<(), OverlayError> {
    if hwnd == 0 || unsafe { IsWindow(hwnd as *mut c_void) } == 0 {
        return Err(OverlayError::invalid("invalid or destroyed hwnd"));
    }
    Ok(())
}

fn get_ex_style(hwnd: Hwnd) -> Result<isize, OverlayError> {
    ensure_window(hwnd)?;
    let style = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    Ok(style)
}

fn set_ex_style_checked(hwnd: Hwnd, new_style: isize) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    unsafe {
        SetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE, new_style);
    }
    let actual = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    // Every requested bit must be present.
    if (actual & new_style) != new_style {
        return Err(OverlayError::last("SetWindowLongPtrW(GWL_EXSTYLE)"));
    }
    Ok(())
}

/// Apply the full overlay style set and initial alpha / capture exclusion.
pub fn apply_overlay_styles(hwnd: Hwnd, config: &OverlayConfig) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    let mut ex = get_ex_style(hwnd)?;

    // `WS_EX_TOPMOST` is not settable through SetWindowLongPtrW (Windows
    // ignores it there); topmost ordering is owned by SetWindowPos below.
    ex &= !WS_EX_TOPMOST;
    if config.tool_window {
        ex |= WS_EX_TOOLWINDOW;
    } else {
        ex &= !WS_EX_TOOLWINDOW;
    }
    // Layered is required for SetLayeredWindowAttributes(LWA_ALPHA).
    ex |= WS_EX_LAYERED;
    if config.click_through {
        ex |= WS_EX_TRANSPARENT;
    } else {
        ex &= !WS_EX_TRANSPARENT;
    }

    set_ex_style_checked(hwnd, ex)?;

    // Assert topmost ordering via SetWindowPos (HWND_TOPMOST / HWND_NOTOPMOST),
    // then verify the resulting extended style bit.
    let insert_after: isize = if config.topmost { -1 } else { -2 }; // HWND_TOPMOST / HWND_NOTOPMOST
    let z_ok = unsafe {
        SetWindowPos(
            hwnd as *mut c_void,
            insert_after as *mut c_void,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        )
    };
    if z_ok == 0 {
        return Err(OverlayError::last("SetWindowPos(topmost)"));
    }
    let actual = get_ex_style(hwnd)?;
    let want_topmost = config.topmost;
    let is_topmost = (actual & WS_EX_TOPMOST) != 0;
    if want_topmost != is_topmost {
        return Err(OverlayError::last("verify WS_EX_TOPMOST"));
    }

    set_opacity(hwnd, config.initial_alpha)?;
    set_capture_exclusion(hwnd, config.exclude_from_capture)?;
    Ok(())
}

/// Set layered-window opacity (`alpha` 0..=255) with `LWA_ALPHA`.
pub fn set_opacity(hwnd: Hwnd, alpha: u8) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    let ok = unsafe { SetLayeredWindowAttributes(hwnd as *mut c_void, 0, alpha, LWA_ALPHA) };
    if ok == 0 {
        return Err(OverlayError::last("SetLayeredWindowAttributes"));
    }
    Ok(())
}

/// Read the current layered-window alpha.
pub fn current_opacity(hwnd: Hwnd) -> Result<u8, OverlayError> {
    ensure_window(hwnd)?;
    let mut cr_key: u32 = 0;
    let mut alpha: u8 = 0;
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetLayeredWindowAttributes(
            hwnd as *mut c_void,
            &mut cr_key,
            &mut alpha,
            &mut flags,
        )
    };
    if ok == 0 {
        return Err(OverlayError::last("GetLayeredWindowAttributes"));
    }
    Ok(alpha)
}

/// Adjust opacity by `delta` (clamped `0..=255`) and return the new alpha.
pub fn step_opacity(hwnd: Hwnd, delta: i16) -> Result<u8, OverlayError> {
    let current = current_opacity(hwnd)?;
    let next = next_alpha(current, delta);
    set_opacity(hwnd, next)?;
    Ok(next)
}

/// Toggle `WS_EX_TRANSPARENT` (mouse click-through).
pub fn set_click_through(hwnd: Hwnd, enabled: bool) -> Result<(), OverlayError> {
    let ex = get_ex_style(hwnd)?;
    let new_style = if enabled {
        ex | WS_EX_TRANSPARENT
    } else {
        ex & !WS_EX_TRANSPARENT
    };
    ensure_window(hwnd)?;
    unsafe {
        SetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE, new_style);
    }
    let actual = unsafe { GetWindowLongPtrW(hwnd as *mut c_void, GWL_EXSTYLE) };
    let is_enabled = (actual & WS_EX_TRANSPARENT) != 0;
    if is_enabled != enabled {
        return Err(OverlayError::last("SetWindowLongPtrW(WS_EX_TRANSPARENT)"));
    }
    Ok(())
}

/// Whether click-through (`WS_EX_TRANSPARENT`) is currently set.
pub fn is_click_through(hwnd: Hwnd) -> Result<bool, OverlayError> {
    Ok((get_ex_style(hwnd)? & WS_EX_TRANSPARENT) != 0)
}

/// Enable/disable capture exclusion.
///
/// On builds older than 19041, enabling logs a clear warning and falls back to
/// `WDA_MONITOR` (Windows renders a black box in captures).
pub fn set_capture_exclusion(hwnd: Hwnd, enabled: bool) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    if !enabled {
        let ok = unsafe { SetWindowDisplayAffinity(hwnd as *mut c_void, WDA_NONE) };
        if ok == 0 {
            return Err(OverlayError::last("SetWindowDisplayAffinity(WDA_NONE)"));
        }
        return Ok(());
    }

    if !check_wda_supported() {
        eprintln!(
            "[overlay_win32] WARNING: Windows build {:?} < {}; \
             WDA_EXCLUDEFROMCAPTURE is unsupported. Falling back to WDA_MONITOR \
             (window appears as a black box in captures).",
            current_os_build(),
            OS_BUILD_WDA_EXCLUDEFROMCAPTURE
        );
        let ok = unsafe { SetWindowDisplayAffinity(hwnd as *mut c_void, WDA_MONITOR) };
        if ok == 0 {
            return Err(OverlayError::last("SetWindowDisplayAffinity(WDA_MONITOR)"));
        }
        return Ok(());
    }

    let ok = unsafe { SetWindowDisplayAffinity(hwnd as *mut c_void, WDA_EXCLUDEFROMCAPTURE) };
    if ok == 0 {
        return Err(OverlayError::last(
            "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)",
        ));
    }
    Ok(())
}

/// Read the current `GetWindowDisplayAffinity` value.
pub fn current_capture_affinity(hwnd: Hwnd) -> Result<u32, OverlayError> {
    ensure_window(hwnd)?;
    let mut affinity: u32 = 0;
    let ok = unsafe { GetWindowDisplayAffinity(hwnd as *mut c_void, &mut affinity) };
    if ok == 0 {
        return Err(OverlayError::last("GetWindowDisplayAffinity"));
    }
    Ok(affinity)
}

/// Show (`SW_SHOWNOACTIVATE`) or hide (`SW_HIDE`) the overlay.
pub fn set_visible(hwnd: Hwnd, visible: bool) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    let cmd = if visible { SW_SHOWNOACTIVATE } else { SW_HIDE };
    unsafe {
        ShowWindow(hwnd as *mut c_void, cmd);
    }
    let now_visible = unsafe { IsWindowVisible(hwnd as *mut c_void) } != 0;
    if now_visible != visible {
        return Err(OverlayError::last("ShowWindow"));
    }
    Ok(())
}

/// Current window visibility.
pub fn is_visible(hwnd: Hwnd) -> bool {
    hwnd != 0 && unsafe { IsWindowVisible(hwnd as *mut c_void) } != 0
}

/// Toggle visibility and return the new state.
pub fn toggle_visibility(hwnd: Hwnd) -> Result<bool, OverlayError> {
    let next = !is_visible(hwnd);
    set_visible(hwnd, next)?;
    Ok(next)
}

// ---- Runtime hotkeys (configurable) ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyAction {
    OpacityUp,
    OpacityDown,
    ToggleOpacityPreset,
    ToggleClickThrough,
    ToggleVisibility,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyDef {
    pub id: i32,
    pub action: HotkeyAction,
    pub modifiers: u32,
    pub vk: u32,
}

pub const HOTKEY_ID_OPACITY_UP: i32 = 1;
pub const HOTKEY_ID_OPACITY_DOWN: i32 = 2;
pub const HOTKEY_ID_TOGGLE_OPACITY: i32 = 3;
pub const HOTKEY_ID_TOGGLE_CLICK_THROUGH: i32 = 4;
pub const HOTKEY_ID_TOGGLE_VISIBILITY: i32 = 5;

/// `Ctrl+Alt+Up/Down` opacity ±15, `Ctrl+Alt+O` preset toggle,
/// `Ctrl+Alt+T` click-through toggle, `Ctrl+Alt+H` hide/show.
pub fn default_hotkeys() -> [HotkeyDef; 5] {
    let mods = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
    [
        HotkeyDef {
            id: HOTKEY_ID_OPACITY_UP,
            action: HotkeyAction::OpacityUp,
            modifiers: mods,
            vk: VK_UP,
        },
        HotkeyDef {
            id: HOTKEY_ID_OPACITY_DOWN,
            action: HotkeyAction::OpacityDown,
            modifiers: mods,
            vk: VK_DOWN,
        },
        HotkeyDef {
            id: HOTKEY_ID_TOGGLE_OPACITY,
            action: HotkeyAction::ToggleOpacityPreset,
            modifiers: mods,
            vk: VK_O,
        },
        HotkeyDef {
            id: HOTKEY_ID_TOGGLE_CLICK_THROUGH,
            action: HotkeyAction::ToggleClickThrough,
            modifiers: mods,
            vk: VK_T,
        },
        HotkeyDef {
            id: HOTKEY_ID_TOGGLE_VISIBILITY,
            action: HotkeyAction::ToggleVisibility,
            modifiers: mods,
            vk: VK_H,
        },
    ]
}

/// Register all hotkeys for `hwnd`.
pub fn register_hotkeys(hwnd: Hwnd, hotkeys: &[HotkeyDef]) -> Result<(), OverlayError> {
    ensure_window(hwnd)?;
    for hk in hotkeys {
        let ok = unsafe {
            RegisterHotKey(
                hwnd as *mut c_void,
                hk.id,
                hk.modifiers,
                hk.vk,
            )
        };
        if ok == 0 {
            // Roll back any that were registered.
            for prev in hotkeys {
                if prev.id == hk.id {
                    break;
                }
                unsafe {
                    UnregisterHotKey(hwnd as *mut c_void, prev.id);
                }
            }
            return Err(OverlayError::last("RegisterHotKey"));
        }
    }
    Ok(())
}

/// Unregister all hotkeys for `hwnd`.
pub fn unregister_hotkeys(hwnd: Hwnd, hotkeys: &[HotkeyDef]) {
    if hwnd == 0 {
        return;
    }
    for hk in hotkeys {
        unsafe {
            UnregisterHotKey(hwnd as *mut c_void, hk.id);
        }
    }
}

/// Opacity increase step for `Ctrl+Alt+Up/Down`.
pub const OPACITY_STEP: i16 = 15;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_step_clamps() {
        assert_eq!(next_alpha(160, 15), 175);
        assert_eq!(next_alpha(160, -15), 145);
        assert_eq!(next_alpha(250, 15), 255);
        assert_eq!(next_alpha(5, -15), 0);
        assert_eq!(next_alpha(0, -1), 0);
        assert_eq!(next_alpha(255, 1), 255);
    }

    #[test]
    fn constants_match_spec() {
        assert_eq!(WS_EX_TOPMOST, 0x0000_0008);
        assert_eq!(WS_EX_TRANSPARENT, 0x0000_0020);
        assert_eq!(WS_EX_TOOLWINDOW, 0x0000_0080);
        assert_eq!(WS_EX_LAYERED, 0x0008_0000);
        assert_eq!(WDA_EXCLUDEFROMCAPTURE, 0x0000_0011);
        assert_eq!(OS_BUILD_WDA_EXCLUDEFROMCAPTURE, 19041);
        assert_eq!(LWA_ALPHA, 0x2);
    }

    #[test]
    fn default_config_is_stealthy() {
        let c = OverlayConfig::default();
        assert!(c.topmost);
        assert!(c.tool_window);
        assert!(c.exclude_from_capture);
        assert!(!c.click_through);
        assert_eq!(c.initial_alpha, 160);
    }

    #[test]
    fn default_hotkeys_are_ctrl_alt() {
        let hks = default_hotkeys();
        assert_eq!(hks.len(), 5);
        for hk in hks {
            assert_eq!(hk.modifiers, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT);
        }
        assert_eq!(hks[0].vk, VK_UP);
        assert_eq!(hks[1].vk, VK_DOWN);
        assert_eq!(hks[2].vk, VK_O);
        assert_eq!(hks[3].vk, VK_T);
        assert_eq!(hks[4].vk, VK_H);
    }

    #[test]
    fn wda_build_constant_is_19041() {
        if let Some(build) = current_os_build() {
            assert_eq!(check_wda_supported(), build >= 19041);
        }
    }
}
