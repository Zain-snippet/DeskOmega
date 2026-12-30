//! Minimal raw Win32 FFI bindings used by the overlay layer.
//!
//! No external crates: only the documented `user32`, `kernel32` and `ntdll`
//! entry points needed for style/opacity/capture-exclusion and window hosting.

#![allow(non_snake_case, non_camel_case_types)]

use core::ffi::c_void;

pub type Hwnd = isize;
pub type Hmodule = *mut c_void;
pub type Hicon = *mut c_void;
pub type Hcursor = *mut c_void;
pub type Hbrush = *mut c_void;
pub type Wparam = usize;
pub type Lparam = isize;
pub type Lresult = isize;

pub const GWL_EXSTYLE: i32 = -20;

// Extended window styles
pub const WS_EX_TOPMOST: isize = 0x0000_0008;
pub const WS_EX_TRANSPARENT: isize = 0x0000_0020;
pub const WS_EX_TOOLWINDOW: isize = 0x0000_0080;
pub const WS_EX_LAYERED: isize = 0x0008_0000;
pub const WS_EX_NOACTIVATE: isize = 0x0800_0000;

// Layered window attribute flags
pub const LWA_COLORKEY: u32 = 0x0000_0001;
pub const LWA_ALPHA: u32 = 0x0000_0002;

// Display affinity (capture exclusion) values
pub const WDA_NONE: u32 = 0x0000_0000;
pub const WDA_MONITOR: u32 = 0x0000_0001;
pub const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

/// First Windows build supporting `WDA_EXCLUDEFROMCAPTURE` (Win10 2004).
pub const OS_BUILD_WDA_EXCLUDEFROMCAPTURE: u32 = 19041;

// ShowWindow commands
pub const SW_HIDE: i32 = 0;
pub const SW_SHOWNOACTIVATE: i32 = 4;
pub const SW_MAXIMIZE: i32 = 3;

// Window styles
pub const WS_POPUP: u32 = 0x8000_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const WS_CHILD: u32 = 0x4000_0000;

// Class styles
pub const CS_VREDRAW: u32 = 0x0001;
pub const CS_HREDRAW: u32 = 0x0002;

// Button styles for the in-session feature bar.
pub const BS_AUTOCHECKBOX: u32 = 0x0003;
pub const BS_FLAT: u32 = 0x0000_8000;

/// Standard arrow cursor resource id (`MakeIntResource(32512)`).
pub const IDC_ARROW: *const u16 = 32512usize as *const u16;

// Window messages
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_GETMINMAXINFO: u32 = 0x0024;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_MOUSEACTIVATE: u32 = 0x0021;
pub const MA_NOACTIVATE: u32 = 3;
pub const WM_NCHITTEST: u32 = 0x0084;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_CAPTURECHANGED: u32 = 0x0215;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MBUTTONDOWN: u32 = 0x0207;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WM_HOTKEY: u32 = 0x0312;
pub const WM_DROPFILES: u32 = 0x0233;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_CTLCOLORBTN: u32 = 0x0135;
pub const WM_APP: u32 = 0x8000;

// GDI / DIB constants
pub const DIB_RGB_COLORS: u32 = 0;
pub const SRCCOPY: u32 = 0x00CC_0020;
pub const BLACKNESS: u32 = 0x0000_0042;
/// `SetStretchBltMode` value for high-quality smooth desktop scaling.
pub const HALFTONE: i32 = 4;

pub type Hdc = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WinRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl WinRect {
    pub fn zeroed() -> Self {
        Self {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        }
    }
    pub fn width(&self) -> i32 {
        self.right - self.left
    }
    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }
}

#[repr(C)]
pub struct MinMaxInfo {
    pub pt_reserved: Point,
    pub pt_max_size: Point,
    pub pt_max_position: Point,
    pub pt_min_track_size: Point,
    pub pt_max_track_size: Point,
}

#[repr(C)]
pub struct PaintStruct {
    pub hdc: Hdc,
    pub f_erase: i32,
    pub rc_paint: WinRect,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

impl PaintStruct {
    pub fn zeroed() -> Self {
        Self {
            hdc: core::ptr::null_mut(),
            f_erase: 0,
            rc_paint: WinRect::zeroed(),
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0u8; 32],
        }
    }
}

#[repr(C)]
pub struct BitmapInfoHeader {
    pub bi_size: u32,
    pub bi_width: i32,
    pub bi_height: i32,
    pub bi_planes: u16,
    pub bi_bit_count: u16,
    pub bi_compression: u32,
    pub bi_size_image: u32,
    pub bi_x_pels_per_meter: i32,
    pub bi_y_pels_per_meter: i32,
    pub bi_clr_used: u32,
    pub bi_clr_important: u32,
}

impl BitmapInfoHeader {
    /// Top-down 32-bit BI_RGB DIB header for a BGRA buffer (`height < 0`).
    pub fn top_down_bgra(width: i32, height: i32) -> Self {
        Self {
            bi_size: core::mem::size_of::<BitmapInfoHeader>() as u32,
            bi_width: width,
            bi_height: -height,
            bi_planes: 1,
            bi_bit_count: 32,
            bi_compression: 0, // BI_RGB
            bi_size_image: 0,
            bi_x_pels_per_meter: 0,
            bi_y_pels_per_meter: 0,
            bi_clr_used: 0,
            bi_clr_important: 0,
        }
    }
}

// PeekMessage flags
pub const PM_REMOVE: u32 = 0x0001;

// SetWindowPos
pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOMOVE: u32 = 0x0002;
pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_NOACTIVATE: u32 = 0x0010;

// Hit-test codes
pub const HTCAPTION: u32 = 2;
pub const HTCLIENT: u32 = 1;
/// `HTTRANSPARENT` is `-1` (returned as `Lresult`), letting clicks fall
/// through transparent regions of a layered window to the window beneath.
pub const HTTRANSPARENT: Lresult = -1;

/// `CombineRgn` mode: union of both regions.
pub const RGN_OR: i32 = 2;
/// `CreatePen` style: solid line.
pub const PS_SOLID: i32 = 0;
/// Font constants for modern Segoe UI labels.
pub const FW_SEMIBOLD: i32 = 600;
pub const FW_NORMAL: i32 = 400;
pub const DEFAULT_CHARSET: u32 = 1;
pub const OUT_DEFAULT_PRECIS: u32 = 0;
pub const CLIP_DEFAULT_PRECIS: u32 = 0;
pub const CLEARTYPE_QUALITY: u32 = 5;
pub const DEFAULT_PITCH: u32 = 0;

// SetWindowPos flags
pub const SWP_SHOWWINDOW: u32 = 0x0040;

// GDI constants
pub const TRANSPARENT: i32 = 1;
pub const DT_CENTER: u32 = 0x0000_0001;
pub const DT_VCENTER: u32 = 0x0000_0004;
pub const DT_SINGLELINE: u32 = 0x0000_0020;

// Hotkey modifiers
pub const MOD_ALT: u32 = 0x0001;
pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_NOREPEAT: u32 = 0x4000;

// Virtual-key codes
pub const VK_UP: u32 = 0x26;
pub const VK_DOWN: u32 = 0x28;
pub const VK_O: u32 = 0x4F;
pub const VK_T: u32 = 0x54;
pub const VK_H: u32 = 0x48;

#[repr(C)]
pub struct WndClassExW {
    pub cbSize: u32,
    pub style: u32,
    pub lpfnWndProc: Option<WndProc>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: Hmodule,
    pub hIcon: Hicon,
    pub hCursor: Hcursor,
    pub hbrBackground: Hbrush,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
    pub hIconSm: Hicon,
}

pub type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Msg {
    pub hwnd: Hwnd,
    pub message: u32,
    pub wParam: Wparam,
    pub lParam: Lparam,
    pub time: u32,
    pub pt: Point,
}

impl Msg {
    pub fn zeroed() -> Self {
        Self {
            hwnd: 0,
            message: 0,
            wParam: 0,
            lParam: 0,
            time: 0,
            pt: Point { x: 0, y: 0 },
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct OsVersionInfoW {
    pub dwOSVersionInfoSize: u32,
    pub dwMajorVersion: u32,
    pub dwMinorVersion: u32,
    pub dwBuildNumber: u32,
    pub dwPlatformId: u32,
    pub szCSDVersion: [u16; 128],
}

impl OsVersionInfoW {
    pub fn zeroed() -> Self {
        Self {
            dwOSVersionInfoSize: core::mem::size_of::<OsVersionInfoW>() as u32,
            dwMajorVersion: 0,
            dwMinorVersion: 0,
            dwBuildNumber: 0,
            dwPlatformId: 0,
            szCSDVersion: [0u16; 128],
        }
    }
}

#[link(name = "user32")]
extern "system" {
    pub fn IsWindow(hwnd: *mut c_void) -> i32;
    pub fn GetWindowLongPtrW(hwnd: *mut c_void, nindex: i32) -> isize;
    pub fn SetWindowLongPtrW(hwnd: *mut c_void, nindex: i32, new_long: isize) -> isize;
    pub fn GetLayeredWindowAttributes(
        hwnd: *mut c_void,
        pcr_key: *mut u32,
        pb_alpha: *mut u8,
        pdw_flags: *mut u32,
    ) -> i32;
    pub fn SetLayeredWindowAttributes(
        hwnd: *mut c_void,
        cr_key: u32,
        b_alpha: u8,
        dw_flags: u32,
    ) -> i32;
    pub fn SetWindowDisplayAffinity(hwnd: *mut c_void, dw_affinity: u32) -> i32;
    pub fn GetWindowDisplayAffinity(hwnd: *mut c_void, pdw_affinity: *mut u32) -> i32;
    pub fn SetForegroundWindow(hwnd: *mut c_void) -> i32;
    pub fn SetFocus(hwnd: *mut c_void) -> isize;
    pub fn ShowWindow(hwnd: *mut c_void, n_cmd_show: i32) -> i32;
    pub fn IsWindowVisible(hwnd: *mut c_void) -> i32;
    pub fn SetWindowPos(
        hwnd: *mut c_void,
        hwnd_insert_after: *mut c_void,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    pub fn RegisterHotKey(hwnd: *mut c_void, id: i32, fs_modifiers: u32, vk: u32) -> i32;
    pub fn UnregisterHotKey(hwnd: *mut c_void, id: i32) -> i32;
    pub fn RegisterClassExW(lpwcx: *const WndClassExW) -> u16;
    pub fn UnregisterClassW(lpclass_name: *const u16, hinstance: Hmodule) -> i32;
    pub fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        hwnd_parent: *mut c_void,
        h_menu: *mut c_void,
        h_instance: Hmodule,
        lp_param: *mut c_void,
    ) -> *mut c_void;
    pub fn DefWindowProcW(hwnd: *mut c_void, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
    pub fn DestroyWindow(hwnd: *mut c_void) -> i32;
    pub fn GetMessageW(
        lp_msg: *mut Msg,
        hwnd: *mut c_void,
        wmsg_filter_min: u32,
        wmsg_filter_max: u32,
    ) -> i32;
    pub fn PeekMessageW(
        lp_msg: *mut Msg,
        hwnd: *mut c_void,
        wmsg_filter_min: u32,
        wmsg_filter_max: u32,
        w_remove_msg: u32,
    ) -> i32;
    pub fn TranslateMessage(lp_msg: *const Msg) -> i32;
    pub fn DispatchMessageW(lp_msg: *const Msg) -> Lresult;
    pub fn PostQuitMessage(n_exit_code: i32);
    pub fn GetSystemMetrics(n_index: i32) -> i32;
    pub fn GetMessageExtraInfo() -> isize;
    pub fn SetProcessDPIAware() -> i32;
    pub fn GetWindowRect(hwnd: *mut c_void, lp_rect: *mut WinRect) -> i32;
    pub fn ClientToScreen(hwnd: *mut c_void, lp_point: *mut Point) -> i32;
    pub fn ScreenToClient(hwnd: *mut c_void, lp_point: *mut Point) -> i32;
    pub fn LoadCursorW(hinstance: Hmodule, lp_cursor_name: *const u16) -> Hcursor;
    pub fn BeginPaint(hwnd: *mut c_void, lp_paint: *mut PaintStruct) -> Hdc;
    pub fn EndPaint(hwnd: *mut c_void, lp_paint: *const PaintStruct) -> i32;
    pub fn InvalidateRect(hwnd: *mut c_void, lp_rect: *const WinRect, b_erase: i32) -> i32;
    pub fn GetClientRect(hwnd: *mut c_void, lp_rect: *mut WinRect) -> i32;
    pub fn PostMessageW(hwnd: *mut c_void, msg: u32, wparam: Wparam, lparam: Lparam) -> i32;
    pub fn SendMessageW(hwnd: *mut c_void, msg: u32, wparam: Wparam, lparam: Lparam) -> Lresult;
    pub fn EnableWindow(hwnd: *mut c_void, enable: i32) -> i32;
    pub fn SetTimer(
        hwnd: *mut c_void,
        n_id_event: usize,
        u_elapse: u32,
        lp_timer_func: Option<unsafe extern "system" fn(Hwnd, u32, usize, u32)>,
    ) -> usize;
    pub fn KillTimer(hwnd: *mut c_void, u_id_event: usize) -> i32;
    pub fn SetCapture(hwnd: *mut c_void) -> *mut c_void;
    pub fn ReleaseCapture() -> i32;
    pub fn DrawTextW(
        hdc: *mut c_void,
        lpch_text: *const u16,
        cch_text: i32,
        lprc: *const WinRect,
        fu_format: u32,
    ) -> i32;
    pub fn FillRect(hdc: Hdc, lprc: *const WinRect, hbr: Hbrush) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    /// `SetStretchBltMode` mode for high-quality scaled blits.
    pub fn SetStretchBltMode(hdc: Hdc, mode: i32) -> i32;
    pub fn SetBrushOrgEx(hdc: Hdc, x: i32, y: i32, lppt: *mut Point) -> i32;
    pub fn PatBlt(hdc: Hdc, x: i32, y: i32, width: i32, height: i32, rop: u32) -> i32;
    pub fn CreateCompatibleDC(hdc: Hdc) -> Hdc;
    pub fn CreateCompatibleBitmap(hdc: Hdc, width: i32, height: i32) -> *mut c_void;
    pub fn SelectObject(hdc: Hdc, object: *mut c_void) -> *mut c_void;
    pub fn DeleteObject(object: *mut c_void) -> i32;
    pub fn DeleteDC(hdc: Hdc) -> i32;
    pub fn BitBlt(
        dest: Hdc,
        x_dest: i32,
        y_dest: i32,
        width: i32,
        height: i32,
        src: Hdc,
        x_src: i32,
        y_src: i32,
        rop: u32,
    ) -> i32;
    pub fn StretchDIBits(
        hdc: Hdc,
        x_dest: i32,
        y_dest: i32,
        dest_width: i32,
        dest_height: i32,
        x_src: i32,
        y_src: i32,
        src_width: i32,
        src_height: i32,
        lp_bits: *const c_void,
        lp_bits_info: *const BitmapInfoHeader,
        usage: u32,
        rop: u32,
    ) -> i32;
    pub fn CreateSolidBrush(cr_color: u32) -> Hbrush;
    pub fn Ellipse(hdc: Hdc, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    pub fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
    pub fn SetTextColor(hdc: Hdc, cr_color: u32) -> u32;
    pub fn SetBkColor(hdc: Hdc, cr_color: u32) -> u32;
    pub fn CreateRoundRectRgn(
        x1: i32,
        y1: i32,
        x2: i32,
        y2: i32,
        cx_ellipse: i32,
        cy_ellipse: i32,
    ) -> Hbrush;
    pub fn SetWindowRgn(hwnd: *mut c_void, rgn: Hbrush, redraw: i32) -> i32;
    pub fn RoundRect(
        hdc: Hdc,
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
        width: i32,
        height: i32,
    ) -> i32;
    pub fn CreatePen(style: i32, width: i32, color: u32) -> *mut c_void;
    pub fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        charset: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face_name: *const u16,
    ) -> *mut c_void;
    pub fn CreateRectRgn(left: i32, top: i32, right: i32, bottom: i32) -> *mut c_void;
    pub fn CombineRgn(dest: *mut c_void, src1: *mut c_void, src2: *mut c_void, mode: i32) -> i32;
    pub fn GetCursorPos(point: *mut Point) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn DragAcceptFiles(hwnd: *mut c_void, accept: i32);
    pub fn DragQueryFileW(drop: *mut c_void, index: u32, path: *mut u16, chars: u32) -> u32;
    pub fn DragFinish(drop: *mut c_void);
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(lp_module_name: *const u16) -> Hmodule;
    pub fn GetLastError() -> u32;
}

#[link(name = "ntdll")]
extern "system" {
    pub fn RtlGetVersion(lp_version_information: *mut OsVersionInfoW) -> i32;
}

#[link(name = "dwmapi")]
extern "system" {
    /// Extends the window frame into the client area (margins of -1 = entire client area).
    pub fn DwmExtendFrameIntoClientArea(hwnd: *mut c_void, margins: *const WinRect) -> i32;
    /// Sets a window attribute (e.g., DWMWA_USE_IMMERSIVE_DARK_MODE).
    pub fn DwmSetWindowAttribute(
        hwnd: *mut c_void,
        dw_attribute: u32,
        pv_attribute: *const c_void,
        cb_attribute: u32,
    ) -> i32;
    /// Enables/disables blur-behind (Aero Glass) for a window.
    pub fn DwmEnableBlurBehindWindow(hwnd: *mut c_void, p_blur_behind: *const c_void) -> i32;
}

/// DWM window attribute: use immersive dark mode.
pub const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 19;
/// DWM window attribute: mica effect (Windows 11).
pub const DWMWA_MICA_EFFECT: u32 = 1029;

/// Flags for DwmEnableBlurBehindWindow.
pub const DWM_BB_ENABLE: u32 = 0x00000001;
pub const DWM_BB_BLURREGION: u32 = 0x00000002;

#[repr(C)]
pub struct DWM_BLURBEHIND {
    pub dw_flags: u32,
    pub f_enable: i32,
    pub h_region_blur: *mut c_void,
    pub f_transition_on_maximized: i32,
}
