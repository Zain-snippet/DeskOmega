//! Raw Win32 FFI bindings used by `DeskOmega.exe`.
//!
//! Deliberately small: only the functions and constants the unified shell
//! actually calls. Mirrors the raw-FFI style used by `crates/ipc`. Nothing
//! here is security-relevant — it is purely windowing/process orchestration.

#![allow(non_snake_case, dead_code, clippy::upper_case_acronyms)]

pub type HWND = isize;
pub type HINSTANCE = isize;
pub type HANDLE = isize;
pub type HMENU = *mut c_void;
pub type HBRUSH = isize;
pub type HCURSOR = isize;
pub type HGLOBAL = isize;
pub type HDC = isize;
pub type HFONT = isize;

pub use core::ffi::c_void;

// ---------------------------------------------------------------------------
// Window class / message loop
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt_x: i32,
    pub pt_y: i32,
}

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wnd_proc: Option<unsafe extern "system" fn(HWND, u32, usize, isize) -> isize>,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: HINSTANCE,
    pub h_icon: HCURSOR,
    pub h_cursor: HCURSOR,
    pub hbr_background: HBRUSH,
    pub lpsz_menu_name: *const u16,
    pub lpsz_class_name: *const u16,
    pub h_icon_sm: HCURSOR,
}

#[repr(C)]
pub struct PAINTSTRUCT {
    pub hdc: HDC,
    pub f_erase: i32,
    pub rc_paint: [i32; 4],
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

impl PAINTSTRUCT {
    pub fn zeroed() -> Self {
        Self {
            hdc: 0,
            f_erase: 0,
            rc_paint: [0; 4],
            f_restore: 0,
            f_inc_update: 0,
            rgb_reserved: [0; 32],
        }
    }
}

#[link(name = "user32")]
extern "system" {
    pub fn DefWindowProcW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn RegisterClassExW(lpcx: *const WNDCLASSEXW) -> u16;
    pub fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: HWND,
        h_menu: HMENU,
        h_instance: HINSTANCE,
        lp_param: *mut c_void,
    ) -> HWND;
    pub fn GetModuleHandleW(lp_module_name: *const u16) -> HINSTANCE;
    pub fn GetSystemMetrics(n_index: i32) -> i32;
    pub fn GetWindowLongPtrW(hwnd: HWND, n_index: i32) -> isize;
    pub fn LoadCursorW(h_instance: HINSTANCE, lp_cursor_name: *const u16) -> HCURSOR;
    pub fn SetWindowPos(
        hwnd: HWND,
        h_wnd_insert_after: HWND,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        u_flags: u32,
    ) -> i32;
    pub fn SendMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> isize;
    pub fn GetWindowTextW(hwnd: HWND, lp_string: *mut u16, n_max_count: i32) -> i32;
    pub fn SetWindowLongPtrW(hwnd: HWND, n_index: i32, dw_new_long: isize) -> isize;
    pub fn SetTimer(
        hwnd: HWND,
        n_id_event: u32,
        u_elapse: u32,
        lp_timer_func: Option<unsafe extern "system" fn()>,
    ) -> u32;
    pub fn KillTimer(hwnd: HWND, u_id_event: u32) -> i32;
    pub fn GetMessageW(
        lp_msg: *mut MSG,
        hwnd: *mut c_void,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> i32;
    pub fn TranslateMessage(lp_msg: *const MSG) -> i32;
    pub fn DispatchMessageW(lp_msg: *const MSG) -> isize;
    pub fn PostQuitMessage(n_exit_code: i32);
    pub fn MessageBoxW(hwnd: HWND, lp_text: *const u16, lp_caption: *const u16, u_type: u32)
        -> i32;
    pub fn InvalidateRect(hwnd: HWND, lp_rect: *mut c_void, b_erase: i32) -> i32;
    pub fn UpdateWindow(hwnd: HWND) -> i32;
    pub fn OpenClipboard(h_wnd_new_owner: HWND) -> i32;
    pub fn EmptyClipboard() -> i32;
    pub fn GlobalAlloc(u_flags: u32, dw_bytes: isize) -> HGLOBAL;
    pub fn GlobalLock(h_mem: HGLOBAL) -> *mut c_void;
    pub fn GlobalUnlock(h_mem: HGLOBAL) -> i32;
    pub fn SetClipboardData(u_format: u32, h_mem: HANDLE) -> HANDLE;
    pub fn CloseClipboard() -> i32;
    pub fn GetDlgItem(hwnd: HWND, n_id_dlg_item: i32) -> HWND;
    pub fn PostMessageW(hwnd: HWND, msg: u32, w_param: usize, l_param: isize) -> i32;
    pub fn EnumWindows(
        lp_enum_func: unsafe extern "system" fn(HWND, isize) -> i32,
        l_param: isize,
    ) -> i32;
    pub fn GetWindowThreadProcessId(hwnd: HWND, lpdw_process_id: *mut u32) -> u32;
    pub fn GetClassNameW(hwnd: HWND, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    pub fn EnableWindow(hwnd: HWND, b_enable: i32) -> i32;
    pub fn BeginPaint(hwnd: HWND, lp_paint: *mut PAINTSTRUCT) -> HDC;
    pub fn EndPaint(hwnd: HWND, lp_paint: *const PAINTSTRUCT) -> i32;
    pub fn GetClientRect(hwnd: HWND, lp_rect: *mut [i32; 4]) -> i32;
    pub fn FillRect(hdc: HDC, lprc: *const c_void, hbr: HBRUSH) -> i32;
    pub fn FrameRect(hdc: HDC, lprc: *const c_void, hbr: HBRUSH) -> i32;
    pub fn TextOutW(hdc: HDC, x: i32, y: i32, text: *const u16, count: i32) -> i32;
    pub fn SelectObject(hdc: HDC, object: isize) -> isize;
    pub fn EnumChildWindows(
        hwnd_parent: HWND,
        lp_enum_func: unsafe extern "system" fn(HWND, isize) -> i32,
        l_param: isize,
    ) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn GetStockObject(fn_object: i32) -> HBRUSH;
    pub fn SetBkMode(hdc: isize, i_bk_mode: i32) -> i32;
    pub fn SetTextColor(hdc: isize, cr_color: u32) -> u32;
    pub fn SetBkColor(hdc: isize, color: u32) -> u32;
    pub fn CreateSolidBrush(color: u32) -> HBRUSH;
    pub fn DeleteObject(h_object: isize) -> i32;
    pub fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        i_char_set: u32,
        i_out_precision: u32,
        i_clip_precision: u32,
        i_quality: u32,
        i_pitch_and_family: u32,
        psz_face_name: *const u16,
    ) -> HFONT;
}

#[link(name = "iphlpapi")]
extern "system" {
    pub fn GetIpAddrTable(p_ip_addr_table: *mut c_void, pdw_size: *mut u32, b_order: i32) -> u32;
}

// ---------------------------------------------------------------------------
// Job object (orphan-free child process management)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub per_process_user_time_limit: i64,
    pub job_memory_limit: usize,
    pub per_process_job_memory_limit: usize,
    pub limit_flags: u64,
    pub minimum_working_set_size: usize,
    pub maximum_working_set_size: usize,
    pub affinity: *mut c_void,
    pub priority_class: u32,
    pub scheduling_class: u32,
}

#[link(name = "kernel32")]
extern "system" {
    pub fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> HANDLE;
    pub fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_info_class: u32,
        lp_job_object_info: *mut c_void,
        cb_job_object_info_length: u32,
    ) -> i32;
    pub fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
    pub fn CloseHandle(h_object: HANDLE) -> i32;
    pub fn GetLastError() -> u32;
    pub fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32)
        -> HANDLE;
    pub fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut u32) -> i32;
    pub fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> i32;
}

// ---------------------------------------------------------------------------
// Cryptographically random bytes (advapi32 SystemFunction036 / RtlGenRandom)
// ---------------------------------------------------------------------------

#[link(name = "advapi32")]
extern "system" {
    pub fn SystemFunction036(buf: *mut c_void, buf_len: u32) -> u32;
}

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_CTLCOLOREDIT: u32 = 0x0133;
pub const WM_CTLCOLORBTN: u32 = 0x0135;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_SETTEXT: u32 = 0x000C;
pub const WM_APP: u32 = 0x8000;

pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_BORDER: u32 = 0x0080_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const CBS_DROPDOWNLIST: u32 = 0x0003;
pub const LBS_NOTIFY: u32 = 0x0001;
pub const ES_LEFT: u32 = 0x0000_0000;
pub const ES_MULTILINE: u32 = 0x0000_0004;
pub const ES_PASSWORD: u32 = 0x0000_0020;
pub const ES_READONLY: u32 = 0x0000_0800;
pub const SS_LEFT: u32 = 0x0000_0000;
pub const BS_PUSHBUTTON: u32 = 0x0000_0000;
pub const BS_CHECKBOX: u32 = 0x0000_0003;
pub const BS_LEFTTEXT: u32 = 0x0000_0020;
pub const BS_GROUPBOX: u32 = 0x0000_0007;

pub const GWLP_ID: i32 = -12;
pub const GWLP_USERDATA: i32 = -21;
pub const IDC_ARROW: *const u16 = 32516 as *const u16;
pub const WHITE_BRUSH: i32 = 0;
pub const TRANSPARENT: i32 = 1;
pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const CW_USEDEFAULT: i32 = i32::MIN; // 0x8000_0000

pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_NOACTIVATE: u32 = 0x0010;
pub const GMEM_MOVEABLE: u32 = 0x0002;
pub const CF_UNICODETEXT: u32 = 13;

pub const STILL_ACTIVE: u32 = 259;

pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
pub const PROCESS_TERMINATE: u32 = 0x0001;

pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u64 = 0x0000_2000;
pub const JOB_OBJECT_BASIC_LIMIT_INFORMATION: u32 = 2;

pub const INVALID_HANDLE_VALUE: isize = -1;

/// Encode a string as a NUL-terminated UTF-16 buffer.
pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}
