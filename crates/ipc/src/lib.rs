//! ACL'd local named-pipe IPC for DeskOmega.
//!
//! * Pipe DACL is built from an SDDL string (`D:P` protected DACL) granting
//!   `GENERIC_ALL` only to LocalSystem, Built-in Administrators and the
//!   **current user SID**. No Everyone / anonymous / null DACL.
//! * Pipes are session-scoped (`\\.\pipe\deskomega-<session>-<suffix>`) and
//!   reject remote clients (`PIPE_REJECT_REMOTE_CLIENTS`).
//! * Message-mode pipes with bounded message caps (`MAX_IPC_MESSAGE`).
//! * No shared-memory sections with null DACLs are used anywhere.

#![allow(non_snake_case)]

mod peer;
pub mod service;
pub mod wire;

pub use peer::{AuthError, PeerPolicy};

use core::ffi::c_void;
use std::fmt;

pub const MAX_IPC_MESSAGE: usize = 64 * 1024;
const PIPE_BUFFER: u32 = MAX_IPC_MESSAGE as u32;

const PIPE_ACCESS_DUPLEX: u32 = 0x0000_0003;
const FILE_FLAG_FIRST_PIPE_INSTANCE: u32 = 0x0008_0000;
const PIPE_TYPE_MESSAGE: u32 = 0x0000_0004;
const PIPE_READMODE_MESSAGE: u32 = 0x0000_0002;
const PIPE_WAIT: u32 = 0;
const PIPE_REJECT_REMOTE_CLIENTS: u32 = 0x0000_0008;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const OPEN_EXISTING: u32 = 0x0000_0003;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;
const ERROR_MORE_DATA: u32 = 234;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER_CLASS: u32 = 1;
const SDDL_REVISION_1: u32 = 1;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const SE_KERNEL_OBJECT: u32 = 6;
const ACL_SIZE_INFORMATION_CLASS: u32 = 2;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

const INVALID_HANDLE_VALUE: isize = -1;

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct AclSizeInformation {
    ace_count: u32,
    acl_bytes_in_use: u32,
    acl_bytes_free: u32,
}

#[repr(C)]
struct AceHeader {
    ace_type: u8,
    ace_flags: u8,
    ace_size: u16,
}

// The protocol/service decoders in this crate are platform-neutral and are
// fuzzed on Linux. Keep the native library dependency target-specific so those
// parser-only consumers do not ask a Unix linker for Windows system libraries.
#[cfg_attr(windows, link(name = "kernel32"))]
extern "system" {
    fn GetCurrentProcess() -> isize;
    fn GetCurrentProcessId() -> u32;
    fn ProcessIdToSessionId(dw_process_id: u32, p_session_id: *mut u32) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> u32;
    fn CreateNamedPipeW(
        lp_name: *const u16,
        dw_open_mode: u32,
        dw_pipe_mode: u32,
        n_max_instances: u32,
        n_out_buffer_size: u32,
        n_in_buffer_size: u32,
        n_default_time_out: u32,
        lp_security_attributes: *const SecurityAttributes,
    ) -> isize;
    fn ConnectNamedPipe(h_named_pipe: isize, lp_overlapped: *mut c_void) -> i32;
    fn DisconnectNamedPipe(h_named_pipe: isize) -> i32;
    fn WaitNamedPipeW(lp_named_pipe_name: *const u16, n_time_out: u32) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: isize,
    ) -> isize;
    fn ReadFile(
        h_file: isize,
        lp_buffer: *mut c_void,
        n_number_of_bytes_to_read: u32,
        lp_number_of_bytes_read: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        h_file: isize,
        lp_buffer: *const c_void,
        n_number_of_bytes_to_write: u32,
        lp_number_of_bytes_written: *mut u32,
        lp_overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(h_file: isize) -> i32;
    fn GetNamedPipeClientProcessId(h_named_pipe: isize, client_process_id: *mut u32) -> i32;
    fn GetNamedPipeServerProcessId(h_named_pipe: isize, server_process_id: *mut u32) -> i32;
    fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
}

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[cfg_attr(windows, link(name = "advapi32"))]
extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string_sd: *const u16,
        sd_revision: u32,
        security_descriptor: *mut *mut c_void,
        security_descriptor_size: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        security_descriptor: *mut c_void,
        requested_string_sd_revision: u32,
        security_information: u32,
        string_sd: *mut *mut u16,
        string_sd_len: *mut u32,
    ) -> i32;
    fn GetAclInformation(
        acl: *mut c_void,
        acl_information: *mut c_void,
        acl_information_length: u32,
        acl_information_class: u32,
    ) -> i32;
    fn GetAce(acl: *mut c_void, ace_index: u32, ace: *mut *mut c_void) -> i32;
    fn GetSecurityInfo(
        handle: isize,
        object_type: u32,
        security_info: u32,
        ppsid_owner: *mut *mut c_void,
        ppsid_group: *mut *mut c_void,
        ppdacl: *mut *mut c_void,
        ppsacl: *mut *mut c_void,
        ppsecurity_descriptor: *mut *mut c_void,
    ) -> u32;
    fn OpenProcessToken(
        process_handle: isize,
        desired_access: u32,
        token_handle: *mut isize,
    ) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcError {
    NoCurrentUserSid(String),
    Sddl(String),
    Pipe { context: &'static str, code: u32 },
    MessageTooLarge { len: usize, max: usize },
    PeerClosed,
    InvalidName,
    Wire(&'static str),
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IpcError::NoCurrentUserSid(s) => write!(f, "cannot resolve current user SID: {s}"),
            IpcError::Sddl(s) => write!(f, "SDDL error: {s}"),
            IpcError::Pipe { context, code } => {
                write!(f, "named pipe error in {context} (Win32 error {code})")
            }
            IpcError::MessageTooLarge { len, max } => {
                write!(f, "IPC message of {len} bytes exceeds max {max}")
            }
            IpcError::PeerClosed => write!(f, "pipe peer closed the connection"),
            IpcError::InvalidName => write!(f, "invalid pipe name"),
            IpcError::Wire(reason) => write!(f, "IPC wire protocol error: {reason}"),
        }
    }
}

impl std::error::Error for IpcError {}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn last_error(context: &'static str) -> IpcError {
    IpcError::Pipe {
        context,
        code: unsafe { GetLastError() },
    }
}

unsafe fn wide_ptr_to_string(ptr: *mut u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
        if len > 32_768 {
            break;
        }
    }
    let s = String::from_utf16_lossy(core::slice::from_raw_parts(ptr, len));
    LocalFree(ptr as *mut c_void);
    Some(s)
}

/// Current process id (`GetCurrentProcessId`).
pub fn current_process_id() -> u32 {
    unsafe { GetCurrentProcessId() }
}

/// Session id of an arbitrary process (`ProcessIdToSessionId`).
pub fn process_session_id(pid: u32) -> Result<u32, IpcError> {
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(pid, &mut sid) };
    if ok != 0 {
        Ok(sid)
    } else {
        Err(IpcError::Pipe {
            context: "ProcessIdToSessionId",
            code: unsafe { GetLastError() },
        })
    }
}

/// Current logon session id (`ProcessIdToSessionId`), defaulting to 0.
pub fn current_session_id() -> u32 {
    process_session_id(current_process_id()).unwrap_or(0)
}

/// Kernel-derived identity of an IPC peer process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: u32,
    pub session_id: u32,
    /// Canonical SID string (e.g. `S-1-5-21-...`) of the process token user.
    pub user_sid: String,
}

impl PeerIdentity {
    /// Resolve the identity of `pid` from its process token + session.
    pub fn of_process(pid: u32) -> Result<Self, IpcError> {
        let user_sid = process_user_sid(pid)?;
        let session_id = process_session_id(pid)?;
        Ok(Self {
            pid,
            session_id,
            user_sid,
        })
    }
}

/// Resolve the token user SID of any process (`OpenProcess` +
/// `OpenProcessToken` + `GetTokenInformation(TokenUser)`).
pub fn process_user_sid(pid: u32) -> Result<String, IpcError> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process == 0 {
            return Err(IpcError::Pipe {
                context: "OpenProcess",
                code: GetLastError(),
            });
        }
        let mut token: isize = 0;
        let opened = OpenProcessToken(process, TOKEN_QUERY, &mut token);
        CloseHandle(process);
        if opened == 0 {
            return Err(IpcError::Pipe {
                context: "OpenProcessToken(peer)",
                code: GetLastError(),
            });
        }
        let result = token_user_sid(token);
        CloseHandle(token);
        result
    }
}

unsafe fn token_user_sid(token: isize) -> Result<String, IpcError> {
    let mut needed = 0u32;
    // First call sizes the buffer.
    let _ = GetTokenInformation(
        token,
        TOKEN_USER_CLASS,
        core::ptr::null_mut(),
        0,
        &mut needed,
    );
    if needed == 0 || needed > 4096 {
        return Err(IpcError::NoCurrentUserSid(format!(
            "GetTokenInformation size failed ({})",
            GetLastError()
        )));
    }
    let mut buf = vec![0u8; needed as usize];
    if GetTokenInformation(
        token,
        TOKEN_USER_CLASS,
        buf.as_mut_ptr() as *mut c_void,
        needed,
        &mut needed,
    ) == 0
    {
        let code = GetLastError();
        return Err(IpcError::NoCurrentUserSid(format!(
            "GetTokenInformation failed ({code})"
        )));
    }
    let token_user = &*(buf.as_ptr() as *const SidAndAttributes);
    let mut sid_str: *mut u16 = core::ptr::null_mut();
    if ConvertSidToStringSidW(token_user.sid, &mut sid_str) == 0 {
        return Err(IpcError::NoCurrentUserSid(format!(
            "ConvertSidToStringSidW failed ({})",
            GetLastError()
        )));
    }
    wide_ptr_to_string(sid_str).ok_or_else(|| IpcError::NoCurrentUserSid("empty SID string".into()))
}

/// Resolve the current process user's SID string (e.g. `S-1-5-21-...`).
pub fn current_user_sid_string() -> Result<String, IpcError> {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(IpcError::NoCurrentUserSid(format!(
                "OpenProcessToken failed ({})",
                GetLastError()
            )));
        }
        let result = token_user_sid(token);
        CloseHandle(token);
        result
    }
}

fn validate_sid(sid: &str) -> Result<(), IpcError> {
    if !sid.starts_with("S-1-")
        || sid.len() > 184
        || !sid[4..].bytes().all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Err(IpcError::NoCurrentUserSid("malformed SID".into()));
    }
    Ok(())
}

/// Build the protected SDDL for DeskOmega private pipes granting `GENERIC_ALL`
/// to LocalSystem, Built-in Administrators and each allowed SID:
/// `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<sid>)...`.
pub fn pipe_sddl_for(sids: &[String]) -> Result<String, IpcError> {
    if sids.is_empty() {
        return Err(IpcError::NoCurrentUserSid("no allowed SIDs".into()));
    }
    let mut sddl = String::from("D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    for sid in sids {
        validate_sid(sid)?;
        let entry = format!("(A;;GA;;;{sid})");
        if !sddl.contains(&entry) {
            sddl.push_str(&entry);
        }
    }
    Ok(sddl)
}

/// Reject unsafe or weak DACL strings before creating a pipe.
fn validate_protected_sddl(sddl: &str) -> Result<(), IpcError> {
    if !sddl.starts_with("D:P(") || !sddl.ends_with(')') || sddl.len() > 1024 {
        return Err(IpcError::Sddl(
            "SDDL must be a protected DACL (D:P(...))".into(),
        ));
    }
    for forbidden in [";;;WD)", ";;;AN)", ";;;AU)", "NO_ACCESS_CONTROL"] {
        if sddl.contains(forbidden) {
            return Err(IpcError::Sddl(format!(
                "unsafe SDDL entry rejected: {forbidden}"
            )));
        }
    }
    Ok(())
}

/// Build the protected SDDL for DeskOmega private pipes:
/// `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<current-user-SID>)`.
pub fn pipe_sddl() -> Result<String, IpcError> {
    let user_sid = current_user_sid_string()?;
    pipe_sddl_for(&[user_sid])
}

/// Owned security descriptor + attributes used while creating a pipe.
struct PipeSecurity {
    sd: *mut c_void,
    attrs: SecurityAttributes,
}

impl PipeSecurity {
    fn from_sddl(sddl: &str) -> Result<Self, IpcError> {
        validate_protected_sddl(sddl)?;
        let wide = to_wide(sddl);
        let mut sd: *mut c_void = core::ptr::null_mut();
        let mut size = 0u32;
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut size,
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(IpcError::Sddl(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed ({})",
                unsafe { GetLastError() }
            )));
        }
        let attrs = SecurityAttributes {
            n_length: core::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };
        Ok(Self { sd, attrs })
    }

    fn as_ptr(&self) -> *const SecurityAttributes {
        &self.attrs
    }
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe {
                LocalFree(self.sd);
            }
        }
    }
}

fn validate_pipe_suffix(suffix: &str) -> Result<(), IpcError> {
    if suffix.is_empty()
        || suffix.len() > 64
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::InvalidName);
    }
    Ok(())
}

/// Session-scoped pipe name: `\\.\pipe\deskomega-<session>-<suffix>`.
pub fn session_pipe_name(suffix: &str) -> Result<String, IpcError> {
    validate_pipe_suffix(suffix)?;
    Ok(format!(
        r"\\.\pipe\deskomega-{}-{}",
        current_session_id(),
        suffix
    ))
}

/// Machine-wide service pipe name: `\\.\pipe\deskomega-svc-<suffix>`.
///
/// Used for the Session 0 system service <-> user-session agent channel (the
/// service and interactive agents live in different sessions, so the pipe
/// cannot be session-scoped; access is constrained by the protected DACL plus
/// explicit SID/session peer authorization).
pub fn service_pipe_name(suffix: &str) -> Result<String, IpcError> {
    validate_pipe_suffix(suffix)?;
    Ok(format!(r"\\.\pipe\deskomega-svc-{suffix}"))
}

/// Listening end of a message-mode named pipe.
pub struct PipeServer {
    handle: isize,
    name: String,
    sddl: String,
}

impl PipeServer {
    /// Create the first instance of a duplex message-mode pipe with a
    /// protected DACL granting only SYSTEM, Administrators and the current user.
    pub fn bind(pipe_name: &str) -> Result<Self, IpcError> {
        let sddl = pipe_sddl()?;
        Self::create(pipe_name, &sddl)
    }

    /// Create the first instance of a duplex message-mode pipe with an
    /// explicit protected SDDL. The SDDL must be `D:P(...)` and must not grant
    /// Everyone, Anonymous or Authenticated Users (rejected before creation).
    pub fn bind_with_sddl(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
        let _ = PipeSecurity::from_sddl(sddl)?;
        Self::create(pipe_name, sddl)
    }

    fn create(pipe_name: &str, sddl: &str) -> Result<Self, IpcError> {
        if pipe_name.is_empty() || pipe_name.len() > 200 {
            return Err(IpcError::InvalidName);
        }
        let security = PipeSecurity::from_sddl(sddl)?;
        let sddl = sddl.to_string();
        let wide = to_wide(pipe_name);
        let open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE;
        let pipe_mode =
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let handle = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                open_mode,
                pipe_mode,
                // Single instance for the MVP control channel.
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                security.as_ptr(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return Err(last_error("CreateNamedPipeW"));
        }
        Ok(Self {
            handle,
            name: pipe_name.to_string(),
            sddl,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The SDDL string requested for this pipe.
    pub fn sddl(&self) -> &str {
        &self.sddl
    }

    /// Block until a client connects. Returns the server side connection.
    pub fn accept(&self) -> Result<PipeConnection, IpcError> {
        let ok = unsafe { ConnectNamedPipe(self.handle, core::ptr::null_mut()) };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            // ERROR_PIPE_CONNECTED (535): client connected before ConnectNamedPipe.
            if code != 535 {
                return Err(IpcError::Pipe {
                    context: "ConnectNamedPipe",
                    code,
                });
            }
        }
        Ok(PipeConnection {
            handle: self.handle,
            owns_disconnect: true,
        })
    }

    /// Read back the DACL applied to the live pipe handle as SDDL.
    pub fn active_dacl_sddl(&self) -> Result<String, IpcError> {
        unsafe {
            let mut sd: *mut c_void = core::ptr::null_mut();
            let err = GetSecurityInfo(
                self.handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut sd,
            );
            if err != 0 || sd.is_null() {
                return Err(IpcError::Pipe {
                    context: "GetSecurityInfo",
                    code: err,
                });
            }
            let mut sddl_ptr: *mut u16 = core::ptr::null_mut();
            let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                core::ptr::null_mut(),
            );
            let result = if ok == 0 {
                Err(last_error(
                    "ConvertSecurityDescriptorToStringSecurityDescriptorW",
                ))
            } else {
                wide_ptr_to_string(sddl_ptr).ok_or(IpcError::PeerClosed)
            };
            LocalFree(sd);
            result
        }
    }

    /// Check the live DACL by its actual ACE SID values rather than SDDL text.
    /// Windows may format a well-known user SID (for example local RID 500) as
    /// an SDDL alias such as `LA`, so string matching can misidentify a valid ACE.
    pub fn active_dacl_contains_sid(&self, expected_sid: &str) -> Result<bool, IpcError> {
        validate_sid(expected_sid)?;
        unsafe {
            let mut dacl: *mut c_void = core::ptr::null_mut();
            let mut sd: *mut c_void = core::ptr::null_mut();
            let err = GetSecurityInfo(
                self.handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &mut dacl,
                core::ptr::null_mut(),
                &mut sd,
            );
            if err != 0 || sd.is_null() {
                return Err(IpcError::Pipe {
                    context: "GetSecurityInfo",
                    code: err,
                });
            }

            let result: Result<bool, IpcError> = (|| {
                if dacl.is_null() {
                    return Ok(false);
                }
                let mut acl_info = AclSizeInformation {
                    ace_count: 0,
                    acl_bytes_in_use: 0,
                    acl_bytes_free: 0,
                };
                if GetAclInformation(
                    dacl,
                    &mut acl_info as *mut AclSizeInformation as *mut c_void,
                    core::mem::size_of::<AclSizeInformation>() as u32,
                    ACL_SIZE_INFORMATION_CLASS,
                ) == 0
                {
                    return Err(last_error("GetAclInformation"));
                }
                for index in 0..acl_info.ace_count {
                    let mut ace: *mut c_void = core::ptr::null_mut();
                    if GetAce(dacl, index, &mut ace) == 0 || ace.is_null() {
                        return Err(last_error("GetAce"));
                    }
                    let header = &*(ace as *const AceHeader);
                    if header.ace_type != ACCESS_ALLOWED_ACE_TYPE {
                        continue;
                    }
                    // ACCESS_ALLOWED_ACE is ACE_HEADER + ACCESS_MASK + SID.
                    let sid_ptr = (ace as *const u8)
                        .add(core::mem::size_of::<AceHeader>() + core::mem::size_of::<u32>())
                        as *mut c_void;
                    let mut sid_text: *mut u16 = core::ptr::null_mut();
                    if ConvertSidToStringSidW(sid_ptr, &mut sid_text) == 0 {
                        return Err(last_error("ConvertSidToStringSidW(ACE)"));
                    }
                    let actual_sid = wide_ptr_to_string(sid_text).ok_or(IpcError::PeerClosed)?;
                    if actual_sid.eq_ignore_ascii_case(expected_sid) {
                        return Ok(true);
                    }
                }
                Ok(false)
            })();
            LocalFree(sd);
            result
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

/// Connected end of the named pipe (client or accepted server side).
pub struct PipeConnection {
    handle: isize,
    owns_disconnect: bool,
}

// The handle is a plain kernel object handle; `&mut self` prevents concurrent
// reads/writes on the same connection.
unsafe impl Send for PipeConnection {}

impl PipeConnection {
    /// Connect to an existing DeskOmega pipe with the same restricted DACL.
    /// Retries while the pipe is busy up to `timeout_ms`.
    pub fn connect(pipe_name: &str, timeout_ms: u32) -> Result<Self, IpcError> {
        let sddl = pipe_sddl()?;
        let security = PipeSecurity::from_sddl(&sddl)?;
        let wide = to_wide(pipe_name);
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
        loop {
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    security.as_ptr(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    0,
                )
            };
            if handle != INVALID_HANDLE_VALUE && handle != 0 {
                return Ok(Self {
                    handle,
                    owns_disconnect: false,
                });
            }
            let code = unsafe { GetLastError() };
            let retryable = code == ERROR_PIPE_BUSY || code == ERROR_FILE_NOT_FOUND;
            if !retryable || std::time::Instant::now() >= deadline {
                return Err(IpcError::Pipe {
                    context: "CreateFileW",
                    code,
                });
            }
            let wait = 20u32;
            unsafe {
                WaitNamedPipeW(wide.as_ptr(), wait);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Kernel-derived identity of the process on the other end of the pipe.
    ///
    /// * server side (returned by [`PipeServer::accept`]) → client process via
    ///   `GetNamedPipeClientProcessId`;
    /// * client side (returned by [`PipeConnection::connect`]) → server
    ///   process via `GetNamedPipeServerProcessId`.
    pub fn peer_identity(&self) -> Result<PeerIdentity, IpcError> {
        let mut pid = 0u32;
        let ok = unsafe {
            if self.owns_disconnect {
                GetNamedPipeClientProcessId(self.handle, &mut pid)
            } else {
                GetNamedPipeServerProcessId(self.handle, &mut pid)
            }
        };
        if ok == 0 || pid == 0 {
            return Err(last_error(if self.owns_disconnect {
                "GetNamedPipeClientProcessId"
            } else {
                "GetNamedPipeServerProcessId"
            }));
        }
        PeerIdentity::of_process(pid)
    }

    /// Write one complete message (rejects payloads above `MAX_IPC_MESSAGE`).
    pub fn write_message(&mut self, message: &[u8]) -> Result<(), IpcError> {
        if message.len() > MAX_IPC_MESSAGE {
            return Err(IpcError::MessageTooLarge {
                len: message.len(),
                max: MAX_IPC_MESSAGE,
            });
        }
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                self.handle,
                message.as_ptr() as *const c_void,
                message.len() as u32,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("WriteFile"));
        }
        if written as usize != message.len() {
            return Err(IpcError::Pipe {
                context: "WriteFile(short write)",
                code: 0,
            });
        }
        Ok(())
    }

    /// Read one complete message into a bounded buffer.
    pub fn read_message(&mut self) -> Result<Vec<u8>, IpcError> {
        let mut buf = vec![0u8; MAX_IPC_MESSAGE];
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut read,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_MORE_DATA {
                return Err(IpcError::MessageTooLarge {
                    len: MAX_IPC_MESSAGE + 1,
                    max: MAX_IPC_MESSAGE,
                });
            }
            return Err(IpcError::Pipe {
                context: "ReadFile",
                code,
            });
        }
        buf.truncate(read as usize);
        Ok(buf)
    }
}

impl Drop for PipeConnection {
    fn drop(&mut self) {
        if self.handle != 0 && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                if self.owns_disconnect {
                    let _ = FlushFileBuffers(self.handle);
                    let _ = DisconnectNamedPipe(self.handle);
                } else {
                    CloseHandle(self.handle);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    #[test]
    fn current_user_sid_is_resolved_and_denies_everyone() {
        let sid = current_user_sid_string().unwrap();
        assert!(sid.starts_with("S-1-"));
        let sddl = pipe_sddl().unwrap();
        assert!(sddl.starts_with("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{sid})")));
        assert!(!sddl.contains(";;;WD)"), "must not grant Everyone");
        assert!(!sddl.contains(";;;AN)"), "must not grant Anonymous");
        assert!(
            !sddl.contains(";;;AU)"),
            "must not grant Authenticated Users"
        );
        assert!(!sddl.contains("NO_ACCESS_CONTROL"));
    }

    #[test]
    fn session_pipe_name_validation() {
        let name = session_pipe_name("control-1").unwrap();
        assert!(name.starts_with(r"\\.\pipe\deskomega-"));
        assert!(name.ends_with("-control-1"));
        assert!(session_pipe_name("").is_err());
        assert!(session_pipe_name("bad/name").is_err());
        assert!(session_pipe_name("a b").is_err());
    }

    #[test]
    fn acl_pipe_roundtrips_bounded_messages() {
        let name = session_pipe_name(&format!("test-{}", std::process::id())).unwrap();
        let server = PipeServer::bind(&name).unwrap();

        // Verify the live DACL contains the protected flag and current user.
        let active = server.active_dacl_sddl().unwrap();
        let sid = current_user_sid_string().unwrap();
        assert!(
            server.active_dacl_contains_sid(&sid).unwrap(),
            "live DACL does not contain the current user's SID {sid}: {active}"
        );
        assert!(active.contains("SY"), "live DACL missing SYSTEM: {active}");
        assert!(
            active.contains("BA"),
            "live DACL missing Administrators: {active}"
        );
        assert!(
            !active.contains("WD"),
            "live DACL grants Everyone: {active}"
        );

        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let client_name = name.clone();
        let client = thread::spawn(move || {
            let mut conn = PipeConnection::connect(&client_name, 2000).unwrap();
            conn.write_message(b"hello-acl-pipe").unwrap();
            let reply = conn.read_message().unwrap();
            tx.send(reply).unwrap();
        });

        let mut srv = server.accept().unwrap();
        let msg = srv.read_message().unwrap();
        assert_eq!(msg, b"hello-acl-pipe");
        srv.write_message(b"ack").unwrap();
        drop(srv);
        let reply = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        assert_eq!(reply, b"ack");
        client.join().unwrap();
    }

    #[test]
    fn oversized_message_rejected_before_write() {
        let name = session_pipe_name(&format!("big-{}", std::process::id())).unwrap();
        let server = PipeServer::bind(&name).unwrap();
        let (tx, rx) = mpsc::channel::<()>();
        let client_name = name.clone();
        let client = thread::spawn(move || {
            let mut conn = PipeConnection::connect(&client_name, 2000).unwrap();
            let err = conn
                .write_message(&vec![0u8; MAX_IPC_MESSAGE + 1])
                .unwrap_err();
            assert!(matches!(err, IpcError::MessageTooLarge { .. }));
            tx.send(()).unwrap();
        });
        let _srv = server.accept().unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        client.join().unwrap();
    }

    #[test]
    fn second_server_instance_cannot_hijack_pipe() {
        let name = session_pipe_name(&format!("dup-{}", std::process::id())).unwrap();
        let _first = PipeServer::bind(&name).unwrap();
        // FILE_FLAG_FIRST_PIPE_INSTANCE should prevent a second listener.
        assert!(PipeServer::bind(&name).is_err());
    }

    #[test]
    fn service_pipe_name_is_machine_wide_and_validated() {
        let name = service_pipe_name("service").unwrap();
        assert_eq!(name, r"\\.\pipe\deskomega-svc-service");
        assert!(service_pipe_name("").is_err());
        assert!(service_pipe_name("bad/name").is_err());
        assert!(service_pipe_name("a b").is_err());
    }

    #[test]
    fn protected_sddl_builder_rejects_weak_dacls() {
        let sid = current_user_sid_string().unwrap();
        let sddl = pipe_sddl_for(std::slice::from_ref(&sid)).unwrap();
        assert!(sddl.starts_with("D:P(A;;GA;;;SY)(A;;GA;;;BA)"));
        assert!(sddl.contains(&format!("(A;;GA;;;{sid})")));

        // Duplicate SIDs collapse to one ACE.
        let dup = pipe_sddl_for(&[sid.clone(), sid.clone()]).unwrap();
        assert_eq!(dup.matches(&format!("(A;;GA;;;{sid})")).count(), 1);

        assert!(pipe_sddl_for(&[]).is_err());
        assert!(pipe_sddl_for(&["S-1-5-18)".into()]).is_err());
        assert!(pipe_sddl_for(&["not-a-sid".into()]).is_err());

        let name = service_pipe_name(&format!("sddl-{}", std::process::id())).unwrap();
        for weak in [
            "D:P(A;;GA;;;WD)",
            "D:P(A;;GA;;;AN)",
            "D:P(A;;GA;;;AU)",
            "D:(A;;GA;;;SY)",
            "D:P(A;;GA;;;SY)(A;;GA;;;WD)",
            "NO_ACCESS_CONTROL",
        ] {
            assert!(
                PipeServer::bind_with_sddl(&name, weak).is_err(),
                "weak SDDL must be rejected: {weak}"
            );
        }
        // Explicit SDDL with an additional allowed SID is accepted.
        let extra = pipe_sddl_for(&[sid, "S-1-5-18".into()]).unwrap();
        let server = PipeServer::bind_with_sddl(&name, &extra).unwrap();
        assert_eq!(server.sddl(), extra);
    }

    #[test]
    fn peer_identity_is_kernel_derived_and_unauthorized_peer_rejected() {
        use crate::wire::{decode_request, encode_response, send_response, WireStatus};
        use crate::PeerPolicy;

        let name = service_pipe_name(&format!("peer-{}", std::process::id())).unwrap();
        let server = PipeServer::bind(&name).unwrap();
        let (tx, rx) = mpsc::channel::<WireStatus>();
        let client_name = name.clone();
        let client = thread::spawn(move || {
            let mut conn = PipeConnection::connect(&client_name, 2000).unwrap();
            // Client can also inspect the server's kernel identity.
            let server_peer = conn.peer_identity().unwrap();
            assert_eq!(server_peer.pid, std::process::id());
            assert!(server_peer.user_sid.starts_with("S-1-"));
            conn.write_message(&crate::wire::encode_request(1, 9, b"").unwrap())
                .unwrap();
            let reply = crate::wire::recv_response(&mut conn).unwrap();
            assert_eq!(reply.request_id, 9);
            tx.send(reply.status).unwrap();
        });

        let mut srv = server.accept().unwrap();
        let peer = srv.peer_identity().unwrap();
        assert_eq!(peer.pid, std::process::id());
        assert_eq!(peer.session_id, current_session_id());
        assert_eq!(peer.user_sid, current_user_sid_string().unwrap());

        // Policy that only allows a different SID must reject the real peer.
        let policy = PeerPolicy::new(
            vec!["S-1-5-21-0-0-0-424242".into()],
            vec![peer.session_id],
            false,
        );
        let rejection = policy.authorize(&peer).unwrap_err();
        // Frame is bounded/decoded before granting anything.
        let frame = srv.read_message().unwrap();
        let req = decode_request(&frame).unwrap();
        assert_eq!(req.op, 1);
        let body = format!("unauthorized: {rejection}").into_bytes();
        send_response(&mut srv, WireStatus::Unauthorized, req.request_id, &body).unwrap();
        drop(srv);
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
            WireStatus::Unauthorized
        );
        client.join().unwrap();

        // Positive control: owner policy accepts this process.
        let owner = PeerPolicy::owner_only().unwrap();
        assert!(owner.authorize(&peer).is_ok());
        let _ = encode_response(WireStatus::Ok, 0, b"");
    }
}
