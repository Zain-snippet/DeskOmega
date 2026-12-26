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

#[link(name = "kernel32")]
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
}

#[link(name = "advapi32")]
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
    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize)
        -> i32;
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

/// Current logon session id (`ProcessIdToSessionId`), defaulting to 0.
pub fn current_session_id() -> u32 {
    let mut sid = 0u32;
    let ok = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut sid) };
    if ok != 0 {
        sid
    } else {
        0
    }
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
        let mut needed = 0u32;
        // First call sizes the buffer.
        let _ = GetTokenInformation(token, TOKEN_USER_CLASS, core::ptr::null_mut(), 0, &mut needed);
        if needed == 0 || needed > 4096 {
            CloseHandle(token);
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
            CloseHandle(token);
            return Err(IpcError::NoCurrentUserSid(format!(
                "GetTokenInformation failed ({code})"
            )));
        }
        CloseHandle(token);
        let token_user = &*(buf.as_ptr() as *const SidAndAttributes);
        let mut sid_str: *mut u16 = core::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.sid, &mut sid_str) == 0 {
            return Err(IpcError::NoCurrentUserSid(format!(
                "ConvertSidToStringSidW failed ({})",
                GetLastError()
            )));
        }
        wide_ptr_to_string(sid_str)
            .ok_or_else(|| IpcError::NoCurrentUserSid("empty SID string".into()))
    }
}

/// Build the protected SDDL for DeskOmega private pipes:
/// `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<current-user-SID>)`.
pub fn pipe_sddl() -> Result<String, IpcError> {
    let user_sid = current_user_sid_string()?;
    if !user_sid.starts_with("S-1-") || user_sid.contains('(') || user_sid.contains(')') {
        return Err(IpcError::NoCurrentUserSid("malformed SID".into()));
    }
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})"
    ))
}

/// Owned security descriptor + attributes used while creating a pipe.
struct PipeSecurity {
    sd: *mut c_void,
    attrs: SecurityAttributes,
}

impl PipeSecurity {
    fn new() -> Result<Self, IpcError> {
        let sddl = pipe_sddl()?;
        let wide = to_wide(&sddl);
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

/// Session-scoped pipe name: `\\.\pipe\deskomega-<session>-<suffix>`.
pub fn session_pipe_name(suffix: &str) -> Result<String, IpcError> {
    if suffix.is_empty()
        || suffix.len() > 64
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(IpcError::InvalidName);
    }
    Ok(format!(
        r"\\.\pipe\deskomega-{}-{}",
        current_session_id(),
        suffix
    ))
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
        if pipe_name.is_empty() || pipe_name.len() > 200 {
            return Err(IpcError::InvalidName);
        }
        let security = PipeSecurity::new()?;
        let sddl = pipe_sddl()?;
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
                wide_ptr_to_string(sddl_ptr)
                    .ok_or(IpcError::PeerClosed)
            };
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
        let security = PipeSecurity::new()?;
        let wide = to_wide(pipe_name);
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms as u64);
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
        assert!(!sddl.contains(";;;AU)"), "must not grant Authenticated Users");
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
        assert!(active.contains(&sid), "live DACL missing user SID: {active}");
        assert!(active.contains("SY"), "live DACL missing SYSTEM: {active}");
        assert!(active.contains("BA"), "live DACL missing Administrators: {active}");
        assert!(!active.contains("WD"), "live DACL grants Everyone: {active}");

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
}
