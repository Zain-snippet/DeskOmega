#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("DeskOmega Setup is a Windows-only installer.");
}

#[cfg(windows)]
mod windows_setup {
    use std::{
        ffi::{OsStr, OsString},
        fs::{self, OpenOptions},
        io::Write,
        mem,
        os::windows::{
            ffi::{OsStrExt, OsStringExt},
            process::CommandExt,
        },
        path::{Path, PathBuf},
        process::{Command, ExitStatus, Output, Stdio},
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    include!(concat!(env!("OUT_DIR"), "/payload.rs"));

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SW_SHOWNORMAL: i32 = 1;
    const MB_OK: u32 = 0;
    const MB_ICONERROR: u32 = 0x10;
    const MB_ICONINFORMATION: u32 = 0x40;
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    const WM_CLOSE: u32 = 0x0010;
    const SERVICE_NAME: &str = "DeskOmegaSystemService";
    const SC_MANAGER_CONNECT: u32 = 0x0001;
    const SERVICE_QUERY_STATUS: u32 = 0x0004;
    const SERVICE_STOP: u32 = 0x0020;
    const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
    const SERVICE_STOPPED: u32 = 0x0000_0001;
    const SC_STATUS_PROCESS_INFO: i32 = 0;
    const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
    const ERROR_SERVICE_MARKED_FOR_DELETE: u32 = 1072;
    const DELETE_SERVICE_ACCESS: u32 = 0x0001_0000;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const WAIT_OBJECT_0: u32 = 0;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    struct ServiceStatusProcess {
        dw_service_type: u32,
        dw_current_state: u32,
        dw_controls_accepted: u32,
        dw_win32_exit_code: u32,
        dw_service_specific_exit_code: u32,
        dw_check_point: u32,
        dw_wait_hint: u32,
        dw_process_id: u32,
        dw_service_flags: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
        fn IsWindow(hwnd: isize) -> i32;
        fn PostMessageW(hwnd: isize, message: u32, wparam: usize, lparam: isize) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show: i32,
        ) -> isize;
        fn IsUserAnAdmin() -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> isize;
        fn Process32FirstW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: isize, entry: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn QueryFullProcessImageNameW(
            process: isize,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn GetExitCodeProcess(process: isize, exit_code: *mut u32) -> i32;
        fn WaitForSingleObject(handle: isize, milliseconds: u32) -> u32;
        fn CloseHandle(object: isize) -> i32;
        fn GetLastError() -> u32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenSCManagerW(
            machine_name: *const u16,
            database_name: *const u16,
            desired_access: u32,
        ) -> isize;
        fn OpenServiceW(sc_manager: isize, service_name: *const u16, desired_access: u32) -> isize;
        fn ControlService(service: isize, control: u32, service_status: *mut u8) -> i32;
        fn DeleteService(service: isize) -> i32;
        fn QueryServiceStatusEx(
            service: isize,
            info_level: i32,
            buffer: *mut u8,
            buffer_size: u32,
            bytes_needed: *mut u32,
        ) -> i32;
        fn CloseServiceHandle(service: isize) -> i32;
    }

    fn wide(value: &str) -> Vec<u16> {
        OsStr::new(value).encode_wide().chain(Some(0)).collect()
    }

    fn message(text: &str, error: bool) {
        let title = wide("DeskOmega Setup");
        let text = wide(text);
        unsafe {
            MessageBoxW(
                0,
                text.as_ptr(),
                title.as_ptr(),
                MB_OK
                    | if error {
                        MB_ICONERROR
                    } else {
                        MB_ICONINFORMATION
                    },
            );
        }
    }

    fn setup_log_path() -> PathBuf {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("DeskOmega")
            .join("setup.log")
    }

    fn log_event(message: &str) {
        let path = setup_log_path();
        if let Some(parent) = path.parent() {
            if fs::create_dir_all(parent).is_err() {
                return;
            }
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
            let ts_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let _ = writeln!(file, "[{ts_ms}] {message}");
        }
    }

    fn describe_command(program: &str, args: &[&OsStr]) -> String {
        let mut parts = vec![format!("{program:?}")];
        for arg in args {
            parts.push(format!("{:?}", arg.to_string_lossy()));
        }
        parts.join(" ")
    }

    fn trim_output(bytes: &[u8]) -> String {
        const LIMIT: usize = 4000;
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.trim();
        if trimmed.len() <= LIMIT {
            return trimmed.to_string();
        }
        let mut end = LIMIT;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...[truncated]", &trimmed[..end])
    }

    fn run_output(program: &str, args: &[&OsStr]) -> Result<Output, String> {
        let command = describe_command(program, args);
        log_event(&format!("run: {command}"));
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| {
                let error = format!("Could not start {program}: {e}");
                log_event(&format!("FAILED {command}: {error}"));
                error
            })?;
        log_event(&format!(
            "result: {} stdout={:?} stderr={:?}",
            output.status,
            trim_output(&output.stdout),
            trim_output(&output.stderr)
        ));
        Ok(output)
    }

    fn run_hidden(program: &str, args: &[&OsStr]) -> Result<ExitStatus, String> {
        run_output(program, args).map(|output| output.status)
    }

    fn command_failure(program: &str, output: &Output, step: &str) -> String {
        let stderr = trim_output(&output.stderr);
        let stdout = trim_output(&output.stdout);
        let mut detail = format!("{step}: {program} failed ({})", output.status);
        if !stderr.is_empty() {
            detail.push_str("\n\n");
            detail.push_str(&stderr);
        }
        if !stdout.is_empty() {
            detail.push_str("\n\n");
            detail.push_str(&stdout);
        }
        detail
    }

    fn run_checked(program: &str, args: &[&OsStr], step: &str) -> Result<(), String> {
        let output = run_output(program, args)?;
        if output.status.success() {
            return Ok(());
        }
        let detail = command_failure(program, &output, step);
        log_event(&format!("STEP FAILED: {detail}"));
        Err(detail)
    }

    fn reset_inherited_acl(data: &Path) -> Result<(), String> {
        // `icacls /inheritance:r /grant:r ...(OI)(CI)... /T` silently leaves
        // existing leaf files with an empty DACL on Windows. Apply the
        // protected inheritable DACL to the folder root first, then reset
        // every child subtree so all files and folders inherit it cleanly.
        let entries =
            fs::read_dir(data).map_err(|e| format!("Cannot read {}: {e}", data.display()))?;
        for entry in entries {
            let path = entry
                .map_err(|e| format!("Cannot enumerate {}: {e}", data.display()))?
                .path();
            let path_os = path.as_os_str();
            let reset_args = [
                path_os,
                OsStr::new("/reset"),
                OsStr::new("/T"),
                OsStr::new("/C"),
            ];
            let output = run_output("icacls.exe", &reset_args)?;
            if output.status.success() {
                continue;
            }
            log_event(&format!(
                "icacls reset failed for {}; taking ownership and retrying",
                path.display()
            ));
            let mut takeown_args: Vec<&OsStr> = vec![OsStr::new("/F"), path_os, OsStr::new("/A")];
            if path.is_dir() {
                takeown_args.extend([OsStr::new("/R"), OsStr::new("/D"), OsStr::new("Y")]);
            }
            let _ = run_output("takeown.exe", &takeown_args);
            let retry = run_output("icacls.exe", &reset_args)?;
            if !retry.status.success() {
                let detail = command_failure(
                    "icacls.exe",
                    &retry,
                    "Could not repair DeskOmega data folder permissions",
                );
                log_event(&format!("STEP FAILED: {detail}"));
                return Err(detail);
            }
        }
        Ok(())
    }

    fn admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn relaunch_elevated(arg: &str) -> Result<(), String> {
        let exe =
            std::env::current_exe().map_err(|e| format!("Cannot locate setup executable: {e}"))?;
        let exe = wide(&exe.to_string_lossy());
        let params = wide(arg);
        let op = wide("runas");
        let result = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                exe.as_ptr(),
                params.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if result <= 32 {
            Err("Administrator permission is required to install DeskOmega. The setup was not elevated.".into())
        } else {
            Ok(())
        }
    }

    fn install_dir() -> Result<PathBuf, String> {
        let root = std::env::var_os("ProgramFiles")
            .or_else(|| std::env::var_os("ProgramW6432"))
            .ok_or_else(|| "Windows did not provide the Program Files directory.".to_string())?;
        Ok(PathBuf::from(root).join("DeskOmega"))
    }

    fn data_dir() -> Result<PathBuf, String> {
        let root = std::env::var_os("ProgramData")
            .ok_or_else(|| "Windows did not provide the ProgramData directory.".to_string())?;
        Ok(PathBuf::from(root).join("DeskOmega"))
    }

    fn quote_ps(path: &Path) -> String {
        path.to_string_lossy().replace('\'', "''")
    }

    fn install_shortcut(app: &Path) -> Result<(), String> {
        let start = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .ok_or_else(|| "ProgramData is not set.".to_string())?
            .join(r"Microsoft\Windows\Start Menu\Programs\DeskOmega.lnk");
        if let Some(parent) = start.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Cannot create Start Menu shortcut folder: {e}"))?;
        }
        let script = format!(
            "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('{}');$s.TargetPath='{}';$s.WorkingDirectory='{}';$s.Description='Remote desktop';$s.Save()",
            quote_ps(&start), quote_ps(app), quote_ps(app.parent().unwrap_or_else(|| Path::new(".")))
        );
        run_checked(
            "powershell.exe",
            &[
                OsStr::new("-NoProfile"),
                OsStr::new("-NonInteractive"),
                OsStr::new("-ExecutionPolicy"),
                OsStr::new("Bypass"),
                OsStr::new("-Command"),
                OsStr::new(&script),
            ],
            "Could not create the Start Menu shortcut",
        )
    }

    fn install_uninstall_entry(dir: &Path) -> Result<(), String> {
        let helper = dir.join("DeskOmegaSetup.exe");
        let exe =
            std::env::current_exe().map_err(|e| format!("Cannot locate setup executable: {e}"))?;
        if normalized_path(&exe) != normalized_path(&helper) {
            copy_replacing(&exe, &helper)
                .map_err(|e| format!("Could not install maintenance helper: {e}"))?;
        }
        let key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\DeskOmega";
        let uninstall = format!("\"{}\" --uninstall", helper.display());
        let install = dir.to_string_lossy().into_owned();
        for (name, value) in [
            ("DisplayName", "DeskOmega".to_string()),
            ("DisplayVersion", env!("CARGO_PKG_VERSION").to_string()),
            ("Publisher", "DeskOmega".to_string()),
            ("InstallLocation", install),
            ("UninstallString", uninstall),
        ] {
            run_checked(
                "reg.exe",
                &[
                    OsStr::new("add"),
                    OsStr::new(key),
                    OsStr::new("/v"),
                    OsStr::new(name),
                    OsStr::new("/t"),
                    OsStr::new("REG_SZ"),
                    OsStr::new("/d"),
                    OsStr::new(&value),
                    OsStr::new("/f"),
                ],
                "Could not register the DeskOmega uninstall entry",
            )?;
        }
        Ok(())
    }

    fn normalized_path(path: &Path) -> String {
        let mut normalized = path.to_string_lossy().replace('/', "\\").to_lowercase();
        while normalized.len() > 3 && normalized.ends_with('\\') {
            normalized.pop();
        }
        normalized
    }

    fn path_is_within_dir(path: &Path, dir: &Path) -> bool {
        let dir = normalized_path(dir);
        let path = normalized_path(path);
        let prefix = if dir.ends_with('\\') {
            dir
        } else {
            format!("{dir}\\")
        };
        path.starts_with(&prefix)
    }

    fn temp_sibling_path(target: &Path) -> Result<PathBuf, String> {
        let parent = target
            .parent()
            .ok_or_else(|| format!("Invalid file path: {}", target.display()))?;
        let name = target
            .file_name()
            .ok_or_else(|| format!("Invalid file path: {}", target.display()))?;
        Ok(parent.join(format!(
            ".{}.deskomega-new-{}",
            name.to_string_lossy(),
            std::process::id()
        )))
    }

    fn move_into_place(temp: &Path, target: &Path) -> Result<(), String> {
        let temp_w: Vec<u16> = temp.as_os_str().encode_wide().chain(Some(0)).collect();
        let target_w: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let ok = unsafe {
                MoveFileExW(
                    temp_w.as_ptr(),
                    target_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            if Instant::now() >= deadline {
                return Err(format!("Could not replace {}: {error}", target.display()));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }

    fn write_replacing(target: &Path, bytes: &[u8]) -> Result<(), String> {
        let temp = temp_sibling_path(target)?;
        if let Err(error) = fs::write(&temp, bytes) {
            let _ = fs::remove_file(&temp);
            return Err(format!("Cannot stage {}: {error}", target.display()));
        }
        if let Err(error) = move_into_place(&temp, target) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        Ok(())
    }

    fn copy_replacing(source: &Path, target: &Path) -> Result<(), String> {
        let temp = temp_sibling_path(target)?;
        if let Err(error) = fs::copy(source, &temp) {
            let _ = fs::remove_file(&temp);
            return Err(format!(
                "Cannot stage {} from {}: {error}",
                target.display(),
                source.display()
            ));
        }
        if let Err(error) = move_into_place(&temp, target) {
            let _ = fs::remove_file(&temp);
            return Err(error);
        }
        Ok(())
    }

    fn process_is_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return false;
        }
        let mut exit_code = 0u32;
        let ok = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe { CloseHandle(handle) };
        ok != 0 && exit_code == STILL_ACTIVE
    }

    fn process_image_path(pid: u32) -> Option<PathBuf> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return None;
        }
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size) };
        unsafe { CloseHandle(handle) };
        if ok == 0 || size == 0 {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buffer[..size as usize])))
    }

    fn terminate_process(pid: u32) -> bool {
        if pid == 0 || pid == std::process::id() {
            return false;
        }
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        };
        if handle == 0 {
            return !process_is_alive(pid);
        }
        let _ = unsafe { TerminateProcess(handle, 1) };
        let wait = unsafe { WaitForSingleObject(handle, 3000) };
        let mut exit_code = 0u32;
        let queried = unsafe { GetExitCodeProcess(handle, &mut exit_code) };
        unsafe { CloseHandle(handle) };
        wait == WAIT_OBJECT_0 || (queried != 0 && exit_code != STILL_ACTIVE)
    }

    fn owned_process_ids(install_dir: &Path, include_service: bool) -> Vec<u32> {
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot == INVALID_HANDLE_VALUE {
            log_event(&format!(
                "CreateToolhelp32Snapshot failed (win32 error {})",
                unsafe { GetLastError() }
            ));
            return Vec::new();
        }
        let current = std::process::id();
        let mut ids = Vec::new();
        let mut entry: ProcessEntry32W = unsafe { mem::zeroed() };
        entry.dw_size = mem::size_of::<ProcessEntry32W>() as u32;
        let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
        while more {
            let pid = entry.th32_process_id;
            if pid != 0 && pid != current {
                if let Some(path) = process_image_path(pid) {
                    let is_service = path.file_name().is_some_and(|name| {
                        name.to_string_lossy()
                            .eq_ignore_ascii_case("system_service.exe")
                    });
                    if path_is_within_dir(&path, install_dir) && (include_service || !is_service) {
                        ids.push(pid);
                    }
                }
            }
            more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
        }
        unsafe { CloseHandle(snapshot) };
        ids
    }

    fn stop_existing_processes(install_dir: &Path, include_service: bool) -> Result<(), String> {
        let class_name = wide("DeskOmegaMainClass");
        let hwnd = unsafe { FindWindowW(class_name.as_ptr(), core::ptr::null()) };
        let mut window_pid = 0u32;
        if hwnd != 0 {
            unsafe { GetWindowThreadProcessId(hwnd, &mut window_pid) };
            if unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } == 0 {
                log_event(&format!(
                    "could not request a graceful close of DeskOmega window pid={window_pid}"
                ));
            } else {
                let graceful_deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < graceful_deadline {
                    let window_gone = unsafe { IsWindow(hwnd) } == 0;
                    let process_gone = window_pid == 0 || !process_is_alive(window_pid);
                    if window_gone && process_gone {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let mut pids = owned_process_ids(install_dir, include_service);
            if window_pid != 0
                && window_pid != std::process::id()
                && process_is_alive(window_pid)
                && !pids.contains(&window_pid)
            {
                pids.push(window_pid);
            }
            if pids.is_empty() {
                return Ok(());
            }
            for pid in pids {
                log_event(&format!("stopping DeskOmega process pid={pid}"));
                if !terminate_process(pid) {
                    log_event(&format!("process pid={pid} is still stopping"));
                }
            }
            if Instant::now() >= deadline {
                return Err(
                    "Could not stop all running DeskOmega processes. Restart Windows and run setup again."
                        .into(),
                );
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn remove_existing_service() -> Result<(), String> {
        let scm =
            unsafe { OpenSCManagerW(core::ptr::null(), core::ptr::null(), SC_MANAGER_CONNECT) };
        if scm == 0 {
            let code = unsafe { GetLastError() };
            return Err(format!(
                "OpenSCManagerW failed while removing the existing DeskOmega service (win32 error {code}). Run setup as administrator."
            ));
        }
        let name = wide(SERVICE_NAME);
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut forced_stop_pid = 0u32;
        let result = loop {
            let service = unsafe {
                OpenServiceW(
                    scm,
                    name.as_ptr(),
                    SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_SERVICE_ACCESS,
                )
            };
            if service == 0 {
                let code = unsafe { GetLastError() };
                if code == ERROR_SERVICE_DOES_NOT_EXIST {
                    break Ok(());
                }
                if code == ERROR_SERVICE_MARKED_FOR_DELETE && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(150));
                    continue;
                }
                break Err(format!(
                    "OpenServiceW({SERVICE_NAME}) failed (win32 error {code})"
                ));
            }

            let mut status: ServiceStatusProcess = unsafe { mem::zeroed() };
            let mut needed = 0u32;
            let queried = unsafe {
                QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    &mut status as *mut ServiceStatusProcess as *mut u8,
                    mem::size_of::<ServiceStatusProcess>() as u32,
                    &mut needed,
                )
            };
            if queried == 0 {
                let code = unsafe { GetLastError() };
                unsafe { CloseServiceHandle(service) };
                break Err(format!(
                    "QueryServiceStatusEx({SERVICE_NAME}) failed (win32 error {code})"
                ));
            }

            if status.dw_current_state != SERVICE_STOPPED {
                let mut raw_status = [0u8; 64];
                let _ = unsafe {
                    ControlService(service, SERVICE_CONTROL_STOP, raw_status.as_mut_ptr())
                };
                let stop_deadline = Instant::now() + Duration::from_secs(15);
                let mut stopped = false;
                while Instant::now() < stop_deadline {
                    let mut current: ServiceStatusProcess = unsafe { mem::zeroed() };
                    let mut current_needed = 0u32;
                    let ok = unsafe {
                        QueryServiceStatusEx(
                            service,
                            SC_STATUS_PROCESS_INFO,
                            &mut current as *mut ServiceStatusProcess as *mut u8,
                            mem::size_of::<ServiceStatusProcess>() as u32,
                            &mut current_needed,
                        )
                    };
                    if ok == 0 {
                        if unsafe { GetLastError() } == ERROR_SERVICE_DOES_NOT_EXIST {
                            stopped = true;
                            break;
                        }
                    } else if current.dw_current_state == SERVICE_STOPPED {
                        stopped = true;
                        break;
                    } else {
                        status.dw_process_id = current.dw_process_id;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                if !stopped && status.dw_process_id != 0 && forced_stop_pid != status.dw_process_id
                {
                    forced_stop_pid = status.dw_process_id;
                    log_event(&format!(
                        "existing service did not stop gracefully; terminating service process pid={forced_stop_pid}"
                    ));
                    let _ = terminate_process(forced_stop_pid);
                    std::thread::sleep(Duration::from_millis(500));
                }
            }

            let deleted = unsafe { DeleteService(service) };
            let delete_code = if deleted == 0 {
                unsafe { GetLastError() }
            } else {
                0
            };
            unsafe { CloseServiceHandle(service) };
            if deleted == 0
                && delete_code != ERROR_SERVICE_MARKED_FOR_DELETE
                && delete_code != ERROR_SERVICE_DOES_NOT_EXIST
            {
                break Err(format!(
                    "DeleteService({SERVICE_NAME}) failed (win32 error {delete_code})"
                ));
            }
            if Instant::now() >= deadline {
                break Err(format!(
                    "{SERVICE_NAME} is still pending removal after 30 seconds; restart Windows and run setup again."
                ));
            }
            std::thread::sleep(Duration::from_millis(150));
        };
        unsafe { CloseServiceHandle(scm) };
        result
    }

    fn payload_valid() -> Result<(), String> {
        for required in [
            "deskomega.exe",
            "agent.exe",
            "viewer.exe",
            "system_service.exe",
        ] {
            if !PAYLOAD
                .iter()
                .any(|(name, bytes)| *name == required && !bytes.is_empty())
            {
                return Err(format!("This setup package is missing {required}. Please download the complete installer again."));
            }
        }
        Ok(())
    }

    fn install() -> Result<(), String> {
        payload_valid()?;
        let dir = install_dir()?;

        // Installing a newer build replaces any older installation in place.
        // First ask the running GUI to close cleanly (which also stops its
        // child agent/viewer processes), then terminate any remaining owned
        // processes under the install directory before touching files.
        stop_existing_processes(&dir, false)?;

        // Remove any existing DeskOmega service directly through the SCM, so
        // upgrades do not depend on the old version's helper behavior, then
        // sweep again for processes that the service may have left behind.
        remove_existing_service()?;
        stop_existing_processes(&dir, true)?;

        let data = data_dir()?;
        fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
        let config = data.join("config");
        fs::create_dir_all(&config)
            .map_err(|e| format!("Cannot create {}: {e}", config.display()))?;

        for (name, bytes) in PAYLOAD {
            let target = if let Some(relative) = name.strip_prefix("config/") {
                let path = config.join(relative);
                if path.exists() {
                    continue; // Preserve user-edited templates during upgrades.
                }
                path
            } else {
                dir.join(name)
            };
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
            }
            write_replacing(&target, bytes)?;
        }

        // The ACL on the machine-wide data (including profiles/logs) excludes
        // ordinary users, while allowing SYSTEM and local Administrators.
        run_checked(
            "icacls.exe",
            &[
                data.as_os_str(),
                OsStr::new("/inheritance:r"),
                OsStr::new("/grant:r"),
                OsStr::new("*S-1-5-18:(OI)(CI)F"),
                OsStr::new("*S-1-5-32-544:(OI)(CI)F"),
            ],
            "Could not secure the DeskOmega shared data folder",
        )?;
        reset_inherited_acl(&data)?;

        let service = dir.join("system_service.exe");
        let service = service.to_str().ok_or("Invalid service executable path")?;
        let audit = data.join("system-service.jsonl");
        run_checked(
            service,
            &[
                OsStr::new("--install"),
                OsStr::new("--startup-type"),
                OsStr::new("auto"),
                OsStr::new("--recovery"),
                OsStr::new("restart"),
                OsStr::new("--audit-log"),
                audit.as_os_str(),
            ],
            "Could not install the DeskOmega system service",
        )?;
        run_checked(
            service,
            &[OsStr::new("--start")],
            "Could not start the DeskOmega system service",
        )?;

        let app = dir.join("deskomega.exe");
        let firewall_program = format!("program={}", dir.join("agent.exe").display());
        // Refresh the owned rule during upgrades so a changed install path is
        // reflected and repeated setup runs remain idempotent.
        let _ = run_hidden(
            "netsh.exe",
            &[
                OsStr::new("advfirewall"),
                OsStr::new("firewall"),
                OsStr::new("delete"),
                OsStr::new("rule"),
                OsStr::new("name=DeskOmega Remote Desktop"),
            ],
        );
        run_checked(
            "netsh.exe",
            &[
                OsStr::new("advfirewall"),
                OsStr::new("firewall"),
                OsStr::new("add"),
                OsStr::new("rule"),
                OsStr::new("name=DeskOmega Remote Desktop"),
                OsStr::new("dir=in"),
                OsStr::new("action=allow"),
                OsStr::new("protocol=UDP"),
                OsStr::new("localport=4433"),
                OsStr::new(&firewall_program),
                OsStr::new("profile=any"),
            ],
            "Could not create the Windows Firewall rule for UDP 4433",
        )?;
        install_shortcut(&app)?;
        install_uninstall_entry(&dir)?;

        // Start from Explorer so the application uses the signed-in user's
        // interactive token rather than inheriting setup's elevated token.
        Command::new("explorer.exe")
            .arg(&app)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Installed DeskOmega, but could not launch it: {e}"))?;
        Ok(())
    }

    fn schedule_delete(path: &Path) {
        if let Ok(path) = path.canonicalize() {
            let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            unsafe {
                MoveFileExW(path.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT);
            }
        }
    }

    fn remove_tree(path: &Path) {
        if path.symlink_metadata().is_err() {
            return;
        }
        if fs::remove_dir_all(path).is_ok() {
            return;
        }
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let child = entry.path();
                if child.is_dir() {
                    remove_tree(&child);
                } else if fs::remove_file(&child).is_err() {
                    schedule_delete(&child);
                }
            }
        }
        if fs::remove_dir(path).is_err() {
            schedule_delete(path);
        }
    }

    fn uninstall() -> Result<(), String> {
        let dir = install_dir()?;
        log_event("uninstall: removing DeskOmega, its service, data, logs and sessions");
        let service = dir.join("system_service.exe");
        if service.is_file() {
            let _ = run_hidden(
                service.to_str().ok_or("Invalid service path")?,
                &[OsStr::new("--stop")],
            );
            let _ = run_hidden(
                service.to_str().ok_or("Invalid service path")?,
                &[OsStr::new("--uninstall")],
            );
        }
        let _ = run_hidden(
            "netsh.exe",
            &[
                OsStr::new("advfirewall"),
                OsStr::new("firewall"),
                OsStr::new("delete"),
                OsStr::new("rule"),
                OsStr::new("name=DeskOmega Remote Desktop"),
            ],
        );
        // Stop every DeskOmega process owned by this install so files/data are
        // unlocked before removal (best effort; removal falls back to reboot).
        let _ = stop_existing_processes(&dir, true);
        let _ = run_hidden(
            "taskkill.exe",
            &[
                OsStr::new("/IM"),
                OsStr::new("deskomega.exe"),
                OsStr::new("/T"),
                OsStr::new("/F"),
            ],
        );
        let key = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\DeskOmega";
        let _ = run_hidden(
            "reg.exe",
            &[OsStr::new("delete"), OsStr::new(key), OsStr::new("/f")],
        );
        let shortcut = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(r"Microsoft\Windows\Start Menu\Programs\DeskOmega.lnk");
        let _ = fs::remove_file(shortcut);

        if dir.is_dir() {
            let entries =
                fs::read_dir(&dir).map_err(|e| format!("Cannot read install directory: {e}"))?;
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else if fs::remove_file(&path).is_err() {
                    schedule_delete(&path);
                }
            }
            if fs::remove_dir(&dir).is_err() {
                schedule_delete(&dir);
            }
        }
        // Remove ALL DeskOmega user/system data: shared ProgramData (profiles,
        // logs, sessions, service audits), per-user Local/Roaming data for the
        // current account, and every other profile's DeskOmega folders.
        let mut roots: Vec<PathBuf> = Vec::new();
        if let Ok(data) = data_dir() {
            roots.push(data);
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            roots.push(PathBuf::from(local).join("DeskOmega"));
        }
        if let Some(roaming) = std::env::var_os("APPDATA") {
            roots.push(PathBuf::from(roaming).join("DeskOmega"));
        }
        let users_root = std::env::var_os("SystemDrive")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\"))
            .join("Users");
        if let Ok(entries) = fs::read_dir(&users_root) {
            for entry in entries.flatten() {
                let profile = entry.path();
                roots.push(profile.join(r"AppData\Local\DeskOmega"));
                roots.push(profile.join(r"AppData\Roaming\DeskOmega"));
            }
        }
        roots.sort();
        roots.dedup();
        for root in roots {
            if root.is_dir() {
                remove_tree(&root);
            }
        }
        Ok(())
    }

    fn extract_only(destination: Option<&str>) -> Result<PathBuf, String> {
        payload_valid()?;
        let target = destination.map(PathBuf::from).unwrap_or_else(|| {
            std::env::temp_dir().join(format!("DeskOmega-payload-{}", std::process::id()))
        });
        fs::create_dir_all(&target)
            .map_err(|e| format!("Cannot create payload check folder: {e}"))?;
        for (name, bytes) in PAYLOAD {
            let path = target.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(path, bytes).map_err(|e| format!("Payload validation failed: {e}"))?;
        }
        Ok(target)
    }

    fn error_message(error: &str) -> String {
        format!(
            "Setup could not complete:\n\n{error}\n\nNo credentials were collected by the installer.\n\nDetails were saved to:\n{}",
            setup_log_path().display()
        )
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        log_event(&format!(
            "DeskOmega Setup {} starting args={args:?} elevated={}",
            env!("CARGO_PKG_VERSION"),
            admin()
        ));
        if let Some(index) = args.iter().position(|arg| arg == "--extract-only") {
            let destination = args.get(index + 1).map(String::as_str);
            match extract_only(destination) {
                Ok(path) => println!(
                    "Installer payload validated and extracted to: {}",
                    path.display()
                ),
                Err(error) => {
                    eprintln!("Installer payload validation failed: {error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        let is_uninstall = args
            .iter()
            .any(|arg| arg == "--uninstall" || arg == "--uninstall-elevated");
        if !admin() {
            let arg = if is_uninstall {
                "--uninstall-elevated"
            } else {
                "--install-elevated"
            };
            if let Err(error) = relaunch_elevated(arg) {
                log_event(&format!("elevation failed: {error}"));
                message(&error, true);
            }
            return;
        }
        let result = if is_uninstall { uninstall() } else { install() };
        match result {
            Ok(()) if is_uninstall => {
                // The per-user DeskOmega data folder (including setup.log) was
                // deleted by uninstall(); do not log again or it recreates it.
                message(
                    "DeskOmega has been completely removed, including all settings, logs, sessions, and profiles.",
                    false,
                );
            }
            Ok(()) => {
                log_event("install complete");
                message("DeskOmega is installed or updated and ready. Older DeskOmega files and service were replaced automatically; your saved settings were preserved. Use the Start Menu shortcut to open the app. You can both share this PC and connect to another PC from the same installation.", false);
            }
            Err(error) => {
                log_event(&format!("FAILED: {error}"));
                message(&error_message(&error), true);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn test_dir(label: &str) -> PathBuf {
            let dir = std::env::temp_dir()
                .join(format!("deskomega-setup-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            dir
        }

        #[test]
        fn path_matching_is_install_scoped_and_case_insensitive() {
            let dir = Path::new(r"C:\Program Files\DeskOmega");
            assert!(path_is_within_dir(
                Path::new(r"c:\program files\deskomega\agent.exe"),
                dir
            ));
            assert!(!path_is_within_dir(
                Path::new(r"C:\Program Files\DeskOmega-old\agent.exe"),
                dir
            ));
            assert!(!path_is_within_dir(
                Path::new(r"C:\Program Files\Other\deskomega.exe"),
                dir
            ));
            assert!(path_is_within_dir(
                Path::new(r"C:\Program Files\DeskOmega\sub\agent.exe"),
                dir
            ));
        }

        #[test]
        fn write_replacing_overwrites_target_without_leaving_temp_files() {
            let dir = test_dir("replace");
            let target = dir.join("agent.exe");
            fs::write(&target, b"old").unwrap();
            write_replacing(&target, b"new payload").unwrap();
            assert_eq!(fs::read(&target).unwrap(), b"new payload");
            let names: Vec<String> = fs::read_dir(&dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, vec!["agent.exe".to_string()]);
            fs::remove_dir_all(&dir).unwrap();
        }

        #[test]
        fn owned_process_scan_finds_and_terminates_process_in_install_dir() {
            let dir = test_dir("process");
            let system_root =
                std::env::var_os("SystemRoot").unwrap_or_else(|| OsString::from(r"C:\Windows"));
            let source = PathBuf::from(system_root).join(r"System32\ping.exe");
            if !source.is_file() {
                fs::remove_dir_all(&dir).unwrap();
                return;
            }
            let copied = dir.join("ping.exe");
            fs::copy(&source, &copied).unwrap();
            let mut child = Command::new(&copied)
                .args(["-n", "30", "127.0.0.1"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut matched = false;
            while Instant::now() < deadline {
                if owned_process_ids(&dir, true).contains(&pid) {
                    matched = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            if !matched {
                let _ = child.kill();
            }
            let terminated = matched && terminate_process(pid);
            let _ = child.wait();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && !owned_process_ids(&dir, true).is_empty() {
                std::thread::sleep(Duration::from_millis(50));
            }
            let cleaned = owned_process_ids(&dir, true).is_empty();
            let _ = fs::remove_dir_all(&dir);
            assert!(matched, "process not matched by install directory scan");
            assert!(terminated, "owned process was not terminated");
            assert!(cleaned, "terminated process still present");
        }
    }
}

#[cfg(windows)]
fn main() {
    windows_setup::run();
}
