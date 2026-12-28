#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    eprintln!("DeskOmega Setup is a Windows-only installer.");
}

#[cfg(windows)]
mod windows_setup {
    use std::{
        ffi::OsStr,
        fs,
        os::windows::{ffi::OsStrExt, process::CommandExt},
        path::{Path, PathBuf},
        process::{Command, ExitStatus},
    };

    include!(concat!(env!("OUT_DIR"), "/payload.rs"));

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SW_SHOWNORMAL: i32 = 1;
    const MB_OK: u32 = 0;
    const MB_ICONERROR: u32 = 0x10;
    const MB_ICONINFORMATION: u32 = 0x40;
    const MOVEFILE_DELAY_UNTIL_REBOOT: u32 = 0x4;
    const WM_CLOSE: u32 = 0x0010;

    #[link(name = "user32")]
    extern "system" {
        fn MessageBoxW(hwnd: isize, text: *const u16, caption: *const u16, kind: u32) -> i32;
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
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

    fn run_hidden(program: &str, args: &[&OsStr]) -> Result<ExitStatus, String> {
        Command::new(program)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .status()
            .map_err(|e| format!("Could not start {program}: {e}"))
    }

    fn run_checked(program: &str, args: &[&OsStr]) -> Result<(), String> {
        let status = run_hidden(program, args)?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("{program} failed with status {status}"))
        }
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
        )
    }

    fn install_uninstall_entry(dir: &Path) -> Result<(), String> {
        let helper = dir.join("DeskOmegaSetup.exe");
        let exe =
            std::env::current_exe().map_err(|e| format!("Cannot locate setup executable: {e}"))?;
        fs::copy(exe, &helper).map_err(|e| format!("Could not install maintenance helper: {e}"))?;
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
            )?;
        }
        Ok(())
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

    fn stop_running_app() -> Result<(), String> {
        let class_name = wide("DeskOmegaMainClass");
        let hwnd = unsafe { FindWindowW(class_name.as_ptr(), std::ptr::null()) };
        if hwnd == 0 {
            return Ok(());
        }
        if unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) } == 0 {
            return Err(
                "Could not close the running DeskOmega window. Close it and retry setup.".into(),
            );
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while unsafe { IsWindow(hwnd) } != 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if unsafe { IsWindow(hwnd) } != 0 {
            return Err("DeskOmega is still running. Close it and retry setup.".into());
        }
        Ok(())
    }

    fn install() -> Result<(), String> {
        payload_valid()?;
        let dir = install_dir()?;
        stop_running_app()?;
        let old_service = dir.join("system_service.exe");
        if old_service.is_file() {
            let _ = run_hidden(
                old_service
                    .to_str()
                    .ok_or("Invalid service executable path")?,
                &[OsStr::new("--stop")],
            );
        }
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
            fs::write(&target, bytes)
                .map_err(|e| format!("Cannot install {}: {e}", target.display()))?;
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
                OsStr::new("/T"),
            ],
        )?;

        let service = dir.join("system_service.exe");
        let audit = data.join("system-service.jsonl");
        run_checked(
            service.to_str().ok_or("Invalid service executable path")?,
            &[
                OsStr::new("--install"),
                OsStr::new("--startup-type"),
                OsStr::new("auto"),
                OsStr::new("--recovery"),
                OsStr::new("restart"),
                OsStr::new("--audit-log"),
                audit.as_os_str(),
            ],
        )?;
        run_checked(
            service.to_str().ok_or("Invalid service executable path")?,
            &[OsStr::new("--start")],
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
                OsStr::new("profile=private,domain"),
            ],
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

    fn uninstall() -> Result<(), String> {
        let dir = install_dir()?;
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
        // Per-user session profiles and logs are intentionally preserved.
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

    pub fn run() {
        let args: Vec<String> = std::env::args().skip(1).collect();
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
                message(&error, true);
            }
            return;
        }
        let result = if is_uninstall { uninstall() } else { install() };
        match result {
            Ok(()) if is_uninstall => message("DeskOmega has been removed. Your per-user settings and logs were preserved.", false),
            Ok(()) => message("DeskOmega is installed and ready. Use the Start Menu shortcut to open the app. You can both share this PC and connect to another PC from the same installation.", false),
            Err(error) => message(&format!("Setup could not complete:\n\n{error}\n\nNo credentials were collected by the installer."), true),
        }
    }
}

#[cfg(windows)]
fn main() {
    windows_setup::run();
}
