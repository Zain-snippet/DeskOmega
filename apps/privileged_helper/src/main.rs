//! DeskOmega privileged helper skeleton.
//!
//! The helper is deliberately **inert**: it performs no installation, no
//! driver loading, no service modification and no elevation bypass. It only
//! reports whether the current process token is elevated so that an operator
//! can see what UAC context they are in.
//!
//! * `privileged_helper --check`  print elevation status (always exits 0)
//! * `privileged_helper`          print skeleton notice
//! * `privileged_helper --help` / `--version`

#![allow(non_snake_case)]

use core::ffi::c_void;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;

#[repr(C)]
struct TokenElevation {
    token_is_elevated: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetCurrentProcess() -> isize;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
    fn CloseHandle(handle: isize) -> i32;
}

/// Returns `Some(true/false)` if the token elevation query succeeded.
fn is_process_elevated() -> Option<bool> {
    unsafe {
        let mut token: isize = 0;
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut elevation = TokenElevation {
            token_is_elevated: 0,
        };
        let mut returned = 0u32;
        let ok = GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevation as *mut TokenElevation as *mut c_void,
            core::mem::size_of::<TokenElevation>() as u32,
            &mut returned,
        );
        CloseHandle(token);
        if ok == 0 {
            None
        } else {
            Some(elevation.token_is_elevated != 0)
        }
    }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("--check") => match is_process_elevated() {
            Some(true) => {
                println!("[privileged_helper] elevation: ELEVATED (administrator token)");
                println!("[privileged_helper] skeleton only: no privileged action performed");
            }
            Some(false) => {
                println!("[privileged_helper] elevation: standard user (not elevated)");
                println!("[privileged_helper] skeleton only: no privileged action performed");
            }
            None => {
                println!("[privileged_helper] elevation: unknown (token query failed)");
            }
        },
        Some("--help") | Some("-h") => {
            println!("DeskOmega privileged helper skeleton (inert)");
            println!("USAGE:");
            println!("  privileged_helper --check   Report current token elevation");
            println!("  privileged_helper --help    Show this help");
            println!("  privileged_helper --version Show version");
            println!();
            println!("This skeleton performs no installation, service or driver actions.");
        }
        Some("--version") | Some("-V") => {
            println!("privileged_helper {}", env!("CARGO_PKG_VERSION"));
        }
        None => {
            println!("[privileged_helper] inert skeleton: no privileged actions implemented");
            println!("[privileged_helper] run with --check to inspect token elevation or --help for usage");
        }
        Some(other) => {
            eprintln!("privileged_helper: unknown argument '{other}'");
            std::process::exit(2);
        }
    }
}
