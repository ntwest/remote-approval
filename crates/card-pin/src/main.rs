//! `card-pin fetch <socket>` | `card-pin send <socket>`: the auth card's PIN helper. The only
//! service it trusts is the main process of the user unit `remote-approval-proxy.service`, as
//! `/usr/bin/systemctl --user` reports it; nothing on the command line or in the environment
//! changes the unit or the query. Exit codes: 0 done, 1 failed, 2 usage, 3 untrusted.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use card_pin::{FAILED, USAGE, fetch, harden, send};

/// The key service unit's main pid; `None` for any failure. Run with only what reaching the
/// user's service manager needs from the environment, so no other variable can steer it.
fn main_pid() -> Option<i32> {
    let mut query = Command::new("/usr/bin/systemctl");
    query
        .args(["--user", "show", "--property=MainPID", "--value"])
        .arg(layout::PROXY_UNIT)
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    for var in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Some(value) = std::env::var_os(var) {
            query.env(var, value);
        }
    }
    let out = query.output().ok()?;
    if !out.status.success() {
        return None;
    }
    std::str::from_utf8(&out.stdout).ok()?.trim().parse().ok()
}

fn main() -> ExitCode {
    // Before anything else: the PIN may already be waiting in the stdin pipe.
    if let Err(e) = harden() {
        eprintln!("card-pin: cannot make the process non-dumpable: {e}");
        return ExitCode::from(FAILED);
    }
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let [command, socket] = args.as_slice() else {
        eprintln!("usage: card-pin fetch|send <socket>");
        return ExitCode::from(USAGE);
    };
    let socket = Path::new(socket);
    let mut out = std::io::stdout().lock();
    let code = match command.to_str() {
        Some("fetch") => fetch(socket, &main_pid, &mut out),
        // Stdin as a plain file: Rust's own stdin would keep a buffered copy of the PIN.
        Some("send") => match std::io::stdin().as_fd().try_clone_to_owned() {
            Ok(fd) => send(socket, &main_pid, &mut File::from(fd), &mut out),
            Err(_) => FAILED,
        },
        _ => {
            eprintln!("usage: card-pin fetch|send <socket>");
            USAGE
        }
    };
    // The exit code carries the outcome even if stdout is gone.
    let _ = out.flush();
    ExitCode::from(code)
}
