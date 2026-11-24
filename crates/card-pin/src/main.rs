//! `card-pin fetch <socket>` | `card-pin send <socket>`: the auth card's PIN helper. The only
//! service it trusts is `$HOME/.local/lib/remote-approval/seat-agent-proxy`; nothing on the
//! command line or in the environment other than `HOME` changes that. Exit codes: 0 done,
//! 1 failed, 2 usage, 3 untrusted.

use std::ffi::OsString;
use std::fs::File;
use std::io::Write;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use card_pin::{FAILED, UNTRUSTED, USAGE, fetch, send};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let [command, socket] = args.as_slice() else {
        eprintln!("usage: card-pin fetch|send <socket>");
        return ExitCode::from(USAGE);
    };
    let socket = Path::new(socket);
    let mut out = std::io::stdout().lock();
    // Without a home there is no installed service to check against.
    let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) else {
        let _ = writeln!(out, "untrusted");
        return ExitCode::from(UNTRUSTED);
    };
    let service = PathBuf::from(home)
        .join(layout::USER_LIB_SUBDIR)
        .join(layout::SEAT_AGENT_PROXY_BIN);
    let code = match command.to_str() {
        Some("fetch") => fetch(socket, &service, &mut out),
        // Stdin as a plain file: Rust's own stdin would keep a buffered copy of the PIN.
        Some("send") => match std::io::stdin().as_fd().try_clone_to_owned() {
            Ok(fd) => send(socket, &service, &mut File::from(fd), &mut out),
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
