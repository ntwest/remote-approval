//! `seat-agent-proxy`: listens on `$XDG_RUNTIME_DIR/remote-approval/seat.sock` in front of the
//! dedicated agent on `$XDG_RUNTIME_DIR/remote-approval/signer.sock`. Started by the
//! `remote-approval-proxy` user unit. It never sets `SSH_ASKPASS` for anything.

use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use card_client::OmarchyShell;
use seat_agent_proxy::{AuthTurn, Deps, HyprlandLock, Limits, serve};

fn main() -> ExitCode {
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
        log("no XDG_RUNTIME_DIR");
        return ExitCode::FAILURE;
    };
    let home = std::env::var_os("HOME").map_or_else(PathBuf::new, PathBuf::from);
    let dir = runtime.join(layout::RUNTIME_SUBDIR);
    let lock = HyprlandLock::new(&runtime, rustix::process::getuid().as_raw());
    let socket = dir.join(layout::SEAT_SOCKET);
    let _ = std::fs::create_dir_all(&dir);
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let _ = std::fs::remove_file(&socket);
    let listener = match UnixListener::bind(&socket) {
        Ok(l) => l,
        Err(e) => {
            log(&format!("cannot listen on {}: {e}", socket.display()));
            return ExitCode::FAILURE;
        }
    };
    let deps = Deps {
        signer: dir.join(layout::SIGNER_SOCKET),
        runtime_dir: runtime,
        known_hosts: home.join(".ssh/known_hosts"),
        shell: Arc::new(OmarchyShell),
        queue: Arc::new(AuthTurn {
            tool: home.join(".local/bin/auth-turn"),
        }),
        lock: Arc::new(lock),
        log,
        reset_signer: Arc::new(reset_signer),
        notify: Arc::new(notify),
        clear_notice: Arc::new(clear_notice),
    };
    log(&format!("listening on {}", socket.display()));
    serve(&listener, deps, Limits::default());
    ExitCode::FAILURE
}

/// Restarts the dedicated agent's unit, which kills a sign still waiting at the key. Loading the
/// key handles again needs no key contact. The proxy calls it on a thread of its own and sends no
/// sign until it returns.
fn reset_signer() {
    let ok = std::process::Command::new("systemctl")
        .args(["--user", "restart", "remote-approval-signer.service"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        log("could not restart the dedicated agent");
    }
}

/// The id of the "still waiting" notification on screen, if any.
static NOTICE: std::sync::Mutex<Option<u32>> = std::sync::Mutex::new(None);

/// A desktop notification that goes away by itself once the key's wait is over, replacing the
/// previous one.
fn notify(title: &str, body: &str) {
    let (title, body) = (title.to_owned(), body.to_owned());
    std::thread::spawn(move || {
        let mut cmd = std::process::Command::new("notify-send");
        cmd.args([
            "--app-name=Remote approval",
            "--expire-time=30000",
            "--print-id",
        ]);
        if let Some(id) = NOTICE.lock().ok().and_then(|n| *n) {
            cmd.arg(format!("--replace-id={id}"));
        }
        let out = cmd
            .args(["--", &title, &body])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output();
        let id = out.ok().and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<u32>()
                .ok()
        });
        if let Ok(mut n) = NOTICE.lock() {
            *n = id;
        }
    });
}

/// Closes the "still waiting" notification if it is up.
fn clear_notice() {
    let Some(id) = NOTICE.lock().ok().and_then(|mut n| n.take()) else {
        return;
    };
    std::thread::spawn(move || {
        let _ = std::process::Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--dest=org.freedesktop.Notifications",
                "--object-path=/org/freedesktop/Notifications",
                "--method=org.freedesktop.Notifications.CloseNotification",
                &id.to_string(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    });
}

/// One line to the system log, identifier `remote-approval-seat`.
fn log(line: &str) {
    if let Ok(sock) = UnixDatagram::unbound() {
        let msg = format!("<{}>remote-approval-seat: {line}", (1 << 3) | 6);
        let _ = sock.send_to(msg.as_bytes(), "/dev/log");
    }
}
