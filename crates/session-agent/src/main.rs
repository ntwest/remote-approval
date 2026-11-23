//! Started from `~/.ssh/rc` in every SSH channel. Starts one polkit agent for this login
//! session in the background and returns at once; a second start in the same session finds
//! the lock held and does nothing.

use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use polkit_agent::{SessionLock, helper_available, run_agent};

const CHILD: &str = "REMOTE_APPROVAL_SESSION_AGENT_CHILD";

fn main() {
    let Ok(session_id) = std::env::var("XDG_SESSION_ID") else {
        return;
    };
    if std::env::var_os(CHILD).is_none() {
        // Detach: a new process group with no stdio, so the SSH channel is not held open.
        // It stays in the session's cgroup, which is what ties it to the login session.
        if let Ok(exe) = std::env::current_exe() {
            let _ = Command::new(exe)
                .env(CHILD, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn();
        }
        return;
    }
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from) else {
        return;
    };
    let Ok(Some(_lock)) = SessionLock::acquire(&runtime.join("remote-approval"), &session_id)
    else {
        return;
    };
    if !helper_available() {
        log("no polkit agent helper socket; not starting");
        return;
    }
    // The name PAM runs as must be this process's own user, not whatever `$USER` says.
    let uid = rustix::process::getuid().as_raw();
    let Some(user) = nix::unistd::User::from_uid(uid.into()).ok().flatten() else {
        log("no passwd entry for this uid; not starting");
        return;
    };
    let user = user.name;
    if let Err(e) = run_agent(&session_id, &user, uid, log) {
        log(&format!("stopped: {e}"));
    }
}

/// One line to the system log, identifier `remote-approval-session-agent`.
fn log(line: &str) {
    if let Ok(sock) = UnixDatagram::unbound() {
        let msg = format!("<{}>remote-approval-session-agent: {line}", (10 << 3) | 6);
        let _ = sock.send_to(msg.as_bytes(), "/dev/log");
    }
}
