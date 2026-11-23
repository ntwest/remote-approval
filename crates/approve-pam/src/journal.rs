//! One line per step to the system log, identifier `remote-approval`. Never to stdout or
//! stderr: the frozen local card treats any PAM message as the key cue.

use std::os::unix::net::UnixDatagram;

/// `authpriv.info`.
const PRIORITY: u8 = (10 << 3) | 6;

/// Sends `line` to `/dev/log`. Failures are dropped: logging must never change the outcome.
pub fn send(line: &str) {
    if let Ok(sock) = UnixDatagram::unbound() {
        let msg = format!("<{PRIORITY}>remote-approval: {line}");
        let _ = sock.send_to(msg.as_bytes(), target());
    }
}

/// `/dev/log`. A debug build, which is what `cargo test` runs, logs instead to the socket named by
/// `REMOTE_APPROVAL_TEST_LOG` when set, so tests stay out of the real journal. A release build
/// never reads it.
fn target() -> std::path::PathBuf {
    if cfg!(debug_assertions)
        && let Some(path) = std::env::var_os("REMOTE_APPROVAL_TEST_LOG")
    {
        return path.into();
    }
    "/dev/log".into()
}
