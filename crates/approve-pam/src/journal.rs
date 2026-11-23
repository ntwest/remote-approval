//! One line per step to the system log, identifier `remote-approval`. Never to stdout or
//! stderr: the frozen local card treats any PAM message as the key cue.

use std::os::unix::net::UnixDatagram;

/// `authpriv.info`.
const PRIORITY: u8 = (10 << 3) | 6;

/// Sends `line` to `/dev/log`. Failures are dropped: logging must never change the outcome.
pub fn send(line: &str) {
    if let Ok(sock) = UnixDatagram::unbound() {
        let msg = format!("<{PRIORITY}>remote-approval: {line}");
        let _ = sock.send_to(msg.as_bytes(), "/dev/log");
    }
}
