//! One line to the system log, as `<priority>ident: line`, for every remote-approval program.
//! Never to stdout or stderr: `approve-pam` runs under PAM, where the frozen local card treats any
//! message as the key cue. Failures are dropped: logging must never change an outcome.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};

/// Which syslog facility a line goes to; the priority is always `info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Facility {
    /// `user`: the seat's own programs.
    User,
    /// `authpriv`: anything on the authentication path.
    AuthPriv,
}

impl Facility {
    fn priority(self) -> u8 {
        let facility = match self {
            Self::User => 1,
            Self::AuthPriv => 10,
        };
        (facility << 3) | 6
    }
}

/// Sends `line` to the system log. A debug build, which is what `cargo test` runs, sends to the
/// socket named by `REMOTE_APPROVAL_TEST_LOG` instead when set, so tests stay out of the real
/// journal; a release build never reads it.
pub fn send(facility: Facility, ident: &str, line: &str) {
    send_to(&target(), facility, ident, line);
}

/// Sends `line` to the syslog socket at `path`.
pub fn send_to(path: &Path, facility: Facility, ident: &str, line: &str) {
    if let Ok(sock) = UnixDatagram::unbound() {
        let msg = format!("<{}>{ident}: {line}", facility.priority());
        let _ = sock.send_to(msg.as_bytes(), path);
    }
}

fn target() -> PathBuf {
    if cfg!(debug_assertions)
        && let Some(path) = std::env::var_os("REMOTE_APPROVAL_TEST_LOG")
    {
        return path.into();
    }
    "/dev/log".into()
}
