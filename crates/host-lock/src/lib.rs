//! Whether this host's screen is locked, read from Hyprland the way Omarchy's
//! `omarchy-hyprland-session-locked` reads it. Hyprland reports no lock state directly, but an
//! active session lock is one of the reasons a monitor cannot go solitary: `LOCK` in
//! `solitaryBlockedBy`. logind's `LockedHint` is no help: Omarchy's locker does not set it.
//!
//! `approve-pam` runs as root in polkit's helper, so it talks to Hyprland's socket directly
//! rather than running `hyprctl`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// How long one Hyprland socket may take to connect, take the request and answer.
const WAIT: Duration = Duration::from_millis(500);

/// Largest answer read.
const MAX_REPLY: u64 = 1 << 20;

/// The host's lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lock {
    Locked,
    Unlocked,
    /// Hyprland could not say, or could not be asked.
    Unknown,
}

/// The lock state from Hyprland's `j/monitors` answer. A monitor blocked by `LOCK` means locked.
/// Otherwise a monitor Hyprland got far enough to judge, one not blocked by `WORKSPACE`, means
/// unlocked: Hyprland stops at the first reason, so a monitor with no workspace says nothing.
#[must_use]
pub fn from_monitors(json: &str) -> Lock {
    let Ok(serde_json::Value::Array(monitors)) = serde_json::from_str(json) else {
        return Lock::Unknown;
    };
    let blockers = |m: &serde_json::Value| -> Vec<String> {
        m.get("solitaryBlockedBy")
            .and_then(serde_json::Value::as_array)
            .map_or_else(Vec::new, |a| {
                a.iter()
                    .filter_map(|b| b.as_str().map(str::to_owned))
                    .collect()
            })
    };
    if monitors
        .iter()
        .any(|m| blockers(m).iter().any(|b| b == "LOCK"))
    {
        Lock::Locked
    } else if monitors
        .iter()
        .any(|m| !blockers(m).iter().any(|b| b == "WORKSPACE"))
    {
        Lock::Unlocked
    } else {
        Lock::Unknown
    }
}

/// The lock state from every Hyprland instance under `<runtime_dir>/hypr/`. Old instances leave
/// their folders behind; a socket that refuses or stays silent is skipped. Any locked instance
/// means locked, else any unlocked one means unlocked.
#[must_use]
pub fn hyprland(runtime_dir: &Path) -> Lock {
    let Ok(entries) = std::fs::read_dir(runtime_dir.join("hypr")) else {
        return Lock::Unknown;
    };
    let mut result = Lock::Unknown;
    for entry in entries.flatten() {
        match ask(&entry.path().join(".socket.sock")) {
            Lock::Locked => return Lock::Locked,
            Lock::Unlocked => result = Lock::Unlocked,
            Lock::Unknown => {}
        }
    }
    result
}

fn ask(socket: &Path) -> Lock {
    let Ok(mut stream) = UnixStream::connect(socket) else {
        return Lock::Unknown;
    };
    if stream.set_read_timeout(Some(WAIT)).is_err()
        || stream.set_write_timeout(Some(WAIT)).is_err()
        || stream.write_all(b"j/monitors").is_err()
    {
        return Lock::Unknown;
    }
    let mut reply = String::new();
    if (&mut stream)
        .take(MAX_REPLY)
        .read_to_string(&mut reply)
        .is_err()
    {
        return Lock::Unknown;
    }
    from_monitors(&reply)
}
