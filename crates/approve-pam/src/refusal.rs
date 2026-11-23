//! A refusal from the seat, noted for the PAM line after ours. `pam_exec` turns every failure
//! into the same result, so the line that stops the stack runs `approve-pam --was-refused`, which
//! looks for a note left by the run before it in the same helper process.

use std::path::Path;
use std::time::{Duration, SystemTime};

/// Where notes go: `/run/remote-approval/refused`, writable by the polkit helper.
pub const DIR: &str = "/run/remote-approval/refused";

/// A note older than this belongs to an earlier request whose helper had the same pid.
const FRESH: Duration = Duration::from_secs(60);

/// Notes that the seat refused the request being authenticated by helper `helper_pid`. A note
/// that cannot be written is dropped: B then asks its own key, as before.
pub fn record(dir: &Path, helper_pid: u32) {
    let _ = std::fs::write(dir.join(helper_pid.to_string()), b"");
}

/// Whether helper `helper_pid` has a fresh note, removing it either way.
#[must_use]
pub fn take(dir: &Path, helper_pid: u32, now: SystemTime) -> bool {
    let path = dir.join(helper_pid.to_string());
    let written = std::fs::symlink_metadata(&path)
        .ok()
        .filter(std::fs::Metadata::is_file)
        .and_then(|m| m.modified().ok());
    if std::fs::remove_file(&path).is_err() {
        return false;
    }
    written.is_some_and(|w| now.duration_since(w).is_ok_and(|age| age <= FRESH))
}
