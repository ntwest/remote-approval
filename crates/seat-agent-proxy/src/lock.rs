//! Whether this seat is locked. A locked seat shows no card and signs nothing.

use std::process::{Command, Stdio};

pub trait LockState: Send + Sync {
    fn locked(&self) -> bool;
}

/// Omarchy's check: exit 0 locked, 1 unlocked, 2 undetermined. Undetermined counts as locked.
pub struct OmarchyLock;

const CHECK: &str = "/usr/share/omarchy/bin/omarchy-hyprland-session-locked";

impl LockState for OmarchyLock {
    fn locked(&self) -> bool {
        Command::new(CHECK)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_or(true, |s| s.code() != Some(1))
    }
}
