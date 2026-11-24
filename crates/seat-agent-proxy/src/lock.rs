//! Whether this seat is locked. A locked seat shows no card and signs nothing.

use std::path::{Path, PathBuf};

use host_lock::Lock;

pub trait LockState: Send + Sync {
    fn locked(&self) -> bool;
}

/// The seat's own Hyprland session, read the same way the target reads its own. An unknown
/// state counts as locked: on the seat that refuses, which is the safe side.
pub struct HyprlandLock {
    runtime_dir: PathBuf,
    uid: u32,
}

impl HyprlandLock {
    #[must_use]
    pub fn new(runtime_dir: &Path, uid: u32) -> Self {
        Self {
            runtime_dir: runtime_dir.to_owned(),
            uid,
        }
    }
}

impl LockState for HyprlandLock {
    fn locked(&self) -> bool {
        host_lock::hyprland(&self.runtime_dir, self.uid) != Lock::Unlocked
    }
}
