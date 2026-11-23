//! Whether this seat is locked. A locked seat shows no card and signs nothing.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub trait LockState: Send + Sync {
    fn locked(&self) -> bool;
}

/// A check program: exit 0 locked, 1 unlocked, anything else undetermined. Undetermined counts as
/// locked.
pub struct CommandLock {
    check: PathBuf,
    timeout: Duration,
}

impl CommandLock {
    #[must_use]
    pub fn new(check: &Path, timeout: Duration) -> Self {
        Self {
            check: check.to_owned(),
            timeout,
        }
    }

    /// Omarchy's check.
    #[must_use]
    pub fn omarchy() -> Self {
        Self::new(
            Path::new("/usr/share/omarchy/bin/omarchy-hyprland-session-locked"),
            Duration::from_secs(2),
        )
    }
}

impl LockState for CommandLock {
    /// A check that cannot start, exits otherwise than 0 or 1, or runs past the timeout (it is
    /// then killed) counts as locked.
    fn locked(&self) -> bool {
        let Ok(mut child) = Command::new(&self.check)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return true;
        };
        let deadline = Instant::now() + self.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.code() != Some(1),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return true;
                }
            }
        }
    }
}
