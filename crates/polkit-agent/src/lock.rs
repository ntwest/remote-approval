//! One agent per login session. `~/.ssh/rc` runs for every SSH channel, including a second
//! channel through a `ControlMaster`, so a second start in the same session must do nothing.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use rustix::fs::{FlockOperation, flock};

/// Held while this process is the session's agent. Dropping it releases the lock.
#[derive(Debug)]
pub struct SessionLock {
    _file: File,
}

impl SessionLock {
    /// Takes `<dir>/session-<id>.lock`, or returns `None` when another process holds it.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `session_id` is not plain ASCII letters and digits; any error from
    /// creating or opening the lock file.
    pub fn acquire(dir: &Path, session_id: &str) -> io::Result<Option<Self>> {
        if session_id.is_empty() || !session_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        std::fs::create_dir_all(dir)?;
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join(format!("session-{session_id}.lock")))?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}
