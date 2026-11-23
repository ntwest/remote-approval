//! The lock check runs an outside program; one that hangs must not hold a request open.

use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use seat_agent_proxy::{CommandLock, LockState};

fn script(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
    let path = dir.join("check");
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("mode");
    path
}

#[test]
fn exit_1_is_unlocked_and_exit_0_is_locked() {
    let tmp = tempfile::tempdir().expect("tmp");
    let unlocked = script(tmp.path(), "exit 1");
    assert!(!CommandLock::new(&unlocked, Duration::from_secs(2)).locked());
    let locked = script(tmp.path(), "exit 0");
    assert!(CommandLock::new(&locked, Duration::from_secs(2)).locked());
}

#[test]
fn a_hung_check_counts_as_locked_after_the_timeout() {
    let tmp = tempfile::tempdir().expect("tmp");
    let hung = script(tmp.path(), "exec sleep 30");
    let start = Instant::now();
    assert!(CommandLock::new(&hung, Duration::from_millis(300)).locked());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
}
