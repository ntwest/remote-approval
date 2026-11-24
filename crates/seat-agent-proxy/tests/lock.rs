//! The seat's lock check reads Hyprland's socket, as the target's does. Unknown counts as locked:
//! here that refuses, which is the safe side.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;

use seat_agent_proxy::{HyprlandLock, LockState};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

/// A Hyprland instance under `runtime` answering `reply` to `j/monitors`.
fn hyprland(runtime: &Path, reply: &'static str) {
    let dir = runtime.join("hypr/live");
    std::fs::create_dir_all(&dir).expect("dir");
    let listener = UnixListener::bind(dir.join(".socket.sock")).expect("bind");
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            let _ = s.write_all(reply.as_bytes());
        }
    });
}

#[test]
fn a_locked_session_is_locked() {
    let tmp = tempfile::tempdir().expect("tmp");
    hyprland(tmp.path(), r#"[{"solitaryBlockedBy":["LOCK"]}]"#);
    assert!(HyprlandLock::new(tmp.path(), me()).locked());
}

#[test]
fn an_unlocked_session_is_unlocked() {
    let tmp = tempfile::tempdir().expect("tmp");
    hyprland(tmp.path(), r#"[{"solitaryBlockedBy":["WINDOWED"]}]"#);
    assert!(!HyprlandLock::new(tmp.path(), me()).locked());
}

#[test]
fn an_unknown_state_counts_as_locked() {
    let tmp = tempfile::tempdir().expect("tmp");
    assert!(HyprlandLock::new(tmp.path(), me()).locked());
}
