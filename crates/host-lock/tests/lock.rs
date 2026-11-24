//! Reading the lock state the way Omarchy's `omarchy-hyprland-session-locked` does.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, Instant};

use host_lock::{Lock, from_monitors, hyprland};

#[test]
fn lock_on_any_monitor_is_locked() {
    let json = r#"[{"solitaryBlockedBy":["LOCK"]},{"solitaryBlockedBy":["WINDOWED"]}]"#;
    assert_eq!(from_monitors(json), Lock::Locked);
}

#[test]
fn a_readable_monitor_without_lock_is_unlocked() {
    // The reply seen on main, 2026-11-23.
    let json = r#"[{"name":"DP-2","solitaryBlockedBy":["WINDOWED","CANDIDATE"]}]"#;
    assert_eq!(from_monitors(json), Lock::Unlocked);
}

#[test]
fn only_workspace_blocked_is_unknown() {
    assert_eq!(
        from_monitors(r#"[{"solitaryBlockedBy":["WORKSPACE"]}]"#),
        Lock::Unknown
    );
    assert_eq!(from_monitors("[]"), Lock::Unknown);
}

#[test]
fn missing_list_is_unlocked() {
    assert_eq!(from_monitors("[{}]"), Lock::Unlocked);
}

#[test]
fn bad_json_is_unknown() {
    assert_eq!(from_monitors("not json"), Lock::Unknown);
    assert_eq!(from_monitors(r#"{"a":1}"#), Lock::Unknown);
}

/// A Hyprland instance folder answering `reply` to `j/monitors`, or silent when `None`.
fn instance(runtime: &Path, name: &str, reply: Option<&'static str>) {
    let dir = runtime.join("hypr").join(name);
    std::fs::create_dir_all(&dir).expect("dir");
    let listener = UnixListener::bind(dir.join(".socket.sock")).expect("bind");
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap_or(0);
            match reply {
                Some(r) if &buf[..n] == b"j/monitors" => {
                    let _ = s.write_all(r.as_bytes());
                }
                Some(_) => {}
                None => std::thread::sleep(Duration::from_secs(10)),
            }
        }
    });
}

#[test]
fn a_live_instance_decides_among_stale_ones() {
    let tmp = tempfile::tempdir().expect("tmp");
    let hypr = tmp.path().join("hypr");
    std::fs::create_dir_all(hypr.join("old-1")).expect("dir");
    std::fs::create_dir_all(hypr.join("old-2")).expect("dir");
    // A socket file nobody listens on any more.
    drop(UnixListener::bind(hypr.join("old-2/.socket.sock")).expect("bind"));
    instance(
        tmp.path(),
        "live",
        Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#),
    );
    assert_eq!(hyprland(tmp.path()), Lock::Locked);
}

#[test]
fn any_locked_instance_wins() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(tmp.path(), "a", Some(r#"[{"solitaryBlockedBy":[]}]"#));
    instance(tmp.path(), "b", Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#));
    assert_eq!(hyprland(tmp.path()), Lock::Locked);
}

#[test]
fn a_silent_socket_is_unknown_quickly() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(tmp.path(), "silent", None);
    let start = Instant::now();
    assert_eq!(hyprland(tmp.path()), Lock::Unknown);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn no_hypr_dir_is_unknown() {
    let tmp = tempfile::tempdir().expect("tmp");
    assert_eq!(hyprland(tmp.path()), Lock::Unknown);
}
