//! Reading the lock state the way Omarchy's `omarchy-hyprland-session-locked` does.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::time::{Duration, Instant};

use host_lock::{Lock, from_monitors, hyprland};

fn me() -> u32 {
    rustix::process::getuid().as_raw()
}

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
    assert_eq!(hyprland(tmp.path(), me()), Lock::Locked);
}

#[test]
fn any_locked_instance_wins() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(tmp.path(), "a", Some(r#"[{"solitaryBlockedBy":[]}]"#));
    instance(tmp.path(), "b", Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#));
    assert_eq!(hyprland(tmp.path(), me()), Lock::Locked);
}

#[test]
fn a_silent_socket_is_unknown_quickly() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(tmp.path(), "silent", None);
    let start = Instant::now();
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn no_hypr_dir_is_unknown() {
    let tmp = tempfile::tempdir().expect("tmp");
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
}

#[test]
fn a_slow_drip_is_unknown_quickly() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("hypr/drip");
    std::fs::create_dir_all(&dir).expect("dir");
    let listener = UnixListener::bind(dir.join(".socket.sock")).expect("bind");
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            std::thread::spawn(move || {
                for _ in 0..100 {
                    if s.write_all(b" ").is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        }
    });
    let start = Instant::now();
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn many_silent_instances_share_one_time_limit() {
    let tmp = tempfile::tempdir().expect("tmp");
    for i in 0..6 {
        instance(tmp.path(), &format!("silent-{i}"), None);
    }
    let start = Instant::now();
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_socket_that_never_accepts_is_unknown_quickly() {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, connect, listen, socket};
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("hypr/full");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(".socket.sock");
    let addr = SocketAddrUnix::new(&path).expect("addr");
    let server = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("socket");
    bind(&server, &addr).expect("bind");
    listen(&server, 0).expect("listen");
    // Fill the backlog; nobody ever accepts.
    let mut held = Vec::new();
    for _ in 0..4 {
        let c = socket(AddressFamily::UNIX, SocketType::STREAM, None).expect("socket");
        rustix::fs::fcntl_setfl(&c, rustix::fs::OFlags::NONBLOCK).expect("nonblock");
        let _ = connect(&c, &addr);
        held.push(c);
    }
    let start = Instant::now();
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
    drop(server);
}

#[test]
fn a_symlinked_socket_is_not_followed() {
    let tmp = tempfile::tempdir().expect("tmp");
    // A live answer elsewhere, reached only through a link.
    instance(
        tmp.path(),
        "real",
        Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#),
    );
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::rename(tmp.path().join("hypr/real"), &elsewhere).expect("move");
    std::fs::create_dir_all(tmp.path().join("hypr/x")).expect("dir");
    std::os::unix::fs::symlink(
        elsewhere.join(".socket.sock"),
        tmp.path().join("hypr/x/.socket.sock"),
    )
    .expect("link");
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
}

#[test]
fn a_symlinked_instance_folder_is_not_followed() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(
        tmp.path(),
        "real",
        Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#),
    );
    let elsewhere = tmp.path().join("elsewhere");
    std::fs::rename(tmp.path().join("hypr/real"), &elsewhere).expect("move");
    std::os::unix::fs::symlink(&elsewhere, tmp.path().join("hypr/x")).expect("link");
    assert_eq!(hyprland(tmp.path(), me()), Lock::Unknown);
}

#[test]
fn another_users_instance_is_ignored() {
    let tmp = tempfile::tempdir().expect("tmp");
    instance(
        tmp.path(),
        "live",
        Some(r#"[{"solitaryBlockedBy":["LOCK"]}]"#),
    );
    assert_eq!(hyprland(tmp.path(), me() + 1), Lock::Unknown);
}
