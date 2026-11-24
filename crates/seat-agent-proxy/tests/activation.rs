//! Socket activation: the service takes its two listening sockets from systemd, by name.
//!
//! The sockets must be descriptors 3 and 4 of a process whose pid is `LISTEN_PID`, so the test
//! runs itself again as that process: a shell moves the two sockets, passed as its stdin and
//! stdout, to 3 and 4 and execs this binary with `LISTEN_PID` set to its own pid.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};

use seat_agent_proxy::activation::systemd_listeners;

/// Set in the child run: the directory holding the sockets the parent bound.
const CHILD_DIR: &str = "ACTIVATION_TEST_DIR";

#[test]
fn takes_both_listeners_from_systemd() {
    if let Some(dir) = std::env::var_os(CHILD_DIR) {
        let mut got = systemd_listeners()
            .expect("takes the passed sockets")
            .expect("socket-activated");
        for name in [layout::SEAT_FD_NAME, layout::LOCAL_FD_NAME] {
            let listener = got.remove(name).expect(name);
            let addr = listener.local_addr().expect("address");
            let want = Path::new(&dir).join(format!("{name}.sock"));
            assert_eq!(addr.as_pathname(), Some(want.as_path()), "{name}");
        }
        assert!(got.is_empty(), "only the two sockets");
        return;
    }
    let dir = tempfile::tempdir().expect("tmp");
    let bind = |name: &str| {
        let l = UnixListener::bind(dir.path().join(format!("{name}.sock"))).expect("bind");
        Stdio::from(OwnedFd::from(l))
    };
    // Passed in the other order from the one the service asks for: names decide, not places.
    let (first, second) = (bind(layout::LOCAL_FD_NAME), bind(layout::SEAT_FD_NAME));
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#"exec 3<&0 4<&1 </dev/null >&2; export LISTEN_PID=$$; exec "$0" "$@""#,
        ])
        .arg(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "takes_both_listeners_from_systemd",
            "--nocapture",
        ])
        .env(CHILD_DIR, dir.path())
        .env("LISTEN_FDS", "2")
        .env(
            "LISTEN_FDNAMES",
            format!("{}:{}", layout::LOCAL_FD_NAME, layout::SEAT_FD_NAME),
        )
        .stdin(first)
        .stdout(second)
        .stderr(Stdio::piped())
        .output()
        .expect("child");
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{log}");
    assert!(log.contains("1 passed"), "the child ran the test: {log}");
}

#[test]
fn not_socket_activated_without_listen_pid() {
    if std::env::var_os(CHILD_DIR).is_some() {
        return;
    }
    // This test process was not started by systemd, so the service binds its own sockets.
    assert!(systemd_listeners().expect("no error").is_none());
}
