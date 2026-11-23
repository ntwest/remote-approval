//! approve-pam must write nothing to stdout or stderr on any path: the frozen local card treats
//! any PAM message as the key cue.

use std::process::Command;

fn run_bin(env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_approve-pam"));
    cmd.env_clear();
    // Keep test runs out of the real journal; a test that wants the lines names a socket.
    cmd.env(
        "REMOTE_APPROVAL_TEST_LOG",
        "/nonexistent/remote-approval-test-log",
    );
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("runs")
}

#[test]
fn no_pam_user_is_silent_and_fails() {
    let out = run_bin(&[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
}

#[test]
fn unknown_user_is_silent_and_fails() {
    let out = run_bin(&[("PAM_USER", "no-such-user-remote-approval")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
}

#[test]
fn real_user_without_setup_is_silent_and_fails() {
    let user = nix::unistd::User::from_uid(nix::unistd::getuid())
        .ok()
        .flatten()
        .expect("passwd entry")
        .name;
    let out = run_bin(&[("PAM_USER", &user)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
}

#[test]
fn test_builds_send_log_lines_to_the_socket_the_test_names() {
    let tmp = tempfile::tempdir().expect("tmp");
    let path = tmp.path().join("log.sock");
    let sock = std::os::unix::net::UnixDatagram::bind(&path).expect("bind");
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("timeout");
    let out = run_bin(&[("REMOTE_APPROVAL_TEST_LOG", path.to_str().expect("utf8"))]);
    assert_eq!(out.status.code(), Some(1));
    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).expect("a log line");
    let line = String::from_utf8_lossy(&buf[..n]);
    assert!(line.contains("step aside: no PAM user"), "{line}");
}

#[test]
fn was_refused_without_a_note_is_silent_and_says_no() {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_approve-pam"));
    cmd.env_clear()
        .env(
            "REMOTE_APPROVAL_TEST_LOG",
            "/nonexistent/remote-approval-test-log",
        )
        .arg("--was-refused");
    let out = cmd.output().expect("runs");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
}
