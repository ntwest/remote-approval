//! approve-pam must write nothing to stdout or stderr on any path: the frozen local card treats
//! any PAM message as the key cue.

use std::process::Command;

fn run_bin(env: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_approve-pam"));
    cmd.env_clear();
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
