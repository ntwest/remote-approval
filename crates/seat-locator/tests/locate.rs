//! Choosing the seat for a request from a fake `/proc` tree, choices and SSH sessions.

use std::path::Path;

use seat_choice::{Scope, note_used, store};
use seat_locator::{Located, Source, locate, requester};
use socket_resolver::{SeatFile, SshSession};

const UID: u32 = 1000;
const LEADER: u32 = 4000;

fn uid() -> u32 {
    // Choice files must be owned by the requester's uid; in tests that is whoever runs them.
    std::fs::metadata("/proc/self").map_or(UID, |m| std::os::unix::fs::MetadataExt::uid(&m))
}

/// `pid` with parent `parent` and, optionally, a herdr pane in its environment.
fn proc_entry(root: &Path, pid: u32, parent: u32, comm: &str, pane: Option<&str>) {
    let dir = root.join(pid.to_string());
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("stat"),
        format!("{pid} ({comm}) S {parent} {pid} {pid} 0 -1 4194560 0 0 0 0\n"),
    )
    .expect("stat");
    let mut env = b"HOME=/home/ntw\0PATH=/usr/bin\0".to_vec();
    if let Some(p) = pane {
        env.extend_from_slice(format!("HERDR_PANE_ID={p}\0").as_bytes());
    }
    std::fs::write(dir.join("environ"), env).expect("environ");
}

/// pkexec 4300 ← bash 4200 (a name with a space) ← user sshd-session 4100 ← leader 4000 ← 1.
fn ssh_tree(root: &Path, pane: Option<&str>) {
    proc_entry(root, 1, 0, "systemd", None);
    proc_entry(root, LEADER, 1, "sshd-session", None);
    proc_entry(root, 4100, LEADER, "sshd-session", None);
    proc_entry(root, 4200, 4100, "my shell", pane);
    proc_entry(root, 4300, 4200, "pkexec", pane);
}

fn sessions(remote: &str) -> Vec<SshSession> {
    vec![SshSession {
        leader_pid: LEADER,
        remote_host: remote.to_owned(),
        uid: UID,
    }]
}

fn seats() -> SeatFile {
    SeatFile::parse("main 100.64.0.10\nasus 100.64.0.11\n")
}

struct Dirs {
    _tmp: tempfile::TempDir,
    proc_root: std::path::PathBuf,
    choices: std::path::PathBuf,
    used: std::path::PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().expect("tmp");
    let d = |n: &str| {
        let p = tmp.path().join(n);
        std::fs::create_dir_all(&p).expect("dir");
        p
    };
    Dirs {
        proc_root: d("proc"),
        choices: d("choices"),
        used: d("used"),
        _tmp: tmp,
    }
}

fn go(d: &Dirs, now: u64, remote: &str) -> Option<Located> {
    let r = requester(&d.proc_root, 4300);
    locate(
        &r,
        &d.choices,
        &d.used,
        uid(),
        now,
        &sessions(remote),
        &seats(),
    )
}

#[test]
fn pane_choice_wins_over_all() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    store(
        &d.choices,
        &Scope::pane("w1:p1").expect("pane"),
        "main",
        3600,
        1000,
    )
    .expect("pane");
    let got = go(&d, 1100, "100.64.0.10").expect("a seat");
    assert_eq!(got.seat, "main");
    assert_eq!(
        got.source,
        Source::Pane(Scope::pane("w1:p1").expect("pane"))
    );
}

#[test]
fn all_choice_when_no_pane_choice() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    let got = go(&d, 1100, "100.64.0.10").expect("a seat");
    assert_eq!((got.seat.as_str(), got.source), ("asus", Source::All));
}

#[test]
fn expired_choices_fall_through_to_the_ssh_session() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    store(&d.choices, &Scope::All, "asus", 60, 1000).expect("all");
    let got = go(&d, 2000, "100.64.0.10").expect("a seat");
    assert_eq!(got.seat, "main");
}

#[test]
fn a_used_choice_is_still_live() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    // Set long ago with a one-hour clock; the use note was just written, so it is live now.
    store(&d.choices, &Scope::All, "asus", 3600, 1).expect("all");
    note_used(&d.used, uid(), &Scope::All);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time")
        .as_secs();
    assert_eq!(go(&d, now, "100.64.0.10").expect("a seat").seat, "asus");
}

#[test]
fn the_requesters_ssh_session_names_the_seat() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    let got = go(&d, 1000, "100.64.0.10").expect("a seat");
    assert_eq!(got.seat, "main");
    assert_eq!(got.source, Source::SshSession { leader_pid: LEADER });
}

#[test]
fn an_ssh_session_from_an_unlisted_address_gives_no_seat() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    assert_eq!(go(&d, 1000, "100.99.0.1"), None);
    assert_eq!(go(&d, 1000, "not an address"), None);
}

#[test]
fn inside_a_herdr_pane_the_ssh_session_is_not_used() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    assert_eq!(go(&d, 1000, "100.64.0.10"), None);
}

#[test]
fn a_bad_pane_id_is_no_pane_but_still_inside_herdr() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("../../etc"));
    let r = requester(&d.proc_root, 4300);
    assert_eq!(r.pane, None);
    assert!(r.in_herdr);
    // Inside herdr the SSH session never counts, even when the pane id is unusable.
    assert_eq!(go(&d, 1000, "100.64.0.10"), None);
}

#[test]
fn a_requester_that_cleared_its_environment_is_still_inside_herdr() {
    let d = dirs();
    // The pane's shell carries the pane id; pkexec under `env -i` does not.
    proc_entry(&d.proc_root, 1, 0, "systemd", None);
    proc_entry(&d.proc_root, LEADER, 1, "sshd-session", None);
    proc_entry(&d.proc_root, 4100, LEADER, "sshd-session", None);
    proc_entry(&d.proc_root, 4200, 4100, "bash", Some("w1:p1"));
    proc_entry(&d.proc_root, 4300, 4200, "pkexec", None);
    let r = requester(&d.proc_root, 4300);
    assert!(r.in_herdr);
    assert_eq!(
        r.pane,
        Scope::pane("w1:p1"),
        "the nearest pane id counts for choices"
    );
    assert_eq!(go(&d, 1000, "100.64.0.10"), None);
}

#[test]
fn ancestry_stops_at_64() {
    let d = dirs();
    // A chain of 100 processes; the session leader sits beyond the 64th.
    for pid in 2..=101 {
        proc_entry(&d.proc_root, 10_000 + pid, 10_000 + pid + 1, "sh", None);
    }
    proc_entry(&d.proc_root, 10_102, 1, "sshd-session", None);
    let r = requester(&d.proc_root, 10_002);
    assert_eq!(r.ancestors.len(), 64);
    let s = vec![SshSession {
        leader_pid: 10_102,
        remote_host: "100.64.0.10".to_owned(),
        uid: UID,
    }];
    assert_eq!(
        locate(&r, &d.choices, &d.used, uid(), 1000, &s, &seats()),
        None
    );
}

#[test]
fn a_missing_process_has_no_pane_and_no_ancestors_past_itself() {
    let d = dirs();
    let r = requester(&d.proc_root, 4300);
    assert_eq!(r.pane, None);
    assert_eq!(r.ancestors, vec![4300]);
}
