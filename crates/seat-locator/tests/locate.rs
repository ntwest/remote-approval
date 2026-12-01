//! Choosing the seat for a request from a fake `/proc` tree, choices and SSH sessions.

use std::path::Path;

use host_lock::Lock;
use seat_choice::{ChoiceStore, Scope, note_used, store};
use seat_locator::{Located, NoSeat, Requester, Source, locate};
use socket_resolver::{SeatFile, SshSession};

const UID: u32 = 1000;
const LEADER: u32 = 4000;
const SOCKET: &str = "/run/user/1000/herdr.sock";

fn uid() -> u32 {
    // Choice files must be owned by the requester's uid; in tests that is whoever runs them.
    std::fs::metadata("/proc/self").map_or(UID, |m| std::os::unix::fs::MetadataExt::uid(&m))
}

/// `pid` with parent `parent` and, optionally, a herdr pane in its environment.
fn proc_entry(root: &Path, pid: u32, parent: u32, comm: &str, pane: Option<&str>) {
    requester::testkit::fake_proc_with_herdr(
        root,
        pid,
        parent,
        comm,
        0,
        pane,
        pane.map(|_| SOCKET),
    );
}

/// pkexec 4300 ← bash 4200 (a name with a space) ← user sshd-session 4100 ← leader 4000 ← 1.
fn ssh_tree(root: &Path, pane: Option<&str>) {
    ssh_tree_at(root, pane, SOCKET);
}

fn ssh_tree_at(root: &Path, pane: Option<&str>, socket: &str) {
    proc_entry(root, 1, 0, "systemd", None);
    proc_entry(root, LEADER, 1, "sshd-session", None);
    proc_entry(root, 4100, LEADER, "sshd-session", None);
    requester::testkit::fake_proc_with_herdr(
        root,
        4200,
        4100,
        "my shell",
        0,
        pane,
        pane.map(|_| socket),
    );
    requester::testkit::fake_proc_with_herdr(
        root,
        4300,
        4200,
        "pkexec",
        0,
        pane,
        pane.map(|_| socket),
    );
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

fn go(d: &Dirs, now: u64, remote: &str) -> Result<Located, NoSeat> {
    let r = Requester::read(&d.proc_root, 4300);
    locate(&r, &choices(d), now, &sessions(remote), &seats(), &|| {
        Lock::Unlocked
    })
}

#[test]
fn pane_choice_wins_over_all() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    store(
        &d.choices,
        &Scope::pane(SOCKET, "w1:p1").expect("pane"),
        "main",
        3600,
        1000,
    )
    .expect("pane");
    let got = go(&d, 1100, "100.64.0.10").expect("a seat");
    assert_eq!(got.seats, ["main"]);
    assert_eq!(
        got.source,
        Source::Pane(Scope::pane(SOCKET, "w1:p1").expect("pane"))
    );
}

#[test]
fn all_choice_when_no_pane_choice() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    let got = go(&d, 1100, "100.64.0.10").expect("a seat");
    assert_eq!(
        (got.seats, got.source),
        (vec!["asus".to_owned()], Source::All)
    );
}

#[test]
fn a_pane_choice_from_another_server_does_not_match() {
    let d = dirs();
    ssh_tree_at(&d.proc_root, Some("w1:p1"), "/run/user/1000/default.sock");
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    store(
        &d.choices,
        &Scope::pane("/run/user/1000/test.sock", "w1:p1").expect("pane"),
        "main",
        3600,
        1000,
    )
    .expect("pane");
    let got = go(&d, 1100, "100.64.0.10").expect("all choice");
    assert_eq!(
        (got.seats, got.source),
        (vec!["asus".to_owned()], Source::All)
    );
}

#[test]
fn expired_choices_fall_through_to_the_ssh_session() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    store(&d.choices, &Scope::All, "asus", 60, 1000).expect("all");
    let got = go(&d, 2000, "100.64.0.10").expect("a seat");
    assert_eq!(got.seats, ["main"]);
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
    assert_eq!(go(&d, now, "100.64.0.10").expect("a seat").seats, ["asus"]);
}

#[test]
fn the_requesters_ssh_session_names_the_seat() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    let got = go(&d, 1000, "100.64.0.10").expect("a seat");
    assert_eq!(got.seats, ["main"]);
    assert_eq!(got.source, Source::SshSession { leader_pid: LEADER });
}

#[test]
fn an_ssh_session_from_an_unlisted_address_gives_no_seat() {
    let d = dirs();
    ssh_tree(&d.proc_root, None);
    assert_eq!(go(&d, 1000, "100.99.0.1"), Err(NoSeat::NotChosen));
    assert_eq!(go(&d, 1000, "not an address"), Err(NoSeat::NotChosen));
}

#[test]
fn inside_a_herdr_pane_the_ssh_session_is_not_used() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("w1:p1"));
    assert_eq!(go(&d, 1000, "100.64.0.10"), Err(NoSeat::NotChosen));
}

#[test]
fn a_bad_pane_id_is_no_pane_but_still_inside_herdr() {
    let d = dirs();
    ssh_tree(&d.proc_root, Some("../../etc"));
    let r = Requester::read(&d.proc_root, 4300);
    assert_eq!(r.pane, None);
    assert!(r.in_herdr);
    // Inside herdr the SSH session never counts, even when the pane id is unusable.
    assert_eq!(go(&d, 1000, "100.64.0.10"), Err(NoSeat::NotChosen));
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
    let r = Requester::read(&d.proc_root, 4300);
    assert!(r.in_herdr);
    assert_eq!(
        r.pane,
        Scope::pane(SOCKET, "w1:p1"),
        "the nearest pane id counts for choices"
    );
    assert_eq!(go(&d, 1000, "100.64.0.10"), Err(NoSeat::NotChosen));
}

#[test]
fn ancestry_stops_at_64() {
    let d = dirs();
    // A chain of 100 processes; the session leader sits beyond the 64th.
    for pid in 2..=101 {
        proc_entry(&d.proc_root, 10_000 + pid, 10_000 + pid + 1, "sh", None);
    }
    proc_entry(&d.proc_root, 10_102, 1, "sshd-session", None);
    let r = Requester::read(&d.proc_root, 10_002);
    assert_eq!(r.ancestors.len(), 64);
    let s = vec![SshSession {
        leader_pid: 10_102,
        remote_host: "100.64.0.10".to_owned(),
        uid: UID,
    }];
    // Past 64 the leader is out of sight, so this reads as a desktop request.
    assert!(locate(&r, &choices(&d), 1000, &s, &seats(), &|| { Lock::Unlocked }).is_err());
}

#[test]
fn a_missing_process_has_no_pane_and_no_ancestors_past_itself() {
    let d = dirs();
    let r = Requester::read(&d.proc_root, 4300);
    assert_eq!(r.pane, None);
    assert_eq!(r.ancestors, vec![4300]);
}

/// A desktop requester: bash 2200 in a terminal under the compositor, no SSH session above it.
fn desktop_tree(root: &Path) {
    proc_entry(root, 1, 0, "systemd", None);
    proc_entry(root, 2000, 1, "Hyprland", None);
    proc_entry(root, 2100, 2000, "foot", None);
    proc_entry(root, 2200, 2100, "bash", None);
}

fn desktop(
    d: &Dirs,
    sessions: &[SshSession],
    lock: Lock,
    asked: &std::cell::Cell<u32>,
) -> Result<Located, NoSeat> {
    let r = Requester::read(&d.proc_root, 2200);
    let host_lock = || {
        asked.set(asked.get() + 1);
        lock
    };
    locate(&r, &choices(d), 1000, sessions, &seats(), &host_lock)
}

fn session_from(leader: u32, ip: &str) -> SshSession {
    SshSession {
        leader_pid: leader,
        remote_host: ip.to_owned(),
        uid: UID,
    }
}

#[test]
fn a_desktop_request_while_unlocked_steps_aside() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let got = desktop(&d, &sessions("100.64.0.10"), Lock::Unlocked, &asked);
    assert_eq!(got, Err(NoSeat::HostUnlocked(Lock::Unlocked)));
    assert_eq!(asked.get(), 1);
    assert_eq!(
        NoSeat::HostUnlocked(Lock::Unlocked).to_string(),
        "desktop request while this host is unlocked"
    );
}

#[test]
fn unknown_lock_counts_as_unlocked() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let got = desktop(&d, &sessions("100.64.0.10"), Lock::Unknown, &asked);
    assert_eq!(got, Err(NoSeat::HostUnlocked(Lock::Unknown)));
    assert_eq!(
        NoSeat::HostUnlocked(Lock::Unknown).to_string(),
        "desktop request while this host is unlocked; lock state unknown"
    );
}

#[test]
fn a_desktop_request_while_locked_goes_to_the_connected_seat() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let got = desktop(&d, &sessions("100.64.0.10"), Lock::Locked, &asked).expect("a seat");
    assert_eq!(got.seats, ["main"]);
    assert_eq!(got.source, Source::Desktop);
    assert_eq!(
        got.source.to_string(),
        "a desktop request while this host is locked"
    );
}

#[test]
fn two_sessions_from_one_seat_are_one_seat() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let s = [
        session_from(4000, "100.64.0.10"),
        session_from(5000, "100.64.0.10"),
    ];
    assert_eq!(
        desktop(&d, &s, Lock::Locked, &asked).expect("a seat").seats,
        ["main"]
    );
}

#[test]
fn desktop_request_while_locked_races_every_connected_seat() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let s = [
        session_from(4000, "100.64.0.10"),
        session_from(5000, "100.64.0.11"),
        session_from(6000, "100.64.0.11"),
    ];
    let got = desktop(&d, &s, Lock::Locked, &asked).expect("seats");
    assert_eq!(got.seats, ["asus", "main"]);
    assert_eq!(got.source, Source::Desktop);
}

#[test]
fn no_connected_seat_is_not_chosen() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    let asked = std::cell::Cell::new(0);
    let s = [session_from(4000, "100.99.0.1")];
    assert_eq!(
        desktop(&d, &s, Lock::Locked, &asked),
        Err(NoSeat::NotChosen)
    );
}

#[test]
fn an_all_choice_wins_over_the_desktop_rule() {
    let d = dirs();
    desktop_tree(&d.proc_root);
    store(&d.choices, &Scope::All, "asus", 3600, 1000).expect("all");
    let asked = std::cell::Cell::new(0);
    let got = desktop(&d, &sessions("100.64.0.10"), Lock::Unlocked, &asked).expect("a seat");
    assert_eq!(got.seats, ["asus"]);
    assert_eq!(asked.get(), 0, "the lock is not asked");
}

#[test]
fn ssh_and_herdr_requests_never_ask_the_lock() {
    let asked = std::cell::Cell::new(0);
    let host_lock = || {
        asked.set(asked.get() + 1);
        Lock::Locked
    };
    for pane in [None, Some("w1:p1")] {
        let d = dirs();
        ssh_tree(&d.proc_root, pane);
        let r = Requester::read(&d.proc_root, 4300);
        let _ = locate(
            &r,
            &choices(&d),
            1000,
            &sessions("100.64.0.10"),
            &seats(),
            &host_lock,
        );
    }
    assert_eq!(asked.get(), 0);
}

fn choices(d: &Dirs) -> ChoiceStore {
    ChoiceStore {
        dir: d.choices.clone(),
        used: d.used.clone(),
        uid: uid(),
    }
}
