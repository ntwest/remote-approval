//! Which seat the owner's choices give a local caller, from a fake `/proc` tree and choice
//! folder. No logind, no real socket of any user.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;

use seat_agent_proxy::{Caller, LiveSeats, RelaySeats};
use seat_choice::{ChoiceStore, Scope, store};
use socket_resolver::SshSession;
use socket_resolver::testkit::FakeSessions;

const SOCKET: &str = "/run/user/1000/herdr.sock";
const PID: u32 = 4200;
const NOW: u64 = 1_000;

fn uid() -> u32 {
    // Choice files must be owned by the uid that reads them; in tests that is whoever runs them.
    std::fs::metadata("/proc/self").map_or(1000, |m| std::os::unix::fs::MetadataExt::uid(&m))
}

struct Rig {
    tmp: tempfile::TempDir,
    seats: LiveSeats,
}

fn rig(pane: Option<&str>) -> Rig {
    let tmp = tempfile::tempdir().expect("tmp");
    let proc_root = tmp.path().join("proc");
    requester::testkit::fake_proc(&proc_root, 1, 0, "systemd", 0, None);
    requester::testkit::fake_proc_with_herdr(
        &proc_root,
        PID,
        1,
        "ssh",
        0,
        pane,
        pane.map(|_| SOCKET),
    );
    let seats = LiveSeats {
        choices: ChoiceStore {
            dir: tmp.path().join("choices"),
            used: tmp.path().join("used"),
            uid: uid(),
        },
        seats_file: tmp.path().join("seats"),
        home: tmp.path().join("home"),
        proc_root,
        sessions: Arc::new(FakeSessions(Vec::new())),
        now: || NOW,
    };
    Rig { tmp, seats }
}

fn caller() -> Caller {
    Caller {
        pid: i32::try_from(PID).expect("pid"),
        start: 0,
        verified: true,
        destination: None,
        command: None,
    }
}

fn choose(dir: &Path, scope: &Scope, seat: &str, idle_secs: u64) {
    store(dir, scope, seat, idle_secs, NOW).expect("store");
}

#[test]
fn a_pane_choice_beats_the_choice_for_everything() {
    let r = rig(Some("w1:p1"));
    let dir = r.tmp.path().join("choices");
    choose(&dir, &Scope::All, "asus", 3600);
    choose(
        &dir,
        &Scope::pane(SOCKET, "w1:p1").expect("pane"),
        "legion",
        3600,
    );
    assert_eq!(
        r.seats.chosen(&caller()).expect("placed").as_deref(),
        Some("legion")
    );
}

#[test]
fn the_choice_for_everything_holds_when_the_pane_has_none() {
    let r = rig(Some("w1:p1"));
    choose(&r.tmp.path().join("choices"), &Scope::All, "asus", 3600);
    assert_eq!(
        r.seats.chosen(&caller()).expect("placed").as_deref(),
        Some("asus")
    );
}

#[test]
fn no_choice_and_an_expired_choice_choose_nothing() {
    let r = rig(None);
    assert_eq!(r.seats.chosen(&caller()), Ok(None));
    choose(&r.tmp.path().join("choices"), &Scope::All, "asus", 10);
    // Set at NOW with ten seconds of life; the clock is later than that.
    let later = LiveSeats {
        now: || NOW + 11,
        ..r.seats
    };
    assert_eq!(later.chosen(&caller()), Ok(None));
}

#[test]
fn a_pane_choice_for_another_pane_does_not_apply() {
    let r = rig(Some("w1:p1"));
    choose(
        &r.tmp.path().join("choices"),
        &Scope::pane(SOCKET, "w1:p2").expect("pane"),
        "legion",
        3600,
    );
    assert_eq!(r.seats.chosen(&caller()), Ok(None));
}

#[test]
fn a_caller_whose_process_changed_or_is_gone_cannot_be_placed() {
    let r = rig(Some("w1:p1"));
    choose(&r.tmp.path().join("choices"), &Scope::All, "asus", 3600);
    // A different start time: the pid belongs to another process now.
    let taken_over = Caller {
        start: 99,
        ..caller()
    };
    assert!(r.seats.chosen(&taken_over).is_err());
    let gone = Caller {
        pid: 777,
        ..caller()
    };
    assert!(r.seats.chosen(&gone).is_err());
}

#[test]
fn nothing_is_connected_without_sessions() {
    let r = rig(None);
    std::fs::write(r.tmp.path().join("seats"), "legion 100.64.0.9\n").expect("seats");
    assert!(r.seats.connect("legion").is_none());
    assert!(r.seats.connect_all().is_empty());
}

// The tests below stand in for logind and `sshd-session` as socket-resolver's own do: this
// process is the user's `sshd-session`, and its parent is the session's leader.

fn real_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

/// Seats `legion` and `asus` at two addresses, with these sessions, and sockets under a fresh
/// home; the real `/proc` is read.
fn resolving(sessions: Vec<SshSession>) -> (tempfile::TempDir, LiveSeats) {
    let tmp = tempfile::tempdir().expect("tmp");
    std::fs::write(
        tmp.path().join("seats"),
        "legion 100.64.0.7\nasus 100.64.0.9\n",
    )
    .expect("seats");
    let seats = LiveSeats {
        choices: ChoiceStore {
            dir: tmp.path().join("choices"),
            used: tmp.path().join("used"),
            uid: real_uid(),
        },
        seats_file: tmp.path().join("seats"),
        home: tmp.path().join("home"),
        proc_root: "/proc".into(),
        sessions: Arc::new(FakeSessions(sessions)),
        now: || NOW,
    };
    (tmp, seats)
}

fn session(leader: u32, host: &str) -> SshSession {
    SshSession {
        leader_pid: leader,
        remote_host: host.to_owned(),
        uid: real_uid(),
    }
}

/// A listening socket named as OpenSSH names a forwarded one for `owner`.
fn plant(home: &Path, owner: u32, tag: &str) -> UnixListener {
    let dir = home.join(".ssh/agent");
    std::fs::create_dir_all(&dir).expect("agent dir");
    UnixListener::bind(dir.join(format!("s.{tag}.sshd.{owner}.x{tag}"))).expect("bind")
}

fn leader() -> u32 {
    std::os::unix::process::parent_id()
}

#[test]
fn the_seat_whose_session_owns_the_socket_connects() {
    let (tmp, seats) = resolving(vec![session(leader(), "100.64.0.7")]);
    let _l = plant(&tmp.path().join("home"), std::process::id(), "a");
    assert!(seats.connect("legion").is_some());
}

#[test]
fn a_socket_from_another_seats_session_is_refused() {
    // The only session is asus's address; legion has none, so legion's request finds nothing.
    let (tmp, seats) = resolving(vec![session(leader(), "100.64.0.9")]);
    let _l = plant(&tmp.path().join("home"), std::process::id(), "a");
    assert!(seats.connect("legion").is_none());
    assert!(seats.connect("asus").is_some());
}

#[test]
fn a_socket_whose_listener_is_not_its_named_owner_is_refused() {
    let (tmp, seats) = resolving(vec![session(std::process::id(), "100.64.0.7")]);
    let mut child = std::process::Command::new("sleep")
        .arg("5")
        .spawn()
        .expect("spawn");
    // Named for the child, which is not the one listening.
    let _l = plant(&tmp.path().join("home"), child.id(), "a");
    let got = seats.connect("legion");
    let _ = child.kill();
    let _ = child.wait();
    assert!(got.is_none());
}

#[test]
fn connect_all_returns_only_verified_seats() {
    // legion's session is the real leader of this process; asus's leader is not.
    let (tmp, seats) = resolving(vec![
        session(leader(), "100.64.0.7"),
        session(1, "100.64.0.9"),
    ]);
    let _l = plant(&tmp.path().join("home"), std::process::id(), "a");
    let names: Vec<String> = seats.connect_all().into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["legion"]);
}
