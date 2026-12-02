//! Which seat the owner's choices give a local caller, from a fake `/proc` tree and choice
//! folder. No logind, no real socket of any user.

use std::path::Path;
use std::sync::Arc;

use seat_agent_proxy::{Caller, LiveSeats, RelaySeats};
use seat_choice::{ChoiceStore, Scope, store};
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
    assert_eq!(r.seats.chosen(&caller()).as_deref(), Some("legion"));
}

#[test]
fn the_choice_for_everything_holds_when_the_pane_has_none() {
    let r = rig(Some("w1:p1"));
    choose(&r.tmp.path().join("choices"), &Scope::All, "asus", 3600);
    assert_eq!(r.seats.chosen(&caller()).as_deref(), Some("asus"));
}

#[test]
fn no_choice_and_an_expired_choice_choose_nothing() {
    let r = rig(None);
    assert_eq!(r.seats.chosen(&caller()), None);
    choose(&r.tmp.path().join("choices"), &Scope::All, "asus", 10);
    // Set at NOW with ten seconds of life; the clock is later than that.
    let later = LiveSeats {
        now: || NOW + 11,
        ..r.seats
    };
    assert_eq!(later.chosen(&caller()), None);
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
    assert_eq!(r.seats.chosen(&caller()), None);
}

#[test]
fn nothing_is_connected_without_sessions() {
    let r = rig(None);
    std::fs::write(r.tmp.path().join("seats"), "legion 100.64.0.9\n").expect("seats");
    assert!(r.seats.connect("legion").is_none());
    assert!(r.seats.connect_all().is_empty());
}
