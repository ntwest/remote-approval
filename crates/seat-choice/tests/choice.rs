//! Storing, reading and expiring seat choices.

use std::os::unix::fs::{PermissionsExt, symlink};

use seat_choice::{
    Choice, DEFAULT_IDLE_SECS, Scope, live_seat, load, note_used, parse_duration, store, used_unix,
    valid_seat,
};

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

const SOCKET: &str = "/run/user/1000/herdr.sock";

#[test]
fn store_then_load_round_trips() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path().join("choices");
    let pane = Scope::pane(SOCKET, "w93:pA").expect("pane");
    store(&dir, &pane, "main", DEFAULT_IDLE_SECS, 1000).expect("store");
    assert_eq!(
        load(&dir, uid(), &pane),
        Some(Choice {
            seat: "main".to_owned(),
            set_unix: 1000,
            idle_secs: 28800
        })
    );
    assert_eq!(load(&dir, uid(), &Scope::All), None);
    let mode = std::fs::metadata(dir.join(pane.file_name()))
        .expect("meta")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(pane.file_name().starts_with("pane-@"));
    assert!(pane.file_name().ends_with("-w93:pA"));
    assert_eq!(Scope::All.file_name(), "all");
}

/// The pane file name is stored state: a target keeps reading files that an older build wrote.
/// Pin the exact name, so a change to the socket digest cannot orphan live choices.
#[test]
fn a_pane_file_name_is_the_lowercase_sha256_of_the_socket_path() {
    let pane = Scope::pane(SOCKET, "w93:pA").expect("pane");
    assert_eq!(
        pane.file_name(),
        "pane-@254d9c99f6a1da2303d00b0afb81357a21d6346b6e69e74b18a96a80e72f25fd-w93:pA"
    );
}

#[test]
fn auto_removes_the_choice() {
    let tmp = tempfile::tempdir().expect("tmp");
    store(tmp.path(), &Scope::All, "main", 60, 1000).expect("store");
    store(tmp.path(), &Scope::All, "auto", 60, 1001).expect("auto");
    assert_eq!(load(tmp.path(), uid(), &Scope::All), None);
    assert!(!tmp.path().join("all").exists());
}

#[test]
fn a_choice_expires_after_its_idle_time() {
    let c = Choice {
        seat: "main".to_owned(),
        set_unix: 1000,
        idle_secs: 100,
    };
    assert_eq!(live_seat(&c, None, 1099), Some("main"));
    assert_eq!(live_seat(&c, None, 1100), None);
}

#[test]
fn a_use_restarts_the_clock() {
    let c = Choice {
        seat: "main".to_owned(),
        set_unix: 1000,
        idle_secs: 100,
    };
    assert_eq!(live_seat(&c, Some(1099), 1110), Some("main"));
    // A use older than the choice does not extend it.
    assert_eq!(live_seat(&c, Some(900), 1100), None);
}

#[test]
fn used_notes_are_per_uid_and_scope() {
    let tmp = tempfile::tempdir().expect("tmp");
    assert_eq!(used_unix(tmp.path(), 1000, &Scope::All), None);
    note_used(tmp.path(), 1000, &Scope::All);
    assert!(used_unix(tmp.path(), 1000, &Scope::All).is_some());
    assert_eq!(used_unix(tmp.path(), 1001, &Scope::All), None);
    assert!(tmp.path().join("1000-all").exists());
}

#[test]
fn symlink_fifo_foreign_or_oversized_files_are_no_choice() {
    let tmp = tempfile::tempdir().expect("tmp");
    let dir = tmp.path();
    // A symlink to a valid choice.
    let real = tmp.path().join("real");
    std::fs::write(&real, "seat=main\nset=1\nidle=60\n").expect("real");
    symlink(&real, dir.join("all")).expect("link");
    assert_eq!(load(dir, uid(), &Scope::All), None);
    std::fs::remove_file(dir.join("all")).expect("rm");
    // A FIFO must not hang.
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dir.join("all"),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("fifo");
    assert_eq!(load(dir, uid(), &Scope::All), None);
    std::fs::remove_file(dir.join("all")).expect("rm");
    // Owned by someone else: the requester's uid is not ours.
    std::fs::write(dir.join("all"), "seat=main\nset=1\nidle=60\n").expect("write");
    assert_eq!(load(dir, uid() + 1, &Scope::All), None);
    // Oversized.
    std::fs::write(
        dir.join("all"),
        format!("seat=main\nset=1\nidle=60\n{}", "#".repeat(300)),
    )
    .expect("write");
    assert_eq!(load(dir, uid(), &Scope::All), None);
    // A bad seat name, or a missing key.
    std::fs::write(dir.join("all"), "seat=../x\nset=1\nidle=60\n").expect("write");
    assert_eq!(load(dir, uid(), &Scope::All), None);
    std::fs::write(dir.join("all"), "seat=main\nset=1\n").expect("write");
    assert_eq!(load(dir, uid(), &Scope::All), None);
}

#[test]
fn odd_pane_ids_are_refused() {
    for bad in ["a/b", "..", "a\nb", "", &"x".repeat(65)] {
        assert!(Scope::pane(SOCKET, bad).is_none(), "{bad:?}");
    }
    assert!(Scope::pane("", "w93:pA").is_none());
    assert!(Scope::pane(SOCKET, "w93:pA").is_some());
    assert!(Scope::pane(SOCKET, &"x".repeat(64)).is_some());
}

#[test]
fn seat_names_follow_the_rule() {
    assert!(valid_seat("main") && valid_seat("omarchy-legion.laptop_2") && valid_seat("auto"));
    for bad in ["", "a b", "a/b", "ma:in", &"x".repeat(65)] {
        assert!(!valid_seat(bad), "{bad:?}");
    }
}

#[test]
fn durations_parse() {
    assert_eq!(parse_duration("90"), Some(90));
    assert_eq!(parse_duration("30m"), Some(1800));
    assert_eq!(parse_duration("8h"), Some(28800));
    assert_eq!(parse_duration("2d"), Some(172_800));
    for bad in ["0", "31d", "x", "", "5w", "-1"] {
        assert_eq!(parse_duration(bad), None, "{bad:?}");
    }
}
