//! The seats file and choice files, as `seat-choice` now owns them.

use std::net::IpAddr;

use seat_choice::{Choice, Scope, SeatFile, forget, pane_scopes, store, time_left};

fn ip(s: &str) -> IpAddr {
    s.parse().expect("ip")
}

const SOCKET: &str = "/run/user/1000/herdr.sock";

#[test]
fn seat_file_names_only_usable_seats() {
    let f = SeatFile::parse(
        "# seats\nmain 1.2.3.4 fd7a::9\n\nlaptop not-an-ip\na/b 1.2.3.5\nbare\nasus 1.2.3.6\n",
    );
    assert_eq!(f.names(), ["main", "asus"]);
    assert_eq!(f.addresses("main"), [ip("1.2.3.4"), ip("fd7a::9")]);
    assert_eq!(f.addresses("laptop"), Vec::<IpAddr>::new());
    assert_eq!(f.seat_for(ip("1.2.3.6")), Some("asus".to_owned()));
    assert_eq!(
        f.seat_for(ip("1.2.3.5")),
        None,
        "an invalid name never counts"
    );
}

#[test]
fn pane_scopes_lists_only_valid_pane_files() {
    let tmp = tempfile::tempdir().expect("tmp");
    store(
        tmp.path(),
        &Scope::pane(SOCKET, "w1:p2").expect("pane"),
        "main",
        60,
        1,
    )
    .expect("store");
    store(
        tmp.path(),
        &Scope::pane(SOCKET, "w1:p1").expect("pane"),
        "main",
        60,
        1,
    )
    .expect("store");
    store(tmp.path(), &Scope::All, "main", 60, 1).expect("store");
    std::fs::write(tmp.path().join("pane-a b"), "x").expect("odd");
    std::fs::write(tmp.path().join("pane-v2-w1:p3"), "x").expect("legacy");
    assert_eq!(
        pane_scopes(tmp.path()),
        [
            Scope::pane(SOCKET, "w1:p1").expect("p"),
            Scope::pane(SOCKET, "w1:p2").expect("p")
        ]
    );
    assert_eq!(
        pane_scopes(&tmp.path().join("missing")),
        Vec::<Scope>::new()
    );
}

#[test]
fn forget_removes_one_choice() {
    let tmp = tempfile::tempdir().expect("tmp");
    let pane = Scope::pane(SOCKET, "w1:p1").expect("pane");
    store(tmp.path(), &pane, "main", 60, 1).expect("store");
    store(tmp.path(), &Scope::All, "main", 60, 1).expect("store");
    forget(tmp.path(), &pane);
    assert!(!tmp.path().join(pane.file_name()).exists());
    assert!(tmp.path().join("all").exists());
    forget(tmp.path(), &pane);
}

#[test]
fn time_left_counts_from_the_last_use() {
    let c = Choice {
        seat: "main".to_owned(),
        set_unix: 1000,
        idle_secs: 100,
    };
    assert_eq!(time_left(&c, None, 1040), Some(60));
    assert_eq!(time_left(&c, Some(1050), 1100), Some(50));
    assert_eq!(time_left(&c, None, 1100), None);
}
