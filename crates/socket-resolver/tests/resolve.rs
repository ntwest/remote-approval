use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use socket_resolver::testkit::FakeSessions;
use socket_resolver::{SeatFile, SshSession, resolve_from};

const UID: u32 = 4242;
const SEAT_IP: &str = "100.64.0.7";

fn seats() -> SeatFile {
    SeatFile::parse("laptop 100.64.0.7\nmain 100.64.0.9\n")
}

fn me() -> u32 {
    std::process::id()
}

/// Our parent stands in for logind's leader; we stand in for its `sshd-session` child.
fn parent() -> u32 {
    std::os::unix::process::parent_id()
}

fn session(leader: u32, host: &str) -> SshSession {
    SshSession {
        leader_pid: leader,
        remote_host: host.to_owned(),
        uid: UID,
    }
}

fn agent_dir(home: &Path) -> PathBuf {
    let d = home.join(".ssh/agent");
    std::fs::create_dir_all(&d).expect("agent dir");
    d
}

fn bind(home: &Path, pid: u32, tag: &str) -> (UnixListener, PathBuf) {
    let path = agent_dir(home).join(format!("s.{tag}.sshd.{pid}.x{tag}"));
    (UnixListener::bind(&path).expect("bind"), path)
}

/// The tests run as the real user, so the peer uid check compares against our own uid.
fn real_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn sessions_for(leader: u32, host: &str) -> FakeSessions {
    FakeSessions(vec![SshSession {
        uid: real_uid(),
        ..session(leader, host)
    }])
}

#[test]
fn finds_socket_of_session_from_named_seat() {
    let home = tempfile::tempdir().expect("home");
    let (_l, path) = bind(home.path(), me(), "a");
    let got = resolve_from(
        "laptop",
        None,
        real_uid(),
        home.path(),
        Path::new("/proc"),
        &sessions_for(parent(), SEAT_IP).0,
        &seats(),
    )
    .expect("resolves");
    assert_eq!(got.socket, path);
    assert_eq!(got.leader_pid, parent());
    assert_eq!(got.owner_pid, me());
}

#[test]
fn named_seat_without_session_is_none() {
    let home = tempfile::tempdir().expect("home");
    let (_l, _p) = bind(home.path(), me(), "a");
    // The only session comes from main's address; laptop has none.
    let s = sessions_for(parent(), "100.64.0.9");
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none()
    );
}

#[test]
fn socket_with_wrong_listener_pid_is_none() {
    let home = tempfile::tempdir().expect("home");
    // A real child of the leader (us) is named as owner, but we, not it, are listening.
    let mut child = std::process::Command::new("sleep")
        .arg("5")
        .spawn()
        .expect("spawn");
    let (_l, _p) = bind(home.path(), child.id(), "a");
    let s = sessions_for(me(), SEAT_IP);
    let got = resolve_from(
        "laptop",
        None,
        real_uid(),
        home.path(),
        Path::new("/proc"),
        &s.0,
        &seats(),
    );
    let _ = child.kill();
    let _ = child.wait();
    assert!(got.is_none());
}

#[test]
fn socket_name_for_other_pid_is_ignored() {
    let home = tempfile::tempdir().expect("home");
    let (_l, _p) = bind(home.path(), me() + 1, "a");
    let s = sessions_for(parent(), SEAT_IP);
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none()
    );
}

#[test]
fn non_socket_file_is_ignored() {
    let home = tempfile::tempdir().expect("home");
    let path = agent_dir(home.path()).join(format!("s.a.sshd.{}.xa", me()));
    std::fs::write(&path, b"").expect("file");
    let s = sessions_for(parent(), SEAT_IP);
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none()
    );
}

#[test]
fn socket_of_other_uid_session_is_none() {
    let home = tempfile::tempdir().expect("home");
    let (_l, _p) = bind(home.path(), me(), "a");
    // logind says the session is the requester's (UID), but the listener runs as us.
    let s = FakeSessions(vec![session(parent(), SEAT_IP)]);
    assert!(
        resolve_from(
            "laptop",
            None,
            UID,
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none()
    );
}

#[test]
fn newest_socket_wins_within_session() {
    let home = tempfile::tempdir().expect("home");
    let (_l1, _old) = bind(home.path(), me(), "a");
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (_l2, new) = bind(home.path(), me(), "b");
    let got = resolve_from(
        "laptop",
        None,
        real_uid(),
        home.path(),
        Path::new("/proc"),
        &sessions_for(parent(), SEAT_IP).0,
        &seats(),
    )
    .expect("resolves");
    assert_eq!(got.socket, new);
}

#[test]
fn ssh_agent_own_socket_is_ignored() {
    let home = tempfile::tempdir().expect("home");
    let path = agent_dir(home.path()).join(format!("s.h.agent.{}.xa", me()));
    let _l = UnixListener::bind(&path).expect("bind");
    let s = sessions_for(parent(), SEAT_IP);
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none()
    );
}

#[test]
fn a_named_leader_only_takes_its_own_sessions_socket() {
    let home = tempfile::tempdir().expect("home");
    let (_l, path) = bind(home.path(), me(), "a");
    // Two sessions from the same seat: ours, with a working socket, and another with none.
    let other = 999_999;
    let s = FakeSessions(vec![
        SshSession {
            uid: real_uid(),
            ..session(parent(), SEAT_IP)
        },
        SshSession {
            uid: real_uid(),
            ..session(other, SEAT_IP)
        },
    ]);
    let ours = resolve_from(
        "laptop",
        Some(parent()),
        real_uid(),
        home.path(),
        Path::new("/proc"),
        &s.0,
        &seats(),
    )
    .expect("our session's socket");
    assert_eq!(ours.socket, path);
    assert!(
        resolve_from(
            "laptop",
            Some(other),
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none(),
        "the other session has no socket, and ours must not stand in for it"
    );
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_some()
    );
}

#[test]
fn resolve_from_reads_parents_under_proc_root() {
    let home = tempfile::tempdir().expect("home");
    let (_l, path) = bind(home.path(), me(), "a");
    // In this fake tree we are the child of leader 777, which only it knows about.
    let proc_root = tempfile::tempdir().expect("proc");
    let dir = proc_root.path().join(me().to_string());
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("stat"), format!("{} (t) S 777 1 1\n", me())).expect("stat");
    let s = sessions_for(777, SEAT_IP);
    let got = resolve_from(
        "laptop",
        None,
        real_uid(),
        home.path(),
        proc_root.path(),
        &s.0,
        &seats(),
    )
    .expect("found through the fake tree");
    assert_eq!(got.socket, path);
    assert!(
        resolve_from(
            "laptop",
            None,
            real_uid(),
            home.path(),
            Path::new("/proc"),
            &s.0,
            &seats()
        )
        .is_none(),
        "real /proc disagrees"
    );
}
