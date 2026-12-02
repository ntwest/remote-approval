use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use approve_pam::{Config, Host, Verdict, run};
use host_lock::Lock;
use requester::{Record, write_record};
use seat::testkit::{Mode, serve};
use socket_resolver::testkit::FakeSessions;
use socket_resolver::{SeatFile, SshSession};
use trust::testkit::SoftSkKey;

const SEAT_IP: &str = "100.64.0.7";
const SUBJECT: u32 = 4242;

/// A seat with no session in these tests.
const OTHER_IP: &str = "100.64.0.9";

fn seats() -> SeatFile {
    SeatFile::parse(&format!("laptop {SEAT_IP}\nmain {OTHER_IP}\n"))
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn fake_proc(root: &Path, pid: u32, start: u64) {
    fake_proc_under(root, pid, start, 1);
}

/// `pid` as a child of `parent`, such as an SSH session's leader.
fn fake_proc_under(root: &Path, pid: u32, start: u64, parent: u32) {
    requester::testkit::fake_proc(root, pid, parent, "bash", start, None);
}

struct Env {
    _tmp: tempfile::TempDir,
    cfg: Config,
    sessions: FakeSessions,
    /// Fake agents serving another seat from their own process.
    helpers: Vec<std::process::Child>,
}

impl Drop for Env {
    fn drop(&mut self) {
        for h in &mut self.helpers {
            let _ = h.kill();
            let _ = h.wait();
        }
    }
}

/// The seed of the key a helper's agent signs with.
const HELPER_SEED: [u8; 32] = [7; 32];

/// A fake leader for the helper's SSH session; only the socket's owner must be real.
const HELPER_LEADER: u32 = 900_001;

/// Serves a fake agent from a process of its own for `seat_helper`, when run as one.
#[test]
fn fake_agent_helper() {
    let (Ok(dir), Ok(mode)) = (
        std::env::var("RA_HELPER_DIR"),
        std::env::var("RA_HELPER_MODE"),
    ) else {
        return;
    };
    let key = SoftSkKey::from_seed(HELPER_SEED);
    let mode = match mode.as_str() {
        "keys" => Mode::Keys(vec![key]),
        "refuse" => Mode::RefuseSign(vec![key]),
        _ => Mode::Silent,
    };
    let sock = Path::new(&dir).join(format!("s.t.sshd.{}.x", std::process::id()));
    let listener = UnixListener::bind(&sock).expect("bind");
    let mode = Arc::new(mode);
    for stream in listener.incoming().flatten() {
        let m = Arc::clone(&mode);
        std::thread::spawn(move || serve(stream, &m));
    }
}

/// Adds a second seat, `main`, served by a helper process in `mode` ("keys", "refuse" or
/// "silent") under its own fake SSH session, and trusts the helper's key.
fn seat_helper(e: &mut Env, mode: &str) {
    let dir = e.cfg.home.join(".ssh/agent");
    let child = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "--exact",
            "fake_agent_helper",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("RA_HELPER_DIR", &dir)
        .env("RA_HELPER_MODE", mode)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("helper");
    let pid = child.id();
    e.helpers.push(child);
    let sock = dir.join(format!("s.t.sshd.{pid}.x"));
    let until = std::time::Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(std::time::Instant::now() < until, "helper never listened");
        std::thread::sleep(Duration::from_millis(20));
    }
    fake_proc_under(&e.cfg.proc_root, pid, 1, HELPER_LEADER);
    e.sessions.0.push(SshSession {
        leader_pid: HELPER_LEADER,
        remote_host: OTHER_IP.to_owned(),
        uid: uid(),
    });
    let helper_key = SoftSkKey::from_seed(HELPER_SEED)
        .public()
        .to_openssh()
        .expect("encodes");
    let trusted = std::fs::read_to_string(&e.cfg.trusted).expect("trusted");
    let trusted = format!("{trusted}ssh-sk {helper_key}\n");
    std::fs::write(&e.cfg.trusted, trusted).expect("trusted");
}

/// A full fixture: trusted `key`, a seat file naming `seat`, `records` live records, and a
/// fake agent in `mode` listening where the session's forwarded socket would be.
fn env(key: &SoftSkKey, seat: Option<&str>, records: u32, mode: Mode, session_ip: &str) -> Env {
    let tmp = tempfile::tempdir().expect("tmp");
    let p = |s: &str| -> PathBuf {
        let d = tmp.path().join(s);
        std::fs::create_dir_all(&d).expect("dir");
        d
    };
    let (spool, proc_root, home, runtime) = (p("spool"), p("proc"), p("home"), p("run"));
    let trusted = tmp.path().join("trusted");
    std::fs::write(
        &trusted,
        format!("ssh-sk {}\n", key.public().to_openssh().expect("encodes")),
    )
    .expect("trusted");
    let host_key = tmp.path().join("host.pub");
    std::fs::write(
        &host_key,
        SoftSkKey::generate()
            .plain_ed25519_public()
            .to_openssh()
            .expect("encodes"),
    )
    .expect("host key");
    let choices = runtime.join("remote-approval/choices");
    if let Some(seat) = seat {
        seat_choice::store(&choices, &seat_choice::Scope::All, seat, 3600, now()).expect("seat");
    }
    let used = p("used");
    for i in 0..records {
        fake_proc(&proc_root, SUBJECT + i, 777);
        write_record(
            &spool,
            &Record {
                action_id: "org.freedesktop.policykit.exec".to_owned(),
                subject_pid: SUBJECT + i,
                subject_start: 777,
                uid: uid(),
                program: "/usr/bin/true".to_owned(),
                command_line: "/usr/bin/true APPROVE-test".to_owned(),
                written_unix: now(),
            },
        )
        .expect("record");
    }
    std::fs::create_dir_all(home.join(".ssh/agent")).expect("agent dir");
    let sock = home
        .join(".ssh/agent")
        .join(format!("s.t.sshd.{}.x", std::process::id()));
    let listener = UnixListener::bind(&sock).expect("bind");
    // The socket's owner, this test process, as the fake session leader's child in the fake tree
    // the resolver reads.
    fake_proc_under(
        &proc_root,
        std::process::id(),
        1,
        std::os::unix::process::parent_id(),
    );
    let mode = Arc::new(mode);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let m = Arc::clone(&mode);
            std::thread::spawn(move || serve(stream, &m));
        }
    });
    let sessions = FakeSessions(vec![SshSession {
        leader_pid: std::os::unix::process::parent_id(),
        remote_host: session_ip.to_owned(),
        uid: uid(),
    }]);
    Env {
        cfg: Config {
            spool,
            trusted,
            host_key,
            home,
            runtime_dir: runtime,
            choices,
            used,
            proc_root,
            deadline: Duration::from_secs(5),
        },
        sessions,
        helpers: Vec::new(),
        _tmp: tmp,
    }
}

fn go(e: &Env) -> (bool, Vec<String>) {
    let (verdict, lines) = go_verdict(e);
    (verdict == Verdict::Approved, lines)
}

fn go_verdict(e: &Env) -> (Verdict, Vec<String>) {
    go_locked(e, Lock::Unlocked)
}

/// Runs with this host's lock state as `lock`.
fn go_locked(e: &Env, lock: Lock) -> (Verdict, Vec<String>) {
    let mut lines = Vec::new();
    let host_lock = || lock;
    let seats = seats();
    let host = Host {
        sessions: &e.sessions,
        addrs: &seats,
        lock: &host_lock,
    };
    let verdict = run(&e.cfg, "ntw", uid(), &host, &mut |_| {}, &mut |l| {
        lines.push(l.to_owned());
    });
    (verdict, lines)
}

fn logged(lines: &[String], what: &str) -> bool {
    lines.iter().any(|l| l.contains(what))
}

fn key_pair() -> (SoftSkKey, SoftSkKey) {
    let k = SoftSkKey::generate();
    let same = k.clone();
    (k, same)
}

#[test]
fn approves_with_named_seat_and_trusted_touch() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let (ok, lines) = go(&e);
    assert!(ok, "{lines:?}");
    assert!(logged(&lines, "verified"));
}

#[test]
fn no_seat_file_steps_aside() {
    let (k, agent_k) = key_pair();
    let e = env(&k, None, 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(
        logged(
            &lines,
            "step aside: desktop request while this host is unlocked"
        ),
        "{lines:?}"
    );
}

#[test]
fn ambiguous_records_step_aside() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 2, Mode::Keys(vec![agent_k]), SEAT_IP);
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(
        logged(&lines, "ambiguous request: 2 live records: uid="),
        "{lines:?}"
    );
}

#[test]
fn seat_without_session_steps_aside() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::Keys(vec![agent_k]),
        "100.64.0.99",
    );
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(logged(&lines, "no session from seat"), "{lines:?}");
}

#[test]
fn signature_without_presence_is_refused() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::KeysNoTouch(vec![agent_k]),
        SEAT_IP,
    );
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(logged(&lines, "bad signature"), "{lines:?}");
}

#[test]
fn record_is_consumed_only_on_success() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::KeysNoTouch(vec![agent_k]),
        SEAT_IP,
    );
    let count = |d: &Path| std::fs::read_dir(d).expect("spool").count();
    assert!(!go(&e).0);
    assert_eq!(count(&e.cfg.spool), 1);

    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    assert!(go(&e).0);
    assert_eq!(count(&e.cfg.spool), 0);
}

#[test]
fn silent_seat_returns_false_before_deadline() {
    let (k, _) = key_pair();
    let mut e = env(&k, Some("laptop"), 1, Mode::Silent, SEAT_IP);
    e.cfg.deadline = Duration::from_millis(300);
    let start = std::time::Instant::now();
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(start.elapsed() < Duration::from_millis(800), "{lines:?}");
}

fn seat_path(e: &Env) -> PathBuf {
    e.cfg.choices.join("all")
}

#[test]
fn symlinked_seat_file_steps_aside() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let target = e.cfg.runtime_dir.join("secret");
    std::fs::write(&target, format!("seat=laptop\nset={}\nidle=3600\n", now())).expect("target");
    std::fs::remove_file(seat_path(&e)).expect("rm");
    std::os::unix::fs::symlink(&target, seat_path(&e)).expect("symlink");
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(
        logged(
            &lines,
            "step aside: desktop request while this host is unlocked"
        ),
        "{lines:?}"
    );
}

#[test]
fn oversized_or_odd_seat_name_steps_aside() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    std::fs::write(seat_path(&e), "lap\x1btop\n").expect("write");
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(!lines.iter().any(|l| l.contains('\x1b')), "{lines:?}");
    std::fs::write(seat_path(&e), "x".repeat(10_000)).expect("write");
    assert!(!go(&e).0);
}

#[test]
fn fifo_seat_file_does_not_hang() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    std::fs::remove_file(seat_path(&e)).expect("rm");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        seat_path(&e),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("fifo");
    let start = std::time::Instant::now();
    assert!(!go(&e).0);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn a_seat_refusal_is_a_refusal_not_a_step_aside() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::RefuseSign(vec![agent_k]),
        SEAT_IP,
    );
    let (verdict, lines) = go_verdict(&e);
    assert_eq!(verdict, Verdict::Refused, "{lines:?}");
    assert!(logged(&lines, "refused by the seat"), "{lines:?}");
}

#[test]
fn a_seat_that_cannot_answer_steps_aside() {
    let (k, _) = key_pair();
    let e = env(&k, None, 1, Mode::Failure, SEAT_IP);
    assert_eq!(go_verdict(&e).0, Verdict::StepAside);
}

#[test]
fn a_seat_that_fails_the_sign_steps_aside() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::FailSign(vec![agent_k]),
        SEAT_IP,
    );
    assert_eq!(go_verdict(&e).0, Verdict::StepAside);
}

#[test]
fn the_requesters_ssh_session_is_used_with_no_choice() {
    let (k, agent_k) = key_pair();
    let e = env(&k, None, 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    // The requester runs under the SSH session's leader, which the fake sessions name.
    fake_proc_under(
        &e.cfg.proc_root,
        SUBJECT,
        777,
        std::os::unix::process::parent_id(),
    );
    let (ok, lines) = go(&e);
    assert!(ok, "{lines:?}");
    assert!(
        logged(&lines, "seat laptop (this SSH session)"),
        "{lines:?}"
    );
}

#[test]
fn a_chosen_seat_without_a_session_steps_aside() {
    let (k, agent_k) = key_pair();
    // main is chosen, but only laptop has a session, and the requester runs in it.
    let e = env(&k, Some("main"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    fake_proc_under(
        &e.cfg.proc_root,
        SUBJECT,
        777,
        std::os::unix::process::parent_id(),
    );
    let (ok, lines) = go(&e);
    assert!(!ok);
    assert!(
        logged(&lines, "seat main (your choice for everything)"),
        "{lines:?}"
    );
    assert!(logged(&lines, "no session from seat main"), "{lines:?}");
}

#[test]
fn an_approval_restarts_the_choice_clock() {
    let (k, agent_k) = key_pair();
    let e = env(&k, Some("laptop"), 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let note = e.cfg.used.join(format!("{}-all", uid()));
    assert!(!note.exists());
    assert!(go(&e).0);
    assert!(note.exists());
}

#[test]
fn a_refused_request_does_not_restart_the_clock() {
    let (k, agent_k) = key_pair();
    let e = env(
        &k,
        Some("laptop"),
        1,
        Mode::RefuseSign(vec![agent_k]),
        SEAT_IP,
    );
    let _ = go(&e);
    assert!(!e.cfg.used.join(format!("{}-all", uid())).exists());
}

#[test]
fn a_desktop_request_while_unlocked_steps_aside() {
    let (k, agent_k) = key_pair();
    // The requester runs under no SSH session: a desktop request.
    let e = env(&k, None, 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let (verdict, lines) = go_locked(&e, Lock::Unlocked);
    assert_eq!(verdict, Verdict::StepAside);
    assert!(
        logged(
            &lines,
            "step aside: desktop request while this host is unlocked"
        ),
        "{lines:?}"
    );
}

#[test]
fn a_desktop_request_while_locked_is_approved_by_the_connected_seat() {
    let (k, agent_k) = key_pair();
    let e = env(&k, None, 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    let (verdict, lines) = go_locked(&e, Lock::Locked);
    assert_eq!(verdict, Verdict::Approved, "{lines:?}");
    assert!(
        logged(
            &lines,
            "seat laptop (a desktop request while this host is locked)"
        ),
        "{lines:?}"
    );
}

#[test]
fn desktop_request_races_two_seats_and_the_signer_wins() {
    let (k, _) = key_pair();
    let mut e = env(&k, None, 1, Mode::Silent, SEAT_IP);
    seat_helper(&mut e, "keys");
    let (verdict, lines) = go_locked(&e, Lock::Locked);
    assert_eq!(verdict, Verdict::Approved, "{lines:?}");
    assert!(
        logged(
            &lines,
            "seat laptop, main (a desktop request while this host is locked)"
        ),
        "{lines:?}"
    );
    assert!(logged(&lines, "racing laptop, main"), "{lines:?}");
    assert!(logged(&lines, "verified by main"), "{lines:?}");
    assert!(logged(&lines, "seat laptop: withdrawn"), "{lines:?}");
}

#[test]
fn escape_at_either_seat_refuses() {
    // laptop never answers; main's no ends the request.
    let (k, _) = key_pair();
    let mut e = env(&k, None, 1, Mode::Silent, SEAT_IP);
    seat_helper(&mut e, "refuse");
    let (verdict, lines) = go_locked(&e, Lock::Locked);
    assert_eq!(verdict, Verdict::Refused, "{lines:?}");
    assert!(logged(&lines, "seat main said no"), "{lines:?}");

    let (k, agent_k) = key_pair();
    let mut e = env(&k, None, 1, Mode::RefuseSign(vec![agent_k]), SEAT_IP);
    seat_helper(&mut e, "silent");
    let (verdict, lines) = go_locked(&e, Lock::Locked);
    assert_eq!(verdict, Verdict::Refused, "{lines:?}");
    assert!(logged(&lines, "seat laptop said no"), "{lines:?}");
}

#[test]
fn a_seat_without_a_session_is_left_out() {
    let (k, agent_k) = key_pair();
    let mut e = env(&k, None, 1, Mode::Keys(vec![agent_k]), SEAT_IP);
    // main has an SSH session but no forwarded socket.
    e.sessions.0.push(SshSession {
        leader_pid: HELPER_LEADER,
        remote_host: OTHER_IP.to_owned(),
        uid: uid(),
    });
    let (verdict, lines) = go_locked(&e, Lock::Locked);
    assert_eq!(verdict, Verdict::Approved, "{lines:?}");
    assert!(logged(&lines, "no session from seat main"), "{lines:?}");
    assert!(logged(&lines, "racing laptop"), "{lines:?}");
}
