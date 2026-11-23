mod support;

use requester::{Match, Record, consume, find_for_user_at, write_record};
use support::fake_proc;

const NOW: u64 = 1_800_000_000;

fn record(uid: u32, pid: u32, start: u64, written: u64) -> Record {
    Record {
        action_id: "org.freedesktop.policykit.exec".to_owned(),
        subject_pid: pid,
        subject_start: start,
        uid,
        program: "/usr/bin/true".to_owned(),
        command_line: "/usr/bin/true APPROVE-1".to_owned(),
        written_unix: written,
    }
}

struct Dirs {
    _tmp: tempfile::TempDir,
    spool: std::path::PathBuf,
    proc_root: std::path::PathBuf,
}

fn dirs() -> Dirs {
    let tmp = tempfile::tempdir().expect("tempdir");
    let spool = tmp.path().join("spool");
    let proc_root = tmp.path().join("proc");
    std::fs::create_dir_all(&spool).expect("spool");
    std::fs::create_dir_all(&proc_root).expect("proc");
    Dirs {
        _tmp: tmp,
        spool,
        proc_root,
    }
}

#[test]
fn write_then_find_returns_one() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 777);
    let r = record(1000, 42, 777, NOW - 1);
    let path = write_record(&d.spool, &r).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::One(r, path)
    );
}

#[test]
fn two_live_records_for_same_user_are_ambiguous() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 777);
    fake_proc(&d.proc_root, 43, "bash", 1, 778);
    write_record(&d.spool, &record(1000, 42, 777, NOW - 1)).expect("writes");
    write_record(&d.spool, &record(1000, 43, 778, NOW - 2)).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::Ambiguous
    );
}

#[test]
fn record_older_than_25s_is_ignored() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 777);
    write_record(&d.spool, &record(1000, 42, 777, NOW - 26)).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::None
    );
}

#[test]
fn record_whose_pid_was_reused_is_ignored() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 999);
    write_record(&d.spool, &record(1000, 42, 777, NOW - 1)).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::None
    );
}

#[test]
fn other_users_record_alone_steps_aside() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 777);
    write_record(&d.spool, &record(1001, 42, 777, NOW - 1)).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::Ambiguous
    );
}

#[test]
fn consume_removes_the_file() {
    let d = dirs();
    let path = write_record(&d.spool, &record(1000, 42, 777, NOW)).expect("writes");
    consume(&path).expect("consumes");
    assert!(!path.exists());
}

#[test]
fn live_record_of_another_user_makes_it_ambiguous() {
    let d = dirs();
    fake_proc(&d.proc_root, 42, "bash", 1, 777);
    fake_proc(&d.proc_root, 43, "bash", 1, 778);
    write_record(&d.spool, &record(1000, 42, 777, NOW - 1)).expect("writes");
    write_record(&d.spool, &record(1001, 43, 778, NOW - 1)).expect("writes");
    assert_eq!(
        find_for_user_at(&d.spool, &d.proc_root, 1000, NOW),
        Match::Ambiguous
    );
}

#[test]
fn prune_removes_old_records_and_caps_the_spool() {
    let d = dirs();
    write_record(&d.spool, &record(1000, 1, 1, NOW - 100)).expect("writes");
    for pid in 2..300u32 {
        write_record(&d.spool, &record(1000, pid, 1, NOW)).expect("writes");
    }
    requester::prune(&d.spool, NOW);
    let left = std::fs::read_dir(&d.spool).expect("spool").count();
    assert!(left <= requester::MAX_RECORDS, "{left}");
    assert!(!d.spool.join("1000-1-1.json").exists());
}
