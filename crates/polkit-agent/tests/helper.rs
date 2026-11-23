use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use polkit_agent::{HelperOutcome, authenticate};

/// A fake helper: accepts one connection, reads two lines, sends `script` lines, and after
/// each prompt line records the answer it got. Returns everything it received.
fn fake_helper(
    script: Vec<&'static str>,
) -> (tempfile::TempDir, PathBuf, mpsc::Receiver<Vec<String>>) {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("helper.socket");
    let listener = UnixListener::bind(&path).expect("bind");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        let mut got = Vec::new();
        for _ in 0..2 {
            let mut l = String::new();
            reader.read_line(&mut l).expect("read");
            got.push(l);
        }
        for line in script {
            writer.write_all(line.as_bytes()).expect("write");
            writer.write_all(b"\n").expect("write");
            if line.starts_with("PAM_PROMPT") {
                let mut l = String::new();
                reader.read_line(&mut l).expect("read answer");
                got.push(l);
            }
        }
        let _ = tx.send(got);
        // Keep the connection open until the client hangs up.
        let mut rest = String::new();
        let _ = reader.read_line(&mut rest);
    });
    (dir, path, rx)
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(2)
}

#[test]
fn sends_user_then_cookie() {
    let (_d, path, rx) = fake_helper(vec!["SUCCESS"]);
    let _ = authenticate(&path, "ntw", "c-1", soon()).expect("runs");
    let got = rx.recv().expect("got");
    assert_eq!(got[..2], ["ntw\n".to_owned(), "c-1\n".to_owned()]);
}

#[test]
fn success_line_returns_success() {
    let (_d, path, _rx) = fake_helper(vec!["SUCCESS"]);
    assert_eq!(
        authenticate(&path, "ntw", "c", soon()).expect("runs"),
        HelperOutcome::Success
    );
}

#[test]
fn failure_line_returns_failure() {
    let (_d, path, _rx) = fake_helper(vec!["FAILURE"]);
    assert_eq!(
        authenticate(&path, "ntw", "c", soon()).expect("runs"),
        HelperOutcome::Failure
    );
}

#[test]
fn prompt_ends_in_failure_without_an_answer() {
    // An empty answer would be a failed password attempt on a faillock stack; hang up instead.
    let (_d, path, rx) = fake_helper(vec!["PAM_PROMPT_ECHO_OFF Password: "]);
    assert_eq!(
        authenticate(&path, "ntw", "c", soon()).expect("runs"),
        HelperOutcome::Failure
    );
    let got = rx.recv_timeout(Duration::from_secs(2)).expect("got");
    assert_eq!(got.get(2).map(String::as_str), Some(""), "{got:?}");
}

#[test]
fn unknown_line_ends_in_failure() {
    let (_d, path, _rx) = fake_helper(vec!["SOMETHING_ELSE x"]);
    assert_eq!(
        authenticate(&path, "ntw", "c", soon()).expect("runs"),
        HelperOutcome::Failure
    );
}

#[test]
fn info_and_error_lines_are_skipped() {
    let (_d, path, _rx) = fake_helper(vec!["PAM_TEXT_INFO x", "PAM_ERROR_MSG y", "SUCCESS"]);
    assert_eq!(
        authenticate(&path, "ntw", "c", soon()).expect("runs"),
        HelperOutcome::Success
    );
}

#[test]
fn deadline_returns_timed_out_error() {
    let (_d, path, _rx) = fake_helper(vec![]);
    let start = Instant::now();
    let err =
        authenticate(&path, "ntw", "c", start + Duration::from_millis(500)).expect_err("times out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(1));
}
