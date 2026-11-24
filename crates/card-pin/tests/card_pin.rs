//! `card-pin` against stand-in services: a forged one gets nothing, a trusted one gets the PIN.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::JoinHandle;

const UNTRUSTED: i32 = 3;

/// A one-connection service in this process: answers `FETCH` with `text` and a PIN with `OK`,
/// and returns every byte it received.
fn service(dir: &Path, text: &'static str) -> (PathBuf, JoinHandle<Vec<u8>>) {
    let socket = dir.join("s.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    let served = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        while s.read(&mut byte).is_ok_and(|n| n == 1) {
            got.push(byte[0]);
            if got == b"FETCH\n" {
                let _ = s.write_all(format!("{text}\n").as_bytes());
                break;
            }
            if got.starts_with(b"PIN\n") && got.len() > 4 && byte[0] == b'\n' {
                let _ = s.write_all(b"OK\n");
                break;
            }
        }
        got
    });
    (socket, served)
}

/// The real binary, with `HOME` at `home`, so the installed service it expects is not this
/// test process.
fn card_pin(home: &Path, args: &[&str], stdin: &[u8]) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_card-pin"))
        .args(args)
        .env_clear()
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn");
    // The helper may exit before reading; a closed pipe is fine.
    let _ = child.stdin.take().expect("stdin").write_all(stdin);
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn forged_summon_never_gets_a_pin() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let path = socket.to_str().expect("utf-8");
    let (code, out) = card_pin(tmp.path(), &["send", path], b"4321\n");
    assert_eq!(code, UNTRUSTED);
    assert_eq!(out, "untrusted\n");
    assert_eq!(served.join().expect("served"), b"", "nothing sent");

    let again = tmp.path().join("again");
    std::fs::create_dir(&again).expect("dir");
    let (socket, served) = service(&again, "{}");
    let (code, out) = card_pin(tmp.path(), &["fetch", socket.to_str().expect("utf-8")], b"");
    assert_eq!(code, UNTRUSTED);
    assert_eq!(out, "untrusted\n");
    assert_eq!(served.join().expect("served"), b"");
}

#[test]
fn home_unset_is_untrusted() {
    let out = Command::new(env!("CARGO_BIN_EXE_card-pin"))
        .args(["fetch", "/nonexistent.sock"])
        .env_clear()
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(UNTRUSTED));
}

#[test]
fn wrong_expected_service_sends_nothing() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    let code = card_pin::send(
        &socket,
        Path::new("/nonexistent/seat-agent-proxy"),
        &mut &b"4321\n"[..],
        &mut out,
    );
    assert_eq!(code, 3);
    assert_eq!(out, b"untrusted\n");
    assert_eq!(served.join().expect("served"), b"");
}

#[test]
fn fetch_prints_the_checked_text() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), r#"{"title":"Approve root on h"}"#);
    let mut out = Vec::new();
    let me = std::env::current_exe().expect("exe");
    assert_eq!(card_pin::fetch(&socket, &me, &mut out), 0);
    assert_eq!(out, b"{\"title\":\"Approve root on h\"}\n");
    assert_eq!(served.join().expect("served"), b"FETCH\n");
}

#[test]
fn fetch_refuses_text_that_is_not_json() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, _served) = service(tmp.path(), "not json");
    let mut out = Vec::new();
    let me = std::env::current_exe().expect("exe");
    assert_eq!(card_pin::fetch(&socket, &me, &mut out), 1);
    assert_eq!(out, b"");
}

#[test]
fn send_delivers_the_pin_to_a_trusted_service() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    let me = std::env::current_exe().expect("exe");
    assert_eq!(
        card_pin::send(&socket, &me, &mut &b"4321\n"[..], &mut out),
        0
    );
    assert_eq!(served.join().expect("served"), b"PIN\n4321\n");
    assert_eq!(out, b"", "the PIN is never printed");
}

#[test]
fn send_refuses_a_bad_pin_without_sending_it() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    let me = std::env::current_exe().expect("exe");
    assert_eq!(card_pin::send(&socket, &me, &mut &b"12\n"[..], &mut out), 1);
    assert_eq!(served.join().expect("served"), b"");
}
