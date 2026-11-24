//! `card-pin` against stand-in services in this process: one that is not the unit's main process
//! gets nothing, the one that is gets the PIN. The binary's own `systemctl` query is never run
//! here; the library takes the service's pid from the test instead.

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread::JoinHandle;

use card_pin::{FAILED, OK, UNTRUSTED, USAGE, fetch, send};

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

/// This process's pid: the stand-in service is the unit's main process.
fn this_pid() -> Option<i32> {
    i32::try_from(std::process::id()).ok()
}

/// Runs `send` and `fetch` against fresh stand-ins whose unit main pid is `main_pid`, and
/// checks both are refused as untrusted with nothing sent.
fn refused_with(main_pid: &dyn Fn() -> Option<i32>) {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    assert_eq!(
        send(&socket, main_pid, &mut &b"4321\n"[..], &mut out),
        UNTRUSTED
    );
    assert_eq!(out, b"untrusted\n");
    assert_eq!(served.join().expect("served"), b"", "nothing sent");

    let again = tmp.path().join("again");
    std::fs::create_dir(&again).expect("dir");
    let (socket, served) = service(&again, "{}");
    let mut out = Vec::new();
    assert_eq!(fetch(&socket, main_pid, &mut out), UNTRUSTED);
    assert_eq!(out, b"untrusted\n");
    assert_eq!(served.join().expect("served"), b"");
}

#[test]
fn forged_summon_never_gets_a_pin() {
    // The socket's server is this process, but the unit's main process is another one.
    let other = this_pid().map(|p| p + 1);
    refused_with(&|| other);
}

#[test]
fn a_stopped_unit_is_untrusted() {
    // systemctl reports MainPID 0 for a unit with no main process.
    refused_with(&|| Some(0));
}

#[test]
fn a_failed_query_is_untrusted() {
    refused_with(&|| None);
}

#[test]
fn fetch_prints_the_checked_text() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), r#"{"title":"Approve root on h"}"#);
    let mut out = Vec::new();
    assert_eq!(fetch(&socket, &this_pid, &mut out), OK);
    assert_eq!(out, b"{\"title\":\"Approve root on h\"}\n");
    assert_eq!(served.join().expect("served"), b"FETCH\n");
}

#[test]
fn fetch_refuses_text_that_is_not_json() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, _served) = service(tmp.path(), "not json");
    let mut out = Vec::new();
    assert_eq!(fetch(&socket, &this_pid, &mut out), FAILED);
    assert_eq!(out, b"");
}

#[test]
fn send_delivers_the_pin_to_the_service() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    assert_eq!(send(&socket, &this_pid, &mut &b"4321\n"[..], &mut out), OK);
    assert_eq!(served.join().expect("served"), b"PIN\n4321\n");
    assert_eq!(out, b"", "the PIN is never printed");
}

#[test]
fn send_refuses_a_bad_pin_without_sending_it() {
    let tmp = tempfile::tempdir().expect("tmp");
    let (socket, served) = service(tmp.path(), "{}");
    let mut out = Vec::new();
    assert_eq!(
        send(&socket, &this_pid, &mut &b"12\n"[..], &mut out),
        FAILED
    );
    assert_eq!(served.join().expect("served"), b"");
}

#[test]
fn the_unit_is_the_one_the_installer_installs() {
    let asset = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../remote-approval-install/assets")
        .join(layout::PROXY_UNIT);
    assert!(asset.is_file(), "{}", asset.display());
}

#[test]
fn bad_usage_exits_2_before_any_query() {
    let out = Command::new(env!("CARGO_BIN_EXE_card-pin"))
        .arg("fetch")
        .env_clear()
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(i32::from(USAGE)));
}
