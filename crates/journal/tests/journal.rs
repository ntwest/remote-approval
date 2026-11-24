//! One syslog line, sent to a socket a test names.

use std::os::unix::net::UnixDatagram;

use journal::{Facility, send_to};

fn received(f: Facility, ident: &str, line: &str) -> String {
    let tmp = tempfile::tempdir().expect("tmp");
    let path = tmp.path().join("log.sock");
    let sock = UnixDatagram::bind(&path).expect("bind");
    send_to(&path, f, ident, line);
    let mut buf = [0u8; 256];
    let n = sock.recv(&mut buf).expect("a line");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

#[test]
fn authpriv_info_line() {
    assert_eq!(
        received(Facility::AuthPriv, "remote-approval", "verified"),
        "<86>remote-approval: verified"
    );
}

#[test]
fn user_info_line() {
    assert_eq!(
        received(Facility::User, "remote-approval-seat", "signed"),
        "<14>remote-approval-seat: signed"
    );
}

#[test]
fn a_missing_socket_is_dropped_quietly() {
    let tmp = tempfile::tempdir().expect("tmp");
    send_to(&tmp.path().join("none"), Facility::User, "x", "y");
}
