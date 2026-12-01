//! Framing, the size cap, and deadlines, over a socket pair.

use std::io::{ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use agent_wire::{
    MAX_REPLY, SIGN_RESPONSE, exchange, put_string, read_message, take_string, take_u32,
    write_message,
};

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

#[test]
fn a_written_message_reads_back_whole() {
    let (a, b) = UnixStream::pair().expect("pair");
    write_message(&a, &[SIGN_RESPONSE, 1, 2, 3]).expect("write");
    assert_eq!(
        read_message(&b, soon()).expect("read"),
        [SIGN_RESPONSE, 1, 2, 3]
    );
}

#[test]
fn a_message_sent_in_pieces_still_reads_whole() {
    let (mut a, b) = UnixStream::pair().expect("pair");
    let writer = std::thread::spawn(move || {
        for chunk in [&[0u8, 0][..], &[0, 3, 9][..], &[8, 7][..]] {
            a.write_all(chunk).expect("write");
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    assert_eq!(read_message(&b, soon()).expect("read"), [9, 8, 7]);
    writer.join().expect("writer");
}

#[test]
fn a_length_over_the_cap_is_refused_before_the_body_is_read() {
    let (mut a, b) = UnixStream::pair().expect("pair");
    let over = u32::try_from(MAX_REPLY + 1).expect("fits");
    a.write_all(&over.to_be_bytes()).expect("write");
    let err = read_message(&b, soon()).expect_err("over the cap");
    assert_eq!(err.kind(), ErrorKind::Other);
}

#[test]
fn a_length_at_the_cap_is_read() {
    let (a, b) = UnixStream::pair().expect("pair");
    let body = vec![7u8; MAX_REPLY];
    let writer = std::thread::spawn(move || write_message(&a, &body).expect("write"));
    assert_eq!(read_message(&b, soon()).expect("read").len(), MAX_REPLY);
    writer.join().expect("writer");
}

#[test]
fn a_zero_length_is_refused() {
    let (mut a, b) = UnixStream::pair().expect("pair");
    a.write_all(&0u32.to_be_bytes()).expect("write");
    assert_eq!(
        read_message(&b, soon()).expect_err("zero").kind(),
        ErrorKind::Other
    );
}

#[test]
fn a_closed_peer_mid_message_is_an_eof() {
    let (mut a, b) = UnixStream::pair().expect("pair");
    a.write_all(&[0, 0, 0, 4, 1]).expect("write");
    drop(a);
    assert_eq!(
        read_message(&b, soon()).expect_err("eof").kind(),
        ErrorKind::UnexpectedEof
    );
}

#[test]
fn a_silent_peer_times_out_at_the_deadline() {
    let (_a, b) = UnixStream::pair().expect("pair");
    let start = Instant::now();
    let err = read_message(&b, start + Duration::from_millis(200)).expect_err("timeout");
    assert!(
        matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock),
        "{err:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_passed_deadline_is_refused_at_once() {
    let (_a, b) = UnixStream::pair().expect("pair");
    let past = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .expect("past");
    assert_eq!(
        read_message(&b, past).expect_err("passed").kind(),
        ErrorKind::TimedOut
    );
}

#[test]
fn exchange_sends_the_type_and_payload_and_returns_the_reply() {
    let (a, b) = UnixStream::pair().expect("pair");
    let agent = std::thread::spawn(move || {
        let got = read_message(&b, soon()).expect("request");
        write_message(&b, &[SIGN_RESPONSE, 42]).expect("reply");
        got
    });
    let reply = exchange(&a, 13, &[1, 2], soon()).expect("exchange");
    assert_eq!(reply, [SIGN_RESPONSE, 42]);
    assert_eq!(agent.join().expect("agent"), [13, 1, 2]);
}

#[test]
fn ssh_strings_and_u32s_round_trip_and_short_input_is_none() {
    let mut out = Vec::new();
    put_string(&mut out, b"abc").expect("put");
    out.extend_from_slice(&9u32.to_be_bytes());
    let mut rest = out.as_slice();
    assert_eq!(take_string(&mut rest), Some(&b"abc"[..]));
    assert_eq!(take_u32(&mut rest), Some(9));
    assert_eq!(rest, &[] as &[u8]);

    let mut short: &[u8] = &[0, 0, 0, 5, b'a'];
    assert_eq!(take_string(&mut short), None);
    assert_eq!(short, [0, 0, 0, 5, b'a'], "a failed take leaves the input");
    let mut tiny: &[u8] = &[0, 1];
    assert_eq!(take_u32(&mut tiny), None);
}
