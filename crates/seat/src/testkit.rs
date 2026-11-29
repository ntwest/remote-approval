//! A fake ssh-agent on one end of a socket pair, signing with testkit keys. For tests of
//! `seat` and the crates built on it.
#![allow(
    clippy::missing_panics_doc,
    reason = "test fakes; a panic is a failed test"
)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;
use std::time::Duration;

use trust::testkit::SoftSkKey;

pub enum Mode {
    /// Offer these keys; sign with the one asked for.
    Keys(Vec<SoftSkKey>),
    /// Answer every request with `SSH_AGENT_FAILURE`.
    Failure,
    /// Offer these keys, and answer every sign request with the owner's no, as the seat does
    /// when the owner presses Escape.
    RefuseSign(Vec<SoftSkKey>),
    /// Offer these keys, and fail every sign request, as the seat does when locked.
    FailSign(Vec<SoftSkKey>),
    /// Read requests and never answer.
    Silent,
    /// Answer with a 16 MiB length field.
    Oversized,
    /// Like `Keys`, but every signature lacks the user-presence flag.
    KeysNoTouch(Vec<SoftSkKey>),
    /// Answer with a length field of `u32::MAX`.
    Huge,
    /// Offer a garbage identity with a non-UTF-8 comment before these keys.
    GarbageFirst(Vec<SoftSkKey>),
    /// Like `Keys`, but each signature comes only after this long, as a touch would.
    SignAfter(Duration, Vec<SoftSkKey>),
}

fn put_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).expect("fits").to_be_bytes());
    out.extend_from_slice(b);
}

fn read_msg(s: &mut UnixStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut body).ok()?;
    Some(body)
}

fn send(s: &mut UnixStream, body: &[u8]) {
    let mut out = u32::try_from(body.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(body);
    let _ = s.write_all(&out);
}

fn take_string<'a>(b: &mut &'a [u8]) -> &'a [u8] {
    let (len, rest) = b.split_at(4);
    let n = u32::from_be_bytes(len.try_into().expect("4 bytes")) as usize;
    let (s, tail) = rest.split_at(n);
    *b = tail;
    s
}

/// A fake agent serving `mode` on a new thread; the returned end is the client's.
#[must_use]
pub fn spawn(mode: Mode) -> (UnixStream, JoinHandle<()>) {
    let (client, server) = UnixStream::pair().expect("pair");
    let handle = std::thread::spawn(move || serve(server, &mode));
    (client, handle)
}

/// Answers requests on `server` until it closes.
#[allow(clippy::needless_pass_by_value, reason = "the thread owns its end")]
pub fn serve(mut server: UnixStream, mode: &Mode) {
    while let Some(msg) = read_msg(&mut server) {
        answer(&mut server, mode, &msg);
    }
}

/// One request: a refusal, a broken length, the key list, or a signature.
fn answer(server: &mut UnixStream, mode: &Mode, msg: &[u8]) {
    match mode {
        Mode::Silent => {}
        Mode::Failure => send(server, &[5]),
        Mode::RefuseSign(_) if msg[0] == 13 => send(server, &[28]),
        Mode::FailSign(_) if msg[0] == 13 => send(server, &[5]),
        Mode::Oversized => {
            let _ = server.write_all(&(16u32 << 20).to_be_bytes());
        }
        Mode::Huge => {
            let _ = server.write_all(&u32::MAX.to_be_bytes());
        }
        Mode::GarbageFirst(keys) if msg[0] == 11 => send_garbage_first(server, keys),
        Mode::Keys(keys)
        | Mode::KeysNoTouch(keys)
        | Mode::GarbageFirst(keys)
        | Mode::RefuseSign(keys)
        | Mode::FailSign(keys)
        | Mode::SignAfter(_, keys) => answer_keys(server, mode, msg, keys),
    }
}

/// An identities answer that starts with one non-key, then `keys`.
fn send_garbage_first(server: &mut UnixStream, keys: &[SoftSkKey]) {
    let mut out = vec![12];
    out.extend_from_slice(&u32::try_from(keys.len() + 1).expect("fits").to_be_bytes());
    put_string(&mut out, b"not a key");
    put_string(&mut out, &[0xff, 0xfe]);
    for k in keys {
        put_string(&mut out, &k.public().to_bytes().expect("encodes"));
        put_string(&mut out, b"test");
    }
    send(server, &out);
}

/// A key list or a signature, for a mode that offers `keys`.
fn answer_keys(server: &mut UnixStream, mode: &Mode, msg: &[u8], keys: &[SoftSkKey]) {
    match msg[0] {
        11 => send_key_list(server, keys),
        13 => sign_one(server, mode, msg, keys),
        _ => send(server, &[5]),
    }
}

/// An identities answer listing `keys`.
fn send_key_list(server: &mut UnixStream, keys: &[SoftSkKey]) {
    let mut out = vec![12];
    out.extend_from_slice(&u32::try_from(keys.len()).expect("fits").to_be_bytes());
    for k in keys {
        put_string(&mut out, &k.public().to_bytes().expect("encodes"));
        put_string(&mut out, b"test");
    }
    send(server, &out);
}

/// A signature for message type 13, or a failure when `keys` has no match.
fn sign_one(server: &mut UnixStream, mode: &Mode, msg: &[u8], keys: &[SoftSkKey]) {
    let mut rest = &msg[1..];
    let blob = take_string(&mut rest).to_vec();
    let data = take_string(&mut rest).to_vec();
    let key = keys
        .iter()
        .find(|k| k.public().to_bytes().expect("encodes") == blob);
    if let Mode::SignAfter(after, _) = mode {
        std::thread::sleep(*after);
    }
    if let Some(k) = key {
        let mut out = vec![14];
        let flags = u8::from(!matches!(mode, Mode::KeysNoTouch(_)));
        put_string(&mut out, &k.sign(&data, flags));
        send(server, &out);
    } else {
        send(server, &[5]);
    }
}
