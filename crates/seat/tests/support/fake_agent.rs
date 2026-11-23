//! A fake ssh-agent on one end of a socket pair, signing with testkit keys.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::thread::JoinHandle;

use trust::testkit::SoftSkKey;

pub enum Mode {
    /// Offer these keys; sign with the one asked for.
    Keys(Vec<SoftSkKey>),
    /// Answer every request with `SSH_AGENT_FAILURE`.
    Failure,
    /// Read requests and never answer.
    Silent,
    /// Answer with a 16 MiB length field.
    Oversized,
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

pub fn spawn(mode: Mode) -> (UnixStream, JoinHandle<()>) {
    let (client, mut server) = UnixStream::pair().expect("pair");
    let handle = std::thread::spawn(move || {
        while let Some(msg) = read_msg(&mut server) {
            match &mode {
                Mode::Silent => {}
                Mode::Failure => send(&mut server, &[5]),
                Mode::Oversized => {
                    let _ = server.write_all(&(16u32 << 20).to_be_bytes());
                }
                Mode::Keys(keys) => match msg[0] {
                    11 => {
                        let mut out = vec![12];
                        out.extend_from_slice(
                            &u32::try_from(keys.len()).expect("fits").to_be_bytes(),
                        );
                        for k in keys {
                            put_string(&mut out, &k.public().to_bytes().expect("encodes"));
                            put_string(&mut out, b"test");
                        }
                        send(&mut server, &out);
                    }
                    13 => {
                        let mut rest = &msg[1..];
                        let blob = take_string(&mut rest).to_vec();
                        let data = take_string(&mut rest).to_vec();
                        let key = keys
                            .iter()
                            .find(|k| k.public().to_bytes().expect("encodes") == blob);
                        if let Some(k) = key {
                            let mut out = vec![14];
                            put_string(&mut out, &k.sign(&data, 0x01));
                            send(&mut server, &out);
                        } else {
                            send(&mut server, &[5]);
                        }
                    }
                    _ => send(&mut server, &[5]),
                },
            }
        }
    });
    (client, handle)
}
