//! ssh-agent message framing (draft-ietf-sshm-ssh-agent): every message is a `u32` length, a
//! type byte and a payload; strings are SSH strings. Reads are capped and bounded by a deadline.

use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Instant;

pub const FAILURE: u8 = 5;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const IDENTITIES_ANSWER: u8 = 12;
pub const SIGN_REQUEST: u8 = 13;
pub const SIGN_RESPONSE: u8 = 14;
pub const SUCCESS: u8 = 6;
pub const EXTENSION: u8 = 27;
/// The seat's answer to a sign request when its owner said no (`SSH_AGENT_EXTENSION_FAILURE` in
/// the agent protocol draft, a failure to any ordinary client). Only `approve-pam` reads it apart
/// from [`FAILURE`], which means the seat could not answer.
pub const REFUSED_BY_OWNER: u8 = 28;

/// Largest message accepted, in bytes.
pub const MAX_REPLY: usize = 64 * 1024;

/// Appends an SSH string.
///
/// # Errors
///
/// A string too long for a `u32` length.
pub fn put_string(out: &mut Vec<u8>, b: &[u8]) -> io::Result<()> {
    let len = u32::try_from(b.len()).map_err(|_| io::Error::other("string too long"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

/// Takes an SSH string off the front of `b`.
#[must_use]
pub fn take_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = b.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() < len {
        return None;
    }
    let (s, tail) = rest.split_at(len);
    *b = tail;
    Some(s)
}

/// Takes a big-endian `u32` off the front of `b`.
#[must_use]
pub fn take_u32(b: &mut &[u8]) -> Option<u32> {
    let (n, rest) = b.split_first_chunk::<4>()?;
    *b = rest;
    Some(u32::from_be_bytes(*n))
}

/// Reads one message (type byte and payload) before `deadline`.
///
/// # Errors
///
/// `TimedOut` at the deadline; `UnexpectedEof` when the peer closed; `Other` for a length of 0
/// or over [`MAX_REPLY`].
pub fn read_message(stream: &UnixStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    read_until(stream, &mut len, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(io::Error::other)?;
    if len == 0 || len > MAX_REPLY {
        return Err(io::Error::other("message length out of range"));
    }
    let mut body = vec![0u8; len];
    read_until(stream, &mut body, deadline)?;
    Ok(body)
}

/// Writes one message whose body (type byte and payload) is `body`.
///
/// # Errors
///
/// Any write error, or a body too long for a `u32` length.
pub fn write_message(mut stream: &UnixStream, body: &[u8]) -> io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| io::Error::other("too long"))?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(body);
    stream.write_all(&out)
}

/// Sends one message and reads one reply, never past `deadline`.
///
/// # Errors
///
/// As [`read_message`], plus any write error.
pub fn exchange(
    mut stream: &UnixStream,
    msg_type: u8,
    payload: &[u8],
    deadline: Instant,
) -> io::Result<Vec<u8>> {
    let len = u32::try_from(payload.len() + 1).map_err(|_| io::Error::other("too long"))?;
    let mut out = len.to_be_bytes().to_vec();
    out.push(msg_type);
    out.extend_from_slice(payload);
    set_deadline(stream, deadline)?;
    stream.write_all(&out)?;
    let mut len = [0u8; 4];
    read_until(stream, &mut len, deadline)?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(io::Error::other)?;
    if len == 0 || len > MAX_REPLY {
        return Err(io::Error::other("reply length out of range"));
    }
    let mut body = vec![0u8; len];
    read_until(stream, &mut body, deadline)?;
    Ok(body)
}

/// Sets `stream`'s read and write timeouts to the time left until `deadline`; `TimedOut` once it
/// has passed.
///
/// # Errors
///
/// `TimedOut`, or a failure setting a timeout.
pub fn set_deadline(stream: &UnixStream, deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    stream.set_read_timeout(Some(left))?;
    stream.set_write_timeout(Some(left))
}

fn read_until(mut stream: &UnixStream, buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        set_deadline(stream, deadline)?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}
