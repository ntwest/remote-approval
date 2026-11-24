//! `card-pin`: what the auth card runs on its PIN socket. `fetch` prints the card's text, as
//! the key service sends it; `send` reads the PIN from stdin and hands it to the service.
//!
//! Each first checks the far end of the socket: this user, running the installed key service.
//! A failed check prints `untrusted` and exits 3, having sent nothing and read no PIN. The PIN
//! goes from stdin into a locked buffer, read unbuffered, and from there only to the socket.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use fido::PinBuf;

/// Exit codes.
pub const OK: u8 = 0;
pub const FAILED: u8 = 1;
pub const USAGE: u8 = 2;
pub const UNTRUSTED: u8 = 3;

/// How long the service may take to answer.
const WAIT: Duration = Duration::from_secs(5);

/// The longest card text read.
const LONGEST_TEXT: u64 = 64 * 1024;

/// Whether the far end of `stream` is this user's process running the program at `service`.
#[must_use]
pub fn is_service(stream: &UnixStream, service: &Path) -> bool {
    let Ok(cred) = rustix::net::sockopt::socket_peercred(stream) else {
        return false;
    };
    if cred.uid != rustix::process::getuid() {
        return false;
    }
    let Ok(want) = std::fs::canonicalize(service) else {
        return false;
    };
    let pid = cred.pid.as_raw_nonzero().get();
    std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == want)
}

/// A connection to `socket`, once its far end is the service at `service`; `Err` is the exit
/// code, with `untrusted` printed to `out` for a failed check.
fn connect(socket: &Path, service: &Path, out: &mut impl Write) -> Result<UnixStream, u8> {
    let stream = UnixStream::connect(socket).map_err(|_| FAILED)?;
    if !is_service(&stream, service) {
        // The exit code says it too, should the line not get out.
        let _ = writeln!(out, "untrusted");
        return Err(UNTRUSTED);
    }
    stream.set_read_timeout(Some(WAIT)).map_err(|_| FAILED)?;
    stream.set_write_timeout(Some(WAIT)).map_err(|_| FAILED)?;
    Ok(stream)
}

/// Prints to `out` the card text the service at `service` sends on `socket`: one line of JSON.
#[must_use]
pub fn fetch(socket: &Path, service: &Path, out: &mut impl Write) -> u8 {
    let mut stream = match connect(socket, service, out) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if stream.write_all(b"FETCH\n").is_err() {
        return FAILED;
    }
    let mut line = String::new();
    let read = BufReader::new(stream.take(LONGEST_TEXT)).read_line(&mut line);
    let is_text = read.is_ok()
        && line.ends_with('\n')
        && serde_json::from_str::<serde_json::Value>(&line).is_ok_and(|v| v.is_object());
    if !is_text || out.write_all(line.as_bytes()).is_err() {
        return FAILED;
    }
    OK
}

/// Reads one PIN line from `pin_from` and sends it to the service at `service` on `socket`.
/// Succeeds once the service says it took it.
#[must_use]
pub fn send(socket: &Path, service: &Path, pin_from: &mut impl Read, out: &mut impl Write) -> u8 {
    let mut stream = match connect(socket, service, out) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let pin = match PinBuf::from_reader(pin_from) {
        Ok(pin) => pin,
        Err(e) => {
            // The error names the rule broken, never the bytes.
            eprintln!("card-pin: {e}");
            return FAILED;
        }
    };
    // Three writes, so the PIN is never copied into a buffer of ours that is not wiped.
    let sent = stream
        .write_all(b"PIN\n")
        .and_then(|()| stream.write_all(pin.expose()))
        .and_then(|()| stream.write_all(b"\n"));
    drop(pin);
    let mut reply = [0u8; 3];
    if sent.is_ok() && stream.read_exact(&mut reply).is_ok() && &reply == b"OK\n" {
        OK
    } else {
        FAILED
    }
}
