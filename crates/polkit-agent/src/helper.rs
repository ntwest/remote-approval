//! polkit 128's agent-helper socket protocol, as this agent uses it.
//!
//! polkit 127 and later run PAM in `polkit-agent-helper@.service`, started per connection on
//! `/run/polkit/agent-helper.socket`. The agent connects and writes the identity's user name
//! and a newline, then the cookie polkitd gave it in `BeginAuthentication` and a newline. The
//! helper then sends one line per PAM event:
//!
//! - `PAM_PROMPT_ECHO_OFF <text>` or `PAM_PROMPT_ECHO_ON <text>`: the agent answers with one
//!   line. This agent always answers with an empty line; it never collects a secret.
//! - `PAM_ERROR_MSG <text>` and `PAM_TEXT_INFO <text>`: informational, no answer.
//! - `SUCCESS` or `FAILURE`: the end. On success the helper itself has already told polkitd.
//!
//! The helper identifies the agent by the socket's peer credentials, so the agent must run as
//! the authenticating user (polkit issue #686: a setuid-root agent is never matched).
//! Sources: polkit 128 `src/polkitagent/polkitagentsession.c` and
//! `src/polkitagent/polkitagenthelper-pam.c`.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Instant;

/// How an authentication ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperOutcome {
    Success,
    Failure,
}

/// Longest helper line accepted, in bytes.
const MAX_LINE: usize = 8 * 1024;

/// Runs one authentication through the helper at `socket`, answering every prompt with an
/// empty line, until the helper ends it or `deadline` passes.
///
/// # Errors
///
/// `TimedOut` at the deadline; any connect, read or write error; `InvalidData` for an
/// over-long line or a connection closed before `SUCCESS` or `FAILURE`.
pub fn authenticate(
    socket: &Path,
    user: &str,
    cookie: &str,
    deadline: Instant,
) -> io::Result<HelperOutcome> {
    let stream = UnixStream::connect(socket)?;
    authenticate_on(stream, user, cookie, deadline)
}

/// [`authenticate`] on an already connected stream, so a caller can keep a clone to cancel.
///
/// # Errors
///
/// As [`authenticate`].
pub fn authenticate_on(
    stream: UnixStream,
    user: &str,
    cookie: &str,
    deadline: Instant,
) -> io::Result<HelperOutcome> {
    if user.contains('\n') || cookie.contains('\n') {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut writer = stream.try_clone()?;
    set_deadline(&stream, deadline)?;
    writer.write_all(format!("{user}\n{cookie}\n").as_bytes())?;
    let mut reader = BufReader::new(stream);
    loop {
        set_deadline(reader.get_ref(), deadline)?;
        let mut line = String::new();
        let n = (&mut reader)
            .take(u64::try_from(MAX_LINE).unwrap_or(u64::MAX))
            .read_line(&mut line)
            .map_err(|e| match e.kind() {
                io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
                _ => e,
            })?;
        if n == 0 || !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "helper closed or sent an over-long line",
            ));
        }
        let line = line.trim_end_matches('\n');
        if line.starts_with("PAM_PROMPT_ECHO_OFF") || line.starts_with("PAM_PROMPT_ECHO_ON") {
            writer.write_all(b"\n")?;
        } else if line.starts_with("SUCCESS") {
            return Ok(HelperOutcome::Success);
        } else if line.starts_with("FAILURE") {
            return Ok(HelperOutcome::Failure);
        }
        // PAM_ERROR_MSG, PAM_TEXT_INFO and anything unknown: no answer.
    }
}

fn set_deadline(stream: &UnixStream, deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    stream.set_read_timeout(Some(left))?;
    stream.set_write_timeout(Some(left))
}
