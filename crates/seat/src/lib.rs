//! Ask one seat's forwarded agent to sign a challenge.
//!
//! `seat` talks to one agent: it lists identities, picks the first that `trust` lists, and
//! asks it to sign. It does not judge the signature; `trust::verify` does that.

use agent_wire as wire;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use std::os::unix::net::UnixStream;
use std::time::Instant;

pub use trust::TrustedCredential;

/// What one seat answered.
#[derive(Debug)]
pub enum Outcome {
    Signed {
        signer: ssh_key::PublicKey,
        signature: Vec<u8>,
    },
    /// The seat could not answer; the reason is for the log.
    CannotAnswer(&'static str),
    /// The seat's owner said no (Escape on the card). A locked seat, a timeout or any other
    /// refusal is [`Outcome::CannotAnswer`].
    Refused,
}

/// Asks the agent on `stream` to sign `challenge` with a trusted key, before `deadline`.
#[must_use]
pub fn ask(
    stream: &UnixStream,
    trusted: &[TrustedCredential],
    challenge: &[u8],
    deadline: Instant,
) -> Outcome {
    match try_ask(stream, trusted, challenge, deadline) {
        Ok(o) => o,
        Err(e)
            if e.kind() == std::io::ErrorKind::TimedOut
                || e.kind() == std::io::ErrorKind::WouldBlock =>
        {
            Outcome::CannotAnswer("deadline")
        }
        Err(_) => Outcome::CannotAnswer("connection failed"),
    }
}

fn try_ask(
    stream: &UnixStream,
    trusted: &[TrustedCredential],
    challenge: &[u8],
    deadline: Instant,
) -> std::io::Result<Outcome> {
    let reply = wire::exchange(stream, wire::REQUEST_IDENTITIES, &[], deadline)?;
    let Some(key) = pick_key(&reply, trusted) else {
        return Ok(Outcome::CannotAnswer("no trusted key offered"));
    };
    let blob = key.to_bytes().map_err(std::io::Error::other)?;
    let mut req = Vec::new();
    wire::put_string(&mut req, &blob)?;
    wire::put_string(&mut req, challenge)?;
    req.extend_from_slice(&0u32.to_be_bytes());
    let reply = wire::exchange(stream, wire::SIGN_REQUEST, &req, deadline)?;
    Ok(match reply.split_first() {
        Some((&wire::SIGN_RESPONSE, mut rest)) => match wire::take_string(&mut rest) {
            Some(sig) if rest.is_empty() => Outcome::Signed {
                signer: key,
                signature: sig.to_vec(),
            },
            _ => Outcome::CannotAnswer("malformed sign response"),
        },
        Some((&wire::REFUSED_BY_OWNER, _)) => Outcome::Refused,
        Some((&wire::FAILURE, _)) => Outcome::CannotAnswer("agent refused"),
        _ => Outcome::CannotAnswer("unexpected reply"),
    })
}

/// The first offered key whose key data is in `trusted`.
fn pick_key(reply: &[u8], trusted: &[TrustedCredential]) -> Option<ssh_key::PublicKey> {
    let (&wire::IDENTITIES_ANSWER, mut rest) = reply.split_first()? else {
        return None;
    };
    let count = wire::take_u32(&mut rest)?;
    for _ in 0..count {
        let blob = wire::take_string(&mut rest)?;
        let _comment = wire::take_string(&mut rest)?;
        let Ok(key) = ssh_key::PublicKey::from_bytes(blob) else {
            continue;
        };
        if trusted.iter().any(|t| t.key.key_data() == key.key_data()) {
            return Some(key);
        }
    }
    None
}
