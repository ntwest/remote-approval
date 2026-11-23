//! The `session-bind@openssh.com` agent extension (OpenSSH `PROTOCOL.agent`): the client tells
//! the agent which host key it is talking to, signed by that host over the session id.
//! Payload after the extension type byte: string name, string host key, string session id,
//! string signature, bool `is_forwarding`.

use ed25519_dalek::{Signature, VerifyingKey};

/// A verified binding of a connection to a host key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bound {
    pub host_key: ssh_key::PublicKey,
    pub session_id: Vec<u8>,
    pub forwarding: bool,
}

/// Parses and verifies one session-bind extension. `None` for anything malformed, a host key
/// that is not `ssh-ed25519`, or a signature that does not verify.
#[must_use]
pub fn parse_session_bind(payload: &[u8]) -> Option<Bound> {
    let mut r = payload;
    if take(&mut r)? != b"session-bind@openssh.com" {
        return None;
    }
    let key_blob = take(&mut r)?;
    let session_id = take(&mut r)?.to_vec();
    let sig_blob = take(&mut r)?;
    let (&fwd, rest) = r.split_first()?;
    if !rest.is_empty() {
        return None;
    }
    let host_key = ssh_key::PublicKey::from_bytes(key_blob).ok()?;
    let ed = host_key.key_data().ed25519()?;
    let mut s = sig_blob;
    if take(&mut s)? != b"ssh-ed25519" {
        return None;
    }
    let sig: [u8; 64] = take(&mut s)?.try_into().ok()?;
    if !s.is_empty() {
        return None;
    }
    VerifyingKey::from_bytes(&ed.0)
        .ok()?
        .verify_strict(&session_id, &Signature::from_bytes(&sig))
        .ok()?;
    Some(Bound {
        host_key,
        session_id,
        forwarding: fwd != 0,
    })
}

fn take<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = r.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() < len {
        return None;
    }
    let (s, tail) = rest.split_at(len);
    *r = tail;
    Some(s)
}
