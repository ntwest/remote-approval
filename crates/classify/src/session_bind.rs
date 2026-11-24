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

/// Parses and verifies one session-bind extension.
///
/// # Errors
///
/// Why it was refused: "malformed", "host key is not ssh-ed25519" or "bad signature".
pub fn parse_session_bind(payload: &[u8]) -> Result<Bound, &'static str> {
    let Fields {
        key_blob,
        session_id,
        sig_blob,
        forwarding,
    } = fields(payload).ok_or("malformed")?;
    let mut kt = key_blob.as_slice();
    if agent_wire::take_string(&mut kt) != Some(b"ssh-ed25519".as_slice()) {
        return Err("host key is not ssh-ed25519");
    }
    let host_key = ssh_key::PublicKey::from_bytes(&key_blob).map_err(|_| "malformed")?;
    let ed = host_key.key_data().ed25519().ok_or("malformed")?;
    let mut s = sig_blob.as_slice();
    if agent_wire::take_string(&mut s) != Some(b"ssh-ed25519".as_slice()) {
        return Err("bad signature");
    }
    let sig: [u8; 64] = agent_wire::take_string(&mut s)
        .and_then(|b| b.try_into().ok())
        .ok_or("bad signature")?;
    if !s.is_empty() {
        return Err("bad signature");
    }
    VerifyingKey::from_bytes(&ed.0)
        .ok()
        .and_then(|v| {
            v.verify_strict(&session_id, &Signature::from_bytes(&sig))
                .ok()
        })
        .ok_or("bad signature")?;
    Ok(Bound {
        host_key,
        session_id,
        forwarding,
    })
}

/// A bind's parts, not yet verified.
struct Fields {
    key_blob: Vec<u8>,
    session_id: Vec<u8>,
    sig_blob: Vec<u8>,
    forwarding: bool,
}

fn fields(payload: &[u8]) -> Option<Fields> {
    let mut r = payload;
    if agent_wire::take_string(&mut r)? != b"session-bind@openssh.com" {
        return None;
    }
    let key_blob = agent_wire::take_string(&mut r)?;
    let session_id = agent_wire::take_string(&mut r)?.to_vec();
    let sig_blob = agent_wire::take_string(&mut r)?;
    let (&fwd, rest) = r.split_first()?;
    if !rest.is_empty() {
        return None;
    }
    Some(Fields {
        key_blob: key_blob.to_vec(),
        session_id,
        sig_blob: sig_blob.to_vec(),
        forwarding: fwd != 0,
    })
}
