//! Onward SSH logins: an `ssh` on B (or further) asking the seat's key to sign its
//! user-authentication data. The data is matched to the connection's session-binds the way
//! OpenSSH's agent checks a destination-constrained key (`ssh-agent.c` `identity_permitted` and
//! `parse_userauth_request`), here for every login.

use crate::Bound;

/// The method that names the server's host key in the signed data (OpenSSH 8.9 and later).
const HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";

/// What a login asks the seat to sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Login {
    pub session_id: Vec<u8>,
    pub user: String,
    pub algorithm: String,
    /// The public key the login uses, as the `ssh` sent it.
    pub key_blob: Vec<u8>,
    /// The host key the login is bound to, as the `ssh` sent it; `None` for a plain
    /// `publickey` login, which names no host.
    pub host_key_blob: Option<Vec<u8>>,
}

/// Where a login goes, from the connection's verified binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub destination: ssh_key::PublicKey,
    /// The hosts it came through, the seat's own first hop first.
    pub hops: Vec<ssh_key::PublicKey>,
}

/// Parses user-authentication data exactly, host-bound or plain `publickey`. `Err` with the reason for the log.
pub(crate) fn parse(data: &[u8]) -> Result<Login, &'static str> {
    let mut r = data;
    let (session_id, user) = login_header(&mut r)?;
    login_body(&mut r, session_id, user)
}

/// The session, the user and the `ssh-connection` service at the front of a login.
fn login_header<'a>(r: &mut &'a [u8]) -> Result<(&'a [u8], &'a str), &'static str> {
    const BAD: &str = "SSH login data that does not parse";
    let session_id = agent_wire::take_string(r).ok_or(BAD)?;
    if !(1..=128).contains(&session_id.len()) {
        return Err(BAD);
    }
    let (&50, rest) = r.split_first().ok_or(BAD)? else {
        return Err(BAD);
    };
    *r = rest;
    let user = agent_wire::take_string(r).ok_or(BAD)?;
    if user.len() > 256 {
        return Err(BAD);
    }
    let user = std::str::from_utf8(user).map_err(|_| BAD)?;
    if agent_wire::take_string(r) != Some(b"ssh-connection".as_slice()) {
        return Err(BAD);
    }
    Ok((session_id, user))
}

/// The method, the key and, for a host-bound login, the host key.
fn login_body(r: &mut &[u8], session_id: &[u8], user: &str) -> Result<Login, &'static str> {
    const BAD: &str = "SSH login data that does not parse";
    let method = agent_wire::take_string(r).ok_or(BAD)?;
    let hostbound = method == HOSTBOUND;
    if !hostbound && method != b"publickey" {
        return Err(BAD);
    }
    let (&1, rest) = r.split_first().ok_or(BAD)? else {
        return Err(BAD);
    };
    *r = rest;
    let algorithm = agent_wire::take_string(r).ok_or(BAD)?;
    let algorithm = std::str::from_utf8(algorithm).map_err(|_| BAD)?;
    let key_blob = agent_wire::take_string(r).ok_or(BAD)?;
    let host_key_blob = if hostbound {
        Some(agent_wire::take_string(r).ok_or(BAD)?.to_vec())
    } else {
        None
    };
    if !r.is_empty() || !algorithm_fits(algorithm, key_blob) {
        return Err(BAD);
    }
    Ok(Login {
        session_id: session_id.to_vec(),
        user: user.to_owned(),
        algorithm: algorithm.to_owned(),
        key_blob: key_blob.to_vec(),
        host_key_blob,
    })
}

/// Whether signature algorithm `alg` belongs to the key in `blob`, by the key's type name.
fn algorithm_fits(alg: &str, blob: &[u8]) -> bool {
    let mut b = blob;
    let Some(kind) = agent_wire::take_string(&mut b) else {
        return false;
    };
    kind == alg.as_bytes() || (kind == b"ssh-rsa" && matches!(alg, "rsa-sha2-256" | "rsa-sha2-512"))
}

/// Where `login` goes, given the binds its connection received in order.
///
/// # Errors
///
/// The reason the login cannot be tied to a verified host, for the log.
pub fn login_target(login: &Login, binds: &[Bound]) -> Result<Target, &'static str> {
    let Some(host_key_blob) = &login.host_key_blob else {
        return Err("SSH login without a host-bound key");
    };
    let Some((last, earlier)) = binds.split_last() else {
        return Err("no verified host for this login");
    };
    if last.forwarding {
        return Err("login on a forwarding hop");
    }
    if earlier.iter().any(|b| !b.forwarding) {
        return Err("binds out of order");
    }
    if last.session_id != login.session_id {
        return Err("session does not match");
    }
    if last.host_key.to_bytes().ok().as_deref() != Some(host_key_blob.as_slice()) {
        return Err("host key does not match the session");
    }
    Ok(Target {
        destination: last.host_key.clone(),
        hops: earlier.iter().map(|b| b.host_key.clone()).collect(),
    })
}
