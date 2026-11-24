//! Builders for ed25519 host keys and session-binds, as an SSH client and server make them.

use ed25519_dalek::{Signer, SigningKey};

fn put(out: &mut Vec<u8>, b: &[u8]) {
    agent_wire::put_string(out, b).expect("short string");
}

/// The SSH public-key blob of `k`.
///
/// # Panics
///
/// Never: the strings are short.
#[must_use]
pub fn host_blob(k: &SigningKey) -> Vec<u8> {
    let mut b = Vec::new();
    put(&mut b, b"ssh-ed25519");
    put(&mut b, k.verifying_key().as_bytes());
    b
}

/// The `SHA256:` fingerprint of `k`.
///
/// # Panics
///
/// Never: the blob is a valid key.
#[must_use]
pub fn fingerprint(k: &SigningKey) -> String {
    ssh_key::PublicKey::from_bytes(&host_blob(k))
        .expect("key")
        .fingerprint(ssh_key::HashAlg::Sha256)
        .to_string()
}

/// A `session-bind@openssh.com` extension payload for host `k` and session `sid`, signed over
/// `sign_over` (pass `sid` for a valid one), with forwarding set.
///
/// # Panics
///
/// Never: the strings are short.
#[must_use]
pub fn session_bind(k: &SigningKey, sid: &[u8], sign_over: &[u8]) -> Vec<u8> {
    session_bind_with(k, sid, sign_over, true)
}

/// Like [`session_bind`], with the forwarding flag given: `false` is the bind an `ssh` sends for
/// the host it logs in to.
///
/// # Panics
///
/// Never: the strings are short.
#[must_use]
pub fn session_bind_with(
    k: &SigningKey,
    sid: &[u8],
    sign_over: &[u8],
    forwarding: bool,
) -> Vec<u8> {
    let mut sig = Vec::new();
    put(&mut sig, b"ssh-ed25519");
    put(&mut sig, &k.sign(sign_over).to_bytes());
    let mut p = Vec::new();
    put(&mut p, b"session-bind@openssh.com");
    put(&mut p, &host_blob(k));
    put(&mut p, sid);
    put(&mut p, &sig);
    p.push(u8::from(forwarding));
    p
}

/// The data an `ssh` signs to log in with public key `key_blob` (algorithm `algorithm`) as
/// `user` on session `session_id`. With `host_key_blob` it is the host-bound method
/// (`publickey-hostbound-v00@openssh.com`) naming that host key; without, plain `publickey`.
///
/// # Panics
///
/// Never: the strings are short.
#[must_use]
pub fn userauth(
    session_id: &[u8],
    user: &str,
    algorithm: &str,
    key_blob: &[u8],
    host_key_blob: Option<&[u8]>,
) -> Vec<u8> {
    let mut d = Vec::new();
    put(&mut d, session_id);
    d.push(50);
    put(&mut d, user.as_bytes());
    put(&mut d, b"ssh-connection");
    match host_key_blob {
        Some(_) => put(&mut d, b"publickey-hostbound-v00@openssh.com"),
        None => put(&mut d, b"publickey"),
    }
    d.push(1);
    put(&mut d, algorithm.as_bytes());
    put(&mut d, key_blob);
    if let Some(h) = host_key_blob {
        put(&mut d, h);
    }
    d
}
