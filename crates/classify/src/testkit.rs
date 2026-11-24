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
    let mut sig = Vec::new();
    put(&mut sig, b"ssh-ed25519");
    put(&mut sig, &k.sign(sign_over).to_bytes());
    let mut p = Vec::new();
    put(&mut p, b"session-bind@openssh.com");
    put(&mut p, &host_blob(k));
    put(&mut p, sid);
    put(&mut p, &sig);
    p.push(1);
    p
}
