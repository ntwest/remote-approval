//! The SSH signature blob for an `sk-ssh-ed25519@openssh.com` key, as OpenSSH's
//! `ssh-sk.c` builds it from a security key's assertion: string algorithm, string signature,
//! byte flags, uint32 counter.

/// The algorithm name of a security-key ed25519 signature.
pub const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";

/// The signature blob for an ed25519 assertion's signature, flags and counter.
///
/// # Panics
///
/// Never: both encoded strings have fixed lengths far under `u32::MAX`.
#[must_use]
pub fn sk_signature(sig: &[u8; 64], flags: u8, counter: u32) -> Vec<u8> {
    let mut blob = Vec::with_capacity(4 + SK_ED25519.len() + 4 + sig.len() + 1 + 4);
    agent_wire::put_string(&mut blob, SK_ED25519.as_bytes())
        .expect("a 26-byte name fits an SSH string");
    agent_wire::put_string(&mut blob, sig).expect("a 64-byte signature fits an SSH string");
    blob.push(flags);
    blob.extend_from_slice(&counter.to_be_bytes());
    blob
}
