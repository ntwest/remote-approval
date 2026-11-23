//! `sk-ssh-ed25519@openssh.com` signatures.
//!
//! Blob: string `sk-ssh-ed25519@openssh.com`, string signature (64 bytes), byte flags,
//! uint32 counter. The key signs `sha256(application) || flags || counter || sha256(data)`.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use ssh_key::public::SkEd25519;

pub const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";

/// The user-presence flag: the key was touched.
pub const USER_PRESENT: u8 = 0x01;

/// The bytes an sk-ed25519 key signs for `data`.
pub fn signed_message(application: &str, flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + 1 + 4 + 32);
    m.extend_from_slice(&Sha256::digest(application.as_bytes()));
    m.push(flags);
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(data));
    m
}

/// Verifies `blob` over `data` for `key`. Returns the signature's flags, or `None` if the
/// blob is malformed or the signature does not match.
pub fn verify_signature(key: &SkEd25519, data: &[u8], blob: &[u8]) -> Option<u8> {
    let mut r = blob;
    if take_string(&mut r)? != SK_ED25519.as_bytes() {
        return None;
    }
    let sig: [u8; 64] = take_string(&mut r)?.try_into().ok()?;
    let (&flags, rest) = r.split_first()?;
    let counter: [u8; 4] = rest.try_into().ok()?;
    let counter = u32::from_be_bytes(counter);
    let vk = VerifyingKey::from_bytes(&key.public_key().0).ok()?;
    let msg = signed_message(key.application(), flags, counter, data);
    vk.verify_strict(&msg, &Signature::from_bytes(&sig))
        .ok()
        .map(|()| flags)
}

fn take_string<'a>(r: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, rest) = r.split_first_chunk::<4>()?;
    let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
    if rest.len() < len {
        return None;
    }
    let (s, tail) = rest.split_at(len);
    *r = tail;
    Some(s)
}

/// Encodes an SSH string: `u32` length, then the bytes.
#[cfg(any(test, feature = "testkit"))]
pub fn put_string(out: &mut Vec<u8>, b: &[u8]) {
    let len = u32::try_from(b.len()).expect("ssh string length fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
}
