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

#[cfg(test)]
mod tests {
    use super::{USER_PRESENT, verify_signature};

    /// A real signature from a `YubiKey` through `ssh-agent`, taken on 2026-11-23 during the
    /// remote-approval spike: `ssh-keygen -Y sign -n remote-approval-spike` over "local test\n".
    /// `DATA` is the SSHSIG preimage the key signed; `BLOB` is the agent's signature blob.
    /// Flags `0x01`, counter 984. It proves the format matches real hardware, not just the testkit.
    const PUBLIC: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIOtNPkpnX40wflf5b41EYc95HbvaoHR2HJj6mfhBOTaAAAAB3NzaDpudHc=";
    const DATA: &str = "5353485349470000001572656d6f74652d617070726f76616c2d7370696b650000000000000006736861353132000000406bf76a7942037831f122a563f18f3dbf64052538f47286d2afa40a39ffc034b4cd6744a1844c7ae3493f82b84b9e6a3d81f96f27d8000cb20d623e82303e5679";
    const BLOB: &str = "0000001a736b2d7373682d65643235353139406f70656e7373682e636f6d000000407cb48b76536b975be72fd488166c3c5082739d25c43d5a8d70d8da522fe47d50d7959a7baaa4005c06c33786ac84358c100dc0de98d0afdf3f6817987a643e0b01000003d8";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("fixture is valid hex"))
            .collect()
    }

    fn key() -> ssh_key::PublicKey {
        ssh_key::PublicKey::from_openssh(PUBLIC).expect("fixture key parses")
    }

    #[test]
    fn verifies_real_hardware_signature() {
        let key = key();
        let sk = key.key_data().sk_ed25519().expect("fixture is an sk key");
        assert_eq!(
            verify_signature(sk, &hex(DATA), &hex(BLOB)),
            Some(USER_PRESENT)
        );
    }

    #[test]
    fn rejects_real_signature_over_changed_data() {
        let key = key();
        let sk = key.key_data().sk_ed25519().expect("fixture is an sk key");
        let mut data = hex(DATA);
        let last = data.len() - 1;
        data[last] ^= 1;
        assert_eq!(verify_signature(sk, &data, &hex(BLOB)), None);
    }
}
