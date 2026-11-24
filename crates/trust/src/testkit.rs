//! A software stand-in for a security key, so tests never need hardware.
//! It produces signatures in the `sk-ssh-ed25519@openssh.com` agent format.

use std::fs::File;
use std::io::Read;

use ed25519_dalek::{Signer, SigningKey};
use ssh_key::public::{Ed25519PublicKey, KeyData, SkEd25519};

use crate::sk;

/// A software ed25519 key that signs like a security key.
#[derive(Clone)]
pub struct SoftSkKey {
    signing: SigningKey,
    application: String,
}

impl SoftSkKey {
    /// A fresh key from `/dev/urandom`, with application `ssh:`.
    ///
    /// # Panics
    ///
    /// Panics if `/dev/urandom` cannot be read, which only a broken test host does.
    #[must_use]
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut seed))
            .expect("test host has a readable /dev/urandom");
        Self {
            signing: SigningKey::from_bytes(&seed),
            application: "ssh:".to_owned(),
        }
    }

    /// The key made from `seed`, with application `ssh:`, so another process can rebuild it.
    #[must_use]
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
            application: "ssh:".to_owned(),
        }
    }

    /// The key as an `sk-ssh-ed25519@openssh.com` public key.
    #[must_use]
    pub fn public(&self) -> ssh_key::PublicKey {
        let pk = Ed25519PublicKey(self.signing.verifying_key().to_bytes());
        ssh_key::PublicKey::new(
            KeyData::SkEd25519(SkEd25519::new(pk, self.application.clone())),
            "",
        )
    }

    /// The same key material as a plain `ssh-ed25519` public key, for wrong-type tests.
    #[must_use]
    pub fn plain_ed25519_public(&self) -> ssh_key::PublicKey {
        let pk = Ed25519PublicKey(self.signing.verifying_key().to_bytes());
        ssh_key::PublicKey::new(KeyData::Ed25519(pk), "")
    }

    /// Signs `data` with the given flags and counter 1, returning the agent signature blob.
    ///
    /// # Panics
    ///
    /// Never in practice: the encoded strings are a fixed name and a 64-byte signature.
    #[must_use]
    pub fn sign(&self, data: &[u8], flags: u8) -> Vec<u8> {
        let counter = 1;
        let msg = sk::signed_message(&self.application, flags, counter, data);
        let sig = self.signing.sign(&msg).to_bytes();
        let mut blob = Vec::new();
        agent_wire::put_string(&mut blob, sk::SK_ED25519.as_bytes()).expect("short");
        agent_wire::put_string(&mut blob, &sig).expect("short");
        blob.push(flags);
        blob.extend_from_slice(&counter.to_be_bytes());
        blob
    }
}
