//! Which credentials a target trusts, and every check a seat's signature must pass.
//!
//! [`verify`] checks, in order: the signer is in the trusted list, its key type is
//! `sk-ssh-ed25519@openssh.com`, the signature is valid over exactly the issued challenge
//! bytes, the user-presence flag is set, the challenge has not expired, and its nonce has not
//! been accepted before in this run. The nonce is recorded only when every check passes.

mod list;
mod sk;
#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

use std::collections::HashSet;
use std::fmt;

use approval_msg::{Challenge, EncodeError, encode};

pub use list::{ListError, load_trusted};

/// The kinds of credential a trusted list can name. Only security-key SSH keys for now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    SshSk,
}

/// One trusted credential: its kind and its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedCredential {
    pub kind: CredentialKind,
    pub key: ssh_key::PublicKey,
}

/// A challenge as issued to a seat: the exact bytes it must sign, plus what `verify` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    bytes: Vec<u8>,
    nonce: [u8; 32],
    expires_unix: u64,
}

impl Issued {
    /// The bytes the seat's key must sign.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Encodes `c` and keeps its nonce and expiry for [`verify`].
///
/// # Errors
///
/// Returns [`EncodeError`] when a field is over the challenge format's limits.
pub fn issue(c: &Challenge) -> Result<Issued, EncodeError> {
    Ok(Issued {
        bytes: encode(c)?,
        nonce: c.nonce,
        expires_unix: c.expires_unix,
    })
}

/// Nonces already accepted in this run. A nonce is accepted at most once.
#[derive(Debug, Default)]
pub struct NonceLedger {
    seen: HashSet<[u8; 32]>,
}

impl NonceLedger {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    NotTrusted,
    WrongKeyType,
    BadSignature,
    NoUserPresence,
    Expired,
    Replayed,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotTrusted => "signer is not a trusted credential",
            Self::WrongKeyType => "signer is not an sk-ssh-ed25519 key",
            Self::BadSignature => "signature does not cover the issued challenge",
            Self::NoUserPresence => "signature carries no user-presence flag",
            Self::Expired => "challenge has expired",
            Self::Replayed => "challenge nonce was already used",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Checks a seat's signature over an issued challenge. See the crate docs for the order.
///
/// `signature` is the SSH signature blob an agent returns for a sign request.
///
/// # Errors
///
/// Returns the first [`VerifyError`] the checks hit.
pub fn verify(
    trusted: &[TrustedCredential],
    issued: &Issued,
    ledger: &mut NonceLedger,
    now_unix: u64,
    signer: &ssh_key::PublicKey,
    signature: &[u8],
) -> Result<(), VerifyError> {
    if !trusted
        .iter()
        .any(|t| t.key.key_data() == signer.key_data())
    {
        return Err(VerifyError::NotTrusted);
    }
    let Some(sk_key) = signer.key_data().sk_ed25519() else {
        return Err(VerifyError::WrongKeyType);
    };
    let flags =
        sk::verify_signature(sk_key, &issued.bytes, signature).ok_or(VerifyError::BadSignature)?;
    if flags & sk::USER_PRESENT == 0 {
        return Err(VerifyError::NoUserPresence);
    }
    if now_unix >= issued.expires_unix {
        return Err(VerifyError::Expired);
    }
    if !ledger.seen.insert(issued.nonce) {
        return Err(VerifyError::Replayed);
    }
    Ok(())
}
