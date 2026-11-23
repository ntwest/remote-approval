//! The trusted list: one `ssh-sk <openssh public key line>` per line.
//! `#` comments and blank lines are skipped. Line numbers count from 1.

use std::fmt;

use crate::{CredentialKind, TrustedCredential};

/// Why a trusted list did not load, with the 1-based line it failed on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListError {
    UnknownKind { line: usize },
    BadKey { line: usize },
    WrongKeyType { line: usize },
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownKind { line } => write!(f, "line {line}: unknown credential kind"),
            Self::BadKey { line } => write!(f, "line {line}: key does not parse"),
            Self::WrongKeyType { line } => {
                write!(f, "line {line}: key is not sk-ssh-ed25519@openssh.com")
            }
        }
    }
}

impl std::error::Error for ListError {}

/// Loads a trusted list. Any bad line fails the whole list.
///
/// # Errors
///
/// Returns a [`ListError`] naming the first bad line.
pub fn load_trusted(text: &str) -> Result<Vec<TrustedCredential>, ListError> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let entry = raw.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let (kind, rest) = entry.split_once(char::is_whitespace).unwrap_or((entry, ""));
        if kind != "ssh-sk" {
            return Err(ListError::UnknownKind { line });
        }
        let key = ssh_key::PublicKey::from_openssh(rest.trim())
            .map_err(|_| ListError::BadKey { line })?;
        if key.key_data().sk_ed25519().is_none() {
            return Err(ListError::WrongKeyType { line });
        }
        out.push(TrustedCredential {
            kind: CredentialKind::SshSk,
            key,
        });
    }
    Ok(out)
}
