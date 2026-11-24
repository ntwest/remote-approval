use serde::Deserialize;
use ssh_key::{Algorithm, PublicKey};

use crate::ConfigError;

/// A machine's `target.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetConfig {
    /// OpenSSH public key lines whose touch approves root actions.
    pub trusted: Vec<String>,
    /// Seat names, for the seat choice.
    pub seats: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    trusted: Vec<String>,
    seats: Vec<String>,
}

/// Parses `target.toml`, requiring every `trusted` line to be an `sk-ssh-ed25519@openssh.com`
/// public key.
///
/// # Errors
/// [`ConfigError::Parse`] for bad TOML or unknown fields; [`ConfigError::Invalid`] naming the
/// first `trusted` line that is not such a key.
pub fn load_target(text: &str) -> Result<TargetConfig, ConfigError> {
    let raw: RawTarget = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    for line in &raw.trusted {
        let key = PublicKey::from_openssh(line)
            .map_err(|e| ConfigError::Invalid(format!("trusted line {line:?}: {e}")))?;
        if key.algorithm() != Algorithm::SkEd25519 {
            return Err(ConfigError::Invalid(format!(
                "trusted line {line:?}: not an sk-ssh-ed25519@openssh.com key"
            )));
        }
    }
    Ok(TargetConfig {
        trusted: raw.trusted,
        seats: raw.seats,
    })
}
