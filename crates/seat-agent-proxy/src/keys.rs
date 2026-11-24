//! The security-key handles the seat config names: what the service signs with. A handle file
//! holds no secret, only the credential id, the application, the flags and the public key.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::Path;
use std::sync::{PoisonError, RwLock};

use fido::Credential;
use machine_config::{KeyEntry, Purposes, SeatConfig, UserHost, load_seat};
use ssh_key::PrivateKey;

/// The key flag asking for a touch on every signature.
pub const USER_PRESENCE: u8 = 0x01;

/// The key flag asking for the PIN on every signature (`verify-required`).
pub const USER_VERIFICATION: u8 = 0x04;

/// One enrolled security-key credential and what the seat config lets it sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledKey {
    pub public: ssh_key::PublicKey,
    /// The credential id the key gave at enrolment.
    pub handle: Vec<u8>,
    /// The FIDO relying party, `ssh:` or `ssh:<name>`.
    pub application: String,
    pub flags: u8,
    pub purposes: Purposes,
    pub logins: Vec<UserHost>,
}

impl EnrolledKey {
    /// Whether every signature needs the PIN.
    #[must_use]
    pub fn needs_pin(&self) -> bool {
        self.flags & USER_VERIFICATION != 0
    }

    /// Whether every signature needs a touch.
    #[must_use]
    pub fn needs_touch(&self) -> bool {
        self.flags & USER_PRESENCE != 0
    }

    /// The credential, as libfido2 asks for it.
    #[must_use]
    pub fn credential(&self) -> Credential<'_> {
        Credential {
            application: &self.application,
            handle: &self.handle,
        }
    }
}

/// Reads every key file in `cfg`.
///
/// # Errors
///
/// The first file that cannot be read, is encrypted, or is not an `sk-ssh-ed25519` handle,
/// named in the message.
pub fn load_keys(cfg: &SeatConfig) -> Result<Vec<EnrolledKey>, String> {
    cfg.keys.iter().map(load_key).collect()
}

/// Reads `seat.toml` at `config` and every key file it names, then puts those keys in `keys`
/// and its `[[host]]` aliases, each to its host, in `hosts`; `~` in the config is `home`.
/// Returns how many keys were loaded.
///
/// # Errors
///
/// The config or key file that could not be read or is invalid, named in the message. `keys`
/// and `hosts` are then left as they were.
pub fn reload_keys<S: BuildHasher + Default>(
    keys: &RwLock<Vec<EnrolledKey>>,
    hosts: &RwLock<HashMap<String, String, S>>,
    config: &Path,
    home: &Path,
) -> Result<usize, String> {
    let name = config.display();
    let text = std::fs::read_to_string(config).map_err(|e| format!("{name}: {e}"))?;
    let seat = load_seat(&text, home).map_err(|e| format!("{name}: {e}"))?;
    let loaded = load_keys(&seat)?;
    let count = loaded.len();
    *keys.write().unwrap_or_else(PoisonError::into_inner) = loaded;
    *hosts.write().unwrap_or_else(PoisonError::into_inner) =
        seat.hosts.into_iter().map(|h| (h.alias, h.host)).collect();
    Ok(count)
}

fn load_key(entry: &KeyEntry) -> Result<EnrolledKey, String> {
    let name = entry.file.display();
    let key = PrivateKey::read_openssh_file(&entry.file).map_err(|e| format!("{name}: {e}"))?;
    if key.is_encrypted() {
        return Err(format!(
            "{name}: encrypted key file; a security-key handle needs no passphrase"
        ));
    }
    let Some(sk) = key.key_data().sk_ed25519() else {
        return Err(format!("{name}: not an sk-ssh-ed25519 security-key handle"));
    };
    Ok(EnrolledKey {
        public: key.public_key().clone(),
        handle: sk.key_handle().to_vec(),
        application: sk.public().application().to_owned(),
        flags: sk.flags(),
        purposes: entry.purposes,
        logins: entry.logins.clone(),
    })
}
