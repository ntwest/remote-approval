//! The security-key handles the seat config names: what the service signs with. A handle file
//! holds no secret, only the credential id, the application, the flags and the public key.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::path::Path;
use std::sync::{PoisonError, RwLock};

use fido::Credential;
use machine_config::{KeyEntry, Purposes, SeatConfig, SecurityKey, UserHost, load_seat};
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
    /// The credential the probe asks the plugged keys about.
    pub probe: Probe,
    /// The security key this credential lives on, as the seat config describes it.
    pub security_key: Option<SecurityKey>,
    pub purposes: Purposes,
    pub logins: Vec<UserHost>,
}

/// The credential the service asks a device about, with no touch and no PIN, to find the key.
/// A key that needs the PIN is hidden from that question, so it is found through a touch
/// credential on the same security key (`found_by` in the seat config).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub public: ssh_key::PublicKey,
    pub handle: Vec<u8>,
    pub application: String,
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

    /// The credential the probe asks about, as libfido2 asks for it.
    #[must_use]
    pub fn probe_credential(&self) -> Credential<'_> {
        Credential {
            application: &self.probe.application,
            handle: &self.probe.handle,
        }
    }
}

/// Reads every key file in `cfg`.
///
/// # Errors
///
/// The first file that cannot be read, is encrypted, or is not an `sk-ssh-ed25519` handle,
/// named in the message; also a key that needs the PIN with no `found_by`, or whose `found_by`
/// needs the PIN too.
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
) -> Result<(usize, machine_config::CardWaits), String> {
    let name = config.display();
    let text = std::fs::read_to_string(config).map_err(|e| format!("{name}: {e}"))?;
    let seat = load_seat(&text, home).map_err(|e| format!("{name}: {e}"))?;
    let loaded = load_keys(&seat)?;
    let count = loaded.len();
    *keys.write().unwrap_or_else(PoisonError::into_inner) = loaded;
    *hosts.write().unwrap_or_else(PoisonError::into_inner) =
        seat.hosts.into_iter().map(|h| (h.alias, h.host)).collect();
    Ok((count, seat.card_waits))
}

/// What a handle file holds.
struct HandleFile {
    public: ssh_key::PublicKey,
    handle: Vec<u8>,
    application: String,
    flags: u8,
}

fn read_handle(file: &Path) -> Result<HandleFile, String> {
    let name = file.display();
    let key = PrivateKey::read_openssh_file(file).map_err(|e| format!("{name}: {e}"))?;
    if key.is_encrypted() {
        return Err(format!(
            "{name}: encrypted key file; a security-key handle needs no passphrase"
        ));
    }
    let Some(sk) = key.key_data().sk_ed25519() else {
        return Err(format!("{name}: not an sk-ssh-ed25519 security-key handle"));
    };
    Ok(HandleFile {
        public: key.public_key().clone(),
        handle: sk.key_handle().to_vec(),
        application: sk.public().application().to_owned(),
        flags: sk.flags(),
    })
}

fn load_key(entry: &KeyEntry) -> Result<EnrolledKey, String> {
    let own = read_handle(&entry.file)?;
    let name = entry.file.display();
    let needs_pin = own.flags & USER_VERIFICATION != 0;
    let probe = match &entry.found_by {
        Some(partner) => {
            let found = read_handle(partner).map_err(|e| format!("{name}: found_by {e}"))?;
            if found.flags & USER_VERIFICATION != 0 {
                return Err(format!(
                    "{name}: found_by {}: needs the PIN, so it cannot find another key; \
                     name a touch key",
                    partner.display()
                ));
            }
            Probe {
                public: found.public,
                handle: found.handle,
                application: found.application,
            }
        }
        None if needs_pin => {
            return Err(format!(
                "{name}: the key needs the PIN, so it hides itself from the no-PIN probe; \
                 set found_by to a touch key on the same security key"
            ));
        }
        None => Probe {
            public: own.public.clone(),
            handle: own.handle.clone(),
            application: own.application.clone(),
        },
    };
    Ok(EnrolledKey {
        public: own.public,
        handle: own.handle,
        application: own.application,
        flags: own.flags,
        probe,
        security_key: entry.security_key.clone(),
        purposes: entry.purposes,
        logins: entry.logins.clone(),
    })
}
