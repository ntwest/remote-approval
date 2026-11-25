use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ConfigError;

/// A user's `seat.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatConfig {
    pub keys: Vec<KeyEntry>,
    pub hosts: Vec<HostEntry>,
}

/// One security-key handle file and what it may sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    /// The handle file, with `~` already expanded.
    pub file: PathBuf,
    /// A touch key's handle file on the same security key, with `~` already expanded. The
    /// service asks the plugged keys about that credential to find this key, because a key that
    /// needs the PIN hides its own credential from a question asked without the PIN.
    pub found_by: Option<PathBuf>,
    /// A short name for the card's "Key" row, such as `ntw-nfc-a`: 1 to 32 ASCII letters, digits,
    /// `-` and `_`.
    pub name: Option<String>,
    pub purposes: Purposes,
    /// Logins this key may sign; non-empty exactly when `purposes.login`.
    pub logins: Vec<UserHost>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "not excessive: two independent purposes"
)]
pub struct Purposes {
    pub login: bool,
    pub approval: bool,
}

/// A `user@host` a key may log in as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserHost {
    pub user: String,
    pub host: String,
}

impl UserHost {
    /// Exact, case-sensitive match.
    #[must_use]
    pub fn matches(&self, user: &str, host: &str) -> bool {
        self.user == user && self.host == host
    }

    fn parse(text: &str) -> Option<Self> {
        let (user, host) = text.split_once('@')?;
        let ok = |s: &str| !s.is_empty() && !s.contains(char::is_whitespace);
        (ok(user) && ok(host) && !host.contains('@')).then(|| Self {
            user: user.to_owned(),
            host: host.to_owned(),
        })
    }
}

/// An SSH host alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEntry {
    pub alias: String,
    /// The destination name used in `logins`; the alias when `seat.toml` gives none.
    pub host: String,
    /// Also forward the seat socket to this host, for remote approval.
    pub forward: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSeat {
    #[serde(default, rename = "key")]
    keys: Vec<RawKey>,
    #[serde(default, rename = "host")]
    hosts: Vec<RawHost>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    file: String,
    found_by: Option<String>,
    name: Option<String>,
    purposes: Vec<Purpose>,
    #[serde(default)]
    logins: Vec<String>,
}

#[derive(Deserialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Purpose {
    Login,
    Approval,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHost {
    alias: String,
    host: Option<String>,
    #[serde(default)]
    forward: bool,
}

/// The longest `name` a key may have.
const MAX_NAME_LEN: usize = 32;

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn expand(file: &str, home: &Path) -> PathBuf {
    match file.strip_prefix('~') {
        Some("") => home.to_path_buf(),
        Some(rest) => rest
            .strip_prefix('/')
            .map_or_else(|| PathBuf::from(file), |r| home.join(r)),
        None => PathBuf::from(file),
    }
}

fn check_key(raw: &RawKey, home: &Path) -> Result<KeyEntry, ConfigError> {
    let file = expand(&raw.file, home);
    let shown = file.display();
    let purposes = Purposes {
        login: raw.purposes.contains(&Purpose::Login),
        approval: raw.purposes.contains(&Purpose::Approval),
    };
    if let Some(name) = raw.name.as_deref().filter(|n| !valid_name(n)) {
        return Err(ConfigError::Invalid(format!(
            "key {shown}: name {name:?} must be 1 to {MAX_NAME_LEN} ASCII letters, digits, - or _"
        )));
    }
    if !purposes.login && !purposes.approval {
        return Err(ConfigError::Invalid(format!(
            "key {shown}: purposes is empty"
        )));
    }
    if purposes.login == raw.logins.is_empty() {
        let what = if purposes.login {
            "needs"
        } else {
            "must not have"
        };
        return Err(ConfigError::Invalid(format!(
            "key {shown}: a key {what} logins exactly when its purposes include login"
        )));
    }
    let logins = raw
        .logins
        .iter()
        .map(|l| {
            UserHost::parse(l)
                .ok_or_else(|| ConfigError::Invalid(format!("key {shown}: {l:?} is not user@host")))
        })
        .collect::<Result<_, _>>()?;
    Ok(KeyEntry {
        file,
        found_by: raw.found_by.as_deref().map(|f| expand(f, home)),
        name: raw.name.clone(),
        purposes,
        logins,
    })
}

/// Parses `seat.toml`, expanding a leading `~` in key files to `home`.
///
/// # Errors
/// [`ConfigError::Parse`] for bad TOML or unknown fields; [`ConfigError::Invalid`] naming the
/// entry that breaks a rule: empty purposes, `logins` not matching the `login` purpose, a bad
/// `user@host`, a duplicate key file, or an alias or host that is empty or has whitespace.
pub fn load_seat(text: &str, home: &Path) -> Result<SeatConfig, ConfigError> {
    let raw: RawSeat = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    let keys = raw
        .keys
        .iter()
        .map(|k| check_key(k, home))
        .collect::<Result<Vec<_>, _>>()?;
    let mut seen = HashSet::new();
    if let Some(dup) = keys.iter().find(|k| !seen.insert(&k.file)) {
        return Err(ConfigError::Invalid(format!(
            "key {}: listed twice",
            dup.file.display()
        )));
    }
    let hosts = raw
        .hosts
        .into_iter()
        .map(|h| {
            let host = h.host.unwrap_or_else(|| h.alias.clone());
            for (what, name) in [("alias", &h.alias), ("host", &host)] {
                if name.is_empty() || name.contains(char::is_whitespace) {
                    return Err(ConfigError::Invalid(format!(
                        "host {what} {name:?}: must be non-empty with no whitespace"
                    )));
                }
            }
            Ok(HostEntry {
                alias: h.alias,
                host,
                forward: h.forward,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(SeatConfig { keys, hosts })
}
