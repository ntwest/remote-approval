use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::ConfigError;

/// A user's `seat.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatConfig {
    pub card_waits: CardWaits,
    pub security_keys: Vec<SecurityKey>,
    pub keys: Vec<KeyEntry>,
    pub hosts: Vec<HostEntry>,
}

/// The hardware touch deadline in seconds.
pub const KEY_TOUCH_SECS: u64 = 30;

/// Time for the owner to answer a card, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CardWaits {
    pub touch_secs: u16,
    pub pin_secs: u16,
}

impl Default for CardWaits {
    fn default() -> Self {
        Self {
            touch_secs: 20,
            pin_secs: 45,
        }
    }
}

/// A physical security key, described once and named by the `[[key]]` entries that live on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityKey {
    /// A short name, such as `ntw-nano-a`: 1 to 32 ASCII letters, digits, `-` and `_`.
    pub name: String,
    /// Who made it, in free text of at most 64 printable characters.
    pub maker: Option<String>,
    /// The model, under the same rule as `maker`.
    pub model: Option<String>,
    pub serial: Option<u64>,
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
    /// The security key this credential lives on (`on` in the file), resolved.
    pub security_key: Option<SecurityKey>,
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
    #[serde(default, rename = "card_wait")]
    card_waits: CardWaits,
    #[serde(default, rename = "security_key")]
    security_keys: Vec<RawSecurityKey>,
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
    on: Option<String>,
    purposes: Vec<Purpose>,
    #[serde(default)]
    logins: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecurityKey {
    name: String,
    maker: Option<String>,
    model: Option<String>,
    serial: Option<u64>,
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

/// The longest `name` a security key may have.
const MAX_NAME_LEN: usize = 32;

/// The longest `maker` or `model`.
const MAX_TEXT_LEN: usize = 64;

fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_LEN).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Free text: 1 to [`MAX_TEXT_LEN`] printable characters, none a control character, bidirectional
/// control or invisible format character, which could hide or reorder what a card shows.
fn valid_text(text: &str) -> bool {
    (1..=MAX_TEXT_LEN).contains(&text.chars().count())
        && !text.chars().any(|c| {
            c.is_control()
                || matches!(
                    u32::from(c),
                    0x061c | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2069 | 0xfeff
                )
        })
}

fn check_security_key(raw: &RawSecurityKey) -> Result<SecurityKey, ConfigError> {
    let name = &raw.name;
    if !valid_name(name) {
        return Err(ConfigError::Invalid(format!(
            "security_key {name:?}: name must be 1 to {MAX_NAME_LEN} ASCII letters, digits, - or _"
        )));
    }
    for (field, value) in [("maker", &raw.maker), ("model", &raw.model)] {
        if let Some(v) = value.as_deref().filter(|v| !valid_text(v)) {
            return Err(ConfigError::Invalid(format!(
                "security_key {name:?}: {field} {v:?} must be 1 to {MAX_TEXT_LEN} printable characters"
            )));
        }
    }
    Ok(SecurityKey {
        name: name.clone(),
        maker: raw.maker.clone(),
        model: raw.model.clone(),
        serial: raw.serial,
    })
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

fn check_key(
    raw: &RawKey,
    home: &Path,
    security_keys: &[SecurityKey],
) -> Result<KeyEntry, ConfigError> {
    let file = expand(&raw.file, home);
    let shown = file.display();
    let purposes = Purposes {
        login: raw.purposes.contains(&Purpose::Login),
        approval: raw.purposes.contains(&Purpose::Approval),
    };
    let security_key = match raw.on.as_deref() {
        None => None,
        Some(on) => Some(
            security_keys
                .iter()
                .find(|k| k.name == on)
                .cloned()
                .ok_or_else(|| {
                    ConfigError::Invalid(format!("key {shown}: on {on:?} names no security_key"))
                })?,
        ),
    };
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
        security_key,
        purposes,
        logins,
    })
}

/// Parses `seat.toml`, expanding a leading `~` in key files to `home`.
///
/// # Errors
/// [`ConfigError::Parse`] for bad TOML or unknown fields; [`ConfigError::Invalid`] naming the
/// entry that breaks a rule: empty purposes, `logins` not matching the `login` purpose, a bad
/// `user@host`, a duplicate key file, a bad or duplicate `[[security_key]]`, an `on` naming no
/// `[[security_key]]`, or an alias or host that is empty or has whitespace.
pub fn load_seat(text: &str, home: &Path) -> Result<SeatConfig, ConfigError> {
    let raw: RawSeat = toml::from_str(text).map_err(|e| ConfigError::Parse(e.to_string()))?;
    let security_keys = raw
        .security_keys
        .iter()
        .map(check_security_key)
        .collect::<Result<Vec<_>, _>>()?;
    let mut names = HashSet::new();
    if let Some(dup) = security_keys.iter().find(|k| !names.insert(&k.name)) {
        return Err(ConfigError::Invalid(format!(
            "security_key {:?}: listed twice",
            dup.name
        )));
    }
    let keys = raw
        .keys
        .iter()
        .map(|k| check_key(k, home, &security_keys))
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
    if raw.card_waits.touch_secs == 0 || u64::from(raw.card_waits.touch_secs) >= KEY_TOUCH_SECS {
        return Err(ConfigError::Invalid(format!(
            "card_wait.touch_secs must be between 1 and {}",
            KEY_TOUCH_SECS - 1
        )));
    }
    if raw.card_waits.pin_secs == 0 {
        return Err(ConfigError::Invalid(
            "card_wait.pin_secs must be positive".to_owned(),
        ));
    }
    Ok(SeatConfig {
        card_waits: raw.card_waits,
        security_keys,
        keys,
        hosts,
    })
}
