//! The two config files remote-approval reads: `seat.toml` for the person at the seat and
//! `target.toml` for a machine whose root actions are approved. Both are parsed and checked
//! here once, so the service, the installer and `doctor` agree on what is valid.

mod seat;
mod target;

use std::fmt;

pub use seat::{
    CardWaits, HostEntry, KEY_TOUCH_SECS, KeyEntry, Purposes, SeatConfig, SecurityKey, UserHost,
    load_seat,
};
pub use target::{TargetConfig, load_target};

/// Why a config file was refused. The text names the offending entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The text is not valid TOML, or has an unknown or mistyped field.
    Parse(String),
    /// The text parses, but an entry breaks a rule.
    Invalid(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(m) => write!(f, "config does not parse: {m}"),
            Self::Invalid(m) => write!(f, "invalid config: {m}"),
        }
    }
}

impl std::error::Error for ConfigError {}
