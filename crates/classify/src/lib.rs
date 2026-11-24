//! Sort what a connection asks the seat to sign: an `approval-msg` challenge, an SSH login
//! (host-bound, matched to the connection's verified session-binds, or plain `publickey`), or
//! anything else, which is refused.

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;

mod login;
mod session_bind;

use approval_msg::Challenge;

pub use login::{Login, Target, login_target};
pub use session_bind::{Bound, parse_session_bind};

/// What a sign request is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Approval(Box<Challenge>),
    /// SSH user-authentication data. A forwarded connection signs one only once
    /// [`login_target`] ties it to a host; a plain `publickey` login names none, so only the
    /// seat's own ssh may ask for one.
    Login(Box<Login>),
    /// Never signed; the reason is for the log.
    Refuse(&'static str),
}

/// Classifies the data of a sign request.
#[must_use]
pub fn classify(data: &[u8]) -> Kind {
    if let Ok(c) = approval_msg::decode(data) {
        return Kind::Approval(Box::new(c));
    }
    if data.starts_with(b"SSHSIG") {
        return Kind::Refuse("file or git signature");
    }
    if looks_like_userauth(data) {
        return match login::parse(data) {
            Ok(l) => Kind::Login(Box::new(l)),
            Err(why) => Kind::Refuse(why),
        };
    }
    Kind::Refuse("not an approval challenge")
}

/// SSH user-authentication data starts with the session id (at most 128 bytes, as OpenSSH
/// allows) as an SSH string, then byte 50.
fn looks_like_userauth(data: &[u8]) -> bool {
    let Some((len, rest)) = data.split_first_chunk::<4>() else {
        return false;
    };
    let Ok(len) = usize::try_from(u32::from_be_bytes(*len)) else {
        return false;
    };
    (1..=128).contains(&len) && rest.get(len) == Some(&50)
}

/// Host key fingerprints to the names this seat connects with, from `~/.ssh/known_hosts`.
#[derive(Debug, Clone, Default)]
pub struct KnownHosts {
    by_fingerprint: std::collections::HashMap<String, String>,
}

impl KnownHosts {
    /// Parses `known_hosts` text. Hashed names, markers and unparsable lines are skipped. For
    /// each key the first name that is not an IP address wins, else the first address.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut by_fingerprint = std::collections::HashMap::new();
        for line in text.lines().map(str::trim) {
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with('@')
                || line.starts_with('|')
            {
                continue;
            }
            let Some((hosts, key)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(key) = ssh_key::PublicKey::from_openssh(key.trim()) else {
                continue;
            };
            let names: Vec<&str> = hosts.split(',').collect();
            let pick = names
                .iter()
                .find(|n| n.parse::<std::net::IpAddr>().is_err() && !n.starts_with('['))
                .or_else(|| names.first());
            let Some(name) = pick else { continue };
            let fp = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            by_fingerprint
                .entry(fp)
                .or_insert_with(|| (*name).to_owned());
        }
        Self { by_fingerprint }
    }

    /// The name for a `SHA256:` fingerprint, if this seat knows the key.
    #[must_use]
    pub fn name(&self, fingerprint: &str) -> Option<String> {
        self.by_fingerprint.get(fingerprint).cloned()
    }
}

/// How far a host name can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// The connection's verified destination is the host that asked, and the seat knows it.
    Trusted,
    /// The host that asked is known, reached through another known host.
    Observed,
    /// Unknown, or not verified.
    Warning,
}

/// A host named for a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostName {
    pub name: String,
    pub kind: HostKind,
}

/// How the host that asked should be named on a card, in names a person can check: the host that asked, and when the
/// connection's verified destination is a different host, the host it came through (normal
/// for more than one hop). A host this seat does not know, or no verified destination, is a
/// warning.
#[must_use]
pub fn host_name(challenge: &Challenge, bound: Option<&Bound>, known: &KnownHosts) -> HostName {
    let asked = &challenge.host_key_fingerprint;
    let asked_name = known.name(asked);
    let (value, kind) = match bound {
        Some(b) => {
            let seen = b.host_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            let seen_name = known
                .name(&seen)
                .unwrap_or_else(|| "a host this seat does not know".to_owned());
            match (&seen == asked, asked_name) {
                (true, Some(n)) => (n, HostKind::Trusted),
                (true, None) => (seen_name, HostKind::Warning),
                (false, Some(n)) => (format!("{n}, through {seen_name}"), HostKind::Observed),
                (false, None) => (
                    format!("a host this seat does not know, through {seen_name}"),
                    HostKind::Warning,
                ),
            }
        }
        None => (
            format!(
                "{} (destination not verified)",
                asked_name.unwrap_or_else(|| "a host this seat does not know".to_owned())
            ),
            HostKind::Warning,
        ),
    };
    HostName { name: value, kind }
}
