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
    /// Every name each key appears under, in file order, without repeats.
    by_fingerprint: std::collections::HashMap<String, Vec<String>>,
    /// How many lines name their hosts only as hashes.
    hashed: usize,
}

impl KnownHosts {
    /// Parses `known_hosts` text. Hashed names, negated patterns, markers and unparsable lines
    /// are skipped; a key listed on several lines keeps the names of all of them.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut known = Self::default();
        for line in text.lines().map(str::trim) {
            if line.starts_with('|') {
                known.hashed += 1;
                continue;
            }
            if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
                continue;
            }
            let Some((hosts, key)) = line.split_once(char::is_whitespace) else {
                continue;
            };
            let Ok(key) = ssh_key::PublicKey::from_openssh(key.trim()) else {
                continue;
            };
            let fp = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            let names = known.by_fingerprint.entry(fp).or_default();
            for name in hosts
                .split(',')
                .filter(|n| !n.is_empty() && !n.starts_with('!'))
            {
                if !names.iter().any(|n| n == name) {
                    names.push(name.to_owned());
                }
            }
        }
        known.by_fingerprint.retain(|_, names| !names.is_empty());
        known
    }

    /// The name to show for a `SHA256:` fingerprint, if this seat knows the key: its first
    /// name that is not an IP address, else its first address.
    #[must_use]
    pub fn name(&self, fingerprint: &str) -> Option<String> {
        let names = self.names(fingerprint);
        names
            .iter()
            .find(|n| n.parse::<std::net::IpAddr>().is_err() && !n.starts_with('['))
            .or_else(|| names.first())
            .cloned()
    }

    /// Every name a `SHA256:` fingerprint's key appears under; empty if this seat does not
    /// know it.
    #[must_use]
    pub fn names(&self, fingerprint: &str) -> &[String] {
        self.by_fingerprint
            .get(fingerprint)
            .map_or(&[], Vec::as_slice)
    }

    /// Whether any key appears under `name`. Hashed entries cannot be checked.
    #[must_use]
    pub fn knows_name(&self, name: &str) -> bool {
        self.by_fingerprint
            .values()
            .any(|names| names.iter().any(|n| n == name))
    }

    /// How many lines name their hosts only as hashes, which [`Self::knows_name`] cannot read.
    #[must_use]
    pub fn hashed(&self) -> usize {
        self.hashed
    }
}

/// How far a host name can be trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKind {
    /// The connection's verified destination is the host that asked, and the seat knows it.
    Trusted,
    /// The host that asked is known, reached through a known hop (or claimed from beyond it).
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
/// connection's verified destination is a different host (or further hops were bound beyond it), the host it came through (normal
/// for more than one hop). A host this seat does not know, or no verified destination, is a
/// warning.
#[must_use]
pub fn host_name(
    challenge: &Challenge,
    bound: Option<&Bound>,
    further_hops: bool,
    known: &KnownHosts,
) -> HostName {
    let asked = &challenge.host_key_fingerprint;
    let asked_name = known.name(asked);
    let (value, kind) = match bound {
        Some(b) => {
            let seen = b.host_key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
            let seen_name = known
                .name(&seen)
                .unwrap_or_else(|| "a host this seat does not know".to_owned());
            match (&seen == asked, further_hops, asked_name) {
                (true, false, Some(n)) => (n, HostKind::Trusted),
                (true, true, Some(n)) => (
                    format!("{n}, claimed from beyond {seen_name}"),
                    HostKind::Observed,
                ),
                (true, _, None) => (seen_name, HostKind::Warning),
                (false, _, Some(n)) => (format!("{n}, through {seen_name}"), HostKind::Observed),
                (false, _, None) => (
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
