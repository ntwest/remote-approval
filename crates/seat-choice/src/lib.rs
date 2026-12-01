//! Your explicit approval seat choices on this host (B): one for a herdr pane, one for
//! everything. `approval-seat` writes them as the user under
//! `$XDG_RUNTIME_DIR/remote-approval/choices/`; `approve-pam` reads them as root. A choice
//! expires after `idle_secs` without use. Each approval that uses one leaves a note in a
//! root-owned directory, which restarts its clock, because `approve-pam` cannot write to the
//! user's runtime directory from polkit's sandbox.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

mod choice_file;
mod seats;

pub use choice_file::{load, store};
pub use seats::SeatFile;

/// How long a choice lasts without use, unless set otherwise: 8 hours.
pub const DEFAULT_IDLE_SECS: u64 = 8 * 3600;

/// The longest a choice may be set to last: 30 days.
const MAX_IDLE_SECS: u64 = 30 * 86_400;

/// Longest seat name.
const MAX_SEAT_NAME: usize = 64;

/// Longest Herdr pane id.
const MAX_PANE_ID: usize = 64;

/// Longest socket path accepted from the environment.
const MAX_SOCKET_PATH: usize = 4096;

/// Largest choice file read.
const MAX_FILE: usize = 256;

/// What a choice applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One Herdr pane, identified by its server socket and `HERDR_PANE_ID` together.
    Pane { socket: String, id: String },
    /// Every request.
    All,
}

impl Scope {
    /// A pane scope, if `socket_path` is usable and `id` is 1 to 64 bytes of
    /// `[A-Za-z0-9:_-]`. Herdr's pane ids look like `w93:pA`.
    #[must_use]
    pub fn pane(socket_path: &str, id: &str) -> Option<Self> {
        (!socket_path.is_empty() && socket_path.len() <= MAX_SOCKET_PATH && valid_pane_id(id)).then(
            || Self::Pane {
                socket: socket_identity(socket_path),
                id: id.to_owned(),
            },
        )
    }

    /// The opaque Herdr server identity and pane identifier for a pane scope.
    #[must_use]
    pub fn pane_parts(&self) -> Option<(&str, &str)> {
        match self {
            Self::Pane { socket, id } => Some((socket, id)),
            Self::All => None,
        }
    }

    /// The file this scope's choice lives in: `all` or an opaque server and pane identity.
    #[must_use]
    pub fn file_name(&self) -> String {
        match self {
            Self::Pane { socket, id } => format!("pane-@{socket}-{id}"),
            Self::All => "all".to_owned(),
        }
    }
}

fn valid_pane_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_PANE_ID
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-'))
}

fn pane_scope_file(name: &str) -> Option<Scope> {
    let rest = name.strip_prefix("pane-@")?;
    let (socket, id) = rest.split_once('-')?;
    (socket.len() == 64 && socket.bytes().all(|byte| byte.is_ascii_hexdigit()) && valid_pane_id(id))
        .then(|| Scope::Pane {
            socket: socket.to_owned(),
            id: id.to_owned(),
        })
}

fn socket_identity(socket_path: &str) -> String {
    let digest = Sha256::digest(socket_path.as_bytes());
    let mut identity = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(&mut identity, "{byte:02x}").expect("writing to a String cannot fail");
    }
    identity
}

/// A stored choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub seat: String,
    pub set_unix: u64,
    pub idle_secs: u64,
}

/// Whether `name` is a seat name: 1 to 64 bytes of `[A-Za-z0-9._-]`. `auto` is one.
#[must_use]
pub fn valid_seat(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SEAT_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The choice's seat while it is live: until `idle_secs` after it was set or last used.
#[must_use]
pub fn live_seat(c: &Choice, used_unix: Option<u64>, now: u64) -> Option<&str> {
    time_left(c, used_unix, now).map(|_| c.seat.as_str())
}

/// Seconds the choice has left, while it is live.
#[must_use]
pub fn time_left(c: &Choice, used_unix: Option<u64>, now: u64) -> Option<u64> {
    let last = used_unix.map_or(c.set_unix, |u| u.max(c.set_unix));
    let end = last.saturating_add(c.idle_secs);
    (now < end).then(|| end - now)
}

/// The panes with a choice file in `dir`, sorted.
#[must_use]
pub fn pane_scopes(dir: &Path) -> Vec<Scope> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut scopes: Vec<Scope> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str().and_then(pane_scope_file))
        .collect();
    scopes.sort_by_key(Scope::file_name);
    scopes
}

/// Removes the choice for `scope`, if any. A failed removal leaves a choice that expires anyway.
pub fn forget(dir: &Path, scope: &Scope) {
    let _ = fs::remove_file(dir.join(scope.file_name()));
}

fn used_path(used_dir: &Path, uid: u32, scope: &Scope) -> std::path::PathBuf {
    used_dir.join(format!("{uid}-{}", scope.file_name()))
}

/// When an approval last used `uid`'s choice for `scope`, from its note's modification time.
#[must_use]
pub fn used_unix(used_dir: &Path, uid: u32, scope: &Scope) -> Option<u64> {
    let m = fs::symlink_metadata(used_path(used_dir, uid, scope)).ok()?;
    if !m.is_file() {
        return None;
    }
    m.modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

/// Notes that an approval just used `uid`'s choice for `scope`. Errors are dropped: the choice
/// then simply expires on its first clock.
pub fn note_used(used_dir: &Path, uid: u32, scope: &Scope) {
    let path = used_path(used_dir, uid, scope);
    let _ = fs::write(&path, b"");
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
}

/// Seconds from `90`, `30m`, `8h` or `2d`. Zero, more than 30 days or anything else is `None`.
#[must_use]
pub fn parse_duration(s: &str) -> Option<u64> {
    let (digits, unit) = match s.char_indices().last()? {
        (i, 'm') => (&s[..i], 60),
        (i, 'h') => (&s[..i], 3600),
        (i, 'd') => (&s[..i], 86_400),
        _ => (s, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    (1..=MAX_IDLE_SECS).contains(&secs).then_some(secs)
}

/// One user's choices as `approve-pam` reads them: the choice folder, the root-owned use notes,
/// and whose they are.
#[derive(Debug, Clone)]
pub struct ChoiceStore {
    pub dir: std::path::PathBuf,
    pub used: std::path::PathBuf,
    pub uid: u32,
}

impl ChoiceStore {
    /// The seat chosen for `scope`, while the choice is live.
    #[must_use]
    pub fn live(&self, scope: &Scope, now: u64) -> Option<String> {
        let c = load(&self.dir, self.uid, scope)?;
        live_seat(&c, used_unix(&self.used, self.uid, scope), now).map(str::to_owned)
    }

    /// Notes that an approval used the choice for `scope`.
    pub fn note_used(&self, scope: &Scope) {
        note_used(&self.used, self.uid, scope);
    }
}
