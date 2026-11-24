//! Your explicit approval seat choices on this host (B): one for a herdr pane, one for
//! everything. `approval-seat` writes them as the user under
//! `$XDG_RUNTIME_DIR/remote-approval/choices/`; `approve-pam` reads them as root. A choice
//! expires after `idle_secs` without use. Each approval that uses one leaves a note in a
//! root-owned directory, which restarts its clock, because `approve-pam` cannot write to the
//! user's runtime directory from polkit's sandbox.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

mod seats;

pub use seats::SeatFile;

/// How long a choice lasts without use, unless set otherwise: 8 hours.
pub const DEFAULT_IDLE_SECS: u64 = 8 * 3600;

/// The longest a choice may be set to last: 30 days.
const MAX_IDLE_SECS: u64 = 30 * 86_400;

/// Longest seat name.
const MAX_SEAT_NAME: usize = 64;

/// Longest pane id.
const MAX_PANE_ID: usize = 64;

/// Largest choice file read.
const MAX_FILE: usize = 256;

/// What a choice applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scope {
    /// One herdr pane, by its `HERDR_PANE_ID`.
    Pane(String),
    /// Every request.
    All,
}

impl Scope {
    /// A pane scope, if `id` is 1 to 64 bytes of `[A-Za-z0-9:_-]`. Herdr's ids look like `w93:pA`.
    #[must_use]
    pub fn pane(id: &str) -> Option<Self> {
        let ok = !id.is_empty()
            && id.len() <= MAX_PANE_ID
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'));
        ok.then(|| Self::Pane(id.to_owned()))
    }

    /// The file this scope's choice lives in: `all` or `pane-<id>`.
    #[must_use]
    pub fn file_name(&self) -> String {
        match self {
            Self::Pane(id) => format!("pane-{id}"),
            Self::All => "all".to_owned(),
        }
    }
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

/// Stores `seat` for `scope`, or removes the choice when `seat` is `auto`.
///
/// # Errors
///
/// An invalid seat name, or any file error.
pub fn store(dir: &Path, scope: &Scope, seat: &str, idle_secs: u64, now: u64) -> io::Result<()> {
    if !valid_seat(seat) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad seat name"));
    }
    let path = dir.join(scope.file_name());
    if seat == "auto" {
        return match fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    let tmp = dir.join(format!(".{}.tmp", scope.file_name()));
    fs::write(&tmp, format!("seat={seat}\nset={now}\nidle={idle_secs}\n"))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)
}

/// The choice for `scope`, read safely: a regular file owned by `uid`, not a link, at most 256
/// bytes, with a valid seat and all three keys. Anything else is no choice.
#[must_use]
pub fn load(dir: &Path, uid: u32, scope: &Scope) -> Option<Choice> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};
    let fd = open(
        dir.join(scope.file_name()),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let st = fstat(&fd).ok()?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile || st.st_uid != uid {
        return None;
    }
    let mut buf = [0u8; MAX_FILE + 1];
    let n = rustix::io::read(&fd, &mut buf).ok()?;
    if n > MAX_FILE {
        return None;
    }
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    let (mut seat, mut set_at, mut idle_for) = (None, None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("seat", v)) => seat = Some(v),
            Some(("set", v)) => set_at = v.parse().ok(),
            Some(("idle", v)) => idle_for = v.parse().ok(),
            _ => {}
        }
    }
    let seat = seat.filter(|s| valid_seat(s) && *s != "auto")?;
    Some(Choice {
        seat: seat.to_owned(),
        set_unix: set_at?,
        idle_secs: idle_for?,
    })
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
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("pane-"))
                .and_then(Scope::pane)
        })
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
