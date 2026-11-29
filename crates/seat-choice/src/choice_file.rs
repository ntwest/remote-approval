//! One choice file: write it, or read it only when it is a regular file owned by the user.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::{Choice, MAX_FILE, Scope, valid_seat};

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
    let (seat, set_at, idle_for) = choice_fields(text);
    let seat = seat.filter(|s| valid_seat(s) && *s != "auto")?;
    Some(Choice {
        seat: seat.to_owned(),
        set_unix: set_at?,
        idle_secs: idle_for?,
    })
}

/// The `seat`, `set` and `idle` values in a choice file. A missing or repeated key stays absent
/// or keeps the last value, which is what one pass over the lines did.
fn choice_fields(text: &str) -> (Option<&str>, Option<u64>, Option<u64>) {
    let (mut seat, mut set_at, mut idle_for) = (None, None, None);
    for line in text.lines() {
        match line.split_once('=') {
            Some(("seat", v)) => seat = Some(v),
            Some(("set", v)) => set_at = v.parse().ok(),
            Some(("idle", v)) => idle_for = v.parse().ok(),
            _ => {}
        }
    }
    (seat, set_at, idle_for)
}
