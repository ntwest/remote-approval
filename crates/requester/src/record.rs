use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Records older than this many seconds are ignored.
pub const RECORD_WINDOW_SECS: u64 = 25;

/// Most records kept in the spool; [`prune`] removes the oldest beyond this.
pub const MAX_RECORDS: usize = 256;

/// One polkit request, as the rule saw it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub action_id: String,
    pub subject_pid: u32,
    pub subject_start: u64,
    pub uid: u32,
    pub program: String,
    pub command_line: String,
    pub written_unix: u64,
}

/// The result of looking for a user's request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    One(Record, PathBuf),
    None,
    Ambiguous,
}

/// Writes `r` as `<uid>-<subject_pid>-<subject_start>.json`, through a temporary name and a
/// rename, so a reader never sees half a record.
///
/// # Errors
///
/// Returns any error from serializing, writing or renaming.
pub fn write_record(spool: &Path, r: &Record) -> io::Result<PathBuf> {
    let name = format!("{}-{}-{}.json", r.uid, r.subject_pid, r.subject_start);
    let path = spool.join(&name);
    let tmp = spool.join(format!(".{name}.tmp"));
    let body = serde_json::to_vec(r).map_err(io::Error::other)?;
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&body)?;
    f.sync_all()?;
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// [`find_for_user_at`] against the real `/proc`.
#[must_use]
pub fn find_for_user(spool: &Path, uid: u32, now_unix: u64) -> Match {
    find_for_user_at(spool, Path::new("/proc"), uid, now_unix)
}

/// Finds the one live record for `uid`: written within [`RECORD_WINDOW_SECS`], and whose
/// subject pid still has the recorded start time. Malformed files are skipped.
///
/// A live record of any other user also makes the answer [`Match::Ambiguous`]: PAM's user is
/// not always the requester, and the rule cannot tell which request PAM is authenticating.
#[must_use]
pub fn find_for_user_at(spool: &Path, proc_root: &Path, uid: u32, now_unix: u64) -> Match {
    let Ok(entries) = fs::read_dir(spool) else {
        return Match::None;
    };
    let mut found: Option<(Record, PathBuf)> = None;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let Some(r) = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
        else {
            continue;
        };
        let fresh = now_unix.saturating_sub(r.written_unix) <= RECORD_WINDOW_SECS
            && r.written_unix <= now_unix;
        let alive = start_time(proc_root, r.subject_pid) == Some(r.subject_start);
        if !fresh || !alive {
            continue;
        }
        if found.is_some() || r.uid != uid {
            return Match::Ambiguous;
        }
        found = Some((r, path));
    }
    found.map_or(Match::None, |(r, p)| Match::One(r, p))
}

/// Removes records older than [`RECORD_WINDOW_SECS`], then the oldest beyond
/// [`MAX_RECORDS`]. Errors are ignored: pruning must never stop a record being written.
pub fn prune(spool: &Path, now_unix: u64) {
    let Ok(entries) = fs::read_dir(spool) else {
        return;
    };
    let mut kept: Vec<(u64, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let written = fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<Record>(&b).ok())
            .map(|r| r.written_unix);
        match written {
            Some(w) if now_unix.saturating_sub(w) <= RECORD_WINDOW_SECS => kept.push((w, path)),
            _ => {
                let _ = fs::remove_file(&path);
            }
        }
    }
    if kept.len() > MAX_RECORDS {
        kept.sort_by_key(|(w, _)| *w);
        for (_, path) in &kept[..kept.len() - MAX_RECORDS] {
            let _ = fs::remove_file(path);
        }
    }
}

/// Removes a used record.
///
/// # Errors
///
/// Returns any error from removing the file.
pub fn consume(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

/// The fields of `/proc/<pid>/stat` after the command name, which may itself hold spaces or
/// parentheses.
pub(crate) fn stat_fields(proc_root: &Path, pid: u32) -> Option<Vec<String>> {
    let text = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    Some(rest.split_whitespace().map(str::to_owned).collect())
}

/// A process's start time in clock ticks: field 22 of `/proc/<pid>/stat`.
#[must_use]
pub fn start_time(proc_root: &Path, pid: u32) -> Option<u64> {
    stat_fields(proc_root, pid)?.get(19)?.parse().ok()
}
