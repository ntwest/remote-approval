use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Records older than this many seconds are ignored.
pub const RECORD_WINDOW_SECS: u64 = approval_msg::CHALLENGE_SECS;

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
    /// More than one live record, or a live record of another user. Holds every live record
    /// found, ordered by uid then pid, so the caller can say what collided.
    Ambiguous(Vec<Competitor>),
}

/// A live record that took part in an ambiguous answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Competitor {
    pub uid: u32,
    pub subject_pid: u32,
    /// Seconds between the record being written and the lookup.
    pub age_secs: u64,
    /// The subject's `comm`, read from the proc root; `None` when it cannot be read.
    pub comm: Option<String>,
}

/// Most competitors [`describe_competitors`] lists.
const MAX_LISTED: usize = 4;

/// Most characters of a `comm` kept (the kernel's own limit is 15).
const MAX_COMM_CHARS: usize = 16;

/// One bounded line naming the competitors, safe for the journal: at most four are listed,
/// then a count of the rest, and a `comm` is cut short and stripped of anything but printable
/// ASCII, which becomes `?`.
#[must_use]
pub fn describe_competitors(competitors: &[Competitor]) -> String {
    let listed = competitors
        .iter()
        .take(MAX_LISTED)
        .map(|c| {
            let comm: String = c.comm.as_deref().map_or_else(
                || "?".to_owned(),
                |name| {
                    name.chars()
                        .take(MAX_COMM_CHARS)
                        .map(|ch| if ch.is_ascii_graphic() { ch } else { '?' })
                        .collect()
                },
            );
            format!(
                "uid={} pid={} age={}s comm={comm}",
                c.uid, c.subject_pid, c.age_secs
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let more = competitors.len().saturating_sub(MAX_LISTED);
    let tail = if more > 0 {
        format!("; +{more} more")
    } else {
        String::new()
    };
    format!("{} live records: {listed}{tail}", competitors.len())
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

/// Finds the one live record for `uid`: written within [`RECORD_WINDOW_SECS`], and whose
/// subject pid still has the recorded start time. Malformed files are skipped.
///
/// A live record of any other user also makes the answer [`Match::Ambiguous`]: PAM's user is
/// not always the requester, and the rule cannot tell which request PAM is authenticating.
/// The ambiguous answer lists every live record, so the scan reads the whole spool.
#[must_use]
pub fn find_for_user_at(spool: &Path, proc_root: &Path, uid: u32, now_unix: u64) -> Match {
    let Ok(entries) = fs::read_dir(spool) else {
        return Match::None;
    };
    let mut live: Vec<(Record, PathBuf)> = Vec::new();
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
        live.push((r, path));
    }
    if live.is_empty() {
        return Match::None;
    }
    if live.len() == 1 && live[0].0.uid == uid {
        return live.pop().map_or(Match::None, |(r, p)| Match::One(r, p));
    }
    let mut competitors: Vec<Competitor> = live
        .iter()
        .map(|(r, _)| Competitor {
            uid: r.uid,
            subject_pid: r.subject_pid,
            age_secs: now_unix.saturating_sub(r.written_unix),
            comm: fs::read_to_string(proc_root.join(r.subject_pid.to_string()).join("comm"))
                .ok()
                .map(|c| c.trim_end().to_owned()),
        })
        .collect();
    competitors.sort_by_key(|c| (c.uid, c.subject_pid));
    Match::Ambiguous(competitors)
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

/// A process's start time in clock ticks: field 22 of `/proc/<pid>/stat`.
#[must_use]
pub fn start_time(proc_root: &Path, pid: u32) -> Option<u64> {
    crate::process::stat_fields(proc_root, pid)?
        .get(19)?
        .parse()
        .ok()
}
