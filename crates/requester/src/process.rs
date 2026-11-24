//! A process's ancestry and herdr pane ids, read from `/proc` under a given root so tests can
//! use a fake tree. The one place that parses `/proc/<pid>/stat`.

use std::io::Read;
use std::path::Path;

/// Most ancestors followed, the process itself included.
const MAX_ANCESTORS: usize = 64;

/// Longest environment read.
const MAX_ENVIRON: u64 = 1 << 20;

/// The fields of `/proc/<pid>/stat` after the command name. The name sits in parentheses and
/// may hold spaces or parentheses, so the fields start after the last `)`.
pub(crate) fn stat_fields(proc_root: &Path, pid: u32) -> Option<Vec<String>> {
    let text = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let rest = &text[text.rfind(')')? + 1..];
    Some(rest.split_whitespace().map(str::to_owned).collect())
}

/// The parent pid of `pid`.
#[must_use]
pub fn parent_of(proc_root: &Path, pid: u32) -> Option<u32> {
    stat_fields(proc_root, pid)?.get(1)?.parse().ok()
}

/// A process and what is above it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lineage {
    /// The process, then each parent, at most 64, stopping before pid 1 or a loop.
    pub ancestors: Vec<u32>,
    /// Every `HERDR_PANE_ID` among them, nearest first, as found. What counts as a valid id is
    /// the caller's rule.
    pub pane_ids: Vec<String>,
}

/// The lineage of `pid` under `proc_root`.
#[must_use]
pub fn lineage(proc_root: &Path, pid: u32) -> Lineage {
    let mut ancestors = vec![pid];
    while ancestors.len() < MAX_ANCESTORS {
        let Some(parent) = ancestors.last().and_then(|&p| parent_of(proc_root, p)) else {
            break;
        };
        if parent <= 1 || ancestors.contains(&parent) {
            break;
        }
        ancestors.push(parent);
    }
    let pane_ids = ancestors
        .iter()
        .filter_map(|&p| pane_var(proc_root, p))
        .collect();
    Lineage {
        ancestors,
        pane_ids,
    }
}

/// The raw `HERDR_PANE_ID` in `pid`'s environment, if the variable is there at all.
fn pane_var(proc_root: &Path, pid: u32) -> Option<String> {
    let file = std::fs::File::open(proc_root.join(pid.to_string()).join("environ")).ok()?;
    let mut env = Vec::new();
    file.take(MAX_ENVIRON).read_to_end(&mut env).ok()?;
    env.split(|&b| b == 0)
        .find_map(|v| v.strip_prefix(b"HERDR_PANE_ID="))
        .map(|v| String::from_utf8_lossy(v).into_owned())
}
