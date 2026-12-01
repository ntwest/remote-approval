//! A process's ancestry and Herdr pane identities, read from `/proc` under a given root so tests can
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
    /// Every Herdr pane context among them, nearest first. The socket can be absent in a
    /// malformed environment. What counts as a valid identity is the caller's rule.
    pub herdr_panes: Vec<HerdrPane>,
}

/// The raw Herdr environment for one process in a requester's ancestry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HerdrPane {
    /// The raw `HERDR_PANE_ID` value.
    pub id: String,
    /// The raw `HERDR_SOCKET_PATH` value, when present.
    pub socket: Option<String>,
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
    let herdr_panes = ancestors
        .iter()
        .filter_map(|&p| herdr_pane(proc_root, p))
        .collect();
    Lineage {
        ancestors,
        herdr_panes,
    }
}

/// The raw Herdr pane context in `pid`'s environment, if it names a pane at all.
fn herdr_pane(proc_root: &Path, pid: u32) -> Option<HerdrPane> {
    let file = std::fs::File::open(proc_root.join(pid.to_string()).join("environ")).ok()?;
    let mut env = Vec::new();
    file.take(MAX_ENVIRON).read_to_end(&mut env).ok()?;
    let mut id = None;
    let mut socket = None;
    for variable in env.split(|&byte| byte == 0) {
        if let Some(value) = variable.strip_prefix(b"HERDR_PANE_ID=") {
            id = Some(String::from_utf8_lossy(value).into_owned());
        }
        if let Some(value) = variable.strip_prefix(b"HERDR_SOCKET_PATH=") {
            socket = Some(String::from_utf8_lossy(value).into_owned());
        }
    }
    id.map(|id| HerdrPane { id, socket })
}
