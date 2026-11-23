//! What `/proc` says about the requester: its herdr pane and its ancestors.

use std::io::Read;
use std::path::Path;

use seat_choice::Scope;

/// Longest environment read.
const MAX_ENVIRON: u64 = 1 << 20;

/// Most ancestors followed, the requester included.
const MAX_ANCESTORS: usize = 64;

/// The requester as the locator needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    /// From `HERDR_PANE_ID` in its environment, if valid.
    pub pane: Option<Scope>,
    /// The requester's pid, then each parent's, up to 64, stopping before pid 1.
    pub ancestors: Vec<u32>,
}

/// Reads `pid`'s pane and ancestry under `proc_root`.
#[must_use]
pub fn requester(proc_root: &Path, pid: u32) -> Requester {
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
    Requester {
        pane: pane_of(proc_root, pid),
        ancestors,
    }
}

/// The parent pid from `stat`. The command name sits in parentheses and may hold spaces or
/// parentheses, so the fields are read after the last `)`.
fn parent_of(proc_root: &Path, pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn pane_of(proc_root: &Path, pid: u32) -> Option<Scope> {
    let file = std::fs::File::open(proc_root.join(pid.to_string()).join("environ")).ok()?;
    let mut env = Vec::new();
    file.take(MAX_ENVIRON).read_to_end(&mut env).ok()?;
    env.split(|&b| b == 0)
        .find_map(|v| v.strip_prefix(b"HERDR_PANE_ID="))
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(Scope::pane)
}
