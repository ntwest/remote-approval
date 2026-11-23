use std::fs;
use std::path::Path;

use crate::record::stat_fields;

/// Longest chain reported: the subject and 7 ancestors.
const MAX_CHAIN: usize = 8;

/// The `comm` of `pid` and its ancestors, nearest first, stopping at pid 1, at a process that
/// cannot be read, or after [`MAX_CHAIN`] entries. User processes can rewrite these names, so
/// the result is only ever shown as reported.
#[must_use]
pub fn reported_chain(pid: u32, proc_root: &Path) -> Vec<String> {
    let mut chain = Vec::new();
    let mut current = pid;
    while chain.len() < MAX_CHAIN && current > 1 {
        let dir = proc_root.join(current.to_string());
        let Ok(comm) = fs::read_to_string(dir.join("comm")) else {
            break;
        };
        chain.push(comm.trim_end().to_owned());
        let Some(parent) = stat_fields(proc_root, current)
            .and_then(|f| f.get(1).and_then(|p| p.parse::<u32>().ok()))
        else {
            break;
        };
        current = parent;
    }
    chain
}
