//! The requester as the locator needs it, from `requester`'s reading of `/proc`.

use std::path::Path;

use seat_choice::Scope;

/// The requester's pane and ancestry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requester {
    /// The nearest valid Herdr server and pane identity in its own or an ancestor's environment.
    pub pane: Option<Scope>,
    /// Whether it or any ancestor has a `HERDR_PANE_ID` at all, valid or not. A tool can clear its
    /// own environment, but the pane's shell above it still carries the id.
    pub in_herdr: bool,
    /// The requester's pid, then each parent's, up to 64, stopping before pid 1.
    pub ancestors: Vec<u32>,
}

impl Requester {
    /// Reads `pid`'s pane and ancestry under `proc_root`.
    #[must_use]
    pub fn read(proc_root: &Path, pid: u32) -> Self {
        let l = requester::lineage(proc_root, pid);
        Self {
            pane: l
                .herdr_panes
                .iter()
                .find_map(|pane| Scope::pane(pane.socket.as_deref()?, &pane.id)),
            in_herdr: !l.herdr_panes.is_empty(),
            ancestors: l.ancestors,
        }
    }
}
