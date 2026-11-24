use std::path::Path;

/// A fake `/proc/<pid>` with no herdr pane; see [`requester::testkit::fake_proc`].
pub fn fake_proc(root: &Path, pid: u32, comm: &str, parent: u32, start: u64) {
    requester::testkit::fake_proc(root, pid, parent, comm, start, None);
}
