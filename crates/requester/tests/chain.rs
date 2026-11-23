mod support;

use requester::reported_chain;
use support::fake_proc;

#[test]
fn chain_lists_comm_nearest_first_and_stops_at_8() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // pid 100 -> 99 -> ... -> 90 -> 1
    for pid in 90..=100u32 {
        let parent = if pid == 90 { 1 } else { pid - 1 };
        fake_proc(tmp.path(), pid, &format!("p{pid}"), parent, 1);
    }
    let chain = reported_chain(100, tmp.path());
    assert_eq!(chain.len(), 8);
    assert_eq!(chain[0], "p100");
    assert_eq!(chain[7], "p93");
}

#[test]
fn chain_stops_at_missing_parent() {
    let tmp = tempfile::tempdir().expect("tempdir");
    fake_proc(tmp.path(), 50, "codex", 49, 1);
    fake_proc(tmp.path(), 51, "bash", 50, 1);
    assert_eq!(reported_chain(51, tmp.path()), vec!["bash", "codex"]);
}
