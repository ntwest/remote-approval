//! A requester's ancestry and herdr pane ids, read from `/proc`.

use requester::testkit::{fake_proc, fake_proc_with_herdr};
use requester::{HerdrPane, lineage, parent_of};

#[test]
fn parent_of_reads_past_a_name_with_spaces_and_parens() {
    let tmp = tempfile::tempdir().expect("tmp");
    fake_proc(tmp.path(), 42, 7, "a) b) c", 0, None);
    assert_eq!(parent_of(tmp.path(), 42), Some(7));
    assert_eq!(parent_of(tmp.path(), 43), None);
}

#[test]
fn lineage_lists_ancestors_and_pane_contexts_nearest_first() {
    let tmp = tempfile::tempdir().expect("tmp");
    fake_proc(tmp.path(), 1, 0, "systemd", 0, None);
    fake_proc(tmp.path(), 10, 1, "herdr", 0, None);
    fake_proc_with_herdr(
        tmp.path(),
        20,
        10,
        "bash",
        0,
        Some("w1:p2"),
        Some("/run/herdr.sock"),
    );
    fake_proc_with_herdr(tmp.path(), 30, 20, "env", 0, Some("../odd"), None);
    fake_proc(tmp.path(), 40, 30, "pkexec", 0, None);
    let l = lineage(tmp.path(), 40);
    assert_eq!(l.ancestors, [40, 30, 20, 10]);
    assert_eq!(
        l.herdr_panes,
        [
            HerdrPane {
                id: "../odd".to_owned(),
                socket: None
            },
            HerdrPane {
                id: "w1:p2".to_owned(),
                socket: Some("/run/herdr.sock".to_owned()),
            },
        ],
        "raw values; validity is the caller's rule"
    );
}

#[test]
fn lineage_stops_at_64_and_at_a_loop() {
    let tmp = tempfile::tempdir().expect("tmp");
    for pid in 2..=101 {
        fake_proc(tmp.path(), pid, pid + 1, "sh", 0, None);
    }
    assert_eq!(lineage(tmp.path(), 2).ancestors.len(), 64);
    let tmp = tempfile::tempdir().expect("tmp");
    fake_proc(tmp.path(), 5, 6, "a", 0, None);
    fake_proc(tmp.path(), 6, 5, "b", 0, None);
    assert_eq!(lineage(tmp.path(), 5).ancestors, [5, 6]);
}
