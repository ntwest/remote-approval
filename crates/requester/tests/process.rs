//! A requester's ancestry and herdr pane ids, read from `/proc`.

use std::path::Path;

use requester::{lineage, parent_of};

fn entry(root: &Path, pid: u32, comm: &str, parent: u32, pane: Option<&str>) {
    let dir = root.join(pid.to_string());
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("stat"),
        format!("{pid} ({comm}) S {parent} 1 1 0 -1\n"),
    )
    .expect("stat");
    let mut env = b"HOME=/h\0".to_vec();
    if let Some(p) = pane {
        env.extend_from_slice(format!("HERDR_PANE_ID={p}\0").as_bytes());
    }
    std::fs::write(dir.join("environ"), env).expect("environ");
}

#[test]
fn parent_of_reads_past_a_name_with_spaces_and_parens() {
    let tmp = tempfile::tempdir().expect("tmp");
    entry(tmp.path(), 42, "a) b) c", 7, None);
    assert_eq!(parent_of(tmp.path(), 42), Some(7));
    assert_eq!(parent_of(tmp.path(), 43), None);
}

#[test]
fn lineage_lists_ancestors_and_pane_ids_nearest_first() {
    let tmp = tempfile::tempdir().expect("tmp");
    entry(tmp.path(), 1, "systemd", 0, None);
    entry(tmp.path(), 10, "herdr", 1, None);
    entry(tmp.path(), 20, "bash", 10, Some("w1:p2"));
    entry(tmp.path(), 30, "env", 20, Some("../odd"));
    entry(tmp.path(), 40, "pkexec", 30, None);
    let l = lineage(tmp.path(), 40);
    assert_eq!(l.ancestors, [40, 30, 20, 10]);
    assert_eq!(
        l.pane_ids,
        ["../odd", "w1:p2"],
        "raw values; validity is the caller's rule"
    );
}

#[test]
fn lineage_stops_at_64_and_at_a_loop() {
    let tmp = tempfile::tempdir().expect("tmp");
    for pid in 2..=101 {
        entry(tmp.path(), pid, "sh", pid + 1, None);
    }
    assert_eq!(lineage(tmp.path(), 2).ancestors.len(), 64);
    let tmp = tempfile::tempdir().expect("tmp");
    entry(tmp.path(), 5, "a", 6, None);
    entry(tmp.path(), 6, "b", 5, None);
    assert_eq!(lineage(tmp.path(), 5).ancestors, [5, 6]);
}
