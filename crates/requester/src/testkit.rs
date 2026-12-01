//! A fake `/proc` tree for tests here and in the crates that read requesters.

use std::path::Path;

/// Writes `<root>/<pid>/{stat,comm,environ}`: `pid` named `comm`, child of `parent`, started at
/// `start` (stat field 22), with `HERDR_PANE_ID=<pane>` in its environment when given.
///
/// # Panics
///
/// When the files cannot be written.
pub fn fake_proc(root: &Path, pid: u32, parent: u32, comm: &str, start: u64, pane: Option<&str>) {
    fake_proc_with_herdr(root, pid, parent, comm, start, pane, None);
}

/// Writes a fake process with optional Herdr pane and socket variables.
///
/// # Panics
///
/// When the files cannot be written.
pub fn fake_proc_with_herdr(
    root: &Path,
    pid: u32,
    parent: u32,
    comm: &str,
    start: u64,
    pane: Option<&str>,
    socket: Option<&str>,
) {
    let dir = root.join(pid.to_string());
    std::fs::create_dir_all(&dir).expect("fake proc dir");
    // Fields after ")": state, ppid, then 17 more, then starttime (field 22).
    let filler = "0 ".repeat(17);
    std::fs::write(
        dir.join("stat"),
        format!("{pid} ({comm}) S {parent} {filler}{start} 0 0\n"),
    )
    .expect("stat");
    std::fs::write(dir.join("comm"), format!("{comm}\n")).expect("comm");
    let mut env = b"HOME=/home/test\0PATH=/usr/bin\0".to_vec();
    if let Some(p) = pane {
        env.extend_from_slice(format!("HERDR_PANE_ID={p}\0").as_bytes());
    }
    if let Some(s) = socket {
        env.extend_from_slice(format!("HERDR_SOCKET_PATH={s}\0").as_bytes());
    }
    std::fs::write(dir.join("environ"), env).expect("environ");
}
