use std::fs;
use std::path::Path;

/// Writes a fake `/proc/<pid>/stat` and `comm`.
pub fn fake_proc(root: &Path, pid: u32, comm: &str, parent: u32, start: u64) {
    let dir = root.join(pid.to_string());
    fs::create_dir_all(&dir).expect("create fake proc dir");
    // Fields after ")": state, ppid, then 17 more, then starttime (field 22).
    let filler = "0 ".repeat(17);
    fs::write(
        dir.join("stat"),
        format!("{pid} ({comm}) S {parent} {filler}{start} 0 0\n"),
    )
    .expect("write stat");
    fs::write(dir.join("comm"), format!("{comm}\n")).expect("write comm");
}
