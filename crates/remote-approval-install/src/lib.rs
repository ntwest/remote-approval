//! Set up, remove and check remote-approval on a target (B) or a seat. Every function works
//! under a root prefix and a home directory, so tests run against temporary directories. Each
//! change is reported through `log` before it is made, and running a step twice is safe.

pub mod doctor;
mod pam;
pub mod seat;
mod skills;
pub mod target;

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// Where things go.
#[derive(Debug, Clone)]
pub struct Paths {
    /// `/` on a real machine; a temporary directory in tests.
    pub root: PathBuf,
    /// The user's home directory.
    pub home: PathBuf,
    /// Where the built binaries are (approve-pam, approval-record, session-agent,
    /// seat-agent-proxy).
    pub bin_dir: PathBuf,
}

impl Paths {
    /// `path` (absolute) under the root prefix.
    #[must_use]
    pub fn sys(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    /// `path` (relative) under the home directory.
    #[must_use]
    pub fn user(&self, path: &str) -> PathBuf {
        self.home.join(path)
    }

    /// True on a real machine, where services are reloaded and started.
    #[must_use]
    pub fn live(&self) -> bool {
        self.root == Path::new("/")
    }
}

/// Writes `contents` to `path` with `mode`, creating parent directories, if it differs. A symlink
/// is written through: the file it points to changes and the link stays.
pub(crate) fn put(
    path: &Path,
    contents: &[u8],
    mode: u32,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    let resolved;
    let path = if fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()) {
        resolved = fs::canonicalize(path)?;
        resolved.as_path()
    } else {
        path
    };
    if fs::read(path).ok().as_deref() == Some(contents) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        return Ok(());
    }
    log(&format!("write {}", path.display()));
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("remote-approval-tmp");
    fs::write(&tmp, contents)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

/// Removes `path` if it exists.
pub(crate) fn remove(path: &Path, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            log(&format!("remove {}", path.display()));
            if m.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Hex sha256 of a file's bytes.
pub(crate) fn sha256_file(path: &Path) -> io::Result<String> {
    let digest = Sha256::digest(fs::read(path)?);
    Ok(digest.iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    }))
}

/// Runs a command, logging it first. Fails, naming the command, when it cannot start or exits
/// non-zero. On a live machine the command is found on `PATH`. Under a test root only a stand-in
/// at `<root>/usr/bin/<name>` runs, so a test can make a step fail; with no stand-in the command
/// is only logged.
pub(crate) fn run(paths: &Paths, argv: &[&str], log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let Some((name, rest)) = argv.split_first() else {
        return Ok(());
    };
    let line = argv.join(" ");
    log(&format!("run {line}"));
    let program = if paths.live() {
        PathBuf::from(name)
    } else {
        let stand_in = paths.sys(&format!("/usr/bin/{name}"));
        if !stand_in.is_file() {
            return Ok(());
        }
        stand_in
    };
    let status = std::process::Command::new(program)
        .args(rest)
        .stdin(std::process::Stdio::null())
        .status()
        .map_err(|e| io::Error::new(e.kind(), format!("{line}: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("{line} failed: {status}")))
    }
}
