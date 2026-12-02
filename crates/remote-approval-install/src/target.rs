//! The target role (B): what approve-pam needs, and session-agent for SSH sessions.

use std::fs;
use std::io;
use std::path::Path;

use machine_config::TargetConfig;

use crate::seat::GENERATED;
use crate::{Paths, put, remove, run};

pub use crate::pam::{PAM_LINE, PAM_LINE_WITHOUT_QUIET, PAM_REFUSED_LINE};
pub use crate::skills::SKILL_MARK;

const RULE: &[u8] = include_bytes!("../../../polkit/90-remote-approval.rules");
const TMPFILES: &[u8] = include_bytes!("../assets/tmpfiles.conf");
const DROPIN: &[u8] = include_bytes!("../assets/helper-dropin.conf");
/// Marks `~/.ssh/rc` as ours.
pub const RC_MARK: &str = "# remote-approval: start the session polkit agent (managed)";

/// The files generated from `target.toml`, as (path, text): the trusted keys and the seat names,
/// one per line, each under the [`GENERATED`] line.
#[must_use]
pub fn generated_files(cfg: &TargetConfig) -> [(&'static str, String); 2] {
    let head = GENERATED.replace("{}", layout::TARGET_CONFIG);
    let file = |lines: &[String], prefix: &str| {
        lines.iter().fold(head.clone() + "\n", |text, line| {
            text + prefix + line + "\n"
        })
    };
    [
        (layout::TRUSTED_FILE, file(&cfg.trusted, "ssh-sk ")),
        (layout::SEATS_FILE, file(&cfg.seats, "")),
    ]
}

/// Root part. The trusted and seats files are generated from `cfg` when given; otherwise the
/// existing ones stay.
///
/// # Errors
///
/// Any file error; a command that fails, named in the error. The PAM file is changed last,
/// after its backup and checksum are written and the commands have run.
pub fn install_root(
    p: &Paths,
    cfg: Option<&TargetConfig>,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    for bin in ["approve-pam", "approval-record"] {
        let bytes = fs::read(p.bin_dir.join(bin))?;
        put(
            &p.sys(&format!("{}/{bin}", layout::LIB_DIR)),
            &bytes,
            0o755,
            log,
        )?;
    }
    put(&p.sys(layout::POLKIT_RULE), RULE, 0o644, log)?;
    put(&p.sys(layout::TMPFILES), TMPFILES, 0o644, log)?;
    put(&p.sys(layout::HELPER_DROPIN), DROPIN, 0o644, log)?;
    for (path, text) in cfg.map(generated_files).into_iter().flatten() {
        put(&p.sys(path), text.as_bytes(), 0o644, log)?;
    }
    // A failed step stops the install before the PAM file changes.
    run(p, &["systemd-tmpfiles", "--create", layout::TMPFILES], log)?;
    run(p, &["systemctl", "daemon-reload"], log)?;
    crate::pam::insert(p, log)
}

/// Root part of uninstall: restores the PAM file, then removes every file `install_root` wrote.
///
/// # Errors
///
/// Any file error.
pub fn uninstall_root(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    crate::pam::restore(p, log)?;
    for path in [
        layout::LIB_DIR,
        layout::POLKIT_RULE,
        layout::TMPFILES,
        layout::HELPER_DROPIN,
        layout::RUN_DIR,
    ] {
        remove(&p.sys(path), log)?;
    }
    // `target.toml` is the owner's file and stays; everything else in the directory is ours.
    if let Ok(entries) = fs::read_dir(p.sys(layout::ETC_DIR)) {
        for e in entries.flatten().filter(|e| e.file_name() != "target.toml") {
            remove(&e.path(), log)?;
        }
    }
    remove_empty(&p.sys(layout::ETC_DIR))?;
    // The files are gone either way; a failed reload only leaves systemd's view stale until
    // the next one.
    let _ = run(p, &["systemctl", "daemon-reload"], log);
    Ok(())
}

/// User part: `session-agent` and the `~/.ssh/rc` that starts it, `approval-seat`, and the
/// agent skills that run it.
///
/// # Errors
///
/// `AlreadyExists` when `~/.ssh/rc` exists and is not ours; any file error.
pub fn install_user(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    // Every check and every read first, so a refusal or a missing binary writes nothing.
    let rc = p.user(".ssh/rc");
    if let Ok(text) = fs::read_to_string(&rc)
        && !text.starts_with(RC_MARK)
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} exists and is not ours; add session-agent to it by hand",
                rc.display()
            ),
        ));
    }
    if let Some(dir) = crate::skills::conflict(p) {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "{} exists and is not ours; remove or rename it",
                dir.display()
            ),
        ));
    }
    let agent_bytes = fs::read(p.bin_dir.join("session-agent"))?;
    let seat_bytes = fs::read(p.bin_dir.join("approval-seat"))?;

    let agent = p.user(&format!("{}/session-agent", layout::USER_LIB_SUBDIR));
    put(&agent, &agent_bytes, 0o755, log)?;
    let body = format!("{RC_MARK}\n\"{}\"\n", agent.display());
    put(&rc, body.as_bytes(), 0o644, log)?;
    put(
        &p.user(layout::USER_BIN_APPROVAL_SEAT),
        &seat_bytes,
        0o755,
        log,
    )?;
    crate::skills::install(p, log)
}

/// Removes the user part. A `~/.ssh/rc` that is not ours stays.
///
/// # Errors
///
/// Any file error.
pub fn uninstall_user(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let rc = p.user(".ssh/rc");
    if fs::read_to_string(&rc).is_ok_and(|t| t.starts_with(RC_MARK)) {
        remove(&rc, log)?;
    }
    remove(
        &p.user(&format!("{}/session-agent", layout::USER_LIB_SUBDIR)),
        log,
    )?;
    remove(&p.user(layout::USER_BIN_APPROVAL_SEAT), log)?;
    crate::skills::uninstall(p, log)?;
    remove_empty(&p.user(layout::USER_LIB_SUBDIR))
}

pub(crate) fn remove_empty(dir: &Path) -> io::Result<()> {
    match fs::remove_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound && e.raw_os_error() != Some(39) => Err(e),
        _ => Ok(()),
    }
}
