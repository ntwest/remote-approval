//! The one risky edit: our two lines first in `/etc/pam.d/polkit-1`, with a backup and a
//! checksum, and taking them out again without losing anyone else's later edits.

use std::fs;
use std::io;

use crate::{Paths, put, remove, sha256_file};

/// The PAM line, verbatim from the spec. `quiet` keeps `pam_exec` from sending its own "failed: exit
/// code N" error into the PAM conversation each time approve-pam steps aside; the line still goes
/// to syslog, so there is no `quiet_log`.
pub const PAM_LINE: &str = "auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/remote-approval/approve-pam";
/// [`PAM_LINE`] as earlier installs wrote it, without `quiet`. Reinstall replaces it, uninstall
/// still takes it out, and doctor warns about it.
pub const PAM_LINE_WITHOUT_QUIET: &str =
    "auth [success=done default=ignore] pam_exec.so /usr/local/lib/remote-approval/approve-pam";
/// After [`PAM_LINE`]: stops the stack when the seat refused, so B's own key is not asked.
pub const PAM_REFUSED_LINE: &str = "auth [success=die default=ignore] pam_exec.so quiet quiet_log \
     /usr/local/lib/remote-approval/approve-pam --was-refused";
const PAM: &str = "/etc/pam.d/polkit-1";
const PAM_BACKUP: &str = "/etc/pam.d/polkit-1.remote-approval-backup";
const PAM_SHA: &str = layout::PAM_SHA_FILE;

pub(crate) fn insert(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let pam = p.sys(PAM);
    let text = fs::read_to_string(&pam)?;
    if already_installed(&text) {
        return Ok(());
    }
    if !p.sys(PAM_BACKUP).exists() {
        log(&format!(
            "back up {} to {}",
            pam.display(),
            p.sys(PAM_BACKUP).display()
        ));
        fs::copy(&pam, p.sys(PAM_BACKUP))?;
        let sum = sha256_file(&pam)?;
        put(&p.sys(PAM_SHA), format!("{sum}\n").as_bytes(), 0o644, log)?;
    }
    // Our two lines, first among the auth lines; an older install's lone line is replaced.
    let mut out = String::with_capacity(text.len() + PAM_LINE.len() + PAM_REFUSED_LINE.len() + 2);
    let mut done = false;
    for line in without_our_line(&text).lines() {
        if !done && line.trim_start().starts_with("auth") {
            for ours in [PAM_LINE, PAM_REFUSED_LINE] {
                out.push_str(ours);
                out.push('\n');
            }
            done = true;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !done {
        return Err(io::Error::other(
            "polkit-1 has no auth line; refusing to edit it",
        ));
    }
    let mode =
        fs::metadata(&pam).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()))?;
    log(&format!(
        "add the approve-pam line first in {}",
        pam.display()
    ));
    put(&pam, out.as_bytes(), mode & 0o7777, log)
}

/// Whether the first two auth lines are exactly ours, each of our lines appears once, and the
/// line without `quiet` appears nowhere.
fn already_installed(text: &str) -> bool {
    let count = |want: &str| text.lines().filter(|l| l.trim() == want).count();
    let mut auth = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("auth"));
    auth.next() == Some(PAM_LINE)
        && auth.next() == Some(PAM_REFUSED_LINE)
        && count(PAM_LINE) == 1
        && count(PAM_REFUSED_LINE) == 1
        && count(PAM_LINE_WITHOUT_QUIET) == 0
}

pub(crate) fn restore(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let pam = p.sys(PAM);
    let backup = p.sys(PAM_BACKUP);
    let recorded = fs::read_to_string(p.sys(PAM_SHA))
        .ok()
        .map(|s| s.trim().to_owned());
    let current = sha256_file(&pam).ok();
    let text = fs::read_to_string(&pam)?;
    // The backup is restored only when nothing but our line changed since install; any other
    // edit made since, such as another installer's, is kept.
    let only_ours_changed =
        || fs::read_to_string(&backup).is_ok_and(|b| without_our_line(&text) == lines(&b));
    let mode =
        fs::metadata(&pam).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()))?;
    match (&recorded, backup.exists()) {
        (Some(r), _) if current.as_deref() == Some(r.as_str()) => {}
        (Some(r), true) if sha256_file(&backup)? == *r && only_ours_changed() => {
            log(&format!("restore {} from its backup", pam.display()));
            let bytes = fs::read(&backup)?;
            put(&pam, &bytes, mode & 0o7777, log)?;
        }
        _ => {
            // No trustworthy backup, or the file changed since: take out only our line.
            if text.lines().any(|l| is_ours(l.trim())) {
                log(&format!(
                    "the file changed since install or has no usable backup; removing only the \
                     approve-pam line from {}",
                    pam.display()
                ));
                put(&pam, without_our_line(&text).as_bytes(), mode & 0o7777, log)?;
            }
        }
    }
    remove(&backup, log)
}

/// `text` with every line ending in a newline, as install writes it.
fn lines(text: &str) -> String {
    text.lines().flat_map(|l| [l, "\n"]).collect()
}

/// `text` without our PAM lines, every line ending in a newline.
fn without_our_line(text: &str) -> String {
    text.lines()
        .filter(|l| !is_ours(l.trim()))
        .flat_map(|l| [l, "\n"])
        .collect()
}

/// Whether a trimmed line is one we wrote, in this or an earlier version.
fn is_ours(line: &str) -> bool {
    line == PAM_LINE || line == PAM_LINE_WITHOUT_QUIET || line == PAM_REFUSED_LINE
}
