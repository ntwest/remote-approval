//! The target role (B): what approve-pam needs, and session-agent for SSH sessions.

use std::fs;
use std::io;
use std::path::Path;

use crate::{Paths, put, remove, run, sha256_file};

/// The PAM line, verbatim from the spec.
pub const PAM_LINE: &str =
    "auth [success=done default=ignore] pam_exec.so /usr/local/lib/remote-approval/approve-pam";
/// After [`PAM_LINE`]: stops the stack when the seat refused, so B's own key is not asked.
pub const PAM_REFUSED_LINE: &str = "auth [success=die default=ignore] pam_exec.so quiet quiet_log \
     /usr/local/lib/remote-approval/approve-pam --was-refused";
const PAM: &str = "/etc/pam.d/polkit-1";
const PAM_BACKUP: &str = "/etc/pam.d/polkit-1.remote-approval-backup";
const PAM_SHA: &str = "/etc/remote-approval/polkit-1.sha256";
const RULE: &[u8] = include_bytes!("../../../polkit/90-remote-approval.rules");
const TMPFILES: &[u8] = include_bytes!("../assets/tmpfiles.conf");
const DROPIN: &[u8] = include_bytes!("../assets/helper-dropin.conf");
/// Marks `~/.ssh/rc` as ours.
pub const RC_MARK: &str = "# remote-approval: start the session polkit agent (managed)";

/// Root part. `trusted` and `seats` replace those files when given; otherwise existing ones stay.
///
/// # Errors
///
/// Any file error. The PAM file is changed last, after its backup and checksum are written.
pub fn install_root(
    p: &Paths,
    trusted: Option<&str>,
    seats: Option<&str>,
    log: &mut dyn FnMut(&str),
) -> io::Result<()> {
    for bin in ["approve-pam", "approval-record"] {
        let bytes = fs::read(p.bin_dir.join(bin))?;
        put(
            &p.sys(&format!("/usr/local/lib/remote-approval/{bin}")),
            &bytes,
            0o755,
            log,
        )?;
    }
    put(
        &p.sys("/etc/polkit-1/rules.d/90-remote-approval.rules"),
        RULE,
        0o644,
        log,
    )?;
    put(
        &p.sys("/etc/tmpfiles.d/remote-approval.conf"),
        TMPFILES,
        0o644,
        log,
    )?;
    put(
        &p.sys("/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf"),
        DROPIN,
        0o644,
        log,
    )?;
    if let Some(t) = trusted {
        put(
            &p.sys("/etc/remote-approval/trusted"),
            t.as_bytes(),
            0o644,
            log,
        )?;
    }
    if let Some(s) = seats {
        put(
            &p.sys("/etc/remote-approval/seats"),
            s.as_bytes(),
            0o644,
            log,
        )?;
    }
    run(
        p,
        &[
            "systemd-tmpfiles",
            "--create",
            "/etc/tmpfiles.d/remote-approval.conf",
        ],
        log,
    );
    run(p, &["systemctl", "daemon-reload"], log);
    insert_pam_line(p, log)
}

fn insert_pam_line(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    let pam = p.sys(PAM);
    let text = fs::read_to_string(&pam)?;
    let has = |want: &str| text.lines().any(|l| l.trim() == want);
    if has(PAM_LINE) && has(PAM_REFUSED_LINE) {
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

/// Root part of uninstall: restores the PAM file, then removes every file `install_root` wrote.
///
/// # Errors
///
/// Any file error.
pub fn uninstall_root(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    restore_pam(p, log)?;
    for path in [
        "/usr/local/lib/remote-approval",
        "/etc/polkit-1/rules.d/90-remote-approval.rules",
        "/etc/tmpfiles.d/remote-approval.conf",
        "/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf",
        "/etc/remote-approval",
        "/run/remote-approval",
    ] {
        remove(&p.sys(path), log)?;
    }
    run(p, &["systemctl", "daemon-reload"], log);
    Ok(())
}

fn restore_pam(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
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
            if text
                .lines()
                .any(|l| l.trim() == PAM_LINE || l.trim() == PAM_REFUSED_LINE)
            {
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
        .filter(|l| l.trim() != PAM_LINE && l.trim() != PAM_REFUSED_LINE)
        .flat_map(|l| [l, "\n"])
        .collect()
}

/// Marks a skill folder as installed by this program, so it is replaced and removed only when ours.
pub const SKILL_MARK: &str = ".installed-by-remote-approval";

/// Where agents read skills: Claude, and Grok through it; and Codex.
const SKILL_HOMES: [&str; 2] = [".claude/skills", ".codex/skills"];

/// The agent skills, each with its files: `seat`, the command the user types, and
/// `approval-seat`, which the agent uses when asked to change or show the seat.
const SKILLS: &[(&str, &[(&str, &str)])] = &[
    (
        "seat",
        &[
            ("SKILL.md", include_str!("../assets/skills/seat/SKILL.md")),
            (
                "agents/openai.yaml",
                include_str!("../assets/skills/seat/agents/openai.yaml"),
            ),
        ],
    ),
    (
        "approval-seat",
        &[(
            "SKILL.md",
            include_str!("../assets/skills/approval-seat/SKILL.md"),
        )],
    ),
];

/// Every skill folder this program owns, in every agent's skill home.
fn skill_dirs(p: &Paths) -> Vec<std::path::PathBuf> {
    SKILL_HOMES
        .iter()
        .flat_map(|home| {
            SKILLS
                .iter()
                .map(move |(name, _)| p.user(&format!("{home}/{name}")))
        })
        .collect()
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
    for dir in skill_dirs(p) {
        if dir.exists() && !dir.join(SKILL_MARK).is_file() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} exists and is not ours; remove or rename it",
                    dir.display()
                ),
            ));
        }
    }
    let agent_bytes = fs::read(p.bin_dir.join("session-agent"))?;
    let seat_bytes = fs::read(p.bin_dir.join("approval-seat"))?;

    let agent = p.user(".local/lib/remote-approval/session-agent");
    put(&agent, &agent_bytes, 0o755, log)?;
    let body = format!("{RC_MARK}\n\"{}\"\n", agent.display());
    put(&rc, body.as_bytes(), 0o644, log)?;
    put(&p.user(".local/bin/approval-seat"), &seat_bytes, 0o755, log)?;
    for home in SKILL_HOMES {
        for (name, files) in SKILLS {
            let dir = p.user(&format!("{home}/{name}"));
            for (file, text) in *files {
                put(&dir.join(file), text.as_bytes(), 0o644, log)?;
            }
            put(&dir.join(SKILL_MARK), b"", 0o644, log)?;
        }
    }
    Ok(())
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
    remove(&p.user(".local/lib/remote-approval/session-agent"), log)?;
    remove(&p.user(".local/bin/approval-seat"), log)?;
    for dir in skill_dirs(p) {
        if dir.join(SKILL_MARK).is_file() {
            remove(&dir, log)?;
        }
    }
    remove_empty(&p.user(".local/lib/remote-approval"))
}

pub(crate) fn remove_empty(dir: &Path) -> io::Result<()> {
    match fs::remove_dir(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound && e.raw_os_error() != Some(39) => Err(e),
        _ => Ok(()),
    }
}
