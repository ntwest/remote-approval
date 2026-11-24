//! Checks each installed piece and reports one line per check.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::Paths;
use crate::target::{PAM_LINE, PAM_REFUSED_LINE};

/// How one check came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Fail,
    /// This user may not look, for example at a root-only directory.
    Unknown,
}

/// One check's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub status: Status,
    pub what: String,
}

fn check(ok: bool, what: &str) -> Check {
    with(if ok { Status::Ok } else { Status::Fail }, what)
}

fn with(status: Status, what: &str) -> Check {
    Check {
        status,
        what: what.to_owned(),
    }
}

/// Whether `path` is a file, or `Unknown` when this user may not look.
fn file(path: &Path) -> Status {
    match fs::metadata(path) {
        Ok(m) if m.is_file() => Status::Ok,
        Err(e) if e.kind() == ErrorKind::PermissionDenied => Status::Unknown,
        _ => Status::Fail,
    }
}

/// Target checks.
#[must_use]
pub fn target(p: &Paths) -> Vec<Check> {
    let pam = fs::read_to_string(p.sys("/etc/pam.d/polkit-1")).unwrap_or_default();
    let mut auth = pam
        .lines()
        .filter(|l| l.trim_start().starts_with("auth"))
        .map(str::trim);
    let (first_auth, second_auth) = (auth.next(), auth.next());
    let mut out = vec![
        check(
            first_auth == Some(PAM_LINE),
            "approve-pam is the first auth line of polkit-1",
        ),
        check(
            second_auth == Some(PAM_REFUSED_LINE),
            "a seat's refusal stops polkit-1 (second auth line)",
        ),
        with(
            file(&p.sys("/usr/local/lib/remote-approval/approve-pam")),
            "approve-pam installed",
        ),
        with(
            file(&p.sys("/usr/local/lib/remote-approval/approval-record")),
            "approval-record installed",
        ),
        with(
            file(&p.sys("/etc/polkit-1/rules.d/90-remote-approval.rules")),
            "polkit rule installed",
        ),
        with(
            file(&p.sys("/etc/remote-approval/trusted")),
            "trusted key list present",
        ),
        with(
            file(&p.sys("/etc/remote-approval/seats")),
            "seats file present",
        ),
        check(
            p.user(".ssh/rc").is_file(),
            "~/.ssh/rc starts session-agent",
        ),
        with(
            file(&p.user(".local/bin/approval-seat")),
            "approval-seat installed",
        ),
        check(
            [".claude/skills", ".codex/skills"].iter().all(|home| {
                ["seat", "approval-seat"].iter().all(|name| {
                    p.user(&format!("{home}/{name}/{}", crate::target::SKILL_MARK))
                        .is_file()
                })
            }),
            "agent skills installed",
        ),
    ];
    if p.live() {
        let protect = Command::new("systemctl")
            .args([
                "show",
                "-p",
                "ProtectHome",
                "--value",
                "polkit-agent-helper@doctor.service",
            ])
            .output()
            .map_or_else(
                |_| String::new(),
                |o| String::from_utf8_lossy(&o.stdout).trim().to_owned(),
            );
        out.push(check(
            protect == "read-only",
            &format!("helper ProtectHome is read-only (is {protect:?})"),
        ));
        out.push(check(
            p.sys("/run/remote-approval/requests").is_dir(),
            "spool directory exists",
        ));
    }
    out
}

/// Seat checks.
#[must_use]
pub fn seat(p: &Paths) -> Vec<Check> {
    let mut out = vec![
        check(
            p.user(".local/lib/remote-approval/seat-agent-proxy")
                .is_file(),
            "seat-agent-proxy installed",
        ),
        check(
            p.user(".config/remote-approval/keys").is_file(),
            "approval key list present",
        ),
        check(
            p.user(".config/omarchy/plugins/ntw.auth-cards").exists(),
            "auth-cards plugin linked",
        ),
        check(
            fs::read_to_string(p.user(".ssh/config"))
                .is_ok_and(|t| t.contains(crate::seat::BLOCK_BEGIN)),
            "SSH forwarding block present",
        ),
    ];
    if p.live() {
        for unit in [
            "remote-approval-signer.service",
            "remote-approval-proxy.service",
        ] {
            let active = Command::new("systemctl")
                .args(["--user", "is-active", "--quiet", unit])
                .status()
                .is_ok_and(|s| s.success());
            out.push(check(active, &format!("{unit} active")));
        }
        let sock =
            std::env::var("XDG_RUNTIME_DIR").unwrap_or_default() + "/remote-approval/signer.sock";
        let keys = Command::new("ssh-add")
            .arg("-L")
            .env("SSH_AUTH_SOCK", &sock)
            .output()
            .map_or_else(
                |_| String::new(),
                |o| String::from_utf8_lossy(&o.stdout).into_owned(),
            );
        let all_sk = !keys.trim().is_empty()
            && keys
                .lines()
                .all(|l| l.starts_with("sk-ssh-ed25519@openssh.com "));
        out.push(check(
            all_sk,
            "dedicated agent holds only sk-ssh-ed25519 keys",
        ));
    }
    out
}
