//! Checks each installed piece and reports one line per check.

use std::fs;
use std::process::Command;

use crate::Paths;
use crate::target::PAM_LINE;

/// One check's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub ok: bool,
    pub what: String,
}

fn check(ok: bool, what: &str) -> Check {
    Check {
        ok,
        what: what.to_owned(),
    }
}

/// Target checks.
#[must_use]
pub fn target(p: &Paths) -> Vec<Check> {
    let pam = fs::read_to_string(p.sys("/etc/pam.d/polkit-1")).unwrap_or_default();
    let first_auth = pam
        .lines()
        .find(|l| l.trim_start().starts_with("auth"))
        .map(str::trim);
    let mut out = vec![
        check(
            first_auth == Some(PAM_LINE),
            "approve-pam is the first auth line of polkit-1",
        ),
        check(
            p.sys("/usr/local/lib/remote-approval/approve-pam")
                .is_file(),
            "approve-pam installed",
        ),
        check(
            p.sys("/usr/local/lib/remote-approval/approval-record")
                .is_file(),
            "approval-record installed",
        ),
        check(
            p.sys("/etc/polkit-1/rules.d/90-remote-approval.rules")
                .is_file(),
            "polkit rule installed",
        ),
        check(
            p.sys("/etc/remote-approval/trusted").is_file(),
            "trusted key list present",
        ),
        check(
            p.sys("/etc/remote-approval/seats").is_file(),
            "seats file present",
        ),
        check(
            p.user(".ssh/rc").is_file(),
            "~/.ssh/rc starts session-agent",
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
