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
        with(file(&p.sys(layout::APPROVE_PAM)), "approve-pam installed"),
        with(
            file(&p.sys(layout::APPROVAL_RECORD)),
            "approval-record installed",
        ),
        with(file(&p.sys(layout::POLKIT_RULE)), "polkit rule installed"),
        with(
            file(&p.sys(layout::TRUSTED_FILE)),
            "trusted key list present",
        ),
        with(file(&p.sys(layout::SEATS_FILE)), "seats file present"),
        check(
            p.user(".ssh/rc").is_file(),
            "~/.ssh/rc starts session-agent",
        ),
        with(
            file(&p.user(layout::USER_BIN_APPROVAL_SEAT)),
            "approval-seat installed",
        ),
        check(crate::skills::installed(p), "agent skills installed"),
    ];
    if let Some(cfg) = fs::read_to_string(p.sys(layout::TARGET_CONFIG))
        .ok()
        .and_then(|t| machine_config::load_target(&t).ok())
    {
        for (path, want) in crate::target::generated_files(&cfg) {
            let same = fs::read_to_string(p.sys(path)).is_ok_and(|t| t == want);
            out.push(check(same, &format!("{path} matches target.toml")));
        }
    }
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
            p.sys(layout::SPOOL_DIR).is_dir(),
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
            p.user(&format!("{}/seat-agent-proxy", layout::USER_LIB_SUBDIR))
                .is_file(),
            "seat-agent-proxy installed",
        ),
        check(
            p.user(".config/remote-approval/keys").is_file(),
            "approval key list present",
        ),
        check(
            p.user(&format!(
                ".config/omarchy/plugins/{}",
                layout::CARDS_PLUGIN_ID
            ))
            .exists(),
            "auth-cards plugin linked",
        ),
        check(
            fs::read_to_string(p.user(".ssh/config"))
                .is_ok_and(|t| t.contains(crate::seat::BLOCK_BEGIN)),
            "SSH forwarding block present",
        ),
    ];
    if let Some(cfg) = fs::read_to_string(p.user(layout::SEAT_CONFIG))
        .ok()
        .and_then(|t| machine_config::load_seat(&t, &p.home).ok())
    {
        let text = fs::read_to_string(p.user(".ssh/config")).unwrap_or_default();
        out.push(check(
            crate::seat::current_block(&text)
                == Some(crate::seat::ssh_block(&cfg, "${XDG_RUNTIME_DIR}").as_str()),
            "~/.ssh/config block matches seat.toml",
        ));
        let keys = fs::read_to_string(p.user(".config/remote-approval/keys")).unwrap_or_default();
        out.push(check(
            keys == crate::seat::keys_file(&cfg),
            "approval key list matches seat.toml",
        ));
    }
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
        let sock = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default()
            + &format!("/{}/{}", layout::RUNTIME_SUBDIR, layout::SIGNER_SOCKET);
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
