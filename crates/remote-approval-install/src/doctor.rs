//! Checks each installed piece and reports one line per check.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::process::Command;

use crate::Paths;
use crate::target::{PAM_LINE, PAM_LINE_WITHOUT_QUIET, PAM_REFUSED_LINE};

/// How one check came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ok,
    Fail,
    /// This user may not look, for example at a root-only directory.
    Unknown,
    /// Worth a look, but not a failure.
    Warning,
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

/// The first auth line. The line without `quiet` still approves; it only lets `pam_exec` add an error
/// to the PAM conversation, so it is a warning, not a failure.
fn first_line_check(first_auth: Option<&str>) -> Check {
    if first_auth == Some(PAM_LINE_WITHOUT_QUIET) {
        return with(
            Status::Warning,
            "approve-pam is the first auth line of polkit-1, but without `quiet`; reinstall to update",
        );
    }
    check(
        first_auth == Some(PAM_LINE),
        "approve-pam is the first auth line of polkit-1",
    )
}

/// Whether our approve-pam line appears once, and the line without `quiet` is at most the first
/// auth line. A stale copy further down would run a second time or keep the old noise.
fn no_stale_approve_line(pam: &str) -> bool {
    let mut seen = 0;
    for (i, line) in pam
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("auth"))
        .enumerate()
    {
        if line == PAM_LINE_WITHOUT_QUIET && i != 0 {
            return false;
        }
        if line == PAM_LINE || line == PAM_LINE_WITHOUT_QUIET {
            seen += 1;
        }
    }
    seen <= 1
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
        first_line_check(first_auth),
        check(
            no_stale_approve_line(&pam),
            "no duplicate or stale approve-pam line in polkit-1",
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
    let lib = p.user(layout::USER_LIB_SUBDIR);
    let mut out = vec![
        check(
            lib.join("seat-agent-proxy").is_file(),
            "seat-agent-proxy installed",
        ),
        check(
            lib.join(layout::CARD_PIN_BIN).is_file(),
            "card-pin installed",
        ),
        check(
            p.user(&format!(
                ".config/omarchy/plugins/{}",
                layout::CARDS_PLUGIN_ID
            ))
            .exists(),
            "auth-cards plugin linked",
        ),
    ];
    if let Some(cfg) = fs::read_to_string(p.user(layout::SEAT_CONFIG))
        .ok()
        .and_then(|t| machine_config::load_seat(&t, &p.home).ok())
    {
        let text = fs::read_to_string(p.user(".ssh/config")).unwrap_or_default();
        let want = crate::seat::ssh_block(&cfg, "${XDG_RUNTIME_DIR}");
        out.push(check(
            crate::seat::current_block(&text) == (!want.is_empty()).then_some(want.as_str()),
            "~/.ssh/config block matches seat.toml",
        ));
        out.extend(logins_hosts(p, &cfg));
    }
    if p.live() {
        // The service itself runs only while a socket has work for it.
        for unit in [
            "remote-approval-seat.socket",
            "remote-approval-local.socket",
        ] {
            let active = Command::new("systemctl")
                .args(["--user", "is-active", "--quiet", unit])
                .status()
                .is_ok_and(|s| s.success());
            out.push(check(active, &format!("{unit} active")));
        }
    }
    out
}

/// A warning for each `logins` host that no key in `~/.ssh/known_hosts` appears under: a login
/// verified to such a host is always refused. Hashed entries cannot be read, so a host named
/// only by one is reported too, and the warning says so.
fn logins_hosts(p: &Paths, cfg: &machine_config::SeatConfig) -> Vec<Check> {
    let text = fs::read_to_string(p.user(".ssh/known_hosts")).unwrap_or_default();
    let known = classify::KnownHosts::parse(&text);
    let hashed = match known.hashed() {
        0 => String::new(),
        n => format!(" ({n} hashed entries can't be checked)"),
    };
    let mut hosts: Vec<&str> = cfg
        .keys
        .iter()
        .flat_map(|k| &k.logins)
        .map(|uh| uh.host.as_str())
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    hosts
        .into_iter()
        .filter(|h| !known.knows_name(h))
        .map(|h| {
            with(
                Status::Warning,
                &format!("logins host {h} is not in ~/.ssh/known_hosts{hashed}"),
            )
        })
        .collect()
}
