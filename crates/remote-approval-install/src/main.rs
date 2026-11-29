//! remote-approval-install install|uninstall|doctor --role target|seat [options]
//!
//! Options: --root DIR (tests), --home DIR, --bin-dir DIR (default: this program's directory),
//! --config FILE (default: the role's file from `layout`), --cards-plugin DIR (seat). Hosts, keys,
//! trusted keys and seat names come from the config file; the old flags for them are refused. On a live target the root part runs through `pkexec-queued` (plain `pkexec` when it
//! refuses with 69) from a staging directory whose name carries the APPROVE label.

use std::path::PathBuf;
use std::process::ExitCode;

use machine_config::{load_seat, load_target};
use remote_approval_install::seat::SeatOptions;
use remote_approval_install::{Paths, doctor, seat, target};

mod args;
mod stage;

#[derive(Default)]
struct Args {
    verb: String,
    role: String,
    root: Option<PathBuf>,
    home: Option<PathBuf>,
    bin_dir: Option<PathBuf>,
    config: Option<PathBuf>,
    cards_plugin: Option<PathBuf>,
}

fn main() -> ExitCode {
    let a = match args::parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("remote-approval-install: {e}");
            return ExitCode::from(2);
        }
    };
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(PathBuf::from))
        .unwrap_or_default();
    let p = Paths {
        root: a.root.clone().unwrap_or_else(|| PathBuf::from("/")),
        home: a
            .home
            .clone()
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
            .unwrap_or_default(),
        bin_dir: a.bin_dir.clone().unwrap_or(exe_dir),
    };
    let mut log = |l: &str| println!("{l}");
    match run(&a, &p, &mut log) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("remote-approval-install: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(a: &Args, p: &Paths, log: &mut dyn FnMut(&str)) -> std::io::Result<()> {
    let target_config = || read_target(a, p);
    match (a.verb.as_str(), a.role.as_str()) {
        ("install", "target") => {
            target::install_user(p, log)?;
            let cfg = target_config()?;
            if p.live() {
                stage::as_root(p, "install-target", a)
            } else {
                target::install_root(p, Some(&cfg), log)
            }
        }
        ("uninstall", "target") => {
            if p.live() {
                stage::as_root(p, "uninstall-target", a)?;
            } else {
                target::uninstall_root(p, log)?;
            }
            target::uninstall_user(p, log)
        }
        ("root-install", "target") => target::install_root(p, Some(&target_config()?), log),
        ("root-uninstall", "target") => target::uninstall_root(p, log),
        ("install", "seat") => install_seat(a, p, log),
        ("uninstall", "seat") => seat::uninstall(p, log),
        ("doctor", role @ ("target" | "seat")) => print_checks(&doctor_checks(role, p)),
        _ => Err(std::io::Error::other(
            "usage: install|uninstall|doctor --role target|seat",
        )),
    }
}

fn read_config(path: &std::path::Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
        .map_err(|e| std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

fn read_target(a: &Args, p: &Paths) -> std::io::Result<machine_config::TargetConfig> {
    let path = a
        .config
        .clone()
        .unwrap_or_else(|| p.sys(layout::TARGET_CONFIG));
    load_target(&read_config(&path)?).map_err(std::io::Error::other)
}

fn install_seat(a: &Args, p: &Paths, log: &mut dyn FnMut(&str)) -> std::io::Result<()> {
    let path = a
        .config
        .clone()
        .unwrap_or_else(|| p.user(layout::SEAT_CONFIG));
    let cfg = load_seat(&read_config(&path)?, &p.home).map_err(std::io::Error::other)?;
    let o = SeatOptions {
        cfg,
        cards_plugin: a.cards_plugin.clone(),
    };
    seat::install(p, &o, log)
}

fn doctor_checks(role: &str, p: &Paths) -> Vec<doctor::Check> {
    if role == "target" {
        doctor::target(p)
    } else {
        doctor::seat(p)
    }
}

fn print_checks(checks: &[doctor::Check]) -> std::io::Result<()> {
    for c in checks {
        let mark = match c.status {
            doctor::Status::Ok => "ok  ",
            doctor::Status::Fail => "FAIL",
            doctor::Status::Unknown => "??  ",
            doctor::Status::Warning => "warn",
        };
        let note = if c.status == doctor::Status::Unknown {
            " (can't check as this user)"
        } else {
            ""
        };
        println!("{mark} {}{note}", c.what);
    }
    if checks.iter().all(|c| c.status != doctor::Status::Fail) {
        Ok(())
    } else {
        Err(std::io::Error::other("some checks failed"))
    }
}
