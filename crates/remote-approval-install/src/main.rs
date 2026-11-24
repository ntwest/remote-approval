//! remote-approval-install install|uninstall|doctor --role target|seat [options]
//!
//! Options: --root DIR (tests), --home DIR, --bin-dir DIR (default: this program's directory),
//! --config FILE (default: the role's file from `layout`), --cards-plugin DIR (seat). Hosts, keys,
//! trusted keys and seat names come from the config file; the old flags for them are refused. On a live target the root part runs through `pkexec-queued` (plain `pkexec` when it
//! refuses with 69) from a staging directory whose name carries the APPROVE label.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use machine_config::{load_seat, load_target};
use remote_approval_install::seat::SeatOptions;
use remote_approval_install::{Paths, doctor, seat, target};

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

fn parse() -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = std::env::args().skip(1);
    a.verb = it.next().ok_or("missing verb")?;
    while let Some(flag) = it.next() {
        let mut val = || it.next().ok_or(format!("{flag} needs a value"));
        match flag.as_str() {
            "--role" => a.role = val()?,
            "--root" => a.root = Some(val()?.into()),
            "--home" => a.home = Some(val()?.into()),
            "--bin-dir" => a.bin_dir = Some(val()?.into()),
            "--config" => a.config = Some(val()?.into()),
            "--cards-plugin" => a.cards_plugin = Some(val()?.into()),
            "--host" | "--key" | "--trusted" | "--seats" => {
                return Err(format!("{flag} is gone: use the config file (--config)"));
            }
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(a)
}

fn main() -> ExitCode {
    let a = match parse() {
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
    let target_config = || read_target(&a, &p);
    let result: std::io::Result<()> = (|| match (a.verb.as_str(), a.role.as_str()) {
        ("install", "target") => {
            target::install_user(&p, &mut log)?;
            let cfg = target_config()?;
            if p.live() {
                as_root(&p, "install-target", &a)
            } else {
                target::install_root(&p, Some(&cfg), &mut log)
            }
        }
        ("uninstall", "target") => {
            if p.live() {
                as_root(&p, "uninstall-target", &a)?;
            } else {
                target::uninstall_root(&p, &mut log)?;
            }
            target::uninstall_user(&p, &mut log)
        }
        ("root-install", "target") => target::install_root(&p, Some(&target_config()?), &mut log),
        ("root-uninstall", "target") => target::uninstall_root(&p, &mut log),
        ("install", "seat") => install_seat(&a, &p, &mut log),
        ("uninstall", "seat") => seat::uninstall(&p, &mut log),
        ("doctor", role @ ("target" | "seat")) => print_checks(&if role == "target" {
            doctor::target(&p)
        } else {
            doctor::seat(&p)
        }),
        _ => Err(std::io::Error::other(
            "usage: install|uninstall|doctor --role target|seat",
        )),
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("remote-approval-install: {e}");
            ExitCode::FAILURE
        }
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

/// Runs this program's root step through `pkexec-queued`, from a staging directory whose name
/// shows in the dialog as `APPROVE-<step>`.
/// For an install step, copies the target config into the staging directory and returns its new
/// path. An uninstall needs no config, which a machine installed with the old flags lacks.
fn stage_config(
    step: &str,
    config: &std::path::Path,
    stage: &std::path::Path,
) -> std::io::Result<Option<PathBuf>> {
    if !step.starts_with("install") {
        return Ok(None);
    }
    let dest = stage.join("target.toml");
    std::fs::copy(config, &dest)?;
    Ok(Some(dest))
}

/// Runs this program's root step through `pkexec-queued`, from a staging directory whose name
/// shows in the dialog as `APPROVE-<step>`. The staging directory is removed on every path.
fn as_root(p: &Paths, step: &str, a: &Args) -> std::io::Result<()> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| std::io::Error::other("no XDG_RUNTIME_DIR"))?;
    let stage = runtime.join(format!("remote-approval/APPROVE-{step}"));
    std::fs::create_dir_all(&stage)?;
    let result = run_staged(p, step, a, &stage);
    let _ = std::fs::remove_dir_all(&stage);
    result
}

fn run_staged(p: &Paths, step: &str, a: &Args, stage: &std::path::Path) -> std::io::Result<()> {
    let me = std::env::current_exe()?;
    std::fs::copy(&me, stage.join("remote-approval-install"))?;
    for bin in ["approve-pam", "approval-record"] {
        let src = p.bin_dir.join(bin);
        if src.is_file() {
            std::fs::copy(src, stage.join(bin))?;
        }
    }
    let verb = if step.starts_with("install") {
        "root-install"
    } else {
        "root-uninstall"
    };
    let mut args: Vec<String> = vec![
        stage
            .join("remote-approval-install")
            .to_string_lossy()
            .into_owned(),
        verb.to_owned(),
        "--role".to_owned(),
        "target".to_owned(),
        "--bin-dir".to_owned(),
        stage.to_string_lossy().into_owned(),
    ];
    let config = a
        .config
        .clone()
        .unwrap_or_else(|| p.sys(layout::TARGET_CONFIG));
    if let Some(dest) = stage_config(step, &config, stage)? {
        args.push("--config".to_owned());
        args.push(dest.to_string_lossy().into_owned());
    }
    println!("A root dialog is coming: APPROVE-{step}");
    let queued = p.home.join(".local/bin/pkexec-queued");
    let status = Command::new(&queued).args(&args).status()?;
    let status = if status.code() == Some(69) {
        println!("pkexec-queued refused (69); using pkexec");
        Command::new("pkexec").args(&args).status()?
    } else {
        status
    };
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "root step {step} failed: {status}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::stage_config;

    #[test]
    fn uninstall_stages_no_config_and_install_does() {
        let tmp = tempfile::tempdir().expect("tmp");
        let stage = tmp.path().join("stage");
        std::fs::create_dir(&stage).expect("stage");
        let missing = tmp.path().join("target.toml");
        assert_eq!(
            stage_config("uninstall-target", &missing, &stage).expect("ok"),
            None
        );
        assert!(stage_config("install-target", &missing, &stage).is_err());
        std::fs::write(&missing, "x").expect("cfg");
        let got = stage_config("install-target", &missing, &stage).expect("ok");
        assert_eq!(got, Some(stage.join("target.toml")));
    }
}
