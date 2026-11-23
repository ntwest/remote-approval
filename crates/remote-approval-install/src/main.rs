//! remote-approval-install install|uninstall|doctor --role target|seat [options]
//!
//! Options: --root DIR (tests), --home DIR, --bin-dir DIR (default: this program's directory),
//! --trusted FILE, --seats FILE (target), --host NAME..., --key HANDLE..., --cards-plugin DIR
//! (seat). On a live target the root part runs through `pkexec-queued` (plain `pkexec` when it
//! refuses with 69) from a staging directory whose name carries the APPROVE label.

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use remote_approval_install::seat::SeatOptions;
use remote_approval_install::{Paths, doctor, seat, target};

#[derive(Default)]
struct Args {
    verb: String,
    role: String,
    root: Option<PathBuf>,
    home: Option<PathBuf>,
    bin_dir: Option<PathBuf>,
    trusted: Option<PathBuf>,
    seats: Option<PathBuf>,
    seat: SeatOptions,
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
            "--trusted" => a.trusted = Some(val()?.into()),
            "--seats" => a.seats = Some(val()?.into()),
            "--host" => a.seat.hosts.push(val()?),
            "--key" => a.seat.keys.push(val()?),
            "--cards-plugin" => a.seat.cards_plugin = Some(val()?.into()),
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
    let read = |f: &Option<PathBuf>| f.as_ref().map(std::fs::read_to_string).transpose();
    let result: std::io::Result<()> = (|| match (a.verb.as_str(), a.role.as_str()) {
        ("install", "target") => {
            target::install_user(&p, &mut log)?;
            let (t, s) = (read(&a.trusted)?, read(&a.seats)?);
            if p.live() {
                as_root(&p, "install-target", &a)
            } else {
                target::install_root(&p, t.as_deref(), s.as_deref(), &mut log)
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
        ("root-install", "target") => {
            let (t, s) = (read(&a.trusted)?, read(&a.seats)?);
            target::install_root(&p, t.as_deref(), s.as_deref(), &mut log)
        }
        ("root-uninstall", "target") => target::uninstall_root(&p, &mut log),
        ("install", "seat") => seat::install(&p, &a.seat, &mut log),
        ("uninstall", "seat") => seat::uninstall(&p, &mut log),
        ("doctor", role @ ("target" | "seat")) => {
            let checks = if role == "target" {
                doctor::target(&p)
            } else {
                doctor::seat(&p)
            };
            for c in &checks {
                let mark = match c.status {
                    doctor::Status::Ok => "ok  ",
                    doctor::Status::Fail => "FAIL",
                    doctor::Status::Unknown => "??  ",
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

/// Runs this program's root step through `pkexec-queued`, from a staging directory whose name
/// shows in the dialog as `APPROVE-<step>`.
fn as_root(p: &Paths, step: &str, a: &Args) -> std::io::Result<()> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .ok_or_else(|| std::io::Error::other("no XDG_RUNTIME_DIR"))?;
    let stage = runtime.join(format!("remote-approval/APPROVE-{step}"));
    std::fs::create_dir_all(&stage)?;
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
    for (flag, f) in [("--trusted", &a.trusted), ("--seats", &a.seats)] {
        if let Some(f) = f {
            let dest = stage.join(flag.trim_start_matches('-'));
            std::fs::copy(f, &dest)?;
            args.push(flag.to_owned());
            args.push(dest.to_string_lossy().into_owned());
        }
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
    let _ = std::fs::remove_dir_all(&stage);
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "root step {step} failed: {status}"
        )))
    }
}
