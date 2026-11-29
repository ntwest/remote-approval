//! The root step: stage this program and run it through `pkexec-queued`.

use std::path::PathBuf;
use std::process::Command;

use super::{Args, Paths};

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
pub(super) fn as_root(p: &Paths, step: &str, a: &Args) -> std::io::Result<()> {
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
