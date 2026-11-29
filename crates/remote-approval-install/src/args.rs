//! The verb, the role and the paths this program was given.

use super::Args;

pub(super) fn parse() -> Result<Args, String> {
    let mut a = Args::default();
    let mut it = std::env::args().skip(1);
    a.verb = it.next().ok_or("missing verb")?;
    while let Some(flag) = it.next() {
        apply_flag(&mut a, &mut it, &flag)?;
    }
    Ok(a)
}

fn apply_flag(
    a: &mut Args,
    it: &mut impl Iterator<Item = String>,
    flag: &str,
) -> Result<(), String> {
    let mut val = || it.next().ok_or(format!("{flag} needs a value"));
    match flag {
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
    Ok(())
}
