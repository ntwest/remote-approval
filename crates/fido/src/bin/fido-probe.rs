//! Ask every plugged-in security key whether it holds each key in seat.toml.
//!
//! Usage: `fido-probe [seat.toml]` (default `~/.config/remote-approval/seat.toml`).
//! Each line is `<key file> <device> holds: yes|no|error <reason>`. No touch, no PIN: the
//! question is an assertion with user presence off. A key with `found_by` is asked about through
//! that touch key's file and its lines end `(via <found_by file>)`. A key that needs the PIN and
//! has no `found_by` hides from the question, so its line says so. It still opens every key, so do not run
//! it while a `pkexec` or other security-key prompt may be waiting.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fido::{Credential, Device, DevicePath};
use ssh_key::PrivateKey;

/// The key flag asking for the PIN on every signature (`verify-required`).
const USER_VERIFICATION: u8 = 0x04;

fn main() -> ExitCode {
    let home = std::env::var_os("HOME").map_or_else(PathBuf::new, PathBuf::from);
    let config = std::env::args_os()
        .nth(1)
        .map_or_else(|| home.join(layout::SEAT_CONFIG), PathBuf::from);
    let text = match std::fs::read_to_string(&config) {
        Ok(text) => text,
        Err(e) => {
            eprintln!("fido-probe: {}: {e}", config.display());
            return ExitCode::from(2);
        }
    };
    let seat = match machine_config::load_seat(&text, &home) {
        Ok(seat) => seat,
        Err(e) => {
            eprintln!("fido-probe: {}: {e}", config.display());
            return ExitCode::from(2);
        }
    };
    let devices = fido::devices();
    if devices.is_empty() {
        println!("no security keys plugged in");
    }
    for key in &seat.keys {
        probe(&key.file, key.found_by.as_deref(), &devices);
    }
    ExitCode::SUCCESS
}

/// The handle file's credential and flags, or why it cannot be read.
fn read_handle(file: &Path) -> Result<(String, Vec<u8>, u8), String> {
    let key = PrivateKey::read_openssh_file(file).map_err(|e| e.to_string())?;
    if key.is_encrypted() {
        return Err("encrypted key file".to_owned());
    }
    let sk = key
        .key_data()
        .sk_ed25519()
        .ok_or_else(|| "not an sk-ssh-ed25519 handle".to_owned())?;
    Ok((
        sk.public().application().to_owned(),
        sk.key_handle().to_vec(),
        sk.flags(),
    ))
}

/// Print one line per device for the handle file at `file`, or one error line. With `found_by`,
/// the question is about that file's credential.
fn probe(file: &Path, found_by: Option<&Path>, devices: &[DevicePath]) {
    let (own_application, own_handle, flags) = match read_handle(file) {
        Ok(handle) => handle,
        Err(e) => {
            println!("{}: error {e}", file.display());
            return;
        }
    };
    let (application, handle, note) = match found_by {
        Some(partner) => match read_handle(partner) {
            Ok((application, handle, _)) => {
                (application, handle, format!(" (via {})", partner.display()))
            }
            Err(e) => {
                println!(
                    "{}: error found_by {}: {e}",
                    file.display(),
                    partner.display()
                );
                return;
            }
        },
        None if flags & USER_VERIFICATION != 0 => (
            own_application,
            own_handle,
            " (needs found_by: hidden without the PIN)".to_owned(),
        ),
        None => (own_application, own_handle, String::new()),
    };
    let cred = Credential {
        application: &application,
        handle: &handle,
    };
    for path in devices {
        let verdict = match Device::open(path).and_then(|mut dev| dev.holds(&cred)) {
            Ok(true) => "yes".to_owned(),
            Ok(false) => "no".to_owned(),
            Err(e) => format!("error {e}"),
        };
        println!("{} {path} holds: {verdict}{note}", file.display());
    }
}
