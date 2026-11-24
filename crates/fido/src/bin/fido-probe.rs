//! Ask every plugged-in security key whether it holds each key in seat.toml.
//!
//! Usage: `fido-probe [seat.toml]` (default `~/.config/remote-approval/seat.toml`).
//! Each line is `<key file> <device> holds: yes|no|error <reason>`. No touch, no PIN: the
//! question is an assertion with user presence off. It still opens every key, so do not run
//! it while a `pkexec` or other security-key prompt may be waiting.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fido::{Credential, Device, DevicePath};
use ssh_key::PrivateKey;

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
        probe(&key.file, &devices);
    }
    ExitCode::SUCCESS
}

/// Print one line per device for the handle file at `file`, or one error line.
fn probe(file: &Path, devices: &[DevicePath]) {
    let key = match PrivateKey::read_openssh_file(file) {
        Ok(key) => key,
        Err(e) => {
            println!("{}: error {e}", file.display());
            return;
        }
    };
    if key.is_encrypted() {
        println!("{}: error encrypted key file", file.display());
        return;
    }
    let Some(sk) = key.key_data().sk_ed25519() else {
        println!("{}: error not an sk-ssh-ed25519 handle", file.display());
        return;
    };
    let cred = Credential {
        application: sk.public().application(),
        handle: sk.key_handle(),
    };
    for path in devices {
        let verdict = match Device::open(path).and_then(|mut dev| dev.holds(&cred)) {
            Ok(true) => "yes".to_owned(),
            Ok(false) => "no".to_owned(),
            Err(e) => format!("error {e}"),
        };
        println!("{} {path} holds: {verdict}", file.display());
    }
}
