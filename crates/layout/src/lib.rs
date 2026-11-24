//! Every path and name that more than one part of remote-approval uses: the binaries, the
//! installer and its `doctor`. A path written anywhere else by hand is a copy waiting to drift;
//! the installer's asset files are checked against these by `remote-approval-install`'s tests.
//! Paths sharing a prefix are built from it at compile time.

use std::path::PathBuf;

macro_rules! run_dir {
    () => {
        "/run/remote-approval"
    };
}
macro_rules! etc_dir {
    () => {
        "/etc/remote-approval"
    };
}
macro_rules! lib_dir {
    () => {
        "/usr/local/lib/remote-approval"
    };
}

/// Root-owned runtime state on a target.
pub const RUN_DIR: &str = run_dir!();
/// Request records the polkit rule writes and `approve-pam` reads.
pub const SPOOL_DIR: &str = concat!(run_dir!(), "/requests");
/// Notes from `approve-pam` that a seat refused, read by the PAM line after it.
pub const REFUSED_DIR: &str = concat!(run_dir!(), "/refused");
/// Notes of approvals that used a seat choice, which restart its clock.
pub const USED_DIR: &str = concat!(run_dir!(), "/used");

/// Root-owned configuration on a target.
pub const ETC_DIR: &str = etc_dir!();
/// Seat names and the addresses their SSH sessions arrive from.
pub const SEATS_FILE: &str = concat!(etc_dir!(), "/seats");
/// The trusted approval keys.
pub const TRUSTED_FILE: &str = concat!(etc_dir!(), "/trusted");
/// The checksum of `/etc/pam.d/polkit-1` before install.
pub const PAM_SHA_FILE: &str = concat!(etc_dir!(), "/polkit-1.sha256");

/// Root-owned programs on a target.
pub const LIB_DIR: &str = lib_dir!();
pub const APPROVE_PAM: &str = concat!(lib_dir!(), "/approve-pam");
pub const APPROVAL_RECORD: &str = concat!(lib_dir!(), "/approval-record");

/// The flag that makes `approve-pam` answer only whether the seat refused.
pub const WAS_REFUSED_FLAG: &str = "--was-refused";

/// The polkit rule that records requests.
pub const POLKIT_RULE: &str = "/etc/polkit-1/rules.d/90-remote-approval.rules";
/// Creates the runtime directories at boot.
pub const TMPFILES: &str = "/etc/tmpfiles.d/remote-approval.conf";
/// Lets polkit's helper reach the forwarded agent and write the note directories.
pub const HELPER_DROPIN: &str =
    "/etc/systemd/system/polkit-agent-helper@.service.d/50-remote-approval.conf";

/// Under the user's home: programs the user part installs.
pub const USER_LIB_SUBDIR: &str = ".local/lib/remote-approval";
/// Under the user's home: the `approval-seat` command.
pub const USER_BIN_APPROVAL_SEAT: &str = ".local/bin/approval-seat";

/// Under `$XDG_RUNTIME_DIR`: the user's remote-approval state.
pub const RUNTIME_SUBDIR: &str = "remote-approval";
/// Under the runtime subdirectory: seat choices.
pub const CHOICES_SUBDIR: &str = "choices";
/// Under the runtime subdirectory, on a seat: the cards' reply FIFOs.
pub const CARDS_SUBDIR: &str = "cards";
/// Under the runtime subdirectory, on a seat: the proxy's socket that SSH forwards.
pub const SEAT_SOCKET: &str = "seat.sock";
/// The `FileDescriptorName=` systemd passes [`SEAT_SOCKET`] under.
pub const SEAT_FD_NAME: &str = "seat";

/// Under the runtime subdirectory, on a seat: one socket per PIN card, where the card fetches
/// its text and sends the PIN.
pub const PIN_SUBDIR: &str = "pin";
/// The user unit that runs the key service on a seat; the card's helper trusts only its
/// main process.
pub const PROXY_UNIT: &str = "remote-approval-proxy.service";
/// In the user's lib directory: the helper the card runs on its PIN socket.
pub const CARD_PIN_BIN: &str = "card-pin";
/// The desktop shell that shows the cards; only a helper it started may send a PIN.
pub const DESKTOP_SHELL: &str = "/usr/bin/quickshell";

/// Under the runtime subdirectory, on a seat: the socket the seat's own ssh uses.
pub const LOCAL_SOCKET: &str = "local.sock";
/// The `FileDescriptorName=` systemd passes [`LOCAL_SOCKET`] under.
pub const LOCAL_FD_NAME: &str = "local";

/// Under the user's home: the seat's config file.
pub const SEAT_CONFIG: &str = ".config/remote-approval/seat.toml";
/// A target's config file, root-owned.
pub const TARGET_CONFIG: &str = concat!(etc_dir!(), "/target.toml");

/// The Omarchy shell plugin that shows cards.
pub const CARDS_PLUGIN_ID: &str = "remote-approval.auth-cards";

/// A user's runtime directory, `/run/user/<uid>`.
#[must_use]
pub fn runtime_dir(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}"))
}

/// A user's seat choices, `/run/user/<uid>/remote-approval/choices`, given their runtime dir.
#[must_use]
pub fn choices_dir(runtime_dir: &std::path::Path) -> PathBuf {
    runtime_dir.join(RUNTIME_SUBDIR).join(CHOICES_SUBDIR)
}
