use std::fs;
use std::io;

use super::{
    BLOCK_BEGIN, BLOCK_END, LEGACY_CARDS_PLUGIN_ID, PLUGIN_ID, SEAT_BINS, SOCKET_UNITS,
    edit_shell_json, remove_signer,
};
use crate::target::remove_empty;
use crate::{Paths, put, remove, run};

/// The managed block as it stands in `~/.ssh/config`, markers and trailing newline included.
pub(crate) fn current_block(text: &str) -> Option<&str> {
    let start = text.find(BLOCK_BEGIN)?;
    let mut end = start + text[start..].find(BLOCK_END)? + BLOCK_END.len();
    if text[end..].starts_with('\n') {
        end += 1;
    }
    Some(&text[start..end])
}

pub(super) fn strip_block(text: &str) -> String {
    let Some(start) = text.find(BLOCK_BEGIN) else {
        return text.to_owned();
    };
    let Some(end_rel) = text[start..].find(BLOCK_END) else {
        return text.to_owned();
    };
    let mut end = start + end_rel + BLOCK_END.len();
    while text[end..].starts_with('\n') {
        end += 1;
    }
    format!("{}{}", &text[..start], &text[end..])
}

/// Removes the seat's user part.
///
/// # Errors
///
/// Any file error.
pub fn uninstall(p: &Paths, log: &mut dyn FnMut(&str)) -> io::Result<()> {
    // Best effort: a unit that is already gone makes `disable` fail, and the files go anyway.
    let _ = run(
        p,
        &[
            "systemctl",
            "--user",
            "disable",
            "--now",
            "remote-approval-seat.socket",
            "remote-approval-local.socket",
            layout::PROXY_UNIT,
        ],
        log,
    );
    remove_signer(p, log)?;
    let config = p.user(".ssh/config");
    if let Ok(text) = fs::read_to_string(&config) {
        let rest = strip_block(&text);
        if rest != text {
            put(&config, rest.as_bytes(), 0o600, log)?;
        }
    }
    edit_shell_json(p, false, log)?;
    for id in [PLUGIN_ID, LEGACY_CARDS_PLUGIN_ID] {
        remove(&p.user(&format!(".config/omarchy/plugins/{id}")), log)?;
    }
    let units = p.user(".config/systemd/user");
    let sockets = SOCKET_UNITS.map(|(name, _)| name);
    for name in sockets.into_iter().chain([layout::PROXY_UNIT]) {
        remove(&units.join(name), log)?;
    }
    for bin in SEAT_BINS {
        remove(&p.user(&format!("{}/{bin}", layout::USER_LIB_SUBDIR)), log)?;
    }
    // `seat.toml` is the owner's file and stays; the directory goes only when nothing is left.
    remove_empty(&p.user(".config/remote-approval"))?;
    remove_empty(&p.user(layout::USER_LIB_SUBDIR))?;
    // The files are gone either way; a failed reload only leaves systemd's view stale.
    let _ = run(p, &["systemctl", "--user", "daemon-reload"], log);
    Ok(())
}
