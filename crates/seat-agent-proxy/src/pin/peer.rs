use std::os::unix::net::UnixStream;
use std::path::Path;

use super::{CARD_HELPER, PinChannel, Process};

impl PinChannel {
    /// Whether the peer is the card helper, run by this user, started by the desktop shell
    /// that the channel's first connection came from. The helper is known by its process name
    /// and its parent, not its program file; see the module docs.
    pub(super) fn check_peer(&self, stream: &UnixStream) -> Result<(), &'static str> {
        let cred =
            rustix::net::sockopt::socket_peercred(stream).map_err(|_| "no peer credentials")?;
        if cred.uid != rustix::process::getuid() {
            return Err("another user");
        }
        let helper = cred.pid.as_raw_nonzero().get();
        let (parent, started) = stat(helper).ok_or("the peer is gone")?;
        if comm(helper).as_deref() != Some(CARD_HELPER) {
            return Err("not the card helper");
        }
        if !runs(parent, &self.peers.shell) {
            return Err("not started by the desktop shell");
        }
        let shell = (parent, stat(parent).ok_or("the shell is gone")?.1);
        // The same process throughout, not another that got its pid meanwhile.
        if stat(helper) != Some((parent, started)) {
            return Err("the peer changed during the check");
        }
        match self.shell.get() {
            Some(first) if first != shell => Err("not the shell that first used this card"),
            _ => {
                self.shell.set(Some(shell));
                Ok(())
            }
        }
    }
}

/// Whether process `pid` runs the program at `exe`.
pub(crate) fn runs(pid: i32, exe: &Path) -> bool {
    let want = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_owned());
    std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|got| got == want)
}

/// Process `pid`'s name, from `/proc/<pid>/stat`: at most 15 bytes, which the process may set.
fn comm(pid: i32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // In parentheses, and may hold parentheses itself: from the first '(' to the last ')'.
    let (_, rest) = text.split_once('(')?;
    let (name, _) = rest.rsplit_once(')')?;
    Some(name.to_owned())
}

/// Process `pid`'s parent and start time, from `/proc/<pid>/stat`.
pub(crate) fn stat(pid: i32) -> Option<Process> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The name, in parentheses, may hold anything; the fields after the last ')' cannot.
    let (_, fields) = text.rsplit_once(')')?;
    let mut fields = fields.split_whitespace();
    // Fields 4 and 22 of proc(5): the parent, and the start time.
    let parent = fields.nth(1)?.parse().ok()?;
    let started = fields.nth(17)?.parse().ok()?;
    Some((parent, started))
}
