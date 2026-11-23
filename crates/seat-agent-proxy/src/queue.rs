//! The seat's turn in the frozen `auth-turn` queue, so a card and a key touch never overlap
//! another authentication on this seat (an SSH login, a local `pkexec`).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Instant;

/// Held while this request has the seat's turn; dropping it releases the turn.
pub trait Turn: Send {}

/// Hands out turns.
pub trait SeatQueue: Send + Sync {
    /// Waits for a turn until `deadline`; `None` when none came.
    fn take(&self, label: &str, deadline: Instant) -> Option<Box<dyn Turn>>;
}

/// The frozen omarchy-auth-prompts queue, through its `auth-turn` command.
pub struct AuthTurn {
    pub tool: PathBuf,
}

struct AuthTurnHeld {
    tool: PathBuf,
    seq: String,
}

impl Turn for AuthTurnHeld {}

impl Drop for AuthTurnHeld {
    fn drop(&mut self) {
        let _ = Command::new(&self.tool)
            .args(["release", &self.seq])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

impl SeatQueue for AuthTurn {
    fn take(&self, label: &str, deadline: Instant) -> Option<Box<dyn Turn>> {
        let pid = std::process::id().to_string();
        let out = Command::new(&self.tool)
            .args(["register", "--kind", "ssh", "--pid", &pid, "--label", label])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let seq = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        if !out.status.success() || seq.is_empty() || !seq.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let held = AuthTurnHeld {
            tool: self.tool.clone(),
            seq,
        };
        let secs = deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1)
            .to_string();
        let ok = Command::new(&held.tool)
            .args(["wait", &held.seq, "--timeout", &secs])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        // On failure `held` drops here and releases the entry.
        ok.then(|| Box::new(held) as Box<dyn Turn>)
    }
}
