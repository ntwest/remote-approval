//! The seat's turn in the frozen `auth-turn` queue, so a card and a key touch never overlap
//! another authentication on this seat (an SSH login, a local `pkexec`).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How often a wait for the turn checks that its asker is still there.
const POLL: Duration = Duration::from_millis(100);

/// Held while this request has the seat's turn; dropping it releases the turn.
pub trait Turn: Send {}

/// Hands out turns.
pub trait SeatQueue: Send + Sync {
    /// Waits for a turn until `deadline`, while `keep_going` holds; `None` when none came.
    fn take(
        &self,
        label: &str,
        deadline: Instant,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Box<dyn Turn>>;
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
    fn take(
        &self,
        label: &str,
        deadline: Instant,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<Box<dyn Turn>> {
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
        // One wait for the whole time: a timed-out `auth-turn wait` drops the entry and raises an
        // event, so it is never cut into steps. It is killed instead once the asker is gone.
        let mut wait = Command::new(&held.tool)
            .args(["wait", &held.seq, "--timeout", &secs])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let ok = loop {
            match wait.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if keep_going() => std::thread::sleep(POLL),
                _ => {
                    let _ = wait.kill();
                    let _ = wait.wait();
                    break false;
                }
            }
        };
        // On failure `held` drops here and releases the entry.
        ok.then(|| Box::new(held) as Box<dyn Turn>)
    }
}
