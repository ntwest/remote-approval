use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use super::{Card, CardState, Reply, Shell, Shown, close_payload, payload};

impl Shown {
    /// The FIFO the plugin answers on.
    #[must_use]
    pub fn reply_path(&self) -> &Path {
        &self.reply_path
    }

    /// Waits for the plugin's answer until `deadline`, checking `keep_going` about five times a
    /// second; when it returns `false` the wait ends with [`Reply::Stopped`].
    pub fn wait(&self, deadline: Instant, keep_going: &dyn Fn() -> bool) -> Reply {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        loop {
            if let Some(reply) = self.next_line() {
                return reply;
            }
            if !keep_going() {
                return Reply::Stopped;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Reply::Deadline;
            }
            let step = left.min(Duration::from_millis(200));
            let ts = Timespec {
                tv_sec: i64::try_from(step.as_secs()).unwrap_or(1),
                tv_nsec: i64::from(step.subsec_nanos()),
            };
            let mut fds = [PollFd::new(&self.reader, PollFlags::IN)];
            if poll(&mut fds, Some(&ts)).unwrap_or(0) == 0 {
                continue;
            }
            if !self.read_some() {
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// The plugin's next answer if one has arrived, without waiting.
    pub fn check(&self) -> Option<Reply> {
        self.next_line().or_else(|| {
            self.read_some();
            self.next_line()
        })
    }

    /// Reads what the plugin wrote so far; whether there was anything.
    fn read_some(&self) -> bool {
        let mut buf = [0u8; 64];
        match (&self.reader).read(&mut buf) {
            Ok(n) if n > 0 => {
                self.pending.borrow_mut().extend_from_slice(&buf[..n]);
                true
            }
            _ => false,
        }
    }

    /// Takes the next complete line from what was read, skipping repeated `SHOWN` lines.
    fn next_line(&self) -> Option<Reply> {
        let mut pending = self.pending.borrow_mut();
        loop {
            let Some(end) = pending.iter().position(|&b| b == b'\n') else {
                // A line longer than any reply is garbage.
                return (pending.len() > 64).then_some(Reply::Closed);
            };
            let line: Vec<u8> = pending.drain(..=end).collect();
            let reply = match &line[..end] {
                b"SHOWN" if self.announced.replace(true) => continue,
                b"SHOWN" => Reply::Shown,
                b"APPROVE" => Reply::Approve,
                b"CANCEL" => Reply::Cancel,
                // The card ran out of time: nobody answered, which is not a no.
                b"EXPIRED" => Reply::Deadline,
                _ => Reply::Closed,
            };
            return Some(reply);
        }
    }

    /// Changes the shown card's state and, for [`CardState::Busy`], the cancelled request named.
    pub fn update(&mut self, shell: &dyn Shell, state: CardState, held_by: Option<String>) -> bool {
        self.update_card(shell, |card| {
            card.state = state;
            card.held_by = held_by;
        })
    }

    /// Changes the shown card with `change` and shows it again.
    pub fn update_card(&mut self, shell: &dyn Shell, change: impl FnOnce(&mut Card)) -> bool {
        change(&mut self.card);
        let reply = self.reply_path.to_string_lossy().into_owned();
        shell.summon(&payload(&self.card, &self.request_key, &reply))
    }

    /// Closes the card and removes the FIFO.
    pub fn close(mut self, shell: &dyn Shell) {
        if !self.closed {
            self.closed = true;
            shell.summon(&close_payload(&self.request_key));
            let _ = fs::remove_file(&self.reply_path);
        }
    }
}

impl Drop for Shown {
    fn drop(&mut self) {
        if !self.closed {
            // No shell to hand here: remove the FIFO; the plugin's own deadline closes the card.
            let _ = fs::remove_file(&self.reply_path);
        }
    }
}
