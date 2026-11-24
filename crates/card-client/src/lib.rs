//! Show an `auth-cards` card (protocol v1) and wait for its reply.
//!
//! The protocol lives in `/mnt/work/projects/auth-cards/protocol/card-v1.schema.json`; this
//! crate's contract test compares its payloads with that repo's examples. A card is summoned
//! through the Omarchy shell with a JSON payload naming a reply FIFO; the plugin writes one line
//! into it: `APPROVE`, `CANCEL` (the owner said no), `EXPIRED` (the card's deadline passed) or
//! `CLOSED`. Before that it writes `SHOWN` once the card is the
//! one on screen; a caller must not act on a card it has not heard `SHOWN` for.

use std::cell::{Cell, RefCell};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Serialize;

/// The plugin's id.
pub const PLUGIN: &str = layout::CARDS_PLUGIN_ID;

/// How a row is to be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RowKind {
    Trusted,
    Reported,
    Observed,
    Warning,
}

/// One labelled line on a card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub label: String,
    pub value: String,
    pub kind: RowKind,
}

/// The card's state line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CardState {
    Queued,
    Waiting,
    Touch,
    /// The key is still waiting out a cancelled request's touch; see [`Card::held_by`].
    Busy,
    Error,
    Cancelled,
}

/// What a card shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub title: String,
    /// Who and where, under the title.
    pub subtitle: String,
    /// The command, in the card's command box.
    pub command: String,
    pub state: CardState,
    pub rows: Vec<Row>,
    pub deadline_unix: u64,
    /// For [`CardState::Busy`]: the cancelled request's command.
    pub held_by: Option<String>,
}

/// How a shown card ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The card is now the one on screen. Reported once; later `SHOWN` lines are skipped.
    Shown,
    Approve,
    Cancel,
    Closed,
    Deadline,
    /// The caller's condition failed while waiting, such as the seat locking.
    Stopped,
}

/// Delivers a payload to the shell.
pub trait Shell {
    fn summon(&self, payload: &str) -> bool;
}

/// The real shell: `omarchy-shell shell summon ntw.auth-cards <payload>`.
pub struct OmarchyShell;

impl Shell for OmarchyShell {
    fn summon(&self, payload: &str) -> bool {
        let Ok(mut child) = Command::new("omarchy-shell")
            .args(["shell", "summon", PLUGIN, payload])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ShowPayload<'a> {
    version: u8,
    action: &'static str,
    request_key: &'a str,
    title: &'a str,
    subtitle: &'a str,
    command: &'a str,
    state: CardState,
    #[serde(skip_serializing_if = "Option::is_none")]
    held_by: Option<&'a str>,
    rows: &'a [Row],
    deadline_unix: u64,
    reply: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClosePayload<'a> {
    version: u8,
    action: &'static str,
    request_key: &'a str,
}

/// The `show` payload for `card`.
#[must_use]
pub fn payload(card: &Card, request_key: &str, reply: &str) -> String {
    serde_json::to_string(&ShowPayload {
        version: 1,
        action: "show",
        request_key,
        title: &card.title,
        subtitle: &card.subtitle,
        command: &card.command,
        state: card.state,
        held_by: card.held_by.as_deref(),
        rows: &card.rows,
        deadline_unix: card.deadline_unix,
        reply,
    })
    .unwrap_or_default()
}

/// The `close` payload for a request key.
#[must_use]
pub fn close_payload(request_key: &str) -> String {
    serde_json::to_string(&ClosePayload {
        version: 1,
        action: "close",
        request_key,
    })
    .unwrap_or_default()
}

/// A card on screen. Closing it, or dropping it, closes the card and removes its FIFO.
pub struct Shown {
    request_key: String,
    reply_path: PathBuf,
    card: Card,
    reader: File,
    /// Bytes read but not yet returned as a line.
    pending: RefCell<Vec<u8>>,
    announced: Cell<bool>,
    // Held open so the FIFO always has a writer and a poll never reports a hang-up early.
    _keepalive: File,
    closed: bool,
}

/// Makes the reply FIFO under `<runtime_dir>/remote-approval/cards/` and summons `card`.
///
/// # Errors
///
/// Any error creating the directory or FIFO, reading randomness, or a shell that refuses.
pub fn open(shell: &dyn Shell, runtime_dir: &Path, card: &Card) -> std::io::Result<Shown> {
    let dir = runtime_dir.join("remote-approval/cards");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    let request_key = random_key()?;
    let reply_path = dir.join(format!("r.{request_key}"));
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &reply_path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )?;
    let reader = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
        .open(&reply_path)?;
    let keepalive = OpenOptions::new().write(true).open(&reply_path)?;
    let reply = reply_path.to_string_lossy().into_owned();
    let shown = Shown {
        request_key,
        reply_path,
        card: card.clone(),
        reader,
        pending: RefCell::default(),
        announced: Cell::new(false),
        _keepalive: keepalive,
        closed: false,
    };
    if !shell.summon(&payload(card, &shown.request_key, &reply)) {
        return Err(std::io::Error::other("shell refused the card"));
    }
    Ok(shown)
}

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
            let mut buf = [0u8; 64];
            match (&self.reader).read(&mut buf) {
                Ok(n) if n > 0 => self.pending.borrow_mut().extend_from_slice(&buf[..n]),
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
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

    /// Changes the shown card's state, such as to [`CardState::Touch`] after approval.
    pub fn set_state(&mut self, shell: &dyn Shell, state: CardState) -> bool {
        self.update(shell, state, self.card.held_by.clone())
    }

    /// Changes the shown card's state and, for [`CardState::Busy`], the cancelled request named.
    pub fn update(&mut self, shell: &dyn Shell, state: CardState, held_by: Option<String>) -> bool {
        self.card.state = state;
        self.card.held_by = held_by;
        let reply = self.reply_path.to_string_lossy().into_owned();
        shell.summon(&payload(&self.card, &self.request_key, &reply))
    }

    /// Closes the card and removes the FIFO.
    pub fn close(mut self, shell: &dyn Shell) {
        self.finish(shell);
    }

    fn finish(&mut self, shell: &dyn Shell) {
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

fn random_key() -> std::io::Result<String> {
    let mut b = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().fold(String::with_capacity(16), |mut s, x| {
        use std::fmt::Write;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

/// Text cleaned the way the auth-cards plugin cleans every value before showing it: control
/// characters as `\xNN`, bidirectional marks as `\uNNNN`, at most 512 characters with a count of
/// the rest, so a value can neither hide text nor reorder what is shown. Anything shown outside a
/// card, such as a notification, goes through this too.
#[must_use]
pub fn clean_text(text: &str) -> String {
    use std::fmt::Write;
    const MAX_TEXT: usize = 512;
    let mut out = String::new();
    let mut chars = text.chars();
    for c in chars.by_ref().take(MAX_TEXT) {
        let code = u32::from(c);
        if code < 0x20 || code == 0x7f {
            let _ = write!(out, "\\x{code:02x}");
        } else if matches!(code, 0x202a..=0x202e | 0x2066..=0x2069 | 0x200e | 0x200f | 0x061c) {
            let _ = write!(out, "\\u{code:x}");
        } else {
            out.push(c);
        }
    }
    let rest = chars.count();
    if rest > 0 {
        let _ = write!(out, "… {rest} more characters");
    }
    out
}
