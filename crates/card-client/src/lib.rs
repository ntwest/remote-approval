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

/// How a card looks, so a request from elsewhere never passes for the local pkexec dialog. The
/// plugin gives each look the accent its old prompt had; a card with no look keeps the shell's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Look {
    /// An ssh login, asking for a touch or the PIN.
    SshLogin,
    /// An approval challenge from another host.
    RemoteApproval,
}

/// The card's state line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardState {
    Queued,
    Waiting,
    Touch,
    /// The key is still waiting out a cancelled request's touch; see [`Card::held_by`].
    Busy,
    Error,
    Cancelled,
    /// The card asks for the key's PIN through [`Card::pin`]; `tries` is what the key said is
    /// left, if it said.
    Pin {
        tries: Option<u32>,
    },
}

impl CardState {
    fn name(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Waiting => "waiting",
            Self::Touch => "touch",
            Self::Busy => "busy",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Pin { .. } => "pin",
        }
    }
}

impl Serialize for CardState {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.name())
    }
}

/// Where a card in the PIN state gets its text and sends the PIN: the key service's socket for
/// this card. The card runs its own installed helper on it; a payload never names a program,
/// since any process of the owner can summon a card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinPrompt {
    pub socket: PathBuf,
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
    /// For [`CardState::Pin`]: where the PIN goes.
    pub pin: Option<PinPrompt>,
    /// The security key the card asks about, by the name the seat config gives it: 1 to 32
    /// ASCII letters, digits, `-` and `_`. The card words its status line with it.
    pub key_name: Option<String>,
    /// How the card looks; `None` keeps the shell's own accent.
    pub look: Option<Look>,
    /// An ssh login whose user is root: the card carries a root warning.
    pub root_login: bool,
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

/// The real shell: `omarchy-shell shell summon remote-approval.auth-cards <payload>`.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pin_socket: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin_tries: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    look: Option<Look>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    root_login: bool,
}

/// What a card says, without its state: the text the key service hands the card over the
/// checked PIN socket.
#[derive(Serialize)]
struct CardText<'a> {
    title: &'a str,
    subtitle: &'a str,
    command: &'a str,
    rows: &'a [Row],
    #[serde(rename = "keyName", skip_serializing_if = "Option::is_none")]
    key_name: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClosePayload<'a> {
    version: u8,
    action: &'static str,
    request_key: &'a str,
}

/// The `show` payload for `card`. The PIN fields are there only in the PIN state.
#[must_use]
pub fn payload(card: &Card, request_key: &str, reply: &str) -> String {
    let (pin, pin_tries) = match card.state {
        CardState::Pin { tries } => (card.pin.as_ref(), tries),
        _ => (None, None),
    };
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
        pin_socket: pin.map(|p| p.socket.as_path()),
        pin_tries,
        key_name: card.key_name.as_deref(),
        look: card.look,
        root_login: card.root_login,
    })
    .unwrap_or_default()
}

/// `card`'s text as one line of JSON: title, subtitle, command, rows and, when set, `keyName`.
#[must_use]
pub fn text_json(card: &Card) -> String {
    serde_json::to_string(&CardText {
        title: &card.title,
        subtitle: &card.subtitle,
        command: &card.command,
        rows: &card.rows,
        key_name: card.key_name.as_deref(),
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
    let dir = runtime_dir
        .join(layout::RUNTIME_SUBDIR)
        .join(layout::CARDS_SUBDIR);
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

/// Sixteen random hex digits, from `/dev/urandom`.
///
/// # Errors
///
/// Any error reading `/dev/urandom`.
pub fn random_key() -> std::io::Result<String> {
    let mut b = [0u8; 8];
    File::open("/dev/urandom")?.read_exact(&mut b)?;
    Ok(b.iter().fold(String::with_capacity(16), |mut s, x| {
        use std::fmt::Write;
        let _ = write!(s, "{x:02x}");
        s
    }))
}

/// One character as the plugin shows it: control characters (C0 and C1) as `\xNN`, bidirectional
/// marks and zero-width or other format characters as `\uNNNN`, anything else unchanged.
fn escape_char(c: char, out: &mut String) {
    use std::fmt::Write;
    let code = u32::from(c);
    if code < 0x20 || (0x7f..=0x9f).contains(&code) {
        let _ = write!(out, "\\x{code:02x}");
    } else if matches!(
        code,
        0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2069 | 0xfeff | 0x061c
    ) {
        let _ = write!(out, "\\u{code:04x}");
    } else {
        out.push(c);
    }
}

/// A finished `\xNN` or `\uNNNN` escape, lowercase, as [`escape_char`] writes them. An uppercase
/// or short sequence is ordinary text, matching the plugin.
fn escape_prefix_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    if bytes.len() >= 4 && bytes[0] == b'\\' && bytes[1] == b'x' && hex(bytes[2]) && hex(bytes[3]) {
        return Some(4);
    }
    if bytes.len() >= 6
        && bytes[0] == b'\\'
        && bytes[1] == b'u'
        && bytes[2..6].iter().all(|c| hex(*c))
    {
        return Some(6);
    }
    None
}

/// Characters in `text`, counting one escape sequence as one character.
fn logical_len(text: &str) -> usize {
    let mut count = 0;
    let mut rest = text;
    while !rest.is_empty() {
        count += 1;
        let step = escape_prefix_len(rest)
            .unwrap_or_else(|| rest.chars().next().map_or(1, char::len_utf8));
        rest = &rest[step..];
    }
    count
}

/// Copies escape sequences through and escapes any raw special, so a second pass does not grow
/// a text this function already produced.
fn rewrite_keeping_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        if let Some(len) = escape_prefix_len(rest) {
            out.push_str(&rest[..len]);
            rest = &rest[len..];
        } else {
            let Some(c) = rest.chars().next() else {
                break;
            };
            escape_char(c, &mut out);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// The kept text and the original count, when `text` already ends in a well-formed marker.
fn split_marker(text: &str) -> Option<(&str, u64)> {
    let (kept, tail) = text.rsplit_once("\u{2026} ")?;
    let digits = tail.strip_suffix(" more characters")?;
    if (1..=12).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
        digits.parse().ok().map(|n| (kept, n))
    } else {
        None
    }
}

/// Text cleaned the way the auth-cards plugin cleans every value before showing it: control
/// characters (C0 and C1) as `\xNN`, bidirectional marks and zero-width or other format
/// characters as `\uNNNN`, at most 512 characters with a count of the rest, so a value can
/// neither hide text nor reorder what is shown. A second pass keeps that result: a well-formed
/// marker stays, and an escaped text of at most 512 characters is not cut just because the
/// escapes made it longer. Anything shown outside a card, such as a notification, goes through
/// this too.
#[must_use]
pub fn clean_text(text: &str) -> String {
    use std::fmt::Write;
    const MAX_TEXT: usize = 512;
    if let Some((kept, rest)) = split_marker(text)
        && logical_len(kept) <= MAX_TEXT
    {
        let mut out = rewrite_keeping_escapes(kept);
        let _ = write!(out, "… {rest} more characters");
        return out;
    }
    let logical = logical_len(text);
    if logical < text.chars().count() && logical <= MAX_TEXT {
        return rewrite_keeping_escapes(text);
    }
    let mut out = String::new();
    let mut chars = text.chars();
    for c in chars.by_ref().take(MAX_TEXT) {
        escape_char(c, &mut out);
    }
    let rest = chars.count();
    if rest > 0 {
        let _ = write!(out, "… {rest} more characters");
    }
    out
}
