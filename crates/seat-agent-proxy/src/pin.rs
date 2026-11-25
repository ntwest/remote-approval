//! The PIN channel: one private socket per PIN card, on which the card's helper fetches the
//! card's text and sends the PIN, straight to this service; and the texts the card shows when
//! the key refuses a PIN.
//!
//! The protocol has one line per message. The helper writes `FETCH` and reads the card's text
//! as one line of JSON, or writes `PIN` and then the PIN line, and reads `OK` once the service
//! has taken it. A connection is served only if its peer is the same user's process named
//! `card-pin`, whose parent runs the desktop shell; and every connection on one channel must
//! come from the shell the first one came from. The helper is known by its name, not its
//! program file: it makes itself non-dumpable before it connects, so the kernel hides its
//! `/proc/<pid>/exe` from every other process, while its name in `/proc/<pid>/stat` stays
//! readable. Anything else closes the connection, and the log says why, never what was sent.
//! A channel takes one PIN, then removes its socket.

use std::cell::Cell;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use card_client::{Card, Row, RowKind};
use fido::{FidoError, PinBuf};

/// How often [`PinChannel::take`] looks for a connection and asks whether to go on.
const POLL: Duration = Duration::from_millis(50);

/// How long one connection may take to say what it wants.
const CONNECTION_WAIT: Duration = Duration::from_secs(2);

/// The longest command, `FETCH`.
const LONGEST_COMMAND: usize = 5;

/// The label of the card row that says why the PIN is asked again or refused.
const PIN_ROW: &str = "PIN";

/// What the card says when the key's PIN is blocked.
pub(crate) const PIN_BLOCKED: &str =
    "This key's PIN is blocked. Only a FIDO reset, which erases its credentials, unblocks it.";

/// What the card says after a wrong PIN, with `left` tries left.
pub(crate) fn wrong_pin(left: u32) -> String {
    if left == 1 {
        "Wrong PIN. One try left: a wrong PIN now blocks the key".to_owned()
    } else {
        format!("Wrong PIN, {left} tries left")
    }
}

/// What the card says when the key refuses PIN entry with `e`, for the errors that end it.
pub(crate) fn refusal(e: FidoError) -> Option<&'static str> {
    match e {
        FidoError::PinAuthBlocked => Some("Unplug and replug the key to try again"),
        FidoError::PinBlocked => Some(PIN_BLOCKED),
        FidoError::PinNotSet => Some("This key has no PIN set"),
        _ => None,
    }
}

/// Puts `text` on `card` as its PIN row, replacing an earlier one.
pub(crate) fn show_on(card: &mut Card, text: &str) {
    card.rows.retain(|r| r.label != PIN_ROW);
    card.rows.push(Row {
        label: PIN_ROW.to_owned(),
        value: text.to_owned(),
        kind: RowKind::Warning,
    });
}

/// The process name of the card helper, as `/proc/<pid>/stat` gives it.
const CARD_HELPER: &str = "card-pin";

/// What a PIN may come from: a process named `card-pin` that this program runs.
#[derive(Debug, Clone)]
pub struct PinPeers {
    /// The desktop shell that runs the card helper.
    pub shell: PathBuf,
}

/// A process: its pid, and its start time, which tells it apart from a later one with that pid.
type Process = (i32, u64);

/// One PIN card's socket. Dropping it removes the socket.
pub struct PinChannel {
    listener: UnixListener,
    path: PathBuf,
    /// The card's text and a newline.
    text: String,
    peers: PinPeers,
    log: fn(&str),
    /// The shell the first served connection came from.
    shell: Cell<Option<Process>>,
    spent: Cell<bool>,
}

enum Command {
    Fetch,
    Pin,
    /// The connection closed, or stayed quiet, before a command.
    End,
    Other,
}

impl PinChannel {
    /// Opens `<runtime>/remote-approval/pin/<request_key>.sock`, mode 0600 in a 0700
    /// directory, serving `card`'s text to `peers`.
    ///
    /// # Errors
    /// A `request_key` that is not 8 to 64 of `A-Z a-z 0-9 _ -`, or any error making the
    /// directory or the socket.
    pub fn open(
        runtime: &Path,
        request_key: &str,
        card: &Card,
        peers: &PinPeers,
        log: fn(&str),
    ) -> io::Result<PinChannel> {
        let well_formed = (8..=64).contains(&request_key.len())
            && request_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !well_formed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a request key is 8 to 64 of A-Z a-z 0-9 _ -",
            ));
        }
        let dir = runtime
            .join(layout::RUNTIME_SUBDIR)
            .join(layout::PIN_SUBDIR);
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let path = dir.join(format!("{request_key}.sock"));
        let listener = UnixListener::bind(&path)?;
        // Built before the last steps, so a failure there still removes the socket.
        let channel = PinChannel {
            listener,
            path,
            text: card_client::text_json(card) + "\n",
            peers: peers.clone(),
            log,
            shell: Cell::new(None),
            spent: Cell::new(false),
        };
        std::fs::set_permissions(&channel.path, std::fs::Permissions::from_mode(0o600))?;
        channel.listener.set_nonblocking(true)?;
        Ok(channel)
    }

    /// The socket's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serves connections until one brings a PIN, `deadline` passes, or `keep_going` says no.
    /// A PIN that comes once `keep_going` says no is discarded. After a PIN the socket is gone,
    /// and every later call returns `None` at once.
    pub fn take(&self, deadline: Instant, keep_going: &dyn Fn() -> bool) -> Option<PinBuf> {
        while !self.spent.get() && keep_going() && Instant::now() < deadline {
            let Ok((stream, _)) = self.listener.accept() else {
                std::thread::sleep(POLL.min(deadline.saturating_duration_since(Instant::now())));
                continue;
            };
            if let Some(pin) = self.serve(&stream, deadline, keep_going) {
                self.spent.set(true);
                // Gone before the helper hears OK, so nothing can connect for a second PIN.
                let _ = std::fs::remove_file(&self.path);
                // The PIN is taken either way; a helper that missed the OK just exits.
                let _ = (&stream).write_all(b"OK\n");
                return Some(pin);
            }
        }
        None
    }

    /// One connection: its PIN, if it brings one this channel takes.
    fn serve(
        &self,
        stream: &UnixStream,
        deadline: Instant,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<PinBuf> {
        if let Err(why) = self.check_peer(stream) {
            (self.log)(&format!("PIN channel: refused a connection: {why}"));
            return None;
        }
        // The whole connection, not each read, ends at the deadline or after CONNECTION_WAIT.
        let mut conn = Bounded {
            stream,
            until: deadline.min(Instant::now() + CONNECTION_WAIT),
        };
        loop {
            match read_command(&mut conn) {
                Command::Fetch => {
                    if conn.write_all(self.text.as_bytes()).is_err() {
                        return None;
                    }
                }
                Command::Pin => return self.read_pin(&mut conn, deadline, keep_going),
                Command::End => return None,
                Command::Other => {
                    (self.log)("PIN channel: closed a connection: a message outside the protocol");
                    return None;
                }
            }
        }
    }

    /// The PIN line, unless the request ended or its deadline passed first, in which case it
    /// is never read; one finished after either is discarded.
    fn read_pin(
        &self,
        conn: &mut Bounded,
        deadline: Instant,
        keep_going: &dyn Fn() -> bool,
    ) -> Option<PinBuf> {
        let discarded = "PIN channel: a PIN came after the request ended, and was discarded";
        let still_on = || Instant::now() < deadline && keep_going();
        if !still_on() {
            (self.log)(discarded);
            return None;
        }
        match PinBuf::from_reader(conn) {
            Ok(pin) if still_on() => Some(pin),
            Ok(_) => {
                (self.log)(discarded);
                None
            }
            // The error names the rule broken, never the bytes.
            Err(e) => {
                (self.log)(&format!("PIN channel: refused a PIN: {e}"));
                None
            }
        }
    }

    /// Whether the peer is the card helper, run by this user, started by the desktop shell
    /// that the channel's first connection came from. The helper is known by its process name
    /// and its parent, not its program file; see the module docs.
    fn check_peer(&self, stream: &UnixStream) -> Result<(), &'static str> {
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

impl Drop for PinChannel {
    fn drop(&mut self) {
        // Already gone after a PIN; nothing else to do if it cannot be removed.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A served connection whose every read and write ends by `until`, however the peer paces it.
struct Bounded<'a> {
    stream: &'a UnixStream,
    until: Instant,
}

impl Bounded<'_> {
    /// Time left, armed as the socket's timeout; an error once none is left.
    fn arm(&self) -> io::Result<()> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.stream.set_read_timeout(Some(left))?;
        self.stream.set_write_timeout(Some(left))
    }
}

impl Read for Bounded<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.stream.read(buf)
    }
}

impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The next command line, read a byte at a time so nothing after it is taken.
fn read_command(stream: &mut impl Read) -> Command {
    let mut line = [0u8; LONGEST_COMMAND];
    let mut len = 0;
    loop {
        let mut byte = [0u8; 1];
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => match line.get_mut(len) {
                Some(slot) => {
                    *slot = byte[0];
                    len += 1;
                }
                None => return Command::Other,
            },
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Ok(_) | Err(_) if len == 0 => return Command::End,
            Ok(_) | Err(_) => return Command::Other,
        }
    }
    match line.get(..len) {
        Some(b"FETCH") => Command::Fetch,
        Some(b"PIN") => Command::Pin,
        _ => Command::Other,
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
