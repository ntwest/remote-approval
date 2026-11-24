//! `seat-agent-proxy`: sits in front of the seat's dedicated `ssh-agent` on the socket SSH
//! forwards. It passes identity listings through, records each connection's verified
//! `session-bind`, and refuses every sign request except an `approval-msg` challenge. For a
//! challenge it checks the seat is unlocked, takes the seat's turn and shows a card. Once the plugin
//! reports the card on screen it passes the request to the dedicated agent: the touch is the
//! approval, and Escape or a lock refuses. One sign reaches the dedicated agent at a time, so a
//! late touch cannot sign a request that was given up on. A request that ends while its sign is
//! still at the key restarts the dedicated agent, which ends that sign: the key stops blinking and
//! the agent is free for the next request. Key listings are answered from the last good listing
//! while the agent is busy at the key, since `ssh-agent` answers nothing else then.

mod conn;
mod lock;
mod queue;

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use card_client::Shell;

pub use lock::{CommandLock, LockState};
pub use queue::{AuthTurn, SeatQueue, Turn};

/// A security key's own wait for a touch, in seconds: nothing on the computer can end it sooner.
pub const KEY_TOUCH_SECS: u64 = 30;

/// How long a key may still be waiting for a touch nobody listens for any more, with margin.
pub const KEY_WAIT: std::time::Duration = std::time::Duration::from_secs(KEY_TOUCH_SECS + 5);

/// Caps that keep a flood of requests from burying the real card or holding the seat.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Requests waiting or showing a card across all connections. One by default: a second
    /// request is refused at once, so a flood cannot hold the seat's turn queue.
    pub total: usize,
    /// Seconds a card waits for an answer.
    pub card_secs: u64,
    /// Seconds the dedicated agent may take to sign (wait for the touch), never past the card.
    pub sign_secs: u64,
    /// Forwarded connections served at once. Past this a new connection is closed at once, so
    /// anything on B that reaches the socket cannot start threads without limit.
    pub connections: usize,
    /// Seconds a new connection may take to send its first message.
    pub hello_secs: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            total: 1,
            card_secs: 20,
            sign_secs: 30,
            connections: 16,
            hello_secs: 30,
        }
    }
}

/// Shows a desktop notification: title, body.
pub type Notify = dyn Fn(&str, &str) + Send + Sync;

/// Everything the proxy talks to.
#[derive(Clone)]
pub struct Deps {
    pub signer: PathBuf,
    pub runtime_dir: PathBuf,
    /// The seat user's `~/.ssh/known_hosts`, read for each card to name hosts.
    pub known_hosts: PathBuf,
    pub shell: Arc<dyn Shell + Send + Sync>,
    pub queue: Arc<dyn SeatQueue>,
    pub lock: Arc<dyn LockState>,
    pub log: fn(&str),
    /// Restarts the dedicated agent, which ends a sign still waiting at the key.
    pub reset_signer: Arc<dyn Fn() + Send + Sync>,
    /// Shows a desktop notification: title, body.
    pub notify: Arc<Notify>,
    /// Closes that notification, if it is still up.
    pub clear_notice: Arc<dyn Fn() + Send + Sync>,
}

/// Shared between connections.
pub(crate) struct State {
    pub deps: Deps,
    pub limits: Limits,
    pub pending: AtomicUsize,
    pub signing: Mutex<()>,
    /// The dedicated agent's last key listing, answered while it is busy at the key.
    pub identities: Mutex<Option<Vec<u8>>>,
    /// A cancelled request whose touch the key is still waiting out, and until about when.
    pub key_held: Mutex<Option<(String, std::time::Instant)>>,
    /// True while the proxy is restarting the dedicated agent; no sign is sent meanwhile.
    pub resetting: std::sync::atomic::AtomicBool,
    /// Until when an empty key listing is taken as an agent still loading its keys after the
    /// proxy's own reset. Outside that, an empty listing is the truth.
    pub reloading_until: Mutex<Option<std::time::Instant>>,
}

/// One served connection; frees its place when the thread ends, even by a panic.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves forwarded connections on `listener` until it fails, one thread per connection, at most
/// `limits.connections` at once.
pub fn serve(listener: &UnixListener, deps: Deps, limits: Limits) {
    let state = Arc::new(State {
        deps,
        limits,
        pending: AtomicUsize::new(0),
        signing: Mutex::new(()),
        identities: Mutex::new(None),
        key_held: Mutex::new(None),
        resetting: std::sync::atomic::AtomicBool::new(false),
        reloading_until: Mutex::new(None),
    });
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        if live.fetch_add(1, Ordering::SeqCst) >= state.limits.connections {
            live.fetch_sub(1, Ordering::SeqCst);
            (state.deps.log)("refused: too many connections");
            continue;
        }
        let s = Arc::clone(&state);
        let slot = Slot(Arc::clone(&live));
        std::thread::spawn(move || {
            let _slot = slot;
            conn::handle(&s, &stream);
        });
    }
}

/// The "still waiting" notification's body. The command comes from B, so it is cleaned the way
/// the card plugin cleans text (control characters and bidirectional marks escaped, 512
/// characters) and escaped for the notification daemon's markup.
#[must_use]
pub fn still_waiting_body(command: &str) -> String {
    use std::fmt::Write;
    let mut shown = String::new();
    for c in command.chars().take(512) {
        let code = u32::from(c);
        match c {
            '&' => shown.push_str("&amp;"),
            '<' => shown.push_str("&lt;"),
            '>' => shown.push_str("&gt;"),
            _ if code < 0x20 || code == 0x7f => {
                let _ = write!(shown, "\\x{code:02x}");
            }
            '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{061c}' => {
                let _ = write!(shown, "\\u{code:x}");
            }
            _ => shown.push(c),
        }
    }
    format!(
        "Touch to release it (the cancelled request '{shown}' will not run), or wait ~{KEY_TOUCH_SECS} s"
    )
}
